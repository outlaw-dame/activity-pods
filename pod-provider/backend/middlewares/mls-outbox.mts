/**
 * MlsOutboxMiddleware: what a device posts to its outbox for end-to-end encrypted direct messages (MLS in
 * ActivityPub, see lib/mls-activitypub.mts and services/activitypub-mls.service.mts), checked and made storable
 * before SemApps stores or delivers anything.
 *
 * On activitypub.outbox.post, for a Create of an MLS object (or an MLS object posted bare, which is wrapped in a
 * Create as SemApps does for a Note):
 *  - the object must be what the spec says: mediaType message/mls, base64 content of a sane size, and for a
 *    KeyPackage its ciphersuite. Otherwise 400.
 *  - an MLS message must name its recipients one by one: not public, not the sender's followers or following.
 *    Otherwise 400. (The spec: "Clients must not address MLS messages to collections.")
 *  - a KeyPackage without attributedTo gets the outbox owner (who else's could it be); actor binding refuses
 *    any other value.
 *  - the activity's @context gets the MLS context when it lacks it, so `KeyPackage` and `PrivateMessage` expand
 *    to their MLS IRIs and are not dropped.
 *  - the Pod's container for that type is made, and registered in the owner's type index, if the Pod predates it
 *    (new Pods get both at signup).
 *
 * Anything else passes untouched, with no extra read. On by default. Off switch: MLS_OUTBOX_CHECK=false (read on
 * every call).
 */
import urlJoin from 'url-join';
import moleculerWeb from 'moleculer-web';
import { MLS_CONTEXT_URI } from '../utils/mls-jsonld-terms.mts';
import {
  MLS_KEY_PACKAGE_TYPE,
  checkMlsMessageAddressing,
  checkMlsObject,
  idOf,
  mlsTypeOf,
  typesOf
} from '../lib/mls-activitypub.mts';

const { Errors: WebErrors } = moleculerWeb;

type JsonRecord = Record<string, unknown>;

interface OutboxContext {
  params: JsonRecord;
  call: (action: string, params?: JsonRecord, opts?: object) => Promise<unknown>;
}
type ActionHandler = (ctx: OutboxContext) => unknown;
interface ContainerOptions {
  path: string;
  [key: string]: unknown;
}

const OUTBOX_POST = 'activitypub.outbox.post';
const CREATE = 'Create';
const AS_CREATE = 'https://www.w3.org/ns/activitystreams#Create';

export function isEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return (
    String(env.MLS_OUTBOX_CHECK ?? '')
      .trim()
      .toLowerCase() !== 'false'
  );
}

/** The @context with the MLS context added at the end when it is not there. */
export function withMlsContext(context: unknown): unknown {
  if (context === undefined || context === null) return context;
  const list = Array.isArray(context) ? context : [context];
  if (list.includes(MLS_CONTEXT_URI)) return context;
  return [...list, MLS_CONTEXT_URI];
}

/**
 * The activity to post, when it carries an MLS object: a Create of one, or the object itself wrapped in a
 * Create. Null for anything else (the object of a Create given by URI is an announcement, not new content).
 */
export function mlsActivityOf(activity: JsonRecord): JsonRecord | null {
  if (mlsTypeOf(activity)) {
    const { '@context': context, to, cc, bto, bcc, audience, ...object } = activity;
    const wrapped: JsonRecord = { '@context': context, type: CREATE, object };
    for (const [key, value] of Object.entries({ to, cc, bto, bcc, audience })) {
      if (value !== undefined) wrapped[key] = value;
    }
    if (object.attributedTo !== undefined) wrapped.actor = object.attributedTo;
    return wrapped;
  }
  const types = typesOf(activity);
  if (!types.includes(CREATE) && !types.includes(AS_CREATE)) return null;
  const object = activity.object;
  if (!object || typeof object !== 'object' || Array.isArray(object)) return null;
  return mlsTypeOf(object) ? activity : null;
}

function badRequest(reason: string): Error {
  return new WebErrors.BadRequestError('INVALID_MLS_ACTIVITY', { reason });
}

export function MlsOutboxMiddleware({ env = process.env }: { env?: NodeJS.ProcessEnv } = {}) {
  // Containers this process has seen exist, so each Pod's is checked once.
  const knownContainers = new Set<string>();

  async function ensureContainer(ctx: OutboxContext, ownerUri: string, mlsType: string) {
    const options = (await ctx.call('ldp.registry.getByType', { type: `mls:${mlsType}` })) as ContainerOptions | null;
    if (!options?.path) return;
    const storageUrl = (await ctx.call('solid-storage.getUrl', { webId: ownerUri })) as string;
    const containerUri = urlJoin(storageUrl, options.path);
    if (knownContainers.has(containerUri)) return;
    const opts = { meta: { webId: 'system' } };
    if (!(await ctx.call('ldp.container.exist', { containerUri, webId: 'system' }, opts))) {
      await ctx.call('ldp.container.createAndAttach', { containerUri, options, webId: ownerUri }, opts);
    }
    // A Pod provider finds the container for a Create through the owner's type index. Making the container only
    // registers it there from an event that runs later, and a Pod older than the MLS containers may have the
    // container without the registration, so the first Create{KeyPackage} found nothing. Register it here, before
    // the post goes on (register adds the type to an existing registration, so a second call changes nothing).
    if (options.typeIndex) {
      const types = (Array.isArray(options.acceptedTypes) ? options.acceptedTypes : [options.acceptedTypes]).filter(
        (type): type is string => typeof type === 'string'
      );
      const registered = (await ctx.call(
        'type-registrations.findContainersUris',
        { type: `mls:${mlsType}`, webId: ownerUri },
        opts
      )) as string[] | null;
      if (!Array.isArray(registered) || !registered.includes(containerUri)) {
        await ctx.call(
          'type-registrations.register',
          {
            types: types.length ? types : [`mls:${mlsType}`],
            containerUri,
            webId: ownerUri,
            isPrivate: options.typeIndex === 'private'
          },
          opts
        );
      }
    }
    knownContainers.add(containerUri);
  }

  return {
    name: 'MlsOutboxMiddleware',
    localAction(next: ActionHandler, action: { name: string }) {
      if (action.name !== OUTBOX_POST) return next;
      return async function mlsOutboxPost(ctx: OutboxContext) {
        if (!isEnabled(env) || !ctx.params || typeof ctx.params !== 'object') return next(ctx);
        const { collectionUri, username, transient, ...activity } = ctx.params;
        const mlsActivity = mlsActivityOf(activity);
        if (!mlsActivity) return next(ctx);

        const object = { ...(mlsActivity.object as JsonRecord) };
        const mlsType = mlsTypeOf(object) as string;
        const check = checkMlsObject(object);
        if (!check.ok) throw badRequest(check.reason as string);

        const ownerUri = (await ctx.call('activitypub.collection.getOwner', {
          collectionUri,
          collectionKey: 'outbox'
        })) as string | null;
        if (!ownerUri) return next(ctx);

        if (mlsType === MLS_KEY_PACKAGE_TYPE) {
          if (object.attributedTo === undefined) object.attributedTo = ownerUri;
        } else {
          const addressing = checkMlsMessageAddressing(mlsActivity, {
            followers: urlJoin(ownerUri, 'followers'),
            following: urlJoin(ownerUri, 'following')
          });
          if (!addressing.ok) throw badRequest(addressing.reason as string);
        }

        await ensureContainer(ctx, ownerUri, mlsType);

        const next_: JsonRecord = { ...mlsActivity, object };
        const context = withMlsContext(mlsActivity['@context']);
        if (context !== undefined) next_['@context'] = context;
        if (idOf(object.attributedTo) && next_.actor === undefined) next_.actor = idOf(object.attributedTo);
        ctx.params = { ...next_, collectionUri };
        if (username !== undefined) ctx.params.username = username;
        if (transient !== undefined) ctx.params.transient = transient;
        return next(ctx);
      };
    }
  };
}

export default MlsOutboxMiddleware;
