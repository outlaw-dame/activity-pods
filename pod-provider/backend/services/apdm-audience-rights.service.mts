// APDM audience rights in one write (write cut 3).
//
// When a Pod's owner posts an activity, SemApps 1.3.6 gives its audience read access in its outbox
// side effects (setRightsHandler), with one webacl.resource.addRights call per resource, each its own
// SPARQL round trips: an ASK (does the resource exist?), a SELECT (its current authorizations) and an
// INSERT. A Create or Update does it twice, for the activity and for its object.
//
// This service builds the same authorization statements once, and:
//   - forNewActivity: hands them to the WebACL middleware while the activity itself is being created,
//     so ldp.resource.create writes them in the same update as the activity (write cut 2's one
//     update), at no extra write;
//   - apply: from setRightsHandler, checks with one ASK whether they are all in place and writes
//     the missing ones in ONE insert otherwise (both resources together), then emits the same
//     webacl.resource.updated events as addRights does.
//
// The statements are those of addRights { additionalRights } for each resource, with one fix: upstream
// passes `recipientUri` (singular) for the object, so a non-public object (a direct message, a
// followers-only post) never got read access for its audience, only the activity did. Here a public
// object gets anonymous read (as upstream) and a non-public one gets read for each recipient, as the
// activity does.
//
// Kill switch: APDM_AUDIENCE_RIGHTS_ONE_WRITE=false (setRightsHandler and the middleware then run the
// upstream calls unchanged).
import { getAclUriFromResourceUri, processRights, FULL_TYPE_URI, FULL_MODE_URI, FULL_ACCESSTO_URI, ACL_NS } from '@semapps/webacl';

/** A JSON-LD resource, as the actions receive it. */
type Resource = Record<string, unknown> & { id?: string; '@id'?: string; type?: unknown; '@type'?: unknown };
/** An authorization statement, as processRights returns it. */
interface Right {
  auth: string;
  p: string;
  o: string;
}
/** The rights given to one resource. */
interface Target {
  uri: string;
  rights: Record<string, unknown>;
  addPublicRead: boolean;
  isObject: boolean;
}
/** The statements for an activity's audience. */
interface Built {
  graphName: string;
  targets: Target[];
  insert: string;
}
/** What forNewActivity answers to the WebACL middleware. */
interface ForNewActivityAnswer {
  graphName: string;
  insert: string;
  targets: { uri: string; addPublicRead: boolean }[];
}
/** The parts of a service that the WebACL lookups read. */
interface LocalService {
  settings?: { graphName?: string; baseUrl?: string };
}
/** The parts of a Moleculer Context the actions use. */
interface AudienceContext<P = unknown> {
  params: P;
  meta: { dataset?: string };
  call: <T = unknown>(action: string, params?: Record<string, unknown>) => Promise<T>;
  emit: (event: string, payload: Record<string, unknown>, opts?: Record<string, unknown>) => unknown;
}
/** The parts of the service the actions and methods use. */
interface AudienceRightsThis {
  broker: { getLocalService: (name: string) => LocalService | undefined };
  logger: { warn: (...args: unknown[]) => void };
  build: (ctx: AudienceContext, activity: Resource) => Promise<Built | null>;
  aclService: () => LocalService | undefined;
}

export const ENV = 'APDM_AUDIENCE_RIGHTS_ONE_WRITE';
const AS = 'https://www.w3.org/ns/activitystreams#';
const PUBLIC = new Set([`${AS}Public`, 'as:Public', 'Public']);
// The Activity Streams 2.0 activity types (https://www.w3.org/TR/activitystreams-vocabulary/#activity-types).
const ACTIVITY_TYPES = new Set([
  'Accept',
  'Add',
  'Announce',
  'Arrive',
  'Block',
  'Create',
  'Delete',
  'Dislike',
  'Flag',
  'Follow',
  'Ignore',
  'Invite',
  'Join',
  'Leave',
  'Like',
  'Listen',
  'Move',
  'Offer',
  'Question',
  'Reject',
  'Read',
  'Remove',
  'TentativeReject',
  'TentativeAccept',
  'Travel',
  'Undo',
  'Update',
  'View'
]);

export function isEnabled(env: NodeJS.ProcessEnv = process.env) {
  return env[ENV] !== 'false';
}

function arrayOf<T>(value: T | T[] | undefined | null): T[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

function getId(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object') {
    const object = value as Resource;
    const id = object.id || object['@id'];
    return typeof id === 'string' ? id : undefined;
  }
  return undefined;
}

// 'Create', 'as:Create' or the full IRI, as the resource may carry any of them.
function shortTypes(resource: Resource): string[] {
  return arrayOf(resource.type || resource['@type'])
    .filter((type): type is string => typeof type === 'string')
    .map(type => type.replace(AS, '').replace(/^as:/u, ''));
}

// Only IRIs that are safe to splice into a SPARQL statement between angle brackets.
function isSafeIri(value: unknown): value is string {
  return typeof value === 'string' && /^https?:\/\/[^\s<>"{}|\\^`]+$/u.test(value);
}

// The statements addRights would insert for these rights on a resource that has none yet: each new
// authorization node (generateNewAuthNode) then its agent statements. Inserting a statement that is
// already there changes nothing, so this also covers a resource that has some of them.
export function authorizationStatements(baseUrl: string, resourceUri: string, rights: Record<string, unknown>) {
  const aclUri = `${getAclUriFromResourceUri(baseUrl, resourceUri)}#`;
  const seen = new Set<string>();
  let statements = '';
  for (const right of processRights(rights, aclUri) as Right[]) {
    if (!isSafeIri(right.o)) continue;
    if (!seen.has(right.auth)) {
      const [authResource, mode] = right.auth.split('#') as [string, string];
      statements += `<${right.auth}> <${FULL_TYPE_URI}> <${ACL_NS}Authorization>.\n`;
      statements += `<${right.auth}> <${FULL_MODE_URI}> <${ACL_NS}${mode}>.\n`;
      statements += `<${right.auth}> <${FULL_ACCESSTO_URI}> <${authResource.replace('/_acl', '')}>.\n`;
      seen.add(right.auth);
    }
    statements += `<${right.auth}> <${right.p}> <${right.o}>.\n`;
  }
  return statements;
}

export const ApdmAudienceRightsService = {
  name: 'apdm.audience-rights',
  actions: {
    // Called by the WebACL middleware before ldp.resource.create writes a new resource in a Pod with
    // system rights. Answers null unless the resource is an activity of the Pod's owner.
    forNewActivity: {
      visibility: 'public',
      params: {
        resource: { type: 'object' },
        ownerWebId: { type: 'string' }
      },
      async handler(
        this: AudienceRightsThis,
        ctx: AudienceContext<{ resource: Resource; ownerWebId: string }>
      ): Promise<ForNewActivityAnswer | null> {
        if (!isEnabled()) return null;
        const { resource, ownerWebId } = ctx.params;
        if (!shortTypes(resource).some(type => ACTIVITY_TYPES.has(type))) return null;
        if (getId(resource.actor) !== ownerWebId) return null;
        const built = await this.build(ctx, resource);
        if (!built || !built.insert) return null;
        return {
          graphName: built.graphName,
          insert: built.insert,
          targets: built.targets.map(({ uri, addPublicRead }) => ({ uri, addPublicRead }))
        };
      }
    },
    // Called by setRightsHandler.onEmit. Answers { handled: false } when it can't do the work, and the
    // handler then runs the upstream calls.
    apply: {
      visibility: 'public',
      params: {
        activity: { type: 'object' }
      },
      async handler(this: AudienceRightsThis, ctx: AudienceContext<{ activity: Resource }>) {
        if (!isEnabled()) return { handled: false };
        const built = await this.build(ctx, ctx.params.activity);
        if (!built) return { handled: false };
        if (built.targets.length === 0) return { handled: true, written: false };
        // In place already, nearly always written with the activity itself (forNewActivity).
        const present = await ctx.call<boolean>('triplestore.query', {
          query: `ASK WHERE { GRAPH <${built.graphName}> { ${built.insert} } }`,
          accept: 'application/json',
          webId: 'system'
        });
        if (present === true) return { handled: true, written: false };
        let targets = built.targets;
        const object = targets.find(target => target.isObject);
        if (object) {
          // As upstream: an object deleted before its Create or Update was sent gets no rights.
          const exists = await ctx.call<boolean>('ldp.resource.exist', { resourceUri: object.uri, webId: 'system' });
          if (!exists) {
            this.logger.warn(
              `Could not add read rights on object ${object.uri} because it does not exist anymore.`
            );
            targets = targets.filter(target => !target.isObject);
          }
        }
        const baseUrl = this.aclService()?.settings?.baseUrl as string;
        const insert = targets.map(target => authorizationStatements(baseUrl, target.uri, target.rights)).join('');
        if (!insert) return { handled: true, written: false };
        await ctx.call('triplestore.insert', { resource: insert, webId: 'system', graphName: built.graphName });
        for (const target of targets) {
          // The same payload as addRights { additionalRights } (invalidates the rights and LDP caches).
          ctx.emit(
            'webacl.resource.updated',
            {
              uri: target.uri,
              dataset: ctx.meta.dataset,
              webId: 'system',
              created: false,
              isContainer: false,
              defaultRightsUpdated: false,
              addPublicRead: target.addPublicRead,
              addDefaultPublicRead: false
            },
            { meta: { webId: null, dataset: null } }
          );
        }
        return { handled: true, written: true };
      }
    }
  },
  methods: {
    aclService(this: AudienceRightsThis) {
      return this.broker.getLocalService('webacl.resource') || this.broker.getLocalService('webacl');
    },
    // The rights setRightsHandler gives (Pod provider: the owner already has every right, so the actor
    // is not added), as statements for the activity and, for a Create or Update, its object.
    async build(this: AudienceRightsThis, ctx: AudienceContext, activity: Resource): Promise<Built | null> {
      const acl = this.aclService();
      const graphName = acl?.settings?.graphName;
      const baseUrl = acl?.settings?.baseUrl;
      if (!graphName || !baseUrl) return null;
      const activityUri = getId(activity);
      if (!isSafeIri(activityUri)) return null;
      const recipients = arrayOf(
        await ctx.call<string[]>('activitypub.activity.getRecipients', { activity })
      ).filter(recipient => !PUBLIC.has(recipient));
      // A recipient address that could not go into a statement: let the upstream calls handle it.
      if (recipients.some(recipient => !isSafeIri(recipient))) return null;
      const isPublic = (await ctx.call<boolean>('activitypub.activity.isPublic', { activity })) === true;
      const targets: Target[] = [];
      // Transient activities (an id with a fragment) get no rights, as upstream.
      if (!activityUri.includes('#') && (recipients.length > 0 || isPublic)) {
        targets.push({
          uri: activityUri,
          rights: {
            ...(isPublic && { anon: { read: true } }),
            ...(recipients.length > 0 && { user: { uri: recipients, read: true } })
          },
          addPublicRead: isPublic,
          isObject: false
        });
      }
      const types = shortTypes(activity);
      const objectUri = getId(activity.object);
      if (
        (types.includes('Create') || types.includes('Update')) &&
        isSafeIri(objectUri) &&
        objectUri.startsWith(baseUrl) &&
        (isPublic || recipients.length > 0)
      ) {
        targets.push({
          uri: objectUri,
          rights: isPublic ? { anon: { read: true } } : { user: { uri: recipients, read: true } },
          addPublicRead: isPublic,
          isObject: true
        });
      }
      const insert = targets.map(target => authorizationStatements(baseUrl, target.uri, target.rights)).join('');
      return { graphName, targets, insert };
    }
  }
};

// Moleculer's service loader reads the default export.
export default ApdmAudienceRightsService;
