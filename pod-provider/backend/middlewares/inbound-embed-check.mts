/**
 * InboundEmbedCheckMiddleware
 *
 * A copy of a resource from elsewhere, stored in a Pod, only says something about resources its own source owns
 * (see lib/inbound-embed-check.mts). It wraps the actions that write such copies, so it covers every path that
 * stores what a Pod receives or fetches:
 *  - ldp.remote.store: the activity received by activitypub.inbox.post or apdm.inbound-batch.deliver (step by
 *    step), an activity delivered from another Pod of this server (outbox local delivery), the object of a Create
 *    or Update (synchronizer), and any resource fetched by id and cached (announcer, reply policies, contacts...).
 *    When it is given an id only, the resource is fetched here (as the action would) so that it is checked too.
 *  - apdm.local-write.storeAndLink and storeAndLinkMany: the same writes in one update (combined inbound write,
 *    combined local delivery, the synchronizer's merged delivery of a Create's object with its activity).
 * An embedded node whose id is not owned by the stored resource's source keeps its id as a bare reference and
 * loses its properties; a resource that cannot be made safe is refused (400), so nothing is written.
 * What the side effects of an activity see is unchanged: only what is written in the triple store.
 *
 * It lives in our code and does not depend on a postinstall patch of SemApps having run.
 * On by default. Off switch: POD_INBOUND_EMBED_CHECK=false (read on every call).
 */
import moleculer from 'moleculer';
import {
  isEnabled,
  ownerScope,
  foreignSubjects,
  sanitizeExpanded,
  resourceIdOf,
  EmbedLimitError
} from '../lib/inbound-embed-check.mts';

const { MoleculerError } = moleculer.Errors;

type JsonRecord = Record<string, unknown>;

interface WarnLogger {
  warn(message: string, data?: unknown): void;
}
/** The parts of a Moleculer Context the middleware reads. */
interface StoreContext {
  params: JsonRecord;
  call: (action: string, params?: JsonRecord, opts?: object) => Promise<unknown>;
}
type ActionHandler = (ctx: StoreContext) => unknown;

const REMOTE_STORE = 'ldp.remote.store';
const STORE_AND_LINK = 'apdm.local-write.storeAndLink';
const STORE_AND_LINK_MANY = 'apdm.local-write.storeAndLinkMany';
// The same resource goes to every recipient Pod of a post: check it once.
const CACHE_SIZE = 64;
const CACHE_MAX_KEY_LENGTH = 256 * 1024;

function isPlainObject(value: unknown): value is JsonRecord {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

// Contexts the Pod loads from its own files (services/core/jsonld.mts), so they never change.
const STATIC_CONTEXTS = new Set([
  'https://www.w3.org/ns/activitystreams',
  'https://purl.archive.org/socialweb/blocked'
]);

/**
 * True when every context the resource uses is fixed: one of the static files, one on this server, or inline
 * (with no remote context inside). A remote context is cached by the document loader, but it can be reloaded
 * with other content once evicted, so the result of a check is only reused when nothing remote is involved.
 */
export function hasFixedContexts(context: unknown, baseOrigin: string | null, depth = 0): boolean {
  if (depth > 16) return false;
  if (context === undefined || context === null) return true;
  if (typeof context === 'string') {
    if (STATIC_CONTEXTS.has(context)) return true;
    try {
      return baseOrigin !== null && new URL(context).origin === baseOrigin;
    } catch {
      return false;
    }
  }
  if (Array.isArray(context)) return context.every(item => hasFixedContexts(item, baseOrigin, depth + 1));
  if (!isPlainObject(context)) return true;
  for (const [key, value] of Object.entries(context)) {
    if (key === '@import' && !hasFixedContexts(value, baseOrigin, depth + 1)) return false;
    // A term definition may carry its own (scoped) context.
    if (isPlainObject(value) && '@context' in value && !hasFixedContexts(value['@context'], baseOrigin, depth + 1)) {
      return false;
    }
  }
  return true;
}

export const InboundEmbedCheckMiddleware = ({
  baseUrl = process.env.SEMAPPS_HOME_URL,
  logger: injectedLogger
}: { baseUrl?: string; logger?: WarnLogger | null } = {}) => {
  let logger = injectedLogger;
  let baseOrigin: string | null = null;
  try {
    baseOrigin = baseUrl ? new URL(baseUrl).origin : null;
  } catch {
    baseOrigin = null;
  }
  // JSON of a checked resource -> JSON of the resource to store instead, or null when it is stored as it is.
  const checked = new Map<string, string | null>();

  const refuse = (resourceId: unknown, reason: string) =>
    new MoleculerError(`Refusing to store ${resourceId || 'a resource'}: ${reason}`, 400, 'INBOUND_EMBED_REFUSED', {
      resource: resourceId || null,
      reason
    });

  const check = async (ctx: StoreContext, resource: JsonRecord): Promise<JsonRecord> => {
    const resourceId = resourceIdOf(resource);
    const scope = ownerScope(resourceId, { baseUrl });
    // Same default context as ldp.remote.store and storeAndLink add when it is missing.
    const input = resource['@context'] ? resource : { '@context': await ctx.call('jsonld.context.get'), ...resource };
    // What the store will write: the same conversion (jsonld.parser.toRDF) that both actions make.
    const foreign = foreignSubjects(await ctx.call('jsonld.parser.toRDF', { input }), scope);
    if (foreign.length === 0) return resource;
    if (!scope || !resourceId)
      throw refuse(resourceId, 'its id is not an http(s) IRI and it describes other resources');

    let document: JsonRecord[];
    try {
      ({ document } = sanitizeExpanded(await ctx.call('jsonld.parser.expand', { input }), scope, resourceId));
    } catch (error) {
      if (error instanceof EmbedLimitError) throw refuse(resourceId, error.message);
      throw error;
    }
    const safe = (await ctx.call('jsonld.parser.compact', {
      input: document,
      context: input['@context']
    })) as JsonRecord;
    if (!isPlainObject(safe) || resourceIdOf(safe) !== resourceId) {
      throw refuse(resourceId, 'it cannot be stored without what it says about resources its sender does not own');
    }
    const left = foreignSubjects(await ctx.call('jsonld.parser.toRDF', { input: safe }), scope);
    if (left.length > 0) {
      throw refuse(resourceId, 'it cannot be stored without what it says about resources its sender does not own');
    }
    if (logger) {
      logger.warn('[inbound-embed-check] stored a copy without what it said about resources its sender does not own', {
        resource: resourceId,
        dropped: foreign.slice(0, 10),
        more: Math.max(0, foreign.length - 10)
      });
    }
    return safe;
  };

  const safeResource = async (ctx: StoreContext, resource: unknown): Promise<JsonRecord> => {
    if (!isPlainObject(resource)) throw refuse(null, 'it is not a JSON-LD object');
    let key: string | null = null;
    try {
      key = JSON.stringify(resource);
    } catch {
      key = null;
    }
    // A resource whose contexts may change (a remote context) is checked every time.
    const cacheable =
      key !== null && key.length <= CACHE_MAX_KEY_LENGTH && hasFixedContexts(resource['@context'], baseOrigin);
    if (cacheable && checked.has(key!)) {
      const replacement = checked.get(key!);
      // A fresh copy each time: the store actions may add to the resource they are given.
      return replacement === null || replacement === undefined ? resource : (JSON.parse(replacement) as JsonRecord);
    }
    const safe = await check(ctx, resource);
    if (cacheable) {
      checked.set(key!, safe === resource ? null : JSON.stringify(safe));
      if (checked.size > CACHE_SIZE) checked.delete(checked.keys().next().value as string);
    }
    return safe === resource ? resource : (JSON.parse(JSON.stringify(safe)) as JsonRecord);
  };

  const wrapRemoteStore = (next: ActionHandler) => async (ctx: StoreContext) => {
    if (!isEnabled()) return next(ctx);
    const params = ctx.params || {};
    let { resource } = params;
    if (resource === undefined || resource === null) {
      // The action refuses a call without either itself.
      if (typeof params.resourceUri !== 'string') return next(ctx);
      // As ldp.remote.store does when given an id only: fetch the resource, here, so that it is checked too.
      resource = await ctx.call('ldp.remote.getNetwork', { resourceUri: params.resourceUri, webId: params.webId });
    }
    ctx.params = { ...params, resource: await safeResource(ctx, resource) };
    return next(ctx);
  };

  const wrapStoreAndLink = (next: ActionHandler) => async (ctx: StoreContext) => {
    if (!isEnabled() || !ctx.params) return next(ctx);
    ctx.params = { ...ctx.params, resource: await safeResource(ctx, ctx.params.resource) };
    return next(ctx);
  };

  const wrapStoreAndLinkMany = (next: ActionHandler) => async (ctx: StoreContext) => {
    if (!isEnabled() || !ctx.params || !Array.isArray(ctx.params.items)) return next(ctx);
    const items: unknown[] = [];
    for (const item of ctx.params.items as unknown[]) {
      // eslint-disable-next-line no-await-in-loop -- a few items (an object and its activity)
      items.push(isPlainObject(item) ? { ...item, resource: await safeResource(ctx, item.resource) } : item);
    }
    ctx.params = { ...ctx.params, items };
    return next(ctx);
  };

  return {
    name: 'InboundEmbedCheckMiddleware',

    created(broker: { getLogger(name: string): WarnLogger }) {
      if (logger === undefined) logger = broker.getLogger('inbound-embed-check');
    },

    localAction(next: ActionHandler, action: { name: string }) {
      switch (action.name) {
        case REMOTE_STORE:
          return wrapRemoteStore(next);
        case STORE_AND_LINK:
          return wrapStoreAndLink(next);
        case STORE_AND_LINK_MANY:
          return wrapStoreAndLinkMany(next);
        default:
          return next;
      }
    }
  };
};
