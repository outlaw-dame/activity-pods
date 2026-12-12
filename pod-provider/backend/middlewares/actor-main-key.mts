import { presentActivityStreamsActor, presentMainKey } from '../utils/activitypub-main-key.mts';

type ActionHandler = (ctx: unknown) => unknown;

const presentResult = (result: unknown): unknown => {
  if (typeof result === 'string') {
    const trimmed = result.trimStart();
    if (!trimmed.startsWith('{')) return result;
    let parsed: unknown;
    try {
      parsed = JSON.parse(result);
    } catch {
      return result;
    }
    // A JSON string is an application/activity+json read: present plain ActivityStreams too.
    const presented = presentActivityStreamsActor(presentMainKey(parsed));
    return presented === parsed ? result : JSON.stringify(presented);
  }
  if (!result || typeof result !== 'object' || Buffer.isBuffer(result)) return result;
  return presentMainKey(result);
};

/**
 * Presents a Pod's actor document to other servers with its key at
 * `<actor>#main-key`, as Mastodon does (see utils/activitypub-main-key.mts).
 *
 * Only `ldp.api.get`, the HTTP read of a resource, is rewritten: internal
 * callers (webid.get, keys.*, the signer) keep seeing SemApps' own key
 * resource, which they match against `rdfs:seeAlso`. For an
 * `application/activity+json` request, ldp.api.get returns the document as a
 * JSON string (SemApps frames only `application/ld+json` into an object), so
 * both forms are handled. The JSON string form, read by other ActivityPub
 * servers, is also given a single ActivityStreams actor type and the security
 * context (presentActivityStreamsActor); the JSON-LD object, read by Solid
 * clients, keeps its full typing.
 */
export const ActorMainKeyMiddleware = () => ({
  name: 'ActorMainKeyMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (action.name !== 'ldp.api.get') return next;
    return async (ctx: unknown) => presentResult(await next(ctx));
  }
});

export default ActorMainKeyMiddleware;
