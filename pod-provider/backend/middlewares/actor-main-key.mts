import { presentMainKey } from '../utils/activitypub-main-key.mts';

/** The parts of a Moleculer Context the middleware reads. */
type ActionHandler = (ctx: unknown) => unknown;

/**
 * Presents a Pod's actor document to other servers with its key at
 * `<actor>#main-key`, as Mastodon does (see utils/activitypub-main-key.mts).
 *
 * Only `ldp.api.get`, the HTTP read of a resource, is rewritten: internal
 * callers (webid.get, keys.*, the signer) keep seeing SemApps' own key
 * resource, which they match against `rdfs:seeAlso`.
 */
export const ActorMainKeyMiddleware = () => ({
  name: 'ActorMainKeyMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (action.name !== 'ldp.api.get') return next;
    return async (ctx: unknown) => {
      const result = await next(ctx);
      if (!result || typeof result !== 'object' || Buffer.isBuffer(result)) return result;
      return presentMainKey(result);
    };
  }
});

export default ActorMainKeyMiddleware;
