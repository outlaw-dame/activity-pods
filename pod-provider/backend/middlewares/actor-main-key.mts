import { presentMainKey } from '../utils/activitypub-main-key.mts';

/** The parts of a Moleculer Context the middleware reads. */
interface MainKeyContext {
  meta?: { originalHeaders?: unknown };
  parentCtx?: { action?: unknown } | null;
}
type ActionHandler = (ctx: MainKeyContext) => unknown;

/**
 * True for the action an HTTP route called directly: SemApps' header parser
 * gives the request context `originalHeaders`, and the route's own context
 * runs no action. Calls nested below it (webid.get inside ldp.api.get, keys.*,
 * the signer's actor read) have an action-running parent.
 */
const isHttpRouteCall = (ctx: MainKeyContext): boolean =>
  Boolean(ctx?.meta?.originalHeaders) && Boolean(ctx.parentCtx) && !ctx.parentCtx?.action;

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
    const presented = presentMainKey(parsed);
    return presented === parsed ? result : JSON.stringify(presented);
  }
  if (!result || typeof result !== 'object' || Buffer.isBuffer(result)) return result;
  return presentMainKey(result);
};

/**
 * Presents a Pod's actor document to other servers with its key at
 * `<actor>#main-key`, as Mastodon does (see utils/activitypub-main-key.mts).
 *
 * Only the result an HTTP route returns is rewritten, whichever action serves
 * it; internal callers keep seeing SemApps' own key resource, which they match
 * against `rdfs:seeAlso`.
 */
export const ActorMainKeyMiddleware = () => ({
  name: 'ActorMainKeyMiddleware',
  localAction(next: ActionHandler) {
    return async (ctx: MainKeyContext) => {
      const result = await next(ctx);
      if (!isHttpRouteCall(ctx)) return result;
      return presentResult(result);
    };
  }
});

export default ActorMainKeyMiddleware;
