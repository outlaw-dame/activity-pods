import { toFederationWireDocument } from '../utils/activitypub-federation-wire.mts';
import { varyOnAccept, wantsActivityStreams } from './actor-main-key.mts';

type ActionHandler = (ctx: unknown) => unknown;

const MAY_NEED_SHAPING = /"(?:as:)?Public"|created"/u;

const presentResult = (result: unknown): unknown => {
  if (typeof result === 'string') {
    const trimmed = result.trimStart();
    if (!trimmed.startsWith('{')) return result;
    // Most reads need nothing; skip the parse unless there is a public alias or a creation date to carry over.
    if (!MAY_NEED_SHAPING.test(result)) return result;
    let parsed: unknown;
    try {
      parsed = JSON.parse(result);
    } catch {
      return result;
    }
    const presented = toFederationWireDocument(parsed);
    return presented === parsed ? result : JSON.stringify(presented);
  }
  if (!result || typeof result !== 'object' || Buffer.isBuffer(result)) return result;
  return toFederationWireDocument(result);
};

/**
 * Serves a Pod's posts to other ActivityPub servers in the shape Mastodon uses: the full public address in
 * to, cc and audience, and a `published` date (see utils/activitypub-federation-wire.mts). Servers such as
 * PeerTube fetch a reply by its id and drop it without them.
 *
 * Only an HTTP read (`ldp.api.get`) that asks for ActivityStreams (activity+json, or JSON-LD with the
 * ActivityStreams profile) is reshaped; Solid clients and internal callers keep the stored form.
 */
export const FederationWireReadMiddleware = () => ({
  name: 'FederationWireReadMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (action.name !== 'ldp.api.get') return next;
    return async (ctx: unknown) => {
      const result = await next(ctx);
      if (!wantsActivityStreams(ctx)) return result;
      const presented = presentResult(result);
      if (presented !== result) varyOnAccept(ctx);
      return presented;
    };
  }
});

export default FederationWireReadMiddleware;
