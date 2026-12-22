/**
 * Refuses a Solid-OIDC ID token whose sign-in was at or before its owner's latest password reset or change
 * (utils/oidc-credential-fence.mts says why). ID tokens last a year and jwk.verifyToken checks only their
 * signature and expiry.
 *
 * The fence is cached per WebID for a few seconds, as session fingerprints are (session-lifetime.mts); a reset
 * or change on this instance clears the cache at once. The sign-in is the token's auth_time;
 * a token from before that claim was added is judged by when it was issued. When the fence cannot be read the token is refused.
 */
import { predatesFence, signInFenceAt } from '../utils/credential-fence.mts';

const DEFAULT_CACHE_MS = 15_000;
const MAX_CACHE_ENTRIES = 10_000;
/** Actions that raise a fence, or run right after one is raised. */
const FENCE_CHANGES = new Set([
  'auth.setNewPassword',
  'auth.account.setNewPassword',
  'auth.account.updateAccountSettings',
  'auth.account.setTombstone'
]);

interface FenceContext {
  broker: { call(action: string, params: Record<string, unknown>, opts: object): Promise<unknown> };
}
type ActionHandler = (ctx: FenceContext) => unknown;

export function OidcTokenFenceMiddleware({
  cacheMs = DEFAULT_CACHE_MS,
  now = () => Date.now()
}: { cacheMs?: number; now?: () => number } = {}) {
  const cache = new Map<string, { fence: number; until: number }>();
  // Counts the clears, so a lookup that one overtook does not store its old answer.
  let generation = 0;

  const fenceAt = async (ctx: FenceContext, webId: string) => {
    const cached = cache.get(webId);
    if (cached && cached.until > now()) return cached.fence;
    const startedIn = generation;
    const fence = await signInFenceAt(
      (action, params) => ctx.broker.call(action, params, { meta: {}, timeout: 5000, retries: 0 }), webId);
    if (startedIn !== generation) return fence;
    if (cache.size >= MAX_CACHE_ENTRIES) cache.delete(cache.keys().next().value as string);
    cache.set(webId, { fence, until: now() + cacheMs });
    return fence;
  };

  return {
    name: 'OidcTokenFence',
    localAction(next: ActionHandler, action: { name: string }) {
      if (action.name === 'jwk.verifyToken') {
        return async function verifyUnfencedToken(ctx: FenceContext) {
          const payload = await next(ctx) as
            { webid?: unknown; sub?: unknown; iat?: unknown; auth_time?: unknown } | null | undefined;
          // Without the webid scope only sub names the owner.
          const owner = payload?.webid || payload?.sub;
          if (!payload || typeof owner !== 'string') return payload;
          try {
            const fence = await fenceAt(ctx, owner);
            return predatesFence(payload.auth_time ?? payload.iat, fence) ? undefined : payload;
          } catch {
            return undefined;
          }
        };
      }

      // Outside account-route-guards.mts, which raises the fence for a change, so this clears after it is raised.
      if (FENCE_CHANGES.has(action.name)) {
        return async function clearFences(ctx: FenceContext) {
          try {
            return await next(ctx);
          } finally {
            generation += 1;
            cache.clear();
          }
        };
      }

      return next;
    }
  };
}
