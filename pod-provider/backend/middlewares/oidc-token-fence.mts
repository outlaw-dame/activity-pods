/**
 * Refuses a Solid-OIDC ID token issued at or before its owner's latest password reset or change
 * (utils/oidc-credential-fence.mts says why). ID tokens last a year and jwk.verifyToken checks only their
 * signature and expiry.
 *
 * The fence is cached per WebID for a few seconds, as session fingerprints are (session-lifetime.mts); a reset
 * or change on this instance clears the cache at once. When the fence cannot be read the token is refused.
 */
import { predatesFence, signInFenceAt } from '../utils/credential-fence.mts';

const DEFAULT_CACHE_MS = 15_000;
const MAX_CACHE_ENTRIES = 10_000;
const PASSWORD_CHANGES = new Set(['auth.account.setNewPassword', 'auth.account.updateAccountSettings']);

interface FenceContext {
  broker: { call(action: string, params: Record<string, unknown>, opts: object): Promise<unknown> };
}
type ActionHandler = (ctx: FenceContext) => unknown;

export function OidcTokenFenceMiddleware({
  cacheMs = DEFAULT_CACHE_MS,
  now = () => Date.now()
}: { cacheMs?: number; now?: () => number } = {}) {
  const cache = new Map<string, { fence: number; until: number }>();

  const fenceAt = async (ctx: FenceContext, webId: string) => {
    const cached = cache.get(webId);
    if (cached && cached.until > now()) return cached.fence;
    const fence = await signInFenceAt(
      (action, params) => ctx.broker.call(action, params, { meta: {}, timeout: 5000, retries: 0 }), webId);
    if (cache.size >= MAX_CACHE_ENTRIES) cache.delete(cache.keys().next().value as string);
    cache.set(webId, { fence, until: now() + cacheMs });
    return fence;
  };

  return {
    name: 'OidcTokenFence',
    localAction(next: ActionHandler, action: { name: string }) {
      if (action.name === 'jwk.verifyToken') {
        return async function verifyUnfencedToken(ctx: FenceContext) {
          const payload = await next(ctx) as { webid?: unknown; iat?: unknown } | null | undefined;
          if (!payload || typeof payload.webid !== 'string' || !payload.webid) return payload;
          try {
            return predatesFence(payload.iat, await fenceAt(ctx, payload.webid)) ? undefined : payload;
          } catch {
            return undefined;
          }
        };
      }

      // Outside account-route-guards.mts, which raises the fence for a change, so this clears after it is raised.
      if (PASSWORD_CHANGES.has(action.name)) {
        return async function clearFences(ctx: FenceContext) {
          try {
            return await next(ctx);
          } finally {
            cache.clear();
          }
        };
      }

      return next;
    }
  };
}
