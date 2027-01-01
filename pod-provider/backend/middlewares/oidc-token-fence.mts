/**
 * Refuses a Solid-OIDC ID token whose sign-in was at or before its owner's latest password reset or change
 * (utils/oidc-credential-fence.mts says why). ID tokens last a year and jwk.verifyToken checks only their
 * signature and expiry.
 *
 * The fence is cached per WebID for a few seconds, as session fingerprints are (session-lifetime.mts); a reset
 * or change on this instance clears the cache at once. The sign-in is the token's auth_time; a token from before
 * that claim was added is judged by when it was issued. A token from a passkey sign-in (amr) is also refused once
 * that passkey is removed, cached and cleared the same way. When either cannot be read the token is refused.
 */
import { predatesFence, signInFenceAt } from '../utils/credential-fence.mts';
import { passkeyOfAmr } from '../utils/oidc-credential-fence.mts';

const DEFAULT_CACHE_MS = 15_000;
const MAX_CACHE_ENTRIES = 10_000;
/** Actions that raise a fence, run right after one is raised, or remove a passkey. */
const SIGN_IN_ENDINGS = new Set([
  'auth.setNewPassword',
  'auth.account.setNewPassword',
  'auth.account.updateAccountSettings',
  'auth.account.setTombstone',
  'login-identities.separate',
  'passkeys-api.deleteCredential',
  'passkeys-api.removeAllForWebId'
]);

interface FenceContext {
  broker: { call(action: string, params: Record<string, unknown>, opts: object): Promise<unknown> };
}
type ActionHandler = (ctx: FenceContext) => unknown;

export function OidcTokenFenceMiddleware({
  cacheMs = DEFAULT_CACHE_MS,
  now = () => Date.now()
}: { cacheMs?: number; now?: () => number } = {}) {
  const cache = new Map<string, { value: number | boolean; until: number }>();
  // Counts the clears, so a lookup that one overtook does not store its old answer.
  let generation = 0;

  const cached = async <T extends number | boolean>(key: string, lookup: () => Promise<T>): Promise<T> => {
    const known = cache.get(key);
    if (known && known.until > now()) return known.value as T;
    const startedIn = generation;
    const value = await lookup();
    if (startedIn !== generation) return value;
    if (cache.size >= MAX_CACHE_ENTRIES) cache.delete(cache.keys().next().value as string);
    cache.set(key, { value, until: now() + cacheMs });
    return value;
  };

  const signInEnded = async (ctx: FenceContext, webId: string, signedInAt: unknown, amr: unknown) => {
    const call = (action: string, params: Record<string, unknown>) =>
      ctx.broker.call(action, params, { meta: {}, timeout: 5000, retries: 0 });
    if (predatesFence(signedInAt, await cached(`fence\0${webId}`, () => signInFenceAt(call, webId)))) return true;
    const cid = passkeyOfAmr(amr);
    if (cid === null) return false;
    if (cid === undefined) return true;
    return !(await cached(`passkey\0${webId}\0${cid}`,
      async () => (await call('passkeys-api.isCredentialActive', { webId, cid })) === true));
  };

  return {
    name: 'OidcTokenFence',
    localAction(next: ActionHandler, action: { name: string }) {
      if (action.name === 'jwk.verifyToken') {
        return async function verifyUnfencedToken(ctx: FenceContext) {
          const payload = await next(ctx) as
            { webid?: unknown; sub?: unknown; iat?: unknown; auth_time?: unknown; amr?: unknown } | null | undefined;
          // Without the webid scope only sub names the owner.
          const owner = payload?.webid || payload?.sub;
          if (!payload || typeof owner !== 'string') return payload;
          try {
            return await signInEnded(ctx, owner, payload.auth_time ?? payload.iat, payload.amr) ? undefined : payload;
          } catch {
            return undefined;
          }
        };
      }

      // Outside account-route-guards.mts, which raises the fence for a change, so this clears after it is raised.
      if (SIGN_IN_ENDINGS.has(action.name)) {
        return async function clearCache(ctx: FenceContext) {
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
