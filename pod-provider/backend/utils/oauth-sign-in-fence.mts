/**
 * ATProto OAuth sign-ins end at the owner's password reset or change, as Solid-OIDC ones do
 * (utils/oidc-credential-fence.mts). The reset already says it signs out every ATProto app (services/core/auth.mts);
 * the OAuth issuer did not check the fence, so an app signed in with a stolen password kept renewing.
 *
 * A sign-in starts at the owner's approval: an authorization code's creation, kept through every renewal of the
 * refresh family it starts. An access token is judged by when it was issued. For that check, which runs on every app
 * request, the fence is cached per WebID for a few seconds, as middlewares/oidc-token-fence.mts does; an access token
 * from before a reset then stops within those seconds and never comes back. Exchanges read it fresh.
 */
import moleculer from 'moleculer';
import { predatesFence, signInFenceAt } from './credential-fence.mts';
import type { TriplestoreCall } from './credential-fence.mts';

const { MoleculerError } = moleculer.Errors;

const CACHE_MS = 15_000;
const MAX_ENTRIES = 10_000;
const cache = new Map<string, { fenceAt: number; until: number }>();

/** When the account's sign-ins were last fenced, in ms (0 if never). A failed read is thrown: the caller refuses. */
export async function cachedSignInFenceAt(call: TriplestoreCall, webId: string, now = Date.now()): Promise<number> {
  const known = cache.get(webId);
  if (known && known.until > now) return known.fenceAt;
  const fenceAt = await signInFenceAt(call, webId);
  if (cache.size >= MAX_ENTRIES) cache.delete(cache.keys().next().value as string);
  cache.set(webId, { fenceAt, until: now + CACHE_MS });
  return fenceAt;
}

/** Forgets the cached fences (tests, and a reset on this instance that wants the next check to read again). */
export function clearSignInFenceCache(): void {
  cache.clear();
}

/**
 * Whether a sign-in started at signedInAtSeconds is at or before the fence (or its time is unknown).
 * `fresh` reads the fence without the cache. Code exchanges and renewals use it: a token they issue gets a new
 * issue time, so a stale cached answer there would outlive the reset for that token's whole lifetime.
 */
export async function oauthSignInEnded(
  call: TriplestoreCall,
  webId: string,
  signedInAtSeconds: unknown,
  { fresh = false }: { fresh?: boolean } = {}
): Promise<boolean> {
  if (typeof webId !== 'string' || webId.length === 0) return true;
  const fenceAt = fresh ? await signInFenceAt(call, webId) : await cachedSignInFenceAt(call, webId);
  return predatesFence(signedInAtSeconds, fenceAt);
}

/** Refuses the exchange of a sign-in that the owner's password reset or change ended. */
export async function requireOAuthSignInAfterFence(
  call: TriplestoreCall,
  webId: string,
  signedInAtSeconds: unknown
): Promise<void> {
  if (await oauthSignInEnded(call, webId, signedInAtSeconds, { fresh: true })) {
    throw new MoleculerError('The account signed every app out after this sign-in', 400, 'INVALID_GRANT');
  }
}
