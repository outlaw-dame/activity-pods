/**
 * A password reset or change also ends the owner's Solid-OIDC sign-ins.
 *
 * Both change the password hash, which ends every session token (middlewares/session-lifetime.mts), and sign out
 * ATProto apps; a reset also removes passkeys and app passwords. The OIDC provider keeps its own state, which none of
 * that touched: a browser session (a year), refresh tokens, and ID tokens (a year). Someone who had signed in
 * to any app with a stolen password kept that access after the owner reset or changed it.
 *
 * All of them are now compared with the fence each of the two raises (utils/credential-fence.mts):
 * - a browser session signed in at or before the fence has to log in again (the login prompt);
 * - an authorization code or refresh token from such a session no longer finds its account (invalid_grant);
 * - an ID token from such a sign-in is refused (middlewares/oidc-token-fence.mts).
 *
 * A sign-in made with a passkey also ends when that passkey is removed, as provider sessions do. Its amr
 * ("authentication methods") names the passkey by the digest a session token carries as cid; the provider keeps amr
 * in the browser session, the codes, the refresh tokens and the ID tokens that come from the sign-in.
 */
import { predatesFence, signInFenceAt } from './credential-fence.mts';
import type { TriplestoreCall } from './credential-fence.mts';

const PASSKEY_METHOD = 'passkey:';

/** When and how someone signed in, as the provider's sessions and tokens record it. */
export interface OidcSignIn { signedInAt?: unknown; amr?: unknown }

/** The amr of a sign-in completed with this session token cid; undefined for a password sign-in. */
export const amrForPasskey = (cid: unknown): string[] | undefined =>
  cid === undefined ? undefined : [`${PASSKEY_METHOD}${String(cid)}`];

/** The digest of the passkey a sign-in was made with, or null when it was made with the password. */
export function passkeyOfAmr(amr: unknown): string | null {
  const method = Array.isArray(amr) ? amr.find(item => typeof item === 'string' && item.startsWith(PASSKEY_METHOD)) : null;
  return method ? (method as string).slice(PASSKEY_METHOD.length) : null;
}

/** Whether a sign-in has ended. Errors are thrown, so what depends on it is refused. */
export async function oidcSignInEnded(call: TriplestoreCall, webId: string, { signedInAt, amr }: OidcSignIn): Promise<boolean> {
  if (predatesFence(signedInAt, await signInFenceAt(call, webId))) return true;
  const cid = passkeyOfAmr(amr);
  return cid !== null && (await call('passkeys-api.isCredentialActive', { webId, cid })) !== true;
}

interface OidcSession { accountId?: string; loginTs?: number; amr?: unknown }
interface OidcContext { oidc: { session?: OidcSession } }
type FindAccount = (ctx: unknown, sub: string, token?: { authTime?: number; amr?: unknown }) => Promise<unknown>;

type InteractionPolicy = typeof import('oidc-provider').interactionPolicy;

export function installOidcCredentialFence(
  config: Record<string, unknown>,
  { interactionPolicy, call }: { interactionPolicy: InteractionPolicy; call: TriplestoreCall }
): void {
  const { Check } = interactionPolicy;
  const policy = interactionPolicy.base();
  const login = policy.get('login');
  if (!login || typeof config.findAccount !== 'function') throw new TypeError('Invalid OIDC credential fence integration');

  login.checks.add(new Check('sign_in_ended', 'The password was changed or the passkey removed; End-User authentication is required',
    'login_required', async (ctx: OidcContext) => {
      const { accountId, loginTs, amr } = ctx.oidc.session ?? {};
      // Without an account the no_session check already asks for a login.
      if (!accountId) return Check.NO_NEED_TO_PROMPT;
      return await oidcSignInEnded(call, accountId, { signedInAt: loginTs, amr })
        ? Check.REQUEST_PROMPT : Check.NO_NEED_TO_PROMPT;
    }));
  config.interactions = { ...(config.interactions as object | undefined), policy };

  const findAccount = config.findAccount as FindAccount;
  config.findAccount = (async (ctx, sub, token) => {
    // Only the token endpoint passes a token. authTime is when its browser session signed in, and a rotated
    // refresh token keeps it, and amr.
    if (token && await oidcSignInEnded(call, sub, { signedInAt: token.authTime, amr: token.amr })) return undefined;
    return findAccount(ctx, sub, token);
  }) satisfies FindAccount;
}
