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
 * - an ID token issued at or before the fence is refused (middlewares/oidc-token-fence.mts).
 */
import { predatesFence } from './credential-fence.mts';

export type FenceAt = (webId: string) => Promise<number>;

interface OidcSession { accountId?: string; loginTs?: number }
interface OidcContext { oidc: { session?: OidcSession } }
type FindAccount = (ctx: unknown, sub: string, token?: { authTime?: number }) => Promise<unknown>;

type InteractionPolicy = typeof import('oidc-provider').interactionPolicy;

export function installOidcCredentialFence(
  config: Record<string, unknown>,
  { interactionPolicy, fenceAt }: { interactionPolicy: InteractionPolicy; fenceAt: FenceAt }
): void {
  const { Check } = interactionPolicy;
  const policy = interactionPolicy.base();
  const login = policy.get('login');
  if (!login || typeof config.findAccount !== 'function') throw new TypeError('Invalid OIDC credential fence integration');

  login.checks.add(new Check('credentials_reset', 'The password was changed; End-User authentication is required',
    'login_required', async (ctx: OidcContext) => {
      const { accountId, loginTs } = ctx.oidc.session ?? {};
      // Without an account the no_session check already asks for a login.
      if (!accountId) return Check.NO_NEED_TO_PROMPT;
      return predatesFence(loginTs, await fenceAt(accountId)) ? Check.REQUEST_PROMPT : Check.NO_NEED_TO_PROMPT;
    }));
  config.interactions = { ...(config.interactions as object | undefined), policy };

  const findAccount = config.findAccount as FindAccount;
  config.findAccount = (async (ctx, sub, token) => {
    // Only the token endpoint passes a token. authTime is when its browser session signed in, and a rotated
    // refresh token keeps it.
    if (token && predatesFence(token.authTime, await fenceAt(sub))) return undefined;
    return findAccount(ctx, sub, token);
  }) satisfies FindAccount;
}
