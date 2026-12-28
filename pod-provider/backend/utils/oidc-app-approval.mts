/**
 * Solid-OIDC sign-in to an app the person has not approved needs the person's own click.
 *
 * oidc-provider reuses a remembered browser session without asking (config/oidc.js grants the Solid scopes in
 * loadExistingGrant). Without this check, any site that sends the browser to the Pod's authorization endpoint got
 * a code, and from it an ID token naming the person, with nothing shown to them. Now, when the app is not a
 * registered app of that account, the login prompt is shown: the Pod's login page names the app and offers
 * "Continue as …", and only that click (or a typed sign-in) finishes it. Apps the person approved, through the
 * Pod's app registration, keep signing in silently. prompt=none from an app that is not approved gets
 * login_required, as the spec has it.
 *
 * The check fails closed: when the registration cannot be read, the person is asked.
 *
 * Renewals follow the same rule: a refresh token works only while the app is still a registered app of the
 * account, so removing an app ends its renewals even though its grant lives as long as its refresh tokens. Removing
 * an app also records when (solid-oidc.fenceAppSignIns), and a refresh token from a sign-in made before that is refused
 * for good, so registering the app again does not bring back the renewals it had before.
 */

import { createHash } from 'node:crypto';

type InteractionPolicy = typeof import('oidc-provider').interactionPolicy;
type CheckClass = InteractionPolicy['Check'];

/** Whether `appUri` is an app that `podOwner` approved (has a native app registration). */
export type AppApproved = (podOwner: string, appUri: string) => Promise<unknown>;

interface ApprovalContext {
  oidc: {
    session?: { accountId?: unknown };
    client?: { clientId?: unknown };
    // Set on resume, from the interaction this request finished: the person just signed in or clicked Continue.
    result?: { login?: unknown };
  };
}

interface LoginChecks {
  add: (check: InstanceType<CheckClass>) => void;
}

export const APP_NOT_APPROVED = 'app_not_approved';

/** The check, on its own, so it can be tested without a provider. */
export async function appNeedsApproval(ctx: ApprovalContext, isApproved: AppApproved): Promise<boolean> {
  const { session, client, result } = ctx.oidc;
  const accountId = session?.accountId;
  // Without an account the no_session check already asks for a login, which is the person's own action.
  if (typeof accountId !== 'string' || !accountId) return false;
  // This request resumes an interaction the person finished on the login page.
  if (result?.login) return false;
  const clientId = client?.clientId;
  if (typeof clientId !== 'string' || !clientId) return true;
  try {
    return (await isApproved(accountId, clientId)) !== true;
  } catch {
    return true;
  }
}

/**
 * Adds the check to the login prompt of the interaction policy already in `config.interactions.policy` (put there
 * by installOidcCredentialFence), so both checks share one policy.
 */
export function installOidcAppApproval(
  config: Record<string, unknown>,
  { Check, isApproved, fencedAt }: { Check: CheckClass; isApproved: AppApproved; fencedAt?: AppSignInFence }
): void {
  const interactions = config.interactions as
    | { policy?: { get: (name: string) => { checks: LoginChecks } | undefined } }
    | undefined;
  const login = interactions?.policy?.get('login');
  if (!login || typeof isApproved !== 'function' || typeof config.findAccount !== 'function') {
    throw new TypeError('Invalid OIDC app approval integration');
  }
  login.checks.add(
    new Check(
      APP_NOT_APPROVED,
      'The app is not approved; End-User has to choose to sign in to it',
      'login_required',
      async (ctx: ApprovalContext) =>
        (await appNeedsApproval(ctx, isApproved)) ? Check.REQUEST_PROMPT : Check.NO_NEED_TO_PROMPT
    )
  );

  // No account for a renewal of an app that is no longer approved: oidc-provider answers invalid_grant. A check that
  // can't be made throws, and oidc-provider answers with its status (503).
  const findAccount = config.findAccount as FindAccount;
  config.findAccount = (async (ctx, sub, token) => {
    if (await refreshNeedsApproval(ctx, sub, token, isApproved, fencedAt)) return undefined;
    return findAccount(ctx, sub, token);
  }) satisfies FindAccount;
}

/** When the app was last removed from the account, in milliseconds; undefined when it never was. */
export type AppSignInFence = (podOwner: string, appUri: string) => Promise<number | undefined>;

/** The Redis key (under the OIDC adapter's prefix) of an account's removal time for one app. */
export function appSignInFenceKey(podOwner: string, appUri: string): string {
  return 'app-signin-fence:' + createHash('sha256').update(podOwner).update('\0').update(appUri).digest('hex');
}

/** How long a renewal token lasts (ttl.RefreshToken in config/oidc.js); a renewal after a tenth of it replaces it. */
export const REFRESH_TOKEN_SECONDS = 14 * 86400;

/**
 * How long a removal time is kept: as long as anything issued before it could still work. That is a year for the
 * ID token of an app that can't renew (ttl.IdToken; an app that can gets an hour) and for a sign-in's grant
 * (ttl.Grant), which every renewal looks up, plus the lifetime of the last renewal token issued under that grant.
 */
export const APP_SIGNIN_FENCE_SECONDS = 31536000 + REFRESH_TOKEN_SECONDS;

/**
 * A renewal check that couldn't be made, such as the app registry or the removal times being unreachable. The token
 * endpoint answers 503 temporarily_unavailable rather than invalid_grant: apps take invalid_grant as final and drop
 * their renewal token, while this only has to be retried. Shaped as oidc-provider's own errors (status, expose).
 */
export class SignInCheckUnavailable extends Error {
  readonly status = 503;
  readonly statusCode = 503;
  readonly expose = true;
  readonly error = 'temporarily_unavailable';
  readonly error_description = 'The sign-in could not be checked just now; try again shortly';
  constructor() {
    super('temporarily_unavailable');
    this.name = 'SignInCheckUnavailable';
  }
}

interface TokenContext {
  oidc?: {
    params?: { grant_type?: unknown };
    client?: { clientId?: unknown };
    // oidc-provider loads the refresh token's grant before it looks the account up. A grant is made for each sign-in
    // (config/oidc.js loadExistingGrant), so its iat is when this chain of refresh tokens began.
    entities?: { Grant?: { iat?: unknown } };
  };
}
interface RenewedToken {
  clientId?: unknown;
}
type FindAccount = (ctx: TokenContext, sub: string, token?: RenewedToken) => Promise<unknown>;

/**
 * Whether something issued at `issuedAt` (seconds: a grant's or an ID token's iat) dates from before the app was last
 * removed from the account (`removedAt`, milliseconds). Never removed: no. An unknown time: yes.
 */
export function predatesRemoval(issuedAt: unknown, removedAt: number | undefined): boolean {
  if (removedAt === undefined) return false;
  return !(typeof issuedAt === 'number' && Number.isFinite(issuedAt) && issuedAt * 1000 > removedAt);
}

/**
 * Whether the token endpoint refuses this request. A renewal needs the app still approved; a renewal or a code
 * exchange of a sign-in made before the app was last removed is refused, so a code or a refresh token from then
 * works no more once the app is registered again. When that can't be checked, a renewal throws
 * SignInCheckUnavailable, which refuses it as one to retry. A code exchange is refused outright: oidc-provider has
 * already used the code up, so a retry could not succeed.
 */
export async function refreshNeedsApproval(
  ctx: TokenContext,
  sub: unknown,
  token: RenewedToken | undefined,
  isApproved: AppApproved,
  fencedAt?: AppSignInFence
): Promise<boolean> {
  const grantType = ctx?.oidc?.params?.grant_type;
  const renewal = grantType === 'refresh_token';
  if (!renewal && grantType !== 'authorization_code') return false;
  const clientId = token?.clientId ?? ctx.oidc?.client?.clientId;
  if (typeof sub !== 'string' || !sub || typeof clientId !== 'string' || !clientId) return renewal;
  try {
    // A code exchange comes before the app registers, the first time; only a renewal needs the registration.
    if (renewal && (await isApproved(sub, clientId)) !== true) return true;
    if (!fencedAt) return false;
    // Dated by the sign-in's grant, not the token's authTime: a remembered browser session keeps the time of the
    // person's first sign-in, long before the removal.
    return predatesRemoval(ctx.oidc?.entities?.Grant?.iat, await fencedAt(sub, clientId));
  } catch {
    if (renewal) throw new SignInCheckUnavailable();
    return true;
  }
}

/** The host the code goes to, for the login page to name; undefined when the redirect is not an http(s) URL. */
export function redirectHost(redirectUri: unknown): string | undefined {
  if (typeof redirectUri !== 'string' || redirectUri.length > 2048) return undefined;
  try {
    const url = new URL(redirectUri);
    if (!['http:', 'https:'].includes(url.protocol) || !url.host) return undefined;
    return url.host;
  } catch {
    return undefined;
  }
}
