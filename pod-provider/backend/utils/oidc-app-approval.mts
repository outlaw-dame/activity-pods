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
 */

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
  { Check, isApproved }: { Check: CheckClass; isApproved: AppApproved }
): void {
  const interactions = config.interactions as
    | { policy?: { get: (name: string) => { checks: LoginChecks } | undefined } }
    | undefined;
  const login = interactions?.policy?.get('login');
  if (!login || typeof isApproved !== 'function') throw new TypeError('Invalid OIDC app approval integration');
  login.checks.add(
    new Check(
      APP_NOT_APPROVED,
      'The app is not approved; End-User has to choose to sign in to it',
      'login_required',
      async (ctx: ApprovalContext) =>
        (await appNeedsApproval(ctx, isApproved)) ? Check.REQUEST_PROMPT : Check.NO_NEED_TO_PROMPT
    )
  );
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
