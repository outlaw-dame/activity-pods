/**
 * Guards for the account routes SemApps provides (services/auth.local and auth.account), found in the
 * Dec 12 sweep after the password-reset bypass (utils/password-reset.mts):
 *
 * - POST /auth/login had no attempt limit, so a password could be guessed without end. Each login is now
 *   counted against the identifier (username or email) in the shared rate limiter (bucket login_identifier,
 *   10 per 15 minutes). Like the limiter, this fails open when Redis is down.
 * - GET /auth/logout?redirectUrl=… redirected anywhere, which makes our domain a link for phishing. Only our
 *   own frontend and backend origins are kept; any other target falls back to the log-in form.
 * - POST /auth/account set any new password, even one character long, and took the email address as sent:
 *   not checked, not lowercased (so a second account could hold the same address in other letters), and
 *   when it was left out SemApps compared `undefined` with the stored address. The new password now needs
 *   the same 8 to 1024 characters as everywhere else, the email is checked and lowercased, and a missing
 *   email keeps the current one.
 * - Email lookups compared letters exactly while SemApps stores addresses in lowercase, so "Alice@…"
 *   found nothing. Every action that takes an email address now gets it trimmed and lowercased.
 * - A failed login answered faster for an unknown username or email than for a wrong password, because
 *   SemApps only runs bcrypt when the account exists, so the timing told which accounts exist. A failed
 *   check now always costs one existence lookup and one bcrypt comparison, whichever way it failed.
 */
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { raiseSignInFence } from '../utils/credential-fence.mts';
import { podsOfSignIn } from '../utils/login-of-identity.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';

const { Errors: { MoleculerError } } = moleculer;

// The bcrypt SemApps itself hashes with, so a decoy comparison costs exactly what a real one does.
const localRequire = createRequire(import.meta.url);
const bcrypt = createRequire(localRequire.resolve('@semapps/auth'))('bcrypt') as {
  hash(data: string, rounds: number): Promise<string>;
  compare(data: string, hash: string): Promise<boolean>;
};
/** SemApps account.hashPassword uses 10 rounds. */
const SEMAPPS_BCRYPT_ROUNDS = 10;

export const PASSWORD_MIN_LENGTH = 8;
export const PASSWORD_MAX_LENGTH = 1024;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const EMAIL_MAX_LENGTH = 320;

/** The actions that take a person-typed email address in params.email. */
const EMAIL_ACTIONS = new Set([
  'auth.account.findByEmail',
  'auth.account.emailExists',
  'auth.resetPassword',
  'auth.setNewPassword'
]);

interface GuardContext {
  params?: Record<string, unknown> | null;
  meta?: { webId?: unknown } | null;
  call(action: string, params: Record<string, unknown>, opts?: object): Promise<unknown>;
}
type ActionHandler = (ctx: GuardContext) => unknown;
interface Logger { warn?: (message: string, meta?: Record<string, unknown>) => void }

export function normalizeEmailParam(value: unknown): unknown {
  return typeof value === 'string' ? value.trim().toLowerCase() : value;
}

/** True when the target is on one of our own origins (scheme, host and port), so a redirect stays with us. */
export function isOwnRedirect(target: unknown, allowedOrigins: string[]): boolean {
  if (typeof target !== 'string' || !target) return false;
  let url: URL;
  try {
    url = new URL(target);
  } catch {
    return false;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return false;
  return allowedOrigins.includes(url.origin);
}

function originsOf(urls: unknown[]): string[] {
  const out: string[] = [];
  for (const value of urls) {
    if (typeof value !== 'string' || !value) continue;
    try {
      out.push(new URL(value).origin);
    } catch {
      // A malformed setting adds nothing.
    }
  }
  return out;
}

function badRequest(message: string, type: string): never {
  throw new MoleculerError(message, 400, type, { retryable: false });
}

/**
 * After a failed auth.account.verify: when no account matched, SemApps skipped bcrypt, so run one decoy
 * comparison. A wrong password already paid for bcrypt. Both failures also pay one existence lookup here,
 * so they take the same time either way.
 */
async function equalizeFailedLogin(ctx: GuardContext, decoyHash: Promise<string>): Promise<void> {
  const username = typeof ctx.params?.username === 'string' ? ctx.params.username : '';
  const password = typeof ctx.params?.password === 'string' ? ctx.params.password : '';
  let exists: unknown = false;
  try {
    exists = username.includes('@')
      ? await ctx.call('auth.account.emailExists', { email: username })
      : await ctx.call('auth.account.usernameExists', { username });
  } catch {
    exists = false;
  }
  if (exists === true) return;
  try {
    await bcrypt.compare(password.slice(0, PASSWORD_MAX_LENGTH), await decoyHash);
  } catch {
    // A decoy that cannot run changes nothing about the answer.
  }
}

/** Whether this is the account's current password. A lookup failure is thrown. */
async function currentPasswordMatches(ctx: GuardContext, webId: string, password: unknown): Promise<boolean> {
  const account = await ctx.call('auth.account.findByWebId', { webId }) as { username?: unknown } | null;
  if (typeof account?.username !== 'string' || typeof password !== 'string') return false;
  try {
    const verified = await ctx.call('auth.account.verify', { username: account.username, password }) as { webId?: unknown } | null;
    return verified?.webId === webId;
  } catch (error) {
    if ((error as { message?: unknown })?.message === 'account.not-found') return false;
    throw error;
  }
}

/** SemApps answers a settings change with the whole stored account, its password hash and reset token included. */
function withoutSecrets(account: unknown): unknown {
  if (!account || typeof account !== 'object') return account;
  const visible = { ...account } as Record<string, unknown>;
  delete visible.hashedPassword;
  delete visible.resetPasswordToken;
  return visible;
}

export function AccountRouteGuardsMiddleware({
  ownUrls = [process.env.SEMAPPS_FRONTEND_URL, process.env.SEMAPPS_HOME_URL],
  logger: givenLogger = null as Logger | null
}: { ownUrls?: unknown[]; logger?: Logger | null } = {}) {
  const allowedOrigins = originsOf(ownUrls);
  let logger = givenLogger;
  let decoyHash: Promise<string> | null = null;
  const decoy = () => {
    decoyHash ??= bcrypt.hash(crypto.randomBytes(24).toString('base64url'), SEMAPPS_BCRYPT_ROUNDS);
    return decoyHash;
  };
  return {
    name: 'AccountRouteGuards',
    created(broker: { logger?: Logger }) {
      logger ??= broker.logger ?? null;
    },
    localAction(next: ActionHandler, action: { name: string }) {
      if (EMAIL_ACTIONS.has(action.name)) {
        return function lowercaseEmail(ctx: GuardContext) {
          if (ctx.params && typeof ctx.params.email === 'string') {
            ctx.params = { ...ctx.params, email: normalizeEmailParam(ctx.params.email) };
          }
          return next(ctx);
        };
      }

      if (action.name === 'auth.account.verify') {
        decoy().catch(() => { decoyHash = null; });
        return async function evenTimingVerify(ctx: GuardContext) {
          try {
            return await next(ctx);
          } catch (error) {
            if ((error as { message?: unknown })?.message === 'account.not-found') {
              await equalizeFailedLogin(ctx, decoy());
            }
            throw error;
          }
        };
      }

      if (action.name === 'auth.login') {
        return async function limitedLogin(ctx: GuardContext) {
          const identifier = typeof ctx.params?.username === 'string' ? ctx.params.username.trim().toLowerCase() : '';
          if (identifier) await enforceUserRateLimit(ctx, 'login_identifier', identifier, logger);
          return next(ctx);
        };
      }

      if (action.name === 'auth.logout') {
        return function ownRedirectOnly(ctx: GuardContext) {
          if (ctx.params && 'redirectUrl' in ctx.params && !isOwnRedirect(ctx.params.redirectUrl, allowedOrigins)) {
            const rest = { ...ctx.params };
            delete rest.redirectUrl;
            ctx.params = rest;
          }
          return next(ctx);
        };
      }

      if (action.name === 'auth.account.updateAccountSettings') {
        return async function checkedSettings(ctx: GuardContext) {
          const params = { ...(ctx.params || {}) };
          const { newPassword } = params;
          if (newPassword !== undefined && newPassword !== null && newPassword !== '') {
            if (typeof newPassword !== 'string' || newPassword.length < PASSWORD_MIN_LENGTH || newPassword.length > PASSWORD_MAX_LENGTH) {
              badRequest(
                `The password must have ${PASSWORD_MIN_LENGTH} to ${PASSWORD_MAX_LENGTH} characters`,
                'ACCOUNT_SETTINGS_WEAK_PASSWORD'
              );
            }
          } else {
            delete params.newPassword;
          }
          if (params.email === undefined || params.email === null || params.email === '') {
            // Keep the current address: SemApps would otherwise compare `undefined` with it.
            const account = await ctx.call('auth.account.findByWebId', { webId: ctx.meta?.webId }) as { email?: unknown } | null;
            params.email = account?.email;
          } else {
            const email = normalizeEmailParam(params.email);
            if (typeof email !== 'string' || email.length > EMAIL_MAX_LENGTH || !EMAIL_PATTERN.test(email)) {
              badRequest('Enter a valid email address', 'ACCOUNT_SETTINGS_INVALID_EMAIL');
            }
            params.email = email;
          }
          ctx.params = params;
          const webId = typeof ctx.meta?.webId === 'string' ? ctx.meta.webId : '';
          // Of the other Pods this sign-in opens too (services/login-identities.service.mts).
          const endOidcSignIns = async () => {
            for (const pod of await podsOfSignIn(ctx, webId)) {
              await raiseSignInFence((action, input) => ctx.call(action, input), pod, Date.now());
            }
          };
          // A new password signs out Solid-OIDC apps. They are signed out before the change, so when that fails
          // the password stays and the owner is told, but only once the current password is proven right.
          if (params.newPassword && webId && await currentPasswordMatches(ctx, webId, params.currentPassword)) {
            try {
              await endOidcSignIns();
            } catch (error) {
              logger?.warn?.(`[AccountRouteGuards] could not sign out OIDC apps for a password change: ${(error as Error)?.message}`);
              throw new MoleculerError('The password could not be changed right now; try again in a few minutes',
                503, 'ACCOUNT_SETTINGS_UNAVAILABLE', { retryable: true });
            }
          }
          const result = withoutSecrets(await next(ctx));
          // Again now that the old password is dead, for a sign-in made with it in between, and ATProto apps too
          // (their sessions live in the sidecar). The change has already happened, so a failure is logged
          // rather than undoing it.
          if (params.newPassword && webId) {
            try {
              await endOidcSignIns();
            } catch (error) {
              logger?.warn?.(`[AccountRouteGuards] could not sign out OIDC apps after a password change: ${(error as Error)?.message}`);
            }
            try {
              for (const pod of await podsOfSignIn(ctx, webId)) {
                await ctx.call('app-passwords-api.revokeAtprotoSessions', { webId: pod });
              }
            } catch (error) {
              logger?.warn?.(`[AccountRouteGuards] could not sign out ATProto apps after a password change: ${(error as Error)?.message}`);
            }
          }
          return result;
        };
      }

      return next;
    }
  };
}
