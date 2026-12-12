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
 */
import moleculer from 'moleculer';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';

const { Errors: { MoleculerError } } = moleculer;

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

export function AccountRouteGuardsMiddleware({
  ownUrls = [process.env.SEMAPPS_FRONTEND_URL, process.env.SEMAPPS_HOME_URL],
  logger = null as Logger | null
}: { ownUrls?: unknown[]; logger?: Logger | null } = {}) {
  const allowedOrigins = originsOf(ownUrls);
  return {
    name: 'AccountRouteGuards',
    localAction(next: ActionHandler, action: { name: string }) {
      if (EMAIL_ACTIONS.has(action.name)) {
        return function lowercaseEmail(ctx: GuardContext) {
          if (ctx.params && typeof ctx.params.email === 'string') {
            ctx.params = { ...ctx.params, email: normalizeEmailParam(ctx.params.email) };
          }
          return next(ctx);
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
          return next(ctx);
        };
      }

      return next;
    }
  };
}
