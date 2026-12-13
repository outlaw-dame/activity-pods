/**
 * Sign-in sessions that end. Found in the Dec 12 account sweep:
 *
 * SemApps auth.jwt signs a session token as { webId, iat } with no exp, and verifies nothing but the
 * signature. A token therefore stayed valid forever, and changing or resetting a password did not end
 * the sessions that were already open, so a stolen token kept working after the owner reacted.
 *
 * Every session token minted for an account now carries:
 * - exp: AUTH_SESSION_TTL_SECONDS after it was issued (default 30 days; 5 minutes to 365 days), which
 *   jsonwebtoken checks on every verify.
 * - sv: a fingerprint of the account's stored password hash. When the password changes or is reset the
 *   fingerprint changes, and every token minted before that stops verifying. The fingerprint is derived
 *   from data the account already keeps, so nothing new is stored and an account that moves to another
 *   provider carries its state with it.
 *
 * A signed token without exp or sv (issued before this change) no longer verifies; the person signs in
 * again. Fingerprints are cached per WebID for a few seconds so a session check does not add a query to
 * every request; a password change on this instance clears the cache at once, and other instances see it
 * within that time.
 */
import crypto from 'node:crypto';
import moleculer from 'moleculer';

const { Errors: { MoleculerError } } = moleculer;

export const DEFAULT_SESSION_TTL_SECONDS = 30 * 24 * 60 * 60;
const MIN_SESSION_TTL_SECONDS = 5 * 60;
const MAX_SESSION_TTL_SECONDS = 365 * 24 * 60 * 60;
const DEFAULT_CACHE_MS = 15_000;
const MAX_CACHE_ENTRIES = 10_000;
const FINGERPRINT_PATTERN = /^[A-Za-z0-9_-]{22}$/;

/** Actions after which an account's password hash may have changed. */
const CREDENTIAL_CHANGES = new Set([
  'auth.account.updateAccountSettings',
  'auth.account.setNewPassword',
  'auth.account.update',
  'auth.account.remove'
]);

interface Account { webId?: unknown; hashedPassword?: unknown }
interface SessionContext {
  params?: { payload?: unknown; token?: unknown } | null;
  broker: { call(action: string, params: Record<string, unknown>, opts: object): Promise<unknown> };
}
type ActionHandler = (ctx: SessionContext) => unknown;
interface Logger { warn?: (message: string) => void }

/** The configured session length in seconds, or the default when unset or out of range. */
export function sessionTtlSeconds(raw: unknown = process.env.AUTH_SESSION_TTL_SECONDS, logger?: Logger): number {
  if (raw === undefined || raw === '') return DEFAULT_SESSION_TTL_SECONDS;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < MIN_SESSION_TTL_SECONDS || value > MAX_SESSION_TTL_SECONDS) {
    logger?.warn?.('[SessionLifetime] AUTH_SESSION_TTL_SECONDS out of range; using 30 days');
    return DEFAULT_SESSION_TTL_SECONDS;
  }
  return value;
}

/** A 128-bit fingerprint of the account's current password hash, bound to its WebID. */
export function sessionFingerprint(account: Account): string {
  const hash = typeof account.hashedPassword === 'string' ? account.hashedPassword : '';
  return crypto
    .createHash('sha256')
    .update(`apods-session-v1\0${String(account.webId)}\0${hash}`)
    .digest('base64url')
    .slice(0, 22);
}

function plainObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function sameFingerprint(first: string, second: string): boolean {
  return FINGERPRINT_PATTERN.test(first) && FINGERPRINT_PATTERN.test(second) &&
    crypto.timingSafeEqual(Buffer.from(first), Buffer.from(second));
}

export function SessionLifetimeMiddleware({
  ttlSeconds,
  cacheMs = DEFAULT_CACHE_MS,
  now = () => Date.now(),
  logger
}: { ttlSeconds?: number; cacheMs?: number; now?: () => number; logger?: Logger } = {}) {
  const ttl = ttlSeconds ?? sessionTtlSeconds(undefined, logger);
  const cache = new Map<string, { fingerprint: string | null; until: number }>();

  /** The account's current fingerprint, or null when it has no account. Throws when the lookup fails. */
  const currentFingerprint = async (ctx: SessionContext, webId: string, fresh: boolean) => {
    const cached = cache.get(webId);
    if (!fresh && cached && cached.until > now()) return cached.fingerprint;
    const account = await ctx.broker.call('auth.account.findByWebId', { webId },
      { meta: {}, timeout: 5000, retries: 0 }) as Account | null | undefined;
    const fingerprint = account && account.webId === webId ? sessionFingerprint(account) : null;
    if (cache.size >= MAX_CACHE_ENTRIES) cache.delete(cache.keys().next().value as string);
    cache.set(webId, { fingerprint, until: now() + cacheMs });
    return fingerprint;
  };

  return {
    name: 'SessionLifetime',
    localAction(next: ActionHandler, action: { name: string }) {
      if (action.name === 'auth.jwt.generateServerSignedToken') {
        return async function mintSession(ctx: SessionContext) {
          const payload = ctx.params?.payload;
          if (!plainObject(payload) || typeof payload.webId !== 'string' || !payload.webId) return next(ctx);
          let fingerprint: string | null;
          try {
            // Always fresh: a token must never carry a fingerprint from before a password change.
            fingerprint = await currentFingerprint(ctx, payload.webId, true);
          } catch {
            throw new MoleculerError('Session could not be issued', 503, 'SESSION_UNAVAILABLE', { retryable: true });
          }
          if (!fingerprint) throw new MoleculerError('Session could not be issued', 401, 'SESSION_ACCOUNT_MISSING');
          const issued = Math.floor(now() / 1000);
          ctx.params = {
            ...ctx.params,
            payload: {
              ...payload,
              exp: Number.isSafeInteger(payload.exp) ? payload.exp : issued + ttl,
              sv: fingerprint
            }
          };
          return next(ctx);
        };
      }

      if (action.name === 'auth.jwt.verifyServerSignedToken') {
        return async function verifySession(ctx: SessionContext) {
          const payload = await next(ctx);
          if (!plainObject(payload)) return payload;
          if (typeof payload.webId !== 'string' || !payload.webId ||
              !Number.isSafeInteger(payload.exp) || typeof payload.sv !== 'string') return false;
          try {
            const fingerprint = await currentFingerprint(ctx, payload.webId, false);
            return fingerprint && sameFingerprint(payload.sv, fingerprint) ? payload : false;
          } catch {
            return false;
          }
        };
      }

      if (CREDENTIAL_CHANGES.has(action.name)) {
        return async function changeCredentials(ctx: SessionContext) {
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
