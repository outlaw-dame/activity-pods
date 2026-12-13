/**
 * Password check behind POST /api/internal/auth/verify (the sidecar's ATProto
 * session login), shared by the signing and auth-internal services.
 *
 * - An unknown account and a wrong password get the same answer (401
 *   invalid_credentials), after the same minimum delay, so the endpoint does
 *   not tell which accounts exist.
 * - Failures are counted per account (by SHA-256 of the id) in a bounded
 *   in-memory map; an account with too many failures in the window gets 429
 *   until the window ends. The map never holds more than maxTrackedAccounts
 *   entries: when full, the oldest account that is not blocked is dropped,
 *   and when every entry is blocked, every account is refused until the first
 *   block ends (so flooding the map cannot lift a real account's block).
 *
 * - An attempt counts as a failure from the moment it starts (and is cleared
 *   on success), so parallel requests cannot all pass the limit check before
 *   any failure is recorded.
 * - Every failure is held to at least the time a real password check has
 *   recently taken (a decaying maximum), not only the fixed minimum, so an
 *   unknown account, which runs no hash compare, answers no faster than a
 *   wrong password for a real one.
 *
 * Ported from auth-password-internal of PR #107. Tuning:
 * ATPROTO_PASSWORD_VERIFY_MAX_FAILURES (10), ATPROTO_PASSWORD_VERIFY_WINDOW_MS
 * (5 minutes), ATPROTO_PASSWORD_VERIFY_MIN_FAILURE_LATENCY_MS (120).
 */
import crypto from 'crypto';
import moleculer from 'moleculer';
import { APP_PASSWORD_PATTERN, appPasswordCredential } from '../utils/app-passwords.mts';

const { MoleculerError } = moleculer.Errors;

const MAX_PASSWORD_BYTES = 4096;
const MAX_ACCOUNT_ID_BYTES = 2048;
const DEFAULT_MAX_TRACKED_ACCOUNTS = 10000;

interface FailureBucket {
  failures: number;
  windowStartedAt: number;
  lastFailureAt: number;
}

export interface PasswordVerifyLimiterOptions {
  maxFailures?: number;
  windowMs?: number;
  minFailureLatencyMs?: number;
  maxTrackedAccounts?: number;
  now?: () => number;
}

/** The parts of a Moleculer Context the check uses. */
export interface PasswordVerifyContext {
  params: { canonicalAccountId: string; password: string };
  meta: { $statusCode?: number };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}

/**
 * credential names what signed in, for the sidecar to keep with the session so it can be signed out later:
 * "password", or "app:<id>" for an app password (utils/app-passwords.mts), which gets the restricted scope.
 */
export type PasswordVerifyResult =
  | { ok: true; scope: 'full'; credential: 'password' }
  | { ok: true; scope: 'app_password_restricted'; credential: string }
  | { ok: false; reason: 'invalid_credentials' | 'rate_limited' };

function positiveNumber(value: unknown, fallback: number): number {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
}

export class PasswordVerifyLimiter {
  maxFailures: number;
  windowMs: number;
  minFailureLatencyMs: number;
  maxTrackedAccounts: number;
  now: () => number;
  buckets: Map<string, FailureBucket>;
  overflowBlockedUntil: number;
  recentCheckMs: number;

  constructor(options: PasswordVerifyLimiterOptions = {}, env: NodeJS.ProcessEnv = process.env) {
    this.maxFailures = options.maxFailures ?? positiveNumber(env.ATPROTO_PASSWORD_VERIFY_MAX_FAILURES, 10);
    this.windowMs = options.windowMs ?? positiveNumber(env.ATPROTO_PASSWORD_VERIFY_WINDOW_MS, 5 * 60 * 1000);
    this.minFailureLatencyMs =
      options.minFailureLatencyMs ?? positiveNumber(env.ATPROTO_PASSWORD_VERIFY_MIN_FAILURE_LATENCY_MS, 120);
    this.maxTrackedAccounts = options.maxTrackedAccounts ?? DEFAULT_MAX_TRACKED_ACCOUNTS;
    this.now = options.now ?? (() => Date.now());
    this.buckets = new Map();
    this.overflowBlockedUntil = 0;
    this.recentCheckMs = 0;
  }

  /** Remember how long a real password check took; slowly forgets old maxima. */
  observeCheckDuration(durationMs: number): void {
    this.recentCheckMs = Math.max(durationMs, this.recentCheckMs * 0.95);
  }

  static keyFor(canonicalAccountId: string): string {
    return crypto.createHash('sha256').update(canonicalAccountId, 'utf8').digest('hex');
  }

  prune(now: number): void {
    for (const [key, bucket] of this.buckets) {
      if (now - bucket.windowStartedAt >= this.windowMs) this.buckets.delete(key);
    }
    if (this.overflowBlockedUntil && now >= this.overflowBlockedUntil) this.overflowBlockedUntil = 0;
  }

  isLimited(key: string): boolean {
    const now = this.now();
    this.prune(now);
    if (this.overflowBlockedUntil && now < this.overflowBlockedUntil) return true;
    const bucket = this.buckets.get(key);
    return Boolean(bucket && bucket.failures >= this.maxFailures);
  }

  recordFailure(key: string): void {
    const now = this.now();
    this.prune(now);
    let bucket = this.buckets.get(key);
    if (!bucket && this.buckets.size >= this.maxTrackedAccounts) {
      let evictable: string | null = null;
      let evictableLastFailureAt = Infinity;
      let earliestBlockEnd = Infinity;
      for (const [candidateKey, candidate] of this.buckets) {
        if (candidate.failures >= this.maxFailures) {
          earliestBlockEnd = Math.min(earliestBlockEnd, candidate.windowStartedAt + this.windowMs);
        } else if (candidate.lastFailureAt < evictableLastFailureAt) {
          evictable = candidateKey;
          evictableLastFailureAt = candidate.lastFailureAt;
        }
      }
      if (evictable === null) {
        this.overflowBlockedUntil = Number.isFinite(earliestBlockEnd)
          ? Math.max(this.overflowBlockedUntil, earliestBlockEnd)
          : now + this.windowMs;
        return;
      }
      this.buckets.delete(evictable);
    }
    bucket = bucket ?? { failures: 0, windowStartedAt: now, lastFailureAt: now };
    bucket.failures += 1;
    bucket.lastFailureAt = now;
    this.buckets.set(key, bucket);
  }

  clear(key: string): void {
    this.buckets.delete(key);
  }

  async padFailureLatency(startedAt: number): Promise<void> {
    const floor = Math.max(this.minFailureLatencyMs, this.recentCheckMs);
    const remaining = floor + crypto.randomInt(0, 31) - (Date.now() - startedAt);
    if (floor > 0 && remaining > 0) {
      await new Promise(resolve => {
        setTimeout(resolve, remaining);
      });
    }
  }
}

/** Check a password for an account. The caller has already checked the bearer token. */
export async function verifyInternalPassword(
  ctx: PasswordVerifyContext,
  limiter: PasswordVerifyLimiter
): Promise<PasswordVerifyResult> {
  const canonicalAccountId = String(ctx.params.canonicalAccountId);
  const password = String(ctx.params.password);
  if (
    Buffer.byteLength(canonicalAccountId, 'utf8') > MAX_ACCOUNT_ID_BYTES ||
    Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES
  ) {
    throw new MoleculerError('Authentication input exceeds allowed size', 400, 'INVALID_INPUT');
  }

  const key = PasswordVerifyLimiter.keyFor(canonicalAccountId);
  if (limiter.isLimited(key)) {
    ctx.meta.$statusCode = 429;
    return { ok: false, reason: 'rate_limited' };
  }

  // Count the attempt before any await; success clears it.
  limiter.recordFailure(key);
  const startedAt = Date.now();
  const account = await ctx.call<{ webId?: string; username?: string; deletedAt?: unknown } | null | undefined>(
    'auth.account.findByWebId',
    { webId: canonicalAccountId }
  );
  if (account?.webId === canonicalAccountId && account.username && !account.deletedAt) {
    // Only a password shaped like an app password is looked up; a lookup failure is thrown, never read as "no".
    const appPassword = APP_PASSWORD_PATTERN.test(password)
      ? await ctx.call<{ id: string } | null>('app-passwords-api.matchForWebId', { webId: canonicalAccountId, password })
      : null;
    if (appPassword) {
      limiter.observeCheckDuration(Date.now() - startedAt);
      limiter.clear(key);
      return { ok: true, scope: 'app_password_restricted', credential: appPasswordCredential(appPassword.id) };
    }
    try {
      await ctx.call('auth.account.verify', { username: account.username, password });
      limiter.observeCheckDuration(Date.now() - startedAt);
      limiter.clear(key);
      return { ok: true, scope: 'full', credential: 'password' };
    } catch {
      // A wrong password gets the same answer as an unknown account.
      limiter.observeCheckDuration(Date.now() - startedAt);
    }
  }

  await limiter.padFailureLatency(startedAt);
  ctx.meta.$statusCode = 401;
  return { ok: false, reason: 'invalid_credentials' };
}
