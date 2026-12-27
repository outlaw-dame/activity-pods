/**
 * Password reset by email, hardened around the SemApps auth actions.
 *
 * SemApps' own handlers had three holes:
 * - setNewPassword compared the stored token with the one sent using `!==`. An account that never asked
 *   for a reset has no stored token, so a request that left the token out matched (undefined === undefined)
 *   and set a new password for any email address.
 * - A reset link never expired, and could be used more than once until the password changed.
 * - resetPassword answered "email.not.exists" for an unknown address, so anyone could test which
 *   addresses have accounts, and it would send any number of emails.
 *
 * Here a reset needs a 64-hex token that matches the stored one (compared in constant time) and a
 * single-use marker in Redis that lapses after RESET_TTL_SECONDS. A request always gets the same answer,
 * and one account gets at most REQUEST_LIMIT emails per RESET_TTL_SECONDS. The marker also names the email
 * address and password hash the link was issued for, so changing either voids a link still in a mailbox.
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import moleculer from 'moleculer';
import { isUndeliverableEmail } from './mail-recipient.mts';

const { Errors: { MoleculerError } } = moleculer;

export const RESET_TTL_SECONDS = 60 * 60;
export const REQUEST_LIMIT = 3;
export const PASSWORD_MAX_LENGTH = 1024;
const KEY_PREFIX = 'apods:password-reset:';
const TOKEN_PATTERN = /^[0-9a-f]{64}$/;
const EMAIL_MAX_LENGTH = 320;

export interface ResetRedis {
  eval: (script: string, numKeys: number, ...args: (string | number)[]) => Promise<unknown>;
}

export interface ResetAccount {
  username?: unknown;
  webId?: unknown;
  resetPasswordToken?: unknown;
  email?: unknown;
  hashedPassword?: unknown;
}

/** KEYS[1] rate counter; ARGV[1] ttl, ARGV[2] limit. 1 when allowed. */
const COUNT_REQUEST_SCRIPT = `
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1])) end
if count > tonumber(ARGV[2]) then return 0 end
return 1
`;

/** KEYS[1] token marker; ARGV[1] what resetMarker returns, ARGV[2] ttl. */
const REMEMBER_TOKEN_SCRIPT = `
redis.call('SET', KEYS[1], ARGV[1], 'EX', tonumber(ARGV[2]))
return 1
`;

/** KEYS[1] token marker. Returns what it was issued for and deletes it, so a link works once. */
const CONSUME_TOKEN_SCRIPT = `
local marker = redis.call('GET', KEYS[1])
if marker then redis.call('DEL', KEYS[1]) end
return marker
`;

const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');
const rateKey = (webId: string) => `${KEY_PREFIX}rate:${sha256(webId)}`;
const tokenKey = (token: string) => `${KEY_PREFIX}token:${sha256(token)}`;

/** What a link is issued for: the account, with a digest of the email address and password hash it has now. */
export const resetMarker = ({ webId, email, hashedPassword }: ResetAccount) =>
  `${sha256(JSON.stringify([email ?? null, hashedPassword ?? null]))} ${String(webId)}`;

function invalidLink(): never {
  throw new MoleculerError('This reset link is invalid or has expired', 400, 'PASSWORD_RESET_INVALID', { retryable: false });
}

export function normalizeEmail(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  // SemApps stores email addresses in lowercase.
  const email = value.trim().toLowerCase();
  if (!email || email.length > EMAIL_MAX_LENGTH || !email.includes('@') || /\s/.test(email)) return null;
  return email;
}

function sameToken(stored: unknown, given: string): boolean {
  if (typeof stored !== 'string' || !TOKEN_PATTERN.test(stored)) return false;
  return timingSafeEqual(Buffer.from(stored, 'utf8'), Buffer.from(given, 'utf8'));
}

export interface RequestResetDeps {
  redis: () => Promise<ResetRedis>;
  findAccount: (email: string) => Promise<ResetAccount | null | undefined>;
  issueToken: (webId: string) => Promise<unknown>;
  sendEmail: (account: ResetAccount, token: string) => Promise<unknown>;
  logger?: { info?: (message: string) => void; warn?: (message: string) => void };
}

/**
 * Sends a reset link when the address has an account. Resolves the same way whether or not it does,
 * and whatever fails, so the answer never tells an unknown address from a known one.
 */
export async function requestPasswordReset(emailInput: unknown, deps: RequestResetDeps): Promise<{ ok: true }> {
  const email = normalizeEmail(emailInput);
  // A reserved test address can never receive the link; the answer stays the same.
  if (!email || isUndeliverableEmail(email)) return { ok: true };
  try {
    const account = await deps.findAccount(email);
    const webId = account?.webId;
    if (!account || typeof webId !== 'string' || !webId) return { ok: true };
    const redis = await deps.redis();
    const allowed = Number(await redis.eval(COUNT_REQUEST_SCRIPT, 1, rateKey(webId), RESET_TTL_SECONDS, REQUEST_LIMIT));
    if (allowed !== 1) {
      deps.logger?.info?.('[password-reset] request limit reached for an account');
      return { ok: true };
    }
    const token = await deps.issueToken(webId);
    if (typeof token !== 'string' || !TOKEN_PATTERN.test(token)) throw new Error('reset token has an unexpected form');
    await redis.eval(REMEMBER_TOKEN_SCRIPT, 1, tokenKey(token), resetMarker(account), RESET_TTL_SECONDS);
    await deps.sendEmail(account, token);
  } catch (error) {
    // The kind of failure only: never the address, the account or the token.
    const code = (error as { type?: string; code?: string; name?: string } | null);
    deps.logger?.warn?.(`[password-reset] request not completed: ${code?.type || code?.code || code?.name || 'error'}`);
  }
  return { ok: true };
}

export interface CompleteResetDeps {
  redis: () => Promise<ResetRedis>;
  findAccount: (email: string) => Promise<ResetAccount | null | undefined>;
  setNewPassword: (params: { webId: string; token: string; password: string }) => Promise<unknown>;
  minPasswordLength: number;
}

/** Sets the new password when the email, the link's token and its unexpired, unused Redis marker all agree. */
export async function completePasswordReset(
  params: { email?: unknown; token?: unknown; password?: unknown },
  deps: CompleteResetDeps
): Promise<{ ok: true }> {
  const email = normalizeEmail(params?.email);
  const token = typeof params?.token === 'string' ? params.token.trim().toLowerCase() : '';
  const password = params?.password;
  if (typeof password !== 'string' || password.length < deps.minPasswordLength || password.length > PASSWORD_MAX_LENGTH) {
    throw new MoleculerError(
      `The password must have ${deps.minPasswordLength} to ${PASSWORD_MAX_LENGTH} characters`,
      400, 'PASSWORD_RESET_WEAK_PASSWORD', { retryable: false, minLength: deps.minPasswordLength }
    );
  }
  if (!email || !TOKEN_PATTERN.test(token)) invalidLink();

  const account = await deps.findAccount(email);
  const webId = account?.webId;
  if (!account || typeof webId !== 'string' || !webId) invalidLink();
  if (!sameToken(account.resetPasswordToken, token)) invalidLink();

  let issuedFor: unknown;
  try {
    issuedFor = await (await deps.redis()).eval(CONSUME_TOKEN_SCRIPT, 1, tokenKey(token));
  } catch {
    throw new MoleculerError('Password reset is unavailable right now', 503, 'PASSWORD_RESET_UNAVAILABLE', { retryable: true });
  }
  if (issuedFor !== resetMarker(account)) invalidLink();

  await deps.setNewPassword({ webId, token: account.resetPasswordToken as string, password });
  return { ok: true };
}
