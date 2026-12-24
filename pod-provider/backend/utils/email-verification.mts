/**
 * Email verification by a six-digit code, for the address on a Pod account.
 *
 * The account's email lives here, on the Pod provider, so its proof does too: an app (Memory, any other
 * ActivityPods app) asks the provider to send a code and to check it, and never keeps its own copy of
 * whether the address is real. The account stays portable: the record that says which address was proven
 * moves with the account, not with an app.
 *
 * - A code is 6 digits from crypto.randomInt. Redis keeps only sha256(webId, email, code), so a dump of
 *   Redis does not reveal codes, and a code is bound to the address it was sent to: if the account's email
 *   changes, an old code no longer matches.
 * - A code lapses after CODE_TTL_SECONDS and allows ATTEMPT_LIMIT tries; the next wrong try deletes it.
 * - One account gets at most SEND_LIMIT codes per SEND_WINDOW_SECONDS, and the provider sends at most
 *   dailyLimit verification mails a day in all (APODS_EMAIL_VERIFICATION_DAILY_LIMIT), so a burst of
 *   sign-ups cannot use up a small mail quota that password resets share.
 * - The proof is the address itself (emailVerified), not a flag, so a later change of email makes the
 *   account unverified without any extra step. The provider keeps it beside the account, in its settings
 *   dataset, because the generic account update is closed in production (middlewares/account-enrollment.mts).
 * - A right code is spent only once the proof is saved, so a failed save can be retried with the same code.
 * - Reserved test addresses (utils/mail-recipient.mts) get no mail.
 */
import { createHash, randomInt } from 'node:crypto';
import moleculer from 'moleculer';
import { isUndeliverableEmail } from './mail-recipient.mts';
import { normalizeEmail } from './password-reset.mts';

const { Errors: { MoleculerError } } = moleculer;

export const CODE_TTL_SECONDS = 15 * 60;
export const ATTEMPT_LIMIT = 5;
export const SEND_LIMIT = 3;
export const SEND_WINDOW_SECONDS = 60 * 60;
export const DEFAULT_DAILY_LIMIT = 50;
const DAY_SECONDS = 24 * 60 * 60;
const KEY_PREFIX = 'apods:email-verification:';
const CODE_PATTERN = /^\d{6}$/;

export interface VerificationRedis {
  eval: (script: string, numKeys: number, ...args: (string | number)[]) => Promise<unknown>;
}

export interface VerificationAccount {
  '@id'?: unknown;
  webId?: unknown;
  email?: unknown;
  emailVerified?: unknown;
  emailVerifiedAt?: unknown;
}

/**
 * KEYS[1] per-account send counter, KEYS[2] daily counter, KEYS[3] code, KEYS[4] attempts.
 * ARGV[1] window, ARGV[2] send limit, ARGV[3] day, ARGV[4] daily limit, ARGV[5] code hash, ARGV[6] code ttl.
 * 1 sent, 0 account limit reached, -1 daily limit reached. A refused send counts nothing.
 */
const SEND_SCRIPT = `
local sent = tonumber(redis.call('GET', KEYS[1]) or '0')
if sent >= tonumber(ARGV[2]) then return 0 end
local today = tonumber(redis.call('GET', KEYS[2]) or '0')
if today >= tonumber(ARGV[4]) then return -1 end
if redis.call('INCR', KEYS[1]) == 1 then redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1])) end
if redis.call('INCR', KEYS[2]) == 1 then redis.call('EXPIRE', KEYS[2], tonumber(ARGV[3])) end
redis.call('SET', KEYS[3], ARGV[5], 'EX', tonumber(ARGV[6]))
redis.call('DEL', KEYS[4])
return 1
`;

/**
 * KEYS[1] code, KEYS[2] attempts. ARGV[1] code ttl, ARGV[2] attempt limit, ARGV[3] given hash.
 * 1 matched (tries reset; the caller forgets the code once the proof is saved), 0 wrong, -1 no code,
 * -2 too many tries (code deleted).
 */
const CHECK_SCRIPT = `
local stored = redis.call('GET', KEYS[1])
if not stored then return -1 end
local tries = redis.call('INCR', KEYS[2])
if tries == 1 then redis.call('EXPIRE', KEYS[2], tonumber(ARGV[1])) end
if tries > tonumber(ARGV[2]) then
  redis.call('DEL', KEYS[1], KEYS[2])
  return -2
end
if stored == ARGV[3] then
  redis.call('DEL', KEYS[2])
  return 1
end
return 0
`;

/** KEYS[1] code. Used when the mail could not be sent, so no code waits that nobody received, and to spend
 * a right code once its proof is saved. */
const FORGET_SCRIPT = `
redis.call('DEL', KEYS[1])
return 1
`;

const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');
const accountKey = (webId: string) => sha256(webId);
const keys = (webId: string) => ({
  sent: `${KEY_PREFIX}sent:${accountKey(webId)}`,
  code: `${KEY_PREFIX}code:${accountKey(webId)}`,
  attempts: `${KEY_PREFIX}attempts:${accountKey(webId)}`
});
const dailyKey = (now: Date) => `${KEY_PREFIX}daily:${now.toISOString().slice(0, 10)}`;
export const codeHash = (webId: string, email: string, code: string) => sha256(`${webId}\n${email}\n${code}`);

export function parseDailyLimit(value: unknown): number {
  if (value === undefined || value === null || value === '') return DEFAULT_DAILY_LIMIT;
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : DEFAULT_DAILY_LIMIT;
}

/** Whether the account's current address is the one it proved. */
export function verificationStatus(account: VerificationAccount | null | undefined) {
  const email = normalizeEmail(account?.email);
  const proven = normalizeEmail(account?.emailVerified);
  const verified = Boolean(email && proven && email === proven);
  return {
    email: email ? maskEmail(email) : null,
    verified,
    verifiedAt: verified && typeof account?.emailVerifiedAt === 'string' ? account.emailVerifiedAt : null
  };
}

/** a***@example.org: enough for the person to recognise the address, without echoing it whole. */
export function maskEmail(email: string): string {
  const at = email.lastIndexOf('@');
  if (at < 1) return '***';
  return `${email[0]}***${email.slice(at)}`;
}

function accountEmail(account: VerificationAccount | null | undefined): string {
  const email = normalizeEmail(account?.email);
  if (!email) {
    throw new MoleculerError('This account has no email address to verify', 409, 'EMAIL_VERIFICATION_NO_EMAIL', { retryable: false });
  }
  return email;
}

export interface SendCodeDeps {
  redis: () => VerificationRedis | Promise<VerificationRedis>;
  findAccount: (webId: string) => Promise<VerificationAccount | null | undefined>;
  sendEmail: (to: string, code: string) => Promise<unknown>;
  dailyLimit: number;
  now?: () => Date;
  makeCode?: () => string;
  logger?: { warn: (message: string) => void };
}

/** Sends a new code to the account's address. A new code replaces any earlier one. */
export async function sendVerificationCode(webId: string, deps: SendCodeDeps) {
  const account = await deps.findAccount(webId);
  if (!account) throw new MoleculerError('Account not found', 404, 'ACCOUNT_NOT_FOUND', { retryable: false });
  const status = verificationStatus(account);
  if (status.verified) return { sent: false, ...status };

  const email = accountEmail(account);
  if (isUndeliverableEmail(email)) {
    throw new MoleculerError('This address cannot receive mail', 422, 'EMAIL_UNDELIVERABLE', { retryable: false });
  }

  const code = (deps.makeCode ?? (() => String(randomInt(0, 1_000_000)).padStart(6, '0')))();
  const k = keys(webId);
  const now = (deps.now ?? (() => new Date()))();
  const redis = await deps.redis();
  const admitted = Number(await redis.eval(SEND_SCRIPT, 4, k.sent, dailyKey(now), k.code, k.attempts,
    SEND_WINDOW_SECONDS, SEND_LIMIT, DAY_SECONDS, deps.dailyLimit, codeHash(webId, email, code), CODE_TTL_SECONDS));
  if (admitted === 0) {
    throw new MoleculerError('Too many codes were sent to this account; try again later', 429,
      'EMAIL_VERIFICATION_RATE_LIMITED', { retryable: true, retryAfterSec: SEND_WINDOW_SECONDS });
  }
  if (admitted !== 1) {
    deps.logger?.warn('[EmailVerification] Daily verification mail limit reached');
    throw new MoleculerError('Verification mail is paused for today; try again tomorrow', 503,
      'EMAIL_VERIFICATION_PAUSED', { retryable: true });
  }

  try {
    await deps.sendEmail(email, code);
  } catch (_error) {
    await redis.eval(FORGET_SCRIPT, 1, k.code).catch(() => undefined);
    deps.logger?.warn('[EmailVerification] The verification mail could not be sent');
    throw new MoleculerError('The code could not be sent; try again in a few minutes', 502,
      'EMAIL_VERIFICATION_SEND_FAILED', { retryable: true });
  }
  return { sent: true, ...status, expiresInSec: CODE_TTL_SECONDS };
}

export interface ConfirmCodeDeps {
  redis: () => VerificationRedis | Promise<VerificationRedis>;
  findAccount: (webId: string) => Promise<VerificationAccount | null | undefined>;
  markVerified: (account: VerificationAccount, email: string, at: string) => Promise<unknown>;
  now?: () => Date;
}

/** Checks a code. On a match the provider records the address as proven, then spends the code. */
export async function confirmVerificationCode(webId: string, code: unknown, deps: ConfirmCodeDeps) {
  const given = typeof code === 'string' ? code.trim() : '';
  if (!CODE_PATTERN.test(given)) {
    throw new MoleculerError('Enter the 6-digit code from the email', 400, 'EMAIL_VERIFICATION_CODE_INVALID', { retryable: false });
  }
  const account = await deps.findAccount(webId);
  if (!account) throw new MoleculerError('Account not found', 404, 'ACCOUNT_NOT_FOUND', { retryable: false });
  if (verificationStatus(account).verified) return verificationStatus(account);

  const email = accountEmail(account);
  const k = keys(webId);
  const redis = await deps.redis();
  const result = Number(await redis.eval(CHECK_SCRIPT, 2, k.code, k.attempts,
    CODE_TTL_SECONDS, ATTEMPT_LIMIT, codeHash(webId, email, given)));
  if (result === -1 || result === -2) {
    throw new MoleculerError('This code has expired; ask for a new one', 410, 'EMAIL_VERIFICATION_CODE_EXPIRED', { retryable: false });
  }
  if (result !== 1) {
    throw new MoleculerError('That code is not right', 400, 'EMAIL_VERIFICATION_CODE_WRONG', { retryable: true });
  }

  const at = (deps.now ?? (() => new Date()))().toISOString();
  // If saving fails the code stays, so the person can try the same code again.
  await deps.markVerified(account, email, at);
  await redis.eval(FORGET_SCRIPT, 1, k.code).catch(() => undefined);
  return verificationStatus({ ...account, emailVerified: email, emailVerifiedAt: at });
}
