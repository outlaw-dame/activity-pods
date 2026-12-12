/**
 * Single-use passkey challenges.
 *
 * A passkey ceremony is safe only if each challenge is accepted once (WebAuthn Level 3, section 13.4.3).
 * The passkey API used to carry the challenge in a signed ticket and nothing else, so the same signed
 * assertion and ticket could be replayed until the ticket expired, and synced passkeys (which keep their
 * signature counter at 0) gave no second line of defence.
 *
 * Each challenge is now remembered in Valkey under a hash of itself, bound to the ceremony kind and the
 * account it was issued for, and taken back atomically by the first verify that presents it. A second
 * verify finds nothing. When Valkey cannot be reached, passkey sign-in stops (fails closed) while
 * password sign-in keeps working.
 */
import { createHash } from 'node:crypto';
import moleculer from 'moleculer';

const { Errors: { MoleculerError } } = moleculer;

export const CHALLENGE_KEY_PREFIX = 'apods:passkey-challenge:';

export interface ChallengeRedis {
  eval: (script: string, numKeys: number, ...args: (string | number)[]) => Promise<unknown>;
}

/** KEYS[1] challenge key; ARGV[1] binding, ARGV[2] ttl seconds. 1 when stored, 0 when the key already existed. */
const REMEMBER_SCRIPT = `
if redis.call('SET', KEYS[1], ARGV[1], 'NX', 'EX', tonumber(ARGV[2])) then return 1 end
return 0
`;

/** KEYS[1] challenge key; ARGV[1] binding. Deletes the key whatever it holds; 1 only when it held the binding. */
const CONSUME_SCRIPT = `
local stored = redis.call('GET', KEYS[1])
if not stored then return 0 end
redis.call('DEL', KEYS[1])
if stored == ARGV[1] then return 1 end
return 0
`;

export function challengeKey(challenge: string): string {
  return `${CHALLENGE_KEY_PREFIX}${createHash('sha256').update(challenge).digest('hex')}`;
}

/** What a challenge is bound to: the ceremony and, for a registration, the account. */
export function challengeBinding(kind: string, webId?: string | null): string {
  return `${kind}\0${webId || ''}`;
}

function unavailable(): never {
  throw new MoleculerError('Passkeys are unavailable right now; try again shortly or use your password',
    503, 'PASSKEYS_UNAVAILABLE', { retryable: true });
}

export async function rememberChallenge(
  redis: () => Promise<ChallengeRedis>,
  challenge: string,
  binding: string,
  ttlSeconds: number
): Promise<void> {
  let stored: unknown;
  try {
    stored = await (await redis()).eval(REMEMBER_SCRIPT, 1, challengeKey(challenge), binding, ttlSeconds);
  } catch {
    unavailable();
  }
  // A collision of two random 32-byte challenges is not expected; refuse rather than share one.
  if (Number(stored) !== 1) unavailable();
}

/** Takes the challenge back. Throws unless it was issued for this binding and has not been used or expired. */
export async function consumeChallenge(
  redis: () => Promise<ChallengeRedis>,
  challenge: string,
  binding: string
): Promise<void> {
  let consumed: unknown;
  try {
    consumed = await (await redis()).eval(CONSUME_SCRIPT, 1, challengeKey(challenge), binding);
  } catch {
    unavailable();
  }
  if (Number(consumed) !== 1) {
    throw new MoleculerError('This passkey request has expired or was already used; try again',
      400, 'PASSKEY_TICKET_EXPIRED', { retryable: false });
  }
}
