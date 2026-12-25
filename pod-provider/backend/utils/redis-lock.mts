/**
 * A short lock held in the provider's Valkey/Redis, so that work on one thing (a starter pack, say) runs one at a
 * time across every cell of the provider (config/moleculer-fabric.js runs several), not only within one process.
 *
 *   acquire  SET key token NX PX ttl: taken only when nobody holds it; retried (with jitter) until `waitMs`.
 *   renew    while the task runs, the lease is extended every ttl/3, only while the key still holds our token.
 *   release  deleted only while it still holds our token (compare-and-delete, in Lua), so a lock that expired and
 *            was taken by someone else is never released by us.
 *
 * A holder that dies leaves the key to expire after `ttlMs`. When Redis cannot be reached the lock is not taken
 * (RedisLockUnavailableError): the caller decides whether to refuse the work (fail closed) or not.
 */
import { createHash, randomBytes } from 'node:crypto';

/** The Redis calls the lock makes (ioredis, or a test double). */
export interface LockRedis {
  eval: (script: string, numKeys: number, ...args: (string | number)[]) => Promise<unknown>;
}

/** KEYS[1] lock key; ARGV[1] token, ARGV[2] ttl in ms. 1 when taken. */
export const ACQUIRE_SCRIPT = `
if redis.call('SET', KEYS[1], ARGV[1], 'NX', 'PX', tonumber(ARGV[2])) then return 1 end
return 0
`;
/** KEYS[1] lock key; ARGV[1] token. 1 when it was ours and is now released. */
export const RELEASE_SCRIPT = `
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0
`;
/** KEYS[1] lock key; ARGV[1] token, ARGV[2] ttl in ms. 1 when it was ours and is extended. */
export const RENEW_SCRIPT = `
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[2])) end
return 0
`;

export class RedisLockBusyError extends Error {
  constructor(name: string) {
    super(`${name} is being changed, try again in a moment`);
  }
}
export class RedisLockUnavailableError extends Error {
  constructor(cause: unknown) {
    super(`lock store unavailable: ${(cause as Error)?.message || cause}`);
  }
}

export interface RedisLockOptions {
  /** How long the lock is held without renewal (a holder that dies frees it after this). */
  ttlMs?: number;
  /** How long to wait for a busy lock before giving up. */
  waitMs?: number;
  /** The key prefix (one per kind of thing locked). */
  prefix?: string;
}

const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

/** The Redis key of a lock: the name is hashed (it may be a URI). */
export function lockKey(prefix: string, name: string): string {
  return `${prefix}${createHash('sha256').update(name).digest('hex')}`;
}

/** Runs `task` while holding the lock `name`. */
export async function withRedisLock<T>(
  redis: () => Promise<LockRedis>,
  name: string,
  task: () => Promise<T>,
  { ttlMs = 30_000, waitMs = 10_000, prefix = 'apods:lock:' }: RedisLockOptions = {}
): Promise<T> {
  const key = lockKey(prefix, name);
  const token = randomBytes(16).toString('hex');
  let client!: LockRedis;
  const deadline = Date.now() + waitMs;
  let attempt = 0;
  for (;;) {
    let taken: unknown;
    try {
      client = await redis();
      taken = await client.eval(ACQUIRE_SCRIPT, 1, key, token, ttlMs);
    } catch (error) {
      throw new RedisLockUnavailableError(error);
    }
    if (Number(taken) === 1) break;
    if (Date.now() >= deadline) throw new RedisLockBusyError(name);
    attempt += 1;
    // 25 ms, doubling up to 400 ms, with full jitter.
    await sleep(Math.random() * Math.min(400, 25 * 2 ** Math.min(attempt, 4)));
  }

  const renewal = setInterval(
    () => {
      client.eval(RENEW_SCRIPT, 1, key, token, ttlMs).catch(() => undefined);
    },
    Math.max(1000, Math.floor(ttlMs / 3))
  );
  renewal.unref?.();
  try {
    return await task();
  } finally {
    clearInterval(renewal);
    // If this fails the lock expires by itself after ttlMs.
    await client.eval(RELEASE_SCRIPT, 1, key, token).catch(() => undefined);
  }
}
