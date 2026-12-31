/**
 * Age-based retention for Bull 3 queues.
 *
 * Bull 3 (used through moleculer-bull 0.2) accepts only a boolean or a count for
 * removeOnComplete / removeOnFail. An { age } object is silently ignored, so
 * jobs stay in Redis forever (upstream ActivityPods a2901b70, SemApps 3ce51fba).
 *
 * Use this for queues whose finished jobs must stay for a known time, such as
 * the Delivery Plan handoff queue, whose completed jobs deduplicate reconciler
 * re-enqueues by jobId.
 *
 * Bull 3's Queue#clean scans the whole terminal set and uses job submission time.
 * Here a bounded Lua pass selects by the *finish* score and checks terminal
 * membership and absence of a lock atomically with removal. Bull 3's
 * Job#remove alone only checks the lock and may erase a retried waiting job.
 * No active/wait/delayed list scans or mutations; retain the native terminal
 * job hash/log/priority/limiter cleanup semantics. A fake without a Redis
 * client may still use Queue#clean for scheduler unit tests.
 */

export const DEFAULT_INTERVAL_MS = 10 * 60 * 1000;
export const DEFAULT_LIMIT = 1000;
export const DEFAULT_MAX_BATCHES = 20;

type FinishedStatus = 'completed' | 'failed';

interface RetentionRedisClient {
  eval(script: string, numberOfKeys: number, ...args: Array<string | number>): Promise<unknown>;
}

/** The parts of a Bull 3 queue this module uses. */
export interface RetentionQueue {
  name?: string;
  client?: Partial<RetentionRedisClient> | null;
  toKey?: (key: string) => string;
  clean(grace: number, status: FinishedStatus, limit: number): Promise<unknown>;
}

/** A live Bull 3 queue, with the exact key namespace and its Redis client. */
type RedisRetentionQueue = RetentionQueue & {
  client: RetentionRedisClient;
  toKey(key: string): string;
};

// Bull v3.29.3 moveToFinished-8.lua scores terminal jobs by finish time;
// reprocessJob-4.lua removes the terminal member atomically with requeue.
// moveStalledJobsToWait-7.lua may fail a job without recording finishedOn.
// The Lua call is bounded by LIMIT, never scans the wait/active lists, and
// does not remove anything except the selected terminal member and its own
// validated Bull hash, logs, priority and limiter references.
const REMOVE_FINISHED_BATCH = `
local call = redis.call
local function kind(key) return call('TYPE', key).ok end
local function allowed(key, expected)
  local t = kind(key)
  return t == 'none' or t == expected
end
local cutoff = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local offset = tonumber(ARGV[4])
local prefix = ARGV[1]
local status = ARGV[5]
if status ~= 'completed' and status ~= 'failed' then return redis.error_reply('invalid terminal state') end
local opposite = status == 'completed' and 'failed' or 'completed'
if KEYS[1] ~= prefix .. status or KEYS[2] ~= prefix .. opposite or KEYS[3] ~= prefix .. 'priority' or KEYS[4] ~= prefix .. 'limiter' then
  return redis.error_reply('invalid Bull terminal namespace')
end
local limiterIndex = KEYS[4] .. ':index'
if not allowed(KEYS[1], 'zset') or not allowed(KEYS[2], 'zset') or not allowed(KEYS[3], 'zset') or not allowed(limiterIndex, 'hash') then
  return redis.error_reply('unexpected Bull terminal index type')
end
local ids = call('ZRANGEBYSCORE', KEYS[1], '-inf', cutoff, 'LIMIT', offset, limit)
local removed = 0
local skipped = 0
for _, id in ipairs(ids) do
  local score = tonumber(call('ZSCORE', KEYS[1], id))
  local jobKey = prefix .. id
  local logKey = jobKey .. ':logs'
  local jobType = kind(jobKey)
  -- The selection and checks are in one atomic Redis command, so a manual
  -- retry, renewed finish score, or another cleaner cannot race deletion.
  if score and score <= cutoff and call('EXISTS', jobKey .. ':lock') == 0 and not call('ZSCORE', KEYS[2], id) then
    if jobType == 'none' then
      -- A ghost index member has no job data; preserve the previous ghost
      -- treatment and do not guess at unrelated payload/log key ownership.
      removed = removed + call('ZREM', KEYS[1], id)
    elseif jobType == 'hash' and jobKey ~= limiterIndex and allowed(logKey, 'list') then
      local fields = call('HMGET', jobKey, 'name', 'data', 'opts', 'timestamp', 'finishedOn', 'failedReason')
      local finished = tonumber(fields[5])
      local stalledFailure = status == 'failed' and not fields[5] and fields[6] == 'job stalled more than allowable limit'
      local limitedKey = call('HGET', limiterIndex, id)
      local validLimiter = not limitedKey or (
        string.sub(limitedKey, 1, string.len(KEYS[4]) + 1) == KEYS[4] .. ':' and
        string.sub(limitedKey, -8) == ':limited' and allowed(limitedKey, 'set')
      )
      if fields[1] and fields[2] and fields[3] and tonumber(fields[4]) and (finished == score or stalledFailure) and validLimiter then
        call('ZREM', KEYS[1], id)
        call('ZREM', KEYS[3], id)
        call('DEL', jobKey, logKey)
        if limitedKey then
          call('SREM', limitedKey, id)
          call('HDEL', limiterIndex, id)
        end
        removed = removed + 1
      else
        skipped = skipped + 1
      end
    else
      skipped = skipped + 1
    end
  else
    skipped = skipped + 1
  end
end
return {removed, skipped, #ids}
`;

export interface RetentionLogger {
  warn(message: string, meta?: Record<string, unknown>): void;
}

interface TimerHandle {
  unref?: () => unknown;
}

export interface BullAgeRetentionOptions {
  /** Returns the Bull queue (lazy, so a service can pass `() => this.getQueue(name)`). */
  getQueue: () => RetentionQueue;
  /** Keep completed jobs at least this long. */
  completedGraceMs: number;
  /** Keep failed jobs at least this long. */
  failedGraceMs: number;
  /** How often to clean. */
  intervalMs?: number;
  /** Max jobs removed per status per batch. */
  limit?: number;
  /** Max batches per status per pass. */
  maxBatches?: number;
  /** For tests. */
  now?: () => number;
  logger?: RetentionLogger | null;
  /** For tests. */
  setIntervalImpl?: (callback: () => void, ms: number) => unknown;
  /** For tests. */
  clearIntervalImpl?: (handle: never) => void;
}

export type RetentionPassResult = { skipped: true } | Record<FinishedStatus, number>;

export interface BullAgeRetention {
  runOnce(): Promise<RetentionPassResult>;
  stop(): void;
}

function assertPositiveInteger(value: unknown, name: string): void {
  if (!Number.isSafeInteger(value) || (value as number) <= 0) {
    throw new TypeError(`${name} must be a positive safe integer`);
  }
}

export function startBullAgeRetention({
  getQueue,
  completedGraceMs,
  failedGraceMs,
  intervalMs = DEFAULT_INTERVAL_MS,
  limit = DEFAULT_LIMIT,
  maxBatches = DEFAULT_MAX_BATCHES,
  now = Date.now,
  logger,
  setIntervalImpl = setInterval,
  clearIntervalImpl = clearInterval
}: BullAgeRetentionOptions): BullAgeRetention {
  if (typeof getQueue !== 'function') throw new TypeError('getQueue must be a function');
  assertPositiveInteger(completedGraceMs, 'completedGraceMs');
  assertPositiveInteger(failedGraceMs, 'failedGraceMs');
  assertPositiveInteger(intervalMs, 'intervalMs');
  assertPositiveInteger(limit, 'limit');
  assertPositiveInteger(maxBatches, 'maxBatches');

  async function removeFinishedBefore(queue: RedisRetentionQueue, status: FinishedStatus, cutoff: number): Promise<number> {
    let removed = 0;
    let skipped = 0;
    const prefix = queue.toKey('');
    const opposite = status === 'completed' ? 'failed' : 'completed';
    for (let batch = 0; batch < maxBatches; batch += 1) {
      const result = await queue.client.eval(
        REMOVE_FINISHED_BATCH,
        4,
        queue.toKey(status),
        queue.toKey(opposite),
        queue.toKey('priority'),
        queue.toKey('limiter'),
        prefix,
        cutoff,
        limit,
        skipped,
        status
      );
      if (!Array.isArray(result) || result.length !== 3 || result.some(value => !Number.isSafeInteger(value) || value < 0) ||
          result[0] + result[1] !== result[2] || result[2] > limit) {
        throw new Error('Unexpected Bull terminal retention result');
      }
      removed += result[0];
      // An old locked/malformed member must not starve other old jobs.
      // Only skipped members remain before the next page; concurrent cleanup
      // can defer a page to the following pass, never delete younger jobs.
      skipped += result[1];
      if (result[2] < limit) break;
    }
    if (skipped > 0 && logger) logger.warn('Bull terminal retention skipped inconsistent or locked jobs', {
      queue: queue.name, status, skipped
    });
    return removed;
  }

  let running = false;
  let stopped = false;

  async function runOnce(): Promise<RetentionPassResult> {
    if (running || stopped) return { skipped: true };
    running = true;
    const removed: Record<FinishedStatus, number> = { completed: 0, failed: 0 };
    try {
      const queue = getQueue();
      for (const [status, grace] of [
        ['completed', completedGraceMs],
        ['failed', failedGraceMs]
      ] as const) {
        try {
          if (queue.client) {
            if (typeof queue.client.eval !== 'function' || typeof queue.toKey !== 'function') {
              throw new Error('Live Bull queue requires atomic terminal retention');
            }
            removed[status] = await removeFinishedBefore(queue as RedisRetentionQueue, status, now() - grace);
          } else {
            const jobs = await queue.clean(grace, status, limit);
            removed[status] = Array.isArray(jobs) ? jobs.length : 0;
          }
        } catch (error) {
          if (logger)
            logger.warn('Bull age retention pass failed', {
              queue: queue.name,
              status,
              error: (error as Error).message
            });
        }
      }
      return removed;
    } finally {
      running = false;
    }
  }

  const timer = setIntervalImpl(() => {
    runOnce().catch((error: unknown) => {
      if (logger) logger.warn('Bull age retention pass failed', { error: (error as Error).message });
    });
  }, intervalMs) as TimerHandle | null | undefined;
  if (timer && typeof timer.unref === 'function') timer.unref();

  return {
    runOnce,
    stop() {
      stopped = true;
      clearIntervalImpl(timer as never);
    }
  };
}
