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
 * Bull 3's own Queue#clean is not used on a real queue: its Lua script reads the
 * whole completed/failed set on every call and blocks Redis for as long as the
 * set is large. Bull keeps those sets as sorted sets scored by the time each job
 * finished, so each pass instead reads at most `limit` ids that finished before
 * the grace period (ZRANGEBYSCORE ... LIMIT) and removes them with Job#remove,
 * repeating until nothing older is left or `maxBatches` is reached. Jobs are kept
 * at least `grace` after they finished. A queue without a Redis client (tests,
 * fakes) falls back to Queue#clean.
 */

export const DEFAULT_INTERVAL_MS = 10 * 60 * 1000;
export const DEFAULT_LIMIT = 1000;
export const DEFAULT_MAX_BATCHES = 20;

type FinishedStatus = 'completed' | 'failed';

interface RetentionRedisClient {
  zrangebyscore(key: string, min: string, max: number, limitWord: 'LIMIT', offset: number, count: number): Promise<unknown>;
  zrem(key: string, member: unknown): Promise<unknown>;
}

/** The parts of a Bull 3 queue this module uses. */
export interface RetentionQueue {
  name?: string;
  client?: Partial<RetentionRedisClient> | null;
  toKey?: (status: FinishedStatus) => string;
  getJob(id: unknown): Promise<{ remove(): Promise<unknown> } | null | undefined>;
  clean(grace: number, status: FinishedStatus, limit: number): Promise<unknown>;
}

/** A queue with its Redis client, which is cleaned without Queue#clean. */
type RedisRetentionQueue = RetentionQueue & {
  client: RetentionRedisClient;
  toKey(status: FinishedStatus): string;
};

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
    for (let batch = 0; batch < maxBatches; batch += 1) {
      const ids = await queue.client.zrangebyscore(queue.toKey(status), '-inf', cutoff, 'LIMIT', 0, limit);
      if (!Array.isArray(ids) || ids.length === 0) break;
      for (const id of ids) {
        const job = await queue.getJob(id);
        if (job) await job.remove();
        else await queue.client.zrem(queue.toKey(status), id);
        removed += 1;
      }
      if (ids.length < limit) break;
    }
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
          if (queue.client && typeof queue.client.zrangebyscore === 'function' && typeof queue.toKey === 'function') {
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
