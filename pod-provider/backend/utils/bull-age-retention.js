'use strict';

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

const DEFAULT_INTERVAL_MS = 10 * 60 * 1000;
const DEFAULT_LIMIT = 1000;
const DEFAULT_MAX_BATCHES = 20;

function assertPositiveInteger(value, name) {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new TypeError(`${name} must be a positive safe integer`);
  }
}

/**
 * @param {object} options
 * @param {() => object} options.getQueue returns the Bull queue (lazy, so a
 *   service can pass `() => this.getQueue(name)`)
 * @param {number} options.completedGraceMs keep completed jobs at least this long
 * @param {number} options.failedGraceMs keep failed jobs at least this long
 * @param {number} [options.intervalMs] how often to clean
 * @param {number} [options.limit] max jobs removed per status per batch
 * @param {number} [options.maxBatches] max batches per status per pass
 * @param {() => number} [options.now] for tests
 * @param {object} [options.logger]
 * @param {Function} [options.setIntervalImpl] for tests
 * @param {Function} [options.clearIntervalImpl] for tests
 */
function startBullAgeRetention({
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
}) {
  if (typeof getQueue !== 'function') throw new TypeError('getQueue must be a function');
  assertPositiveInteger(completedGraceMs, 'completedGraceMs');
  assertPositiveInteger(failedGraceMs, 'failedGraceMs');
  assertPositiveInteger(intervalMs, 'intervalMs');
  assertPositiveInteger(limit, 'limit');
  assertPositiveInteger(maxBatches, 'maxBatches');

  async function removeFinishedBefore(queue, status, cutoff) {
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

  async function runOnce() {
    if (running || stopped) return { skipped: true };
    running = true;
    const removed = { completed: 0, failed: 0 };
    try {
      const queue = getQueue();
      for (const [status, grace] of [
        ['completed', completedGraceMs],
        ['failed', failedGraceMs]
      ]) {
        try {
          if (queue.client && typeof queue.client.zrangebyscore === 'function' && typeof queue.toKey === 'function') {
            removed[status] = await removeFinishedBefore(queue, status, now() - grace);
          } else {
            const jobs = await queue.clean(grace, status, limit);
            removed[status] = Array.isArray(jobs) ? jobs.length : 0;
          }
        } catch (error) {
          if (logger)
            logger.warn('Bull age retention pass failed', { queue: queue.name, status, error: error.message });
        }
      }
      return removed;
    } finally {
      running = false;
    }
  }

  const timer = setIntervalImpl(() => {
    runOnce().catch(error => {
      if (logger) logger.warn('Bull age retention pass failed', { error: error.message });
    });
  }, intervalMs);
  if (timer && typeof timer.unref === 'function') timer.unref();

  return {
    runOnce,
    stop() {
      stopped = true;
      clearIntervalImpl(timer);
    }
  };
}

module.exports = { startBullAgeRetention, DEFAULT_INTERVAL_MS, DEFAULT_LIMIT, DEFAULT_MAX_BATCHES };
