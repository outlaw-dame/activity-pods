'use strict';

/**
 * Durable retries for media pipeline ingests the pod could not hand over.
 *
 * Before this, an upload whose ingest call failed (pipeline down or
 * restarting, network trouble) was logged and forgotten: the file stayed
 * unprocessed (no re-encode, no metadata stripping, no CDN copy, no
 * blurhash) until someone uploaded it again. Now the request body waits in
 * a Redis sorted set (score = when to try next) and is tried again with
 * exponential backoff, from any pod cell: a cell claims an entry by removing
 * it, so two cells never send the same one at once.
 *
 * A request the pipeline refuses for good (4xx other than 429) is dropped:
 * sending it again would not change the answer.
 */

const RETRY_KEY = 'apods:media-pipeline:ingest-retry';
const DEFAULTS = Object.freeze({
  baseDelayMs: 30_000,
  maxDelayMs: 60 * 60 * 1000,
  // ~30 s, 1, 2, 4 ... min, then hourly: about two days of attempts.
  maxAttempts: 60,
  batchSize: 50,
  maxQueued: 100_000
});

const retryDelayMs = (attempt, { baseDelayMs, maxDelayMs }) =>
  Math.min(maxDelayMs, baseDelayMs * 2 ** Math.max(0, attempt - 1));

class MediaIngestRetryQueue {
  /**
   * @param {{ zadd: Function, zrangebyscore: Function, zrem: Function, zcard: Function }} redis an ioredis-like client
   */
  constructor(redis, options = {}) {
    this.redis = redis;
    this.options = { ...DEFAULTS, ...options };
    this.now = options.now || Date.now;
  }

  /** Queues a request body for another try. Returns false when the queue is full. */
  async defer(body, attempt = 1) {
    if (attempt > this.options.maxAttempts) return false;
    if ((await this.redis.zcard(RETRY_KEY)) >= this.options.maxQueued) return false;
    const member = JSON.stringify({ body, attempt });
    await this.redis.zadd(RETRY_KEY, this.now() + retryDelayMs(attempt, this.options), member);
    return true;
  }

  /**
   * Sends the entries that are due. `send(body)` resolves on success and
   * throws on failure, with `error.retryable === false` for a refusal.
   * Returns counts for logging.
   */
  async runDue(send) {
    const due = await this.redis.zrangebyscore(RETRY_KEY, '-inf', this.now(), 'LIMIT', 0, this.options.batchSize);
    const result = { sent: 0, deferred: 0, dropped: 0 };
    for (const member of due) {
      // Claim: only the cell whose removal succeeds sends it.
      if ((await this.redis.zrem(RETRY_KEY, member)) !== 1) continue;
      let entry;
      try {
        entry = JSON.parse(member);
      } catch {
        result.dropped += 1;
        continue;
      }
      try {
        await send(entry.body);
        result.sent += 1;
      } catch (error) {
        if (error?.retryable === false || !(await this.defer(entry.body, entry.attempt + 1))) result.dropped += 1;
        else result.deferred += 1;
      }
    }
    return result;
  }
}

module.exports = { MediaIngestRetryQueue, RETRY_KEY, retryDelayMs };
