'use strict';

/**
 * Durable retries for media pipeline ingests the pod could not hand over.
 *
 * Before this, an upload whose ingest call failed (pipeline down or
 * restarting, network trouble) was logged and forgotten: the file stayed
 * unprocessed (no re-encode, no metadata stripping, no CDN copy, no
 * blurhash) until someone uploaded it again. Now the request body waits in
 * a Redis sorted set (score = when to try next) and is tried again with
 * exponential backoff, from any pod cell. A cell claims a due entry by
 * moving its score a lease ahead (atomically, so two cells never send the
 * same one at once) and removes it only once the pipeline took it or refused
 * it for good. If the cell dies or Redis fails mid-retry, the entry is still
 * there and becomes due again when the lease runs out.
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
  maxQueued: 100_000,
  // How long a claimed entry is held by the cell sending it.
  leaseMs: 5 * 60 * 1000
});

// Claims a member if it is still due: moves its score to the lease end.
const CLAIM_LUA = `
local score = redis.call('ZSCORE', KEYS[1], ARGV[1])
if score and tonumber(score) <= tonumber(ARGV[2]) then
  redis.call('ZADD', KEYS[1], ARGV[3], ARGV[1])
  return 1
end
return 0
`;

const retryDelayMs = (attempt, { baseDelayMs, maxDelayMs }) =>
  Math.min(maxDelayMs, baseDelayMs * 2 ** Math.max(0, attempt - 1));

class MediaIngestRetryQueue {
  /**
   * @param {{ zadd: Function, zrangebyscore: Function, zrem: Function, zcard: Function, eval: Function }} redis an ioredis-like client
   */
  constructor(redis, options = {}) {
    this.redis = redis;
    this.options = { ...DEFAULTS, ...options };
    this.now = options.now || Date.now;
  }

  /** Queues a new request body for another try. Returns false when the queue is full. */
  async defer(body, attempt = 1) {
    if ((await this.redis.zcard(RETRY_KEY)) >= this.options.maxQueued) return false;
    return this.schedule(body, attempt);
  }

  /**
   * Schedules the next attempt of an entry already in the queue. It takes no
   * new slot (the old entry is removed right after), so a full queue never
   * drops an upload that still has attempts left.
   */
  async schedule(body, attempt) {
    if (attempt > this.options.maxAttempts) return false;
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
      const now = this.now();
      // Claim: only the cell that moves the score sends it; the entry stays.
      const claimed = await this.redis.eval(CLAIM_LUA, 1, RETRY_KEY, member, String(now), String(now + this.options.leaseMs));
      if (Number(claimed) !== 1) continue;
      let entry;
      try {
        entry = JSON.parse(member);
      } catch {
        await this.redis.zrem(RETRY_KEY, member);
        result.dropped += 1;
        continue;
      }
      try {
        await send(entry.body);
        await this.redis.zrem(RETRY_KEY, member);
        result.sent += 1;
      } catch (error) {
        // Queue the next attempt before removing this one: a failure in
        // between leaves a duplicate (the pipeline dedupes by content), never
        // a lost upload. If Redis is down here, the leased entry comes back.
        const terminal = error?.retryable === false || !(await this.schedule(entry.body, entry.attempt + 1));
        await this.redis.zrem(RETRY_KEY, member);
        if (terminal) result.dropped += 1;
        else result.deferred += 1;
      }
    }
    return result;
  }
}

module.exports = { MediaIngestRetryQueue, RETRY_KEY, retryDelayMs };
