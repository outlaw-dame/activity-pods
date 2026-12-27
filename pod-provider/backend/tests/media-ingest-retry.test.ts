/**
 * An upload whose ingest call failed is tried again later instead of being
 * forgotten, by one pod cell at a time, and refusals are not retried.
 */
const { MediaIngestRetryQueue, RETRY_KEY, retryDelayMs } = require('../utils/media-ingest-retry.mts');

const fakeRedis = () => {
  const set = new Map<string, number>(); // member -> score
  return {
    set,
    async zadd(key: string, score: number, member: string) {
      expect(key).toBe(RETRY_KEY);
      set.set(member, score);
      return 1;
    },
    async zrangebyscore(
      key: string,
      min: string | number,
      max: number,
      _limit: 'LIMIT',
      offset: number,
      count: number
    ) {
      return [...set.entries()]
        .filter(([, score]) => score <= max)
        .sort((a, b) => a[1] - b[1])
        .slice(offset, offset + count)
        .map(([member]) => member);
    },
    async zrem(key: string, member: string) {
      return set.delete(member) ? 1 : 0;
    },
    async zcard() {
      return set.size;
    },
    // The claim script: take the member if still due, moving it a lease ahead.
    async eval(_script: string, _keys: number, key: string, member: string, now: string, leaseUntil: string) {
      expect(key).toBe(RETRY_KEY);
      if (!set.has(member) || set.get(member)! > Number(now)) return 0;
      set.set(member, Number(leaseUntil));
      return 1;
    }
  };
};

describe('media ingest retry queue', () => {
  test('a failed ingest is retried after a backoff until it goes through', async () => {
    let now = 1_000_000;
    const redis = fakeRedis();
    const queue = new MediaIngestRetryQueue(redis, { now: () => now });
    expect(await queue.defer('{"sourceUrl":"a"}')).toBe(true);

    const sent: unknown[] = [];
    expect(await queue.runDue(async (body: unknown) => sent.push(body))).toEqual({ sent: 0, deferred: 0, dropped: 0 });

    now += retryDelayMs(1, { baseDelayMs: 30_000, maxDelayMs: 3_600_000 });
    const down = async () => {
      throw Object.assign(new Error('503'), { retryable: true });
    };
    expect(await queue.runDue(down)).toEqual({ sent: 0, deferred: 1, dropped: 0 });
    const [member, score] = [...redis.set.entries()][0]!;
    expect(JSON.parse(member).attempt).toBe(2);
    expect(score).toBe(now + 60_000);

    now = score;
    expect(await queue.runDue(async (body: unknown) => sent.push(body))).toEqual({ sent: 1, deferred: 0, dropped: 0 });
    expect(sent).toEqual(['{"sourceUrl":"a"}']);
    expect(redis.set.size).toBe(0);
  });

  test('a refusal is dropped, and so is an entry past its last attempt', async () => {
    let now = 0;
    const redis = fakeRedis();
    const queue = new MediaIngestRetryQueue(redis, { now: () => now, maxAttempts: 2 });
    await queue.defer('refused');
    await queue.defer('flaky', 2);
    now = 10 * 3_600_000;
    const result = await queue.runDue(async (body: unknown) => {
      throw Object.assign(new Error('no'), { retryable: body === 'refused' ? false : true });
    });
    expect(result).toEqual({ sent: 0, deferred: 0, dropped: 2 });
    expect(redis.set.size).toBe(0);
  });

  test('two cells never send the same entry', async () => {
    const redis = fakeRedis();
    const queue = new MediaIngestRetryQueue(redis, { now: () => 0, baseDelayMs: 0 });
    await queue.defer('once');
    const sent: unknown[] = [];
    await Promise.all([
      queue.runDue(async (b: unknown) => sent.push(b)),
      queue.runDue(async (b: unknown) => sent.push(b))
    ]);
    expect(sent).toEqual(['once']);
  });

  test('an entry survives a cell dying or Redis failing mid-retry, and comes back after the lease', async () => {
    let now = 0;
    const redis = fakeRedis();
    const queue = new MediaIngestRetryQueue(redis, { now: () => now, baseDelayMs: 0, leaseMs: 1000 });
    await queue.defer('body');
    // Redis refuses the requeue after a failed send.
    const failingZadd = redis.zadd;
    redis.zadd = async () => {
      throw new Error('redis down');
    };
    await expect(
      queue.runDue(async () => {
        throw Object.assign(new Error('503'), { retryable: true });
      })
    ).rejects.toThrow('redis down');
    redis.zadd = failingZadd;
    expect([...redis.set.keys()]).toHaveLength(1);
    // Held by the lease, then due again.
    expect(await queue.runDue(async () => {})).toEqual({ sent: 0, deferred: 0, dropped: 0 });
    now = 1001;
    const sent: unknown[] = [];
    expect(await queue.runDue(async (body: unknown) => sent.push(body))).toEqual({ sent: 1, deferred: 0, dropped: 0 });
    expect(sent).toEqual(['body']);
    expect(redis.set.size).toBe(0);
  });

  test('the queue is bounded and the delay is capped', async () => {
    const queue = new MediaIngestRetryQueue(fakeRedis(), { maxQueued: 1 });
    expect(await queue.defer('a')).toBe(true);
    expect(await queue.defer('b')).toBe(false);
    expect(retryDelayMs(50, { baseDelayMs: 30_000, maxDelayMs: 3_600_000 })).toBe(3_600_000);
  });

  test('a full queue still keeps the uploads already in it when they fail again', async () => {
    let now = 0;
    const redis = fakeRedis();
    const queue = new MediaIngestRetryQueue(redis, { maxQueued: 1, now: () => now });
    expect(await queue.defer('queued')).toBe(true);
    now = 60_000;
    const unavailable = Object.assign(new Error('503'), { retryable: true });
    expect(
      await queue.runDue(async () => {
        throw unavailable;
      })
    ).toEqual({ sent: 0, deferred: 1, dropped: 0 });
    expect([...redis.set.keys()].map(member => JSON.parse(member))).toEqual([{ body: 'queued', attempt: 2 }]);
    expect(await queue.defer('new')).toBe(false);
  });
});
