'use strict';

const fs = require('fs');
const path = require('path');
const { startBullAgeRetention } = require('../utils/bull-age-retention.mts');
const {
  DELIVERY_HANDOFF_COMPLETED_RETENTION_MS,
  DELIVERY_HANDOFF_FAILED_RETENTION_MS,
  DELIVERY_HANDOFF_QUEUE,
  DELIVERY_HANDOFF_QUEUE_OPTIONS,
  startDeliveryHandoffRetention
} = require('../utils/activitypub-delivery-handoff.mts');
const { MAX_AUTOMATIC_RECONCILIATION_LOOKBACK_MS } = require('../utils/activitypub-delivery-reconciliation-policy.mts');

/** An interval the fake timers keep instead of starting it. */
interface FakeInterval {
  fn: () => void;
  ms: number;
  cleared: boolean;
  unref(): void;
}

/** A Queue#clean call the fake queue recorded. */
interface CleanCall {
  grace: number;
  status: string;
  limit: number;
}

/** A ZRANGEBYSCORE call the fake Redis client recorded. */
interface RangeCall {
  setKey: string;
  min: string;
  max: number;
  word: string;
  offset: number;
  count: number;
}

/** A Bull 3 sorted set of finished jobs. */
type FinishedStatus = 'completed' | 'failed';

function fakeTimers() {
  const intervals: FakeInterval[] = [];
  return {
    intervals,
    setIntervalImpl: (fn: () => void, ms: number) => {
      const handle = { fn, ms, cleared: false, unref() {} };
      intervals.push(handle);
      return handle;
    },
    clearIntervalImpl: (handle: FakeInterval) => {
      handle.cleared = true;
    }
  };
}

function fakeQueue(name = 'q') {
  const calls: CleanCall[] = [];
  return {
    name,
    calls,
    async clean(grace: number, status: string, limit: number) {
      calls.push({ grace, status, limit });
      return status === 'completed' ? ['1', '2'] : ['3'];
    }
  };
}

describe('startBullAgeRetention', () => {
  function redisQueue({
    completed = [],
    failed = []
  }: { completed?: [string, number][]; failed?: [string, number][] } = {}) {
    // Mirrors Bull 3: completed/failed are sorted sets scored by the time each job finished.
    const sets = { completed: new Map(completed), failed: new Map(failed) };
    const removed: string[] = [];
    const ranges: RangeCall[] = [];
    const key = (status: string) => `bull:q:${status}`;
    return {
      name: 'q',
      removed,
      ranges,
      sets,
      toKey: key,
      async clean() {
        throw new Error('Queue#clean must not be used on a real queue');
      },
      client: {
        async zrangebyscore(setKey: string, min: string, max: number, word: string, offset: number, count: number) {
          ranges.push({ setKey, min, max, word, offset, count });
          const status = setKey.split(':').pop() as FinishedStatus;
          return [...sets[status].entries()]
            .filter(([, finishedOn]) => finishedOn <= max)
            .sort((a, b) => a[1] - b[1])
            .slice(offset, offset + count)
            .map(([id]) => id);
        },
        async zrem(setKey: string, id: string) {
          sets[setKey.split(':').pop() as FinishedStatus].delete(id);
        }
      },
      async getJob(id: string) {
        const status = sets.completed.has(id) ? 'completed' : sets.failed.has(id) ? 'failed' : null;
        if (!status) return null;
        return {
          async remove() {
            sets[status].delete(id);
            removed.push(id);
          }
        };
      }
    };
  }

  test('on a real queue it removes only jobs that finished before the grace period, oldest first, in bounded batches', async () => {
    const completed: [string, number][] = [];
    for (let i = 0; i < 25; i += 1) completed.push([`c${i}`, 1000 + i]); // finished at 1000..1024
    const queue = redisQueue({
      completed,
      failed: [
        ['f-old', 10],
        ['f-new', 5000]
      ]
    });
    const timers = fakeTimers();
    const retention = startBullAgeRetention({
      getQueue: () => queue,
      completedGraceMs: 4000, // cutoff 6000 - 4000 = 2000: every completed job is old enough
      failedGraceMs: 2000, // cutoff 4000: only f-old
      limit: 10,
      maxBatches: 2,
      now: () => 6000,
      ...timers
    });
    // Two batches of 10 per pass: 20 removed, 5 left for the next pass.
    await expect(retention.runOnce()).resolves.toEqual({ completed: 20, failed: 1 });
    expect(queue.removed.slice(0, 3)).toEqual(['c0', 'c1', 'c2']);
    expect(queue.sets.completed.size).toBe(5);
    expect(queue.sets.failed.has('f-new')).toBe(true);
    expect(queue.ranges[0]).toEqual({
      setKey: 'bull:q:completed',
      min: '-inf',
      max: 2000,
      word: 'LIMIT',
      offset: 0,
      count: 10
    });
    await expect(retention.runOnce()).resolves.toEqual({ completed: 5, failed: 0 });
    expect(queue.sets.completed.size).toBe(0);
    retention.stop();
  });

  test('on a real queue a job finished inside the grace period is kept', async () => {
    const queue = redisQueue({ completed: [['recent', 5500]] });
    const retention = startBullAgeRetention({
      getQueue: () => queue,
      completedGraceMs: 1000,
      failedGraceMs: 1000,
      now: () => 6000,
      ...fakeTimers()
    });
    await expect(retention.runOnce()).resolves.toEqual({ completed: 0, failed: 0 });
    expect(queue.sets.completed.has('recent')).toBe(true);
    retention.stop();
  });

  test('on a real queue an id whose job hash is already gone is dropped from the set', async () => {
    const queue = redisQueue({ completed: [['ghost', 1]] });
    queue.getJob = async () => null;
    const retention = startBullAgeRetention({
      getQueue: () => queue,
      completedGraceMs: 1000,
      failedGraceMs: 1000,
      now: () => 6000,
      ...fakeTimers()
    });
    await expect(retention.runOnce()).resolves.toEqual({ completed: 1, failed: 0 });
    expect(queue.sets.completed.size).toBe(0);
    retention.stop();
  });

  test('cleans completed and failed jobs older than their grace periods', async () => {
    const queue = fakeQueue();
    const timers = fakeTimers();
    const retention = startBullAgeRetention({
      getQueue: () => queue,
      completedGraceMs: 1000,
      failedGraceMs: 2000,
      intervalMs: 50,
      limit: 7,
      ...timers
    });
    expect(timers.intervals[0]!.ms).toBe(50);
    await expect(retention.runOnce()).resolves.toEqual({ completed: 2, failed: 1 });
    expect(queue.calls).toEqual([
      { grace: 1000, status: 'completed', limit: 7 },
      { grace: 2000, status: 'failed', limit: 7 }
    ]);
    retention.stop();
    expect(timers.intervals[0]!.cleared).toBe(true);
  });

  test('does not overlap passes and does nothing after stop', async () => {
    let release!: (value: unknown) => void;
    const queue = {
      name: 'slow',
      clean: jest.fn(() => new Promise(resolve => (release = resolve)))
    };
    const retention = startBullAgeRetention({
      getQueue: () => queue,
      completedGraceMs: 1,
      failedGraceMs: 1,
      ...fakeTimers()
    });
    const first = retention.runOnce();
    await expect(retention.runOnce()).resolves.toEqual({ skipped: true });
    release([]);
    await Promise.resolve();
    release([]);
    await first;
    retention.stop();
    await expect(retention.runOnce()).resolves.toEqual({ skipped: true });
  });

  test('a failing clean is logged, not thrown', async () => {
    const logger = { warn: jest.fn() };
    const retention = startBullAgeRetention({
      getQueue: () => ({ name: 'q', clean: async () => Promise.reject(new Error('redis down')) }),
      completedGraceMs: 1,
      failedGraceMs: 1,
      logger,
      ...fakeTimers()
    });
    await expect(retention.runOnce()).resolves.toEqual({ completed: 0, failed: 0 });
    expect(logger.warn).toHaveBeenCalledTimes(2);
  });

  test('rejects invalid settings', () => {
    expect(() => startBullAgeRetention({ getQueue: () => null, completedGraceMs: 0, failedGraceMs: 1 })).toThrow(
      /completedGraceMs/
    );
    expect(() => startBullAgeRetention({ getQueue: null, completedGraceMs: 1, failedGraceMs: 1 })).toThrow(/getQueue/);
  });
});

describe('Delivery Plan handoff queue retention', () => {
  test('keeps completed jobs longer than the longest reconciliation lookback', () => {
    // The reconciler re-enqueues plans inside its lookback and relies on the
    // completed job with the same jobId to drop the duplicate.
    expect(DELIVERY_HANDOFF_COMPLETED_RETENTION_MS).toBeGreaterThan(MAX_AUTOMATIC_RECONCILIATION_LOOKBACK_MS);
    expect(DELIVERY_HANDOFF_FAILED_RETENTION_MS).toBeGreaterThanOrEqual(DELIVERY_HANDOFF_COMPLETED_RETENTION_MS);
  });

  test('does not use a count limit or the ignored { age } object', () => {
    // Loaded with NODE_ENV=test the options are {}, so check the source as well.
    expect(DELIVERY_HANDOFF_QUEUE_OPTIONS.removeOnComplete).toBeUndefined();
    const source = fs.readFileSync(path.join(__dirname, '..', 'utils', 'activitypub-delivery-handoff.mts'), 'utf8');
    expect(source).not.toMatch(/removeOnComplete\s*:/);
    expect(source).not.toMatch(/removeOnFail\s*:/);
  });

  test('startDeliveryHandoffRetention cleans the handoff queue', async () => {
    const queue = fakeQueue(DELIVERY_HANDOFF_QUEUE);
    const service = { getQueue: jest.fn(() => queue), logger: { warn: jest.fn() } };
    const retention = startDeliveryHandoffRetention(service, fakeTimers());
    await retention.runOnce();
    expect(service.getQueue).toHaveBeenCalledWith(DELIVERY_HANDOFF_QUEUE);
    expect(queue.calls.map(call => [call.status, call.grace])).toEqual([
      ['completed', DELIVERY_HANDOFF_COMPLETED_RETENTION_MS],
      ['failed', DELIVERY_HANDOFF_FAILED_RETENTION_MS]
    ]);
    retention.stop();
  });
});

describe('Bull retention options in this repository', () => {
  const repoRoot = path.join(__dirname, '..', '..', '..');
  const roots = [path.join(repoRoot, 'pod-provider', 'backend'), path.join(repoRoot, 'app-framework', 'app')];
  const skip = new Set(['node_modules', 'tests', '.git', 'dist']);

  function listJsFiles(dir: string, out: string[] = []) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (skip.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) listJsFiles(full, out);
      else if (/\.(c?js|[cm]?ts)$/.test(entry.name)) out.push(full);
    }
    return out;
  }

  test('no queue uses the { age } form that Bull 3 ignores', () => {
    const offenders: string[] = [];
    for (const root of roots) {
      if (!fs.existsSync(root)) continue;
      for (const file of listJsFiles(root)) {
        const source = fs.readFileSync(file, 'utf8');
        if (/remove(OnComplete|OnFail)\s*:\s*\{/.test(source)) offenders.push(path.relative(repoRoot, file));
      }
    }
    expect(offenders).toEqual([]);
  });
});
