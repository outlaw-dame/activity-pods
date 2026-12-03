'use strict';

const fs = require('fs');
const path = require('path');
const { startBullAgeRetention } = require('../utils/bull-age-retention');
const {
  DELIVERY_HANDOFF_COMPLETED_RETENTION_MS,
  DELIVERY_HANDOFF_FAILED_RETENTION_MS,
  DELIVERY_HANDOFF_QUEUE,
  DELIVERY_HANDOFF_QUEUE_OPTIONS,
  startDeliveryHandoffRetention
} = require('../utils/activitypub-delivery-handoff');
const { MAX_AUTOMATIC_RECONCILIATION_LOOKBACK_MS } = require('../utils/activitypub-delivery-reconciliation-policy');

function fakeTimers() {
  const intervals = [];
  return {
    intervals,
    setIntervalImpl: (fn, ms) => {
      const handle = { fn, ms, cleared: false, unref() {} };
      intervals.push(handle);
      return handle;
    },
    clearIntervalImpl: handle => {
      handle.cleared = true;
    }
  };
}

function fakeQueue(name = 'q') {
  const calls = [];
  return {
    name,
    calls,
    async clean(grace, status, limit) {
      calls.push({ grace, status, limit });
      return status === 'completed' ? ['1', '2'] : ['3'];
    }
  };
}

describe('startBullAgeRetention', () => {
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
    expect(timers.intervals[0].ms).toBe(50);
    await expect(retention.runOnce()).resolves.toEqual({ completed: 2, failed: 1 });
    expect(queue.calls).toEqual([
      { grace: 1000, status: 'completed', limit: 7 },
      { grace: 2000, status: 'failed', limit: 7 }
    ]);
    retention.stop();
    expect(timers.intervals[0].cleared).toBe(true);
  });

  test('does not overlap passes and does nothing after stop', async () => {
    let release;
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
    const source = fs.readFileSync(path.join(__dirname, '..', 'utils', 'activitypub-delivery-handoff.js'), 'utf8');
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

  function listJsFiles(dir, out = []) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (skip.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) listJsFiles(full, out);
      else if (/\.(c?js|ts)$/.test(entry.name)) out.push(full);
    }
    return out;
  }

  test('no queue uses the { age } form that Bull 3 ignores', () => {
    const offenders = [];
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
