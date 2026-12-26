'use strict';

// Only getDatasetFromUri / sanitizeSparqlQuery are used at module scope; stub
// the SemApps packages so this test does not load their native image deps.
jest.mock('@semapps/ldp', () => ({ getDatasetFromUri: () => 'alice' }));
jest.mock('@semapps/triplestore', () => ({
  sanitizeSparqlQuery: (strings: TemplateStringsArray, ...values: unknown[]) => String.raw(strings, ...values)
}));

const { UserSettingsApiService: serviceDefinition } = require('../services/dashboard/user-settings-api.service.mts');

const WEB_ID = 'https://pod.example/alice';
const PREF_URI = 'https://pod.example/alice/data/preferences/atproto-sync';
const MINUTE = 60 * 1000;
const NOW = Date.parse('2026-12-14T12:00:00.000Z');

function createService(prefValue: unknown, { syncFails = true } = {}) {
  let stored = prefValue;
  const service = {
    settings: {},
    logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() },
    ...serviceDefinition.methods,
    listByContainer: jest.fn(async () =>
      stored === undefined
        ? []
        : [{ '@id': PREF_URI, category: 'atproto-moderation-sync', value: stored, updatedAt: 'u0' }]
    ),
    getAtprotoBindingForWebId: jest.fn(async () => ({
      atprotoDid: 'did:plc:alice',
      atprotoPdsUrl: 'https://pod.example',
      atprotoManaged: true
    })),
    fetchAtprotoModerationState: jest.fn(async () => null),
    createSettingsResource: jest.fn(async () => PREF_URI)
  };
  service.actions = {
    syncAtprotoUserLists: jest.fn(async () => {
      if (syncFails) throw new Error('repo unavailable');
      return { data: { ok: true } };
    })
  };
  const ctx = {
    meta: { webId: WEB_ID },
    call: jest.fn(async (action, params) => {
      if (action === 'ldp.resource.put') stored = params.resource.value;
    })
  };
  const run = (opts = { reason: 'scheduled', force: false }) =>
    serviceDefinition.methods.performConfiguredAtprotoSync.call(service, ctx, WEB_ID, opts);
  const writes = () => ctx.call.mock.calls.filter(([action]) => action === 'ldp.resource.put').length;
  return { run, ctx, service, writes, stored: () => (typeof stored === 'string' ? JSON.parse(stored) : stored) };
}

describe('user-settings-api.performConfiguredAtprotoSync retry backoff', () => {
  const setNow = (ms: number) => jest.setSystemTime(ms);

  beforeEach(() => {
    jest.useFakeTimers({ doNotFake: ['setTimeout', 'setInterval', 'nextTick', 'setImmediate', 'queueMicrotask'] });
    jest.setSystemTime(NOW);
  });

  afterEach(() => {
    jest.useRealTimers();
  });

  test('a failing sync is not retried, nor its config rewritten, on every 15-minute sweep', async () => {
    const { run, writes, stored, service } = createService({ intervalHours: 6 });

    const first = await run();
    expect(first.error).toBe('repo unavailable');
    expect(writes()).toBe(1);
    expect(stored()).toMatchObject({ failureCount: 1, lastSyncError: 'repo unavailable', lastSyncAt: null });
    expect(service.logger.warn).toHaveBeenCalledTimes(1);

    // Next sweep, 10 minutes later: inside the 15-minute backoff.
    setNow(NOW + 10 * MINUTE);
    const second = await run();
    expect(second).toMatchObject({ skipped: true, reason: 'retry_backoff' });
    expect(service.actions.syncAtprotoUserLists).toHaveBeenCalledTimes(1);
    expect(writes()).toBe(1);
  });

  test('the wait doubles after each failure and never exceeds the sync interval', async () => {
    const { run, stored, service } = createService({ intervalHours: 1 });
    let t = NOW;
    const attemptTimes: number[] = [];
    // Sweep every 15 minutes for 6 hours.
    for (let i = 0; i < 24; i += 1) {
      setNow(t);
      const before = service.actions.syncAtprotoUserLists.mock.calls.length;
      await run();
      if (service.actions.syncAtprotoUserLists.mock.calls.length > before) attemptTimes.push((t - NOW) / MINUTE);
      t += 15 * MINUTE;
    }
    // 0, then +15, +30, then capped at the 1-hour interval.
    expect(attemptTimes.slice(0, 4)).toEqual([0, 15, 45, 105]);
    const gaps = attemptTimes.slice(1).map((m, i) => m - attemptTimes[i]!);
    expect(Math.max(...gaps)).toBeLessThanOrEqual(60);
    expect(attemptTimes.length).toBeLessThan(10);
    expect(stored().failureCount).toBe(attemptTimes.length);
  });

  test('a success clears the failure count, and the normal interval applies again', async () => {
    const { run, stored } = createService(
      {
        intervalHours: 6,
        failureCount: 3,
        lastAttemptAt: new Date(NOW - 3 * 60 * MINUTE).toISOString()
      },
      { syncFails: false }
    );

    const result = await run();
    expect(result.skipped).toBe(false);
    expect(stored()).toMatchObject({ failureCount: 0, lastSyncError: null });
    expect(typeof stored().lastSyncAt).toBe('string');

    setNow(NOW + 15 * MINUTE);
    expect(await run()).toMatchObject({ skipped: true, reason: 'not_due' });
  });

  test('a forced sync ignores the backoff', async () => {
    const { run, service } = createService({
      intervalHours: 6,
      failureCount: 5,
      lastAttemptAt: new Date(NOW - MINUTE).toISOString()
    });
    await run({ reason: 'manual', force: true });
    expect(service.actions.syncAtprotoUserLists).toHaveBeenCalledTimes(1);
  });
});
