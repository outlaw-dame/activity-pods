'use strict';

import type { Context, ServiceBroker } from 'moleculer';

const fs: typeof import('fs') = require('fs');
const path: typeof import('path') = require('path');
const {
  ApdmDatasetExistGuardCacheMiddleware: createMiddleware
} = require('../middlewares/apdm-dataset-exist-guard-cache.mts');
const { GUARD_CALLERS } = require('../middlewares/apdm-dataset-exist-guard-cache.mts');

const EXIST = { name: 'triplestore.dataset.exist' };

function existCtx(dataset: string, caller?: string) {
  return { params: { dataset }, parentCtx: caller ? { action: { name: caller } } : undefined };
}

function setup({
  enabled = true,
  ttlMs = 1000,
  maxEntries
}: { enabled?: boolean; ttlMs?: number; maxEntries?: number } = {}) {
  let clock = 1000;
  const fuseki = { calls: 0, answer: true };
  const middleware = createMiddleware({ enabled, ttlMs, maxEntries, now: () => clock });
  const exist = middleware.localAction(async () => {
    fuseki.calls += 1;
    return fuseki.answer;
  }, EXIST);
  return { middleware, exist, fuseki, advance: (ms: number) => (clock += ms) };
}

describe('dataset-exists guard cache', () => {
  test('a data operation reuses a positive answer until it expires', async () => {
    const { exist, fuseki, advance } = setup();
    await expect(exist(existCtx('alice', 'triplestore.query'))).resolves.toBe(true);
    await expect(exist(existCtx('alice', 'triplestore.update'))).resolves.toBe(true);
    await expect(exist(existCtx('alice', 'triplestore.insert'))).resolves.toBe(true);
    expect(fuseki.calls).toBe(1);
    advance(1001);
    await exist(existCtx('alice', 'triplestore.query'));
    expect(fuseki.calls).toBe(2);
  });

  test('callers other than the data-operation guard always reach Fuseki', async () => {
    const { exist, fuseki } = setup();
    await exist(existCtx('alice', 'triplestore.query'));
    await exist(existCtx('alice', 'triplestore.dataset.create'));
    await exist(existCtx('alice', 'dataset-provisioning.ensureSecureDataset'));
    await exist(existCtx('alice'));
    expect(fuseki.calls).toBe(4);
  });

  test('a negative answer is never cached and drops a cached positive', async () => {
    const { exist, fuseki } = setup();
    await exist(existCtx('alice', 'triplestore.query'));
    fuseki.answer = false;
    await expect(exist(existCtx('alice', 'triplestore.dataset.create'))).resolves.toBe(false);
    await expect(exist(existCtx('alice', 'triplestore.query'))).resolves.toBe(false);
    await expect(exist(existCtx('alice', 'triplestore.query'))).resolves.toBe(false);
    expect(fuseki.calls).toBe(4);
  });

  test('a dataset mutation on this node drops the entry, also for a check already in flight', async () => {
    const { middleware, exist, fuseki } = setup();
    await exist(existCtx('alice', 'triplestore.query'));
    const create = middleware.localAction(async () => 'created', { name: 'triplestore.dataset.create' });
    await create({ params: { dataset: 'alice' } });
    await exist(existCtx('alice', 'triplestore.query'));
    expect(fuseki.calls).toBe(2);

    // A check that started before a mutation must not store its answer afterwards.
    let release!: (exists: boolean) => void;
    const slow = middleware.localAction(
      () =>
        new Promise(resolve => {
          release = resolve;
        }),
      EXIST
    );
    const pending = slow(existCtx('bob', 'triplestore.query'));
    await create({ params: { dataset: 'bob' } });
    release(true);
    await pending;
    await exist(existCtx('bob', 'triplestore.query'));
    expect(fuseki.calls).toBe(3);
  });

  test('switched off it caches nothing and only clears the SemApps exist cache before each call', async () => {
    const { middleware } = setup({ enabled: false });
    let calls = 0;
    const next = async () => {
      calls += 1;
      return true;
    };
    const existingDatasets = new Set(['alice']);
    const action = { ...EXIST, service: { existingDatasets } };
    const handler = middleware.localAction(next, action);
    await expect(handler(existCtx('alice', 'triplestore.query'))).resolves.toBe(true);
    await expect(handler(existCtx('alice', 'triplestore.query'))).resolves.toBe(true);
    expect(calls).toBe(2);
    expect(existingDatasets.has('alice')).toBe(false);
    const other = async () => 'x';
    expect(middleware.localAction(other, { name: 'triplestore.query' })).toBe(other);
  });

  test('keeps at most maxEntries datasets', async () => {
    const { middleware, exist } = setup({ maxEntries: 2 });
    for (const ds of ['a', 'b', 'c']) await exist(existCtx(ds, 'triplestore.query'));
    expect(middleware.stats().entries).toBe(2);
  });

  test('with a real broker, only checks called by the triplestore service are served from the cache', async () => {
    const { ServiceBroker } = require('moleculer');
    const middleware = createMiddleware({ enabled: true });
    const broker = new ServiceBroker({ logger: false, middlewares: [middleware] });
    let fusekiCalls = 0;
    broker.createService({
      name: 'triplestore.dataset',
      actions: {
        exist: async () => {
          fusekiCalls += 1;
          return true;
        }
      }
    });
    const check = (ctx: Context<{ dataset: string }>) =>
      ctx.call('triplestore.dataset.exist', { dataset: ctx.params.dataset });
    broker.createService({ name: 'triplestore', actions: { query: check, update: check } });
    broker.createService({ name: 'dataset-provisioning', actions: { ensureSecureDataset: check } });
    await broker.start();
    try {
      await broker.call('triplestore.query', { dataset: 'alice' });
      await broker.call('triplestore.update', { dataset: 'alice' });
      await broker.call('triplestore.query', { dataset: 'alice' });
      expect(fusekiCalls).toBe(1);
      await broker.call('dataset-provisioning.ensureSecureDataset', { dataset: 'alice' });
      await broker.call('triplestore.dataset.exist', { dataset: 'alice' });
      expect(fusekiCalls).toBe(3);
      expect(middleware.stats()).toMatchObject({ hits: 2, misses: 3 });
    } finally {
      await broker.stop();
    }
  });

  // SemApps 1.3.6 (bd70818d) keeps its own per-process Set of datasets seen to exist, served to every
  // caller until this node deletes the dataset. Reproduce that service shape and check that a dataset
  // deleted elsewhere is noticed by every check that is not a fresh guard hit.
  function createUpstreamShapedDatasetService(broker: ServiceBroker, fuseki: { calls: number; datasets: Set<string> }) {
    broker.createService({
      name: 'triplestore.dataset',
      started() {
        this.existingDatasets = new Set();
      },
      actions: {
        async exist(ctx: Context<{ dataset: string }>) {
          const { dataset } = ctx.params;
          if (this.existingDatasets.has(dataset)) return true;
          fuseki.calls += 1;
          if (fuseki.datasets.has(dataset)) {
            this.existingDatasets.add(dataset);
            return true;
          }
          return false;
        }
      }
    });
  }

  for (const enabled of [true, false]) {
    test(`SemApps 1.3.6 exist cache cannot hide a dataset deleted on another node (guard cache ${enabled ? 'on' : 'off'})`, async () => {
      const { ServiceBroker } = require('moleculer');
      let clock = 0;
      const middleware = createMiddleware({ enabled, ttlMs: 1000, now: () => clock });
      const broker = new ServiceBroker({ logger: false, middlewares: [middleware] });
      const fuseki = { calls: 0, datasets: new Set(['alice']) };
      createUpstreamShapedDatasetService(broker, fuseki);
      const check = (ctx: Context<{ dataset: string }>) =>
        ctx.call('triplestore.dataset.exist', { dataset: ctx.params.dataset });
      broker.createService({ name: 'triplestore', actions: { query: check } });
      broker.createService({ name: 'provisioning', actions: { check } });
      await broker.start();
      try {
        await expect(broker.call('triplestore.query', { dataset: 'alice' })).resolves.toBe(true);
        // Another node deletes the dataset; this node's upstream Set still holds it.
        fuseki.datasets.delete('alice');
        // A non-guard caller (e.g. dataset creation) must reach Fuseki and see it is gone.
        await expect(broker.call('provisioning.check', { dataset: 'alice' })).resolves.toBe(false);
        // A guard call after the TTL must reach Fuseki too.
        clock += 2000;
        await expect(broker.call('triplestore.query', { dataset: 'alice' })).resolves.toBe(false);
        expect(fuseki.calls).toBe(3);
      } finally {
        await broker.stop();
      }
    });
  }

  test('the guard callers are exactly the SemApps actions that check before their query', () => {
    const actionsDir = path.dirname(require.resolve('@semapps/triplestore/dist/actions/query.js'));
    const guarded = fs
      .readdirSync(actionsDir)
      .filter(file =>
        /ctx\.call\('triplestore\.dataset\.exist'/u.test(fs.readFileSync(path.join(actionsDir, file), 'utf8'))
      )
      .map(file => `triplestore.${path.basename(file, '.js')}`);
    // deleteOrphanBlankNodes and dropAll also check, but they are maintenance calls: leave them uncached.
    expect([...GUARD_CALLERS].sort()).toEqual(
      guarded.filter(name => !['triplestore.deleteOrphanBlankNodes', 'triplestore.dropAll'].includes(name)).sort()
    );
  });

  test('is registered in the broker middleware list, on by default with an off switch', () => {
    const source = fs.readFileSync(path.join(__dirname, '../moleculer.config.js'), 'utf8');
    expect(source).toContain('ApdmDatasetExistGuardCacheMiddleware({');
    const config = fs.readFileSync(path.join(__dirname, '../config/config.js'), 'utf8');
    expect(config).toContain(
      "process.env.APDM_DATASET_EXIST_GUARD_CACHE !== 'false' && process.env.APDM_DATASET_EXIST_GUARD_CACHE_TTL_MS !== '0'"
    );
  });
});
