'use strict';

const fs = require('fs');
const path = require('path');
const createMiddleware = require('../middlewares/apdm-dataset-exist-guard-cache');
const { GUARD_CALLERS } = require('../middlewares/apdm-dataset-exist-guard-cache');

const EXIST = { name: 'triplestore.dataset.exist' };

function existCtx(dataset, caller) {
  return { params: { dataset }, parentCtx: caller ? { action: { name: caller } } : undefined };
}

function setup({ enabled = true, ttlMs = 1000, maxEntries } = {}) {
  let clock = 1000;
  const fuseki = { calls: 0, answer: true };
  const middleware = createMiddleware({ enabled, ttlMs, maxEntries, now: () => clock });
  const exist = middleware.localAction(async () => {
    fuseki.calls += 1;
    return fuseki.answer;
  }, EXIST);
  return { middleware, exist, fuseki, advance: ms => (clock += ms) };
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
    let release;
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

  test('switched off it passes every call through', async () => {
    const { middleware } = setup({ enabled: false });
    const next = async () => true;
    expect(middleware.localAction(next, EXIST)).toBe(next);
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
    const check = ctx => ctx.call('triplestore.dataset.exist', { dataset: ctx.params.dataset });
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

  test('the guard callers are exactly the SemApps actions that check before their query', () => {
    const actionsDir = path.dirname(require.resolve('@semapps/triplestore/actions/query.js'));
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
    expect(config).toContain("process.env.APDM_DATASET_EXIST_GUARD_CACHE !== 'false' && process.env.APDM_DATASET_EXIST_GUARD_CACHE_TTL_MS !== '0'");
  });
});
