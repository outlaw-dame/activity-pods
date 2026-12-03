'use strict';

const fs = require('fs');
const path = require('path');
const Module = require('module');

const { createCleanCoalescer } = require('../middlewares/apdm-coalesce-cache-clean');
const ApdmCoalesceCacheCleanMiddleware = require('../middlewares/apdm-coalesce-cache-clean');
const { patchRemoteStore, MARKER, ENV } = require('../scripts/patch-semapps-ldp-remote-store-noop-cleanup');

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const tick = () => new Promise(resolve => setImmediate(resolve));

describe('coalesced cacher.clean', () => {
  test('never lets a request join a clean that started before it', async () => {
    const started = [];
    const gates = [];
    const clean = jest.fn(pattern => {
      const gate = deferred();
      started.push(pattern);
      gates.push(gate);
      return gate.promise;
    });
    const coalesced = createCleanCoalescer(clean);

    const first = coalesced('ldp.resource.get:a**');
    await tick();
    expect(clean).toHaveBeenCalledTimes(1);

    // Arrive while the first clean runs: must wait for a NEW trailing clean.
    const second = coalesced('ldp.resource.get:a**');
    const third = coalesced('ldp.resource.get:a**');
    let secondDone = false;
    second.then(() => {
      secondDone = true;
    });

    gates[0].resolve('first');
    await expect(first).resolves.toBe('first');
    await tick();
    expect(secondDone).toBe(false);
    expect(clean).toHaveBeenCalledTimes(2);

    gates[1].resolve('trailing');
    await expect(second).resolves.toBe('trailing');
    await expect(third).resolves.toBe('trailing');
    expect(clean).toHaveBeenCalledTimes(2);
  });

  test('keeps different patterns independent and passes non-strings through', async () => {
    const clean = jest.fn(async pattern => pattern);
    const coalesced = createCleanCoalescer(clean);
    await Promise.all([coalesced('a**'), coalesced('b**')]);
    expect(clean.mock.calls.map(call => call[0]).sort()).toEqual(['a**', 'b**']);
    const list = ['x**', 'y**'];
    await coalesced(list);
    expect(clean).toHaveBeenLastCalledWith(list);
  });

  test('propagates a failed clean to every caller that shared it and recovers', async () => {
    let calls = 0;
    const gate = deferred();
    const clean = jest.fn(() => {
      calls += 1;
      if (calls === 1) return Promise.resolve('ok');
      return gate.promise;
    });
    const coalesced = createCleanCoalescer(clean);
    const first = coalesced('p**');
    const second = coalesced('p**');
    const third = coalesced('p**');
    await first;
    gate.reject(new Error('redis down'));
    await expect(second).rejects.toThrow('redis down');
    await expect(third).rejects.toThrow('redis down');
    clean.mockImplementation(() => Promise.resolve('again'));
    await expect(coalesced('p**')).resolves.toBe('again');
  });

  test('middleware is inert unless enabled and only wraps once', () => {
    const original = jest.fn();
    const broker = { cacher: { clean: original } };
    ApdmCoalesceCacheCleanMiddleware({ enabled: false }).created(broker);
    expect(broker.cacher.clean).toBe(original);
    ApdmCoalesceCacheCleanMiddleware({ enabled: true }).created(broker);
    const wrapped = broker.cacher.clean;
    expect(wrapped).not.toBe(original);
    ApdmCoalesceCacheCleanMiddleware({ enabled: true }).created(broker);
    expect(broker.cacher.clean).toBe(wrapped);
    expect(() => ApdmCoalesceCacheCleanMiddleware({ enabled: true }).created({})).not.toThrow();
  });
});

describe('ldp.remote.store no-op cleanup patch', () => {
  const upstreamPath = path.join(
    path.dirname(require.resolve('@semapps/ldp/package.json')),
    'services',
    'remote',
    'actions',
    'store.js'
  );

  function loadPatchedAction() {
    let source = fs.readFileSync(upstreamPath, 'utf8');
    if (!source.includes(MARKER)) source = patchRemoteStore(source).source;
    // Evaluate with this test's `process` so the runtime flag is observable under Jest's sandbox.
    const localModule = { exports: {} };
    // eslint-disable-next-line no-new-func
    new Function('require', 'module', 'exports', 'process', source)(
      Module.createRequire(upstreamPath),
      localModule,
      localModule.exports,
      process
    );
    return localModule.exports;
  }

  function run(action, { exists, askThrows = false }) {
    const calls = [];
    const ctx = {
      meta: {},
      params: {
        resource: { id: 'https://remote.example/activity/1', type: 'Create', '@context': 'https://www.w3.org/ns/activitystreams' },
        mirrorGraph: false,
        keepInSync: false,
        dataset: 'alice'
      },
      call: jest.fn(async (name, params) => {
        calls.push({ name, params });
        if (name === 'triplestore.query') {
          if (askThrows) throw new Error('fuseki unavailable');
          return exists;
        }
        return undefined;
      }),
      emit: jest.fn()
    };
    const service = {
      settings: { mirrorGraphName: 'http://semapps.org/mirror', podProvider: true },
      actions: { isRemote: jest.fn(async () => true), getNetwork: jest.fn() }
    };
    return action.handler.call(service, ctx).then(result => ({ result, calls, ctx }));
  }

  afterEach(() => {
    delete process.env[ENV];
  });

  test('refuses to patch drifted source and is idempotent', () => {
    expect(() => patchRemoteStore('module.exports = {}')).toThrow(/refusing patch/u);
    const source = fs.readFileSync(upstreamPath, 'utf8');
    const once = source.includes(MARKER) ? source : patchRemoteStore(source).source;
    expect(patchRemoteStore(once)).toEqual({ source: once, changed: false });
  });

  test('flag OFF keeps the upstream DELETE and orphan cleanup without an extra query', async () => {
    const { calls } = await run(loadPatchedAction(), { exists: false });
    const names = calls.map(call => call.name);
    expect(names).toEqual(['triplestore.update', 'triplestore.deleteOrphanBlankNodes', 'triplestore.insert']);
  });

  test('flag ON skips DELETE and orphan cleanup only when the resource has no triples', async () => {
    process.env[ENV] = 'true';
    const absent = await run(loadPatchedAction(), { exists: false });
    expect(absent.calls.map(call => call.name)).toEqual(['triplestore.query', 'triplestore.insert']);
    expect(absent.calls[0].params.query).toMatch(/ASK/u);
    expect(absent.calls[0].params.dataset).toBe('alice');
    expect(absent.ctx.emit).toHaveBeenCalledWith('ldp.remote.stored', expect.any(Object), expect.any(Object));

    const present = await run(loadPatchedAction(), { exists: true });
    expect(present.calls.map(call => call.name)).toEqual([
      'triplestore.query',
      'triplestore.update',
      'triplestore.deleteOrphanBlankNodes',
      'triplestore.insert'
    ]);
  });

  test('flag ON fails open to the upstream path when the existence check errors', async () => {
    process.env[ENV] = 'true';
    const { calls } = await run(loadPatchedAction(), { exists: false, askThrows: true });
    expect(calls.map(call => call.name)).toEqual([
      'triplestore.query',
      'triplestore.update',
      'triplestore.deleteOrphanBlankNodes',
      'triplestore.insert'
    ]);
  });
});
