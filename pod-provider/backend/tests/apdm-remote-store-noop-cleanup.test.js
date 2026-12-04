'use strict';

const fs = require('fs');
const path = require('path');
const Module = require('module');

const { patchRemoteStore, MARKER, ENV } = require('../scripts/patch-semapps-ldp-remote-store-noop-cleanup');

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
        resource: {
          id: 'https://remote.example/activity/1',
          type: 'Create',
          '@context': 'https://www.w3.org/ns/activitystreams'
        },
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

  test('opt-out (false) keeps the upstream DELETE and orphan cleanup without an extra query', async () => {
    process.env[ENV] = 'false';
    const { calls } = await run(loadPatchedAction(), { exists: false });
    const names = calls.map(call => call.name);
    expect(names).toEqual(['triplestore.update', 'triplestore.deleteOrphanBlankNodes', 'triplestore.insert']);
  });

  test.each([undefined, 'true', ''])(
    'default/on (%p) skips DELETE and orphan cleanup only when the resource has no triples',
    async value => {
      if (value !== undefined) process.env[ENV] = value;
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
    }
  );

  test('on by default, fails open to the upstream path when the existence check errors', async () => {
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
