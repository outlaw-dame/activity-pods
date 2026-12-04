'use strict';

const fs = require('fs');
const path = require('path');
const Module = require('module');

const { patchSynchronizer, MARKER, ENV, BEFORE, AFTER } = require('../scripts/patch-semapps-sync-create-reuse-dataset');
const combined = require('../scripts/patch-semapps-activitypub-combined-local-write');

const FILE = path.join(path.dirname(require.resolve('@semapps/sync/package.json')), 'services', 'synchronizer.js');

function loadPatched() {
  let source = fs.readFileSync(FILE, 'utf8');
  if (!source.includes(MARKER)) source = patchSynchronizer(source).source;
  const realRequire = Module.createRequire(FILE);
  // @semapps/activitypub pulls ESM-only crypto libraries; the handler only needs these constants.
  const stubbedRequire = id =>
    id === '@semapps/activitypub'
      ? {
          ACTIVITY_TYPES: { CREATE: 'Create', UPDATE: 'Update', DELETE: 'Delete' },
          OBJECT_TYPES: {},
          ActivitiesHandlerMixin: {}
        }
      : realRequire(id);
  const localModule = { exports: {} };
  // eslint-disable-next-line no-new-func
  new Function('require', 'module', 'exports', 'process', source)(
    stubbedRequire,
    localModule,
    localModule.exports,
    process
  );
  return localModule.exports;
}

const SENDER = 'https://pod.example/alice';
const RECIPIENT = 'https://pod.example/bob';
const NOTE = { id: 'https://other.example/notes/1', type: 'Note', content: 'hi' };
const ACTIVITY = { '@context': 'https://www.w3.org/ns/activitystreams', type: 'Create', actor: SENDER, object: NOTE };

function run(schema, meta, { accountExists = true } = {}) {
  const brokerCalls = [];
  const ctxCalls = [];
  const service = {
    settings: { podProvider: true, mirrorGraph: false, synchronizeContainers: false, attachToLocalContainers: true },
    logger: { warn() {} },
    broker: {
      call: async (name, params) => {
        brokerCalls.push({ name, params });
        return accountExists ? { username: 'bob' } : null;
      }
    }
  };
  service.isValid = schema.methods.isValid.bind(service);
  service.isLocal = schema.methods.isLocal.bind(service);
  const ctx = {
    meta,
    call: async (name, params) => {
      ctxCalls.push({ name, params });
      if (name === 'ldp.remote.store') return { ...NOTE };
      if (name === 'type-registrations.findContainersUris') return ['https://pod.example/bob/data/notes'];
      return undefined;
    }
  };
  return schema.activities.create.onReceive
    .call(service, ctx, ACTIVITY, RECIPIENT)
    .then(() => ({ brokerCalls, ctxCalls }));
}

describe('synchronizer Create dataset reuse patch', () => {
  let schema;
  beforeAll(() => {
    schema = loadPatched();
  });
  afterEach(() => {
    delete process.env[ENV];
  });

  test('kill switch (false) keeps the upstream account lookup and no dataset param', async () => {
    process.env[ENV] = 'false';
    const { brokerCalls, ctxCalls } = await run(schema, { webId: RECIPIENT, dataset: 'bob' });
    expect(brokerCalls.map(call => call.name)).toEqual(['auth.account.findByWebId']);
    const store = ctxCalls.find(call => call.name === 'ldp.remote.store');
    expect(store.params).not.toHaveProperty('dataset');
    expect(ctxCalls.map(call => call.name)).toEqual([
      'ldp.remote.store',
      'type-registrations.findContainersUris',
      'ldp.container.attach'
    ]);
  });

  test.each([undefined, 'true'])(
    'on (%p) with the side-effects meta skips the lookup and passes the dataset',
    async value => {
      if (value !== undefined) process.env[ENV] = value;
      const { brokerCalls, ctxCalls } = await run(schema, { webId: RECIPIENT, dataset: 'bob' });
      expect(brokerCalls).toEqual([]);
      const store = ctxCalls.find(call => call.name === 'ldp.remote.store');
      expect(store.params).toMatchObject({ dataset: 'bob', webId: RECIPIENT, mirrorGraph: false });
      expect(ctxCalls.map(call => call.name)).toEqual([
        'ldp.remote.store',
        'type-registrations.findContainersUris',
        'ldp.container.attach'
      ]);
    }
  );

  test('on without a matching meta falls back to the upstream checks', async () => {
    for (const meta of [{}, { webId: SENDER, dataset: 'alice' }, { webId: RECIPIENT, dataset: '' }]) {
      const { brokerCalls, ctxCalls } = await run(schema, meta);
      expect(brokerCalls.map(call => call.name)).toEqual(['auth.account.findByWebId']);
      expect(ctxCalls.find(call => call.name === 'ldp.remote.store').params).not.toHaveProperty('dataset');
    }
    const { ctxCalls } = await run(schema, {}, { accountExists: false });
    expect(ctxCalls).toEqual([]);
  });

  test('patch is exact, idempotent and refuses drift', () => {
    // node_modules may already be patched by postinstall; recover the pinned upstream text.
    // The combined local write patch edits inside this patch's text, so undo it first.
    const source = fs
      .readFileSync(FILE, 'utf8')
      .replace(combined.SYNC_AFTER, () => combined.SYNC_BEFORE)
      .replace(AFTER, () => BEFORE);
    expect(source).not.toContain(MARKER);
    const once = patchSynchronizer(source);
    expect(once.changed).toBe(true);
    expect(patchSynchronizer(once.source).changed).toBe(false);
    expect(() =>
      patchSynchronizer(source.replace('mirrorGraph: this.settings.mirrorGraph,', 'mirrorGraph: true,'))
    ).toThrow(/refusing patch/u);
    expect(() => patchSynchronizer(once.source.replace('apdmDatasetParam = apdmDataset', 'x = apdmDataset'))).toThrow(
      /drifted/u
    );
  });
});
