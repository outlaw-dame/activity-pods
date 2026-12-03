'use strict';

const fs = require('fs');
const path = require('path');
const { ServiceBroker } = require('moleculer');

const LocalWriteService = require('../services/apdm-local-write.service');
const patch = require('../scripts/patch-semapps-activitypub-combined-local-write');

const BASE = 'https://pod.example/';
const ACTIVITY = {
  '@context': 'https://www.w3.org/ns/activitystreams',
  id: 'https://pod.example/alice/data/activities/1',
  type: 'Create',
  actor: 'https://pod.example/alice',
  object: 'https://pod.example/alice/data/notes/1'
};
const BOB = 'https://pod.example/bob';
const INBOX = 'https://pod.example/bob/inbox';
const CONTAINER = 'https://pod.example/bob/data/as/activity';
const ACL_GRAPH = 'http://semapps.org/webacl';

function startBroker({ exists = {}, remote = true } = {}) {
  const calls = [];
  const events = [];
  const broker = new ServiceBroker({ logger: false });
  broker.createService({
    name: 'ldp.remote',
    actions: {
      isRemote(ctx) {
        calls.push(['isRemote', ctx.params]);
        return ctx.params.resourceUri.startsWith('https://pod.example/alice/') ? remote : false;
      }
    }
  });
  broker.createService({
    name: 'triplestore',
    actions: {
      query(ctx) {
        calls.push(['query', ctx.params]);
        const flag = value => ({ termType: 'Literal', value: String(value) });
        const row = {};
        for (const [, name] of ctx.params.query.matchAll(/AS \?(\w+)\)/gu)) {
          const base = name.replace(/^i\d+_/u, '');
          row[name] = flag(
            base === 'resource'
              ? (exists.resource ?? false) || (exists.storedResources || []).includes(name)
              : base.startsWith('collection')
                ? (exists.collection ?? true)
                : (exists.container ?? true)
          );
        }
        return [row];
      },
      update(ctx) {
        calls.push(['update', ctx.params]);
      }
    }
  });
  broker.createService({
    name: 'jsonld.parser',
    actions: {
      toRDF(ctx) {
        calls.push(['toRDF', ctx.params]);
        return `<${ctx.params.input.id}> <https://www.w3.org/ns/activitystreams#actor> <${ctx.params.input.actor}> .\n`;
      }
    }
  });
  broker.createService({ name: 'jsonld.context', actions: { get: () => 'https://www.w3.org/ns/activitystreams' } });
  broker.createService({ name: 'webacl.resource', settings: { graphName: ACL_GRAPH, baseUrl: BASE } });
  broker.createService({
    name: 'listener',
    events: {
      'activitypub.collection.added': ctx => events.push(['collection.added', ctx.params]),
      'ldp.remote.stored': ctx => events.push(['remote.stored', ctx.params]),
      'webacl.resource.created': ctx => events.push(['webacl.created', ctx.params]),
      'ldp.container.attached': ctx => events.push(['container.attached', ctx.params])
    }
  });
  broker.createService(LocalWriteService);
  return { broker, calls, events };
}

const OUTBOX_FILE = path.join(
  path.dirname(require.resolve('@semapps/activitypub/package.json')),
  'services',
  'activitypub',
  'subservices',
  'outbox.js'
);
const upstreamOutboxForMerge = () =>
  [
    [patch.AFTER, patch.BEFORE],
    [patch.ACCOUNT_AFTER, patch.ACCOUNT_BEFORE],
    ...patch.MERGE_EDITS.map(([before, after]) => [after, before])
  ].reduce((source, [after, before]) => source.replace(after, () => before), fs.readFileSync(OUTBOX_FILE, 'utf8'));

const store = (broker, extra = {}) =>
  broker.call(
    'apdm.local-write.storeAndLink',
    { resource: ACTIVITY, webId: BOB, dataset: 'bob', collectionUris: [INBOX], containerUris: [CONTAINER], ...extra },
    { meta: { dataset: 'bob' } }
  );

describe('apdm.local-write.storeAndLink', () => {
  afterEach(() => {
    delete process.env[patch.ENV];
  });

  test('a new activity costs one probe and one atomic update, with the upstream events in order', async () => {
    const { broker, calls, events } = startBroker();
    await broker.start();
    try {
      const result = await store(broker);
      expect(result.handled).toBe(true);
      expect(calls.filter(([name]) => name === 'query')).toHaveLength(1);
      const updates = calls.filter(([name]) => name === 'update');
      expect(updates).toHaveLength(1);
      const { query, dataset, webId } = updates[0][1];
      expect(dataset).toBe('bob');
      expect(webId).toBe('system');
      expect(query).toContain(`<${ACTIVITY.id}> <https://www.w3.org/ns/activitystreams#actor>`);
      expect(query).toContain(
        `INSERT DATA { <${INBOX}> <https://www.w3.org/ns/activitystreams#items> <${ACTIVITY.id}> }`
      );
      expect(query).toContain(`INSERT DATA { <${CONTAINER}> <http://www.w3.org/ns/ldp#contains> <${ACTIVITY.id}> }`);
      expect(query).toContain(`GRAPH <${ACL_GRAPH}>`);
      expect(query).toContain(
        '<https://pod.example/_acl/alice/data/activities/1#Read> <http://www.w3.org/ns/auth/acl#agent> <https://pod.example/bob>.'
      );
      await new Promise(resolve => setTimeout(resolve, 10));
      expect(events.map(([name]) => name)).toEqual([
        'collection.added',
        'remote.stored',
        'webacl.created',
        'container.attached'
      ]);
      expect(events[0][1]).toEqual({ collectionUri: INBOX, itemUri: ACTIVITY.id });
      expect(events[1][1]).toMatchObject({
        resourceUri: ACTIVITY.id,
        dataset: 'bob',
        mirrorGraph: false,
        keepInSync: false,
        webId: BOB,
        // The container is invalidated once, by container.attached, not a second time from remote.stored.
        apdmContainerUris: []
      });
      expect(events[2][1]).toEqual({ uri: ACTIVITY.id, created: true });
      expect(events[3][1]).toEqual({ containerUri: CONTAINER, resourceUri: ACTIVITY.id, webId: BOB, dataset: 'bob' });
    } finally {
      await broker.stop();
    }
  });

  test('two concurrent writes of the same activity to the same Pod run one after the other', async () => {
    const { broker, calls } = startBroker();
    await broker.start();
    try {
      await Promise.all([store(broker), store(broker)]);
      const order = calls.filter(([name]) => name === 'query' || name === 'update').map(([name]) => name);
      // The second probe runs after the first update, so it can see what was stored.
      expect(order).toEqual(['query', 'update', 'query', 'update']);
    } finally {
      await broker.stop();
    }
  });

  test('storeAndLinkMany writes an object and its activity in one probe and one update', async () => {
    const { broker, calls, events } = startBroker();
    await broker.start();
    try {
      const note = { ...ACTIVITY, id: 'https://pod.example/alice/data/notes/1', type: 'Note', actor: undefined };
      const result = await broker.call(
        'apdm.local-write.storeAndLinkMany',
        {
          webId: BOB,
          dataset: 'bob',
          items: [
            { resource: note, containerUris: ['https://pod.example/bob/data/as/note'] },
            { resource: ACTIVITY, collectionUris: [INBOX], containerUris: [CONTAINER] }
          ]
        },
        { meta: { dataset: 'bob' } }
      );
      expect(result.handled).toBe(true);
      expect(calls.filter(([name]) => name === 'query')).toHaveLength(1);
      expect(calls.find(([name]) => name === 'query')[1].query).toContain('AS ?i1_collection0)');
      const updates = calls.filter(([name]) => name === 'update');
      expect(updates).toHaveLength(1);
      expect(updates[0][1].query).toContain(
        `<https://pod.example/bob/data/as/note> <http://www.w3.org/ns/ldp#contains> <${note.id}>`
      );
      expect(updates[0][1].query).toContain(
        `<${INBOX}> <https://www.w3.org/ns/activitystreams#items> <${ACTIVITY.id}>`
      );
      await new Promise(resolve => setTimeout(resolve, 10));
      expect(events.map(([name, params]) => `${name}:${params.resourceUri || params.itemUri || params.uri}`)).toEqual([
        `remote.stored:${note.id}`,
        `webacl.created:${note.id}`,
        `container.attached:${note.id}`,
        `collection.added:${ACTIVITY.id}`,
        `remote.stored:${ACTIVITY.id}`,
        `webacl.created:${ACTIVITY.id}`,
        `container.attached:${ACTIVITY.id}`
      ]);
    } finally {
      await broker.stop();
    }
  });

  test('storeAndLinkMany writes nothing when any item is already stored', async () => {
    const { broker, calls, events } = startBroker({ exists: { storedResources: ['i1_resource'] } });
    await broker.start();
    try {
      const note = { ...ACTIVITY, id: 'https://pod.example/alice/data/notes/1', type: 'Note' };
      const result = await broker.call(
        'apdm.local-write.storeAndLinkMany',
        {
          webId: BOB,
          dataset: 'bob',
          items: [
            { resource: note, containerUris: ['https://pod.example/bob/data/as/note'] },
            { resource: ACTIVITY, collectionUris: [INBOX], containerUris: [CONTAINER] }
          ]
        },
        { meta: { dataset: 'bob' } }
      );
      expect(result).toEqual({ handled: false, reason: 'already-stored' });
      expect(calls.filter(([name]) => name === 'update')).toHaveLength(0);
      expect(events).toHaveLength(0);
    } finally {
      await broker.stop();
    }
  });

  test('merge registry: outbox registers the activity, skips merged recipients and clears it', () => {
    const outbox = patch.patchOutbox(upstreamOutboxForMerge()).source;
    expect(outbox).toContain("Symbol.for('semapps-atproto.apdm.merged-local-delivery')");
    expect(outbox).toContain('if (apdmMergeEntry && apdmMergeEntry.delivered.has(recipientUri)) {');
    expect(outbox).toContain('if (apdmMergeEntry) globalThis[apdmMergeRegistryKey].delete(activity.id);');
  });

  test('the N-Quads of one resource are computed once for all followers', async () => {
    const { broker, calls } = startBroker();
    await broker.start();
    try {
      await store(broker);
      await store(broker, {
        webId: 'https://pod.example/carol',
        dataset: 'carol',
        collectionUris: ['https://pod.example/carol/inbox'],
        containerUris: []
      });
      expect(calls.filter(([name]) => name === 'toRDF')).toHaveLength(1);
      expect(calls.filter(([name]) => name === 'update')).toHaveLength(2);
    } finally {
      await broker.stop();
    }
  });

  test.each([
    ['already-stored', { exists: { resource: true } }, {}],
    ['missing-collection', { exists: { collection: false } }, {}],
    ['missing-container', { exists: { container: false } }, {}],
    ['local-resource', { remote: false }, {}],
    ['foreign-collection', {}, { collectionUris: ['https://pod.example/carol/inbox'] }],
    ['unsafe-iri', {}, { containerUris: ['https://pod.example/bob/x> } ; DROP ALL ; #'] }],
    ['tombstone', {}, { resource: { ...ACTIVITY, type: 'Tombstone' } }]
  ])('declines (%s) before writing anything', async (reason, options, extra) => {
    const { broker, calls, events } = startBroker(options);
    await broker.start();
    try {
      expect(await store(broker, extra)).toEqual({ handled: false, reason });
      expect(calls.filter(([name]) => name === 'update')).toHaveLength(0);
      expect(events).toHaveLength(0);
    } finally {
      await broker.stop();
    }
  });

  test('findAccountsByWebIds resolves all recipients in one query and leaves ambiguous ones out', async () => {
    const { broker, calls } = startBroker();
    broker.createService({
      name: 'auth.account',
      created() {
        this.adapter = { dataset: 'settings', ontology: 'http://semapps.org/ns/core#', type: 'AuthAccount' };
      }
    });
    await broker.start();
    try {
      const lit = value => ({ termType: 'Literal', value });
      const queries = [];
      const local = broker.getLocalService('apdm.local-write');
      const ctxCall = jest.fn(async (name, params) => {
        queries.push(params);
        return [
          { webId: lit('https://pod.example/bob'), username: lit('bob') },
          { webId: lit('https://pod.example/carol'), username: lit('carol') },
          { webId: lit('https://pod.example/dup'), username: lit('dup1') },
          { webId: lit('https://pod.example/dup'), username: lit('dup2') }
        ];
      });
      const result = await local.schema.actions.findAccountsByWebIds.handler.call(local, {
        params: {
          webIds: [
            'https://pod.example/bob',
            'https://pod.example/carol',
            'https://pod.example/dup',
            'https://pod.example/none'
          ]
        },
        call: ctxCall
      });
      expect(ctxCall).toHaveBeenCalledTimes(1);
      expect(queries[0].dataset).toBe('settings');
      expect(queries[0].query).toContain('VALUES ?webId { "https://pod.example/bob" "https://pod.example/carol"');
      expect(result).toEqual({
        'https://pod.example/bob': { webId: 'https://pod.example/bob', username: 'bob' },
        'https://pod.example/carol': { webId: 'https://pod.example/carol', username: 'carol' }
      });
      expect(calls).toHaveLength(0);
    } finally {
      await broker.stop();
    }
  });

  test('kill switch declines without any call', async () => {
    process.env[patch.ENV] = 'false';
    const { broker, calls } = startBroker();
    await broker.start();
    try {
      expect(await store(broker)).toEqual({ handled: false, reason: 'disabled' });
      expect(calls).toHaveLength(0);
    } finally {
      await broker.stop();
    }
  });
});

describe('combined local write patch', () => {
  const OUTBOX = path.join(
    path.dirname(require.resolve('@semapps/activitypub/package.json')),
    'services',
    'activitypub',
    'subservices',
    'outbox.js'
  );
  const SYNC = path.join(path.dirname(require.resolve('@semapps/sync/package.json')), 'services', 'synchronizer.js');

  // node_modules may already be patched by postinstall; recover the text this patch expects.
  const upstreamOutbox = () =>
    fs
      .readFileSync(OUTBOX, 'utf8')
      .replace(patch.AFTER, () => patch.BEFORE)
      .replace(patch.ACCOUNT_AFTER, () => patch.ACCOUNT_BEFORE)
      .replace(patch.MERGE_EDITS[0][1], () => patch.MERGE_EDITS[0][0])
      .replace(patch.MERGE_EDITS[1][1], () => patch.MERGE_EDITS[1][0])
      .replace(patch.MERGE_EDITS[2][1], () => patch.MERGE_EDITS[2][0]);
  const CACHE = path.join(path.dirname(require.resolve('@semapps/ldp/package.json')), 'services', 'cache', 'index.js');

  test('LDP cache patch is exact and idempotent', () => {
    const source = fs.readFileSync(CACHE, 'utf8').replace(patch.CACHE_AFTER, () => patch.CACHE_BEFORE);
    expect(source).not.toContain(patch.CACHE_MARKER);
    const once = patch.patchCache(source);
    expect(once.changed).toBe(true);
    expect(once.source).toContain('`ldp.resource.get:${resourceUri}**`');
    expect(patch.patchCache(once.source).changed).toBe(false);
  });

  test('outbox account lookup patch keeps findByWebId for any recipient the batch did not resolve', () => {
    const once = patch.patchOutbox(upstreamOutbox()).source;
    expect(once).toContain("'apdm.local-write.findAccountsByWebIds'");
    expect(once).toContain(": await ctx.call('auth.account.findByWebId', { webId: recipientUri });");
    expect(() => patch.patchOutbox(once.replace(patch.AFTER, () => patch.BEFORE))).toThrow(/half applied/u);
  });

  test('outbox patch is exact, idempotent and refuses drift', () => {
    const source = upstreamOutbox();
    expect(source).not.toContain(patch.MARKER);
    const once = patch.patchOutbox(source);
    expect(once.changed).toBe(true);
    expect(once.source).toContain("'apdm.local-write.storeAndLink'");
    expect(patch.patchOutbox(once.source).changed).toBe(false);
    expect(() => patch.patchOutbox(source.replace(patch.BEFORE, ''))).toThrow(/refusing patch/u);
    expect(() => patch.patchOutbox(`${once.source}\n${patch.BEFORE}`)).toThrow(/drifted/u);
  });

  test('synchronizer patch is exact, idempotent and refuses drift', () => {
    const source = fs.readFileSync(SYNC, 'utf8').replace(patch.SYNC_AFTER, () => patch.SYNC_BEFORE);
    expect(source).not.toContain(patch.MARKER);
    const once = patch.patchSynchronizer(source);
    expect(once.changed).toBe(true);
    expect(once.source).toContain('if (apdmResult && apdmResult.handled) continue;');
    expect(patch.patchSynchronizer(once.source).changed).toBe(false);
    expect(() => patch.patchSynchronizer(source.replace(patch.SYNC_BEFORE, ''))).toThrow(/refusing patch/u);
  });

  test('the upstream calls stay in place for every declined case', () => {
    const outbox = patch.patchOutbox(upstreamOutbox()).source;
    const fallback = outbox.slice(outbox.indexOf('if (!apdmCombinedHandled) {'));
    for (const call of ["'activitypub.collection.add'", "'ldp.remote.store'", "'activitypub.activity.attach'"]) {
      expect(fallback).toContain(call);
    }
  });
});

describe('combined local write falls back when it throws', () => {
  const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor;
  const failing = new Error('Fuseki said no');

  test('outbox: a throwing storeAndLink still runs the upstream collection.add, remote.store and attach', async () => {
    const calls = [];
    const self = {
      settings: { podProvider: true },
      logger: { warn: jest.fn() },
      broker: {
        getLocalService: () => ({}),
        call: jest.fn(async action => {
          calls.push(action);
          if (action === 'activitypub.activity.getContainerUri') return 'http://localhost:3000/bob/data/as/activity';
          if (action === 'apdm.local-write.storeAndLink') throw failing;
          return undefined;
        })
      }
    };
    const run = new AsyncFunction(
      'activity',
      'recipientUri',
      'recipientInbox',
      'dataset',
      'objectIdToCurrent',
      patch.AFTER
    );
    const activity = { id: 'http://localhost:3000/alice/data/as/activity/1', type: 'Create', object: 'x' };
    await run.call(self, activity, 'http://localhost:3000/bob', 'http://localhost:3000/bob/inbox', 'bob', a => a);
    expect(calls).toEqual(
      expect.arrayContaining([
        'apdm.local-write.storeAndLink',
        'activitypub.collection.add',
        'ldp.remote.store',
        'activitypub.activity.attach'
      ])
    );
    expect(self.logger.warn).toHaveBeenCalledWith(expect.stringContaining('Fuseki said no'));
  });

  test('synchronizer: a throwing merged or single combined write falls through to ldp.remote.store', async () => {
    for (const failingAction of ['apdm.local-write.storeAndLinkMany', 'apdm.local-write.storeAndLink']) {
      const calls = [];
      const registry = new Map();
      const activityId = 'https://remote.example/activities/1';
      registry.set(activityId, {
        resource: { id: activityId, type: 'Create' },
        recipients: new Set(['http://localhost:3000/bob']),
        delivered: new Set()
      });
      globalThis[Symbol.for('semapps-atproto.apdm.merged-local-delivery')] = registry;
      const ctx = {
        call: jest.fn(async action => {
          calls.push(action);
          if (action === 'type-registrations.findContainersUris') return ['http://localhost:3000/bob/data/as/note'];
          if (action === 'activitypub.actor.getCollectionUri') return 'http://localhost:3000/bob/inbox';
          if (action === 'activitypub.activity.getContainerUri') return 'http://localhost:3000/bob/data/as/activity';
          if (action === failingAction) throw failing;
          if (action === 'apdm.local-write.storeAndLinkMany') return { handled: false };
          return { stored: true };
        })
      };
      const self = {
        settings: {
          mirrorGraph: false,
          synchronizeContainers: false,
          attachToLocalContainers: true,
          podProvider: true
        },
        logger: { warn: jest.fn() },
        isLocal: () => false,
        broker: { getLocalService: () => ({}) }
      };
      const body = `for (const recipientUri of ['http://localhost:3000/bob']) {\n${patch.SYNC_AFTER}\n} : { resource, webId: recipientUri, ...apdmDatasetParam });\n}\n}`;
      const run = new AsyncFunction(
        'ctx',
        'activity',
        'resource',
        'resourceUri',
        'apdmDataset',
        'apdmDatasetParam',
        body
      );
      const resource = { id: 'https://remote.example/notes/1', type: 'Note' };
      await run.call(self, ctx, { id: activityId, '@context': {} }, resource, resource.id, 'bob', { dataset: 'bob' });
      expect(calls).toContain(failingAction);
      expect(calls[calls.length - 1]).toBe('ldp.remote.store');
      expect(self.logger.warn).toHaveBeenCalledWith(expect.stringContaining('Fuseki said no'));
      delete globalThis[Symbol.for('semapps-atproto.apdm.merged-local-delivery')];
    }
  });
});
