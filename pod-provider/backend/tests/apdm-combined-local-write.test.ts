'use strict';

jest.mock('@semapps/crypto', () => ({ credentialsContext: [] }));

const { ServiceBroker } = require('moleculer');
const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch.ts');
const {
  pristine,
  patchedChain,
  loadPatchedModule,
  createOutboxHarness,
  callsTo
} = require('./support/apdm-semapps-1.3.6');
import type { Context, ServiceBroker as MoleculerServiceBroker } from 'moleculer';

const { ApdmLocalWriteService: LocalWriteService } = require('../services/apdm-local-write.service.mts');
const patch = require('../scripts/patch-semapps-activitypub-combined-local-write.ts');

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

/** What the stubbed triplestore probe reports as already there. */
interface ExistingState {
  resource?: boolean;
  storedResources?: string[];
  collection?: boolean;
  container?: boolean;
}

/** What apdm.local-write.storeAndLink answers. */
type StoreOutcome = { handled: false; reason: string } | { handled: true; resources: unknown[] };

/** A merged local delivery, as the patched SemApps code shares it through a globalThis slot. */
interface MergeEntry {
  resource: unknown;
  fingerprint?: unknown;
  recipients: Set<string>;
  delivered: Set<string>;
  apdmLocalRefs?: number;
  apdmInboundRefs?: number;
}

/** A broker cacher stand-in that records what it was asked to clean. */
interface FakeCacher {
  cleaned: unknown[];
  cleanByUri?(action: string, uri: string): void;
  clean?(keys: string[]): void;
}

/** One call the synchronizer made through its context. */
interface RecordedCall {
  action: string;
  // Moleculer action params: each action takes its own shape.
  params: any;
  options: unknown;
}

/** The synchronizer service instance: its settings plus its methods bound to it. */
interface SynchronizerSelf {
  settings: Record<string, boolean>;
  logger: { warn: jest.Mock };
  broker: { getLocalService: () => object };
  [method: string]: unknown;
}

interface RunOptions {
  failing?: string;
  merged?: boolean;
  respond?: Record<string, (params: unknown) => unknown>;
  entryActivity?: Record<string, unknown>;
}

function startBroker({ exists = {}, remote = true }: { exists?: ExistingState; remote?: boolean } = {}) {
  // Moleculer action and event params: each takes its own shape.
  const calls: [name: string, params: any][] = [];
  const events: [name: string, params: any][] = [];
  const broker = new ServiceBroker({ logger: false });
  broker.createService({
    name: 'ldp.remote',
    actions: {
      isRemote(ctx: Context<{ resourceUri: string }>) {
        calls.push(['isRemote', ctx.params]);
        return ctx.params.resourceUri.startsWith('https://pod.example/alice/') ? remote : false;
      }
    }
  });
  broker.createService({
    name: 'triplestore',
    actions: {
      query(ctx: Context<{ query: string }>) {
        calls.push(['query', ctx.params]);
        const flag = (value: unknown) => ({ termType: 'Literal', value: String(value) });
        const row: Record<string, { termType: string; value: string }> = {};
        // The pattern has one group, which matches whenever the pattern does.
        for (const [, name] of ctx.params.query.matchAll(/AS \?(\w+)\)/gu) as Iterable<[string, string]>) {
          const base = name.replace(/^i\d+_/u, '');
          row[name] = flag(
            base === 'resource'
              ? (exists.resource ?? false) || (exists.storedResources || []).includes(name)
              : base.startsWith('collection')
                ? exists.collection ?? true
                : exists.container ?? true
          );
        }
        return [row];
      },
      update(ctx: Context) {
        calls.push(['update', ctx.params]);
      }
    }
  });
  broker.createService({
    name: 'jsonld.parser',
    actions: {
      toRDF(ctx: Context<{ input: { id: string; actor: string } }>) {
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
      'activitypub.collection.added': (ctx: Context) => events.push(['collection.added', ctx.params]),
      'ldp.remote.stored': (ctx: Context) => events.push(['remote.stored', ctx.params]),
      'webacl.resource.created': (ctx: Context) => events.push(['webacl.created', ctx.params]),
      'ldp.container.attached': (ctx: Context) => events.push(['container.attached', ctx.params])
    }
  });
  broker.createService(LocalWriteService);
  return { broker, calls, events };
}

const store = (broker: MoleculerServiceBroker, extra: Record<string, unknown> = {}) =>
  broker.call<StoreOutcome, Record<string, unknown>>(
    'apdm.local-write.storeAndLink',
    { resource: ACTIVITY, webId: BOB, dataset: 'bob', collectionUris: [INBOX], containerUris: [CONTAINER], ...extra },
    { meta: { dataset: 'bob' } }
  );

describe('apdm.local-write.storeAndLink', () => {
  afterEach(() => {
    delete process.env[patch.ENV];
  });

  test('publicRead adds the anonymous read right to the same update, on the same #Read node', async () => {
    const { broker, calls } = startBroker();
    await broker.start();
    try {
      const result = await store(broker, { publicRead: true });
      expect(result.handled).toBe(true);
      const updates = calls.filter(([name]) => name === 'update');
      expect(updates).toHaveLength(1);
      const { query } = updates[0]![1];
      const node = '<https://pod.example/_acl/alice/data/activities/1#Read>';
      expect(query).toContain(`${node} <http://www.w3.org/ns/auth/acl#agent> <https://pod.example/bob>.`);
      expect(query).toContain(`${node} <http://www.w3.org/ns/auth/acl#agentClass> <http://xmlns.com/foaf/0.1/Agent>.`);
      // One authorization node, declared once (as webacl.resource.addRights would leave it).
      expect(query.split(`${node} <http://www.w3.org/1999/02/22-rdf-syntax-ns#type>`).length - 1).toBe(1);
    } finally {
      await broker.stop();
    }
  });

  test('without publicRead no anonymous right is written', async () => {
    const { broker, calls } = startBroker();
    await broker.start();
    try {
      await store(broker);
      const { query } = calls.find(([name]) => name === 'update')![1];
      expect(query).not.toContain('http://xmlns.com/foaf/0.1/Agent');
    } finally {
      await broker.stop();
    }
  });

  test('publicRead clears the rights cache of the new resource, as the addRights event would', async () => {
    const { broker } = startBroker();
    broker.cacher = { clean: async () => {} };
    const invalidated: unknown[] = [];
    broker.createService({
      name: 'webacl.cache',
      actions: { invalidateResourceRights: (ctx: Context) => invalidated.push(ctx.params) }
    });
    await broker.start();
    try {
      await store(broker, { publicRead: true });
      expect(invalidated).toEqual([{ uri: ACTIVITY.id, specificUriOnly: true }]);
      invalidated.length = 0;
      await store(broker, { resource: { ...ACTIVITY, id: 'https://pod.example/alice/data/activities/2' } });
      expect(invalidated).toEqual([]);
    } finally {
      await broker.stop();
    }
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
      const { query, dataset, webId } = updates[0]![1];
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
      expect(events[0]![1]).toEqual({ collectionUri: INBOX, itemUri: ACTIVITY.id });
      expect(events[1]![1]).toMatchObject({
        resourceUri: ACTIVITY.id,
        dataset: 'bob',
        mirrorGraph: false,
        keepInSync: false,
        webId: BOB,
        // The container is invalidated once, by container.attached, not a second time from remote.stored.
        apdmContainerUris: []
      });
      expect(events[2]![1]).toEqual({ uri: ACTIVITY.id, created: true });
      expect(events[3]![1]).toEqual({ containerUri: CONTAINER, resourceUri: ACTIVITY.id, webId: BOB, dataset: 'bob' });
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
      expect(calls.find(([name]) => name === 'query')![1].query).toContain('AS ?i1_collection0)');
      const updates = calls.filter(([name]) => name === 'update');
      expect(updates).toHaveLength(1);
      expect(updates[0]![1].query).toContain(
        `<https://pod.example/bob/data/as/note> <http://www.w3.org/ns/ldp#contains> <${note.id}>`
      );
      expect(updates[0]![1].query).toContain(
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

  test('storeAndLinkMany stores a Create with a link to the post written in the same update, not a second copy', async () => {
    const { broker, calls } = startBroker();
    await broker.start();
    try {
      const note = {
        '@context': ACTIVITY['@context'],
        id: 'https://pod.example/alice/data/notes/7',
        type: 'Note',
        content: 'hi'
      };
      // The Create as the inbox folds it (SemApps objectIdToCurrent): the post's fields under a blank node.
      const folded = { ...ACTIVITY, object: { type: 'Note', content: 'hi', current: note.id } };
      const result = await broker.call(
        'apdm.local-write.storeAndLinkMany',
        {
          webId: BOB,
          dataset: 'bob',
          items: [
            { resource: note, containerUris: ['https://pod.example/bob/data/as/note'] },
            { resource: folded, collectionUris: [INBOX], containerUris: [CONTAINER] }
          ]
        },
        { meta: { dataset: 'bob' } }
      );
      expect(result.handled).toBe(true);
      const activityInput = calls
        .filter(([name]) => name === 'toRDF')
        .map(([, p]) => p.input)
        .find(i => i.id === ACTIVITY.id);
      expect(activityInput.object).toBe(note.id);
      expect(activityInput['http://activitypods.org/ns/core#objectStoredSeparately']).toBe(true);
      // The caller's items are left as they were.
      expect(folded.object).toEqual({ type: 'Note', content: 'hi', current: note.id });
    } finally {
      await broker.stop();
    }
  });

  test('storeAndLinkMany keeps the folded post when the off switch is set', async () => {
    const { broker, calls } = startBroker();
    process.env.POD_INBOX_OBJECT_LINK = 'false';
    await broker.start();
    try {
      const note = { '@context': ACTIVITY['@context'], id: 'https://pod.example/alice/data/notes/8', type: 'Note' };
      const folded = { ...ACTIVITY, object: { type: 'Note', current: note.id } };
      await broker.call(
        'apdm.local-write.storeAndLinkMany',
        {
          webId: BOB,
          dataset: 'bob',
          items: [
            { resource: note, containerUris: ['https://pod.example/bob/data/as/note'] },
            { resource: folded, collectionUris: [INBOX], containerUris: [CONTAINER] }
          ]
        },
        { meta: { dataset: 'bob' } }
      );
      const activityInput = calls
        .filter(([name]) => name === 'toRDF')
        .map(([, p]) => p.input)
        .find(i => i.id === ACTIVITY.id);
      expect(activityInput.object).toEqual({ type: 'Note', current: note.id });
    } finally {
      delete process.env.POD_INBOX_OBJECT_LINK;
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
      const lit = (value: string) => ({ termType: 'Literal', value });
      const queries: { dataset: string; query: string }[] = [];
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
      expect(queries[0]!.dataset).toBe('settings');
      expect(queries[0]!.query).toContain('VALUES ?webId { "https://pod.example/bob" "https://pod.example/carol"');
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

describe('combined local write patch (SemApps 1.3.6)', () => {
  const upToSideEffects = () => patchedChain({ until: 'sideEffects' });

  test('outbox patch is exact, idempotent, valid ES module syntax and refuses drift', () => {
    const source = upToSideEffects().outbox;
    expect(source).not.toContain(patch.MARKER);
    const once = patch.patchOutbox(source);
    expect(once.changed).toBe(true);
    expect(() => assertModuleSyntax(once.source, 'test')).not.toThrow();
    expect(once.source).toContain("'apdm.local-write.storeAndLink'");
    expect(once.source).toContain("'apdm.local-write.findAccountsByWebIds'");
    expect(once.source).toContain(": await ctx.call('auth.account.findByWebId', { webId: recipientUri });");
    expect(patch.patchOutbox(once.source).changed).toBe(false);
    expect(() => patch.patchOutbox(source.replace(patch.BEFORE, ''))).toThrow(/refusing patch/u);
    expect(() => patch.patchOutbox(`${once.source}\n${patch.BEFORE}`)).toThrow(/drifted/u);
    expect(() => patch.patchOutbox(once.source.replace(patch.AFTER, () => patch.BEFORE))).toThrow(/drifted/u);
    expect(() => patch.patchOutbox(once.source.replaceAll(patch.MARKER, 'X'))).toThrow(/half applied/u);
    expect(() => patch.patchOutbox(pristine('outbox'))).toThrow(/predecessor/u);
  });

  test('the upstream calls stay in place for every declined case', () => {
    const outbox = patchedChain().outbox;
    const fallback = outbox.slice(outbox.indexOf('if (!apdmCombinedHandled) {'));
    for (const call of ["'activitypub.collection.add'", "'ldp.remote.store'", "'activitypub.activity.attach'"]) {
      expect(fallback).toContain(call);
    }
  });

  test('synchronizer patch is exact, idempotent and refuses drift', () => {
    const source = upToSideEffects().synchronizer;
    const reused = require('../scripts/patch-semapps-sync-create-reuse-dataset.ts').patchSynchronizer(source).source;
    expect(() => patch.patchSynchronizer(source)).toThrow(/dataset reuse patch first/u);
    const once = patch.patchSynchronizer(reused);
    expect(once.changed).toBe(true);
    expect(() => assertModuleSyntax(once.source, 'test')).not.toThrow();
    expect(once.source).toContain(
      "if (!apdmPublicReadStored) {\n                                    // @ts-expect-error TS(2339): Property 'replicatePublicVisibility' does not exist on type '{ matc...\n                                    await this.replicatePublicVisibility(ctx, activity, resourceUri, recipientUri);\n                                }\n                                continue;"
    );
    expect(patch.patchSynchronizer(once.source).changed).toBe(false);
    expect(() => patch.patchSynchronizer(`${once.source}\n${patch.SYNC_BEFORE}`)).toThrow(/drifted/u);
  });

  test('LDP cache patch is exact, idempotent and refuses a changed invalidateResource', () => {
    const source = pristine('ldpCache');
    const once = patch.patchCache(source);
    expect(once.changed).toBe(true);
    expect(() => assertModuleSyntax(once.source, 'test')).not.toThrow();
    expect(once.source).toContain(
      "await cleanCacheByUri(this.broker.cacher, 'ldp.remote.getStored', resourceUri);\n                    for (const containerUri"
    );
    expect(patch.patchCache(once.source).changed).toBe(false);
    expect(() =>
      patch.patchCache(
        source.replace("await cleanCacheByUri(this.broker.cacher, 'ldp.remote.getStored', resourceUri);", '')
      )
    ).toThrow(/refusing patch/u);
    expect(() => patch.patchCache(`${once.source}\n${patch.CACHE_BEFORE}`)).toThrow(/drifted/u);
  });

  test('LDP cache: the storeAndLink hint cleans resource, types and getStored caches with the 1.3.6 key format', async () => {
    const cache = loadPatchedModule('ldpCache', patchedChain().ldpCache);
    const handler = cache.events['ldp.remote.stored'].handler;
    for (const cacher of [
      {
        cleaned: [],
        cleanByUri(action, uri) {
          this.cleaned.push([action, uri]);
        }
      },
      {
        cleaned: [],
        clean(keys) {
          this.cleaned.push(keys);
        }
      }
    ] satisfies FakeCacher[]) {
      const self = { broker: { cacher }, actions: { invalidateResource: jest.fn(), invalidateContainer: jest.fn() } };
      await handler.call(self, {
        params: {
          resourceUri: 'https://remote.example/a/1',
          dataset: 'bob',
          apdmContainerUris: ['https://pod.example/bob/c']
        }
      });
      expect(self.actions.invalidateResource).not.toHaveBeenCalled();
      expect(self.actions.invalidateContainer).toHaveBeenCalledWith(
        { containerUri: 'https://pod.example/bob/c' },
        expect.any(Object)
      );
      const flat = JSON.stringify(cacher.cleaned);
      for (const action of ['ldp.resource.get', 'ldp.resource.getTypes', 'ldp.remote.getStored'])
        expect(flat).toContain(action);
      if (cacher.clean)
        expect(cacher.cleaned[0]).toEqual([
          'ldp.resource.get:https://remote.example/a/1',
          'ldp.resource.get:https://remote.example/a/1|**'
        ]);
    }
    const self = { broker: { cacher: { cleanByUri: jest.fn() } }, actions: { invalidateResource: jest.fn() } };
    await handler.call(self, { params: { resourceUri: 'https://remote.example/a/1', dataset: 'bob' } });
    expect(self.actions.invalidateResource).toHaveBeenCalledWith(
      { resourceUri: 'https://remote.example/a/1', dataset: 'bob' },
      expect.any(Object)
    );
  });
});

describe('combined local write behaviour in the patched 1.3.6 outbox', () => {
  const ALICE_URI = 'https://pod.example/alice';
  const BOB_URI = 'https://pod.example/bob';
  const CAROL_URI = 'https://pod.example/carol';
  const REGISTRY = Symbol.for('semapps-atproto.apdm.merged-local-delivery');
  // The patched SemApps code shares its merge entries through this globalThis slot.
  const shared = globalThis as typeof globalThis & { [REGISTRY]?: Map<string, MergeEntry> };
  // The patched SemApps outbox service schema, loaded from its patched dist source.
  let outbox: any;
  beforeAll(() => {
    outbox = loadPatchedModule('outbox', patchedChain().outbox);
  });
  afterEach(() => {
    delete shared[REGISTRY];
  });
  const activity = (id = 'https://pod.example/alice/data/as/activity/9') => ({
    id,
    type: 'Create',
    actor: ALICE_URI,
    object: 'https://pod.example/alice/data/notes/9'
  });

  test('addToLocalInbox: a handled combined write replaces the three upstream calls', async () => {
    const { service, calls } = createOutboxHarness(outbox, {
      localWrite: true,
      respond: { 'apdm.local-write.storeAndLink': () => ({ handled: true }) }
    });
    await service.addToLocalInbox(BOB_URI, activity(), 'bob');
    const [write] = callsTo(calls, 'apdm.local-write.storeAndLink');
    expect(write.params).toMatchObject({
      webId: BOB_URI,
      dataset: 'bob',
      collectionUris: [`${BOB_URI}/inbox`],
      containerUris: [`${BOB_URI}/data/as/activity`]
    });
    for (const action of [
      'activitypub.collection.add',
      'ldp.remote.store',
      'activitypub.activity.attach',
      'auth.account.findByWebId'
    ]) {
      expect(callsTo(calls, action)).toHaveLength(0);
    }
  });

  test('addToLocalInbox: a declined or throwing combined write runs the upstream calls', async () => {
    for (const respond of [
      () => ({ handled: false }),
      () => {
        throw new Error('Fuseki said no');
      }
    ]) {
      const { service, calls } = createOutboxHarness(outbox, {
        localWrite: true,
        respond: { 'apdm.local-write.storeAndLink': respond }
      });
      service.logger.warn = jest.fn();
      await service.addToLocalInbox(BOB_URI, activity(), 'bob');
      for (const action of ['activitypub.collection.add', 'ldp.remote.store', 'activitypub.activity.attach']) {
        expect(callsTo(calls, action)).toHaveLength(1);
      }
    }
  });

  test('addToLocalInbox: kill switch and transient activities never use the combined write', async () => {
    process.env[patch.ENV] = 'false';
    try {
      const { service, calls } = createOutboxHarness(outbox, { localWrite: true });
      await service.addToLocalInbox(BOB_URI, activity(), 'bob');
      expect(callsTo(calls, 'apdm.local-write.storeAndLink')).toHaveLength(0);
      expect(callsTo(calls, 'ldp.remote.store')).toHaveLength(1);
    } finally {
      delete process.env[patch.ENV];
    }
    const { service, calls, emitted } = createOutboxHarness(outbox, { localWrite: true });
    await service.addToLocalInbox(BOB_URI, activity(`${ALICE_URI}/data/notes/9#create`), 'bob');
    expect(callsTo(calls, 'apdm.local-write.storeAndLink')).toHaveLength(0);
    expect(callsTo(calls, 'ldp.remote.store')).toHaveLength(0);
    expect(emitted.map(([event]: [string, ...unknown[]]) => event)).toContain('activitypub.collection.added');
  });

  test('outbox.post resolves its local recipients in one query and skips the sender', async () => {
    const { service, calls, ctx } = createOutboxHarness(outbox, {
      localWrite: true,
      recipients: [ALICE_URI, BOB_URI, CAROL_URI, 'https://remote.example/dan'],
      respond: { 'apdm.local-write.findAccountsByWebIds': () => ({ [BOB_URI]: { webId: BOB_URI, username: 'bob' } }) }
    });
    const previous = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      await outbox.actions.post.handler.call(
        service,
        ctx({ collectionUri: `${ALICE_URI}/outbox`, '@context': 'c', type: 'Note' })
      );
    } finally {
      process.env.NODE_ENV = previous;
    }
    expect(callsTo(calls, 'apdm.local-write.findAccountsByWebIds')[0].params.webIds).toEqual([BOB_URI, CAROL_URI]);
    expect(
      callsTo(calls, 'auth.account.findByWebId').map((call: { params: { webId: string } }) => call.params.webId)
    ).toEqual([CAROL_URI]);
  });

  test('per-recipient jobs share one counted merge entry; a merged recipient is not written twice', async () => {
    const act = activity();
    const seenDuringSideEffects: [string | undefined, number | undefined, string[]][] = [];
    const { service, calls } = createOutboxHarness(outbox, {
      localWrite: true,
      respond: {
        'activitypub.side-effects.processInbox': async (params: { recipients: string[] }) => {
          const entry = shared[REGISTRY]!.get(act.id)!;
          seenDuringSideEffects.push([params.recipients[0], entry.apdmLocalRefs, [...entry.recipients]]);
          // The synchronizer stores Bob's copy together with the post's object.
          if (params.recipients[0] === BOB_URI) entry.delivered.add(BOB_URI);
          await new Promise(resolve => setTimeout(resolve, 5));
        },
        'apdm.local-write.storeAndLink': () => ({ handled: true })
      }
    });
    await Promise.all([
      service.localPostToRecipient(BOB_URI, act, 'bob'),
      service.localPostToRecipient(CAROL_URI, act, 'carol')
    ]);
    expect(seenDuringSideEffects).toEqual([
      [BOB_URI, 1, [BOB_URI]],
      [CAROL_URI, 2, [BOB_URI, CAROL_URI]]
    ]);
    expect(
      callsTo(calls, 'apdm.local-write.storeAndLink').map((call: { params: { webId: string } }) => call.params.webId)
    ).toEqual([CAROL_URI]);
    expect(shared[REGISTRY]!.has(act.id)).toBe(false);
  });

  test('a failing per-recipient job releases its merge entry and rethrows for Bull to retry', async () => {
    const act = activity();
    const { service } = createOutboxHarness(outbox, {
      localWrite: true,
      respond: {
        'activitypub.side-effects.processInbox': () => {
          throw new Error('processor failed');
        }
      }
    });
    await expect(service.localPostToRecipient(BOB_URI, act, 'bob')).rejects.toThrow('processor failed');
    expect(shared[REGISTRY]!.has(act.id)).toBe(false);
  });

  test('per-recipient jobs do not join an entry registered for another body with the same id', async () => {
    const act = activity();
    const first = { ...act, object: 'https://pod.example/alice/data/notes/other' };
    shared[REGISTRY] = new Map();
    let checked = false;
    const { service: firstService } = createOutboxHarness(outbox, {
      localWrite: true,
      respond: {
        'activitypub.side-effects.processInbox': async () => {
          // While the first job's entry is live, a job for a different body with the same id arrives.
          const entry = shared[REGISTRY]!.get(act.id)!;
          const { service, calls } = createOutboxHarness(outbox, {
            localWrite: true,
            respond: { 'apdm.local-write.storeAndLink': () => ({ handled: true }) }
          });
          await service.localPostToRecipient(CAROL_URI, act, 'carol');
          expect(entry.recipients.has(CAROL_URI)).toBe(false);
          expect(entry.apdmLocalRefs).toBe(1);
          expect(callsTo(calls, 'apdm.local-write.storeAndLink')).toHaveLength(1);
          checked = true;
        },
        'apdm.local-write.storeAndLink': () => ({ handled: true })
      }
    });
    await firstService.localPostToRecipient(BOB_URI, first, 'bob');
    expect(checked).toBe(true);
    expect(shared[REGISTRY]!.has(act.id)).toBe(false);
  });

  test('per-recipient jobs leave an entry registered by another path alone', async () => {
    const act = activity();
    const foreign: MergeEntry = { resource: act, recipients: new Set(), delivered: new Set(), apdmInboundRefs: 1 };
    shared[REGISTRY] = new Map([[act.id, foreign]]);
    const { service, calls } = createOutboxHarness(outbox, {
      localWrite: true,
      respond: { 'apdm.local-write.storeAndLink': () => ({ handled: true }) }
    });
    await service.localPostToRecipient(BOB_URI, act, 'bob');
    expect(shared[REGISTRY]!.get(act.id)).toBe(foreign);
    expect(foreign.recipients.size).toBe(0);
    expect(callsTo(calls, 'apdm.local-write.storeAndLink')).toHaveLength(1);
  });

  test('direct localPost registers one entry, skips merged recipients and clears it', async () => {
    const act = activity();
    const { service, calls } = createOutboxHarness(outbox, {
      localWrite: true,
      respond: {
        'activitypub.side-effects.processInbox': () => shared[REGISTRY]!.get(act.id)!.delivered.add(BOB_URI),
        'apdm.local-write.storeAndLink': () => ({ handled: true })
      }
    });
    await expect(service.localPost([BOB_URI, CAROL_URI], act)).resolves.toEqual({
      success: [BOB_URI, CAROL_URI],
      failures: []
    });
    expect(
      callsTo(calls, 'apdm.local-write.storeAndLink').map((call: { params: { webId: string } }) => call.params.webId)
    ).toEqual([CAROL_URI]);
    expect(shared[REGISTRY]!.has(act.id)).toBe(false);
  });
});

describe('combined local write behaviour in the patched 1.3.6 synchronizer', () => {
  const REGISTRY = Symbol.for('semapps-atproto.apdm.merged-local-delivery');
  const BOB_URI = 'http://localhost:3000/bob';
  const activityId = 'https://remote.example/activities/1';
  const note = { id: 'https://remote.example/notes/1', type: 'Note' };
  // The patched SemApps code shares its merge entries through this globalThis slot.
  const shared = globalThis as typeof globalThis & { [REGISTRY]?: Map<string, MergeEntry> };
  // The patched SemApps synchronizer service schema, loaded from its patched dist source.
  let synchronizer: any;
  beforeAll(() => {
    synchronizer = loadPatchedModule('synchronizer', patchedChain().synchronizer);
  });
  afterEach(() => {
    delete shared[REGISTRY];
  });

  const fingerprint = (() => {
    const { FINGERPRINT_FN } = require('../scripts/patch-semapps-activitypub-combined-local-write.ts');
    // eslint-disable-next-line no-new-func
    return new Function(`${FINGERPRINT_FN} return apdmFingerprint;`)();
  })();
  const receivedActivity = () => ({
    id: activityId,
    '@context': {},
    type: 'Create',
    actor: 'https://remote.example/users/a',
    object: { ...note }
  });

  function run({ failing, merged = true, respond = {}, entryActivity = receivedActivity() }: RunOptions = {}): Promise<{
    calls: RecordedCall[];
    self: SynchronizerSelf;
  }> {
    const calls: RecordedCall[] = [];
    if (merged) {
      shared[REGISTRY] = new Map([
        [
          activityId,
          {
            resource: { id: activityId, type: 'Create' },
            fingerprint: fingerprint(entryActivity),
            recipients: new Set([BOB_URI]),
            delivered: new Set()
          }
        ]
      ]);
    }
    const ctx = {
      meta: { webId: BOB_URI, dataset: 'bob' },
      call: jest.fn(async (action: string, params: unknown, options: unknown) => {
        calls.push({ action, params, options });
        if (action === failing) throw new Error('Fuseki said no');
        if (respond[action]) return respond[action](params);
        if (action === 'type-registrations.findContainersUris') return ['http://localhost:3000/bob/data/as/note'];
        if (action === 'activitypub.actor.getCollectionUri') return 'http://localhost:3000/bob/inbox';
        if (action === 'activitypub.activity.getContainerUri') return 'http://localhost:3000/bob/data/as/activity';
        if (action === 'activitypub.activity.isPublic') return true;
        if (action.startsWith('apdm.local-write.')) return { handled: true };
        if (action === 'ldp.remote.store') return { ...note };
        return undefined;
      })
    };
    const self: SynchronizerSelf = {
      settings: { mirrorGraph: false, synchronizeContainers: false, attachToLocalContainers: true, podProvider: true },
      logger: { warn: jest.fn() },
      broker: { getLocalService: () => ({}) }
    };
    for (const [name, fn] of Object.entries(synchronizer.methods as Record<string, (...args: unknown[]) => unknown>))
      self[name] = fn.bind(self);
    const act = receivedActivity();
    return synchronizer.activities.create.onReceive.call(self, ctx, act, BOB_URI).then(() => ({ calls, self }));
  }

  test('an entry registered for another body with the same id is never merged into this Pod', async () => {
    // A remote sender chooses the activity id, so it can reuse the id of an activity on its way to another Pod.
    const other = {
      ...receivedActivity(),
      to: ['http://localhost:3000/carol'],
      object: { ...note, content: 'private to Carol' }
    };
    const { calls } = await run({ entryActivity: other });
    const actions = calls.map(call => call.action);
    expect(actions).not.toContain('apdm.local-write.storeAndLinkMany');
    expect(actions).toContain('apdm.local-write.storeAndLink');
    expect(shared[REGISTRY]!.get(activityId)!.delivered.has(BOB_URI)).toBe(false);
  });

  test('an entry without a fingerprint is never merged', async () => {
    shared[REGISTRY] = new Map([
      [
        activityId,
        { resource: { id: activityId, type: 'Create' }, recipients: new Set([BOB_URI]), delivered: new Set() }
      ]
    ]);
    const { calls } = await run({ merged: false });
    expect(calls.map(call => call.action)).not.toContain('apdm.local-write.storeAndLinkMany');
  });

  test('a merged write stores the object, its public read right and the activity in one update', async () => {
    const { calls } = await run();
    const actions = calls.map(call => call.action);
    expect(actions).toContain('apdm.local-write.storeAndLinkMany');
    expect(actions).not.toContain('ldp.remote.store');
    expect(actions).not.toContain('ldp.container.attach');
    expect(actions).not.toContain('webacl.resource.addRights');
    const merged = calls.find(call => call.action === 'apdm.local-write.storeAndLinkMany');
    expect(merged!.params.items.map((item: { publicRead?: boolean }) => item.publicRead)).toEqual([true, undefined]);
    expect(actions.indexOf('activitypub.activity.isPublic')).toBeLessThan(
      actions.indexOf('apdm.local-write.storeAndLinkMany')
    );
    expect(shared[REGISTRY]!.get(activityId)!.delivered.has(BOB_URI)).toBe(true);
  });

  test('a single combined write also carries the public read right', async () => {
    const { calls } = await run({ merged: false });
    const actions = calls.map(call => call.action);
    expect(actions).toContain('apdm.local-write.storeAndLink');
    expect(actions).not.toContain('ldp.remote.store');
    expect(actions).not.toContain('webacl.resource.addRights');
    expect(calls.find(call => call.action === 'apdm.local-write.storeAndLink')!.params.publicRead).toBe(true);
  });

  test('a post that is not public gets no public read right and no addRights call', async () => {
    const { calls } = await run({ merged: false, respond: { 'activitypub.activity.isPublic': () => false } });
    const actions = calls.map(call => call.action);
    expect(calls.find(call => call.action === 'apdm.local-write.storeAndLink')!.params.publicRead).toBe(false);
    expect(actions).not.toContain('webacl.resource.addRights');
  });

  test('with APDM_PUBLIC_READ_IN_COMBINED_WRITE=false the upstream replicatePublicVisibility runs after the write', async () => {
    process.env.APDM_PUBLIC_READ_IN_COMBINED_WRITE = 'false';
    try {
      const { calls } = await run({ merged: false });
      const actions = calls.map(call => call.action);
      expect(calls.find(call => call.action === 'apdm.local-write.storeAndLink')!.params.publicRead).toBe(false);
      expect(actions.slice(-2)).toEqual(['activitypub.activity.isPublic', 'webacl.resource.addRights']);
    } finally {
      delete process.env.APDM_PUBLIC_READ_IN_COMBINED_WRITE;
    }
  });

  test('a throwing merged or single combined write falls through to the upstream store, replicate and attach', async () => {
    for (const failing of ['apdm.local-write.storeAndLinkMany', 'apdm.local-write.storeAndLink']) {
      const { calls, self } = await run({
        failing,
        respond:
          failing === 'apdm.local-write.storeAndLink'
            ? { 'apdm.local-write.storeAndLinkMany': () => ({ handled: false }) }
            : {}
      });
      const actions = calls.map(call => call.action);
      expect(actions).toContain(failing);
      expect(actions.slice(actions.indexOf('ldp.remote.store'))).toEqual([
        'ldp.remote.store',
        'activitypub.activity.isPublic',
        'webacl.resource.addRights',
        'type-registrations.findContainersUris',
        'ldp.container.attach'
      ]);
      expect(self.logger.warn).toHaveBeenCalledWith(expect.stringContaining('Fuseki said no'));
      expect(calls.find(call => call.action === 'ldp.remote.store')!.params.dataset).toBe('bob');
    }
  });
});
