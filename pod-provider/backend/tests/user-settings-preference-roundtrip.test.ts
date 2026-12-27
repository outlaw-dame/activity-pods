'use strict';

// Object-valued preferences must survive the store. SemApps saves a resource by
// expanding its JSON-LD with the resource's own @context and returns it compacted
// with the same context, so keys the context does not define are dropped and the
// URI comes back as `id`. This test stores every write through that same
// expand/compact round trip instead of keeping the JavaScript object as given.
const jsonld = require('jsonld');

jest.mock('@semapps/ldp', () => ({ getDatasetFromUri: () => 'alice' }));
jest.mock('@semapps/triplestore', () => ({
  sanitizeSparqlQuery: (strings: TemplateStringsArray, ...values: unknown[]) => String.raw(strings, ...values)
}));

const { UserSettingsApiService: serviceDefinition } = require('../services/dashboard/user-settings-api.service.mts');

const WEB_ID = 'https://pod.example/alice';
const CONTAINER = 'https://pod.example/alice/data/';
const MINUTE = 60 * 1000;
const NOW = Date.parse('2026-12-14T12:00:00.000Z');

// A stored resource is a JSON-LD document.
async function roundTrip(uri: string, resource: any) {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- id and @id are taken out of the stored resource
  const { id: _id, '@id': _atId, ...rest } = resource;
  const expanded = await jsonld.expand({ ...rest, '@id': uri });
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- @context is taken out of what is returned
  const { '@context': _context, ...compacted } = await jsonld.compact(expanded, resource['@context']);
  return compacted;
}

function createStore() {
  const resources = new Map();
  let next = 0;
  const calls: string[] = [];
  const ctx = {
    meta: { webId: WEB_ID },
    call: jest.fn(async (action, params) => {
      calls.push(action);
      if (action === 'ldp.container.post') {
        next += 1;
        const uri = `${CONTAINER}${next.toString(16).padStart(4, '0')}`;
        resources.set(uri, await roundTrip(uri, params.resource));
        return uri;
      }
      if (action === 'ldp.resource.put') {
        // SemApps 1.3.6 ldp.resource.put has no resourceUri parameter: it takes the URI from the resource
        // itself and fails parameter validation when the resource has none.
        const uri = params.resource?.id || params.resource?.['@id'];
        if (!uri) throw new Error('Parameters validation error!');
        if (!resources.has(uri)) throw new Error(`Not found: ${uri}`);
        resources.set(uri, await roundTrip(uri, params.resource));
        return true;
      }
      if (action === 'ldp.resource.delete') {
        resources.delete(params.resourceUri);
        return true;
      }
      throw new Error(`Unexpected action ${action}`);
    })
  };
  return { ctx, resources, calls };
}

type Store = ReturnType<typeof createStore>;

function createService(ctx: Store['ctx'], resources: Store['resources'], { syncFails = false } = {}) {
  const service = {
    settings: {},
    logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() },
    ...serviceDefinition.methods,
    dataContainer: () => CONTAINER,
    listByContainer: jest.fn(async () => [...resources.values()]),
    getAtprotoBindingForWebId: jest.fn(async () => ({
      atprotoDid: 'did:plc:alice',
      atprotoPdsUrl: 'https://pod.example',
      atprotoManaged: true
    })),
    fetchAtprotoModerationState: jest.fn(async () => null)
  };
  service.actions = {
    syncAtprotoUserLists: jest.fn(async () => {
      if (syncFails) throw new Error('repo unavailable');
      return { data: { ok: true } };
    })
  };
  return service;
}

describe('object-valued preferences survive the JSON-LD store', () => {
  beforeEach(() => {
    jest.useFakeTimers({ doNotFake: ['setTimeout', 'setInterval', 'nextTick', 'setImmediate', 'queueMicrotask'] });
    jest.setSystemTime(NOW);
  });

  afterEach(() => {
    jest.useRealTimers();
  });

  test('a successful scheduled sync is saved once and the next sweeps skip it as not due', async () => {
    const { ctx, resources, calls } = createStore();
    const service = createService(ctx, resources);
    const run = () =>
      serviceDefinition.methods.performConfiguredAtprotoSync.call(service, ctx, WEB_ID, {
        reason: 'scheduled',
        force: false
      });

    expect((await run()).skipped).toBe(false);
    expect(resources.size).toBe(1);
    const config = await serviceDefinition.methods.getAtprotoSyncConfigValue.call(service, ctx, WEB_ID);
    expect(config.lastSyncAt).toBe(new Date(NOW).toISOString());
    expect(config.resourceUri).toBe([...resources.keys()][0]);

    const writesAfterFirst = calls.length;
    for (const minutes of [15, 30, 45, 60]) {
      jest.setSystemTime(NOW + minutes * MINUTE);
      // eslint-disable-next-line no-await-in-loop
      expect(await run()).toMatchObject({ skipped: true, reason: 'not_due' });
    }
    expect(calls.length).toBe(writesAfterFirst);
    expect(resources.size).toBe(1);
    expect(service.actions.syncAtprotoUserLists).toHaveBeenCalledTimes(1);
  });

  test('a failing scheduled sync keeps its backoff across saves and updates one resource', async () => {
    const { ctx, resources } = createStore();
    const service = createService(ctx, resources, { syncFails: true });
    const run = () =>
      serviceDefinition.methods.performConfiguredAtprotoSync.call(service, ctx, WEB_ID, {
        reason: 'scheduled',
        force: false
      });

    await run();
    jest.setSystemTime(NOW + 10 * MINUTE);
    expect(await run()).toMatchObject({ skipped: true, reason: 'retry_backoff' });
    jest.setSystemTime(NOW + 16 * MINUTE);
    await run();
    const config = await serviceDefinition.methods.getAtprotoSyncConfigValue.call(service, ctx, WEB_ID);
    expect(config.failureCount).toBe(2);
    expect(resources.size).toBe(1);
    expect(service.actions.syncAtprotoUserLists).toHaveBeenCalledTimes(2);
  });

  test('the settings a user saves (interval, PDS, identifier) come back as saved', async () => {
    const { ctx, resources } = createStore();
    const service = createService(ctx, resources);
    await serviceDefinition.methods.upsertAtprotoSyncConfig.call(service, ctx, WEB_ID, {
      enabled: true,
      replace: true,
      intervalHours: 12,
      pdsUrl: 'https://bsky.social',
      identifier: 'alice.bsky.social',
      encryptedSecret: 'ciphertext',
      lastSyncAt: null,
      lastSyncError: null
    });
    const config = await serviceDefinition.methods.getAtprotoSyncConfigValue.call(service, ctx, WEB_ID);
    expect(config).toMatchObject({
      enabled: true,
      replace: true,
      intervalHours: 12,
      pdsUrl: 'https://bsky.social',
      identifier: 'alice.bsky.social',
      encryptedSecret: 'ciphertext'
    });
  });

  test('older copies left by earlier saves are removed on the next save, keeping the newest', async () => {
    const { ctx, resources } = createStore();
    const service = createService(ctx, resources);
    // What earlier code left: several copies stored as nested objects, which the store reduced to these keys.
    for (const [uri, updatedAt] of [
      [`${CONTAINER}old1`, '2026-12-13T10:00:00.000Z'],
      [`${CONTAINER}old2`, '2026-12-14T11:45:00.000Z'],
      [`${CONTAINER}old3`, '2026-12-13T22:00:00.000Z']
    ]) {
      resources.set(uri, {
        id: uri,
        type: 'apods:Preference',
        category: 'atproto-moderation-sync',
        value: { enabled: false, updatedAt },
        updatedAt
      });
    }

    const before = await serviceDefinition.methods.getAtprotoSyncConfigValue.call(service, ctx, WEB_ID);
    expect(before.resourceUri).toBe(`${CONTAINER}old2`);
    expect(before.duplicateUris.sort()).toEqual([`${CONTAINER}old1`, `${CONTAINER}old3`]);
    expect(before.intervalHours).toBe(6);

    await serviceDefinition.methods.performConfiguredAtprotoSync.call(service, ctx, WEB_ID, {
      reason: 'scheduled',
      force: false
    });
    expect([...resources.keys()]).toEqual([`${CONTAINER}old2`]);
    const after = await serviceDefinition.methods.getAtprotoSyncConfigValue.call(service, ctx, WEB_ID);
    expect(after.lastSyncAt).toBe(new Date(NOW).toISOString());
    expect(after.duplicateUris).toEqual([]);
  });

  test('followed hashtags are saved and read back', async () => {
    const { ctx, resources } = createStore();
    const service = createService(ctx, resources);
    await serviceDefinition.methods.setFollowedHashtags.call(service, ctx, WEB_ID, [
      { tag: 'fediverse', displayTag: '#fediverse', notify: false }
    ]);
    await serviceDefinition.methods.setFollowedHashtags.call(service, ctx, WEB_ID, [
      { tag: 'fediverse', displayTag: '#fediverse', notify: false },
      { tag: 'atproto', displayTag: '#atproto' }
    ]);
    expect(resources.size).toBe(1);
    const tags = await serviceDefinition.methods.getFollowedHashtags.call(service, ctx, WEB_ID);
    expect(tags.map((item: { tag: string }) => item.tag)).toEqual(['atproto', 'fediverse']);
    expect(tags.find((item: { tag: string; notify?: boolean }) => item.tag === 'fediverse').notify).toBe(false);
  });
});
