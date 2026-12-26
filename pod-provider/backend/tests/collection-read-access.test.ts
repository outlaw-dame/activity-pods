/**
 * Collections are served only to readers with the read right.
 *
 * SemApps' own collection reader, WebACL actions, WebACL cache and middlewares run here in a real broker, over an
 * Oxigraph store that (like the Pod datasets) applies no access control of its own.
 */
// The package index pulls in ESM-only crypto packages; the code under test needs only these.
jest.mock('@semapps/activitypub', () => ({
  FULL_ACTIVITY_TYPES: {},
  FULL_ACTOR_TYPES: {},
  ActivitiesHandlerMixin: {},
  ACTIVITY_TYPES: {},
  ACTOR_TYPES: {}
}));

jest.mock('../config/config.js', () => ({ BASE_URL: 'http://localhost:3000/' }));

const path = require('node:path');
const oxigraph = require('oxigraph');
const { ServiceBroker } = require('moleculer');
const { getDatasetFromUri } = require('@semapps/ldp');

const semapps = (file: string) => require(path.join(__dirname, '../node_modules/@semapps', file));
const getCollection = semapps('activitypub/dist/services/activitypub/subservices/collection/actions/get.js').default;
const WebAclResource = semapps('webacl/dist/services/resource/index.js').default;
const WebAclCache = semapps('webacl/dist/services/cache/index.js').default;
const WebAclMiddleware = semapps('webacl/dist/middlewares/webacl.js').default;

const { CollectionReadAccessMiddleware } = require('../middlewares/collection-read-access.mts');
const { AppControlMiddleware } = require('../middlewares/app-control.mts');
const { Fep5bf0CollectionViewsMiddleware } = require('../middlewares/fep-5bf0-collection-views.mts');
const { Fep5bf0CollectionViewsService } = require('../services/core/fep-5bf0-collection-views.mts');
const { ActivityPubMutedCollectionService } = require('../services/activitypub-muted-collection.service.mts');
const { ReplyPoliciesService } = require('../services/reply-policies.service.mts');
const { RepairService } = require('../services/repair.mts');

const BASE = 'http://localhost:3000/';
const ALICE = `${BASE}alice`;
const BOB = `${BASE}bob`;
const ALI = `${BASE}ali`; // Its WebID is the start of Alice's
const APP = 'http://localhost:3001/app';
const INBOX_APP = 'http://localhost:3002/app';
const OTHER_APP = 'http://localhost:3003/app';
const REMOTE = 'https://remote.example/users/carol';
const MUTED = `${ALICE}/muted`;
const BLOCKED = `${ALICE}/blocked`; // Private, so stored without any authorization
const PAGED = `${ALICE}/paged`;
const CONTAINER = `${ALICE}/data/as/collection`;
const FORBIDDEN = { code: 403, type: 'ACCESS_DENIED' };

const PREFIXES = `
  PREFIX as: <https://www.w3.org/ns/activitystreams#>
  PREFIX ldp: <http://www.w3.org/ns/ldp#>
  PREFIX semapps: <http://semapps.org/ns/core#>
  PREFIX acl: <http://www.w3.org/ns/auth/acl#>
  PREFIX foaf: <http://xmlns.com/foaf/0.1/>
`;
const aclUri = (uri: string) => uri.replace(BASE, `${BASE}_acl/`);
const readRight = (uri: string, agent: string, on = 'accessTo') =>
  `<${aclUri(uri)}#${on === 'default' ? 'Default' : ''}Read> a acl:Authorization ;
     acl:${on} <${uri}> ; acl:mode acl:Read ; ${agent} .`;
const PUBLIC = 'acl:agentClass foaf:Agent';

function aliceData() {
  return `${PREFIXES} INSERT DATA {
    <${ALICE}> as:followers <${ALICE}/followers> ; as:outbox <${ALICE}/outbox> ; ldp:inbox <${ALICE}/inbox> ;
      as:following <${ALICE}/following> .
    <${MUTED}> a as:Collection ; semapps:dereferenceItems false ; as:items <${REMOTE}> ; as:followers <${MUTED}/followers> .
    <${MUTED}/followers> a as:Collection .
    <${BLOCKED}> a as:Collection .
    <${PAGED}> a as:Collection ; semapps:dereferenceItems false ; semapps:itemsPerPage 1 ; as:items <${REMOTE}>, <${BOB}> .
    <${ALICE}/followers> a as:Collection ; as:items <${BOB}> .
    <${ALICE}/following> a as:Collection .
    <${ALICE}/outbox> a as:Collection, as:OrderedCollection ; semapps:sortPredicate as:published .
    <${ALICE}/inbox> a as:Collection, as:OrderedCollection ; semapps:sortPredicate as:published .
    <${ALICE}/data/1> a as:Note ; as:replies <${ALICE}/data/1/replies> .
    <${ALICE}/data/1/replies> a as:Collection .
    <${CONTAINER}> a ldp:Container ; ldp:contains <${MUTED}>, <${PAGED}> .
    GRAPH <http://semapps.org/webacl> {
      ${readRight(`${ALICE}/followers`, PUBLIC)}
      ${readRight(`${ALICE}/outbox`, PUBLIC)}
      ${readRight(`${ALICE}/following`, `acl:agent <${ALICE}>`)}
      ${readRight(CONTAINER, `acl:agent <${APP}>`, 'default')}
      <${aclUri(MUTED)}#Control> a acl:Authorization ; acl:accessTo <${MUTED}> ; acl:mode acl:Control ;
        acl:agent <${ALICE}> .
    }
  }`;
}

// Moleculer params, metadata and action results are free-form in these stubs.
interface StubContext {
  params: any;
  meta: any;
}

interface Account {
  username: string;
  webId: string;
  deletedAt?: string;
}

let broker: any;
let stores: Record<string, any>;
let queries: string[];
let accounts: Account[];

beforeEach(async () => {
  stores = { alice: new oxigraph.Store(), bob: new oxigraph.Store() };
  stores.alice.update(aliceData());
  queries = [];
  accounts = [{ username: 'alice', webId: ALICE }];
  await broker.cacher.clean();
});

// Starting a broker takes a second, so the tests share one; the data and the cache are new for each.
beforeAll(async () => {
  const storeOf = (ctx: StubContext) => {
    const store = stores[ctx.params.dataset || ctx.meta.dataset];
    if (!store) throw new Error(`No dataset ${ctx.params.dataset || ctx.meta.dataset}`);
    return store;
  };
  const ask = (_ctx: StubContext, uri: string, extra = '') =>
    storeOf({ params: { dataset: getDatasetFromUri(uri) }, meta: {} }).query(
      `${PREFIXES} ASK { <${uri}> a ?t . ${extra} }`
    );

  broker = new ServiceBroker({
    logger: false,
    cacher: 'Memory',
    // In the order moleculer.config.js lists them.
    middlewares: [
      WebAclMiddleware({ baseUrl: BASE, podProvider: true }),
      CollectionReadAccessMiddleware({ baseUrl: BASE }),
      Fep5bf0CollectionViewsMiddleware(BASE),
      AppControlMiddleware({ baseUrl: BASE })
    ]
  });
  const services = {
    triplestore: {
      query(ctx: StubContext) {
        queries.push(ctx.params.query);
        const result = storeOf(ctx).query(`${PREFIXES}${ctx.params.query}`);
        if (typeof result === 'boolean') return result;
        return result.map((row: Map<string, { value: string; datatype?: unknown }>) =>
          Object.fromEntries([...row.entries()].map(([k, v]) => [k, { value: v.value, datatype: v.datatype }]))
        );
      },
      insert: (ctx: StubContext) =>
        storeOf(ctx).update(`INSERT DATA { GRAPH <${ctx.params.graphName}> { ${ctx.params.resource} } }`),
      update: (ctx: StubContext) => storeOf(ctx).update(ctx.params.query)
    },
    'ldp.container': {
      exist: (ctx: StubContext) => ask(ctx, ctx.params.containerUri, `<${ctx.params.containerUri}> a ldp:Container`)
    },
    'ldp.resource': {
      exist: (ctx: StubContext) => ask(ctx, ctx.params.resourceUri),
      get: (ctx: StubContext) => ({ id: ctx.params.resourceUri })
    },
    'ldp.remote': {
      isRemote: (ctx: StubContext) => !ctx.params.resourceUri.startsWith(BASE),
      getGraph: () => 'default'
    },
    'ldp.link-header': { register: () => {} },
    jsonld: {},
    'jsonld.context': { get: () => 'https://www.w3.org/ns/activitystreams' },
    'jsonld.parser': { compact: (ctx: StubContext) => ctx.params.input },
    'activitypub.actor': {},
    'auth.account': { find: () => accounts },
    'app-registrations': { isRegistered: (ctx: StubContext) => [APP, INBOX_APP].includes(ctx.params.appUri) },
    'access-authorizations': {
      getSpecialRights: (ctx: StubContext) =>
        ctx.params.appUri === INBOX_APP ? ['apods:ReadInbox', 'apods:ReadOutbox'] : []
    }
  };
  for (const [name, actions] of Object.entries(services)) broker.createService({ name, actions });
  broker.createService({
    name: 'activitypub.collection',
    actions: { get: getCollection, getOwner: () => ALICE },
    methods: { getCollectionDataset: getDatasetFromUri }
  });
  broker.createService({
    ...WebAclResource,
    settings: { baseUrl: BASE, graphName: 'http://semapps.org/webacl', podProvider: true }
  });
  broker.createService(WebAclCache);
  broker.createService(Fep5bf0CollectionViewsService);
  broker.createService(RepairService);
  await broker.start();
});

afterAll(() => broker.stop());

const read = (
  resourceUri: string,
  webId?: string,
  { params, meta }: { params?: Record<string, unknown>; meta?: Record<string, unknown> } = {}
) => broker.call('activitypub.collection.get', { resourceUri, ...params }, { meta: { webId, ...meta } });

/** What PUT /api/mute-lists/muted/visibility does to the list's rights. */
const share = (isPublic: boolean) =>
  ActivityPubMutedCollectionService.methods.ensurePublicReadOnMutedCollection.call(
    { resolveActorDataset: async () => 'alice' },
    broker,
    MUTED,
    ALICE,
    isPublic
  );

describe('a collection nobody was given access to', () => {
  test.each([
    ['anonymous', undefined],
    ['anonymous, named', 'anon'],
    ['another user here', BOB],
    ['a user whose WebID starts the same', ALI],
    ['a remote user', REMOTE],
    ['an app without rights on it', INBOX_APP],
    ['an unregistered app', OTHER_APP]
  ])('is refused to %s', async (_label, webId) => {
    await expect(read(MUTED, webId)).rejects.toMatchObject(FORBIDDEN);
  });

  test('is refused to an unregistered app its owner is signed in to', async () => {
    await expect(read(MUTED, OTHER_APP, { meta: { impersonatedUser: ALICE } })).rejects.toMatchObject(FORBIDDEN);
  });

  test.each([
    ['its owner', ALICE],
    ['the system', 'system'],
    ['an app with rights on the collections container', APP]
  ])('is served to %s', async (_label, webId) => {
    await expect(read(MUTED, webId)).resolves.toMatchObject({ id: MUTED, items: [REMOTE] });
  });

  test('is served to an internal caller reading as the system', async () => {
    await expect(read(MUTED, BOB, { params: { webId: 'system' } })).resolves.toMatchObject({ items: [REMOTE] });
  });

  test('is refused page by page, without telling whether a cursor is in it', async () => {
    for (const cursor of [REMOTE, 'https://remote.example/users/nobody']) {
      await expect(read(PAGED, BOB, { params: { afterEq: cursor } })).rejects.toMatchObject(FORBIDDEN);
      await expect(read(PAGED, BOB, { meta: { queryString: { beforeEq: cursor } } })).rejects.toMatchObject(FORBIDDEN);
    }
    expect(queries.some(query => query.includes('itemExists'))).toBe(false);
    await expect(read(PAGED, ALICE, { params: { afterEq: BOB } })).resolves.toMatchObject({
      partOf: PAGED,
      items: [BOB]
    });
  });

  test('is served with a capability for it from its owner, and only that', async () => {
    const capability = (issuer: string, uri: string, mode = 'acl:Read') => ({
      meta: {
        authorization: {
          capabilityPresentation: {
            verifiableCredential: {
              issuer,
              credentialSubject: {
                'apods:hasAuthorization': { type: 'acl:Authorization', 'acl:mode': mode, 'acl:accessTo': uri }
              }
            }
          }
        }
      }
    });
    await expect(read(MUTED, undefined, capability(ALICE, MUTED))).resolves.toMatchObject({ id: MUTED });
    await expect(read(MUTED, undefined, capability(BOB, MUTED))).rejects.toMatchObject(FORBIDDEN);
    await expect(read(MUTED, undefined, capability(ALICE, PAGED))).rejects.toMatchObject(FORBIDDEN);
    await expect(read(MUTED, undefined, capability(ALICE, MUTED, 'acl:Write'))).rejects.toMatchObject(FORBIDDEN);
    const empty = { meta: { authorization: { capabilityPresentation: {} } } };
    await expect(read(MUTED, undefined, empty)).rejects.toMatchObject(FORBIDDEN);
  });
});

test('sharing a list opens it and unsharing closes it, cached rights included', async () => {
  await expect(read(MUTED)).rejects.toMatchObject(FORBIDDEN);
  await share(true);
  await expect(read(MUTED)).resolves.toMatchObject({ items: [REMOTE] });
  await expect(read(MUTED, BOB)).resolves.toMatchObject({ items: [REMOTE] });
  await share(false);
  await expect(read(MUTED)).rejects.toMatchObject(FORBIDDEN);
  await expect(read(MUTED, BOB)).rejects.toMatchObject(FORBIDDEN);
});

describe('other collections', () => {
  test('public ones stay readable by anyone', async () => {
    for (const webId of [undefined, BOB, REMOTE, OTHER_APP]) {
      await expect(read(`${ALICE}/followers`, webId)).resolves.toMatchObject({ items: [BOB] });
      await expect(read(`${ALICE}/outbox`, webId)).resolves.toMatchObject({ type: 'OrderedCollection' });
    }
  });

  test("rights are looked up in the collection's Pod, and the caller's Pod is kept", async () => {
    const seen: unknown[] = [];
    broker.createService({
      name: 'caller',
      actions: {
        async read(ctx: StubContext & { call: (action: string, params: unknown) => Promise<unknown> }) {
          const result = await ctx.call('activitypub.collection.get', { resourceUri: `${ALICE}/followers` });
          seen.push(ctx.meta.dataset);
          return result;
        }
      }
    });
    await broker.waitForServices('caller');
    await expect(broker.call('caller.read', {}, { meta: { webId: BOB, dataset: 'bob' } })).resolves.toMatchObject({
      items: [BOB]
    });
    expect(seen).toEqual(['bob']);
  });

  test('one that does not exist is still not found', async () => {
    await expect(read(`${ALICE}/nothing`, BOB)).rejects.toMatchObject({ code: 404 });
  });

  test('an app granted apods:ReadInbox reads an inbox that is not public; others do not', async () => {
    await expect(read(`${ALICE}/inbox`, INBOX_APP)).resolves.toMatchObject({ type: 'OrderedCollection' });
    await expect(read(`${ALICE}/inbox`, BOB)).rejects.toMatchObject(FORBIDDEN);
  });

  test('the views of a collection follow its rights', async () => {
    const view = (webId: string) =>
      broker.call(
        'fep-5bf0-collection-views.getView',
        { resourceUri: `${ALICE}/inbox/streams/likes`, webId },
        { meta: { webId } }
      );
    await expect(view(BOB)).rejects.toMatchObject(FORBIDDEN);
    await expect(view('anon')).rejects.toMatchObject(FORBIDDEN);
    await expect(view(ALICE)).resolves.toBeDefined();
  });
});

describe('collections without rights', () => {
  test.each([
    ['a stored remote post', 'https://remote.example/n/1'],
    ['a post of another Pod here', `${BOB}/data/9`],
    ['a Pod whose WebID starts the same', `${BASE}alicia/data/9`],
    ["the owner's own post", `${ALICE}/data/1`],
    ['the owner', ALICE]
  ])('the repair does not open a private list that %s links as a public one', async (_label, subject) => {
    const predicates = ['likes', 'shares', 'replies', 'context', 'followers', 'outbox'];
    const links = predicates.map(name => `<${subject}> as:${name} <${BLOCKED}> .`).join(' ');
    stores.alice.update(`${PREFIXES} INSERT DATA { <${subject}> a as:Note . ${links} }`);
    await broker.call('repair.addMissingCollectionRights', { username: '*' });
    await expect(read(BLOCKED)).rejects.toMatchObject(FORBIDDEN);
    await expect(read(`${ALICE}/data/1/replies`)).resolves.toMatchObject({ id: `${ALICE}/data/1/replies` });
  });

  test('reply-policies makes replies collections anyone can read', () => {
    expect(ReplyPoliciesService.settings.replyCollectionOptions.permissions).toEqual({ anon: { read: true } });
  });

  test('the repair opens public collections with no rights, and nothing else', async () => {
    const replies = `${ALICE}/data/1/replies`;
    await expect(read(replies)).rejects.toMatchObject(FORBIDDEN);
    await broker.call('repair.addMissingCollectionRights', { username: '*' });
    await expect(read(replies)).resolves.toMatchObject({ id: replies });
    await expect(read(`${ALICE}/inbox`)).resolves.toMatchObject({ id: `${ALICE}/inbox` });
    // Closed by its owner, private by design, and the followers of a private list.
    for (const uri of [`${ALICE}/following`, MUTED, BLOCKED, `${MUTED}/followers`]) {
      await expect(read(uri)).rejects.toMatchObject(FORBIDDEN);
    }
  });

  test('the repair skips deleted accounts, and one failing Pod does not stop the others', async () => {
    // Neither has a dataset: the first was deleted, the second is broken.
    accounts = [
      { username: 'gone', webId: `${BASE}gone`, deletedAt: '2026-12-01T00:00:00.000Z' },
      { username: 'broken', webId: `${BASE}broken` },
      ...accounts
    ];
    const { logger } = broker.getLocalService('repair');
    const error = jest.spyOn(logger, 'error').mockImplementation(() => {});
    try {
      await expect(broker.call('repair.addMissingCollectionRights', { username: '*' })).resolves.toEqual({
        pods: 2,
        opened: 2,
        failed: ['broken']
      });
      const lines = error.mock.calls.map(([message]) => String(message));
      expect(lines.some(line => line.includes('gone'))).toBe(false);
      expect(lines.at(-1)).toContain('in 1 of 2 Pods. 1 failed, run this again for: broken');
    } finally {
      error.mockRestore();
    }
    await expect(read(`${ALICE}/data/1/replies`)).resolves.toMatchObject({ id: `${ALICE}/data/1/replies` });
  });
});

test('moleculer.config.js runs the check inside AppControl', () => {
  const source = require('node:fs').readFileSync(path.join(__dirname, '../moleculer.config.js'), 'utf8');
  const check = source.indexOf('    CollectionReadAccessMiddleware({ baseUrl: CONFIG.BASE_URL })');
  expect(check).toBeGreaterThan(-1);
  expect(check).toBeLessThan(source.indexOf('    AppControlMiddleware({ baseUrl: CONFIG.BASE_URL })'));
});
