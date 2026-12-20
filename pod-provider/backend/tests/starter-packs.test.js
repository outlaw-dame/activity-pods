/**
 * Starter packs (lib/starter-packs.mts, services/starter-packs.service.mts): the input rules, the consent decisions
 * and state changes, the stored and public shapes, and the owner and member actions against an in-memory store.
 */
jest.mock(
  '@semapps/ldp',
  () => ({
    ControlledContainerMixin: {},
    getDatasetFromUri: uri => new URL(uri).pathname.split('/')[1]
  }),
  { virtual: true }
);
jest.mock(
  '@semapps/activitypub',
  () => ({
    ActivitiesHandlerMixin: {},
    ACTIVITY_TYPES: { BLOCK: 'Block' },
    ACTOR_TYPES: { PERSON: 'Person' }
  }),
  { virtual: true }
);
jest.mock('@semapps/mime-types', () => ({ MIME_TYPES: { JSON: 'application/ld+json' } }), { virtual: true });
jest.mock('../config/config.js', () => ({ BASE_URL: 'https://pods.example.org/' }));

const lib = require('../lib/starter-packs.mts');
const { StarterPacksService: service, CHANGED_EVENT } = require('../services/starter-packs.service.mts');
const { validateForContainer } = require('../lib/user-settings-validators.mts');

const BASE = 'https://pods.example.org/';
const ALICE = `${BASE}alice`;
const BOB = `${BASE}bob`;
const CAROL = `${BASE}carol`;
const DAN = `${BASE}dan`;
const REMOTE = 'https://mastodon.example/users/erin';

describe('starter pack input', () => {
  test('name: trimmed, one line, 1 to 50 graphemes', () => {
    expect(lib.normalizeName('  My pack \n of friends ')).toBe('My pack of friends');
    expect(lib.normalizeName('👩‍👩‍👧‍👦'.repeat(50))).toHaveLength('👩‍👩‍👧‍👦'.length * 50);
    expect(() => lib.normalizeName('👩‍👩‍👧‍👦'.repeat(51))).toThrow(/at most 50/);
    expect(() => lib.normalizeName('   ')).toThrow(/required/);
    expect(() => lib.normalizeName(undefined)).toThrow(/required/);
    expect(lib.normalizeName('a\u202Eb')).toBe('ab');
  });

  test('description: optional, up to 300 graphemes, line breaks kept', () => {
    expect(lib.normalizeDescription(' Hi\r\nthere ')).toBe('Hi\nthere');
    expect(lib.normalizeDescription('  ')).toBeNull();
    expect(lib.normalizeDescription(null)).toBeNull();
    expect(lib.normalizeDescription('é'.repeat(300))).toHaveLength(300);
    expect(() => lib.normalizeDescription('x'.repeat(301))).toThrow(/at most 300/);
    expect(() => lib.normalizeDescription(42)).toThrow();
  });

  test('topic: one hashtag, lower case, without #', () => {
    expect(lib.normalizeTopic('#Rust_Lang')).toBe('rust_lang');
    expect(lib.normalizeTopic('Café')).toBe('café');
    expect(lib.normalizeTopic('')).toBeNull();
    expect(() => lib.normalizeTopic('#123')).toThrow();
    expect(() => lib.normalizeTopic('two words')).toThrow();
    expect(() => lib.normalizeTopic('#a#b')).toThrow();
    expect(() => lib.normalizeTopic('a'.repeat(101))).toThrow(/at most 100/);
  });

  test('language, flags and feeds', () => {
    expect(lib.normalizeLanguage('pt-BR')).toBe('pt-BR');
    expect(() => lib.normalizeLanguage('english language')).toThrow();
    expect(() => lib.normalizeLanguage(`en-${'a'.repeat(40)}`)).toThrow();
    expect(lib.normalizeFlag('sensitive', undefined, false)).toBe(false);
    expect(() => lib.normalizeFlag('sensitive', 'yes', false)).toThrow();
    const feed = 'at://did:plc:abc123/app.bsky.feed.generator/whats-hot';
    expect(lib.normalizeFeeds([feed, feed, 'https://feeds.example/f'])).toEqual([feed, 'https://feeds.example/f']);
    expect(lib.normalizeFeedUri('at://bsky.app/app.bsky.feed.generator/discover')).toBe(
      'at://bsky.app/app.bsky.feed.generator/discover'
    );
    expect(() => lib.normalizeFeedUri('at://did:plc:abc/app.bsky.feed.post/1')).toThrow();
    expect(() => lib.normalizeFeedUri('http://feeds.example/f')).toThrow();
    expect(() => lib.normalizeFeedUri('https://feeds.example/f g')).toThrow();
    expect(() =>
      lib.normalizeFeeds(['https://a.example/1', 'https://a.example/2', 'https://a.example/3', 'https://a.example/4'])
    ).toThrow(/up to 3/);
  });

  test("images must be in the curator's own Pod", () => {
    expect(lib.normalizePodImage('avatar', `${ALICE}/data/files/a.png`, ALICE)).toBe(`${ALICE}/data/files/a.png`);
    expect(() => lib.normalizePodImage('avatar', `${BOB}/data/files/a.png`, ALICE)).toThrow(/your own Pod/);
    expect(() => lib.normalizePodImage('avatar', `${BASE}alice2/a.png`, ALICE)).toThrow();
    expect(() => lib.normalizePodImage('avatar', `${ALICE}/../bob/a.png`, ALICE)).toThrow();
    expect(() => lib.normalizePodImage('avatar', 'https://cdn.example/a.png', ALICE)).toThrow();
    expect(() => lib.normalizePodImage('banner', `${ALICE}/a.png?x=1`, ALICE)).toThrow();
    expect(lib.normalizePodImage('avatar', null, ALICE)).toBeNull();
    expect(lib.hasImageExtension(`${ALICE}/a.webp`)).toBe(true);
    expect(lib.hasImageExtension(`${ALICE}/a.gif`)).toBe(false);
  });

  test('metadata: defaults, partial changes, unknown fields refused', () => {
    expect(lib.prepareMetadata({ name: 'Pack' }, ALICE)).toEqual({
      name: 'Pack',
      description: null,
      avatar: null,
      banner: null,
      topic: null,
      language: null,
      sensitive: false,
      discoverable: true,
      feeds: []
    });
    expect(lib.prepareMetadata({ id: 'x', description: null }, ALICE, { partial: true, allowedExtra: ['id'] })).toEqual(
      {
        description: null
      }
    );
    expect(() => lib.prepareMetadata({ name: 'Pack', nmae: 'typo' }, ALICE)).toThrow(/unknown field/);
    expect(() => lib.prepareMetadata({ id: 'x' }, ALICE, { partial: true, allowedExtra: ['id'] })).toThrow(/nothing/);
    expect(() => lib.prepareMetadata([], ALICE)).toThrow();
  });

  test('actor URIs: https (http only on this provider), no fragment or query, at most 50', () => {
    const local = new URL(BASE).origin;
    expect(lib.normalizeActorUri(REMOTE, local)).toBe(REMOTE);
    expect(lib.normalizeActorUri('http://localhost:3000/alice', 'http://localhost:3000')).toBe(
      'http://localhost:3000/alice'
    );
    expect(() => lib.normalizeActorUri('http://mastodon.example/users/x', local)).toThrow();
    expect(() => lib.normalizeActorUri(`${ALICE}#me`, local)).toThrow();
    expect(() => lib.normalizeActorUri('https://user:pw@x.example/a', local)).toThrow();
    expect(lib.normalizeActorUri('https://x.example/a>b', local)).toBe('https://x.example/a%3Eb');
    expect(lib.normalizeActorUris({ actorUris: [BOB, BOB, CAROL] }, local)).toEqual([BOB, CAROL]);
    expect(() =>
      lib.normalizeActorUris({ actorUris: Array.from({ length: 51 }, (_, i) => `${BASE}u${i}`) }, local)
    ).toThrow(/at most 50/);
    expect(() => lib.normalizeActorUris({}, local)).toThrow(/required/);
  });

  test('pack ids', () => {
    expect(lib.packIdOf(`${ALICE}/data/starter-packs/abc-1`)).toBe('abc-1');
    expect(lib.isPackId('abc-1')).toBe(true);
    expect(lib.isPackId('..')).toBe(false);
    expect(lib.isPackId('a/b')).toBe(false);
  });

  test('the starter-pack-features preference takes automatic or manual', () => {
    expect(validateForContainer('preferences', { category: 'starter-pack-features', value: 'manual' })).toBeNull();
    expect(validateForContainer('preferences', { category: 'starter-pack-features', value: 'sometimes' })).toMatch(
      /automatic or manual/
    );
    expect(lib.featuresApprovalOf('manual')).toBe('manual');
    expect(lib.featuresApprovalOf(undefined)).toBe('automatic');
  });
});

describe('consent decisions and state changes', () => {
  const member = (actorUri, state) => ({
    actorUri,
    state,
    addedAt: '2026-01-01T00:00:00.000Z',
    featureAuthorization: null
  });
  const base = { curatorUri: ALICE, activeCount: 1, isLocal: true };

  test('who is added, asked or refused', () => {
    expect(lib.decideAddition({ ...base, actorUri: ALICE, existing: undefined, activeCount: 0 })).toEqual({
      action: 'accept'
    });
    expect(lib.decideAddition({ ...base, actorUri: BOB, existing: undefined })).toEqual({ action: 'accept' });
    expect(lib.decideAddition({ ...base, actorUri: BOB, existing: undefined, approval: 'manual' })).toEqual({
      action: 'request'
    });
    expect(lib.decideAddition({ ...base, actorUri: REMOTE, existing: undefined, isLocal: false })).toEqual({
      action: 'request'
    });
    expect(lib.decideAddition({ ...base, actorUri: BOB, existing: undefined, blocksCurator: true })).toEqual({
      action: 'refuse',
      reason: 'blocked'
    });
    expect(lib.decideAddition({ ...base, actorUri: BOB, existing: undefined, localAccountExists: false })).toEqual({
      action: 'refuse',
      reason: 'unknown_account'
    });
    for (const state of ['pending', 'accepted']) {
      expect(lib.decideAddition({ ...base, actorUri: BOB, existing: member(BOB, state) }).action).toBe('skip');
    }
    for (const state of ['rejected', 'revoked']) {
      expect(lib.decideAddition({ ...base, actorUri: BOB, existing: member(BOB, state) })).toEqual({
        action: 'refuse',
        reason: 'declined'
      });
    }
    expect(lib.decideAddition({ ...base, actorUri: BOB, existing: undefined, activeCount: 150 })).toEqual({
      action: 'refuse',
      reason: 'limit'
    });
  });

  test('cap counts pending and accepted only', () => {
    const members = [
      member(ALICE, 'accepted'),
      member(BOB, 'pending'),
      member(CAROL, 'rejected'),
      member(DAN, 'revoked')
    ];
    expect(lib.activeMemberCount(members)).toBe(2);
  });

  test("a member's own answers", () => {
    expect(lib.nextMemberState('pending', 'accept')).toBe('accepted');
    expect(lib.nextMemberState('rejected', 'accept')).toBe('accepted');
    expect(lib.nextMemberState('revoked', 'accept')).toBe('accepted');
    expect(lib.nextMemberState('accepted', 'accept')).toBeNull();
    expect(lib.nextMemberState('pending', 'decline')).toBe('rejected');
    expect(lib.nextMemberState('accepted', 'decline')).toBeNull();
    expect(lib.nextMemberState('accepted', 'revoke')).toBe('revoked');
    expect(lib.nextMemberState('pending', 'revoke')).toBe('revoked');
    expect(lib.nextMemberState('rejected', 'revoke')).toBeNull();
  });
});

describe('JSON-LD shapes', () => {
  const pack = {
    uri: `${ALICE}/data/starter-packs/p1`,
    curator: ALICE,
    name: 'Pack',
    description: 'About',
    avatar: `${ALICE}/data/files/a.png`,
    banner: null,
    topic: 'rust',
    language: 'en',
    sensitive: false,
    discoverable: true,
    feeds: ['at://did:plc:abc/app.bsky.feed.generator/x'],
    members: [
      {
        actorUri: ALICE,
        state: 'accepted',
        addedAt: '2026-01-01T00:00:00.000Z',
        featureAuthorization: `${ALICE}/data/feature-authorizations/1`
      },
      { actorUri: BOB, state: 'pending', addedAt: '2026-01-01T00:00:01.000Z', featureAuthorization: null },
      { actorUri: CAROL, state: 'revoked', addedAt: '2026-01-01T00:00:02.000Z', featureAuthorization: null }
    ],
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-02T00:00:00.000Z'
  };

  test('stored and read back unchanged', () => {
    const resource = lib.packToResource(pack);
    expect(resource).toMatchObject({
      type: 'FeaturedCollection',
      attributedTo: ALICE,
      name: 'Pack',
      summary: 'About',
      icon: pack.avatar,
      topic: 'rust',
      language: 'en',
      sensitive: false,
      discoverable: true,
      published: pack.createdAt,
      updated: pack.updatedAt
    });
    expect(resource.items[0]).toEqual({
      type: 'FeaturedItem',
      featuredObject: ALICE,
      featureState: 'accepted',
      addedAt: '2026-01-01T00:00:00.000Z',
      featureAuthorization: `${ALICE}/data/feature-authorizations/1`
    });
    expect(resource['@context'][0]).toBe('https://www.w3.org/ns/activitystreams');
    expect(resource['@context'][1].FeaturedCollection).toBe('fep7aa9:FeaturedCollection');
    expect(resource['@context'][1].fep7aa9).toBe('https://w3id.org/fep/7aa9#');
    expect(lib.packFromResource(resource)).toEqual(pack);
  });

  test('a one-item list and stray entries are read', () => {
    const resource = { ...lib.packToResource(pack), items: lib.packToResource(pack).items[0], feeds: pack.feeds[0] };
    resource.items = [resource.items, { type: 'FeaturedItem', featuredObject: BOB, featureState: 'bogus' }];
    const read = lib.packFromResource(resource);
    expect(read.members.map(m => m.actorUri)).toEqual([ALICE]);
    expect(read.feeds).toEqual(pack.feeds);
  });

  test('anyone else sees the accepted members only, without state', () => {
    const view = lib.publicPackView(lib.packToResource(pack));
    expect(view.totalItems).toBe(1);
    expect(view.items).toEqual([
      { type: 'FeaturedItem', featuredObject: ALICE, featureAuthorization: `${ALICE}/data/feature-authorizations/1` }
    ]);
    expect(JSON.stringify(view)).not.toContain(BOB);
    expect(JSON.stringify(view)).not.toContain(CAROL);
  });

  test('a FeatureAuthorization', () => {
    expect(lib.featureAuthorizationResource({ memberUri: BOB, packUri: pack.uri })).toEqual({
      '@context': lib.starterPackContext(),
      type: 'FeatureAuthorization',
      attributedTo: BOB,
      interactingObject: pack.uri,
      interactionTarget: BOB
    });
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The service, against an in-memory store
// ---------------------------------------------------------------------------------------------------------------

const FEP = 'https://w3id.org/fep/7aa9#';
const GTS = 'https://gotosocial.org/ns#';

function harness({ actors = [ALICE, BOB, CAROL, DAN], blocks = [], approvals = {} } = {}) {
  const store = new Map();
  const calls = [];
  const events = [];
  const blockSet = new Set(blocks.map(([owner, actor]) => `${owner} ${actor}`));
  const containerOf = uri => uri.slice(0, uri.lastIndexOf('/') + 1);
  let counter = 0;

  const self = {
    settings: { ...service.settings, baseUrl: BASE, accept: 'application/ld+json' },
    logger: { info: jest.fn(), warn: jest.fn() },
    broker: { call: jest.fn() },
    locks: new Map(),
    knownContainers: new Set(),
    knownCollections: new Set(),
    actions: { getContainerUri: async ({ webId }) => `${webId}/data/starter-packs/` }
  };
  for (const [name, fn] of Object.entries(service.methods)) self[name] = fn.bind(self);

  const listContainer = (containerUri, type) =>
    [...store.entries()].filter(([uri, r]) => containerOf(uri) === containerUri && r.type === type);

  const call = jest.fn(async (action, params = {}) => {
    calls.push(action);
    switch (action) {
      case 'rate-limiter.check':
        return { allowed: true };
      case 'starter-pack-feature-authorizations.getContainerUri':
        return `${params.webId}/data/feature-authorizations/`;
      case 'starter-pack-feature-requests.getContainerUri':
        return `${params.webId}/data/feature-requests/`;
      case 'ldp.container.exist':
      case 'ldp.container.createAndAttach':
        return true;
      case 'ldp.resource.generateId':
        return `${params.containerUri}pack${++counter}`;
      case 'ldp.container.post': {
        const uri = params.forcedResourceUri || `${params.containerUri}r${++counter}`;
        expect(params.resource.id).toBeUndefined();
        store.set(uri, JSON.parse(JSON.stringify({ ...params.resource, id: uri })));
        return uri;
      }
      case 'ldp.resource.put': {
        const uri = params.resource.id;
        if (!store.has(uri)) throw Object.assign(new Error('not found'), { code: 404 });
        store.set(uri, JSON.parse(JSON.stringify(params.resource)));
        return null;
      }
      case 'ldp.resource.delete':
        if (!store.delete(params.resourceUri)) throw Object.assign(new Error('not found'), { code: 404 });
        return null;
      case 'ldp.resource.get': {
        if (params.resourceUri.includes('/data/files/'))
          return { 'semapps:mimeType': params.resourceUri.endsWith('.gif') ? 'image/gif' : 'image/png' };
        const r = store.get(params.resourceUri);
        if (!r) throw Object.assign(new Error('not found'), { code: 404 });
        return JSON.parse(JSON.stringify(r));
      }
      case 'activitypub.actor.get':
        if (!actors.includes(params.actorUri)) throw Object.assign(new Error('not found'), { code: 404 });
        return { id: params.actorUri, inbox: `${params.actorUri}/inbox` };
      case 'activitypub.block-enforcement.isBlocked':
        return blockSet.has(`${params.ownerUri} ${params.actorUri}`);
      case 'triplestore.query': {
        const q = params.query;
        if (q.includes(`${FEP}FeaturedCollection`)) {
          const container = /<([^>]+)> <http:\/\/www.w3.org\/ns\/ldp#contains>/.exec(q)[1];
          return listContainer(container, 'FeaturedCollection').map(([uri]) => ({ pack: { value: uri } }));
        }
        if (q.includes('https://activitypods.org/ns/core#Preference')) {
          const owner = Object.keys(approvals).find(webId => q.includes(`"${webId}/data/"`));
          return owner ? [{ value: { value: approvals[owner] }, pref: { value: `${owner}/data/pref` } }] : [];
        }
        const type = q.includes(`${FEP}FeatureAuthorization`) ? 'FeatureAuthorization' : 'IncomingFeatureRequest';
        const container = /<([^>]+)> <http:\/\/www.w3.org\/ns\/ldp#contains>/.exec(q)[1];
        const packMatch = new RegExp(`<${GTS}interactingObject> <([^>]+)>`).exec(q);
        const target = new RegExp(`<${GTS}interactionTarget> <([^>]+)>`).exec(q)[1];
        return listContainer(container, type)
          .filter(([, r]) => r.interactionTarget === target && (!packMatch || r.interactingObject === packMatch[1]))
          .map(([uri, r]) => ({
            record: { value: uri },
            ...(packMatch ? {} : { pack: { value: r.interactingObject } })
          }));
      }
      case 'webacl.resource.addRights':
      case 'webacl.resource.removeRights':
      case 'activitypub.collection.add':
      case 'activitypub.collection.remove':
      case 'activitypub.collections-registry.createAndAttachCollection':
        return null;
      case 'activitypub.collection.exist':
        return false;
      default:
        throw new Error(`unexpected ${action}`);
    }
  });

  const ctxFor = (webId, params = {}) => ({
    params,
    meta: { webId },
    call,
    emit: (event, payload) => events.push({ event, payload })
  });
  const run = (name, webId, params) => service.actions[name].handler.call(self, ctxFor(webId, params));
  const records = (type, owner) =>
    [...store.entries()].filter(([uri, r]) => r.type === type && uri.startsWith(`${owner}/`));
  return { self, store, calls, events, run, ctxFor, records, call };
}

describe('starter packs service', () => {
  test("the API actions do not replace the container's own actions", () => {
    const containerActions = [
      'post',
      'list',
      'attach',
      'detach',
      'get',
      'getHeaderLinks',
      'create',
      'patch',
      'put',
      'delete',
      'exist',
      'getContainerUri',
      'waitForContainerCreation'
    ];
    const own = Object.keys(service.actions)
      .filter(name => containerActions.includes(name))
      .sort();
    expect(own).toEqual(['delete', 'get', 'patch', 'post', 'put']);
  });

  test('create: the curator is the first accepted member, members are added with their consent', async () => {
    const h = harness({ approvals: { [CAROL]: 'manual' }, blocks: [[DAN, ALICE]] });
    const result = await h.run('createPack', ALICE, {
      name: ' Friends ',
      topic: '#Rust',
      avatar: `${ALICE}/data/files/a.png`,
      members: [BOB, CAROL, DAN, REMOTE, ALICE]
    });
    expect(result.data.name).toBe('Friends');
    expect(result.data.topic).toBe('rust');
    expect(result.members).toEqual([
      { actorUri: BOB, result: 'accepted' },
      { actorUri: CAROL, result: 'pending' },
      { actorUri: DAN, result: 'refused', reason: 'blocked' },
      { actorUri: REMOTE, result: 'pending' }
    ]);
    const states = Object.fromEntries(result.data.members.map(m => [m.actorUri, m.state]));
    expect(states).toEqual({ [ALICE]: 'accepted', [BOB]: 'accepted', [CAROL]: 'pending', [REMOTE]: 'pending' });

    // Consent lives in each member's own Pod: an authorization for Bob (and Alice), a request for Carol.
    const bobAuth = h.records('FeatureAuthorization', BOB);
    expect(bobAuth).toHaveLength(1);
    expect(bobAuth[0][1]).toMatchObject({
      attributedTo: BOB,
      interactingObject: result.data.uri,
      interactionTarget: BOB
    });
    expect(result.data.members.find(m => m.actorUri === BOB).featureAuthorization).toBe(bobAuth[0][0]);
    expect(h.records('FeatureAuthorization', ALICE)).toHaveLength(1);
    expect(h.records('IncomingFeatureRequest', CAROL)).toHaveLength(1);
    expect(h.records('FeatureAuthorization', CAROL)).toHaveLength(0);

    // One write of the pack, made public (discoverable by default) and listed, and the change announced.
    expect(h.calls.filter(a => a === 'ldp.container.post')).toHaveLength(4);
    expect(h.calls.filter(a => a === 'ldp.resource.put')).toHaveLength(0);
    expect(h.calls).toContain('webacl.resource.addRights');
    expect(h.calls).toContain('activitypub.collection.add');
    expect(h.events).toEqual([
      { event: CHANGED_EVENT, payload: { curatorWebId: ALICE, packUri: result.data.uri, change: 'created' } }
    ]);
  });

  test('create: refuses bad input, foreign images and non-images; an undiscoverable pack stays private', async () => {
    const h = harness();
    await expect(h.run('createPack', ALICE, { name: '' })).rejects.toMatchObject({ code: 400 });
    await expect(h.run('createPack', ALICE, { name: 'P', avatar: `${BOB}/data/files/a.png` })).rejects.toMatchObject({
      code: 400
    });
    await expect(h.run('createPack', ALICE, { name: 'P', banner: `${ALICE}/data/files/a.gif` })).rejects.toMatchObject({
      code: 400
    });
    await expect(h.run('createPack', 'anon', { name: 'P' })).rejects.toMatchObject({ code: 401 });
    await expect(h.run('createPack', REMOTE, { name: 'P' })).rejects.toMatchObject({ code: 401 });
    const result = await h.run('createPack', ALICE, { name: 'P', discoverable: false });
    expect(result.data.discoverable).toBe(false);
    expect(h.calls).not.toContain('webacl.resource.addRights');
    expect(h.calls).not.toContain('activitypub.collection.add');
  });

  test('a pack read by anyone else: accepted members only; undiscoverable: not found', async () => {
    const h = harness({ approvals: { [CAROL]: 'manual' } });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BOB, CAROL] });
    const get = webId => service.actions.get.handler.call(h.self, h.ctxFor(webId, { resourceUri: data.uri }));
    const own = await get(ALICE);
    expect(own.items).toHaveLength(3);
    const anon = await get('anon');
    expect(anon.items.map(i => i.featuredObject)).toEqual([ALICE, BOB]);
    expect(anon.items.every(item => item.featureState === undefined && item.addedAt === undefined)).toBe(true);
    await h.run('updatePack', ALICE, { id: data.id, discoverable: false });
    expect(h.calls).toContain('webacl.resource.removeRights');
    await expect(get(BOB)).rejects.toMatchObject({ code: 404 });
  });

  test('the LDP API cannot write packs or consent records directly', async () => {
    const { refuseDirectWrites } = lib;
    const actions = refuseDirectWrites();
    const call = jest.fn();
    for (const name of ['post', 'put', 'patch', 'delete']) {
      expect(() => actions[name].handler({ params: {}, meta: { webId: ALICE }, call })).toThrow(/dashboard/);
    }
    actions.delete.handler({ params: { resourceUri: 'x' }, meta: { webId: 'system' }, call });
    expect(call).toHaveBeenCalledWith('ldp.resource.delete', { resourceUri: 'x' });
  });

  test('members: added, kept when declined, removed by the curator with their records', async () => {
    const h = harness({ approvals: { [CAROL]: 'manual' } });
    const { data } = await h.run('createPack', ALICE, { name: 'P' });
    const added = await h.run('addMembersToPack', ALICE, { id: data.id, actorUris: [BOB, CAROL, `${BASE}nobody`] });
    expect(added.members).toEqual([
      { actorUri: BOB, result: 'accepted' },
      { actorUri: CAROL, result: 'pending' },
      { actorUri: `${BASE}nobody`, result: 'refused', reason: 'unknown_account' }
    ]);
    // Adding again changes nothing (and writes nothing).
    const puts = h.calls.filter(a => a === 'ldp.resource.put').length;
    const again = await h.run('addMembersToPack', ALICE, { id: data.id, actorUri: BOB });
    expect(again.members).toEqual([{ actorUri: BOB, result: 'already_member' }]);
    expect(h.calls.filter(a => a === 'ldp.resource.put')).toHaveLength(puts);

    // Carol declines: her request goes, her entry stays as rejected, and she is not asked again.
    await h.run('declineRequest', CAROL, { packUri: data.uri });
    expect(h.records('IncomingFeatureRequest', CAROL)).toHaveLength(0);
    const reAsk = await h.run('addMembersToPack', ALICE, { id: data.id, actorUri: CAROL });
    expect(reAsk.members).toEqual([{ actorUri: CAROL, result: 'refused', reason: 'declined' }]);
    const kept = await h.run('removeMembersFromPack', ALICE, { id: data.id, actorUri: CAROL });
    expect(kept.members).toEqual([{ actorUri: CAROL, result: 'kept' }]);

    // The curator removes Bob: his entry and his authorization go.
    const removed = await h.run('removeMembersFromPack', ALICE, { id: data.id, actorUri: BOB });
    expect(removed.members).toEqual([{ actorUri: BOB, result: 'removed' }]);
    expect(removed.data.members.map(m => m.actorUri)).toEqual([ALICE, CAROL]);
    expect(h.records('FeatureAuthorization', BOB)).toHaveLength(0);
  });

  test('only the curator can change a pack', async () => {
    const h = harness();
    const { data } = await h.run('createPack', ALICE, { name: 'P' });
    await expect(h.run('updatePack', BOB, { id: data.id, name: 'Mine' })).rejects.toMatchObject({ code: 404 });
    await expect(h.run('addMembersToPack', BOB, { id: data.id, actorUri: CAROL })).rejects.toMatchObject({ code: 404 });
    await expect(h.run('removePack', BOB, { id: data.id })).rejects.toMatchObject({ code: 404 });
    await expect(h.run('getMine', ALICE, { id: '../bob' })).rejects.toMatchObject({ code: 404 });
    expect((await h.run('getMine', ALICE, { id: data.id })).data.name).toBe('P');
  });

  test('a member reviews requests, accepts, removes themselves and accepts again', async () => {
    const h = harness({ approvals: { [BOB]: 'manual' } });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BOB] });
    expect((await h.run('listRequests', BOB)).data).toEqual([
      expect.objectContaining({ uri: data.uri, curator: ALICE, name: 'P', state: 'pending' })
    ]);

    const accepted = await h.run('acceptRequest', BOB, { packUri: data.uri });
    expect(accepted.data.state).toBe('accepted');
    expect(h.records('FeatureAuthorization', BOB)).toHaveLength(1);
    expect(h.records('IncomingFeatureRequest', BOB)).toHaveLength(0);
    expect((await h.run('featuringMe', BOB)).data).toEqual([
      expect.objectContaining({ uri: data.uri, state: 'accepted' })
    ]);

    await h.run('removeMe', BOB, { packUri: data.uri });
    expect(h.records('FeatureAuthorization', BOB)).toHaveLength(0);
    let pack = (await h.run('getMine', ALICE, { id: data.id })).data;
    expect(pack.members.find(m => m.actorUri === BOB)).toMatchObject({ state: 'revoked', featureAuthorization: null });
    expect((await h.run('addMembersToPack', ALICE, { id: data.id, actorUri: BOB })).members[0].reason).toBe('declined');

    // Only Bob himself can come back.
    await h.run('acceptRequest', BOB, { packUri: data.uri });
    pack = (await h.run('getMine', ALICE, { id: data.id })).data;
    expect(pack.members.find(m => m.actorUri === BOB).state).toBe('accepted');

    // Someone never asked cannot add themselves.
    await expect(h.run('acceptRequest', CAROL, { packUri: data.uri })).rejects.toMatchObject({ code: 404 });
    await expect(h.run('acceptRequest', CAROL, { packUri: 'not a uri' })).rejects.toMatchObject({ code: 400 });
  });

  test('blocking the curator revokes the memberships in their packs', async () => {
    const h = harness();
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BOB] });
    const { data: other } = await h.run('createPack', CAROL, { name: 'Q', members: [BOB] });
    const ctx = h.ctxFor(BOB);
    await service.activities.revokeOnBlock.onEmit.call(h.self, ctx, { type: 'Block', actor: BOB, object: ALICE }, BOB);
    expect((await h.run('getMine', ALICE, { id: data.id })).data.members.find(m => m.actorUri === BOB).state).toBe(
      'revoked'
    );
    expect((await h.run('getMine', CAROL, { id: other.id })).data.members.find(m => m.actorUri === BOB).state).toBe(
      'accepted'
    );
    expect(h.records('FeatureAuthorization', BOB).map(([, r]) => r.interactingObject)).toEqual([other.uri]);
    // A block of someone elsewhere, or a failure, never throws.
    await service.activities.revokeOnBlock.onEmit.call(h.self, ctx, { type: 'Block', object: REMOTE }, BOB);
    expect(await service.activities.revokeOnBlock.match({ type: 'Block' })).toMatchObject({ match: true });
  });

  test("deleting a pack deletes the members' records and unlists it", async () => {
    const h = harness({ approvals: { [CAROL]: 'manual' } });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BOB, CAROL] });
    await h.run('removePack', ALICE, { id: data.id });
    expect(h.store.has(data.uri)).toBe(false);
    expect(h.records('FeatureAuthorization', BOB)).toHaveLength(0);
    expect(h.records('IncomingFeatureRequest', CAROL)).toHaveLength(0);
    expect(h.calls).toContain('activitypub.collection.remove');
    expect(h.events.map(e => e.payload.change)).toEqual(['created', 'deleted']);
  });

  test('a pack failing to store leaves no consent records behind', async () => {
    const h = harness();
    const original = h.call.getMockImplementation();
    h.call.mockImplementation(async (action, params) => {
      if (action === 'ldp.container.post' && params.forcedResourceUri) throw new Error('store down');
      return original(action, params);
    });
    await expect(h.run('createPack', ALICE, { name: 'P', members: [BOB] })).rejects.toThrow('store down');
    expect(h.records('FeatureAuthorization', BOB)).toHaveLength(0);
    expect(h.records('FeatureAuthorization', ALICE)).toHaveLength(0);
  });

  test('the 150 cap', async () => {
    const many = Array.from({ length: 160 }, (_, i) => `https://remote.example/u/${i}`);
    const h = harness();
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: many.slice(0, 50) });
    await h.run('addMembersToPack', ALICE, { id: data.id, actorUris: many.slice(50, 100) });
    const last = await h.run('addMembersToPack', ALICE, { id: data.id, actorUris: many.slice(100, 150) });
    expect(last.members.filter(m => m.result === 'pending')).toHaveLength(49);
    expect(last.members.at(-1)).toEqual({ actorUri: many[149], result: 'refused', reason: 'limit' });
    expect(last.data.members).toHaveLength(150);
  });

  test('the approval setting', async () => {
    const h = harness({ approvals: { [BOB]: 'manual' } });
    expect((await h.run('getApproval', BOB)).data.approval).toBe('manual');
    expect((await h.run('getApproval', CAROL)).data.approval).toBe('automatic');
    await expect(h.run('setApproval', CAROL, { approval: 'sometimes' })).rejects.toMatchObject({ code: 400 });
  });
});
