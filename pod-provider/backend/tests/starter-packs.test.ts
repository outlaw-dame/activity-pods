/**
 * Starter packs (lib/starter-packs.mts, services/starter-packs.service.mts, services/starter-pack-items.service.mts):
 * the input rules, the consent decisions and state changes, the stored and served shapes (Mastodon 4.6), and the
 * owner and member actions against an in-memory store: forged packs and items refused, one write per member change,
 * only accepted items public, the lock across cells, the discoverable repair and the account-deletion cleanup.
 */
import type { StarterPackMember, StarterPackView } from '../lib/starter-packs.mts';

jest.mock(
  '@semapps/ldp',
  () => ({
    ControlledContainerMixin: {},
    getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1]
  }),
  { virtual: true }
);
jest.mock(
  '@semapps/activitypub',
  () => ({
    ActivitiesHandlerMixin: {},
    ACTIVITY_TYPES: { BLOCK: 'Block', DELETE: 'Delete' },
    ACTOR_TYPES: { PERSON: 'Person' }
  }),
  { virtual: true }
);
jest.mock('@semapps/mime-types', () => ({ MIME_TYPES: { JSON: 'application/ld+json' } }), { virtual: true });
jest.mock('../config/config.js', () => ({ BASE_URL: 'https://pods.example.org/' }));
// The lock store is a double in these tests (each harness gives its own).
jest.mock('../utils/provider-invitations.mts', () => ({
  providerInvitationRedis: jest.fn(async () => {
    throw new Error('no Redis in unit tests');
  })
}));

const lib = require('../lib/starter-packs.mts');
const { StarterPacksService: service, CHANGED_EVENT } = require('../services/starter-packs.service.mts');
const { validateForContainer } = require('../lib/user-settings-validators.mts');

// An item of a pack as it is served (orderedItems).
interface ServedItem {
  id: string;
  featuredObject: string;
  published: string;
  featureState?: string;
}

// What an addition did for each account it was asked to add.
interface AdditionResult {
  actorUri: string;
  result: string;
  reason?: string;
}

type ViewMember = StarterPackView['members'][number];

const BASE = 'https://pods.example.org/';
const ALICE = `${BASE}alice`;
const BOB = `${BASE}bob`;
const CAROL = `${BASE}carol`;
const DAN = `${BASE}dan`;
const REMOTE = 'https://mastodon.example/users/erin';
const BSKY = 'did:plc:abcdefghijklmnopqrstuvwx';
const BSKY2 = 'did:plc:bcdefghijklmnopqrstuvwxy';
const FEP = 'https://w3id.org/fep/7aa9#';
const GTS = 'https://gotosocial.org/ns#';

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
    expect(lib.normalizeActorUri(` ${BSKY} `, local)).toBe(BSKY);
    expect(lib.normalizeActorUri('did:web:alice.example', local)).toBe('did:web:alice.example');
    // Bridgy Fed's address of a Bluesky account is that account.
    expect(lib.normalizeActorUri(`https://bsky.brid.gy/ap/${BSKY}`, local)).toBe(BSKY);
    expect(() => lib.normalizeActorUri('https://bsky.brid.gy/ap/did:plc:short', local)).toThrow();
    for (const bad of ['did:plc:short', 'did:key:z6Mk', 'did:plc:ABCDEFGHIJKLMNOPQRSTUVWX', 'did:web:a/b']) {
      expect(() => lib.normalizeActorUri(bad, local)).toThrow(lib.StarterPackInputError);
    }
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
  const member = (actorUri: string, state: string) => ({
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
    expect(
      lib.decideAddition({ ...base, actorUri: REMOTE, existing: undefined, isLocal: false, discoverable: true })
    ).toEqual({ action: 'request' });
    expect(lib.decideAddition({ ...base, actorUri: REMOTE, existing: undefined, isLocal: false })).toEqual({
      action: 'refuse',
      reason: 'not_discoverable'
    });
    // A Bluesky account: no consent flow there, so the discovery check stands in and it is accepted.
    expect(
      lib.decideAddition({ ...base, actorUri: BSKY, existing: undefined, isLocal: false, discoverable: true })
    ).toEqual({ action: 'accept' });
    for (const blocks of [{ curatorBlocks: true }, { blocksCurator: true }]) {
      expect(
        lib.decideAddition({
          ...base,
          actorUri: BSKY,
          existing: undefined,
          isLocal: false,
          discoverable: true,
          ...blocks
        })
      ).toEqual({ action: 'refuse', reason: 'blocked' });
    }
    expect(lib.decideAddition({ ...base, actorUri: BOB, existing: undefined, curatorBlocks: true })).toEqual({
      action: 'refuse',
      reason: 'blocked'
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

describe('JSON-LD shapes (Mastodon 4.6 FeaturedCollection / FeaturedItem)', () => {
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
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-02T00:00:00.000Z'
  };
  const members: [StarterPackMember, StarterPackMember, StarterPackMember] = [
    {
      itemUri: `${ALICE}/data/starter-pack-items/i1`,
      actorUri: ALICE,
      state: 'accepted',
      addedAt: '2026-01-01T00:00:00.000Z',
      updatedAt: '2026-01-01T00:00:00.000Z',
      featureAuthorization: `${ALICE}/data/feature-authorizations/1`
    },
    {
      itemUri: `${ALICE}/data/starter-pack-items/i2`,
      actorUri: BOB,
      state: 'pending',
      addedAt: '2026-01-01T00:00:01.000Z',
      updatedAt: '2026-01-01T00:00:01.000Z',
      featureAuthorization: null
    },
    {
      itemUri: `${ALICE}/data/starter-pack-items/i3`,
      actorUri: CAROL,
      state: 'revoked',
      addedAt: '2026-01-01T00:00:02.000Z',
      updatedAt: '2026-01-03T00:00:00.000Z',
      featureAuthorization: null
    }
  ];

  test("Mastodon's context terms, exactly", () => {
    const [as, terms] = lib.starterPackContext();
    expect(as).toBe('https://www.w3.org/ns/activitystreams');
    expect(terms).toMatchObject({
      FeaturedCollection: `${FEP}FeaturedCollection`,
      FeaturedItem: `${FEP}FeaturedItem`,
      FeatureRequest: `${FEP}FeatureRequest`,
      FeatureAuthorization: `${FEP}FeatureAuthorization`,
      topic: { '@id': `${FEP}topic`, '@type': '@id' },
      featuredObject: { '@id': `${FEP}featuredObject`, '@type': '@id' },
      featureAuthorization: { '@id': `${FEP}featureAuthorization`, '@type': '@id' },
      featuredCollections: { '@id': `${FEP}featuredCollections`, '@type': '@id' },
      discoverable: 'toot:discoverable',
      toot: 'http://joinmastodon.org/ns#',
      sensitive: 'as:sensitive',
      Hashtag: 'as:Hashtag',
      interactingObject: { '@id': `${GTS}interactingObject`, '@type': '@id' },
      interactionTarget: { '@id': `${GTS}interactionTarget`, '@type': '@id' }
    });
  });

  test('the pack is stored as metadata only: topic a Hashtag, description in summaryMap by language', () => {
    const resource = lib.packToResource(pack, { baseUrl: BASE });
    expect(resource).toMatchObject({
      type: 'FeaturedCollection',
      attributedTo: ALICE,
      name: 'Pack',
      summaryMap: { en: 'About' },
      icon: pack.avatar,
      topic: { type: 'Hashtag', name: '#rust', href: `${BASE}tags/rust` },
      language: 'en',
      sensitive: false,
      discoverable: true,
      published: pack.createdAt,
      updated: pack.updatedAt
    });
    expect(resource.summary).toBeUndefined();
    expect(resource.items).toBeUndefined();
    expect(resource.orderedItems).toBeUndefined();
    expect(lib.packFromResource(resource)).toEqual(pack);
    // Without a language, `summary` (as Mastodon).
    const plain = lib.packToResource({ ...pack, language: null });
    expect(plain.summary).toBe('About');
    expect(plain.summaryMap).toBeUndefined();
    expect(lib.packFromResource(plain).description).toBe('About');
    // Something else is not a pack.
    expect(lib.packFromResource({ ...resource, type: 'Note' })).toBeNull();
  });

  test('an item: its own id, published, featuredObject, featureAuthorization; read back', () => {
    const resource = lib.itemToResource(members[0], { curator: ALICE, packUri: pack.uri });
    expect(resource).toMatchObject({
      id: members[0].itemUri,
      type: 'FeaturedItem',
      attributedTo: ALICE,
      featuredIn: pack.uri,
      featuredObject: ALICE,
      featureAuthorization: members[0].featureAuthorization,
      featureState: 'accepted',
      published: members[0].addedAt,
      updated: members[0].updatedAt
    });
    expect(lib.memberFromItem(resource, { curator: ALICE, packUri: pack.uri })).toEqual(members[0]);
    // An item of another pack or curator, or of another type, is none.
    expect(lib.memberFromItem(resource, { packUri: `${ALICE}/data/starter-packs/other` })).toBeNull();
    expect(lib.memberFromItem(resource, { curator: BOB })).toBeNull();
    expect(lib.memberFromItem({ ...resource, type: 'Note' })).toBeNull();
  });

  test('served: orderedItems of accepted members only, each with id and published, and totalItems', () => {
    const view = lib.packDocument(pack, members, { baseUrl: BASE });
    expect(view.type).toBe('FeaturedCollection');
    expect(view.totalItems).toBe(1);
    expect(view.orderedItems).toEqual([
      {
        id: members[0].itemUri,
        type: 'FeaturedItem',
        featuredObject: ALICE,
        featureAuthorization: members[0].featureAuthorization,
        published: members[0].addedAt
      }
    ]);
    expect(view.items).toBeUndefined();
    expect(JSON.stringify(view)).not.toContain(BOB);
    expect(JSON.stringify(view)).not.toContain(CAROL);
    expect(JSON.stringify(view.orderedItems)).not.toContain('featureState');
    // `updated` covers the members' changes too.
    expect(view.updated).toBe('2026-01-03T00:00:00.000Z');
    // The curator's own read lists every item with its state.
    const own = lib.packDocument(pack, members, { everyone: true });
    expect(own.orderedItems.map((item: { featureState: string }) => item.featureState)).toEqual([
      'accepted',
      'pending',
      'revoked'
    ]);
    expect(own.totalItems).toBe(1);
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

  test('only a direct child of the container, shaped like an id, can be a pack or an item', () => {
    const container = `${ALICE}/data/starter-packs/`;
    expect(lib.isDirectChild(`${container}abc`, container)).toBe(true);
    expect(lib.isDirectChild(`${container}abc`, container.slice(0, -1))).toBe(true);
    expect(lib.isDirectChild(`${ALICE}/data/notes/abc`, container)).toBe(false);
    expect(lib.isDirectChild(`${container}a/b`, container)).toBe(false);
    expect(lib.isDirectChild(container, container)).toBe(false);
    expect(lib.isDirectChild(`${container}abc?x=1`, container)).toBe(false);
    expect(lib.isDirectChild(`${container}abc#x`, container)).toBe(false);
    expect(lib.isDirectChild(`${BASE}alice2/data/starter-packs/abc`, container)).toBe(false);
  });

  test("the provider's global context gets the FEP-7aa9 terms, so actors show featuredCollections", () => {
    // Set by the isolated require below.
    let ProviderOntologiesService!: typeof import('../services/core/ontologies.mts').ProviderOntologiesService;
    let featuredCollectionsTerms!: typeof import('../utils/featured-collections-jsonld-terms.mts').featuredCollectionsTerms;
    jest.isolateModules(() => {
      // Only the list of ontologies is looked at here (the SemApps service itself is not started).
      const names = [
        'as',
        'sec',
        'dc',
        'did',
        'pair',
        'void',
        'interop',
        'notify',
        'oidc',
        'solid',
        'apods',
        'pim',
        'vcard'
      ];
      jest.doMock(
        '@semapps/ontologies',
        () => ({ OntologiesService: {}, ...Object.fromEntries(names.map(prefix => [prefix, { prefix }])) }),
        { virtual: true }
      );
      ({ ProviderOntologiesService } = require('../services/core/ontologies.mts'));
      ({ featuredCollectionsTerms } = require('../utils/featured-collections-jsonld-terms.mts'));
    });
    expect(ProviderOntologiesService.settings.ontologies).toContain(featuredCollectionsTerms);
    expect(featuredCollectionsTerms.jsonldContext).toMatchObject({
      featuredCollections: { '@id': `${FEP}featuredCollections`, '@type': '@id' },
      FeaturedCollection: `${FEP}FeaturedCollection`,
      FeaturedItem: `${FEP}FeaturedItem`,
      FeatureAuthorization: `${FEP}FeatureAuthorization`,
      featuredObject: { '@id': `${FEP}featuredObject`, '@type': '@id' },
      featureAuthorization: { '@id': `${FEP}featureAuthorization`, '@type': '@id' },
      topic: { '@id': `${FEP}topic`, '@type': '@id' }
    });
    const prefixes = ProviderOntologiesService.settings.ontologies.map(ontology => ontology.prefix);
    expect(new Set(prefixes).size).toBe(prefixes.length);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The service, against an in-memory store
// ---------------------------------------------------------------------------------------------------------------

/** A Redis double for the lock scripts (SET NX PX, compare-and-delete, compare-and-pexpire). */
function fakeRedis() {
  const keys = new Map<string, string>();
  const calls: string[] = [];
  const redis = {
    keys,
    calls,
    down: false,
    async eval(script: string, _n: number, key: string, token: string) {
      if (redis.down) throw new Error('connection refused');
      if (script.includes("'NX'")) {
        calls.push('acquire');
        if (keys.has(key)) return 0;
        keys.set(key, token);
        return 1;
      }
      if (script.includes("'DEL'")) {
        calls.push('release');
        if (keys.get(key) !== token) return 0;
        keys.delete(key);
        return 1;
      }
      calls.push('renew');
      return keys.get(key) === token ? 1 : 0;
    },
    async get(key: string) {
      if (redis.down) throw new Error('connection refused');
      return keys.has(key) ? keys.get(key) : null;
    },
    async set(key: string, value: string, _px?: string, _ms?: number, nx?: string) {
      if (redis.down) throw new Error('connection refused');
      calls.push('set');
      if (nx === 'NX' && keys.has(key)) return null;
      keys.set(key, value);
      return 'OK';
    }
  };
  return redis;
}

// The service's queries hold the containers these read, so the store double takes them as found.
const literalAfter = (q: string, marker: string) => new RegExp(`${marker}\\), "([^"]+)"\\)`).exec(q)?.[1];
const iriAfter = (q: string, predicate: string) =>
  new RegExp(`<${predicate.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}> <([^>]+)>`).exec(q)?.[1];

type FakeRedis = ReturnType<typeof fakeRedis>;
type AtBlock = [owner: string, did: string, kind: 'blocking' | 'blockedBy'];
type DomainBlock = [owner: string, host: string];

interface HarnessOptions {
  actors?: string[];
  blocks?: [owner: string, actor: string][];
  approvals?: Record<string, string>;
  deleted?: string[];
  redis?: FakeRedis;
  consent?: Record<string, true | string>;
  consentDown?: boolean;
  atBlocks?: AtBlock[];
  domainBlocks?: DomainBlock[];
  dids?: Record<string, string>;
  atPartial?: Set<string>;
  federation?: boolean;
  remote?: Record<string, unknown>;
  inboundLimit?: number;
  serverBlocks?: string[] | 'down';
  atproto?: boolean;
  atprotoStatus?: number | (() => number);
  remotePacks?: Record<string, unknown>;
  membership?: string | null;
  originals?: Record<string, string> | 'down';
  packNames?: Record<string, string>;
  appRights?: Record<string, string[]>;
  relationshipsWait?: () => Promise<void>;
  onOriginals?: () => void;
}

// An entry of the service's `activities` (ActivitiesHandlerMixin): how an activity is matched and handled.
interface ActivityHandler {
  match: (this: unknown, activity: unknown) => Promise<{ match: boolean }>;
  onReceive?: (this: unknown, ctx: unknown, activity: unknown, recipientUri: string) => Promise<unknown>;
  onEmit?: (this: unknown, ctx: unknown, activity: unknown, emitterUri: string) => Promise<unknown>;
}

// An account the sidecar's discovery consent check is asked about.
interface ConsentAccount {
  did?: string;
  actorUri?: string;
  [key: string]: unknown;
}

// The service's methods that tests call or replace; harness() binds every method to the stand-in.
interface StarterPacksMethods {
  readPack(ctx: unknown, uri: string): Promise<unknown>;
  withPackLock(packUri: string, task: () => Promise<unknown>): Promise<unknown>;
  listMembers(...args: unknown[]): Promise<unknown>;
  atprotoSyncBody(...args: unknown[]): Promise<{ members: string[] }>;
}

function harness({
  actors = [ALICE, BOB, CAROL, DAN],
  blocks = [],
  approvals = {},
  deleted = [],
  redis = fakeRedis(),
  // What the sidecar's discovery consent check answers for accounts elsewhere (true, or the reason it says no).
  consent = {},
  consentDown = false,
  // ATProto blocks: [ownerWebId, did, 'blocking' | 'blockedBy'] (block records, Settings entries, block lists).
  atBlocks = [],
  // The curator's domain blocklists: [ownerWebId, host].
  domainBlocks = [],
  // DIDs of accounts here: { webId: did }.
  dids = {},
  // Owners whose ATProto block check can only answer from part of its sources (the sidecar unreachable).
  atPartial = new Set(),
  // Sending and answering over ActivityPub (FEP-7aa9); off unless a test is about it.
  federation = false,
  // Documents on other servers, as ldp.remote.get fetches them: { uri: document } (missing: the fetch fails).
  remote = {},
  // Feature requests one server may send one account here in an hour (the starter_pack_inbound bucket).
  inboundLimit = Infinity,
  // Domains the whole server blocks, as the sidecar lists them ('down': the list cannot be read).
  serverBlocks = [],
  // Writing packs to ATProto through the sidecar (off unless a test is about it); the status it answers with.
  atproto = false,
  atprotoStatus = 200,
  // Packs elsewhere, as the sidecar reads them from their origin: { uri: answer body | HTTP status }.
  remotePacks = {},
  // What the sidecar answers about leaving a Bluesky pack (null: it cannot).
  membership = 'left',
  // Bridged copies the sidecar knows, with the person's own account ('down': it cannot look now).
  originals = {},
  // How a pack must name an account, where that is not the person's own account.
  packNames = {},
  appRights = {},
  // Holds the answer about ATProto blocks back; told when the sidecar is asked about bridged copies.
  relationshipsWait,
  onOriginals
}: HarnessOptions = {}) {
  const membershipSent: { method?: string; auth?: string; body: any }[] = [];
  const remoteAsked: (string | null)[] = [];
  // What was sent to the sidecar's ATProto writer; the body is the JSON it was given.
  const atprotoSent: { method?: string; auth?: string; body: any }[] = [];
  const inboundCounts = new Map<string, number>();
  // The stored resources (JSON-LD documents), by URI.
  const store = new Map<string, any>();
  // What anyone may read; a test may ask about a record that is gone (undefined).
  const anon = new Set<string | undefined>();
  const calls: string[] = [];
  const writes: { action: string; uri: string }[] = [];
  const events: { event: string; payload: Record<string, unknown> }[] = [];
  const blockSet = new Set(blocks.map(([owner, actor]) => `${owner} ${actor}`));
  const consentAsked: ConsentAccount[] = [];
  // What the accounts' outboxes sent (transient activities), in order.
  const sent: Record<string, any>[] = [];
  // Like atproto.block-enforcement: a partial check (Settings entries only) throws when every source must answer.
  const relationshipOf = (ownerUri: string, did: string, complete?: boolean) => {
    if (atPartial.has(ownerUri) && complete) throw Object.assign(new Error('sidecar unreachable'), { code: 503 });
    const has = (kind: string) => atBlocks.some(([o, d, k]) => o === ownerUri && d === did && k === kind);
    return atPartial.has(ownerUri)
      ? { blocking: false, blockedBy: false }
      : { blocking: has('blocking'), blockedBy: has('blockedBy') };
  };
  // The sidecar, reached with fetch; every request here carries headers.
  global.fetch = jest.fn(
    async (url: string, init: { method?: string; headers: Record<string, string>; body: string }) => {
      if (String(url).endsWith('/internal/starter-packs/atproto')) {
        atprotoSent.push({ method: init.method, auth: init.headers.authorization, body: JSON.parse(init.body) });
        const status = typeof atprotoStatus === 'function' ? atprotoStatus() : atprotoStatus;
        return {
          ok: status >= 200 && status < 300,
          status,
          json: async () => (status === 200 ? { state: 'published' } : { error: 'unavailable' })
        };
      }
      if (String(url).endsWith('/internal/starter-packs/atproto/membership')) {
        membershipSent.push({ method: init.method, auth: init.headers.authorization, body: JSON.parse(init.body) });
        return { ok: membership !== null, status: membership ? 200 : 503, json: async () => ({ state: membership }) };
      }
      if (String(url).includes('/internal/starter-packs/remote?')) {
        expect(init.headers.authorization).toBe('Bearer token');
        const uri = new URL(String(url)).searchParams.get('uri');
        remoteAsked.push(uri);
        // The service always names the pack it asks for.
        const answer = uri! in remotePacks ? remotePacks[uri!] : { state: 'absent' };
        if (typeof answer === 'number') return { ok: false, status: answer, json: async () => ({}) };
        return { ok: true, status: 200, json: async () => JSON.parse(JSON.stringify(answer)) };
      }
      if (String(url).endsWith('/internal/starter-packs/originals')) {
        expect(init.headers.authorization).toBe('Bearer token');
        onOriginals?.();
        if (originals === 'down') return { ok: false, status: 503, json: async () => ({}) };
        const { accounts } = JSON.parse(init.body) as { accounts: string[] };
        // The sidecar takes at most 50 at a time.
        if (accounts.length > 50) return { ok: false, status: 400, json: async () => ({}) };
        const known = originals;
        const named: Record<string, string> = { ...originals, ...packNames };
        return {
          ok: true,
          status: 200,
          json: async () => ({
            originals: Object.fromEntries(accounts.filter(id => known[id]).map(id => [id, known[id]])),
            copies: Object.fromEntries(
              Object.entries(known).flatMap(([did, uri]) => (accounts.includes(uri) ? [[uri, did]] : []))
            ),
            members: Object.fromEntries(accounts.filter(id => named[id]).map(id => [id, named[id]])),
            unknown: []
          })
        };
      }
      if (String(url).endsWith('/internal/moderation/domain-blocks')) {
        if (serverBlocks === 'down') return { ok: false, status: 503, json: async () => ({}) };
        return { ok: true, status: 200, json: async () => ({ domains: [...serverBlocks] }) };
      }
      if (!String(url).endsWith('/internal/discovery/consent')) throw new Error(`unexpected fetch ${url}`);
      if (consentDown) return { ok: false, status: 503, json: async () => ({}) };
      const { accounts, allowHiddenFromLoggedOut } = JSON.parse(init.body);
      // Adding someone allows it; showing a pack to everyone asks who hides, about ATProto accounts only.
      if (allowHiddenFromLoggedOut !== true)
        expect(accounts.every((account: ConsentAccount) => account.did)).toBe(true);
      else consentAsked.push(...accounts);
      return {
        ok: true,
        status: 200,
        json: async () => ({
          results: accounts.map((account: ConsentAccount) => {
            // Each account is named by its DID or its actor URI.
            const id = (account.did || account.actorUri)!;
            const said = id in consent ? consent[id] : true;
            const answer = said === 'hidden_from_logged_out' && allowHiddenFromLoggedOut ? true : said;
            return answer === true ? { ...account, ok: true } : { ...account, ok: false, reason: answer };
          })
        })
      };
    }
  ) as unknown as typeof fetch;
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- kept beside its siblings, unused
  const containerOf = (uri: string) => uri.slice(0, uri.lastIndexOf('/') + 1);
  const ownerOf = (uri: string) => `${BASE}${uri.slice(BASE.length).split('/')[0]}`;
  const podRootOf = (uri: string) => `${ownerOf(uri)}/data/`;
  let counter = 0;

  const self = {
    settings: {
      ...service.settings,
      baseUrl: BASE,
      accept: 'application/ld+json',
      distributedLock: true,
      consentSidecarUrl: 'http://sidecar.test',
      atprotoSync: atproto,
      atprotoSyncDelayMs: 5,
      consentSidecarToken: 'token',
      atprotoRecheckDelayMs: 1,
      retryDelayMs: 5,
      retryAttempts: 3,
      federation,
      announceDelayMs: 1
    },
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() },
    broker: { call: jest.fn() },
    locks: new Map(),
    lockRedisClient: redis,
    knownContainers: new Set(),
    knownCollections: new Set(),
    atprotoRechecks: new Map(),
    signedOutAnswers: new Map(),
    retryTimers: new Set<ReturnType<typeof setTimeout>>(),
    announcements: new Map(),
    answersInFlight: new Set(),
    serverBlocks: null as { domains: Set<string>; at: number } | null,
    serverBlocksTimer: null,
    atprotoSyncs: new Map<string, ReturnType<typeof setTimeout>>(),
    approvalCache: new Map(),
    actions: { getContainerUri: async ({ webId }: { webId: string }) => `${webId}/data/starter-packs/` }
  };
  for (const [name, fn] of Object.entries<(...args: never[]) => unknown>(service.methods))
    (self as Record<string, unknown>)[name] = fn.bind(self);

  const typed = (type: string) => [...store.entries()].filter(([, r]) => r.type === type);

  const call = jest.fn(async (action: string, params: any = {}): Promise<unknown> => {
    calls.push(action);
    switch (action) {
      case 'auth.account.find':
        return actors.map(webId => ({ webId }));
      case 'rate-limiter.check': {
        if (params.bucket !== 'starter_pack_inbound') return { allowed: true };
        const count = (inboundCounts.get(params.identifier) || 0) + 1;
        inboundCounts.set(params.identifier, count);
        return { allowed: count <= inboundLimit };
      }
      case 'starter-pack-items.getContainerUri':
        return `${params.webId}/data/starter-pack-items/`;
      case 'starter-pack-feature-authorizations.getContainerUri':
        return `${params.webId}/data/feature-authorizations/`;
      case 'starter-pack-feature-requests.getContainerUri':
        return `${params.webId}/data/feature-requests/`;
      case 'ldp.container.exist':
      case 'ldp.container.createAndAttach':
        return true;
      // Like production (resourcesWithContainerPath: false): a generated id sits at the Pod's storage root,
      // never inside the container, so only forcedResourceUri keeps a resource in its container.
      case 'ldp.resource.generateId':
        return `${podRootOf(params.containerUri)}pack${++counter}`;
      case 'ldp.resource.exist':
        return store.has(params.resourceUri);
      case 'ldp.container.post': {
        const uri = params.forcedResourceUri || `${podRootOf(params.containerUri)}r${++counter}`;
        expect(params.resource.id).toBeUndefined();
        store.set(uri, JSON.parse(JSON.stringify({ ...params.resource, id: uri })));
        writes.push({ action: 'post', uri });
        return uri;
      }
      case 'ldp.resource.put': {
        const uri = params.resource.id;
        if (!store.has(uri)) throw Object.assign(new Error('not found'), { code: 404 });
        store.set(uri, JSON.parse(JSON.stringify(params.resource)));
        writes.push({ action: 'put', uri });
        return null;
      }
      case 'ldp.resource.patch':
        for (const { predicate, object } of params.triplesToRemove) {
          expect(predicate.value).toBe(lib.FEATURED_OBJECT);
          expect(store.get(params.resourceUri).featuredObject).toBe(object.value);
          delete store.get(params.resourceUri).featuredObject;
        }
        return null;
      case 'ldp.resource.delete':
        // As in production: the resource is read in the provider's context first, where `did` is a prefix.
        if (String(store.get(params.resourceUri)?.featuredObject).startsWith('did:')) {
          throw new Error('Absolute IRI confused with prefix "did".');
        }
        if (!store.delete(params.resourceUri)) throw Object.assign(new Error('not found'), { code: 404 });
        anon.delete(params.resourceUri);
        writes.push({ action: 'delete', uri: params.resourceUri });
        return null;
      case 'ldp.resource.get': {
        if (params.resourceUri.includes('/data/trust-')) {
          const host = params.resourceUri.split('/data/trust-')[1];
          return { sourceType: 'domain-blocklist', scopes: ['filter:actor'], source: host, enabled: true };
        }
        if (params.resourceUri.includes('/data/files/'))
          return { 'semapps:mimeType': params.resourceUri.endsWith('.gif') ? 'image/gif' : 'image/png' };
        const r = store.get(params.resourceUri);
        if (!r) throw Object.assign(new Error('not found'), { code: 404 });
        // The reader's own rights (when the call names a reader).
        const reader = params.webId;
        if (reader && reader !== 'system' && reader !== ownerOf(params.resourceUri) && !anon.has(params.resourceUri)) {
          throw Object.assign(new Error('forbidden'), { code: 403 });
        }
        return JSON.parse(JSON.stringify(r));
      }
      case 'app-registrations.isRegistered':
        return Boolean(appRights[`${params.appUri} ${params.podOwner}`]);
      case 'access-authorizations.getSpecialRights':
        return appRights[`${params.appUri} ${params.podOwner}`];
      case 'activitypub.actor.get':
        if (!actors.includes(params.actorUri)) throw Object.assign(new Error('not found'), { code: 404 });
        return {
          id: params.actorUri,
          inbox: `${params.actorUri}/inbox`,
          outbox: `${params.actorUri}/outbox`,
          followers: `${params.actorUri}/followers`
        };
      case 'activitypub.outbox.post': {
        const { collectionUri, transient, ...activity } = params;
        expect(transient).toBe(true);
        sent.push({ outbox: collectionUri, ...activity });
        return null;
      }
      case 'ldp.remote.get':
        if (!(params.resourceUri in remote)) throw Object.assign(new Error('unreachable'), { code: 504 });
        return JSON.parse(JSON.stringify(remote[params.resourceUri]));
      case 'auth.account.findByWebId':
        return deleted.includes(params.webId)
          ? { webId: params.webId, deletedAt: '2026-01-01' }
          : { webId: params.webId };
      case 'activitypub.block-enforcement.isBlocked':
        return blockSet.has(`${params.ownerUri} ${params.actorUri}`);
      case 'identitybindings.getByCanonicalAccountId':
        return dids[params.canonicalAccountId] ? { atprotoDid: dids[params.canonicalAccountId] } : null;
      case 'identitybindings.getByDid': {
        const webId = Object.keys(dids).find(key => dids[key] === params.atprotoDid);
        return webId ? { canonicalAccountId: webId, webId, atprotoDid: params.atprotoDid } : null;
      }
      case 'atproto.block-enforcement.relationship':
        return relationshipOf(params.ownerUri, params.did, params.complete);
      case 'atproto.block-enforcement.relationships':
        await relationshipsWait?.();
        return Object.fromEntries(
          params.dids.map((did: string) => [did, relationshipOf(params.ownerUri, did, params.complete)])
        );
      case 'triplestore.query': {
        const q = params.query;
        if (q.includes('TrustSource')) {
          return domainBlocks
            .filter(([owner]) => q.includes(`${owner}/data/`))
            .map(([owner, host]) => ({ resource: { value: `${owner}/data/trust-${host}` } }));
        }
        const kind = /# starter-packs:([a-z]+)/.exec(q)?.[1];
        if (kind === 'packs') {
          const container = literalAfter(q, 'STR\\(\\?pack')!;
          return typed('FeaturedCollection')
            .filter(([uri]) => uri.startsWith(container))
            .map(([uri]) => ({ pack: { value: uri } }));
        }
        if (kind === 'items') {
          const container = literalAfter(q, 'STR\\(\\?item')!;
          const packUri = iriAfter(q, 'http://activitypods.org/ns/core#featuredIn');
          const curator = iriAfter(q, 'https://www.w3.org/ns/activitystreams#attributedTo');
          return typed('FeaturedItem')
            .filter(([uri, r]) => uri.startsWith(container) && r.featuredIn === packUri && r.attributedTo === curator)
            .map(([uri, r]) => ({
              item: { value: uri },
              actor: { value: r.featuredObject },
              state: { value: r.featureState },
              ...(r.featureAuthorization ? { authorization: { value: r.featureAuthorization } } : {}),
              ...(r.featureRequest ? { request: { value: r.featureRequest } } : {}),
              published: { value: r.published },
              updated: { value: r.updated }
            }));
        }
        if (kind === 'member') {
          // # starter-packs:member-items
          const container = literalAfter(q, 'STR\\(\\?item')!;
          const curator = iriAfter(q, 'https://www.w3.org/ns/activitystreams#attributedTo');
          const actor = iriAfter(q, 'https://w3id.org/fep/7aa9#featuredObject');
          return typed('FeaturedItem')
            .filter(([uri, r]) => uri.startsWith(container) && r.attributedTo === curator && r.featuredObject === actor)
            .map(([uri, r]) => ({
              item: { value: uri },
              pack: { value: r.featuredIn },
              state: { value: r.featureState },
              ...(r.featureAuthorization ? { authorization: { value: r.featureAuthorization } } : {}),
              ...(r.featureRequest ? { request: { value: r.featureRequest } } : {})
            }));
        }
        if (kind === 'approval') {
          const owner = Object.keys(approvals).find(webId => q.includes(`"${webId}/data/"`));
          return owner ? [{ value: { value: approvals[owner] }, pref: { value: `${owner}/data/pref` } }] : [];
        }
        const type =
          kind === 'authorizations'
            ? 'FeatureAuthorization'
            : kind === 'declined'
              ? 'DeclinedFeature'
              : 'IncomingFeatureRequest';
        const container = literalAfter(q, 'STR\\(\\?record')!;
        const packUri = iriAfter(q, `${GTS}interactingObject`);
        const target = iriAfter(q, `${GTS}interactionTarget`);
        return typed(type)
          .filter(
            ([uri, r]) =>
              uri.startsWith(container) &&
              r.interactionTarget === target &&
              (!packUri || r.interactingObject === packUri)
          )
          .map(([uri, r]) => ({
            record: { value: uri },
            ...(packUri ? {} : { pack: { value: r.interactingObject } }),
            ...(r.curator || r.actor ? { curator: { value: r.curator || r.actor } } : {}),
            ...(r.featureRequest ? { requestId: { value: r.featureRequest } } : {})
          }));
      }
      case 'webacl.resource.addRights':
        anon.add(params.resourceUri);
        writes.push({ action: 'acl+', uri: params.resourceUri });
        return null;
      case 'webacl.resource.removeRights':
        anon.delete(params.resourceUri);
        writes.push({ action: 'acl-', uri: params.resourceUri });
        return null;
      case 'webacl.resource.hasRights':
        return { read: anon.has(params.resourceUri) };
      case 'activitypub.collection.add':
      case 'activitypub.collection.remove':
      case 'activitypub.collections-registry.createAndAttachCollection':
        writes.push({ action, uri: params.itemUri || params.objectUri });
        return null;
      case 'activitypub.collection.exist':
        return false;
      default:
        throw new Error(`unexpected ${action}`);
    }
  });

  const ctxFor = (webId: string | null, params: Record<string, unknown> = {}) => ({
    params,
    meta: { webId },
    call,
    emit: (event: string, payload: Record<string, unknown>) => events.push({ event, payload })
  });
  const run = (name: string, webId: string | null, params?: Record<string, unknown>) =>
    service.actions[name].handler.call(self, ctxFor(webId, params));
  const runWith = (name: string, meta: Record<string, unknown>, params?: Record<string, unknown>) => {
    const ctx = { ...ctxFor(null, params), meta };
    return service.actions[name].handler.call(self, ctx);
  };
  const get = (webId: string, uri: string) =>
    service.actions.get.handler.call(self, ctxFor(webId, { resourceUri: uri, webId }));
  const records = (type: string, owner: string) =>
    [...store.entries()].filter(([uri, r]) => r.type === type && uri.startsWith(`${owner}/`));
  const itemOf = (packUri: string, actorUri: string) =>
    [...store.entries()].find(
      ([, r]) => r.type === 'FeaturedItem' && r.featuredIn === packUri && r.featuredObject === actorUri
    );
  self.broker.call = jest.fn((action: string, params: Record<string, unknown>) => {
    const name = action.replace(/^starter-packs\./u, '');
    if (!service.actions[name]) return call(action, params);
    return service.actions[name].handler.call(self, ctxFor(null, params));
  });
  // An activity received by `recipientUri`'s inbox, through the service's handlers (as the mixin runs them).
  const receive = async (activity: Record<string, unknown>, recipientUri: string) => {
    for (const handler of Object.values<ActivityHandler>(service.activities)) {
      if (!handler.onReceive) continue;
      const { match } = await handler.match.call(self, activity);
      if (match) await handler.onReceive.call(self, ctxFor(null), activity, recipientUri);
    }
  };
  return {
    self: self as typeof self & StarterPacksMethods,
    store,
    anon,
    calls,
    writes,
    events,
    run,
    runWith,
    get,
    ctxFor,
    records,
    itemOf,
    call,
    redis,
    consentAsked,
    sent,
    receive,
    blockSet,
    atprotoSent,
    remoteAsked,
    membershipSent
  };
}

type Harness = ReturnType<typeof harness>;

const realFetch = global.fetch;
afterAll(() => {
  global.fetch = realFetch;
});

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

  test('create: the curator first, one item per member, consent in each member Pod, public when discoverable', async () => {
    const h = harness({ approvals: { [CAROL]: 'manual' }, blocks: [[DAN, ALICE]] });
    const result = await h.run('createPack', ALICE, {
      name: ' Friends ',
      topic: '#Rust',
      avatar: `${ALICE}/data/files/a.png`,
      members: [BOB, CAROL, DAN, REMOTE, ALICE]
    });
    expect(result.data.name).toBe('Friends');
    expect(result.data.topic).toBe('rust');
    expect(result.warning).toBeUndefined();
    expect(result.members).toEqual([
      { actorUri: BOB, result: 'accepted' },
      { actorUri: CAROL, result: 'pending' },
      { actorUri: DAN, result: 'refused', reason: 'blocked' },
      { actorUri: REMOTE, result: 'pending' }
    ]);
    const states = Object.fromEntries(result.data.members.map((m: StarterPackMember) => [m.actorUri, m.state]));
    expect(states).toEqual({ [ALICE]: 'accepted', [BOB]: 'accepted', [CAROL]: 'pending', [REMOTE]: 'pending' });

    // The pack holds metadata only; each member is an item of its own in the curator's items container.
    const stored = h.store.get(result.data.uri);
    expect(stored.items).toBeUndefined();
    expect(stored.topic).toEqual({ type: 'Hashtag', name: '#rust', href: `${BASE}tags/rust` });
    const items = h.records('FeaturedItem', ALICE);
    expect(items).toHaveLength(4);
    expect(items.every(([uri]) => uri.startsWith(`${ALICE}/data/starter-pack-items/`))).toBe(true);

    // Consent lives in each member's own Pod: an authorization for Bob (and Alice), a request for Carol.
    const bobAuth = h.records('FeatureAuthorization', BOB);
    expect(bobAuth).toHaveLength(1);
    expect(bobAuth[0]![1]).toMatchObject({
      attributedTo: BOB,
      interactingObject: result.data.uri,
      interactionTarget: BOB
    });
    expect(result.data.members.find((m: StarterPackMember) => m.actorUri === BOB).featureAuthorization).toBe(
      bobAuth[0]![0]
    );
    expect(h.records('FeatureAuthorization', ALICE)).toHaveLength(1);
    expect(h.records('IncomingFeatureRequest', CAROL)).toHaveLength(1);
    expect(h.records('FeatureAuthorization', CAROL)).toHaveLength(0);

    // Discoverable (by default): the pack, the accepted items, their authorizations and the avatar are public;
    // the pending items are not. Listed, and the change announced.
    expect(h.anon.has(result.data.uri)).toBe(true);
    expect(h.anon.has(h.itemOf(result.data.uri, BOB)![0])).toBe(true);
    expect(h.anon.has(bobAuth[0]![0])).toBe(true);
    expect(h.anon.has(h.itemOf(result.data.uri, CAROL)![0])).toBe(false);
    expect(h.anon.has(h.itemOf(result.data.uri, REMOTE)![0])).toBe(false);
    expect(h.anon.has(`${ALICE}/data/files/a.png`)).toBe(true);
    expect(h.calls).toContain('activitypub.collection.add');
    expect(h.events).toEqual([
      { event: CHANGED_EVENT, payload: { curatorWebId: ALICE, packUri: result.data.uri, change: 'created' } }
    ]);
    expect(h.writes.filter(w => w.action === 'put')).toHaveLength(0);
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
    const result = await h.run('createPack', ALICE, { name: 'P', discoverable: false, members: [BOB] });
    expect(result.data.discoverable).toBe(false);
    expect(h.anon.size).toBe(0);
    expect(h.calls).not.toContain('activitypub.collection.add');
    // Bob's authorization for a private pack says nothing to anyone else.
    expect(h.anon.has(h.records('FeatureAuthorization', BOB)[0]![0])).toBe(false);
  });

  test('a pack read by anyone else: accepted members only (Mastodon shape); undiscoverable: not found', async () => {
    const h = harness({ approvals: { [CAROL]: 'manual' } });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BOB, CAROL] });
    const own = await h.get(ALICE, data.uri);
    expect(own.orderedItems).toHaveLength(3);
    const anon = await h.get('anon', data.uri);
    expect(anon.type).toBe('FeaturedCollection');
    expect(anon.totalItems).toBe(2);
    expect(anon.orderedItems.map((i: ServedItem) => i.featuredObject)).toEqual([ALICE, BOB]);
    expect(
      anon.orderedItems.every((item: ServedItem) => item.id && item.published && item.featureState === undefined)
    ).toBe(true);
    await h.run('updatePack', ALICE, { id: data.id, discoverable: false });
    expect(h.calls).toContain('webacl.resource.removeRights');
    await expect(h.get(BOB, data.uri)).rejects.toMatchObject({ code: 403 });
    // Even with rights left behind, an undiscoverable pack is not served to anyone else.
    h.anon.add(data.uri);
    await expect(h.get(BOB, data.uri)).rejects.toMatchObject({ code: 404 });
  });

  test('only accepted items of a discoverable pack are public, and they follow discoverable both ways', async () => {
    const h = harness({ approvals: { [CAROL]: 'manual' } });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BOB, CAROL, REMOTE] });
    const item = (actor: string) => h.itemOf(data.uri, actor)![0];
    const bobAuth = () => h.records('FeatureAuthorization', BOB)[0]?.[0];
    expect([item(ALICE), item(BOB), bobAuth()].every(uri => h.anon.has(uri))).toBe(true);
    expect([item(CAROL), item(REMOTE)].some(uri => h.anon.has(uri))).toBe(false);

    await h.run('updatePack', ALICE, { id: data.id, discoverable: false });
    expect([data.uri, item(ALICE), item(BOB), bobAuth()].some(uri => h.anon.has(uri))).toBe(false);
    await h.run('updatePack', ALICE, { id: data.id, discoverable: true });
    expect([data.uri, item(ALICE), item(BOB), bobAuth()].every(uri => h.anon.has(uri))).toBe(true);

    // Carol accepts: her item and authorization become public. Bob leaves: his item becomes private.
    await h.run('acceptRequest', CAROL, { packUri: data.uri });
    expect(h.anon.has(item(CAROL))).toBe(true);
    expect(h.anon.has(h.records('FeatureAuthorization', CAROL)[0]![0])).toBe(true);
    await h.run('removeMe', BOB, { packUri: data.uri });
    expect(h.anon.has(item(BOB))).toBe(false);
    expect(bobAuth()).toBeUndefined();
  });

  test('the items container serves an item to anyone else only when accepted, in the FeaturedItem shape', async () => {
    const { StarterPackItemsService: items } = require('../services/starter-pack-items.service.mts');
    const h = harness({ approvals: { [CAROL]: 'manual' } });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BOB, CAROL] });
    const read = (webId: string, actor: string) =>
      items.actions.get.handler.call(
        { settings: { accept: 'application/ld+json' } },
        { params: { resourceUri: h.itemOf(data.uri, actor)![0] }, meta: { webId }, call: h.call }
      );
    const bob = await read('anon', BOB);
    expect(Object.keys(bob).sort()).toEqual([
      '@context',
      'featureAuthorization',
      'featuredObject',
      'id',
      'published',
      'type'
    ]);
    expect((await read(ALICE, CAROL)).featureState).toBe('pending');
    // Pending: not anyone else's, even if rights were left on it.
    h.anon.add(h.itemOf(data.uri, CAROL)![0]);
    await expect(read('anon', CAROL)).rejects.toMatchObject({ code: 404 });
  });

  test('the LDP API cannot write packs, items or consent records directly', async () => {
    const { refuseDirectWrites } = lib;
    const actions = refuseDirectWrites();
    const call = jest.fn();
    for (const name of ['post', 'put', 'patch', 'delete']) {
      expect(() => actions[name].handler({ params: {}, meta: { webId: ALICE }, call })).toThrow(/dashboard/);
    }
    actions.delete.handler({ params: { resourceUri: 'x' }, meta: { webId: 'system' }, call });
    expect(call).toHaveBeenCalledWith('ldp.resource.delete', { resourceUri: 'x' });
    const { StarterPackItemsService: items } = require('../services/starter-pack-items.service.mts');
    expect(() => items.actions.put.handler({ params: {}, meta: { webId: ALICE }, call })).toThrow(/dashboard/);
    expect(items.settings).toMatchObject({ newResourcesPermissions: {}, createOnFirstUse: true });
  });

  test('forged packs are refused: outside the packs container, or of the wrong type', async () => {
    const h = harness();
    const { data } = await h.run('createPack', ALICE, { name: 'P' });
    // A FeaturedCollection the curator posted elsewhere in their Pod, claiming a member who never consented.
    const forged = `${ALICE}/data/notes/forged`;
    h.store.set(forged, { ...h.store.get(data.uri), id: forged, name: 'Forged' });
    h.store.set(`${ALICE}/data/starter-pack-items/forged-item`, {
      type: 'FeaturedItem',
      id: `${ALICE}/data/starter-pack-items/forged-item`,
      attributedTo: ALICE,
      featuredIn: forged,
      featuredObject: BOB,
      featureState: 'accepted',
      published: '2026-01-01T00:00:00.000Z'
    });
    expect((await h.run('listMine', ALICE)).data.map((p: { uri: string }) => p.uri)).toEqual([data.uri]);
    expect(await h.self.readPack(h.ctxFor(ALICE), forged)).toBeNull();
    await expect(h.get('anon', forged)).rejects.toMatchObject({ code: 403 });
    h.anon.add(forged);
    await expect(h.get('anon', forged)).rejects.toMatchObject({ code: 404 });
    await expect(h.run('acceptRequest', BOB, { packUri: forged })).rejects.toMatchObject({ code: 404 });
    // A resource in the packs container that is not a FeaturedCollection.
    const wrongType = `${ALICE}/data/starter-packs/note1`;
    h.store.set(wrongType, { type: 'Note', id: wrongType, attributedTo: ALICE });
    expect(await h.self.readPack(h.ctxFor(ALICE), wrongType)).toBeNull();
    await expect(h.run('getMine', ALICE, { id: 'note1' })).rejects.toMatchObject({ code: 404 });
    // A pack in Alice's container cannot claim Bob as its curator.
    const stolen = `${ALICE}/data/starter-packs/stolen`;
    h.store.set(stolen, { ...h.store.get(data.uri), id: stolen, attributedTo: BOB });
    expect(await h.self.readPack(h.ctxFor(ALICE), stolen)).toBeNull();
  });

  test('forged items are refused: outside the items container, or naming another pack or curator', async () => {
    const h = harness();
    const { data } = await h.run('createPack', ALICE, { name: 'P' });
    const fake = (uri: string, extra = {}) =>
      h.store.set(uri, {
        type: 'FeaturedItem',
        id: uri,
        attributedTo: ALICE,
        featuredIn: data.uri,
        featuredObject: BOB,
        featureState: 'accepted',
        published: '2026-01-01T00:00:00.000Z',
        ...extra
      });
    fake(`${ALICE}/data/notes/item`); // outside the items container
    fake(`${ALICE}/data/starter-pack-items/sub/item`); // not a direct child
    fake(`${ALICE}/data/starter-pack-items/x`, { attributedTo: CAROL }); // another curator
    const anon = await h.get('anon', data.uri);
    expect(anon.orderedItems.map((i: ServedItem) => i.featuredObject)).toEqual([ALICE]);
    expect(
      (await h.run('getMine', ALICE, { id: data.id })).data.members.map((m: StarterPackMember) => m.actorUri)
    ).toEqual([ALICE]);
    // And for publishing, an item saying accepted is not enough: the member's own authorization must exist.
    fake(`${ALICE}/data/starter-pack-items/y`);
    const verified = await service.actions.verifiedMembers.handler.call(
      h.self,
      h.ctxFor('system', { packUri: data.uri })
    );
    expect(verified.data.map((m: { actorUri: string }) => m.actorUri)).toEqual([ALICE]);
    expect(verified.data[0]).toMatchObject({
      local: true,
      featureAuthorization: h.records('FeatureAuthorization', ALICE)[0]![0]
    });
  });

  test('a member change writes that member item and consent record only, never the pack', async () => {
    const h = harness({ approvals: { [BOB]: 'manual' } });
    const { data } = await h.run('createPack', ALICE, { name: 'P', discoverable: false });
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the second argument is never passed
    const onlyFor = (from: number, actor?: string) => {
      const done = h.writes.slice(from);
      expect(done.some(w => w.uri === data.uri)).toBe(false);
      return done.map(w => `${w.action} ${w.uri.slice(BASE.length).split('/').slice(0, 3).join('/')}`);
    };
    let from = h.writes.length;
    await h.run('addMembersToPack', ALICE, { id: data.id, actorUri: BOB });
    expect(onlyFor(from)).toEqual(['post bob/data/feature-requests', 'post alice/data/starter-pack-items']);
    from = h.writes.length;
    await h.run('acceptRequest', BOB, { packUri: data.uri });
    expect(onlyFor(from)).toEqual([
      'post bob/data/feature-authorizations',
      'put alice/data/starter-pack-items',
      'delete bob/data/feature-requests'
    ]);
    from = h.writes.length;
    await h.run('removeMe', BOB, { packUri: data.uri });
    expect(onlyFor(from)).toEqual(['delete bob/data/feature-authorizations', 'put alice/data/starter-pack-items']);
    from = h.writes.length;
    await h.run('addMembersToPack', ALICE, { id: data.id, actorUri: CAROL });
    await h.run('removeMembersFromPack', ALICE, { id: data.id, actorUri: CAROL });
    expect(onlyFor(from)).toEqual([
      'post carol/data/feature-authorizations',
      'post alice/data/starter-pack-items',
      'delete alice/data/starter-pack-items',
      'delete carol/data/feature-authorizations'
    ]);
    // A metadata edit is one write of the pack, and touches no item.
    from = h.writes.length;
    await h.run('updatePack', ALICE, { id: data.id, name: 'Renamed' });
    expect(h.writes.slice(from)).toEqual([{ action: 'put', uri: data.uri }]);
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
    const writes = h.writes.length;
    const again = await h.run('addMembersToPack', ALICE, { id: data.id, actorUri: BOB });
    expect(again.members).toEqual([{ actorUri: BOB, result: 'already_member' }]);
    expect(h.writes).toHaveLength(writes);

    // Carol declines: her request goes, her item stays as rejected, and she is not asked again.
    await h.run('declineRequest', CAROL, { packUri: data.uri });
    expect(h.records('IncomingFeatureRequest', CAROL)).toHaveLength(0);
    expect(h.itemOf(data.uri, CAROL)![1].featureState).toBe('rejected');
    const reAsk = await h.run('addMembersToPack', ALICE, { id: data.id, actorUri: CAROL });
    expect(reAsk.members).toEqual([{ actorUri: CAROL, result: 'refused', reason: 'declined' }]);
    const kept = await h.run('removeMembersFromPack', ALICE, { id: data.id, actorUri: CAROL });
    expect(kept.members).toEqual([{ actorUri: CAROL, result: 'kept' }]);

    // The curator removes Bob: his item and his authorization go.
    const removed = await h.run('removeMembersFromPack', ALICE, { id: data.id, actorUri: BOB });
    expect(removed.members).toEqual([{ actorUri: BOB, result: 'removed' }]);
    expect(removed.data.members.map((m: StarterPackMember) => m.actorUri)).toEqual([ALICE, CAROL]);
    expect(h.itemOf(data.uri, BOB)).toBeUndefined();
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
    const item = h.itemOf(data.uri, BOB)![1];
    // The item keeps its creation time; its updated moves.
    expect(item.published <= item.updated).toBe(true);

    await h.run('removeMe', BOB, { packUri: data.uri });
    expect(h.records('FeatureAuthorization', BOB)).toHaveLength(0);
    let pack = (await h.run('getMine', ALICE, { id: data.id })).data;
    expect(pack.members.find((m: StarterPackMember) => m.actorUri === BOB)).toMatchObject({
      state: 'revoked',
      featureAuthorization: null
    });
    expect((await h.run('addMembersToPack', ALICE, { id: data.id, actorUri: BOB })).members[0].reason).toBe('declined');

    // Only Bob himself can come back.
    await h.run('acceptRequest', BOB, { packUri: data.uri });
    pack = (await h.run('getMine', ALICE, { id: data.id })).data;
    expect(pack.members.find((m: StarterPackMember) => m.actorUri === BOB).state).toBe('accepted');
    expect(pack.members.find((m: StarterPackMember) => m.actorUri === BOB).addedAt).toBe(item.published);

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
    await new Promise(resolve => setTimeout(resolve, 20));
    expect(
      (await h.run('getMine', ALICE, { id: data.id })).data.members.find((m: StarterPackMember) => m.actorUri === BOB)
        .state
    ).toBe('revoked');
    expect(
      (await h.run('getMine', CAROL, { id: other.id })).data.members.find((m: StarterPackMember) => m.actorUri === BOB)
        .state
    ).toBe('accepted');
    expect(h.records('FeatureAuthorization', BOB).map(([, r]) => r.interactingObject)).toEqual([other.uri]);
    // A block of someone elsewhere, or a failure, never throws.
    await service.activities.revokeOnBlock.onEmit.call(h.self, ctx, { type: 'Block', object: REMOTE }, BOB);
    expect(await service.activities.revokeOnBlock.match({ type: 'Block' })).toMatchObject({ match: true });
  });

  test("deleting a pack deletes its items, the members' records, and unlists it", async () => {
    const h = harness({ approvals: { [CAROL]: 'manual' } });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BOB, CAROL] });
    await h.run('removePack', ALICE, { id: data.id });
    expect(h.store.has(data.uri)).toBe(false);
    expect(h.records('FeaturedItem', ALICE)).toHaveLength(0);
    expect(h.records('FeatureAuthorization', BOB)).toHaveLength(0);
    expect(h.records('IncomingFeatureRequest', CAROL)).toHaveLength(0);
    expect(h.calls).toContain('activitypub.collection.remove');
    expect(h.events.map(e => e.payload.change)).toEqual(['created', 'deleted']);
  });

  test('packs, items and consent records are stored inside their own containers', async () => {
    const h = harness({ approvals: { [CAROL]: 'manual' } });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BOB, CAROL] });
    expect(data.uri.startsWith(`${ALICE}/data/starter-packs/`)).toBe(true);
    for (const [uri] of h.records('FeaturedItem', ALICE))
      expect(uri.startsWith(`${ALICE}/data/starter-pack-items/`)).toBe(true);
    for (const [uri] of h.records('FeatureAuthorization', BOB))
      expect(uri.startsWith(`${BOB}/data/feature-authorizations/`)).toBe(true);
    for (const [uri] of h.records('IncomingFeatureRequest', CAROL))
      expect(uri.startsWith(`${CAROL}/data/feature-requests/`)).toBe(true);
    expect(h.calls).not.toContain('ldp.resource.generateId');
  });

  test('a pack deleted while a change waited for its lock is not written to', async () => {
    const h = harness();
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BOB] });
    const before = h.writes.length;
    const withPackLock = h.self.withPackLock;
    // The deletion holds the lock first and finishes before the waiting change runs.
    h.self.withPackLock = async (packUri, fn) => {
      h.self.withPackLock = withPackLock;
      await h.run('removePack', ALICE, { id: data.id });
      return withPackLock.call(h.self, packUri, fn);
    };
    await expect(h.run('addMembersToPack', ALICE, { id: data.id, actorUri: CAROL })).rejects.toMatchObject({
      code: 404
    });
    expect(h.store.has(data.uri)).toBe(false);
    expect(h.records('FeaturedItem', ALICE)).toHaveLength(0);
    expect(h.records('FeatureAuthorization', CAROL)).toHaveLength(0);
    expect(h.writes.slice(before).filter(w => w.action === 'post')).toHaveLength(0);
  });

  test('a Bluesky account: asked about by its DID, accepted, and named by it, without an authorization, to other servers', async () => {
    const h = harness();
    const { data, members } = await h.run('createPack', ALICE, {
      name: 'P',
      discoverable: true,
      members: [BSKY, REMOTE]
    });
    expect(h.consentAsked).toEqual([{ did: BSKY }, { actorUri: REMOTE }]);
    expect(members).toEqual(
      expect.arrayContaining([
        { actorUri: BSKY, result: 'accepted' },
        { actorUri: REMOTE, result: 'pending' }
      ])
    );
    const owner = await h.run('getMine', ALICE, { id: data.id });
    expect(owner.data.members.map((m: StarterPackMember) => m.actorUri)).toEqual(expect.arrayContaining([BSKY]));
    const served = await h.get('anon', data.uri);
    expect(served.orderedItems.map((item: ServedItem) => item.featuredObject).sort()).toEqual([BSKY, ALICE].sort());
    expect(served.totalItems).toBe(2);
    const item = served.orderedItems.find((entry: ServedItem) => entry.featuredObject === BSKY);
    expect(item).toEqual({
      id: expect.any(String),
      type: 'FeaturedItem',
      featuredObject: BSKY,
      published: expect.any(String)
    });
  });

  test('who hides from signed-out viewers is in the pack for people signed in, and never shown to anyone else', async () => {
    const consent: Record<string, true | string> = { [BSKY]: 'hidden_from_logged_out' };
    const h = harness({ consent, federation: true });
    const { data, members } = await h.run('createPack', ALICE, {
      name: 'P',
      discoverable: true,
      members: [BSKY, BSKY2]
    });
    expect(members.map((m: { result: string }) => m.result)).toEqual(['accepted', 'accepted']);
    const names = (pack: { orderedItems: ServedItem[] }) => pack.orderedItems.map(item => item.featuredObject).sort();
    for (const reader of ['anon', REMOTE]) {
      const served = await h.get(reader, data.uri);
      expect(names(served)).toEqual([ALICE, BSKY2].sort());
      expect(served.totalItems).toBe(2);
    }
    expect(names(await h.get(ALICE, data.uri))).toEqual([ALICE, BSKY, BSKY2].sort());
    const { data: view } = await h.run('viewPack', BOB, { uri: data.uri });
    expect(view.members.map((m: { id: string }) => m.id)).toEqual(expect.arrayContaining([BSKY, BSKY2]));
    // Told to other servers without them, and no ATProto member's item can be read on its own.
    await new Promise(resolve => setTimeout(resolve, 50));
    expect(h.sent.some(activity => JSON.stringify(activity).includes(BSKY2))).toBe(true);
    expect(JSON.stringify(h.sent)).not.toContain(BSKY);
    for (const did of [BSKY, BSKY2]) expect(h.anon.has(h.itemOf(data.uri, did)![0])).toBe(false);

    // Hiding later takes them out of what everyone sees, once the kept answer has run out.
    consent[BSKY2] = 'hidden_from_logged_out';
    h.self.signedOutAnswers.clear();
    expect(names(await h.get('anon', data.uri))).toEqual([ALICE]);
  });

  test('the public Bluesky copy of a pack leaves out who hides from signed-out viewers', async () => {
    const consent: Record<string, true | string> = { [BSKY]: 'hidden_from_logged_out' };
    const h = harness({ consent });
    const { data } = await h.run('createPack', ALICE, { name: 'P', discoverable: true, members: [BSKY, BSKY2] });
    const body = (attempt?: number) => h.self.atprotoSyncBody(h.ctxFor(ALICE), ALICE, data.uri, attempt);
    expect((await body()).members.sort()).toEqual([ALICE, BSKY2].sort());
    // Not known just now: tried again before anyone is taken out.
    consent[BSKY2] = 'unreadable';
    h.self.signedOutAnswers.clear();
    await expect(body()).rejects.toThrow('could not check');
    expect((await body(2)).members).toEqual([ALICE]);
  });

  test('an ATProto account that cannot be asked about just now is not shown to signed-out viewers', async () => {
    const consent: Record<string, true | string> = {};
    const h = harness({ consent });
    const { data } = await h.run('createPack', ALICE, { name: 'P', discoverable: true, members: [BSKY] });
    consent[BSKY] = 'unreadable';
    h.self.signedOutAnswers.clear();
    expect((await h.get('anon', data.uri)).orderedItems).toHaveLength(1);
    // Not kept: shown again as soon as it can be checked.
    consent[BSKY] = true;
    expect((await h.get('anon', data.uri)).orderedItems).toHaveLength(2);
    // Nor is anyone lost when the kept answers are cleared because there are too many.
    for (let n = 0; n < 10_001; n += 1)
      h.self.signedOutAnswers.set(`did:web:${n}.example`, { shown: true, until: Infinity });
    expect((await h.get('anon', data.uri)).orderedItems).toHaveLength(2);
  });

  test('a bridged copy is added as the person: a fediverse account is asked on its own server', async () => {
    const originals = { [BSKY]: REMOTE, [BSKY2]: BOB };
    const h = harness({ originals });
    const { data, members } = await h.run('createPack', ALICE, { name: 'P', members: [BSKY] });
    expect(members).toEqual([{ actorUri: REMOTE, result: 'pending' }]);
    expect(h.consentAsked).toEqual([{ actorUri: REMOTE }]);
    // Someone here, by their own copy; and nobody twice.
    const added = await h.run('addMembersToPack', ALICE, { id: data.id, actorUris: [BSKY, REMOTE, BSKY2] });
    expect(added.members.map((m: { actorUri: string }) => m.actorUri)).toEqual([REMOTE, BOB]);
    // Bridgy Fed's address of a Bluesky account is that account.
    const other = await harness().run('createPack', ALICE, { name: 'Q', members: [`https://bsky.brid.gy/ap/${BSKY}`] });
    expect(other.members).toEqual([{ actorUri: BSKY, result: 'accepted' }]);
  });

  test('someone whose server never answers pack requests is in it through their bridged account', async () => {
    const h = harness({ packNames: { [REMOTE]: BSKY } });
    const { data, members } = await h.run('createPack', ALICE, { name: 'P', members: [REMOTE] });
    expect(members).toEqual([{ actorUri: BSKY, result: 'accepted' }]);
    // Leaving on Bluesky then is that account itself.
    const left = await h.run('leftOnAtproto', 'anon', { curatorWebId: ALICE, packUri: data.uri, memberDid: BSKY });
    expect(left).toEqual({ left: true });
  });

  test('nobody is added while it cannot be known whose copy they are; an unusable address changes nothing', async () => {
    const create = (originals: Record<string, string> | 'down') =>
      harness({ originals }).run('createPack', ALICE, { name: 'P', members: [BSKY] });
    expect((await create('down')).members).toEqual([{ actorUri: BSKY, result: 'refused', reason: 'unavailable' }]);
    expect((await create({ [BSKY]: 'http://plain.example/users/x' })).members).toEqual([
      { actorUri: BSKY, result: 'accepted' }
    ]);
  });

  test('a block or a blocked domain of either account of a person keeps both out', async () => {
    const add = async (options: HarnessOptions, actorUri: string) =>
      (await harness(options).run('createPack', ALICE, { name: 'P', members: [actorUri] })).members[0].result;
    const silent = { originals: { [BSKY]: REMOTE }, packNames: { [BSKY]: BSKY, [REMOTE]: BSKY } };
    const domain = new URL(REMOTE).hostname;
    for (const given of [BSKY, REMOTE]) {
      expect(await add(silent, given)).toBe('accepted');
      expect(await add({ ...silent, blocks: [[ALICE, REMOTE]] }, given)).toBe('refused');
      expect(await add({ ...silent, atBlocks: [[ALICE, BSKY, 'blocking']] }, given)).toBe('refused');
      expect(await add({ ...silent, atBlocks: [[ALICE, BSKY, 'blockedBy']] }, given)).toBe('refused');
      expect(await add({ ...silent, domainBlocks: [[ALICE, domain]] }, given)).toBe('refused');
      expect(await add({ ...silent, serverBlocks: [domain] }, given)).toBe('refused');
    }
  });

  test('either account of a person takes them out of a pack', async () => {
    const own = harness({ originals: { [BSKY]: REMOTE } });
    const bridged = harness({ originals: { [BSKY]: REMOTE }, packNames: { [REMOTE]: BSKY, [BSKY]: BSKY } });
    for (const h of [own, bridged]) {
      for (const given of [REMOTE, BSKY]) {
        const { data } = await h.run('createPack', ALICE, { name: 'P', members: [REMOTE] });
        const { members } = await h.run('removeMembersFromPack', ALICE, { id: data.id, actorUris: [given] });
        expect(members).toEqual([{ actorUri: given, result: 'removed' }]);
      }
    }
  });

  test('a Bluesky block of the bridged account takes someone out who is in the pack as themselves', async () => {
    const atBlocks: NonNullable<HarnessOptions['atBlocks']> = [];
    const h = harness({ originals: { [BSKY]: REMOTE }, atBlocks });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [REMOTE] });
    expect(await h.run('recheckAtprotoMembers', 'system', { curatorUri: ALICE })).toEqual({ removed: 0 });
    atBlocks.push([ALICE, BSKY, 'blocking']);
    expect(await h.run('recheckAtprotoMembers', 'system', { curatorUri: ALICE })).toEqual({ removed: 1 });
    expect((await h.run('addMembersToPack', ALICE, { id: data.id, actorUris: [REMOTE] })).members[0]).toMatchObject({
      result: 'refused',
      reason: 'blocked'
    });
  });

  test('a later block of either account takes the person out', async () => {
    const domain = new URL(REMOTE).hostname;
    const states = async (h: ReturnType<typeof harness>, id: string) =>
      (await h.run('getMine', ALICE, { id })).data.members
        .filter((m: StarterPackMember) => m.state === 'accepted' && m.actorUri !== ALICE)
        .map((m: StarterPackMember) => m.actorUri);
    const domainBlocks: DomainBlock[] = [];
    const h = harness({ originals: { [BSKY]: REMOTE }, packNames: { [BSKY]: BSKY }, domainBlocks });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BSKY, BSKY2] });
    expect(await h.run('removeBlockedAccount', 'system', { curatorUri: ALICE, actorUri: REMOTE })).toEqual({
      removed: 1
    });
    expect(await states(h, data.id)).toEqual([BSKY2]);
    await h.run('addMembersToPack', ALICE, { id: data.id, actorUris: [BSKY] });
    expect(await states(h, data.id)).toHaveLength(2);
    domainBlocks.push([ALICE, domain]);
    expect(await h.run('removeDomainBlocked', 'system', { curatorUri: ALICE })).toEqual({ removed: 1 });
    expect(await states(h, data.id)).toEqual([BSKY2]);
  });

  test('blocks either way, on both protocols, keep an account out', async () => {
    const h = harness({
      blocks: [
        [ALICE, BOB], // the curator blocks a local account
        [CAROL, ALICE], // a local account blocks the curator
        [ALICE, REMOTE] // the curator blocks an ActivityPub account elsewhere
      ],
      atBlocks: [
        [ALICE, BSKY, 'blocking'], // the curator's block record, Settings entry or block list
        [ALICE, BSKY2, 'blockedBy'] // the Bluesky account blocks the curator
      ],
      domainBlocks: [[ALICE, 'blocked.example']]
    });
    const { members } = await h.run('createPack', ALICE, {
      name: 'P',
      members: [BOB, CAROL, REMOTE, BSKY, BSKY2, 'https://blocked.example/users/x', DAN]
    });
    const byActor = Object.fromEntries(members.map((m: AdditionResult) => [m.actorUri, m]));
    for (const actor of [BOB, CAROL, REMOTE, BSKY, BSKY2, 'https://blocked.example/users/x']) {
      expect(byActor[actor]).toEqual({ actorUri: actor, result: 'refused', reason: 'blocked' });
    }
    expect(byActor[DAN].result).toBe('accepted');
    expect(h.records('FeaturedItem', ALICE)).toHaveLength(2); // the curator and Dan
  });

  test('accounts elsewhere must have asked to be found; a check that cannot run adds nobody', async () => {
    const h = harness({ consent: { [REMOTE]: 'not_indexable', [BSKY]: 'opt_out_tag', [BSKY2]: 'unreadable' } });
    const { members } = await h.run('createPack', ALICE, { name: 'P', members: [REMOTE, BSKY, BSKY2] });
    const byActor = Object.fromEntries(members.map((m: AdditionResult) => [m.actorUri, m]));
    expect(byActor[REMOTE]).toEqual({ actorUri: REMOTE, result: 'refused', reason: 'not_discoverable' });
    expect(byActor[BSKY]).toEqual({ actorUri: BSKY, result: 'refused', reason: 'not_discoverable' });
    expect(byActor[BSKY2]).toEqual({ actorUri: BSKY2, result: 'refused', reason: 'unavailable' });

    const down = harness({ consentDown: true });
    const { data } = await down.run('createPack', ALICE, { name: 'Q' });
    await expect(down.run('addMembersToPack', ALICE, { id: data.id, actorUri: BSKY })).rejects.toMatchObject({
      code: 503
    });
    expect(down.records('FeaturedItem', ALICE)).toHaveLength(1);
    // Local accounts need no check there.
    expect((await down.run('addMembersToPack', ALICE, { id: data.id, actorUri: BOB })).members[0].result).toBe(
      'accepted'
    );
  });

  test("a block made later takes the account out of the curator's packs", async () => {
    const atBlocks: NonNullable<HarnessOptions['atBlocks']> = [];
    const h = harness({ atBlocks });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [REMOTE, BSKY, BSKY2, BOB] });
    expect(h.itemOf(data.uri, REMOTE)).toBeDefined();

    // The curator blocks an ActivityPub account.
    await service.activities.revokeOnBlock.onEmit.call(
      h.self,
      h.ctxFor(ALICE),
      { type: 'Block', actor: ALICE, object: REMOTE },
      ALICE
    );
    await new Promise(resolve => setTimeout(resolve, 20));
    expect(h.itemOf(data.uri, REMOTE)).toBeUndefined();

    // An ATProto block (here: the Bluesky account blocks the curator) is checked again shortly after.
    atBlocks.push([ALICE, BSKY, 'blockedBy']);
    service.events['atproto.block-enforcement.invalidate'].call(h.self, { params: { ownerUri: ALICE } });
    service.events['atproto.block-enforcement.invalidate'].call(h.self, { params: { ownerUri: ALICE } });
    await new Promise(resolve => setTimeout(resolve, 50));
    expect(h.itemOf(data.uri, BSKY)).toBeUndefined();
    expect(h.itemOf(data.uri, BSKY2)).toBeDefined();
    expect(h.itemOf(data.uri, BOB)).toBeDefined();
    expect(h.self.broker.call.mock.calls.filter(([a]) => a === 'starter-packs.recheckAtprotoMembers')).toHaveLength(1);
  });

  test('two accounts here: an ATProto block between their DIDs counts, when adding and later', async () => {
    const ALICE_DID = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
    const atBlocks: NonNullable<HarnessOptions['atBlocks']> = [[CAROL, ALICE_DID, 'blocking']]; // Carol blocks Alice in a Bluesky app (or a block list)
    const h = harness({ atBlocks, dids: { [ALICE]: ALICE_DID } });
    const { data, members } = await h.run('createPack', ALICE, { name: 'P', members: [BOB, CAROL] });
    const byActor = Object.fromEntries(members.map((m: AdditionResult) => [m.actorUri, m]));
    expect(byActor[CAROL]).toEqual({ actorUri: CAROL, result: 'refused', reason: 'blocked' });
    expect(byActor[BOB].result).toBe('accepted');
    expect(h.calls.filter(a => a === 'atproto.block-enforcement.relationship').length).toBeGreaterThan(0);

    // Later Bob blocks Alice there too: his change is checked again, as a member of Alice's pack.
    atBlocks.push([BOB, ALICE_DID, 'blocking']);
    service.events['atproto.block-enforcement.invalidate'].call(h.self, { params: { ownerUri: BOB } });
    await new Promise(resolve => setTimeout(resolve, 50));
    const owner = await h.run('getMine', ALICE, { id: data.id });
    expect(owner.data.members.find((m: StarterPackMember) => m.actorUri === BOB).state).toBe('revoked');
  });

  test('a DID of an account here is that account: its own approval and blocks apply, and it is listed once', async () => {
    const CAROL_DID = 'did:plc:cccccccccccccccccccccccc';
    const h = harness({ dids: { [CAROL]: CAROL_DID }, approvals: { [CAROL]: 'manual' }, blocks: [[DAN, ALICE]] });
    const { data, members } = await h.run('createPack', ALICE, { name: 'P', members: [CAROL_DID, CAROL] });
    expect(members).toEqual(expect.arrayContaining([{ actorUri: CAROL, result: 'pending' }]));
    expect(members.filter((m: AdditionResult) => m.actorUri === CAROL_DID)).toHaveLength(0);
    expect(h.consentAsked).toEqual([]);
    expect(h.records('IncomingFeatureRequest', CAROL)).toHaveLength(1);
    // Removing by the DID removes the account.
    await h.run('removeMembersFromPack', ALICE, { id: data.id, actorUri: CAROL_DID });
    expect(h.itemOf(data.uri, CAROL)).toBeUndefined();
  });

  test('an ATProto check that cannot ask every source adds nobody (503)', async () => {
    const h = harness({ atPartial: new Set([ALICE]) });
    const { data } = await h.run('createPack', ALICE, { name: 'P' });
    await expect(h.run('addMembersToPack', ALICE, { id: data.id, actorUri: BSKY })).rejects.toMatchObject({
      code: 503
    });
    expect(h.records('FeaturedItem', ALICE)).toHaveLength(1);
  });

  test('a recheck that cannot run, or finds the pack busy, runs again rather than keeping the account', async () => {
    const atBlocks: NonNullable<HarnessOptions['atBlocks']> = [];
    const atPartial = new Set<string>();
    const h = harness({ atBlocks, atPartial });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BSKY] });
    atBlocks.push([ALICE, BSKY, 'blocking']);
    atPartial.add(ALICE); // the sidecar is unreachable for now
    const first = await h.self.broker.call('starter-packs.recheckAtprotoMembers', { curatorUri: ALICE });
    expect(first).toEqual({ removed: 0, retry: true });
    expect(h.itemOf(data.uri, BSKY)).toBeDefined();
    atPartial.delete(ALICE);
    await new Promise(resolve => setTimeout(resolve, 60));
    expect(h.itemOf(data.uri, BSKY)).toBeUndefined();

    // Another run holding the lock: this one comes back later instead of being lost.
    const later: AtBlock[] = [];
    const h2 = harness({ atBlocks: later });
    const { data: second } = await h2.run('createPack', ALICE, { name: 'Q', members: [BSKY2] });
    later.push([ALICE, BSKY2, 'blockedBy']);
    const { lockKey: keyOf } = require('../utils/redis-lock.mts');
    const lockKey = keyOf('apods:starter-pack-lock:', `atproto-recheck:${ALICE}`);
    h2.redis.keys.set(lockKey, 'someone-else');
    const busy = await h2.self.broker.call('starter-packs.recheckAtprotoMembers', { curatorUri: ALICE });
    expect(busy).toEqual({ removed: 0, retry: true });
    h2.redis.keys.delete(lockKey);
    await new Promise(resolve => setTimeout(resolve, 60));
    expect(h2.itemOf(second.uri, BSKY2)).toBeUndefined();
  });

  test("the curator's Block does not hold up the outbox, and a busy pack is retried", async () => {
    const h = harness();
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [REMOTE] });
    const { lockKey: keyOf } = require('../utils/redis-lock.mts');
    const packLock = keyOf('apods:starter-pack-lock:', `pack:${data.uri}`);
    h.redis.keys.set(packLock, 'someone-else');
    const lockWait = h.self.settings.lockWaitMs;
    h.self.settings.lockWaitMs = 0;
    const started = Date.now();
    await service.activities.revokeOnBlock.onEmit.call(
      h.self,
      h.ctxFor(ALICE),
      { type: 'Block', actor: ALICE, object: REMOTE },
      ALICE
    );
    expect(Date.now() - started).toBeLessThan(50);
    await new Promise(resolve => setTimeout(resolve, 20));
    expect(h.itemOf(data.uri, REMOTE)).toBeDefined();
    h.redis.keys.delete(packLock);
    h.self.settings.lockWaitMs = lockWait;
    await new Promise(resolve => setTimeout(resolve, 80));
    expect(h.itemOf(data.uri, REMOTE)).toBeUndefined();
  });

  test("a domain the curator blocks later: its accounts leave the curator's packs (again later if unreadable)", async () => {
    const domainBlocks: DomainBlock[] = [];
    const h = harness({ domainBlocks });
    const OTHER = 'https://other.example/users/x';
    const WEB = 'did:web:mastodon.example';
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [REMOTE, OTHER, WEB, BSKY, BOB] });
    expect(h.itemOf(data.uri, REMOTE)).toBeDefined();

    domainBlocks.push([ALICE, 'mastodon.example']);
    const get = h.call.getMockImplementation();
    let failOnce = true;
    h.call.mockImplementation(async (action, params) => {
      if (action === 'ldp.resource.get' && params.resourceUri.includes('/data/trust-') && failOnce) {
        failOnce = false;
        throw new Error('triplestore busy');
      }
      return get!(action, params);
    });
    service.events['user-settings.domain-blocks-changed'].call(h.self, { params: { webId: ALICE } });
    await new Promise(resolve => setTimeout(resolve, 60));
    // The first check could not read a blocklist, so it ran again rather than deciding.
    expect(h.self.logger.warn.mock.calls.map(([message]) => message)).toContain(
      '[starter-packs] removing domain-blocked accounts will run again'
    );
    expect(h.itemOf(data.uri, REMOTE)).toBeUndefined();
    expect(h.itemOf(data.uri, WEB)).toBeUndefined();
    for (const kept of [OTHER, BSKY, BOB]) expect(h.itemOf(data.uri, kept)).toBeDefined();
  });

  test('a domain the whole server blocks: kept out of packs, and its accounts leave every pack once swept', async () => {
    const serverBlocks: string[] = [];
    const h = harness({ serverBlocks });
    const OTHER = 'https://other.example/users/x';
    const WEB = 'did:web:mastodon.example';
    const alice = await h.run('createPack', ALICE, { name: 'A', members: [REMOTE, OTHER, WEB, BSKY] });
    const bob = await h.run('createPack', BOB, { name: 'B', members: [REMOTE, CAROL] });

    // Blocked by an admin: not added; and swept out of Alice's and Bob's packs (once: the next run sweeps nothing).
    serverBlocks.push('mastodon.example');
    h.self.serverBlocks = null;
    const finn = 'https://mastodon.example/users/finn';
    await h.run('addMembersToPack', BOB, { id: bob.data.id, actorUri: finn }).catch(() => null);
    expect(h.itemOf(bob.data.uri, finn)).toBeUndefined();
    const first = await h.run('sweepServerDomainBlocks', null, {});
    expect(first.removed).toBe(3);
    for (const gone of [REMOTE, WEB]) expect(h.itemOf(alice.data.uri, gone)).toBeUndefined();
    expect(h.itemOf(bob.data.uri, REMOTE)).toBeUndefined();
    for (const kept of [OTHER, BSKY]) expect(h.itemOf(alice.data.uri, kept)).toBeDefined();
    expect(h.itemOf(bob.data.uri, CAROL)).toBeDefined();
    // A cell whose cached list was older let an account in: the catch-up sweep takes it out; once settled, a sweep
    // costs nothing.
    const late = 'https://mastodon.example/users/late';
    h.self.serverBlocks = { domains: new Set(), at: Date.now() };
    await h.run('addMembersToPack', BOB, { id: bob.data.id, actorUri: late });
    expect(h.itemOf(bob.data.uri, late)).toBeDefined();
    expect((await h.run('sweepServerDomainBlocks', null, {})).removed).toBe(1);
    expect(h.itemOf(bob.data.uri, late)).toBeUndefined();
    const key = 'apods:starter-pack-server-blocks:swept';
    h.redis.keys.set(key, JSON.stringify({ 'mastodon.example': Date.now() - 3_600_000 }));
    const queries = h.calls.length;
    expect(await h.run('sweepServerDomainBlocks', null, {})).toEqual({ removed: 0 });
    expect(h.calls.length).toBe(queries);

    // The list cannot be read: nothing is added from elsewhere, and the sweep fails without marking anything.
    const h2 = harness({ serverBlocks: 'down' });
    await expect(h2.run('createPack', ALICE, { name: 'P', members: [REMOTE] })).rejects.toMatchObject({ code: 503 });
    await expect(h2.run('sweepServerDomainBlocks', null, {})).rejects.toThrow('503');
  });

  test("a public pack's ATProto form: its accepted members, sent once after a burst of changes; private or gone, removed", async () => {
    const settle = () => new Promise(resolve => setTimeout(resolve, 40));
    const h = harness({ atproto: true, approvals: { [CAROL]: 'manual' } });
    const { data } = await h.run('createPack', ALICE, {
      name: 'Gardeners',
      description: 'People who grow things',
      members: [BOB, CAROL, BSKY]
    });
    await h.run('updatePack', ALICE, { id: data.id, name: 'Gardeners 2' });
    await settle();
    expect(h.atprotoSent).toHaveLength(1);
    // The one request, as just checked.
    const [sent] = h.atprotoSent as [(typeof h.atprotoSent)[number]];
    expect(sent.method).toBe('PUT');
    expect(sent.auth).toMatch(/^Bearer /u);
    expect(sent.body).toMatchObject({
      curatorWebId: ALICE,
      packUri: data.uri,
      deleted: false,
      name: 'Gardeners 2',
      description: 'People who grow things'
    });
    // Carol has not answered (her setting asks first): not in the ATProto copy until she accepts.
    expect(sent.body.members).toEqual(expect.arrayContaining([BOB, BSKY]));
    expect(sent.body.members).not.toContain(CAROL);
    expect(sent.body.feeds).toBeUndefined();
    expect(sent.body.avatar).toBeUndefined();

    // A new avatar goes with the next sync.
    await h.run('updatePack', ALICE, { id: data.id, avatar: `${ALICE}/data/files/a.png` });
    await settle();
    expect(h.atprotoSent.at(-1)!.body).toMatchObject({ deleted: false, avatar: `${ALICE}/data/files/a.png` });

    await h.run('updatePack', ALICE, { id: data.id, discoverable: false });
    await settle();
    expect(h.atprotoSent.at(-1)!.body).toEqual({ curatorWebId: ALICE, packUri: data.uri, deleted: true });
    await h.run('removePack', ALICE, { id: data.id });
    await settle();
    expect(h.atprotoSent.at(-1)!.body).toEqual({ curatorWebId: ALICE, packUri: data.uri, deleted: true });
  });

  test('two syncs of one pack run one after the other: an older read is never sent after a newer one', async () => {
    const h = harness({ atproto: true });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BOB] });
    for (const timer of h.self.atprotoSyncs.values()) clearTimeout(timer);
    h.self.atprotoSyncs.clear();
    // The first sync reads the public pack, then stalls reading its members.
    // Set by the Promise executor, which runs at once.
    let release!: (value?: unknown) => void;
    const gate = new Promise(resolve => {
      release = resolve;
    });
    const listMembers = h.self.listMembers;
    let stalled = false;
    h.self.listMembers = async (...args) => {
      if (!stalled) {
        stalled = true;
        await gate;
      }
      return listMembers.apply(h.self, args);
    };
    const first = h.run('syncPackToAtproto', null, { curatorUri: ALICE, packUri: data.uri });
    await new Promise(resolve => setTimeout(resolve, 10));
    // Meanwhile the pack is made private, and a second sync starts: it waits for the first.
    await h.run('updatePack', ALICE, { id: data.id, discoverable: false });
    for (const timer of h.self.atprotoSyncs.values()) clearTimeout(timer);
    const second = h.run('syncPackToAtproto', null, { curatorUri: ALICE, packUri: data.uri });
    await new Promise(resolve => setTimeout(resolve, 10));
    expect(h.atprotoSent).toHaveLength(0);
    release();
    await Promise.all([first, second]);
    expect(h.atprotoSent.map(sent => sent.body.deleted)).toEqual([false, true]);
  });

  test('writing a pack to ATProto runs again when the sidecar cannot take it, and stops on a refusal', async () => {
    let status = 503;
    const h = harness({ atproto: true, atprotoStatus: () => status });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BOB] });
    const first = await h.run('syncPackToAtproto', null, { curatorUri: ALICE, packUri: data.uri });
    expect(first.state).toBe('retry');
    expect(h.self.retryTimers.size).toBeGreaterThan(0);
    for (const timer of h.self.retryTimers) clearTimeout(timer);
    h.self.retryTimers.clear();
    status = 400;
    expect((await h.run('syncPackToAtproto', null, { curatorUri: ALICE, packUri: data.uri })).state).toBe('refused');
    expect(h.self.retryTimers.size).toBe(0);
    status = 200;
    expect((await h.run('syncPackToAtproto', null, { curatorUri: ALICE, packUri: data.uri })).state).toBe('published');
    for (const timer of h.self.atprotoSyncs.values()) clearTimeout(timer);
  });

  test('a pack failing to store its members leaves nothing behind', async () => {
    const h = harness();
    const original = h.call.getMockImplementation();
    h.call.mockImplementation(async (action, params) => {
      if (action === 'ldp.container.post' && params.containerUri.includes('starter-pack-items'))
        throw new Error('store down');
      return original!(action, params);
    });
    await expect(h.run('createPack', ALICE, { name: 'P', members: [BOB] })).rejects.toThrow('store down');
    expect(h.records('FeatureAuthorization', BOB)).toHaveLength(0);
    expect(h.records('FeatureAuthorization', ALICE)).toHaveLength(0);
    expect(h.records('FeaturedCollection', ALICE)).toHaveLength(0);
  });

  test('a failed discoverable change is repaired by saving it again', async () => {
    const h = harness();
    const original = h.call.getMockImplementation();
    let failing = true;
    h.call.mockImplementation(async (action, params) => {
      if (failing && action === 'activitypub.collection.add') throw new Error('collection down');
      return original!(action, params);
    });
    // On create: the pack is kept, and the answer says it is not public yet.
    const created = await h.run('createPack', ALICE, { name: 'P', members: [BOB] });
    expect(created.warning).toMatchObject({ code: 'STARTER_PACK_VISIBILITY' });
    expect(h.store.has(created.data.uri)).toBe(true);
    // On update: refused with a retryable error; then the same request repairs it (idempotent).
    await expect(h.run('updatePack', ALICE, { id: created.data.id, discoverable: true })).rejects.toMatchObject({
      code: 503,
      type: 'STARTER_PACK_VISIBILITY'
    });
    failing = false;
    await h.run('updatePack', ALICE, { id: created.data.id, discoverable: true });
    expect(h.writes.filter(w => w.action === 'activitypub.collection.add')).toHaveLength(1);
    expect(h.anon.has(created.data.uri)).toBe(true);
    expect(h.anon.has(h.itemOf(created.data.uri, BOB)![0])).toBe(true);
    // Saving discoverable: true again (no change) still re-applies it.
    await h.run('updatePack', ALICE, { id: created.data.id, discoverable: true });
    expect(h.writes.filter(w => w.action === 'activitypub.collection.add')).toHaveLength(2);
  });

  test('the 150 cap', async () => {
    const many = Array.from({ length: 160 }, (_, i) => `https://remote.example/u/${i}`);
    const h = harness();
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: many.slice(0, 50) });
    await h.run('addMembersToPack', ALICE, { id: data.id, actorUris: many.slice(50, 100) });
    const last = await h.run('addMembersToPack', ALICE, { id: data.id, actorUris: many.slice(100, 150) });
    expect(last.members.filter((m: AdditionResult) => m.result === 'pending')).toHaveLength(49);
    expect(last.members.at(-1)).toEqual({ actorUri: many[149], result: 'refused', reason: 'limit' });
    expect(last.data.members).toHaveLength(150);
  });

  test('the pack-count limit is checked inside the lock', async () => {
    const h = harness();
    h.self.settings = { ...h.self.settings, maxPacksPerCurator: 1 };
    const results = await Promise.allSettled([
      h.run('createPack', ALICE, { name: 'A' }),
      h.run('createPack', ALICE, { name: 'B' })
    ]);
    expect(results.map(r => r.status).sort()).toEqual(['fulfilled', 'rejected']);
    expect((results.find(r => r.status === 'rejected') as PromiseRejectedResult).reason).toMatchObject({ code: 422 });
    expect(h.records('FeaturedCollection', ALICE)).toHaveLength(1);
  });

  test('the approval setting keeps the other fields of the preference', async () => {
    const h = harness({ approvals: { [BOB]: 'manual' } });
    expect((await h.run('getApproval', BOB)).data.approval).toBe('manual');
    expect((await h.run('getApproval', CAROL)).data.approval).toBe('automatic');
    await expect(h.run('setApproval', CAROL, { approval: 'sometimes' })).rejects.toMatchObject({ code: 400 });
    h.store.set(`${BOB}/data/pref`, {
      id: `${BOB}/data/pref`,
      type: 'apods:Preference',
      category: 'starter-pack-features',
      value: 'manual',
      schemaVersion: 1,
      createdAt: '2025-01-01T00:00:00.000Z',
      'https://example.org/ns#note': 'kept'
    });
    await h.run('setApproval', BOB, { approval: 'automatic' });
    expect(h.store.get(`${BOB}/data/pref`)).toMatchObject({
      value: 'automatic',
      createdAt: '2025-01-01T00:00:00.000Z',
      'https://example.org/ns#note': 'kept'
    });
  });

  test('account deletion: a deleted member leaves packs here; a deleted curator clears its members records', async () => {
    const h = harness();
    const { data: alicePack } = await h.run('createPack', ALICE, { name: 'P', members: [BOB, CAROL] });
    const { data: bobPack } = await h.run('createPack', BOB, { name: 'Q', members: [CAROL, DAN] });

    // Bob is deleted.
    const result = await service.actions.forgetAccount.handler.call(h.self, h.ctxFor('system', { webId: BOB }));
    expect(result).toEqual({ memberships: 2, packs: 1 });
    // In Alice's pack he is revoked (and no longer public); in his own pack, his members' consent is gone.
    expect(h.itemOf(alicePack.uri, BOB)![1].featureState).toBe('revoked');
    expect(h.anon.has(h.itemOf(alicePack.uri, BOB)![0])).toBe(false);
    expect(h.records('FeatureAuthorization', CAROL).map(([, r]) => r.interactingObject)).toEqual([alicePack.uri]);
    expect(h.records('FeatureAuthorization', DAN)).toHaveLength(0);
    expect(h.anon.has(bobPack.uri)).toBe(false);
    // A deleted account (its actor still served for a day) cannot be added.
    const h2 = harness({ deleted: [BOB] });
    const { data } = await h2.run('createPack', ALICE, { name: 'P' });
    expect((await h2.run('addMembersToPack', ALICE, { id: data.id, actorUri: BOB })).members[0]).toMatchObject({
      result: 'refused',
      reason: 'unknown_account'
    });
    // It never throws.
    const failing = harness();
    failing.call.mockImplementation(async () => {
      throw new Error('everything down');
    });
    await expect(
      service.actions.forgetAccount.handler.call(failing.self, failing.ctxFor('system', { webId: BOB }))
    ).resolves.toEqual({ memberships: 0, packs: 0 });
  });

  test('management calls the starter packs cleanup after the tombstone, and goes on if it fails', () => {
    const source = require('fs').readFileSync(require('path').join(__dirname, '../services/management.mts'), 'utf8');
    const tombstone = source.indexOf("'auth.account.setTombstone'");
    const cleanup = source.indexOf("'starter-packs.forgetAccount'");
    expect(tombstone).toBeGreaterThan(0);
    expect(cleanup).toBeGreaterThan(tombstone);
    expect(source.slice(cleanup, cleanup + 200)).toContain('.catch(');
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Over ActivityPub (FEP-7aa9, as Mastodon 4.6 and Fedify 2.4 send and read it)
// ---------------------------------------------------------------------------------------------------------------

describe('starter packs over ActivityPub (FEP-7aa9)', () => {
  const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
  const settle = () => new Promise(resolve => setTimeout(resolve, 40));
  const AUTH = 'https://mastodon.example/users/erin/feature_authorizations/1';
  const COLLECTION = 'https://mastodon.example/users/erin/featured_collections/7';
  const authorization = (packUri: string, extra = {}) => ({
    id: AUTH,
    type: 'FeatureAuthorization',
    attributedTo: REMOTE,
    interactingObject: packUri,
    interactionTarget: REMOTE,
    ...extra
  });
  const of = (h: Harness, type: string) => h.sent.filter(activity => activity.type === type);
  const remotePack = async (h: Harness) => {
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [REMOTE] });
    await settle();
    const [itemUri, item] = h.itemOf(data.uri, REMOTE)!;
    return { packUri: data.uri, itemUri, requestId: item.featureRequest };
  };

  test('the curator announces a pack: Add (with the FeatureRequests owed), Update, then Remove and Delete', async () => {
    const h = harness({ federation: true });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BOB, REMOTE] });
    await settle();
    const [add] = of(h, 'Add');
    expect(add).toMatchObject({
      outbox: `${ALICE}/outbox`,
      actor: ALICE,
      target: `${ALICE}/featured-collections`,
      to: `${ALICE}/followers`,
      cc: PUBLIC,
      object: { id: data.uri, type: 'FeaturedCollection', attributedTo: ALICE, totalItems: 2 }
    });
    expect(add!.id.startsWith(`${data.uri}#add-`)).toBe(true);
    expect(add!.object['@context']).toBeUndefined();
    expect(JSON.stringify(add!.object)).not.toContain(REMOTE);
    // The account elsewhere is asked, under the id kept on its item.
    const [request] = of(h, 'FeatureRequest');
    expect(request).toEqual({
      outbox: `${ALICE}/outbox`,
      '@context': lib.starterPackContext(),
      id: h.itemOf(data.uri, REMOTE)![1].featureRequest,
      type: 'FeatureRequest',
      actor: ALICE,
      object: REMOTE,
      instrument: data.uri,
      to: REMOTE
    });
    expect(request!.id.startsWith(`${ALICE}#feature-request-`)).toBe(true);

    // A metadata change: one Update. A member added elsewhere (pending): its request only, no Update.
    await h.run('updatePack', ALICE, { id: data.id, name: 'Q' });
    await h.run('addMembersToPack', ALICE, { id: data.id, actorUri: 'https://social.example/users/finn' });
    await settle();
    const updates = of(h, 'Update').filter(activity => activity.object !== ALICE);
    expect(updates).toHaveLength(1);
    expect(updates[0]!.object.name).toBe('Q');
    expect(of(h, 'FeatureRequest').map(a => a.object)).toEqual([REMOTE, 'https://social.example/users/finn']);

    // Made private: Remove from featuredCollections and Delete; deleting it then sends nothing more.
    await h.run('updatePack', ALICE, { id: data.id, discoverable: false });
    await settle();
    expect(of(h, 'Remove')).toEqual([
      expect.objectContaining({ object: data.uri, target: `${ALICE}/featured-collections` })
    ]);
    expect(of(h, 'Delete')).toEqual([expect.objectContaining({ object: data.uri })]);
    const count = h.sent.length;
    await h.run('removePack', ALICE, { id: data.id });
    await settle();
    expect(h.sent).toHaveLength(count);
    // A private pack's accounts elsewhere are not asked (their server could not read it).
    await h.run('createPack', ALICE, { name: 'R', discoverable: false, members: ['https://social.example/users/gil'] });
    await settle();
    expect(h.sent).toHaveLength(count);
  });

  test('the profile is announced with a public pack, before it; accounts in it hear of its end too', async () => {
    const docs: Record<string, unknown> = {};
    const h = harness({ federation: true, remote: docs });
    const { packUri, requestId } = await remotePack(h);
    // A server with an older copy of the profile, without featuredCollections, would ignore the Remove later.
    const kinds = h.sent.map(activity => activity.type);
    expect(kinds.slice(0, 2)).toEqual(['Update', 'Add']);
    expect(h.sent[0]).toMatchObject({ actor: ALICE, object: ALICE, to: `${ALICE}/followers`, cc: PUBLIC });
    expect(of(h, 'Add')[0]!.to).toBe(`${ALICE}/followers`);

    docs[AUTH] = authorization(packUri);
    await h.receive({ type: 'Accept', actor: REMOTE, object: requestId, result: AUTH }, ALICE);
    await settle();
    expect(of(h, 'Update').at(-1)!.to).toEqual([`${ALICE}/followers`, REMOTE]);
    await h.run('removePack', ALICE, { id: lib.packIdOf(packUri) });
    await settle();
    expect(of(h, 'Remove')[0]!.to).toEqual([`${ALICE}/followers`, REMOTE]);
    expect(of(h, 'Delete')[0]!.to).toEqual([`${ALICE}/followers`, REMOTE]);
  });

  test('a Bluesky account can be taken out of a pack, and goes with a deleted pack', async () => {
    const h = harness({ federation: true });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BSKY, BSKY2] });
    const [first] = h.itemOf(data.uri, BSKY)!;
    const [second] = h.itemOf(data.uri, BSKY2)!;
    const { members } = await h.run('removeMembersFromPack', ALICE, { id: data.id, actorUri: BSKY });
    expect(members).toEqual([expect.objectContaining({ result: 'removed' })]);
    expect(h.store.has(first)).toBe(false);
    await h.run('removePack', ALICE, { id: data.id });
    expect(h.store.has(second)).toBe(false);
  });

  test("an Accept is believed only when the member's authorization backs it; a Reject declines", async () => {
    const docs = { [AUTH]: authorization(`${ALICE}/data/starter-packs/other`) };
    const h = harness({ federation: true, remote: docs });
    const { packUri, itemUri, requestId } = await remotePack(h);
    const accept = { type: 'Accept', actor: REMOTE, object: requestId, result: AUTH };

    // For another pack, or from someone else: still pending.
    await h.receive(accept, ALICE);
    docs[AUTH] = authorization(packUri);
    await h.receive({ ...accept, actor: 'https://mastodon.example/users/mallory' }, ALICE);
    expect(h.store.get(itemUri).featureState).toBe('pending');
    const check = (extra: Record<string, unknown>) =>
      lib.authorizationRefusal(authorization(packUri, extra), { authorizationUri: AUTH, memberUri: REMOTE, packUri });
    for (const bad of [{ attributedTo: BOB }, { interactionTarget: BOB }, { id: `${AUTH}x` }, { type: 'Note' }]) {
      expect(check(bad)).toBeTruthy();
    }
    expect(check({})).toBeNull();
    // As Mastodon, Pixelfed and Loops serve it: without attributedTo.
    expect(check({ attributedTo: undefined })).toBeNull();
    expect(check({ attributedTo: undefined, interactionTarget: BOB })).toBeTruthy();

    // Backed: accepted, its authorization kept, its item public, followers told. A later answer changes nothing.
    await h.receive(accept, ALICE);
    await settle();
    expect(h.store.get(itemUri)).toMatchObject({ featureState: 'accepted', featureAuthorization: AUTH });
    expect(h.anon.has(itemUri)).toBe(true);
    const featured = of(h, 'Update')
      .at(-1)!
      .object.orderedItems.map((i: ServedItem) => i.featuredObject);
    expect(featured.sort()).toEqual([ALICE, REMOTE].sort());
    await h.receive({ ...accept, type: 'Reject' }, ALICE);
    expect(h.store.get(itemUri).featureState).toBe('accepted');

    // Unreachable: still pending, checked again later. A Reject declines (kept: the account is not asked again).
    const h2 = harness({ federation: true });
    const second = await remotePack(h2);
    await h2.receive({ ...accept, object: second.requestId }, ALICE);
    expect(h2.store.get(second.itemUri).featureState).toBe('pending');
    expect(h2.self.retryTimers.size).toBe(1);
    await h2.receive({ type: 'Reject', actor: REMOTE, object: second.requestId }, ALICE);
    expect(h2.store.get(second.itemUri).featureState).toBe('rejected');
    for (const timer of h2.self.retryTimers) clearTimeout(timer);
  });

  test('a Delete of the authorization (or of the account) revokes; other Deletes are left alone', async () => {
    const docs: Record<string, unknown> = {};
    const h = harness({ federation: true, remote: docs });
    const { packUri, itemUri, requestId } = await remotePack(h);
    docs[AUTH] = authorization(packUri);
    await h.receive({ type: 'Accept', actor: REMOTE, object: requestId, result: AUTH }, ALICE);
    expect(h.store.get(itemUri).featureState).toBe('accepted');
    const queries = h.calls.filter(c => c === 'triplestore.query').length;
    await h.receive(
      { type: 'Delete', actor: REMOTE, object: { id: `${REMOTE}/statuses/1`, type: 'Tombstone' } },
      ALICE
    );
    await h.receive({ type: 'Delete', actor: REMOTE, object: 'https://elsewhere.example/x' }, ALICE);
    expect(h.calls.filter(c => c === 'triplestore.query').length).toBe(queries);
    await h.receive({ type: 'Delete', actor: REMOTE, object: AUTH }, ALICE);
    expect(h.store.get(itemUri)).toMatchObject({ featureState: 'revoked' });
    expect(h.store.get(itemUri).featureAuthorization).toBeUndefined();
    expect(h.anon.has(itemUri)).toBe(false);
    // Their server hears of it too: it may follow nobody here, and was sent the pack when they agreed.
    await settle();
    expect(of(h, 'Update').at(-1)!.to).toEqual([`${ALICE}/followers`, REMOTE]);
    expect(JSON.stringify(of(h, 'Update').at(-1)!.object)).not.toContain(REMOTE);
    // The account deleted: a pending place is revoked too.
    const second = await remotePack(h);
    await h.receive({ type: 'Delete', actor: REMOTE, object: REMOTE }, ALICE);
    expect(h.store.get(second.itemUri).featureState).toBe('revoked');
  });

  test('a Block from an account elsewhere takes it out of the blocked curator packs', async () => {
    const h = harness({ federation: true });
    const { packUri } = await remotePack(h);
    await h.receive({ type: 'Block', actor: REMOTE, object: ALICE }, ALICE);
    await settle();
    expect(h.itemOf(packUri, REMOTE)).toBeUndefined();
  });

  test('a block takes an accepted account elsewhere out, and its server is told the pack changed', async () => {
    const docs: Record<string, unknown> = {};
    const h = harness({ federation: true, remote: docs });
    const { packUri, requestId } = await remotePack(h);
    docs[AUTH] = authorization(packUri);
    await h.receive({ type: 'Accept', actor: REMOTE, object: requestId, result: AUTH }, ALICE);
    await settle();
    const before = of(h, 'Update').length;
    expect(await h.run('removeBlockedAccount', 'system', { curatorUri: ALICE, actorUri: REMOTE })).toEqual({
      removed: 1
    });
    await settle();
    expect(of(h, 'Update').length).toBe(before + 1);
    expect(of(h, 'Update').at(-1)!.to).toEqual([`${ALICE}/followers`, REMOTE]);
    expect(JSON.stringify(of(h, 'Update').at(-1)!.object)).not.toContain(REMOTE);
  });

  test('a FeatureRequest from elsewhere: automatic accepts, manual waits for the member, a block rejects', async () => {
    const collection = { id: COLLECTION, type: 'FeaturedCollection', attributedTo: REMOTE, name: 'Theirs' };
    const h = harness({
      federation: true,
      approvals: { [CAROL]: 'manual' },
      blocks: [[DAN, REMOTE]],
      remote: { [COLLECTION]: collection }
    });
    const request = (member: string, n: number) => ({
      id: `${REMOTE}#feature-requests/${n}`,
      type: 'FeatureRequest',
      actor: REMOTE,
      object: member,
      instrument: COLLECTION,
      to: member
    });

    // Bob (automatic): a public FeatureAuthorization in his Pod, naming the curator, and an Accept naming it.
    await h.receive(request(BOB, 1), BOB);
    const [authUri, auth] = h.records('FeatureAuthorization', BOB)[0]!;
    expect(auth).toMatchObject({
      attributedTo: BOB,
      interactingObject: COLLECTION,
      interactionTarget: BOB,
      curator: REMOTE
    });
    expect(h.anon.has(authUri)).toBe(true);
    expect(of(h, 'Accept')).toEqual([
      expect.objectContaining({
        outbox: `${BOB}/outbox`,
        actor: BOB,
        object: `${REMOTE}#feature-requests/1`,
        result: authUri,
        to: REMOTE
      })
    ]);
    expect(of(h, 'Accept')[0]!.id.startsWith(`${BOB}#feature-accept-`)).toBe(true);

    // Dan blocks the curator: Reject. Not verifiable (another curator, or unreachable): no answer at all.
    await h.receive(request(DAN, 2), DAN);
    expect(of(h, 'Reject')).toEqual([expect.objectContaining({ actor: DAN, object: `${REMOTE}#feature-requests/2` })]);
    await h.receive({ ...request(BOB, 3), actor: 'https://mastodon.example/users/mallory' }, BOB);
    await h.receive({ ...request(BOB, 4), instrument: 'https://mastodon.example/gone' }, BOB);
    expect(h.sent).toHaveLength(2);

    // Carol reviews requests: kept for her, nothing sent; she accepts, then leaves.
    await h.receive(request(CAROL, 5), CAROL);
    expect(h.sent).toHaveLength(2);
    expect(h.records('IncomingFeatureRequest', CAROL)[0]![1]).toMatchObject({
      actor: REMOTE,
      interactingObject: COLLECTION,
      featureRequest: `${REMOTE}#feature-requests/5`
    });
    expect((await h.run('listRequests', CAROL)).data).toEqual([
      { uri: COLLECTION, curator: REMOTE, state: 'pending', remote: true }
    ]);
    const accepted = await h.run('acceptRequest', CAROL, { packUri: COLLECTION });
    expect(accepted.data.state).toBe('accepted');
    expect(of(h, 'Accept').at(-1)).toMatchObject({
      actor: CAROL,
      object: `${REMOTE}#feature-requests/5`,
      result: accepted.data.featureAuthorization
    });
    expect(h.records('IncomingFeatureRequest', CAROL)).toHaveLength(0);
    await h.run('removeMe', CAROL, { packUri: COLLECTION });
    await settle();
    expect(h.records('FeatureAuthorization', CAROL)).toHaveLength(0);
    expect(of(h, 'Delete').at(-1)).toMatchObject({
      outbox: `${CAROL}/outbox`,
      actor: CAROL,
      object: accepted.data.featureAuthorization,
      to: REMOTE
    });
  });

  test('nothing from another server makes a Pod fetch elsewhere, and one server cannot flood an account', async () => {
    const collection = { id: COLLECTION, type: 'FeaturedCollection', attributedTo: REMOTE, name: 'Theirs' };
    const h = harness({ federation: true, remote: { [COLLECTION]: collection }, inboundLimit: 2 });
    const fetched = () => h.calls.filter(c => c === 'ldp.remote.get').length;
    const request = (n: number, extra = {}) => ({
      id: `${REMOTE}#feature-requests/${n}`,
      type: 'FeatureRequest',
      actor: REMOTE,
      object: BOB,
      instrument: COLLECTION,
      to: BOB,
      ...extra
    });
    // A pack, or a request id, on another server than the sender's: refused before any fetch.
    await h.receive(request(1, { instrument: 'http://169.254.169.254/latest/meta-data' }), BOB);
    await h.receive(request(2, { id: 'https://elsewhere.example/r/2' }), BOB);
    await h.receive(request(3, { actor: undefined }), BOB);
    expect(fetched()).toBe(0);
    expect(h.sent).toHaveLength(0);
    // Two an hour from one server to one account; the third is dropped unread.
    await h.receive(request(4), BOB);
    await h.receive(request(5), BOB);
    await h.receive(request(6), BOB);
    expect(fetched()).toBe(2);

    // An Accept whose authorization is on another server than the member's is ignored unread.
    const h2 = harness({ federation: true });
    const { itemUri, requestId } = await remotePack(h2);
    await h2.receive(
      { type: 'Accept', actor: REMOTE, object: requestId, result: 'http://10.0.0.1/feature_authorizations/1' },
      ALICE
    );
    expect(h2.calls.filter(c => c === 'ldp.remote.get')).toHaveLength(0);
    expect(h2.store.get(itemUri).featureState).toBe('pending');
    expect(h2.self.retryTimers.size).toBe(0);
  });

  test('an Accept after the curator blocked the account is not taken; a repeated Accept adds no checks', async () => {
    const docs: Record<string, unknown> = {};
    const h = harness({ federation: true, remote: docs });
    const { packUri, itemUri, requestId } = await remotePack(h);
    docs[AUTH] = authorization(packUri);
    h.blockSet.add(`${ALICE} ${REMOTE}`);
    await h.receive({ type: 'Accept', actor: REMOTE, object: requestId, result: AUTH }, ALICE);
    await settle();
    expect(h.calls.filter(c => c === 'ldp.remote.get')).toHaveLength(0);
    expect(h.itemOf(packUri, REMOTE)).toBeUndefined();
    expect(h.store.get(itemUri)).toBeUndefined();

    // Unreachable member server: one check runs again later, however often the Accept arrives.
    const h2 = harness({ federation: true });
    const second = await remotePack(h2);
    const accept = { type: 'Accept', actor: REMOTE, object: second.requestId, result: AUTH };
    await h2.receive(accept, ALICE);
    await h2.receive(accept, ALICE);
    await h2.receive(accept, ALICE);
    expect(h2.self.retryTimers.size).toBe(1);
    for (const timer of h2.self.retryTimers) clearTimeout(timer);
  });

  test('leaving a pack elsewhere that only asked sends a Reject; Deletes are ignored with federation off', async () => {
    const collection = { id: COLLECTION, type: 'FeaturedCollection', attributedTo: REMOTE, name: 'Theirs' };
    const h = harness({ federation: true, approvals: { [CAROL]: 'manual' }, remote: { [COLLECTION]: collection } });
    await h.receive(
      {
        id: `${REMOTE}#feature-requests/9`,
        type: 'FeatureRequest',
        actor: REMOTE,
        object: CAROL,
        instrument: COLLECTION,
        to: CAROL
      },
      CAROL
    );
    expect(h.sent).toHaveLength(0);
    await h.run('removeMe', CAROL, { packUri: COLLECTION });
    await settle();
    expect(of(h, 'Reject')).toEqual([
      expect.objectContaining({ actor: CAROL, object: `${REMOTE}#feature-requests/9`, to: REMOTE })
    ]);
    expect(h.records('IncomingFeatureRequest', CAROL)).toHaveLength(0);

    const h2 = harness({ federation: false });
    const before = h2.calls.length;
    await h2.receive({ type: 'Delete', actor: REMOTE, object: AUTH }, ALICE);
    expect(h2.calls.length).toBe(before);
  });

  test("a domain the member blocks later: they leave that domain's packs and its curators are told", async () => {
    const collection = { id: COLLECTION, type: 'FeaturedCollection', attributedTo: REMOTE, name: 'Theirs' };
    const domainBlocks: DomainBlock[] = [];
    const h = harness({ federation: true, domainBlocks, remote: { [COLLECTION]: collection } });
    await h.receive(
      {
        id: `${REMOTE}#feature-requests/1`,
        type: 'FeatureRequest',
        actor: REMOTE,
        object: BOB,
        instrument: COLLECTION,
        to: BOB
      },
      BOB
    );
    const [authUri] = h.records('FeatureAuthorization', BOB)[0]!;
    domainBlocks.push([BOB, 'mastodon.example']);
    service.events['user-settings.domain-blocks-changed'].call(h.self, { params: { webId: BOB } });
    await new Promise(resolve => setTimeout(resolve, 60));
    expect(h.records('FeatureAuthorization', BOB)).toHaveLength(0);
    expect(of(h, 'Delete').at(-1)).toMatchObject({ actor: BOB, object: authUri, to: REMOTE });
  });

  test('a visibility change that failed half-way is announced once it is repaired', async () => {
    const h = harness({ federation: true });
    const original = h.call.getMockImplementation();
    let failing = false;
    h.call.mockImplementation(async (action, params) => {
      if (failing && /^activitypub\.collection\.(add|remove)$/u.test(action)) throw new Error('collection down');
      return original!(action, params);
    });
    const { data } = await h.run('createPack', ALICE, { name: 'P', discoverable: false, members: [REMOTE] });
    await settle();
    expect(h.sent).toHaveLength(0);

    // Made public, failing half-way: nothing sent; saved again, the Add and the FeatureRequest go out.
    failing = true;
    await expect(h.run('updatePack', ALICE, { id: data.id, discoverable: true })).rejects.toMatchObject({ code: 503 });
    await settle();
    expect(h.sent).toHaveLength(0);
    failing = false;
    await h.run('updatePack', ALICE, { id: data.id, discoverable: true });
    await settle();
    expect(of(h, 'Add')).toHaveLength(1);
    expect(of(h, 'FeatureRequest').map(a => a.object)).toEqual([REMOTE]);

    // Made private, failing half-way: other servers are told at once (Remove and Delete).
    failing = true;
    await expect(h.run('updatePack', ALICE, { id: data.id, discoverable: false })).rejects.toMatchObject({ code: 503 });
    await settle();
    expect(of(h, 'Remove')).toHaveLength(1);
    expect(of(h, 'Delete')).toEqual([expect.objectContaining({ object: data.uri })]);
  });

  test('a request kept for the member stays theirs after they switch to automatic', async () => {
    const collection = { id: COLLECTION, type: 'FeaturedCollection', attributedTo: REMOTE, name: 'Theirs' };
    const approvals = { [CAROL]: 'manual' };
    const h = harness({ federation: true, approvals, remote: { [COLLECTION]: collection } });
    const request = (n: number) => ({
      id: `${REMOTE}#feature-requests/${n}`,
      type: 'FeatureRequest',
      actor: REMOTE,
      object: CAROL,
      instrument: COLLECTION,
      to: CAROL
    });
    await h.receive(request(1), CAROL);
    approvals[CAROL] = 'automatic';
    await h.receive(request(1), CAROL);
    await h.receive(request(2), CAROL);
    expect(h.records('FeatureAuthorization', CAROL)).toHaveLength(0);
    expect(h.sent).toHaveLength(0);
    expect(h.records('IncomingFeatureRequest', CAROL)).toEqual([
      [expect.any(String), expect.objectContaining({ featureRequest: `${REMOTE}#feature-requests/2` })]
    ]);
  });

  test('a member who left or declined a pack elsewhere is not added back automatically', async () => {
    const collection = { id: COLLECTION, type: 'FeaturedCollection', attributedTo: REMOTE, name: 'Theirs' };
    const h = harness({ federation: true, remote: { [COLLECTION]: collection } });
    const request = (n: number) => ({
      id: `${REMOTE}#feature-requests/${n}`,
      type: 'FeatureRequest',
      actor: REMOTE,
      object: BOB,
      instrument: COLLECTION,
      to: BOB
    });
    await h.receive(request(1), BOB);
    expect(h.records('FeatureAuthorization', BOB)).toHaveLength(1);
    await h.run('removeMe', BOB, { packUri: COLLECTION });
    await settle();
    // The same request again, or a new one: kept for Bob, no authorization, no Accept.
    const accepts = of(h, 'Accept').length;
    await h.receive(request(1), BOB);
    await h.receive(request(2), BOB);
    expect(h.records('FeatureAuthorization', BOB)).toHaveLength(0);
    expect(of(h, 'Accept')).toHaveLength(accepts);
    expect((await h.run('listRequests', BOB)).data).toEqual([
      { uri: COLLECTION, curator: REMOTE, state: 'pending', remote: true }
    ]);
    // He accepts it himself: featured again, and later requests are automatic again.
    await h.run('acceptRequest', BOB, { packUri: COLLECTION });
    expect(h.records('DeclinedFeature', BOB)).toHaveLength(0);
    expect(h.records('FeatureAuthorization', BOB)).toHaveLength(1);
  });

  test('a deleted account leaves packs elsewhere too, and their curators are told', async () => {
    const collection = { id: COLLECTION, type: 'FeaturedCollection', attributedTo: REMOTE, name: 'Theirs' };
    const h = harness({ federation: true, remote: { [COLLECTION]: collection } });
    await h.receive(
      {
        id: `${REMOTE}#feature-requests/1`,
        type: 'FeatureRequest',
        actor: REMOTE,
        object: BOB,
        instrument: COLLECTION,
        to: BOB
      },
      BOB
    );
    const [authUri] = h.records('FeatureAuthorization', BOB)[0]!;
    const result = await h.run('forgetAccount', null, { webId: BOB });
    await settle();
    expect(result.memberships).toBe(1);
    expect(h.records('FeatureAuthorization', BOB)).toHaveLength(0);
    expect(of(h, 'Delete').at(-1)).toMatchObject({ actor: BOB, object: authUri, to: REMOTE });
  });

  test("actors show their canFeature policy to ActivityPub readers, as the member's setting says", async () => {
    const { FeaturePolicyMiddleware } = require('../middlewares/feature-policy.mts');
    const middleware = FeaturePolicyMiddleware({ baseUrl: BASE, enabled: true });
    const approvals: Record<string, string> = { [ALICE]: 'automatic', [BOB]: 'manual' };
    const read = async (result: unknown, accept = 'application/activity+json') => {
      const ctx = {
        meta: { originalHeaders: { accept } },
        call: async (action: string, { webId }: { webId: string }) => {
          if (!approvals[webId]) throw new Error('down');
          return { approval: approvals[webId] };
        }
      };
      return middleware.localAction(async () => result, { name: 'ldp.api.get' })(ctx);
    };
    const actor = (id: string) => ({
      '@context': 'https://www.w3.org/ns/activitystreams',
      id,
      type: 'Person',
      inbox: `${id}/inbox`
    });
    const alice = await read(actor(ALICE));
    expect(alice.interactionPolicy).toEqual({ canFeature: { automaticApproval: [PUBLIC] } });
    expect(alice['@context'][1]).toMatchObject({
      canFeature: { '@id': `${FEP}canFeature`, '@type': '@id' },
      automaticApproval: { '@id': `${GTS}automaticApproval`, '@type': '@id' }
    });
    expect(JSON.parse(await read(JSON.stringify(actor(BOB)))).interactionPolicy).toEqual({
      canFeature: { manualApproval: [PUBLIC] }
    });
    // Unknown setting (a read that failed): manual, never more than the member chose.
    expect((await read(actor(CAROL))).interactionPolicy.canFeature).toEqual({ manualApproval: [PUBLIC] });
    // Not an actor here, or not an ActivityPub read: untouched.
    for (const doc of [actor(REMOTE), { ...actor(ALICE), id: `${ALICE}/data/x` }, { id: ALICE, type: 'Note' }]) {
      expect(await read(doc)).toBe(doc);
    }
    const plain = actor(ALICE);
    expect(await read(plain, 'application/ld+json')).toBe(plain);
  });
});

describe('the pack lock across cells (Valkey/Redis)', () => {
  test('two cells changing one pack run one after the other, and each releases its own lock', async () => {
    const redis = fakeRedis();
    const cellA = harness({ redis });
    const cellB = harness({ redis });
    const order: string[] = [];
    const slow = (label: string, ms: number) => async () => {
      order.push(`${label} start`);
      await new Promise(resolve => setTimeout(resolve, ms));
      order.push(`${label} end`);
      return label;
    };
    const results = await Promise.all([
      cellA.self.withPackLock(`${ALICE}/data/starter-packs/p`, slow('a', 30)),
      cellB.self.withPackLock(`${ALICE}/data/starter-packs/p`, slow('b', 5))
    ]);
    expect(results).toEqual(['a', 'b']);
    expect(order).toEqual(['a start', 'a end', 'b start', 'b end']);
    expect(redis.keys.size).toBe(0);
    expect(redis.calls.filter(c => c === 'release')).toHaveLength(2);
  });

  test('a lock held elsewhere past the wait is refused (409); a store that is down refuses the change (503)', async () => {
    const redis = fakeRedis();
    const h = harness({ redis });
    h.self.settings = { ...h.self.settings, lockWaitMs: 30 };
    const { lockKey } = require('../utils/redis-lock.mts');
    redis.keys.set(lockKey('apods:starter-pack-lock:', 'pack:x'), 'someone else');
    const task = jest.fn(async () => 'done');
    await expect(h.self.withPackLock('x', task)).rejects.toMatchObject({ code: 409, type: 'STARTER_PACK_BUSY' });
    expect(task).not.toHaveBeenCalled();
    // Their lock is left alone.
    expect(redis.keys.get(lockKey('apods:starter-pack-lock:', 'pack:x'))).toBe('someone else');
    redis.down = true;
    await expect(h.self.withPackLock('y', task)).rejects.toMatchObject({ code: 503, type: 'STARTER_PACK_LOCK' });
    expect(task).not.toHaveBeenCalled();
  });

  test('the lock is released when the task fails, and compare-and-delete never frees another holder', async () => {
    const { withRedisLock, lockKey, RELEASE_SCRIPT } = require('../utils/redis-lock.mts');
    const redis = fakeRedis();
    await expect(
      withRedisLock(
        async () => redis,
        'k',
        async () => {
          throw new Error('task failed');
        }
      )
    ).rejects.toThrow('task failed');
    expect(redis.keys.size).toBe(0);
    redis.keys.set(lockKey('apods:lock:', 'k'), 'theirs');
    expect(await redis.eval(RELEASE_SCRIPT, 1, lockKey('apods:lock:', 'k'), 'mine')).toBe(0);
    expect(redis.keys.size).toBe(1);
  });
});

describe('containers made on first use', () => {
  test('sign-up skips the starter packs containers and featuredCollections is not attached to every actor', () => {
    const { containerLevels } = require('../middlewares/pod-container-bootstrap.mts');
    const levels = containerLevels([
      { path: '/as/note' },
      { path: '/starter-packs', createOnFirstUse: true },
      { path: '/starter-pack-items', createOnFirstUse: true }
    ]);
    const paths = levels.flat().map((options: { path: string }) => options.path);
    expect(paths).toContain('/as/note');
    expect(paths).not.toContain('/starter-packs');
    expect(paths).not.toContain('/starter-pack-items');
    expect(service.settings.createOnFirstUse).toBe(true);
    expect(service.settings.featuredCollectionsOptions.attachToTypes).toBeUndefined();
    const {
      StarterPackFeatureAuthorizationsService: auths
    } = require('../services/starter-pack-feature-authorizations.service.mts');
    const {
      StarterPackFeatureRequestsService: requests
    } = require('../services/starter-pack-feature-requests.service.mts');
    expect(auths.settings).toMatchObject({ createOnFirstUse: true, newResourcesPermissions: {} });
    expect(requests.settings.createOnFirstUse).toBe(true);
  });
});

describe("viewing a pack (here or elsewhere) with the viewer's blocks", () => {
  const AT_PACK = `at://${BSKY}/app.bsky.graph.starterpack/3kabcdefghijk`;
  const AP_PACK = 'https://mastodon.example/collections/7';
  const WEB_DID = 'did:web:blocked.example';
  const atPack = (members: string[], extra = {}) => ({
    state: 'found',
    pack: {
      source: 'atproto',
      uri: AT_PACK,
      curator: BSKY,
      name: 'Birders',
      description: 'People <b>who</b> watch birds',
      avatar: 'https://pds.example/xrpc/com.atproto.sync.getBlob?did=x&cid=y',
      members: members.map(id => ({ id, featuredAt: '2026-12-01T00:00:00.000Z' })),
      memberCount: members.length,
      feeds: ['at://did:plc:bcdefghijklmnopqrstuvwxy/app.bsky.feed.generator/birds', 'javascript:alert(1)'],
      complete: true,
      ...extra
    }
  });

  test('a pack here: its accepted members, and only its curator sees it when it is not discoverable', async () => {
    const h = harness({ approvals: { [CAROL]: 'manual' } });
    const { data } = await h.run('createPack', ALICE, { name: 'P', description: 'D', feeds: [] });
    await h.run('addMembersToPack', ALICE, { id: data.id, actorUris: [BOB, CAROL] });
    const view = (await h.run('viewPack', DAN, { uri: data.uri })).data;
    expect(view).toMatchObject({ source: 'local', uri: data.uri, curator: ALICE, name: 'P', complete: true });
    expect(view.members.map((m: ViewMember) => m.id)).toEqual([ALICE, BOB]);
    expect(view.viewer).toEqual({ isCurator: false, isMember: false });
    expect(h.remoteAsked).toEqual([]);

    const hidden = await h.run('createPack', ALICE, { name: 'Q', discoverable: false });
    await expect(h.run('viewPack', DAN, { uri: hidden.data.uri })).rejects.toMatchObject({ code: 404 });
    expect((await h.run('viewPack', ALICE, { uri: hidden.data.uri })).data.viewer).toEqual({
      isCurator: true,
      isMember: true
    });
    await expect(h.run('viewPack', DAN, { uri: `${ALICE}/data/notes/x` })).rejects.toMatchObject({ code: 404 });
  });

  test('blocks either way hide members, and hide the whole pack when they stand with its curator', async () => {
    const h = harness({
      blocks: [
        [DAN, BOB],
        [CAROL, DAN]
      ]
    });
    const { data } = await h.run('createPack', ALICE, { name: 'P' });
    await h.run('addMembersToPack', ALICE, { id: data.id, actorUris: [BOB, CAROL] });
    expect((await h.run('viewPack', DAN, { uri: data.uri })).data.members.map((m: ViewMember) => m.id)).toEqual([
      ALICE
    ]);
    // Bob's own view is untouched by Dan's blocks.
    expect((await h.run('viewPack', BOB, { uri: data.uri })).data.members.map((m: ViewMember) => m.id)).toEqual([
      ALICE,
      BOB,
      CAROL
    ]);
    h.blockSet.add(`${DAN} ${ALICE}`);
    await expect(h.run('viewPack', DAN, { uri: data.uri })).rejects.toMatchObject({ code: 404 });
  });

  test('a Bluesky pack from its origin: ATProto blocks (lists included) and domain blocks apply to the viewer', async () => {
    const h = harness({
      atBlocks: [[DAN, BSKY2, 'blockedBy']],
      serverBlocks: ['blocked.example'],
      remotePacks: { [AT_PACK]: atPack([BSKY, BSKY2, WEB_DID, REMOTE, BOB]) },
      blocks: [[DAN, REMOTE]]
    });
    const view = (await h.run('viewPack', DAN, { uri: AT_PACK })).data;
    expect(view.members.map((m: ViewMember) => m.id)).toEqual([BSKY, BOB]);
    expect(view).toMatchObject({ source: 'atproto', curator: BSKY, memberCount: 5, name: 'Birders' });
    // What the sidecar answered is checked again: a feed that is not a feed generator is dropped.
    expect(view.feeds).toEqual(['at://did:plc:bcdefghijklmnopqrstuvwxy/app.bsky.feed.generator/birds']);
    expect(h.remoteAsked).toEqual([AT_PACK]);
  });

  test('an account here named by its DID: its ActivityPub blocks count too, either way', async () => {
    const BOB_DID = 'did:plc:cdefghijklmnopqrstuvwxyz';
    const CAROL_DID = 'did:plc:defghijklmnopqrstuvwxyza';
    const h = harness({
      dids: { [BOB]: BOB_DID, [CAROL]: CAROL_DID, [DAN]: 'did:plc:efghijklmnopqrstuvwxyzab' },
      blocks: [
        [DAN, BOB],
        [CAROL, DAN]
      ],
      remotePacks: { [AT_PACK]: atPack([BOB_DID, CAROL_DID, BSKY2, 'did:plc:efghijklmnopqrstuvwxyzab']) }
    });
    const view = (await h.run('viewPack', DAN, { uri: AT_PACK })).data;
    // Dan's own DID stays: it is the viewer.
    expect(view.members.map((m: ViewMember) => m.id)).toEqual([BSKY2, 'did:plc:efghijklmnopqrstuvwxyzab']);
    // A curator here, named by their DID, whom the viewer blocks on ActivityPub: the pack is not found.
    const theirs = `at://${BOB_DID}/app.bsky.graph.starterpack/3kabcdefghijk`;
    const h2 = harness({
      dids: { [BOB]: BOB_DID },
      blocks: [[DAN, BOB]],
      remotePacks: {
        [theirs]: { ...atPack([BSKY2]), pack: { ...atPack([BSKY2]).pack, uri: theirs, curator: BOB_DID } }
      }
    });
    await expect(h2.run('viewPack', DAN, { uri: theirs })).rejects.toMatchObject({ code: 404 });
  });

  test('an app acts for the person who gave it the right to post, and for nobody else', async () => {
    const app = 'https://app.example/actor';
    const h = harness({
      appRights: { [`${app} ${ALICE}`]: ['apods:PostOutbox'], [`${app} ${BOB}`]: ['apods:ReadInbox'] }
    });
    const as = (person: string) => ({ webId: app, impersonatedUser: person });
    const meta: Record<string, unknown> = as(ALICE);
    const { data } = await h.runWith('createPack', meta, { name: 'P', members: [ALICE] });
    expect(data.uri.startsWith(`${ALICE}/`)).toBe(true);
    // What it runs afterwards runs as the person.
    expect(meta).toMatchObject({ webId: ALICE, impersonatedUser: undefined });
    expect((await h.runWith('listMine', as(ALICE))).data).toHaveLength(1);
    for (const person of [BOB, CAROL]) {
      for (const name of ['listMine', 'featuringMe', 'listRequests', 'getApproval', 'createPack', 'removeMe']) {
        await expect(h.runWith(name, as(person), { name: 'P' })).rejects.toMatchObject({
          code: 403,
          data: { missingRight: 'apods:PostOutbox' }
        });
      }
    }
    // An app on its own, or for someone of another server, is nobody here.
    await expect(h.runWith('listMine', { webId: app })).rejects.toMatchObject({ code: 401 });
    await expect(h.runWith('listMine', as(REMOTE))).rejects.toMatchObject({ code: 401 });
  });

  test('someone is hidden when the viewer blocked their other account, whichever the pack names', async () => {
    const other = { originals: { [BSKY2]: REMOTE } };
    const seen = async (named: string, blocks: Partial<HarnessOptions>) => {
      const h = harness({ ...other, ...blocks, remotePacks: { [AT_PACK]: atPack([named, BOB]) } });
      return (await h.run('viewPack', DAN, { uri: AT_PACK })).data.members.map((m: ViewMember) => m.id);
    };
    expect(await seen(REMOTE, {})).toEqual([REMOTE, BOB]);
    expect(await seen(REMOTE, { atBlocks: [[DAN, BSKY2, 'blocking']] })).toEqual([BOB]);
    expect(await seen(BSKY2, {})).toEqual([BSKY2, BOB]);
    expect(await seen(BSKY2, { blocks: [[DAN, REMOTE]] })).toEqual([BOB]);
    // The sidecar not answering is not "no block".
    await expect(seen(REMOTE, { originals: 'down' })).rejects.toMatchObject({ code: 503 });
  });

  test('other accounts are looked up while blocks are checked, and nobody shows before both answered', async () => {
    let asked = () => {};
    const originalsAsked = new Promise<void>(resolve => {
      asked = resolve;
    });
    let answer = () => {};
    const answered = new Promise<void>(resolve => {
      answer = resolve;
    });
    const h = harness({
      atBlocks: [[DAN, BSKY2, 'blockedBy']],
      remotePacks: { [AT_PACK]: atPack([BSKY2, BOB]) },
      onOriginals: asked,
      relationshipsWait: () => answered
    });
    let shown: string[] | null = null;
    const opened = h.run('viewPack', DAN, { uri: AT_PACK }).then(({ data }: any) => {
      shown = data.members.map((m: ViewMember) => m.id);
    });
    // Would wait for ever if the lookup only began after the block checks.
    await originalsAsked;
    await new Promise(resolve => setImmediate(resolve));
    expect(shown).toBeNull();
    answer();
    await opened;
    expect(shown).toEqual([BOB]);
  });

  test('a curator the viewer blocks on Bluesky hides their pack', async () => {
    const h = harness({ atBlocks: [[DAN, BSKY, 'blocking']], remotePacks: { [AT_PACK]: atPack([BSKY2]) } });
    await expect(h.run('viewPack', DAN, { uri: AT_PACK })).rejects.toMatchObject({ code: 404 });
  });

  test('checks that cannot run answer 503, never a pack with members left unchecked', async () => {
    const h = harness({ atPartial: new Set([DAN]), remotePacks: { [AT_PACK]: atPack([BSKY2]) } });
    await expect(h.run('viewPack', DAN, { uri: AT_PACK })).rejects.toMatchObject({ code: 503 });
    const down = harness({
      serverBlocks: 'down',
      remotePacks: {
        [AP_PACK]: {
          state: 'found',
          pack: {
            source: 'activitypub',
            uri: AP_PACK,
            curator: REMOTE,
            name: 'AP',
            members: [],
            memberCount: 0,
            feeds: [],
            complete: true
          }
        }
      }
    });
    await expect(down.run('viewPack', DAN, { uri: AP_PACK })).rejects.toMatchObject({ code: 503 });
  });

  test('origins with no such pack or blocked here are not found; a sidecar that cannot answer is 503', async () => {
    const h = harness({
      remotePacks: {
        [AP_PACK]: { state: 'refused', reason: 'policy' },
        'https://down.example/c/1': 503,
        'https://odd.example/c/1': atPack([BSKY2])
      }
    });
    await expect(h.run('viewPack', DAN, { uri: 'https://gone.example/c/1' })).rejects.toMatchObject({ code: 404 });
    await expect(h.run('viewPack', DAN, { uri: AP_PACK })).rejects.toMatchObject({ code: 404 });
    await expect(h.run('viewPack', DAN, { uri: 'https://down.example/c/1' })).rejects.toMatchObject({ code: 503 });
    // An answer for another pack than the one asked for is not shown.
    await expect(h.run('viewPack', DAN, { uri: 'https://odd.example/c/1' })).rejects.toMatchObject({ code: 503 });
  });

  test('only a pack address is taken', async () => {
    const h = harness();
    for (const uri of [
      undefined,
      '',
      'http://mastodon.example/c/1',
      'javascript:alert(1)',
      'at://x/y/z',
      'https://a.example/c#x'
    ]) {
      await expect(h.run('viewPack', DAN, { uri })).rejects.toMatchObject({ code: 400 });
    }
    await expect(h.run('viewPack', 'anon', { uri: AP_PACK })).rejects.toMatchObject({ code: 401 });
    expect(h.remoteAsked).toEqual([]);
  });

  test('a pack asked for by its page is shown under its own address', async () => {
    const page = 'https://bsky.app/starter-pack/birder.example/3kabcdefghijk';
    const short = 'https://go.bsky.app/aB3xYz';
    const apPage = 'https://mastodon.example/@a/collections/7';
    const ap = (uri: string) => ({
      state: 'found',
      pack: { source: 'activitypub', uri, curator: REMOTE, name: 'C', members: [], feeds: [], complete: true }
    });
    const h = harness({
      dids: { [DAN]: BSKY2 },
      remotePacks: {
        [page]: atPack([BSKY2]),
        [short]: atPack([BSKY2]),
        [apPage]: ap(AP_PACK),
        'https://evil.example/x': ap(`${ALICE}/data/x`)
      }
    });
    const view = (await h.run('viewPack', DAN, { uri: page })).data;
    expect(view.uri).toBe(AT_PACK);
    expect(view.viewer).toEqual({ isCurator: false, isMember: true });
    expect((await h.run('viewPack', DAN, { uri: short })).data.uri).toBe(AT_PACK);
    expect((await h.run('viewPack', DAN, { uri: apPage })).data.uri).toBe(AP_PACK);
    await expect(h.run('viewPack', DAN, { uri: 'https://evil.example/x' })).rejects.toMatchObject({ code: 404 });
  });
});

describe('leaving packs on Bluesky', () => {
  const AT_PACK = `at://${BSKY}/app.bsky.graph.starterpack/3kabcdefghijk`;

  test('the sidecar writes the opt-out, and takes it away again', async () => {
    const h = harness();
    expect(await h.run('removeMe', DAN, { packUri: AT_PACK })).toEqual({
      data: { packUri: AT_PACK, state: 'revoked' }
    });
    expect(await h.run('removeMe', DAN, { packUri: AT_PACK, undo: true })).toEqual({
      data: { packUri: AT_PACK, state: null }
    });
    expect(h.membershipSent.map(({ method, auth, body }) => [method, auth, body])).toEqual([
      ['PUT', 'Bearer token', { webId: DAN, packUri: AT_PACK, left: true }],
      ['PUT', 'Bearer token', { webId: DAN, packUri: AT_PACK, left: false }]
    ]);
    await expect(h.run('removeMe', DAN, { packUri: `at://${BSKY}/app.bsky.feed.post/3k` })).rejects.toMatchObject({
      code: 400
    });
    for (const [membership, code] of [
      ['absent', 404],
      ['skipped', 409],
      [null, 503]
    ] as const) {
      await expect(harness({ membership }).run('removeMe', DAN, { packUri: AT_PACK })).rejects.toMatchObject({ code });
    }
  });

  test('someone who leaves our pack on Bluesky leaves it here, an account of ours included', async () => {
    const BOB_DID = 'did:plc:cdefghijklmnopqrstuvwxyz';
    const h = harness({ dids: { [BOB]: BOB_DID } });
    const { data } = await h.run('createPack', ALICE, { name: 'P' });
    await h.run('addMembersToPack', ALICE, { id: data.id, actorUris: [BOB, BSKY] });
    const states = async () =>
      Object.fromEntries(
        (await h.run('getMine', ALICE, { id: data.id })).data.members.map((m: StarterPackMember) => [
          m.actorUri,
          m.state
        ])
      );
    expect(await states()).toMatchObject({ [BOB]: 'accepted', [BSKY]: 'accepted' });
    const left = (memberDid: string, extra = {}) =>
      h.run('leftOnAtproto', 'anon', { curatorWebId: ALICE, packUri: data.uri, memberDid, ...extra });
    expect(await left(BSKY)).toEqual({ left: true });
    expect(await left(BOB_DID)).toEqual({ left: true });
    expect(await left(BSKY)).toEqual({ left: false });
    expect(await states()).toMatchObject({ [BOB]: 'revoked', [BSKY]: 'revoked', [ALICE]: 'accepted' });
    await expect(left(BSKY, { packUri: 'https://else.example/p' })).rejects.toMatchObject({ code: 400 });
    await expect(left('https://a.example/u')).rejects.toMatchObject({ code: 400 });
  });

  test('a fediverse account that leaves on Bluesky as its bridged copy leaves the pack as itself', async () => {
    const originals: Record<string, string> = { [BSKY]: REMOTE };
    const h = harness({ originals });
    const { data } = await h.run('createPack', ALICE, { name: 'P', members: [BSKY] });
    const left = (packUri: string, memberDid: string, on = h) =>
      on.run('leftOnAtproto', 'anon', { curatorWebId: ALICE, packUri, memberDid });
    expect(await left(data.uri, BSKY)).toEqual({ left: true });
    const own = await h.run('getMine', ALICE, { id: data.id });
    expect(own.data.members.find((m: StarterPackMember) => m.actorUri === REMOTE).state).toBe('revoked');
    // Not known just now: an error, so that the sidecar reports it again.
    const down = harness({ originals: 'down' });
    const other = await down.run('createPack', ALICE, { name: 'P', members: [REMOTE] });
    await expect(left(other.data.uri, BSKY, down)).rejects.toMatchObject({ code: 503 });
  });

  test('only the sidecar may say so', async () => {
    const routes: any[] = [];
    await service.started.call({
      settings: { ...service.settings, serverBlocksSweepMs: 0, internalToken: 'secret' },
      broker: { call: async (_name: string, { route }: any) => route && routes.push(route) }
    });
    const route = routes.find(r => r.name === 'starter-packs-internal');
    const call = (authorization?: string) => route.onBeforeCall({}, {}, { headers: { authorization } });
    expect(() => call('Bearer secret')).not.toThrow();
    for (const wrong of [undefined, 'Bearer other', 'secret']) expect(() => call(wrong)).toThrow();
  });

  test('a pack links to its page in the app', () => {
    const { packPageUrl } = require('../services/starter-packs.service.mts');
    expect(packPageUrl('https://paper.example/starter-packs/?x=1')).toBe('https://paper.example/starter-packs/');
    for (const bad of [undefined, '', 'nope', 'http://paper.example/', 'javascript:x'])
      expect(packPageUrl(bad)).toBeNull();
    const pack = lib.packFromResource({
      id: `${ALICE}/data/starter-packs/1`,
      type: 'FeaturedCollection',
      attributedTo: ALICE,
      name: 'P'
    });
    expect(lib.packDocument(pack, [], { pageUrl: 'https://paper.example/starter-packs/' }).url).toBe(
      `https://paper.example/starter-packs/?uri=${encodeURIComponent(`${ALICE}/data/starter-packs/1`)}`
    );
    expect(lib.packDocument(pack, []).url).toBeUndefined();
  });
});
