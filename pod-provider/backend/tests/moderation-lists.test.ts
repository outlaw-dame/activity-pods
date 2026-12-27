/**
 * Moderation lists (lib/moderation-lists.mts, services/moderation-lists.service.mts) and their subscriptions
 * (services/dashboard/user-settings-api.service.mts, services/atproto-block-enforcement.service.mts): the input
 * rules, the stored, served and answered shapes, who may act, the app routes (rights, the fields passed on), the
 * subscription entries (one per list and use, canonical address) and the sidecar's mute-list routes. No store and
 * no network: every call is a double.
 */
jest.mock('@semapps/ldp', () => ({
  ControlledContainerMixin: {},
  getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1]
}));
jest.mock('@semapps/mime-types', () => ({ MIME_TYPES: { JSON: 'application/ld+json' } }));
jest.mock('../config/config.js', () => ({ BASE_URL: 'https://pods.example.org/' }));
jest.mock('../utils/provider-invitations.mts', () => ({
  providerInvitationRedis: jest.fn(async () => {
    throw new Error('no Redis in unit tests');
  }),
  invitationRequired: jest.fn(() => false)
}));

const lib = require('../lib/moderation-lists.mts');
const { ModerationListsService: lists } = require('../services/moderation-lists.service.mts');
const { UserSettingsApiService: settings } = require('../services/dashboard/user-settings-api.service.mts');
const { AtprotoBlockEnforcementService: atproto } = require('../services/atproto-block-enforcement.service.mts');

const BASE = 'https://pods.example.org/';
const ALICE = `${BASE}alice`;
const DID = 'did:plc:abcdefghijklmnopqrstuvwx';
const AT_LIST = `at://${DID}/app.bsky.graph.list/3kabc`;
const AP_LIST = 'https://mastodon.example/lists/1';

interface ServiceDefinition {
  settings?: object;
  methods: Record<string, (...args: any[]) => unknown>;
}
/**
 * A service's methods bound onto a bare object, with its settings and a logger. The tests call those methods and
 * put doubles in place of some of them, so the methods stay as loosely typed as the required definitions.
 */
interface BoundService {
  settings: Record<string, unknown>;
  logger: { warn: jest.Mock; info: jest.Mock; debug: jest.Mock };
  [method: string]: any;
}

const bound = (definition: ServiceDefinition) => {
  const self: BoundService = {
    settings: { ...definition.settings },
    logger: { warn: jest.fn(), info: jest.fn(), debug: jest.fn() }
  };
  for (const [name, method] of Object.entries(definition.methods)) self[name] = method.bind(self);
  return self;
};

describe('moderation list input', () => {
  test('name and description', () => {
    expect(lib.normalizeListName('  Spam \n accounts ')).toBe('Spam accounts');
    expect(() => lib.normalizeListName('x'.repeat(65))).toThrow(/at most 64/);
    expect(lib.prepareListMetadata({ name: 'A', description: ' ' })).toEqual({ name: 'A', description: null });
    expect(lib.prepareListMetadata({ description: null }, { partial: true })).toEqual({ description: null });
    expect(() => lib.prepareListMetadata({ name: 'A', nmae: 'B' })).toThrow(/unknown field/);
  });

  test('members: a DID or an https actor, never guessed across protocols', () => {
    expect(lib.normalizeMember(DID, null)).toEqual({ subjectCanonicalId: DID, subjectProtocol: 'atproto' });
    expect(() => lib.normalizeMember({ subjectCanonicalId: DID, subjectProtocol: 'activitypub' }, null)).toThrow();
    expect(() => lib.normalizeMember('http://elsewhere.example/u', 'https://pods.example.org')).toThrow();
    expect(() => lib.normalizeMember('https://m.example/u?x=1', null)).toThrow();
    expect(() => lib.membersInput({ members: Array(101).fill(DID) })).toThrow(/at most 100/);
    // A protocol named like an Object member is no alias.
    for (const subjectProtocol of ['constructor', '__proto__', 'toString']) {
      expect(() => lib.normalizeMember({ subjectCanonicalId: DID, subjectProtocol }, null)).toThrow(
        /is not an account of/
      );
    }
  });

  test('subscriptions: the protocol comes from the address', () => {
    expect(lib.prepareSubscription({ list: AT_LIST, as: 'Block' })).toEqual({
      list: AT_LIST,
      protocol: 'atproto-list',
      use: 'block'
    });
    expect(
      lib.prepareSubscription({ list: 'https://bsky.app/profile/a.bsky.social/lists/3k', as: 'mute' }).protocol
    ).toBe('atproto-list');
    expect(lib.prepareSubscription({ subjectCanonicalId: AP_LIST, use: 'mute' }).protocol).toBe('activitypub-list');
    expect(() => lib.prepareSubscription({ list: AP_LIST, as: 'hide' })).toThrow(/as must be/);
    expect(() => lib.prepareSubscription({ list: 'ftp://x', as: 'mute' })).toThrow(/list must be/);
    expect(() => lib.prepareSubscription({ list: AP_LIST, as: 'mute', protocol: 'atproto-list' })).toThrow(
      /not a list/
    );
    expect(lib.isListSubscriptionProtocol('ActivityPub-List')).toBe(true);
    expect(lib.isListSubscriptionProtocol('atproto')).toBe(false);
  });
});

describe('moderation list shapes', () => {
  const list = {
    uri: `${ALICE}/data/moderation-lists/l1`,
    owner: ALICE,
    name: 'Spam',
    description: 'd',
    atprotoUri: AT_LIST,
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:00Z'
  };
  const members = [
    {
      itemUri: 'i1',
      subjectCanonicalId: 'https://m.example/u/1',
      subjectProtocol: 'activitypub',
      addedAt: '2026-01-02'
    },
    { itemUri: 'i2', subjectCanonicalId: DID, subjectProtocol: 'atproto', addedAt: '2026-01-03' }
  ];

  test('the public Collection: ActivityPub members as items, DIDs in the extension, read back the same', () => {
    const doc = lib.listDocument(list, members);
    expect(doc).toMatchObject({ type: 'Collection', totalItems: 1, items: ['https://m.example/u/1'] });
    expect(doc.atprotoMembers).toEqual([DID]);
    expect(doc.atprotoList).toBe(AT_LIST);
    const read = lib.parseListCollection(doc);
    expect(read.actors).toEqual(['https://m.example/u/1']);
    expect(read.dids).toEqual([DID]);
  });

  test('owner answers: members with one list, counts in the listing', () => {
    expect(lib.listForOwner(list, members)).toMatchObject({ id: 'l1', memberCount: 2, atprotoCount: 1 });
    const summary = lib.listSummaryForOwner(list, { activitypub: 3, atproto: 2 });
    expect(summary.memberCount).toBe(5);
    expect(summary.members).toBeUndefined();
  });

  test('a page of a list elsewhere: https actors only', () => {
    const page = lib.parseListCollection({
      type: 'OrderedCollection',
      first: {
        type: 'OrderedCollectionPage',
        orderedItems: ['https://a.example/u', { id: 'https://b.example/u' }, 'http://c.example/u', { type: 'Note' }],
        next: 'https://a.example/p2'
      }
    });
    expect(page.actors).toEqual(['https://a.example/u', 'https://b.example/u']);
    expect(page.next).toBe('https://a.example/p2');
    expect(lib.parseListCollection({ type: 'Person' }).isCollection).toBe(false);
  });

  test('a first page given as a link is read next, not taken as an empty page', () => {
    const link = lib.parseListCollection({
      type: 'OrderedCollection',
      first: { type: 'Link', href: 'https://a.example/list?page=1' }
    });
    expect(link.actors).toEqual([]);
    expect(link.next).toBe('https://a.example/list?page=1');
    expect(lib.parseListCollection({ type: 'Collection', first: { id: 'https://a.example/p1' } }).next).toBe(
      'https://a.example/p1'
    );
  });
});

describe('moderation lists service', () => {
  test('only the owner of a Pod here acts; an app goes through the app routes', () => {
    const self = bound(lists);
    expect(self.requireWebId({ meta: { webId: ALICE, impersonatedUser: ALICE } })).toBe(ALICE);
    expect(() => self.requireWebId({ meta: { webId: ALICE, impersonatedUser: `${BASE}bob` } })).toThrow(/apps/);
    expect(() => self.requireWebId({ meta: { webId: `${ALICE}/data/x` } })).toThrow(/Unauthorized/);
    expect(() => self.requireWebId({ meta: { webId: 'https://other.example/alice' } })).toThrow(/Unauthorized/);
    expect(() => self.refuseOwner([{ subjectCanonicalId: ALICE, subjectProtocol: 'activitypub' }], ALICE)).toThrow(
      /yourself/
    );
  });

  test('the members of any list, by its address', async () => {
    const self = bound(lists);
    const ctx = (params: Record<string, unknown>) => ({
      params,
      meta: { webId: ALICE },
      call: jest.fn<Promise<unknown>, [action: string, params?: unknown]>(async () => ({ members: [] }))
    });
    const bsky = ctx({ list: 'https://bsky.app/profile/a.bsky.social/lists/3k' });
    await lists.actions.membersOfList.handler.call(self, bsky);
    expect(bsky.call).toHaveBeenCalledWith('moderation-lists.membersOf', {
      ownerWebId: ALICE,
      protocol: 'atproto-list',
      uri: 'https://bsky.app/profile/a.bsky.social/lists/3k',
      fresh: false
    });
    const ap = ctx({ list: AP_LIST, fresh: 'true' });
    await lists.actions.membersOfList.handler.call(self, ap);
    expect(ap.call.mock.calls[0]![1]).toMatchObject({ protocol: 'activitypub-list', fresh: true });
    await expect(
      lists.actions.membersOfList.handler.call(self, ctx({ list: AP_LIST, protocol: 'atproto-list' }))
    ).rejects.toThrow(/not a list of/);
  });

  test("a list here is read with the asker's own rights unless they own it", async () => {
    const self = bound(lists);
    const list = { uri: `${ALICE}/data/moderation-lists/l1`, owner: ALICE, name: 'Spam' };
    self.isLocal = () => true;
    self.readList = async () => list;
    self.listMembers = async () => [{ subjectCanonicalId: 'did:plc:x', subjectProtocol: 'atproto' }];
    const refused = {
      call: jest.fn(async () => {
        throw Object.assign(new Error('Forbidden'), { code: 403 });
      })
    };
    await expect(self.localListOrNull(refused, list.uri, `${BASE}bob`)).resolves.toBeNull();
    expect(refused.call).toHaveBeenCalledWith(
      'ldp.resource.get',
      expect.objectContaining({ resourceUri: list.uri, webId: `${BASE}bob` })
    );
    const owner = { call: jest.fn() };
    await expect(self.localListOrNull(owner, list.uri, ALICE)).resolves.toMatchObject({ list });
    expect(owner.call).not.toHaveBeenCalled();
  });
});

describe('app routes and subscriptions (user-settings-api)', () => {
  type Entry = Record<string, string>;
  interface Entries {
    mutes: Entry[];
    blocks: Entry[];
  }
  const setup = (entries: Entries = { mutes: [], blocks: [] }) => {
    const self = bound(settings);
    self.requireDelegatedModerationAccess = jest.fn(async () => ({
      ownerWebId: ALICE,
      clientId: 'https://app.example/app',
      consent: null,
      permissions: []
    }));
    self.listByContainer = jest.fn(
      async (_ctx: unknown, _webId: string, container: keyof Entries) => entries[container]
    );
    self.removeSettingsEntry = jest.fn(async () => ({ deleted: true }));
    self.createSettingsResource = jest.fn(async () => 'new');
    return self;
  };
  const ctx = (params: Record<string, unknown>, answer: unknown = {}) => ({
    params,
    meta: {},
    call: jest.fn<Promise<unknown>, [action: string, params?: unknown, opts?: unknown]>(async () => answer)
  });

  test('lists are kept with write:moderation, as the owner, with only their own fields', async () => {
    const self = setup();
    const c = ctx({ data: { name: 'Spam', members: [DID], extra: 1 } });
    await settings.actions.createAppModerationList.call(self, c);
    expect(self.requireDelegatedModerationAccess).toHaveBeenCalledWith(c, 'write:moderation');
    expect(c.call).toHaveBeenCalledWith(
      'moderation-lists.createList',
      { name: 'Spam', members: [DID] },
      { meta: { webId: ALICE } }
    );
    const read = ctx({ list: AT_LIST });
    await settings.actions.appModerationListMembers.call(self, read);
    expect(self.requireDelegatedModerationAccess).toHaveBeenLastCalledWith(read, 'read:moderation');
    expect(read.call.mock.calls[0]![1]).toEqual({ list: AT_LIST });
  });

  test('subscribing is a block or a mute entry, made as the blocks and mutes routes make it', async () => {
    const self = setup();
    const c = ctx(
      { list: AP_LIST, as: 'block' },
      { data: { '@id': 'r1', subjectCanonicalId: AP_LIST, subjectProtocol: 'activitypub-list' } }
    );
    const answer = await settings.actions.subscribeModerationList.call(self, c);
    expect(c.call).toHaveBeenCalledWith('user-settings-api.createAppModerationBlock', {
      data: { subjectCanonicalId: AP_LIST, subjectProtocol: 'activitypub-list' }
    });
    expect(answer.data).toMatchObject({ resourceUri: 'r1', as: 'block', protocol: 'activitypub-list' });
  });

  test('leaving removes every entry of that use naming the list (write:mutes for a mute)', async () => {
    const self = setup({
      mutes: [
        { '@id': 'm1', subjectCanonicalId: AT_LIST, subjectProtocol: 'atproto-list' },
        { '@id': 'm2', subjectCanonicalId: DID, subjectProtocol: 'atproto' }
      ],
      blocks: []
    });
    const c = ctx({ list: AT_LIST, as: 'mute' });
    expect(await settings.actions.unsubscribeModerationList.call(self, c)).toEqual({ deleted: 1 });
    expect(self.requireDelegatedModerationAccess).toHaveBeenCalledWith(c, 'write:mutes');
    expect(self.removeSettingsEntry).toHaveBeenCalledWith(c, ALICE, 'm1', {
      delegatedContainer: 'mutes',
      anyBlock: false
    });
  });

  test('a list subscription is checked, named and kept once per list', async () => {
    const self = setup({
      mutes: [],
      blocks: [{ '@id': 'b1', subjectCanonicalId: AP_LIST, subjectProtocol: 'activitypub-list' }]
    });
    const data = { subjectCanonicalId: ` ${AP_LIST} `, subjectProtocol: 'ActivityPub-List' };
    const c = { meta: {}, call: jest.fn(async () => ({ listUri: AP_LIST, name: 'Spam' })) };
    expect(await self.prepareListSubscriptionEntry(c, ALICE, 'blocks', data)).toMatchObject({ '@id': 'b1' });
    expect(c.call).toHaveBeenCalledWith('moderation-lists.resolveSubscription', {
      ownerWebId: ALICE,
      protocol: 'activitypub-list',
      uri: AP_LIST
    });
    expect(data).toMatchObject({ subjectProtocol: 'activitypub-list', name: 'Spam' });
  });

  test('an app sees only the kinds of list subscription it holds rights for', async () => {
    const entries = {
      mutes: [{ id: 'm1', subjectCanonicalId: AP_LIST, subjectProtocol: 'activitypub-list' }],
      blocks: [{ id: 'b1', subjectCanonicalId: AP_LIST, subjectProtocol: 'activitypub-list' }]
    };
    const seen = async (permissions: string[]) => {
      const self = setup(entries);
      self.requireDelegatedModerationAccess = jest.fn(async () => ({
        ownerWebId: ALICE,
        clientId: 'https://app.example/app',
        consent: null,
        permissions
      }));
      const answer = await settings.actions.listModerationListSubscriptions.call(self, ctx({}));
      return answer.data.map((item: { as: string }) => item.as).sort();
    };
    expect(await seen(['write:blocks'])).toEqual(['block']);
    expect(await seen(['write:mutes'])).toEqual(['mute']);
    expect(await seen(['read:moderation'])).toEqual(['block', 'mute']);
  });

  test("deleting a list removes the owner's own subscriptions to it, and nothing else", async () => {
    const LOCAL = `${ALICE}/data/moderation-lists/l1`;
    const self = setup({
      mutes: [
        { '@id': 'm1', subjectCanonicalId: LOCAL, subjectProtocol: 'activitypub-list' },
        { '@id': 'm2', subjectCanonicalId: AP_LIST, subjectProtocol: 'activitypub-list' }
      ],
      blocks: [{ '@id': 'b1', subjectCanonicalId: LOCAL, subjectProtocol: 'activitypub-list' }]
    });
    const c = { params: { webId: ALICE, listUri: LOCAL }, meta: {}, call: jest.fn() };
    expect(await settings.actions.forgetListSubscriptions.handler.call(self, c)).toEqual({ deleted: 2 });
    expect(self.removeSettingsEntry.mock.calls.map((call: unknown[]) => call[2])).toEqual(['m1', 'b1']);
  });

  test("the sidecar's mute lists: listed, added once, removed", async () => {
    const self = setup({
      mutes: [{ '@id': 'm1', subjectCanonicalId: AT_LIST, subjectProtocol: 'atproto-list' }],
      blocks: []
    });
    self.muteEntriesToResolve = () => new Set();
    const c = (params: Record<string, unknown>) => ({ params, meta: {}, call: jest.fn() });
    expect(await settings.actions.listAtprotoMuteDids.handler.call(self, c({ webId: ALICE }))).toEqual({
      dids: [],
      lists: [AT_LIST]
    });
    expect(await settings.actions.addAtprotoMuteList.handler.call(self, c({ webId: ALICE, list: AT_LIST }))).toEqual({
      created: false
    });
    const other = `at://${DID}/app.bsky.graph.list/other`;
    expect(await settings.actions.addAtprotoMuteList.handler.call(self, c({ webId: ALICE, list: other }))).toEqual({
      created: true
    });
    expect(self.createSettingsResource).toHaveBeenCalledWith(expect.anything(), ALICE, 'mutes', {
      subjectCanonicalId: other,
      subjectProtocol: 'atproto-list'
    });
    expect(await settings.actions.removeAtprotoMuteList.handler.call(self, c({ webId: ALICE, list: AT_LIST }))).toEqual(
      {
        deleted: 1
      }
    );
  });
});

describe('atproto.block-enforcement mute-list routes', () => {
  const self = {
    requireOwnerParam: (ctx: { params: Record<string, unknown> }) => ctx.params.canonicalAccountId || null,
    sidecarRequest: jest.fn(async (method, path, body) => ({ method, path, body }))
  };
  // The action answers with an HTTP status in meta.
  const ctx = (params: Record<string, unknown>) => ({
    params,
    meta: {} as { $statusCode?: number },
    call: jest.fn(async (action, p) => [action, p])
  });

  test('add and remove take an at:// list URI', async () => {
    expect(
      await atproto.actions.sidecarAddMuteList.handler.call(self, ctx({ canonicalAccountId: ALICE, list: AT_LIST }))
    ).toEqual(['user-settings-api.addAtprotoMuteList', { webId: ALICE, list: AT_LIST }]);
    const bad = ctx({ canonicalAccountId: ALICE, list: 'https://bsky.app/x' });
    expect((await atproto.actions.sidecarRemoveMuteList.handler.call(self, bad)).error).toBe('invalid_request');
    expect(bad.meta.$statusCode).toBe(400);
  });

  test("a list's members come from the sidecar", async () => {
    expect(await atproto.actions.listMembers.handler.call(self, ctx({ list: ` ${AT_LIST} `, limit: 1 }))).toEqual({
      method: 'POST',
      path: '/api/internal/atproto/lists/members',
      body: { list: AT_LIST, limit: 1 }
    });
  });
});

describe('large lists', () => {
  test('a list of 20,000 is answered whole and at once, the same address in two spellings once', () => {
    const actors = Array.from({ length: 19_999 }, (_, i) => `https://social.example/users/u${i}`);
    const startedAt = Date.now();
    const answer = lib.membersAnswer({
      listUri: 'https://lists.example/1',
      name: null,
      protocol: 'activitypub-list',
      actors: [...actors, 'https://SOCIAL.example/users/u0'],
      dids: ['did:plc:aaaaaaaaaaaaaaaaaaaaaaaa'],
      complete: true
    });
    expect(answer.members).toHaveLength(20_000);
    expect(answer.complete).toBe(true);
    expect(Date.now() - startedAt).toBeLessThan(2000);
  });
});
