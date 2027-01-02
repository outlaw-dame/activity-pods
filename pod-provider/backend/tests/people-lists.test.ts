/**
 * The lists of people a person makes (lib/people-lists.mts, services/people-lists.service.mts): the input rules, what
 * is stored and served, who may see a list, and what is passed on to ATProto. The store and the lock are doubles.
 */
jest.mock('@semapps/ldp', () => ({
  ControlledContainerMixin: {},
  getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1]
}));
jest.mock('@semapps/mime-types', () => ({ MIME_TYPES: { JSON: 'application/ld+json' } }));
jest.mock('../config/config.js', () => ({ BASE_URL: 'https://pods.example.org/' }));
jest.mock('../utils/provider-invitations.mts', () => ({
  providerInvitationRedis: jest.fn(),
  invitationRequired: jest.fn(() => false)
}));

const lib = require('../lib/people-lists.mts');
const feeds = require('../lib/custom-feeds.mts');
const { PeopleListsService: definition } = require('../services/people-lists.service.mts');
const { UserSettingsApiService: settings } = require('../services/dashboard/user-settings-api.service.mts');

const ALICE = 'https://pods.example.org/alice';
const BOB = 'https://pods.example.org/bob';
const CAROL = 'https://social.example/users/carol';
const DID = 'did:plc:abcdefghijklmnopqrstuvwx';
const AT_LIST = `at://${DID}/app.bsky.graph.list/3kabc`;

function pod() {
  const store = new Map<string, Record<string, any>>();
  const sent: Record<string, any>[] = [];
  const sidecar = { up: true };
  const call = jest.fn(async (action: string, params: Record<string, any>): Promise<unknown> => {
    switch (action) {
      case 'rate-limiter.check':
        return { allowed: true };
      case 'ldp.container.exist':
        return true;
      case 'ldp.container.post':
        store.set(params.forcedResourceUri, params.resource);
        return params.forcedResourceUri;
      case 'ldp.resource.put':
        store.set(params.resource.id, params.resource);
        return true;
      case 'ldp.resource.delete':
        return store.delete(params.resourceUri);
      case 'triplestore.query':
        return [...store].map(([uri, r]) => ({
          list: { value: uri },
          name: { value: r.name },
          ...(r.summary ? { summary: { value: r.summary } } : {}),
          public: { value: String(r.listPublic) },
          members: { value: r.listMembers },
          ...(r.atprotoList ? { atproto: { value: r.atprotoList } } : {}),
          ...(r.atprotoSynced ? { synced: { value: r.atprotoSynced } } : {}),
          published: { value: r.published },
          updated: { value: r.updated }
        }));
      default:
        throw new Error(`Unexpected action call: ${action}`);
    }
  });
  const service: Record<string, any> = {
    settings: { ...definition.settings, sidecarUrl: 'http://sidecar', sidecarToken: 't', atprotoSync: true },
    logger: { warn: jest.fn() },
    actions: { getContainerUri: async ({ webId }: { webId: string }) => `${webId}/data/people-lists` },
    ...definition.methods,
    withLock: (_name: string, _ttl: number, task: () => Promise<unknown>) => task(),
    waiting: new Map(),
    passOn: jest.fn(),
    tellSidecar: async (body: Record<string, any>) => {
      if (!sidecar.up) throw new Error('away');
      sent.push(body);
      return { state: body.deleted ? 'removed' : 'published', listUri: AT_LIST };
    }
  };
  const act = (action: string, params: Record<string, unknown> = {}, webId: string | undefined = ALICE) =>
    definition.actions[action].handler.call(service, { params, meta: { webId }, call });
  const get = (uri: string, webId?: string) =>
    definition.actions.get.handler.call(service, { params: { resourceUri: uri }, meta: { webId }, call });
  return { store, sent, sidecar, act, get, service };
}

describe('lists of people', () => {
  test('people of both networks, each once, and what a list cannot have', () => {
    const list = lib.preparePeopleList({
      name: ' Game \n devs ',
      members: [CAROL, { value: DID, handle: '@dev.example' }, CAROL]
    });
    expect(list).toEqual({
      name: 'Game devs',
      description: null,
      isPublic: false,
      members: [{ value: CAROL }, { value: DID, handle: '@dev.example' }]
    });
    for (const bad of [
      { name: '' },
      { name: 'a', members: ['carol'] },
      { name: 'a', isPublic: 'yes' },
      { name: 'a', nmae: 1 }
    ]) {
      expect(() => lib.preparePeopleList(bad)).toThrow(lib.ListInputError);
    }
    const full = Array.from({ length: lib.MEMBERS_MAX }, (_, i) => ({ value: `https://a.example/${i}` }));
    expect(() => lib.changePeople(full, { add: [{ value: CAROL }], remove: [] })).toThrow(/at most/);
    expect(lib.changePeople(full, { add: [{ value: CAROL }], remove: [full[0]] })).toHaveLength(lib.MEMBERS_MAX);
  });

  test('is made, changed and deleted by its owner, who alone sees a private one', async () => {
    const { act, get, sent, service, store } = pod();
    const { data: made } = await act('createList', { name: 'Devs', members: [CAROL] });
    expect(made).toMatchObject({ name: 'Devs', isPublic: false, memberCount: 1, members: [{ value: CAROL }] });
    await act('changeMembers', { id: made.id, add: [DID], remove: [CAROL] });
    expect((await act('getMine', { id: made.id })).data.members).toEqual([{ value: DID }]);
    const { data } = await act('listMine', { member: DID });
    expect(data.lists).toEqual([expect.objectContaining({ id: made.id, hasMember: true, preview: [{ value: DID }] })]);

    await expect(get(made.uri, BOB)).rejects.toMatchObject({ code: 404 });
    await expect(get(made.uri)).rejects.toMatchObject({ code: 404 });
    expect(await get(made.uri, ALICE)).toMatchObject({ type: 'Collection', atprotoMembers: [DID], items: [] });
    await expect(act('getMine', { id: made.id }, 'https://elsewhere.example/x')).rejects.toMatchObject({ code: 401 });

    await act('removeList', { id: made.id });
    expect(store.size).toBe(0);
    // Nothing about a private list ever leaves the Pod.
    expect(sent).toEqual([]);
    expect(service.passOn).not.toHaveBeenCalled();
  });

  test('a public list is for anyone to read, and is written to ATProto', async () => {
    const { act, get, sent, service } = pod();
    const { data: made } = await act('createList', { name: 'Devs', isPublic: true, members: [CAROL, DID] });
    expect(service.passOn).toHaveBeenCalledWith(ALICE, made.uri);
    expect(await get(made.uri)).toMatchObject({
      name: 'Devs',
      attributedTo: ALICE,
      items: [CAROL],
      atprotoMembers: [DID]
    });
    await act('syncToAtproto', { owner: ALICE, uri: made.uri });
    expect(sent).toEqual([expect.objectContaining({ ownerWebId: ALICE, deleted: false, members: [CAROL, DID] })]);
    const { data } = await act('getMine', { id: made.id });
    expect(data).toMatchObject({ atprotoUri: AT_LIST, updatedAt: made.updatedAt });
  });

  test('is made private or deleted only once its public copy is gone', async () => {
    const { act, get, sent, sidecar, store } = pod();
    const { data: made } = await act('createList', { name: 'Devs', isPublic: true, members: [DID] });
    sidecar.up = false;
    await expect(act('updateList', { id: made.id, isPublic: false })).rejects.toMatchObject({
      type: 'LIST_STILL_PUBLIC'
    });
    await expect(act('removeList', { id: made.id })).rejects.toMatchObject({ type: 'LIST_STILL_PUBLIC' });
    expect((await get(made.uri)).name).toBe('Devs');
    sidecar.up = true;
    expect((await act('updateList', { id: made.id, isPublic: false })).data).toMatchObject({
      isPublic: false,
      atprotoUri: null
    });
    expect(sent).toEqual([{ ownerWebId: ALICE, listUri: made.uri, deleted: true }]);
    await expect(get(made.uri)).rejects.toMatchObject({ code: 404 });
    // A sync that was still waiting finds it private.
    expect(await act('syncToAtproto', { owner: ALICE, uri: made.uri })).toEqual({ state: 'gone' });
    expect(sent).toHaveLength(1);
    expect(store.size).toBe(1);
  });

  test('says so when its public copy cannot be removed because nothing is passed on any more', async () => {
    const { act, get, sent, service } = pod();
    const { data: made } = await act('createList', { name: 'Devs', isPublic: true, members: [DID] });
    await act('syncToAtproto', { owner: ALICE, uri: made.uri });
    Object.assign(service.settings, { atprotoSync: false, sidecarToken: '' });
    const stillPublic = { type: 'LIST_STILL_PUBLIC' };
    await expect(act('updateList', { id: made.id, isPublic: false })).rejects.toMatchObject(stillPublic);
    await expect(act('removeList', { id: made.id })).rejects.toMatchObject(stillPublic);
    expect((await get(made.uri)).name).toBe('Devs');
    // With a sidecar the copy goes, even though lists are no longer passed on.
    service.settings.sidecarToken = 't';
    await act('removeList', { id: made.id });
    expect(sent.at(-1)).toEqual({ ownerWebId: ALICE, listUri: made.uri, deleted: true });
    // One that never left the Pod needs nobody.
    service.settings.sidecarToken = '';
    const { data: kept } = await act('createList', { name: 'Here', isPublic: true, members: [] });
    await act('removeList', { id: kept.id });
    expect(sent).toHaveLength(2);
  });

  test('is not written past the API', () => {
    for (const action of ['post', 'put', 'patch', 'delete']) {
      expect(() => definition.actions[action].handler({ params: {}, meta: { webId: ALICE }, call: jest.fn() })).toThrow(
        /lists\/mine/
      );
    }
  });

  test('the routes let in an app that may change feeds, and pass on only known fields', async () => {
    const call = jest.fn(async () => ({ data: {} }));
    const access = jest.fn(async () => ({ ownerWebId: ALICE }));
    const self = { ...settings.methods, requireDelegatedModerationAccess: access };
    const ctx = { params: { id: 'x', add: [DID], other: 1 }, meta: {}, call };
    await settings.actions.changeOwnListMembers.call(self, ctx);
    expect(access).toHaveBeenCalledWith(ctx, ['write:feeds', 'write:moderation']);
    expect(call).toHaveBeenCalledWith(
      'people-lists.changeMembers',
      { add: [DID], id: 'x' },
      { meta: { webId: ALICE } }
    );
  });

  test('a feed takes a list made here, and ATProto communities', () => {
    const include = [
      { type: 'list', value: `${ALICE}/data/people-lists/1`, name: 'Devs' },
      { type: 'community', value: `at://${DID}/social.coves.community.profile/self` },
      { type: 'community', value: `at://${DID}/community.blacksky.feed.config/books` }
    ];
    expect(feeds.prepareFeed({ name: 'Games', include }, { localOrigin: 'https://pods.example.org' }).include).toEqual(
      include
    );
    expect(() => feeds.prepareFeed({ name: 'Games', include: [{ type: 'community', value: AT_LIST }] })).toThrow(
      /address/
    );
  });
});
