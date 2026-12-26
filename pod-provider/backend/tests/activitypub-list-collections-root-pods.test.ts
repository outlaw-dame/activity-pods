/**
 * Muted and blocked lists of Pods at this provider's root: http://localhost:3000/alice/muted.
 */
jest.mock('@semapps/activitypub', () => ({
  ActivitiesHandlerMixin: {},
  ACTIVITY_TYPES: { BLOCK: 'Block', UNDO: 'Undo', FOLLOW: 'Follow', ACCEPT: 'Accept' },
  ACTOR_TYPES: { PERSON: 'Person' },
  matchActivity: async (pattern: { type: string }, activity: { type: string }) => ({
    match: pattern.type === activity.type,
    dereferencedActivity: activity
  })
}));

const { ActivityPubMutedCollectionService } = require('../services/activitypub-muted-collection.service.mts');
const { ActivityPubBlockedCollectionService } = require('../services/activitypub-blocked-collection.service.mts');
const { MutedCollectionSharingApiService } = require('../services/muted-collection-sharing-api.service.mts');
const { BlockedCollectionSharingApiService } = require('../services/blocked-collection-sharing-api.service.mts');
const { InternalFollowersSyncApiService } = require('../services/internal-followers-sync-api.service.mts');
const { actorListCollectionOwner, isActorOwnCollection } = require('../utils/actor-list-collection-uri.mts');

const BASE = 'http://localhost:3000/';
const ALICE = 'http://localhost:3000/alice';
const BOB = 'https://remote.example/users/bob';
const FOLLOWERS = 'https://www.w3.org/ns/activitystreams#followers';

// Moleculer params, options and service methods are free-form in these stubs.
interface RecordedCall {
  action: string;
  params: any;
  options: any;
}

interface StoreState {
  triples: Map<string, string>;
  anonRead: boolean;
  calls: RecordedCall[];
}

interface StoredTriple {
  predicate: { value: string };
  object: { value: string };
}

interface SetupOptions {
  isPublic?: boolean;
  link?: string;
  failOn?: string | null;
}

describe.each(['muted', 'blocked'])('actorListCollectionOwner for %s', list => {
  test.each([
    [`${ALICE}/${list}`, BASE, ALICE],
    [`${ALICE}/${list}`, 'http://localhost:3000', ALICE],
    [`http://localhost:3000/users/alice/${list}`, BASE, 'http://localhost:3000/users/alice'],
    [`https://pod.example/pods/alice/${list}`, 'https://pod.example/pods/', 'https://pod.example/pods/alice']
  ])('%s under %s', (uri, base, owner) => {
    expect(actorListCollectionOwner(uri, list, base)).toBe(owner);
  });

  test.each([
    // Elsewhere, "/users/muted" is an account called "muted"
    `https://remote.example/users/${list}`,
    `https://remote.example/alice/${list}`,
    `https://localhost:3000/alice/${list}`,
    `http://localhost:3001/alice/${list}`,
    `http://localhost:3000.evil.example/alice/${list}`,
    `http://localhost:3000@evil.example/alice/${list}`,
    `http://user@localhost:3000/alice/${list}`,
    `http://localhost:3000/users/${list}`,
    `http://localhost:3000/${list}`,
    `http://localhost:3000//${list}`,
    `${ALICE}/data/${list}`,
    `${ALICE}/data/../${list}`,
    `${ALICE}%2Fdata/${list}`,
    `${ALICE}/${list}/`,
    `${ALICE}/${list}/followers`,
    `${ALICE}/${list}?page=1`,
    `${ALICE}/${list}#x`,
    `http://localhost:3000/users/alice/${list}?page=1`,
    `${ALICE}/${list}\n`,
    '',
    null,
    { id: `${ALICE}/${list}` }
  ])('refuses %p', uri => {
    expect(actorListCollectionOwner(uri, list, BASE)).toBeNull();
  });

  test('without a base URL only the /users/ form is known', () => {
    expect(actorListCollectionOwner(`${ALICE}/${list}`, list, '')).toBeNull();
    expect(actorListCollectionOwner(`${BOB}/${list}`, list, '')).toBe(BOB);
  });
});

describe.each([
  ['muted', 'Muted', ActivityPubMutedCollectionService, MutedCollectionSharingApiService],
  ['blocked', 'Blocked', ActivityPubBlockedCollectionService, BlockedCollectionSharingApiService]
])('%s list of a root-level Pod', (list, Name, definition, apiDefinition) => {
  const collectionUri = `${ALICE}/${list}`;
  const flagPredicate = `http://activitypods.org/ns/core#public${Name}Collection`;

  /** The service over a small store: the list's triples and its anonymous read right. */
  function setup({ isPublic = false, link = collectionUri, failOn = null }: SetupOptions = {}) {
    const state: StoreState = { triples: new Map(), anonRead: false, calls: [] };
    if (isPublic) {
      state.triples.set(flagPredicate, 'true');
      state.triples.set(FOLLOWERS, `${collectionUri}/followers`);
      state.anonRead = true;
    }
    const processors = ['follow', 'undoFollow'].map(key => ({
      actionName: 'activitypub.follow.processActivity',
      key,
      matcher: jest.fn(async (activity: unknown) => ({ match: true, dereferencedActivity: activity }))
    }));
    const service: Record<string, any> = {
      settings: { ...definition.settings, baseUrl: BASE },
      logger: { info: jest.fn(), warn: jest.fn() },
      broker: { getLocalService: () => ({ processors }) },
      ...definition.methods
    };
    const ctx = {
      params: {},
      meta: { webId: ALICE },
      async call(action: string, params: any, options: any): Promise<unknown> {
        state.calls.push({ action, params, options });
        if (failOn === action) throw new Error('store unavailable');
        switch (action) {
          case 'auth.account.findByWebId':
            return params.webId === ALICE ? { webId: ALICE, username: 'alice' } : null;
          case 'activitypub.actor.get':
            return { id: ALICE, outbox: `${ALICE}/outbox`, [list]: link };
          case 'triplestore.query': {
            expect(params.dataset).toBe('alice');
            const row: Record<string, { value?: string }> = {};
            if (state.triples.has(flagPredicate)) row.public = { value: state.triples.get(flagPredicate) };
            if (state.triples.has(FOLLOWERS)) row.followersCollectionUri = { value: state.triples.get(FOLLOWERS) };
            return [row];
          }
          case 'ldp.resource.patch':
            // Without these the write has no Pod dataset, or runs as nobody
            expect(options.meta.dataset).toBe('alice');
            expect(params.webId).toBe(ALICE);
            if (params.resourceUri !== collectionUri) return undefined;
            for (const t of (params.triplesToRemove || []) as StoredTriple[]) state.triples.delete(t.predicate.value);
            for (const t of (params.triplesToAdd || []) as StoredTriple[])
              state.triples.set(t.predicate.value, t.object.value);
            return undefined;
          case 'webacl.resource.addRights':
          case 'webacl.resource.removeRights':
            expect(params.resourceUri).toBe(collectionUri);
            state.anonRead = action === 'webacl.resource.addRights';
            return undefined;
          case `activitypub.${list}.get${Name}CollectionSharingState`:
            return definition.actions[`get${Name}CollectionSharingState`].handler.call(service, { ...ctx, params });
          case `activitypub.${list}.set${Name}CollectionPublic`:
            return definition.actions[`set${Name}CollectionPublic`].handler.call(service, { ...ctx, params });
          default:
            return undefined;
        }
      }
    };
    const request = (action: string, params?: { public: boolean }) =>
      apiDefinition.actions[action].handler.call({ ...apiDefinition.methods }, Object.assign(ctx, { params }));
    return { service, ctx, state, processors, request };
  }

  const follow = (object: string) => ({ id: 'https://remote.example/follows/1', type: 'Follow', actor: BOB, object });
  const receive = (key: string, { service, ctx }: ReturnType<typeof setup>, activity: unknown) =>
    definition.activities[key].onReceive.call(service, ctx, activity, ALICE);

  test('GET visibility answers private by default, and reading grants nothing', async () => {
    const { request, state } = setup();
    expect(await request('getVisibility')).toEqual({ public: false, collectionUri, followersCollectionUri: null });
    expect(state.anonRead).toBe(false);
    expect(state.calls.map(c => c.action)).not.toContain('webacl.resource.addRights');
  });

  test('PUT visibility shares the list, then makes it private again', async () => {
    const { request, state } = setup();
    expect(await request('setVisibility', { public: true })).toEqual({
      public: true,
      collectionUri,
      followersCollectionUri: `${collectionUri}/followers`
    });
    expect(state.anonRead).toBe(true);

    const closed = { public: false, collectionUri, followersCollectionUri: null };
    expect(await request('setVisibility', { public: false })).toEqual(closed);
    expect(state.anonRead).toBe(false);
    expect(await request('getVisibility')).toEqual(closed);
  });

  test('creating the collections of a private list leaves it private', async () => {
    const { service, ctx, state } = setup();
    await service.ensureCollectionsForActor(ctx, ALICE);
    expect(state.anonRead).toBe(false);
    expect(state.triples.has(flagPredicate)).toBe(false);
  });

  test('a Follow of the private list is ignored, not accepted', async () => {
    const env = setup();
    const activity = follow(collectionUri);
    expect((await definition.activities[`follow${Name}Collection`].match.call(env.service, activity)).match).toBe(true);
    await receive(`follow${Name}Collection`, env, activity);
    const actions = env.state.calls.map(c => c.action);
    expect(actions).not.toContain('activitypub.collection.add');
    expect(actions).not.toContain('activitypub.outbox.post');
  });

  test('a Follow of the shared list is recorded and accepted', async () => {
    const env = setup({ isPublic: true });
    await receive(`follow${Name}Collection`, env, follow(collectionUri));
    expect(env.state.calls).toContainEqual(
      expect.objectContaining({
        action: 'activitypub.collection.add',
        params: { collectionUri: `${collectionUri}/followers`, item: BOB }
      })
    );
    expect(env.state.calls).toContainEqual(
      expect.objectContaining({
        action: 'activitypub.outbox.post',
        params: expect.objectContaining({ actor: ALICE, type: 'Accept', to: BOB })
      })
    );
  });

  test('an Undo of that Follow removes the follower', async () => {
    const env = setup({ isPublic: true });
    const undo = { type: 'Undo', actor: BOB, object: follow(collectionUri) };
    expect((await definition.activities[`undoFollow${Name}Collection`].match.call(env.service, undo)).match).toBe(true);
    await receive(`undoFollow${Name}Collection`, env, undo);
    expect(env.state.calls).toContainEqual(
      expect.objectContaining({
        action: 'activitypub.collection.remove',
        params: { collectionUri: `${collectionUri}/followers`, item: BOB }
      })
    );
  });

  test('ordinary follow handling skips the list, but not accounts, here or elsewhere', async () => {
    const { service, processors } = setup();
    service.patchDefaultFollowProcessors();
    const [followProcessor, undoProcessor] = processors;
    const matches = async (object: string) => [
      (await followProcessor!.matcher(follow(object))).match,
      (await undoProcessor!.matcher({ type: 'Undo', actor: BOB, object: follow(object) })).match
    ];
    expect(await matches(collectionUri)).toEqual([false, false]);
    expect(await matches(ALICE)).toEqual([true, true]);
    expect(await matches(`https://remote.example/users/${list}`)).toEqual([true, true]);
  });

  test('unsharing takes public read away first, so a later failure leaves the list closed', async () => {
    const { request, service, ctx, state } = setup({ isPublic: true, failOn: 'ldp.resource.patch' });
    service.ensureCollectionsForActor = async () => {};
    ctx.params = { public: false };
    await expect(request('setVisibility', { public: false })).rejects.toThrow('store unavailable');
    expect(state.anonRead).toBe(false);
  });

  test.each([
    `http://localhost:3000/bob/${list}`,
    `https://remote.example/users/bob/${list}`,
    `${ALICE}/../bob/${list}`
  ])("a profile link to someone else's list (%s) is not followed", async link => {
    const { request, state } = setup({ link });
    expect((await request('getVisibility')).collectionUri).toBe(collectionUri);
    expect((await request('setVisibility', { public: true })).collectionUri).toBe(collectionUri);
    expect(JSON.stringify(state.calls.map(c => c.params))).not.toContain('bob');

    const actor = { id: ALICE, [list]: link };
    expect(InternalFollowersSyncApiService.methods[`resolve${Name}CollectionUriFromActor`](actor)).toBeNull();
  });

  test("a list address with no account behind it, or someone else's, is refused", async () => {
    const { service, ctx } = setup();
    const read = (uri: string) => service[`get${Name}CollectionSharingStateByCollectionUri`](ctx, uri);
    await expect(read(`http://localhost:3000/nobody/${list}`)).rejects.toThrow('Unable to resolve dataset');
    await expect(read(`https://remote.example/alice/${list}`)).rejects.toThrow('Unable to resolve dataset owner');
    await expect(read(`${ALICE}/data/${list}`)).rejects.toThrow('Unable to resolve dataset owner');
  });
});

describe('links from an actor profile', () => {
  test.each([
    [`${ALICE}/blocks`, true],
    ['http://localhost:3000/alice2/blocks', false],
    [`${ALICE}/../bob/blocks`, false],
    [ALICE, false],
    [undefined, false]
  ])('%s is the own collection of alice: %s', (uri, own) => {
    expect(isActorOwnCollection(uri, ALICE)).toBe(own);
  });

  test("blocks are never recorded in another Pod's collections, and a missing link is not confused", async () => {
    const service: Record<string, any> = {
      ...ActivityPubBlockedCollectionService.methods,
      settings: { ...ActivityPubBlockedCollectionService.settings, baseUrl: BASE },
      ensureCollectionMetadata: jest.fn(),
      getBlockedCollectionSharingStateByCollectionUri: jest.fn(async () => ({ public: false }))
    };
    const ctx = {
      call: jest.fn(async (...[action]: [action: string, params?: any]) => {
        if (action === 'auth.account.findByWebId') return { username: 'alice' };
        if (action === 'activitypub.actor.get') {
          return { id: ALICE, blocked: 'http://localhost:3000/bob/blocked', blocks: `${ALICE}/blocks` };
        }
        return undefined;
      })
    };
    await service.mutateBlockCollections(ctx, ALICE, `${ALICE}/data/1`, 'add');
    const adds = ctx.call.mock.calls.filter(([action]) => action === 'activitypub.collection.add');
    expect(adds.map(([, params]) => params.collectionUri)).toEqual([`${ALICE}/blocks`]);

    await service.ensureCollectionsForActor(ctx, ALICE);
    expect(service.ensureCollectionMetadata.mock.calls.map((args: unknown[]) => args[1])).toEqual([
      `${ALICE}/blocked`,
      `${ALICE}/blocks`
    ]);
  });
});
