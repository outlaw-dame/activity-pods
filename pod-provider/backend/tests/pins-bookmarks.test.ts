/**
 * Pinned posts (the featured collection, Add and Remove) and bookmarks (a private collection), with a fake broker.
 */
jest.mock('@semapps/activitypub', () => ({
  ActivitiesHandlerMixin: {},
  ACTIVITY_TYPES: { CREATE: 'Create', ADD: 'Add', REMOVE: 'Remove', DELETE: 'Delete' },
  ACTOR_TYPES: { PERSON: 'Person', SERVICE: 'Service' }
}));
jest.mock('@semapps/ldp', () => ({ getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1] }));

const featured = require('../services/activitypub-featured.service.mts');
const bookmarks = require('../services/activitypub-bookmarks.service.mts');
const api = require('../services/pins-bookmarks-api.service.mts');
const { mediaTerms } = require('../utils/media-jsonld-terms.mts');

const ALICE = 'https://pod.example/alice';
const BOB = 'https://remote.example/users/bob';
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const FEATURED = `${ALICE}/featured`;

const post = (extra = {}) => ({
  id: `${ALICE}/data/notes/n1`,
  type: 'Note',
  attributedTo: ALICE,
  to: [PUBLIC],
  cc: [`${ALICE}/followers`],
  ...extra
});

interface ServiceSchema {
  settings?: unknown;
  methods: Record<string, (...args: never[]) => unknown>;
}

// A service's methods bound to a stand-in `this`.
interface ServiceInstance {
  settings: unknown;
  logger: { warn: jest.Mock };
  knownCollections: Set<unknown>;
  [method: string]: unknown;
}

interface FakeCtxOptions {
  exists?: boolean;
  pinned?: string[];
  params?: Record<string, unknown>;
  meta?: Record<string, unknown>;
  stored?: unknown;
}

const instance = (service: ServiceSchema) => {
  const self: ServiceInstance = {
    settings: service.settings,
    logger: { warn: jest.fn() },
    knownCollections: new Set()
  };
  for (const [name, fn] of Object.entries(service.methods)) self[name] = fn.bind(self);
  return self;
};

/** A fake broker: `exists` for collections, `pinned` (the featured items) answered from SPARQL. */
const fakeCtx = ({ exists = true, pinned = [], params = {}, meta = {}, stored = post() }: FakeCtxOptions = {}) => {
  // Each call's action and its Moleculer params.
  const calls: [action: string, params: any][] = [];
  const items = [...pinned];
  return {
    calls,
    items,
    params,
    meta,
    call: jest.fn(async (action: string, p: any) => {
      calls.push([action, p]);
      if (action === 'activitypub.collection.exist') return exists;
      if (action === 'ldp.resource.get') return stored;
      if (action === 'triplestore.query') {
        if (/^\s*ASK/.test(p.query)) return items.some(uri => p.query.includes(`<${uri}>`));
        return items.map(uri => ({ item: { value: uri } }));
      }
      if (action === 'activitypub.collection.add') items.push(p.itemUri);
      if (action === 'activitypub.collection.remove') items.splice(items.indexOf(p.itemUri), 1);
      if (action === 'activitypub.actor.get')
        return { id: ALICE, outbox: `${ALICE}/outbox`, followers: `${ALICE}/followers` };
      return undefined;
    })
  };
};

describe('featured collection (pinned posts)', () => {
  const svc = featured.ActivityPubFeaturedService;
  const onEmit = (key: string) => svc.activities[key].onEmit;
  const pinAdd = (object: unknown = post(), target = FEATURED) => ({ type: 'Add', actor: ALICE, object, target });

  test('is on every actor, readable by all, each pin read with the reader’s rights, and named as Mastodon names it', () => {
    const options = svc.settings.featuredCollectionOptions;
    expect(options.path).toBe('/featured');
    expect(options.attachPredicate).toBe('http://joinmastodon.org/ns#featured');
    expect(options.attachToTypes).toEqual(['Person', 'Service']);
    expect(options.dereferenceItems).toBe(true);
    expect(options.permissions).toEqual({ anon: { read: true } });
    expect(mediaTerms.jsonldContext.featured).toEqual({ '@id': 'toot:featured', '@type': '@id' });
    expect(svc.settings.maxPinnedPosts).toBe(5);
  });

  test('a pin adds the post: one write', async () => {
    const self = instance(svc);
    const ctx = fakeCtx();
    await onEmit('pinPost').call(self, ctx, pinAdd(), ALICE);
    const writes = ctx.calls.filter(c => c[0] === 'activitypub.collection.add');
    expect(writes).toEqual([['activitypub.collection.add', { collectionUri: FEATURED, itemUri: post().id }]]);
  });

  test('pinning a pinned post again writes nothing', async () => {
    const self = instance(svc);
    const ctx = fakeCtx({ pinned: [post().id] });
    await onEmit('pinPost').call(self, ctx, pinAdd(), ALICE);
    expect(ctx.calls.some(c => c[0] === 'activitypub.collection.add')).toBe(false);
  });

  test('a sixth pin is refused before anything is written or sent', async () => {
    const self = instance(svc);
    const ctx = fakeCtx({ pinned: [1, 2, 3, 4, 5].map(i => `${ALICE}/data/notes/p${i}`) });
    await expect(onEmit('pinPost').call(self, ctx, pinAdd(), ALICE)).rejects.toMatchObject({
      code: 422,
      type: 'PIN_LIMIT_REACHED'
    });
    expect(ctx.calls.some(c => c[0] === 'activitypub.collection.add')).toBe(false);
  });

  test.each([
    ['someone else’s post', post({ attributedTo: BOB }), 'PIN_NOT_OWN_POST'],
    ['a direct message', post({ to: [BOB], cc: [] }), 'PIN_DIRECT_MESSAGE'],
    ['a deleted post', post({ type: 'Tombstone' }), 'PIN_OBJECT'],
    ['a post that could not be read', `${ALICE}/data/notes/n1`, 'PIN_OBJECT']
  ])('refuses to pin %s', async (_label, object, type) => {
    const self = instance(svc);
    const ctx = fakeCtx();
    await expect(onEmit('pinPost').call(self, ctx, pinAdd(object), ALICE)).rejects.toMatchObject({ type });
    expect(ctx.calls.some(c => c[0] === 'activitypub.collection.add')).toBe(false);
  });

  test('a followers-only post can be pinned (Mastodon allows it)', async () => {
    const self = instance(svc);
    const ctx = fakeCtx();
    await onEmit('pinPost').call(self, ctx, pinAdd(post({ to: [`${ALICE}/followers`], cc: [] })), ALICE);
    expect(ctx.items).toEqual([post().id]);
  });

  test('refuses an Add to another actor’s featured collection', async () => {
    const self = instance(svc);
    const ctx = fakeCtx();
    await expect(
      onEmit('pinPost').call(self, ctx, pinAdd(post(), 'https://pod.example/mallory/featured'), ALICE)
    ).rejects.toMatchObject({ type: 'PIN_TARGET' });
  });

  test('an unpin removes only a pinned post, and a deleted post loses its pin', async () => {
    const self = instance(svc);
    const ctx = fakeCtx({ pinned: [post().id] });
    await onEmit('unpinPost').call(
      self,
      ctx,
      { type: 'Remove', object: `${ALICE}/data/notes/other`, target: FEATURED },
      ALICE
    );
    expect(ctx.calls.some(c => c[0] === 'activitypub.collection.remove')).toBe(false);
    await onEmit('unpinDeletedPost').call(self, ctx, { type: 'Delete', object: post().id }, ALICE);
    expect(ctx.items).toEqual([]);
    // A deleted post that was never pinned: one read, no write.
    const other = fakeCtx();
    await onEmit('unpinDeletedPost').call(self, other, { type: 'Delete', object: `${ALICE}/data/notes/x` }, ALICE);
    expect(other.calls.some(c => c[0] === 'activitypub.collection.remove')).toBe(false);
  });

  test('only Add and Remove that target a featured collection match, and an Add reads its post', async () => {
    const self = instance(svc);
    const fetcher = jest.fn(async () => post());
    const match = (key: string, activity: Record<string, unknown>) =>
      svc.activities[key].match.call(self, activity, fetcher);
    expect((await match('pinPost', { type: 'Add', object: 'x', target: `${ALICE}/collections/x` })).match).toBe(false);
    expect((await match('pinPost', { type: 'Create', object: post(), target: FEATURED })).match).toBe(false);
    const added = await match('pinPost', { type: 'Add', object: post().id, target: FEATURED });
    expect(added.match).toBe(true);
    expect(added.dereferencedActivity.object).toEqual(post());
    const removed = await match('unpinPost', { type: 'Remove', object: post().id, target: FEATURED });
    expect(removed.match).toBe(true);
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  test('pin() sends a transient Add to the followers, with a fresh id', async () => {
    const self = instance(svc);
    const ctx = fakeCtx({ params: { actorUri: ALICE, object: post().id } });
    await svc.actions.pin.handler.call(self, ctx);
    const [, sent] = ctx.calls.find(c => c[0] === 'activitypub.outbox.post')!;
    expect(sent).toMatchObject({
      collectionUri: `${ALICE}/outbox`,
      transient: true,
      type: 'Add',
      actor: ALICE,
      object: post().id,
      target: FEATURED,
      to: `${ALICE}/followers`
    });
    expect(sent.id.startsWith(`${ALICE}#add-featured-`)).toBe(true);
    // A public post: the pin is unlisted-public, so the bridge sees it and search does not.
    expect(sent.cc).toBe(PUBLIC);
  });

  test('a followers-only pin goes to the followers alone', async () => {
    const self = instance(svc);
    const stored = post({ to: [`${ALICE}/followers`], cc: [] });
    const ctx = fakeCtx({ stored, params: { actorUri: ALICE, object: post().id } });
    await svc.actions.pin.handler.call(self, ctx);
    const [, sent] = ctx.calls.find(c => c[0] === 'activitypub.outbox.post')!;
    expect(sent.to).toBe(`${ALICE}/followers`);
    expect(sent.cc).toBeUndefined();
  });

  test('pinning a pinned post or unpinning an unpinned one delivers nothing', async () => {
    const self = instance(svc);
    const pinned = fakeCtx({ pinned: [post().id], params: { actorUri: ALICE, object: post().id } });
    expect(await svc.actions.pin.handler.call(self, pinned)).toEqual({ pinned: [post().id] });
    expect(pinned.calls.some(c => c[0] === 'activitypub.outbox.post')).toBe(false);
    const unpinned = fakeCtx({ params: { actorUri: ALICE, object: post().id } });
    await svc.actions.unpin.handler.call(instance(svc), unpinned);
    expect(unpinned.calls.some(c => c[0] === 'activitypub.outbox.post')).toBe(false);
  });

  test('an actor made before pins gets the collection on its first pin', async () => {
    const self = instance(svc);
    const ctx = fakeCtx({ exists: false });
    await onEmit('pinPost').call(self, ctx, pinAdd(), ALICE);
    const made = ctx.calls.filter(c => c[0] === 'activitypub.collections-registry.createAndAttachCollection');
    expect(made).toHaveLength(1);
    expect(made[0]![1].objectUri).toBe(ALICE);
  });
});

describe('bookmarks', () => {
  const svc = bookmarks.ActivityPubBookmarksService;
  const AT_POST = 'at://did:plc:abcdefghijklmnop/app.bsky.feed.post/3kabc';
  const CID = 'bafyreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy';

  test('accepts ActivityPub and Bluesky post URIs, and nothing that could break a query', () => {
    expect(bookmarks.isBookmarkableUri(`${BOB}/statuses/1`)).toBe(true);
    expect(bookmarks.isBookmarkableUri(AT_POST)).toBe(true);
    expect(bookmarks.isBookmarkableUri('at://did:plc:abc/app.bsky.graph.follow/1')).toBe(false);
    expect(bookmarks.isBookmarkableUri('https://x.example/a> } ; DROP ALL ; <')).toBe(false);
    expect(bookmarks.isBookmarkableUri('javascript:alert(1)')).toBe(false);
    expect(bookmarks.isCid(CID)).toBe(true);
    expect(bookmarks.isCid('bad"cid')).toBe(false);
  });

  test('adding is one write that keeps the CID, and is skipped when already bookmarked', async () => {
    const self = instance(svc);
    const ctx = fakeCtx({ params: { actorUri: ALICE, uri: AT_POST, cid: CID } });
    await svc.actions.add.handler.call(self, ctx);
    const updates = ctx.calls.filter(c => c[0] === 'triplestore.update');
    expect(updates).toHaveLength(1);
    expect(updates[0]![1].dataset).toBe('alice');
    expect(updates[0]![1].query).toContain(`<${AT_POST}>`);
    expect(updates[0]![1].query).toContain(`"${CID}"`);
    expect(updates[0]![1].query).toContain('FILTER NOT EXISTS');
  });

  test('the first bookmark makes the private collection, once', async () => {
    const self = instance(svc);
    const ctx = fakeCtx({ exists: false, params: { actorUri: ALICE, uri: `${BOB}/statuses/1` } });
    await svc.actions.add.handler.call(self, ctx);
    await svc.actions.add.handler.call(self, { ...ctx, params: { actorUri: ALICE, uri: `${BOB}/statuses/2` } });
    const made = ctx.calls.filter(c => c[0] === 'activitypub.collections-registry.createAndAttachCollection');
    expect(made).toHaveLength(1);
    expect(made[0]![1].collection.permissions).toEqual({});
  });

  test('refuses a bad URI or CID before any write', async () => {
    const self = instance(svc);
    const bad = fakeCtx({ params: { actorUri: ALICE, uri: 'ftp://x' } });
    await expect(svc.actions.add.handler.call(self, bad)).rejects.toMatchObject({ code: 400 });
    const badCid = fakeCtx({ params: { actorUri: ALICE, uri: AT_POST, cid: 'nope' } });
    await expect(svc.actions.add.handler.call(self, badCid)).rejects.toMatchObject({ type: 'INVALID_CID' });
    expect([...bad.calls, ...badCid.calls].some(c => c[0] === 'triplestore.update')).toBe(false);
  });

  test('removing is one write, and none when nothing was ever bookmarked', async () => {
    const self = instance(svc);
    const ctx = fakeCtx({ params: { actorUri: ALICE, uri: AT_POST } });
    await svc.actions.remove.handler.call(self, ctx);
    expect(ctx.calls.filter(c => c[0] === 'triplestore.update')).toHaveLength(1);
    const none = fakeCtx({ exists: false, params: { actorUri: ALICE, uri: AT_POST } });
    await svc.actions.remove.handler.call(instance(svc), none);
    expect(none.calls.some(c => c[0] === 'triplestore.update')).toBe(false);
  });

  test('lists newest first with a cursor, and refuses a forged cursor', async () => {
    const self = instance(svc);
    const rows = [1, 2, 3].map(i => ({
      item: { value: `${BOB}/statuses/${i}` },
      createdAt: { value: `2026-12-18T10:0${i}:00.000Z` }
    }));
    const ctx = {
      params: { actorUri: ALICE, limit: 2 },
      call: jest.fn(async a => (a === 'triplestore.query' ? rows : true))
    };
    const page = await svc.actions.list.handler.call(self, ctx);
    expect(page.bookmarks).toHaveLength(2);
    expect(page.bookmarks[0]).toEqual({ uri: `${BOB}/statuses/1`, cid: null, createdAt: '2026-12-18T10:01:00.000Z' });
    expect(bookmarks.decodeCursor(page.cursor)).toEqual({
      createdAt: '2026-12-18T10:02:00.000Z',
      uri: `${BOB}/statuses/2`
    });
    const forged = Buffer.from(JSON.stringify({ c: '2026-12-18T10:00:00Z', u: 'https://x/a> } <' })).toString(
      'base64url'
    );
    await expect(
      svc.actions.list.handler.call(self, { ...ctx, params: { actorUri: ALICE, cursor: forged } })
    ).rejects.toMatchObject({ type: 'INVALID_CURSOR' });
  });

  test('the update queries name the post’s own entry', () => {
    const coll = `${ALICE}/bookmarks`;
    const entry = bookmarks.entryUri(coll, AT_POST);
    expect(entry).toMatch(new RegExp(`^${coll}#b-[0-9a-f]{32}$`));
    expect(bookmarks.removeUpdate(coll, AT_POST)).toContain(`<${entry}> ?p ?o`);
    expect(bookmarks.addUpdate(coll, AT_POST, null, '2026-12-18T10:00:00.000Z')).not.toContain('#cid');
  });
});

describe('pins and bookmarks routes', () => {
  const svc = api.PinsBookmarksApiService;
  const self = instance(svc);

  test('the app routes need a signed-in account', async () => {
    const ctx = { params: {}, meta: { webId: 'anon' }, call: jest.fn() };
    await expect(svc.actions.listPins.handler.call(self, ctx)).rejects.toMatchObject({ code: 401 });
    await expect(svc.actions.addBookmark.handler.call(self, { ...ctx, meta: {} })).rejects.toMatchObject({ code: 401 });
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('the app routes act for the signed-in account only', async () => {
    const ctx = {
      params: { object: post().id, actorUri: BOB },
      meta: { webId: ALICE },
      call: jest.fn(async () => ({}))
    };
    await svc.actions.pin.handler.call(self, ctx);
    expect(ctx.call).toHaveBeenCalledWith('activitypub.featured.pin', { actorUri: ALICE, object: post().id });
  });

  test('the sidecar routes take only accounts of this provider', async () => {
    const call = jest.fn(async action => (action === 'auth.account.findDatasetByWebId' ? undefined : {}));
    const ctx = {
      params: { canonicalAccountId: BOB, uri: `${BOB}/statuses/1` },
      meta: {} as { $statusCode?: number },
      call
    };
    const result = await svc.actions.internalAdd.handler.call(self, ctx);
    expect(result.error).toBe('InvalidRequest');
    expect(ctx.meta.$statusCode).toBe(400);
    expect(call).not.toHaveBeenCalledWith('activitypub.bookmarks.add', expect.anything());
  });

  test('a bad bookmark from the sidecar comes back as a 400 it can pass on', async () => {
    const call = jest.fn(async action => {
      if (action === 'auth.account.findDatasetByWebId') return 'alice';
      throw Object.assign(new Error('Not a post that can be bookmarked'), { code: 400 });
    });
    const ctx = { params: { canonicalAccountId: ALICE, uri: 'nope' }, meta: {} as { $statusCode?: number }, call };
    expect(await svc.actions.internalAdd.handler.call(self, ctx)).toEqual({
      error: 'InvalidRequest',
      message: 'Not a post that can be bookmarked'
    });
    expect(ctx.meta.$statusCode).toBe(400);
  });

  test('the internal bearer token is compared safely', () => {
    expect(api.parseBearerToken('Bearer abc')).toBe('abc');
    expect(api.safeTokenEquals('abc', 'abc')).toBe(true);
    expect(api.safeTokenEquals('abc', 'abd')).toBe(false);
    expect(api.safeTokenEquals('', '')).toBe(false);
  });
});
