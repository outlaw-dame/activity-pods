jest.mock('@semapps/activitypub', () => ({
  ActivitiesHandlerMixin: {},
  ACTIVITY_TYPES: {
    BLOCK: 'Block',
    UNDO: 'Undo',
    FOLLOW: 'Follow',
    ACCEPT: 'Accept',
    REJECT: 'Reject'
  }
}));
jest.mock('@semapps/ldp', () => ({
  getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1],
  getWebIdFromUri: (uri: string) => {
    const url = new URL(uri);
    return `${url.origin}/${url.pathname.split('/')[1]}`;
  }
}));

const {
  ActivityPubBlockEnforcementService: serviceDefinition
} = require('../services/activitypub-block-enforcement.service.mts');
const { INVALIDATE_EVENT, canonicalDid, normalizeBlockSubject } = require('../lib/block-enforcement.mts');
const { createFakePodCall, createFakePodState } = require('./fixtures/block-enforcement-fake-pod');

const ALICE = 'https://pod.example/alice';
const BOB = 'https://pod.example/bob';
const MALLORY = 'https://evil.example/users/mallory';
const CAROL = 'https://good.example/users/carol';
const OUTBOX = `${ALICE}/outbox`;
const FOLLOWERS = `${ALICE}/followers`;
const FOLLOWING = `${ALICE}/following`;

function createService(overrides: Record<string, unknown> = {}) {
  const service = {
    name: serviceDefinition.name,
    settings: { ...serviceDefinition.settings, cacheTtlMs: 60000, baseUrl: 'https://pod.example' },
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() },
    broker: { call: jest.fn(), broadcast: jest.fn() },
    ...serviceDefinition.methods
  };
  serviceDefinition.created.call(service);
  Object.assign(service, overrides);
  return service;
}

/**
 * A ctx over a tiny model of Alice's Pod: blocked (actors in her blocked collection, as stored; blockIds maps
 * actor -> Block id), followers / following (Sets), pendingFollowId (a Follow not undone, or null).
 */
interface PodState {
  blocked?: string[];
  bobBlocked?: string[];
  blockIds?: Record<string, string>;
  pendingFollowId?: string | null;
  backfillDone?: boolean;
  followers?: string[];
  following?: string[];
  objects?: Record<string, unknown>;
}

// Action params are Moleculer params (often JSON-LD activities), so they stay untyped here.
type PodCall = jest.Mock<Promise<unknown>, [action: string, params?: any]>;

interface PodCtx {
  meta: { webId: string; dataset: string };
  params?: Record<string, unknown>;
  broadcast: jest.Mock<Promise<undefined>, []>;
  call: PodCall;
}

function createPod(state: PodState = {}) {
  const fake = createFakePodState({
    blockedBy: { [ALICE]: [...(state.blocked || [])], [BOB]: [...(state.bobBlocked || [])] },
    blockIds: state.blockIds || {},
    pendingFollows: state.pendingFollowId ? { [MALLORY]: state.pendingFollowId } : {},
    backfillDone: state.backfillDone || false
  });
  const podCall = createFakePodCall(fake);
  const pod = {
    fake,
    get blocked() {
      return {
        has: (actor: string) => fake.blockedBy[ALICE].includes(actor),
        add: (actor: string) => fake.blockedBy[ALICE].push(actor),
        delete: (actor: string) => {
          fake.blockedBy[ALICE] = fake.blockedBy[ALICE].filter((item: string) => item !== actor);
        }
      };
    },
    followers: new Set(state.followers || []),
    following: new Set(state.following || []),
    objects: state.objects || {}
  };
  const ctx: PodCtx = {
    meta: { webId: ALICE, dataset: 'alice' },
    broadcast: jest.fn(async () => undefined),
    call: jest.fn(async (action, params) => {
      if (action === 'blocked-list-members.among') return { lists: 0, blocked: [], settled: true };
      if (action.startsWith('triplestore.') || action.startsWith('auth.account.')) return podCall(action, params);
      if (action === 'activitypub.actor.get') {
        return { id: ALICE, outbox: OUTBOX, followers: FOLLOWERS, following: FOLLOWING };
      }
      if (action === 'activitypub.collection.includes') {
        if (params.collectionUri === FOLLOWERS) return pod.followers.has(params.itemUri);
        if (params.collectionUri === FOLLOWING) return pod.following.has(params.itemUri);
        return false;
      }
      if (action === 'activitypub.follow.removeFollower') {
        if (params.following === ALICE) pod.followers.delete(params.follower);
        return undefined;
      }
      if (action === 'activitypub.follow.addFollower') {
        throw new Error('nothing may re-add a follower');
      }
      if (action === 'activitypub.outbox.post') {
        if (params.type === 'Block') pod.blocked.add(params.object);
        if (params.type === 'Undo' && params.object.type === 'Follow') {
          pod.following.delete(params.object.object);
          delete fake.pendingFollows[params.object.object];
        }
        if (params.type === 'Undo' && params.object.type === 'Block') pod.blocked.delete(params.object.object);
        return { id: `${ALICE}/activity-${ctx.call.mock.calls.length}`, ...params };
      }
      if (action === 'ldp.remote.get' || action === 'ldp.resource.get') {
        if (pod.objects[params.resourceUri]) return pod.objects[params.resourceUri];
        throw new Error(`not found ${params.resourceUri}`);
      }
      throw new Error(`unexpected call ${action}`);
    })
  };
  return { pod, ctx };
}

function outboxPosts(ctx: PodCtx) {
  return ctx.call.mock.calls.filter(([action]) => action === 'activitypub.outbox.post').map(([, params]) => params);
}

const blockActivity = { id: `${ALICE}/block-1`, type: 'Block', actor: ALICE, object: MALLORY };

describe('activitypub.block-enforcement service', () => {
  const env = process.env.POD_BLOCK_ENFORCEMENT;
  afterEach(() => {
    if (env === undefined) delete process.env.POD_BLOCK_ENFORCEMENT;
    else process.env.POD_BLOCK_ENFORCEMENT = env;
  });

  describe('when the owner blocks an actor', () => {
    test('the blocked actor is removed from followers and the owner unfollows them with an Undo(Follow)', async () => {
      const service = createService();
      const { pod, ctx } = createPod({
        followers: [MALLORY],
        following: [MALLORY],
        pendingFollowId: `${ALICE}/follow-7`
      });

      await serviceDefinition.activities.enforceBlock.onEmit.call(service, ctx, blockActivity, ALICE);

      expect(ctx.call).toHaveBeenCalledWith('activitypub.follow.removeFollower', {
        follower: MALLORY,
        following: ALICE
      });
      expect(pod.followers.has(MALLORY)).toBe(false);
      expect(outboxPosts(ctx)).toEqual([
        {
          collectionUri: OUTBOX,
          '@context': 'https://www.w3.org/ns/activitystreams',
          actor: ALICE,
          type: 'Undo',
          object: { id: `${ALICE}/follow-7`, type: 'Follow', actor: ALICE, object: MALLORY },
          to: MALLORY
        }
      ]);
      expect(pod.following.has(MALLORY)).toBe(false);
      expect(ctx.broadcast).toHaveBeenCalledWith(INVALIDATE_EVENT, { ownerUri: ALICE });
    });

    test('a Follow still pending (not in following yet) is undone too', async () => {
      const service = createService();
      const { ctx } = createPod({ pendingFollowId: `${ALICE}/follow-8` });

      await serviceDefinition.activities.enforceBlock.onEmit.call(service, ctx, blockActivity, ALICE);

      expect(ctx.call).not.toHaveBeenCalledWith('activitypub.follow.removeFollower', expect.anything());
      expect(outboxPosts(ctx)).toHaveLength(1);
      expect(outboxPosts(ctx)[0].object).toEqual({
        id: `${ALICE}/follow-8`,
        type: 'Follow',
        actor: ALICE,
        object: MALLORY
      });
    });

    test('the Undo(Follow) is not awaited inside the processOutbox job (no nested-job deadlock)', async () => {
      const service = createService();
      const { ctx } = createPod({ following: [MALLORY] });
      const original = ctx.call.getMockImplementation();
      ctx.call.mockImplementation(async (action, params) => {
        // The nested outbox.post would wait for a processOutbox slot that this job holds.
        if (action === 'activitypub.outbox.post') return new Promise(() => {});
        return original!(action, params);
      });

      await expect(
        serviceDefinition.activities.enforceBlock.onEmit.call(service, ctx, blockActivity, ALICE)
      ).resolves.toBeUndefined();
      expect(outboxPosts(ctx)).toHaveLength(1);
    });

    test('a failed Undo(Follow) is logged, not thrown', async () => {
      const service = createService();
      const { ctx } = createPod({ following: [MALLORY] });
      const original = ctx.call.getMockImplementation();
      ctx.call.mockImplementation(async (action, params) => {
        if (action === 'activitypub.outbox.post') throw new Error('outbox down');
        return original!(action, params);
      });

      await serviceDefinition.activities.enforceBlock.onEmit.call(service, ctx, blockActivity, ALICE);
      await new Promise(resolve => setImmediate(resolve));
      expect(service.logger.warn).toHaveBeenCalledWith(
        '[block-enforcement] could not undo the follow of a blocked actor',
        expect.objectContaining({ error: 'outbox down' })
      );
    });

    test('nothing is sent when there is no follow either way', async () => {
      const service = createService();
      const { ctx } = createPod();

      await serviceDefinition.activities.enforceBlock.onEmit.call(service, ctx, blockActivity, ALICE);

      expect(ctx.call).not.toHaveBeenCalledWith('activitypub.follow.removeFollower', expect.anything());
      expect(outboxPosts(ctx)).toEqual([]);
    });

    test('a failure is logged and never thrown (the outbox would otherwise delete the Block)', async () => {
      const service = createService();
      const { ctx } = createPod({ followers: [MALLORY] });
      ctx.call.mockImplementationOnce(async () => {
        throw new Error('actor lookup down');
      });

      await expect(
        serviceDefinition.activities.enforceBlock.onEmit.call(service, ctx, blockActivity, ALICE)
      ).resolves.toBeUndefined();
      expect(service.logger.warn).toHaveBeenCalled();
    });

    test('Undo(Block) re-adds nothing: no follow, no follower, only the cached answer is dropped', async () => {
      const service = createService();
      const { ctx } = createPod();
      const undo = { type: 'Undo', actor: ALICE, object: blockActivity.id };

      const fetcher = jest.fn(async () => blockActivity);
      const { match } = await serviceDefinition.activities.invalidateOnUndoBlock.match.call(service, undo, fetcher);
      expect(match).toBe(true);
      await serviceDefinition.activities.invalidateOnUndoBlock.onEmit.call(service, ctx, undo, ALICE);

      expect(outboxPosts(ctx)).toEqual([]);
      expect(ctx.call).not.toHaveBeenCalledWith('activitypub.follow.addFollower', expect.anything());
      expect(ctx.broadcast).toHaveBeenCalledWith(INVALIDATE_EVENT, { ownerUri: ALICE });
    });

    test('only an Undo of a Block drops the cached answers', async () => {
      const service = createService();
      const match = (activity: Record<string, unknown>, fetcher?: () => Promise<unknown>) =>
        serviceDefinition.activities.invalidateOnUndoBlock.match.call(service, activity, fetcher);

      // An Undo(Like) given by id resolves to a Like: no match.
      await expect(
        match({ type: 'Undo', actor: ALICE, object: `${ALICE}/like-1` }, async () => ({ type: 'Like' }))
      ).resolves.toMatchObject({ match: false });
      await expect(
        match({ type: 'Undo', actor: ALICE, object: { type: 'Follow', object: MALLORY } })
      ).resolves.toMatchObject({ match: false });
      await expect(
        match({ type: 'Undo', actor: ALICE, object: { type: 'Block', object: MALLORY } })
      ).resolves.toMatchObject({ match: true });
      // Unresolvable: invalidate anyway (cheap, and never keeps a stale "blocked").
      await expect(
        match({ type: 'Undo', actor: ALICE, object: `${ALICE}/gone` }, async () => false)
      ).resolves.toMatchObject({ match: true });
      await expect(match({ type: 'Like', actor: ALICE, object: `${ALICE}/x` })).resolves.toMatchObject({
        match: false
      });
    });

    test('the off switch leaves follows alone, and has the next startup apply the block', async () => {
      process.env.POD_BLOCK_ENFORCEMENT = 'false';
      const service = createService();
      const { pod, ctx } = createPod({ followers: [MALLORY], following: [MALLORY], backfillDone: true });

      await serviceDefinition.activities.enforceBlock.onEmit.call(service, ctx, blockActivity, ALICE);

      expect(ctx.call).not.toHaveBeenCalledWith('activitypub.follow.removeFollower', expect.anything());
      expect(outboxPosts(ctx)).toEqual([]);
      expect(pod.fake.backfillDone).toBe(false);
    });
  });

  describe('backfill: blocks made before enforcement ran', () => {
    function brokerFor(ctx: PodCtx) {
      return { call: ctx.call, broadcast: ctx.broadcast };
    }

    test('severs the follows of every blocked actor once, then sets the marker', async () => {
      const service = createService();
      const { pod, ctx } = createPod({ blocked: [MALLORY, CAROL], followers: [MALLORY], following: [CAROL] });

      await expect(service.runFollowBackfill(brokerFor(ctx))).resolves.toEqual({
        owners: 2,
        severed: 2,
        failures: 0
      });
      expect(pod.followers.has(MALLORY)).toBe(false);
      expect(outboxPosts(ctx)).toEqual([
        expect.objectContaining({ type: 'Undo', object: expect.objectContaining({ type: 'Follow', object: CAROL }) })
      ]);
      expect(pod.fake.backfillDone).toBe(true);

      // Rerun: the marker stops it; forced, it finds nothing left to do.
      await expect(service.runFollowBackfill(brokerFor(ctx))).resolves.toEqual({ skipped: 'done' });
      await expect(service.runFollowBackfill(brokerFor(ctx), { force: true })).resolves.toMatchObject({
        severed: 0,
        failures: 0
      });
      expect(outboxPosts(ctx)).toHaveLength(1);
    });

    test('pages through the blocked collection', async () => {
      const many = Array.from(
        { length: 450 },
        (_, index) => `https://evil.example/users/u${String(index).padStart(3, '0')}`
      );
      const service = createService();
      const { pod, ctx } = createPod({ blocked: many, followers: [many[449]!] });

      await service.runFollowBackfill(brokerFor(ctx));
      expect(pod.followers.size).toBe(0);
      const pages = pod.fake.queries.filter((query: string) => /OFFSET/u.test(query) && query.includes(ALICE));
      expect(pages).toHaveLength(3);
    });

    test('a failure leaves the marker unset so the next startup tries again', async () => {
      const service = createService();
      const { pod, ctx } = createPod({ blocked: [MALLORY], followers: [MALLORY] });
      const original = ctx.call.getMockImplementation();
      ctx.call.mockImplementation(async (action, params) => {
        if (action === 'activitypub.follow.removeFollower') throw new Error('follow service down');
        return original!(action, params);
      });

      await expect(service.runFollowBackfill(brokerFor(ctx))).resolves.toMatchObject({ failures: 1 });
      expect(pod.fake.backfillDone).toBe(false);
    });

    test('starts after the services it needs, off the startup path', async () => {
      const { pod, ctx } = createPod({ blocked: [MALLORY], followers: [MALLORY] });
      const service = createService({
        broker: { ...brokerFor(ctx), waitForServices: jest.fn(async () => undefined) }
      });
      expect(serviceDefinition.started.call(service)).toBeUndefined();
      await service.followBackfill;
      expect(service.broker.waitForServices).toHaveBeenCalledWith(
        ['auth.account', 'activitypub.collection', 'ldp.resource'],
        expect.any(Number)
      );
      expect(pod.followers.has(MALLORY)).toBe(false);
    });

    test('does nothing when switched off', async () => {
      process.env.POD_BLOCK_ENFORCEMENT = 'false';
      const service = createService();
      const { ctx } = createPod({ blocked: [MALLORY], followers: [MALLORY] });
      await expect(service.runFollowBackfill(brokerFor(ctx))).resolves.toEqual({ skipped: 'disabled' });
      expect(ctx.call).not.toHaveBeenCalled();
    });
  });

  describe('the check and its cache', () => {
    test('one query per owner, then the cached set answers every actor', async () => {
      const service = createService();
      const { pod, ctx } = createPod({ blocked: [MALLORY] });

      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).resolves.toBe(true);
      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).resolves.toBe(true);
      await expect(service.isBlockedBy(ctx, ALICE, CAROL)).resolves.toBe(false);
      expect(pod.fake.summaryQueries).toBe(1);
      const [, params] = ctx.call.mock.calls.find(([action]) => action === 'triplestore.query')!;
      expect(params).toMatchObject({ dataset: 'alice', webId: 'system' });
      expect(params.query).toContain(`<${ALICE}> <https://purl.archive.org/socialweb/blocked#blocked> ?blocked`);
    });

    test('an owner who blocks nobody costs one query per TTL (negative cache)', async () => {
      const service = createService();
      const { pod, ctx } = createPod();
      for (let i = 0; i < 5; i += 1) {
        // eslint-disable-next-line no-await-in-loop
        await expect(service.isBlockedBy(ctx, ALICE, `https://x.example/users/${i}`)).resolves.toBe(false);
      }
      expect(pod.fake.summaryQueries).toBe(1);
    });

    test('a URI that is no account here (a path that is no Pod) is never blocked and costs no query', async () => {
      const service = createService();
      const { pod, ctx } = createPod({ blocked: [MALLORY] });
      const notAPod = 'https://pod.example/.well-known';
      await expect(service.isBlockedBy(ctx, notAPod, MALLORY)).resolves.toBe(false);
      await expect(service.isBlockedBy(ctx, notAPod, MALLORY)).resolves.toBe(false);
      expect(pod.fake.summaryQueries).toBe(0);
      expect(pod.fake.accountLookups).toBe(1);
    });

    test('URIs are compared as stored and normalised', async () => {
      const service = createService();
      const { ctx } = createPod({ blocked: ['https://EVIL.example:443/users/mallory'] });
      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).resolves.toBe(true);
      await expect(service.isBlockedBy(ctx, ALICE, 'https://evil.example/users/mallory2')).resolves.toBe(false);
    });

    test('a path keeps its case: /users/Mallory and /users/mallory are two actors (cached set and batches)', async () => {
      const capital = 'https://evil.example/users/Mallory';
      for (const summaryMaxActors of [100, 0]) {
        const service = createService();
        service.settings = { ...service.settings, summaryMaxActors };
        const { ctx } = createPod({ blocked: [capital] });
        // eslint-disable-next-line no-await-in-loop
        await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).resolves.toBe(false);
        // eslint-disable-next-line no-await-in-loop
        await expect(service.isBlockedBy(ctx, ALICE, 'HTTPS://EVIL.EXAMPLE/users/Mallory')).resolves.toBe(true);
        // eslint-disable-next-line no-await-in-loop
        await expect(service.blockedAmong(ctx, ALICE, [MALLORY, capital], { fresh: true })).resolves.toEqual(
          new Set([capital])
        );
      }
    });

    test('an owner with too many blocks to keep is asked per batch, with per-actor answers cached', async () => {
      const service = createService();
      service.settings = { ...service.settings, summaryMaxActors: 2 };
      const { pod, ctx } = createPod({
        blocked: [MALLORY, 'https://evil.example/users/a', 'https://evil.example/users/b']
      });

      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).resolves.toBe(true);
      await expect(service.isBlockedBy(ctx, ALICE, CAROL)).resolves.toBe(false);
      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).resolves.toBe(true);
      expect(pod.fake.summaryQueries).toBe(1);
      expect(pod.fake.batchQueries).toBe(2);
    });

    test('the cache is a capped LRU: the least recently used owner goes first', async () => {
      const service = createService();
      service.settings = { ...service.settings, cacheMaxEntries: 3 };
      const { pod, ctx } = createPod({ blocked: [MALLORY] }); // ALICE weighs 2, BOB weighs 1
      await service.isBlockedBy(ctx, ALICE, CAROL);
      await service.isBlockedBy(ctx, BOB, CAROL);
      await service.isBlockedBy(ctx, ALICE, CAROL); // ALICE used last
      pod.fake.accounts.add('https://pod.example/carol');
      await service.isBlockedBy(ctx, 'https://pod.example/carol', MALLORY); // evicts BOB
      expect(service.blockCacheWeight).toBeLessThanOrEqual(3);
      expect(service.blockCache.has(`o:${ALICE}`)).toBe(true);
      expect(service.blockCache.has(`o:${BOB}`)).toBe(false);
    });

    test('blocking and unblocking drop the cached answer, on this node and (by broadcast) the others', async () => {
      const service = createService();
      const { pod, ctx } = createPod();

      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).resolves.toBe(false);
      pod.blocked.add(MALLORY);
      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).resolves.toBe(false); // cached
      await serviceDefinition.activities.enforceBlock.onEmit.call(service, ctx, blockActivity, ALICE);
      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).resolves.toBe(true);

      pod.blocked.delete(MALLORY);
      await serviceDefinition.activities.invalidateOnUndoBlock.onEmit.call(
        service,
        ctx,
        { type: 'Undo', object: blockActivity },
        ALICE
      );
      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).resolves.toBe(false);
      expect(ctx.broadcast).toHaveBeenCalledTimes(2);

      // Another node's broadcast lands in the event handler.
      pod.blocked.add(MALLORY);
      serviceDefinition.events[INVALIDATE_EVENT].call(service, { params: { ownerUri: ALICE } });
      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).resolves.toBe(true);
    });

    test('a check that started before a block is not cached after it', async () => {
      const service = createService();
      const { pod, ctx } = createPod();
      let release!: (value?: unknown) => void;
      const original = ctx.call.getMockImplementation();
      ctx.call.mockImplementationOnce(async (action, params) => {
        await new Promise(resolve => {
          release = resolve;
        });
        return original!(action, params);
      });

      const inFlight = service.isBlockedBy(ctx, ALICE, MALLORY);
      await Promise.resolve();
      await serviceDefinition.activities.enforceBlock.onEmit.call(service, ctx, blockActivity, ALICE);
      release();
      await expect(inFlight).resolves.toBe(false);

      pod.blocked.add(MALLORY);
      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).resolves.toBe(true);
    });

    test('a failed check throws and is not cached; filterRecipients says the recipient is unknown', async () => {
      const service = createService();
      const { pod, ctx } = createPod({ blocked: [MALLORY] });
      pod.fake.queryError = new Error('triplestore down');

      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).rejects.toThrow('triplestore down');
      ctx.params = { actorUri: MALLORY, recipients: [ALICE] };
      await expect(serviceDefinition.actions.filterRecipients.handler.call(service, ctx)).resolves.toEqual({
        blocked: [],
        unknown: [ALICE]
      });
      expect(service.logger.warn).toHaveBeenCalledTimes(1);
      // Logged once per window, not once per call.
      await serviceDefinition.actions.filterRecipients.handler.call(service, ctx);
      expect(service.logger.warn).toHaveBeenCalledTimes(1);

      pod.fake.queryError = null;
      await expect(serviceDefinition.actions.filterRecipients.handler.call(service, ctx)).resolves.toEqual({
        blocked: [ALICE],
        unknown: []
      });
    });

    test('an actor URI that cannot be in a SPARQL IRI is never blocked and costs no query', async () => {
      const service = createService();
      const { pod, ctx } = createPod();
      await expect(service.isBlockedBy(ctx, ALICE, 'https://evil.example/a>b')).resolves.toBe(false);
      expect(pod.fake.queries).toHaveLength(0);
    });
  });

  describe('filterRecipients', () => {
    test('a recipient is blocked by any of the actors (the actor or the author of what it carries)', async () => {
      const service = createService();
      const { ctx } = createPod({ blocked: [MALLORY] });
      ctx.params = { actorUri: CAROL, actorUris: [CAROL, MALLORY], recipients: [ALICE, BOB] };
      await expect(serviceDefinition.actions.filterRecipients.handler.call(service, ctx)).resolves.toEqual({
        blocked: [ALICE],
        unknown: []
      });
    });

    test('an Announced object given by id is fetched only for recipients who block someone', async () => {
      const service = createService();
      const note = 'https://evil.example/notes/1';
      const { ctx } = createPod({ objects: { [note]: { id: note, type: 'Note', attributedTo: MALLORY } } });
      ctx.params = { actorUri: CAROL, recipients: [ALICE, BOB], objectUri: note };

      // Nobody blocks anyone: no fetch.
      await expect(serviceDefinition.actions.filterRecipients.handler.call(service, ctx)).resolves.toEqual({
        blocked: [],
        unknown: []
      });
      expect(ctx.call).not.toHaveBeenCalledWith('ldp.remote.get', expect.anything(), expect.anything());

      const blocking = createPod({
        blocked: [MALLORY],
        objects: { [note]: { id: note, type: 'Note', attributedTo: MALLORY } }
      });
      blocking.ctx.params = ctx.params;
      const fresh = createService();
      await expect(serviceDefinition.actions.filterRecipients.handler.call(fresh, blocking.ctx)).resolves.toEqual({
        blocked: [ALICE],
        unknown: []
      });
      expect(blocking.ctx.call).toHaveBeenCalledWith(
        'ldp.remote.get',
        expect.objectContaining({ resourceUri: note, webId: ALICE }),
        expect.anything()
      );
    });

    test('a Create given by id is checked like an embedded one, its Note fetched once, and cached', async () => {
      const create = 'https://relay-source.example/activities/create-1';
      const note = 'https://evil.example/notes/9';
      const service = createService();
      const { ctx } = createPod({
        blocked: [MALLORY],
        objects: {
          [create]: { id: create, type: 'Create', actor: CAROL, object: note },
          [note]: { id: note, type: 'Note', attributedTo: MALLORY }
        }
      });
      ctx.params = { actorUri: CAROL, recipients: [ALICE], objectUri: create };
      await expect(serviceDefinition.actions.filterRecipients.handler.call(service, ctx)).resolves.toEqual({
        blocked: [ALICE],
        unknown: []
      });
      await expect(serviceDefinition.actions.filterRecipients.handler.call(service, ctx)).resolves.toEqual({
        blocked: [ALICE],
        unknown: []
      });
      const fetched = ctx.call.mock.calls
        .filter(([action]) => action === 'ldp.remote.get')
        .map(([, params]) => params.resourceUri);
      expect(fetched).toEqual([create, note]);
    });

    test('a Note given by id that cannot be fetched lets the activity through, and is asked again', async () => {
      const create = 'https://relay-source.example/activities/create-2';
      const service = createService();
      const { ctx } = createPod({
        blocked: [MALLORY],
        objects: { [create]: { id: create, type: 'Create', actor: CAROL, object: 'https://evil.example/notes/gone' } }
      });
      ctx.params = { actorUri: CAROL, recipients: [ALICE], objectUri: create };
      await expect(serviceDefinition.actions.filterRecipients.handler.call(service, ctx)).resolves.toEqual({
        blocked: [],
        unknown: []
      });
      expect(service.cacheGet(`a:${create}`)).toBeUndefined();
    });

    test('only a Create or Update has its object fetched; a Like given by id does not', async () => {
      const like = 'https://good.example/activities/like-1';
      const service = createService();
      const { ctx } = createPod({
        blocked: [MALLORY],
        objects: { [like]: { id: like, type: 'Like', actor: CAROL, object: 'https://evil.example/notes/9' } }
      });
      ctx.params = { actorUri: CAROL, recipients: [ALICE], objectUri: like };
      await serviceDefinition.actions.filterRecipients.handler.call(service, ctx);
      const fetched = ctx.call.mock.calls
        .filter(([action]) => action === 'ldp.remote.get')
        .map(([, params]) => params.resourceUri);
      expect(fetched).toEqual([like]);
    });

    test('an object that cannot be fetched lets the activity through', async () => {
      const service = createService();
      const { ctx } = createPod({ blocked: [MALLORY] });
      ctx.params = { actorUri: CAROL, recipients: [ALICE], objectUri: 'https://evil.example/notes/gone' };
      await expect(serviceDefinition.actions.filterRecipients.handler.call(service, ctx)).resolves.toEqual({
        blocked: [],
        unknown: []
      });
    });

    test('recipients are checked with bounded concurrency', async () => {
      const service = createService();
      const recipients = Array.from({ length: 30 }, (_, index) => `https://pod.example/user${index}`);
      let inFlight = 0;
      let maxInFlight = 0;
      service.blockedAmong = jest.fn(async () => {
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        await new Promise(resolve => setImmediate(resolve));
        inFlight -= 1;
        return new Set();
      });
      const ctx = { params: { actorUri: MALLORY, recipients } };
      await serviceDefinition.actions.filterRecipients.handler.call(service, ctx);
      expect(service.blockedAmong).toHaveBeenCalledTimes(30);
      expect(maxInFlight).toBeLessThanOrEqual(8);
    });
  });

  test('blockedByOwner lists the actors the owner blocked', async () => {
    const service = createService();
    const { ctx } = createPod({ blocked: [MALLORY] });
    ctx.params = { ownerUri: ALICE, actorUris: [CAROL, MALLORY, BOB] };
    await expect(serviceDefinition.actions.blockedByOwner.handler.call(service, ctx)).resolves.toEqual({
      blocked: [MALLORY],
      unknown: []
    });
    ctx.params = { ownerUri: MALLORY, actorUris: [ALICE] };
    await expect(serviceDefinition.actions.blockedByOwner.handler.call(service, ctx)).resolves.toEqual({
      blocked: [],
      unknown: []
    });
  });

  describe('rejectFollow', () => {
    const follow = {
      '@context': 'https://www.w3.org/ns/activitystreams',
      id: 'https://evil.example/follows/1',
      type: 'Follow',
      actor: MALLORY,
      object: ALICE
    };

    test('answers a Follow of the owner with a Reject from the owner, once per Follow', async () => {
      const service = createService();
      const { ctx } = createPod();
      ctx.params = { ownerUri: ALICE, activity: follow };

      await expect(serviceDefinition.actions.rejectFollow.handler.call(service, ctx)).resolves.toEqual({
        rejected: true
      });
      await expect(serviceDefinition.actions.rejectFollow.handler.call(service, ctx)).resolves.toEqual({
        rejected: false,
        reason: 'already-rejected'
      });
      expect(outboxPosts(ctx)).toEqual([
        {
          collectionUri: OUTBOX,
          '@context': 'https://www.w3.org/ns/activitystreams',
          actor: ALICE,
          type: 'Reject',
          object: { id: 'https://evil.example/follows/1', type: 'Follow', actor: MALLORY, object: ALICE },
          to: MALLORY
        }
      ]);
    });

    test('a Follow of someone else is not the owner’s to reject', async () => {
      const service = createService();
      const { ctx } = createPod();
      ctx.params = { ownerUri: ALICE, activity: { ...follow, object: `${ALICE}/collections/x` } };
      await expect(serviceDefinition.actions.rejectFollow.handler.call(service, ctx)).resolves.toEqual({
        rejected: false,
        reason: 'not-for-owner'
      });
      expect(outboxPosts(ctx)).toEqual([]);
    });
  });

  describe('blocks made in Settings', () => {
    function withResolver(service: ReturnType<typeof createService>, answers: Record<string, unknown>) {
      // eslint-disable-next-line no-param-reassign
      service.actorResolver = jest.fn(async subject => {
        if (subject in answers) return answers[subject];
        return null;
      });
      return service;
    }

    test('an ActivityPub entry sends the Block once, and not again when the actor is already blocked', async () => {
      const service = withResolver(createService(), { [MALLORY]: { actorUri: MALLORY, verified: true } });
      const { ctx } = createPod();
      const params = { ownerUri: ALICE, subjectCanonicalId: MALLORY, subjectProtocol: 'ap' };

      await expect(service.blockFromSettingsEntry(ctx, params)).resolves.toEqual({ sent: true, actorUri: MALLORY });
      await expect(service.blockFromSettingsEntry(ctx, params)).resolves.toEqual({
        sent: false,
        reason: 'already-blocked',
        actorUri: MALLORY
      });
      expect(outboxPosts(ctx)).toEqual([
        {
          collectionUri: OUTBOX,
          '@context': 'https://www.w3.org/ns/activitystreams',
          actor: ALICE,
          type: 'Block',
          object: MALLORY,
          to: MALLORY
        }
      ]);
    });

    test('the subject is the actor’s own id, not the URI as typed', async () => {
      const typed = 'https://evil.example/@mallory';
      const service = withResolver(createService(), { [typed]: { actorUri: MALLORY, verified: true } });
      const { ctx } = createPod();

      await expect(
        service.blockFromSettingsEntry(ctx, { ownerUri: ALICE, subjectCanonicalId: typed, subjectProtocol: 'ap' })
      ).resolves.toEqual({ sent: true, actorUri: MALLORY });
      expect(outboxPosts(ctx)[0]).toMatchObject({ type: 'Block', object: MALLORY });
    });

    test('a stored subjectActorUri is used as is (no resolution)', async () => {
      const service = withResolver(createService(), {});
      const { ctx } = createPod({ blocked: [MALLORY], blockIds: { [MALLORY]: `${ALICE}/block-9` } });

      await expect(
        service.unblockFromSettingsEntry(ctx, {
          ownerUri: ALICE,
          subjectCanonicalId: '@mallory@evil.example',
          subjectProtocol: 'ap',
          subjectActorUri: MALLORY
        })
      ).resolves.toEqual({ sent: 1, actorUri: MALLORY });
      expect(service.actorResolver).not.toHaveBeenCalled();
    });

    test('a handle that does not resolve sends nothing', async () => {
      const service = createService();
      service.actorResolver = jest.fn(async () => {
        throw new Error('webfinger timed out');
      });
      const { ctx } = createPod();
      await expect(
        service.blockFromSettingsEntry(ctx, {
          ownerUri: ALICE,
          subjectCanonicalId: '@mallory@evil.example',
          subjectProtocol: 'ActivityPub'
        })
      ).resolves.toEqual({ sent: false, reason: 'unresolved' });
      expect(outboxPosts(ctx)).toEqual([]);
      expect(service.logger.warn).toHaveBeenCalled();
    });

    test('the already-blocked check bypasses a stale cached "not blocked"', async () => {
      const service = withResolver(createService(), { [MALLORY]: { actorUri: MALLORY, verified: true } });
      const { pod, ctx } = createPod();
      await service.isBlockedBy(ctx, ALICE, MALLORY); // caches false
      pod.blocked.add(MALLORY); // e.g. an import's Block on another node

      await expect(
        service.blockFromSettingsEntry(ctx, { ownerUri: ALICE, subjectCanonicalId: MALLORY, subjectProtocol: 'ap' })
      ).resolves.toMatchObject({ sent: false, reason: 'already-blocked' });
      expect(outboxPosts(ctx)).toEqual([]);
    });

    test('an ATProto subject sends nothing', async () => {
      const service = createService();
      const { ctx } = createPod();

      await expect(
        service.blockFromSettingsEntry(ctx, {
          ownerUri: ALICE,
          subjectCanonicalId: 'did:plc:abc123',
          subjectProtocol: 'atproto'
        })
      ).resolves.toEqual({ sent: false, reason: 'not-activitypub' });
      await expect(
        service.unblockFromSettingsEntry(ctx, {
          ownerUri: ALICE,
          subjectCanonicalId: 'did:plc:abc123',
          subjectProtocol: 'atproto'
        })
      ).resolves.toEqual({ sent: 0, reason: 'not-activitypub' });
      expect(ctx.call).not.toHaveBeenCalled();
    });

    test('removing the entry sends an Undo of the Block in the blocked collection', async () => {
      const service = withResolver(createService(), { [MALLORY]: { actorUri: MALLORY, verified: true } });
      const { pod, ctx } = createPod({ blocked: [MALLORY], blockIds: { [MALLORY]: `${ALICE}/block-42` } });

      await expect(
        service.unblockFromSettingsEntry(ctx, { ownerUri: ALICE, subjectCanonicalId: MALLORY, subjectProtocol: 'ap' })
      ).resolves.toEqual({ sent: 1, actorUri: MALLORY });
      expect(outboxPosts(ctx)).toEqual([
        {
          collectionUri: OUTBOX,
          '@context': 'https://www.w3.org/ns/activitystreams',
          actor: ALICE,
          type: 'Undo',
          object: { id: `${ALICE}/block-42`, type: 'Block', actor: ALICE, object: MALLORY },
          to: MALLORY
        }
      ]);
      expect(pod.blocked.has(MALLORY)).toBe(false);

      // Nothing left to undo.
      await expect(
        service.unblockFromSettingsEntry(ctx, { ownerUri: ALICE, subjectCanonicalId: MALLORY, subjectProtocol: 'ap' })
      ).resolves.toEqual({ sent: 0, reason: 'not-blocked', actorUri: MALLORY });
    });

    test('the off switch sends nothing', async () => {
      process.env.POD_BLOCK_ENFORCEMENT = 'false';
      const service = createService();
      const { ctx } = createPod({ blocked: [MALLORY] });
      const params = { ownerUri: ALICE, subjectCanonicalId: MALLORY, subjectProtocol: 'ap' };

      await expect(service.blockFromSettingsEntry(ctx, params)).resolves.toEqual({ sent: false, reason: 'disabled' });
      await expect(service.unblockFromSettingsEntry(ctx, params)).resolves.toEqual({ sent: 0, reason: 'disabled' });
      expect(ctx.call).not.toHaveBeenCalled();
    });
  });
});

describe('subjects as compared (normalizeBlockSubject, canonicalDid)', () => {
  test('a URI: scheme, host and default port folded; path and query kept', () => {
    expect(normalizeBlockSubject(' HTTPS://Evil.Example:443/users/Mallory?Page=A ')).toBe(
      'https://evil.example/users/Mallory?Page=A'
    );
    expect(normalizeBlockSubject('https://evil.example/users/Mallory')).not.toBe(
      normalizeBlockSubject('https://evil.example/users/mallory')
    );
  });

  test('a handle: lower case, no leading @', () => {
    expect(normalizeBlockSubject('@Mallory@Evil.Example')).toBe('mallory@evil.example');
    expect(normalizeBlockSubject('Alice.Bsky.Social')).toBe('alice.bsky.social');
    expect(normalizeBlockSubject('@alice.bsky.social')).toBe('alice.bsky.social');
  });

  test('a DID: did:plc in lower case; a did:web host folded, its path kept; other methods as given', () => {
    expect(canonicalDid('DID:PLC:AbCdEf234')).toBe('did:plc:abcdef234');
    expect(canonicalDid('did:web:Example.COM%3A3000:Users:Alice')).toBe('did:web:example.com%3a3000:Users:Alice');
    expect(canonicalDid('did:Key:z6MkHaXU')).toBe('did:key:z6MkHaXU');
    expect(canonicalDid('not a did')).toBeNull();
    expect(normalizeBlockSubject('did:plc:ABC')).toBe('did:plc:abc');
  });

  test('anything else is kept as typed', () => {
    expect(normalizeBlockSubject('Some Name')).toBe('Some Name');
    expect(normalizeBlockSubject('')).toBe('');
    expect(normalizeBlockSubject(undefined)).toBe('');
  });
});
