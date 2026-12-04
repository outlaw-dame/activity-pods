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
  getDatasetFromUri: uri => new URL(uri).pathname.split('/')[1],
  getWebIdFromUri: uri => {
    const url = new URL(uri);
    return `${url.origin}/${url.pathname.split('/')[1]}`;
  }
}));

const serviceDefinition = require('../services/activitypub-block-enforcement.service');
const { INVALIDATE_EVENT } = require('../lib/block-enforcement');

const ALICE = 'https://pod.example/alice';
const MALLORY = 'https://evil.example/users/mallory';
const OUTBOX = `${ALICE}/outbox`;
const FOLLOWERS = `${ALICE}/followers`;
const FOLLOWING = `${ALICE}/following`;

function createService(overrides = {}) {
  const service = {
    name: serviceDefinition.name,
    settings: { ...serviceDefinition.settings, cacheTtlMs: 60000 },
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() },
    broker: { call: jest.fn(), broadcast: jest.fn() },
    ...serviceDefinition.methods,
    ...overrides
  };
  serviceDefinition.created.call(service);
  return service;
}

/**
 * A ctx whose triplestore answers from a tiny model of Alice's Pod:
 * blocked: Set of actor URIs in her blocked collection (blockIds maps actor -> Block id),
 * followers / following: Sets, pendingFollowId: id of a Follow not undone (or null).
 */
function createPod(state = {}) {
  const pod = {
    blocked: new Set(state.blocked || []),
    blockIds: state.blockIds || {},
    followers: new Set(state.followers || []),
    following: new Set(state.following || []),
    pendingFollowId: state.pendingFollowId || null,
    queryError: null,
    asks: 0
  };
  const ctx = {
    meta: { webId: ALICE, dataset: 'alice' },
    broadcast: jest.fn(async () => undefined),
    call: jest.fn(async (action, params) => {
      if (action === 'triplestore.query') {
        if (pod.queryError) throw pod.queryError;
        const { query } = params;
        if (/ASK WHERE/u.test(query)) {
          pod.asks += 1;
          const actor = /as:object <([^>]+)>/u.exec(query)[1];
          return pod.blocked.has(actor);
        }
        if (/SELECT \?follow/u.test(query)) {
          return pod.pendingFollowId ? [{ follow: { value: pod.pendingFollowId } }] : [];
        }
        if (/SELECT DISTINCT \?block/u.test(query)) {
          const actor = /as:object <([^>]+)>/u.exec(query)[1];
          return pod.blocked.has(actor) ? [{ block: { value: pod.blockIds[actor] || `${ALICE}/block-1` } }] : [];
        }
        throw new Error(`unexpected query ${query}`);
      }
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
        if (params.type === 'Undo' && params.object.type === 'Follow') pod.following.delete(params.object.object);
        if (params.type === 'Undo' && params.object.type === 'Block') pod.blocked.delete(params.object.object);
        return { id: `${ALICE}/activity-${ctx.call.mock.calls.length}`, ...params };
      }
      if (action === 'webfinger.getRemoteUri') {
        return params.account === 'mallory@evil.example' ? MALLORY : undefined;
      }
      throw new Error(`unexpected call ${action}`);
    })
  };
  return { pod, ctx };
}

function outboxPosts(ctx) {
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

      const { match } = await serviceDefinition.activities.invalidateOnUndoBlock.match.call(service, undo);
      expect(match).toBe(true);
      await serviceDefinition.activities.invalidateOnUndoBlock.onEmit.call(service, ctx, undo, ALICE);

      expect(outboxPosts(ctx)).toEqual([]);
      expect(ctx.call).not.toHaveBeenCalledWith('activitypub.follow.addFollower', expect.anything());
      expect(ctx.broadcast).toHaveBeenCalledWith(INVALIDATE_EVENT, { ownerUri: ALICE });
    });

    test('the off switch leaves follows alone', async () => {
      process.env.POD_BLOCK_ENFORCEMENT = 'false';
      const service = createService();
      const { ctx } = createPod({ followers: [MALLORY], following: [MALLORY] });

      await serviceDefinition.activities.enforceBlock.onEmit.call(service, ctx, blockActivity, ALICE);

      expect(ctx.call).not.toHaveBeenCalledWith('activitypub.follow.removeFollower', expect.anything());
      expect(outboxPosts(ctx)).toEqual([]);
    });
  });

  describe('isBlockedBy and its cache', () => {
    test('one ASK in the owner dataset, then the cached answer', async () => {
      const service = createService();
      const { pod, ctx } = createPod({ blocked: [MALLORY] });

      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).resolves.toBe(true);
      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).resolves.toBe(true);
      expect(pod.asks).toBe(1);
      const [, params] = ctx.call.mock.calls.find(([action]) => action === 'triplestore.query');
      expect(params).toMatchObject({ dataset: 'alice', webId: 'system' });
      expect(params.query).toContain(`<${ALICE}> <https://purl.archive.org/socialweb/blocked#blocked> ?blocked`);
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
      let release;
      const original = ctx.call.getMockImplementation();
      ctx.call.mockImplementationOnce(async (action, params) => {
        await new Promise(resolve => {
          release = resolve;
        });
        return original(action, params);
      });

      const inFlight = service.isBlockedBy(ctx, ALICE, MALLORY);
      await Promise.resolve();
      await serviceDefinition.activities.enforceBlock.onEmit.call(service, ctx, blockActivity, ALICE);
      release();
      await expect(inFlight).resolves.toBe(false);

      pod.blocked.add(MALLORY);
      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).resolves.toBe(true);
    });

    test('a failed check throws and is not cached; filterRecipients then lets the recipient have it', async () => {
      const service = createService();
      const { pod, ctx } = createPod({ blocked: [MALLORY] });
      pod.queryError = new Error('triplestore down');

      await expect(service.isBlockedBy(ctx, ALICE, MALLORY)).rejects.toThrow('triplestore down');
      ctx.params = { actorUri: MALLORY, recipients: [ALICE] };
      await expect(serviceDefinition.actions.filterRecipients.handler.call(service, ctx)).resolves.toEqual({
        blocked: []
      });
      expect(service.logger.warn).toHaveBeenCalled();

      pod.queryError = null;
      await expect(serviceDefinition.actions.filterRecipients.handler.call(service, ctx)).resolves.toEqual({
        blocked: [ALICE]
      });
    });

    test('an actor URI that cannot be in a SPARQL IRI is never blocked and costs no query', async () => {
      const service = createService();
      const { pod, ctx } = createPod();
      await expect(service.isBlockedBy(ctx, ALICE, 'https://evil.example/a>b')).resolves.toBe(false);
      expect(pod.asks).toBe(0);
    });
  });

  test('rejectFollow answers a Follow with a Reject from the owner', async () => {
    const service = createService();
    const { ctx } = createPod();
    const follow = {
      '@context': 'https://www.w3.org/ns/activitystreams',
      id: 'https://evil.example/follows/1',
      type: 'Follow',
      actor: MALLORY,
      object: ALICE
    };
    ctx.params = { ownerUri: ALICE, activity: follow };

    await expect(serviceDefinition.actions.rejectFollow.handler.call(service, ctx)).resolves.toEqual({
      rejected: true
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

  describe('blocks made in Settings', () => {
    test('an ActivityPub entry sends the Block once, and not again when the actor is already blocked', async () => {
      const service = createService();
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

    test('the already-blocked check bypasses a stale cached "not blocked"', async () => {
      const service = createService();
      const { pod, ctx } = createPod();
      await service.isBlockedBy(ctx, ALICE, MALLORY); // caches false
      pod.blocked.add(MALLORY); // e.g. an import's Block on another node

      await expect(
        service.blockFromSettingsEntry(ctx, { ownerUri: ALICE, subjectCanonicalId: MALLORY, subjectProtocol: 'ap' })
      ).resolves.toMatchObject({ sent: false, reason: 'already-blocked' });
      expect(outboxPosts(ctx)).toEqual([]);
    });

    test('a user@host handle is resolved with WebFinger; "activitypub" counts as ActivityPub', async () => {
      const service = createService();
      const { ctx } = createPod();

      await expect(
        service.blockFromSettingsEntry(ctx, {
          ownerUri: ALICE,
          subjectCanonicalId: '@mallory@evil.example',
          subjectProtocol: 'ActivityPub'
        })
      ).resolves.toEqual({ sent: true, actorUri: MALLORY });
      expect(outboxPosts(ctx)[0]).toMatchObject({ type: 'Block', object: MALLORY });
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
      const service = createService();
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
