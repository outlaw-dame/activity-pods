'use strict';

// The SemApps side-effects service imports @semapps/crypto and @semapps/ldp, whose full module graphs need
// native and ES-module-only dependencies Jest cannot load. Only credentialsContext and arrayOf are used here.
jest.mock('@semapps/crypto', () => ({ credentialsContext: {} }));
jest.mock('@semapps/ldp', () => ({
  arrayOf: value => (value === undefined || value === null ? [] : Array.isArray(value) ? value : [value])
}));

const fs = require('fs');
const path = require('path');
const { ServiceBroker } = require('moleculer');
const FollowService = require('@semapps/activitypub/dist/services/activitypub/subservices/follow.js').default;
const SideEffectsService =
  require('@semapps/activitypub/dist/services/activitypub/subservices/side-effects.js').default;
const matchActivity = require('@semapps/activitypub/dist/utils/matchActivity.js').default;
const UndoOwnershipMiddleware = require('../middlewares/undo-ownership');
const { ENV, undoRefusalReason } = require('../lib/undo-ownership');

const BASE = 'https://pod.example/';
const ALICE = `${BASE}alice`; // local Pod user
const DAVE = `${BASE}dave`; // another local Pod user
const BOB = 'https://remote.example/users/bob'; // follows Alice
const CAROL = 'https://remote.example/users/carol'; // followed by Alice
const MALLORY = 'https://evil.example/users/mallory'; // not blocked, follows no one

const followers = uri => `${uri}/followers`;
const following = uri => `${uri}/following`;

describe('undoRefusalReason', () => {
  const follow = (actor, object, extra = {}) => ({ type: 'Follow', actor, object, ...extra });

  test('activities that are not an Undo are never refused', () => {
    expect(undoRefusalReason({ type: 'Follow', actor: MALLORY, object: ALICE })).toBeNull();
    expect(undoRefusalReason(undefined)).toBeNull();
  });

  test('Undo{Follow}: the Follow must be by the sender', () => {
    expect(undoRefusalReason({ type: 'Undo', actor: BOB, object: follow(BOB, ALICE) })).toBeNull();
    expect(undoRefusalReason({ type: 'Undo', actor: MALLORY, object: follow(BOB, ALICE) })).toMatch(/another actor/);
    // actor given as an object, types given as full IRIs
    expect(
      undoRefusalReason({
        type: 'https://www.w3.org/ns/activitystreams#Undo',
        actor: { id: MALLORY },
        object: { type: 'as:Follow', actor: { id: BOB }, object: ALICE }
      })
    ).toMatch(/another actor/);
    // several actors, one of them someone else
    expect(undoRefusalReason({ type: 'Undo', actor: BOB, object: follow([BOB, CAROL], ALICE) })).toMatch(
      /another actor/
    );
  });

  test('Undo{Follow} with no actor on the Follow: its id must be on the sender server', () => {
    const withoutActor = { type: 'Follow', id: 'https://remote.example/follows/1', object: ALICE };
    expect(undoRefusalReason({ type: 'Undo', actor: BOB, object: withoutActor })).toBeNull();
    expect(undoRefusalReason({ type: 'Undo', actor: MALLORY, object: withoutActor })).toMatch(/no actor/);
    expect(undoRefusalReason({ type: 'Undo', actor: MALLORY, object: { type: 'Follow', object: ALICE } })).toMatch(
      /no actor/
    );
  });

  test('Undo{Accept{Follow}}: the Follow must be addressed to the sender, and the Accept by it', () => {
    const accept = (actor, followActivity) => ({ type: 'Accept', ...(actor ? { actor } : {}), object: followActivity });
    expect(undoRefusalReason({ type: 'Undo', actor: CAROL, object: accept(CAROL, follow(ALICE, CAROL)) })).toBeNull();
    expect(undoRefusalReason({ type: 'Undo', actor: CAROL, object: accept(null, follow(ALICE, CAROL)) })).toBeNull();
    expect(undoRefusalReason({ type: 'Undo', actor: MALLORY, object: accept(MALLORY, follow(ALICE, CAROL)) })).toMatch(
      /Follow of another actor/
    );
    expect(undoRefusalReason({ type: 'Undo', actor: MALLORY, object: accept(null, follow(ALICE, CAROL)) })).toMatch(
      /Follow of another actor/
    );
    expect(undoRefusalReason({ type: 'Undo', actor: CAROL, object: accept(MALLORY, follow(ALICE, CAROL)) })).toMatch(
      /Accept is by another actor/
    );
    expect(
      undoRefusalReason({ type: 'Undo', actor: CAROL, object: { type: 'Reject', object: follow(ALICE, BOB) } })
    ).toMatch(/Follow of another actor/);
  });

  test('an undone activity given by an id that was not resolved must be on the sender server', () => {
    expect(undoRefusalReason({ type: 'Undo', actor: BOB, object: 'https://remote.example/follows/1' })).toBeNull();
    expect(undoRefusalReason({ type: 'Undo', actor: MALLORY, object: 'https://remote.example/follows/1' })).toMatch(
      /not on the sender server/
    );
    expect(undoRefusalReason({ type: 'Undo', actor: MALLORY, object: 'urn:uuid:1' })).toMatch(/not on the sender/);
  });

  test('other undone activities (Announce, Like) follow the same rule', () => {
    const announce = actor => ({ type: 'Announce', actor, object: `${ALICE}/notes/1` });
    expect(undoRefusalReason({ type: 'Undo', actor: BOB, object: announce(BOB) })).toBeNull();
    expect(undoRefusalReason({ type: 'Undo', actor: MALLORY, object: announce(BOB) })).toMatch(/another actor/);
  });

  test('an Undo with no actor or no object is refused', () => {
    expect(undoRefusalReason({ type: 'Undo', object: follow(BOB, ALICE) })).toMatch(/no actor/);
    expect(undoRefusalReason({ type: 'Undo', actor: BOB })).toMatch(/no object/);
    expect(undoRefusalReason({ type: 'Undo', actor: BOB, object: [] })).toMatch(/no object/);
    expect(undoRefusalReason({ type: 'Undo', actor: BOB, object: [follow(BOB, ALICE), follow(CAROL, ALICE)] })).toMatch(
      /another actor/
    );
  });
});

/**
 * A broker running SemApps' real activitypub.follow service and the real side-effects matcher/runner
 * (runInboxProcessor), with in-memory stand-ins for the actor, collection and outbox services.
 */
async function createPod({ guard = true } = {}) {
  const collections = new Map();
  const logger = { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() };
  const outboxPosts = [];
  const items = uri => {
    if (!collections.has(uri)) collections.set(uri, new Set());
    return collections.get(uri);
  };

  const broker = new ServiceBroker({
    logger: false,
    // Services start as soon as their dependencies do, not on the default 1 s polling interval.
    dependencyInterval: 5,
    middlewares: guard ? [UndoOwnershipMiddleware({ logger })] : []
  });

  const { queues, ...sideEffectsSchema } = SideEffectsService;
  broker.createService({ ...sideEffectsSchema, settings: { podProvider: false } });
  broker.createService({
    name: 'activitypub.collections-registry',
    actions: { register() {} }
  });
  broker.createService({
    name: 'activitypub.collection',
    actions: {
      add(ctx) {
        items(ctx.params.collectionUri).add(ctx.params.item);
      },
      remove(ctx) {
        items(ctx.params.collectionUri).delete(ctx.params.item);
      },
      includes(ctx) {
        return items(ctx.params.collectionUri).has(ctx.params.itemUri);
      }
    }
  });
  broker.createService({
    name: 'activitypub.actor',
    actions: {
      get(ctx) {
        const uri = ctx.params.actorUri;
        return { id: uri, followers: followers(uri), following: following(uri), outbox: `${uri}/outbox` };
      }
    }
  });
  broker.createService({
    name: 'activitypub.outbox',
    actions: {
      post(ctx) {
        outboxPosts.push(ctx.params);
      }
    }
  });
  broker.createService({ ...FollowService, settings: { ...FollowService.settings, baseUri: BASE } });

  await broker.start();
  const sideEffects = broker.getLocalService('activitypub.side-effects');

  // As activitypub.side-effects.processInbox does for one recipient: every inbox processor, in order.
  async function receive(activity, recipientUri, stored = {}) {
    const fetcher = async uri => stored[uri] || false;
    for (const processor of sideEffects.processors) {
      if (!processor.boxTypes.includes('inbox')) continue;
      const { error } = await sideEffects.runInboxProcessor({
        processor,
        recipientUri,
        dataset: undefined,
        fetcher,
        activity
      });
      if (error) throw error;
    }
  }

  // As activitypub.side-effects.processOutbox does for an activity posted by a local actor.
  async function emit(activity, stored = {}) {
    const fetcher = async uri => stored[uri] || false;
    for (const processor of sideEffects.processors) {
      if (!processor.boxTypes.includes('outbox')) continue;
      const { match, dereferencedActivity } = await matchActivity(processor.matcher, activity, fetcher);
      if (!match) continue;
      await broker.call(
        processor.actionName,
        { key: processor.key, boxType: 'outbox', dereferencedActivity, actorUri: activity.actor },
        { meta: { webId: activity.actor } }
      );
    }
  }

  return { broker, collections, items, logger, outboxPosts, receive, emit };
}

describe('UndoOwnershipMiddleware with the SemApps follow service', () => {
  let pod;

  afterEach(async () => {
    delete process.env[ENV];
    if (pod) await pod.broker.stop();
    pod = undefined;
  });

  async function podWithFollows(options) {
    pod = await createPod(options);
    pod.items(followers(ALICE)).add(BOB);
    pod.items(following(ALICE)).add(CAROL);
    return pod;
  }

  test('without the guard, a forged Undo{Follow} removes another actor from the followers (the hole)', async () => {
    await podWithFollows({ guard: false });
    await pod.receive(
      { id: `${MALLORY}/undo/1`, type: 'Undo', actor: MALLORY, object: { type: 'Follow', actor: BOB, object: ALICE } },
      ALICE
    );
    expect(pod.items(followers(ALICE)).has(BOB)).toBe(false);
  });

  test('a forged Undo{Follow} naming a victim is refused and logged', async () => {
    await podWithFollows();
    await pod.receive(
      { id: `${MALLORY}/undo/1`, type: 'Undo', actor: MALLORY, object: { type: 'Follow', actor: BOB, object: ALICE } },
      ALICE
    );
    expect(pod.items(followers(ALICE)).has(BOB)).toBe(true);
    expect(pod.logger.warn).toHaveBeenCalledWith(
      expect.stringContaining('ignored an Undo'),
      expect.objectContaining({
        handler: 'activitypub.follow.undoFollow',
        sender: MALLORY,
        recipient: ALICE,
        activity: `${MALLORY}/undo/1`
      })
    );
  });

  test('a forged Undo{Accept{Follow}} does not remove a following', async () => {
    await podWithFollows();
    await pod.receive(
      {
        type: 'Undo',
        actor: MALLORY,
        object: { type: 'Accept', actor: MALLORY, object: { type: 'Follow', actor: ALICE, object: CAROL } }
      },
      ALICE
    );
    await pod.receive(
      {
        type: 'Undo',
        actor: MALLORY,
        object: { type: 'Accept', object: { type: 'Follow', actor: ALICE, object: CAROL } }
      },
      ALICE
    );
    expect(pod.items(following(ALICE)).has(CAROL)).toBe(true);
  });

  test('a genuine Undo{Follow} from the follower removes it', async () => {
    await podWithFollows();
    await pod.receive(
      { type: 'Undo', actor: BOB, object: { id: `${BOB}/follows/1`, type: 'Follow', actor: BOB, object: ALICE } },
      ALICE
    );
    expect(pod.items(followers(ALICE)).has(BOB)).toBe(false);
    expect(pod.logger.warn).not.toHaveBeenCalled();
  });

  test('a genuine Undo{Accept{Follow}} from the followed account removes the following', async () => {
    await podWithFollows();
    await pod.receive(
      {
        type: 'Undo',
        actor: CAROL,
        object: {
          type: 'Accept',
          actor: CAROL,
          object: { id: `${ALICE}/follows/1`, type: 'Follow', actor: ALICE, object: CAROL }
        }
      },
      ALICE
    );
    expect(pod.items(following(ALICE)).has(CAROL)).toBe(false);
    expect(pod.logger.warn).not.toHaveBeenCalled();
  });

  test('an Undo by id is applied only when the stored activity belongs to the sender', async () => {
    await podWithFollows();
    const bobFollowId = 'https://remote.example/users/bob/follows/1';
    const stored = { [bobFollowId]: { id: bobFollowId, type: 'Follow', actor: BOB, object: ALICE } };

    // Mallory names Bob's stored Follow by its id.
    await pod.receive({ type: 'Undo', actor: MALLORY, object: bobFollowId }, ALICE, stored);
    expect(pod.items(followers(ALICE)).has(BOB)).toBe(true);

    // Mallory serves, from her own server, a Follow that claims to be Bob's.
    const forgedId = 'https://evil.example/follows/1';
    await pod.receive({ type: 'Undo', actor: MALLORY, object: forgedId }, ALICE, {
      [forgedId]: { id: forgedId, type: 'Follow', actor: BOB, object: ALICE }
    });
    expect(pod.items(followers(ALICE)).has(BOB)).toBe(true);
    expect(pod.logger.warn).toHaveBeenCalledTimes(2);

    // Bob undoes his own Follow by its id.
    await pod.receive({ type: 'Undo', actor: BOB, object: bobFollowId }, ALICE, stored);
    expect(pod.items(followers(ALICE)).has(BOB)).toBe(false);
  });

  test("a local user's outgoing unfollow still works, in the outbox and in a local recipient's inbox", async () => {
    await podWithFollows();
    pod.items(following(ALICE)).add(DAVE);
    pod.items(followers(DAVE)).add(ALICE);

    // Remote followee: only the outbox side effect runs on this Pod.
    await pod.emit({ type: 'Undo', actor: ALICE, object: { type: 'Follow', actor: ALICE, object: CAROL } });
    expect(pod.items(following(ALICE)).has(CAROL)).toBe(false);

    // Local followee: the outbox side effect, then local delivery to Dave's inbox.
    const undo = { type: 'Undo', actor: ALICE, object: { type: 'Follow', actor: ALICE, object: DAVE } };
    await pod.emit(undo);
    await pod.receive(undo, DAVE);
    expect(pod.items(following(ALICE)).has(DAVE)).toBe(false);
    expect(pod.items(followers(DAVE)).has(ALICE)).toBe(false);
    expect(pod.logger.warn).not.toHaveBeenCalled();
  });

  test('outgoing activities are never checked', async () => {
    await podWithFollows();
    const middleware = UndoOwnershipMiddleware({ logger: pod.logger });
    const next = jest.fn(async () => 'handled');
    const handler = middleware.localAction(next, { name: 'activitypub.follow.processActivity' });
    const forged = { type: 'Undo', actor: MALLORY, object: { type: 'Follow', actor: BOB, object: ALICE } };
    await expect(
      handler({ params: { key: 'undoFollow', boxType: 'outbox', dereferencedActivity: forged } })
    ).resolves.toBe('handled');
    await expect(
      handler({ params: { key: 'undoFollow', boxType: 'inbox', dereferencedActivity: forged } })
    ).resolves.toBeUndefined();
    expect(next).toHaveBeenCalledTimes(1);
    // Other actions are not wrapped at all.
    expect(middleware.localAction(next, { name: 'activitypub.inbox.post' })).toBe(next);
  });

  test('the Follow handler still runs (and answers with an Accept) for a new Follow', async () => {
    await podWithFollows();
    await pod.receive({ type: 'Follow', actor: MALLORY, object: ALICE }, ALICE);
    expect(pod.items(followers(ALICE)).has(MALLORY)).toBe(true);
    expect(pod.outboxPosts).toHaveLength(1);
  });

  test(`${ENV}=false turns the check off`, async () => {
    await podWithFollows();
    process.env[ENV] = 'false';
    await pod.receive({ type: 'Undo', actor: MALLORY, object: { type: 'Follow', actor: BOB, object: ALICE } }, ALICE);
    expect(pod.items(followers(ALICE)).has(BOB)).toBe(false);
  });
});

test('is registered on every broker in moleculer.config.js', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'moleculer.config.js'), 'utf8');
  expect(source).toMatch(/require\('\.\/middlewares\/undo-ownership'\)/);
  // Registered outside createPodCellMiddlewares, so distributed groups that run inbox handlers get it too.
  const globalSection = source.slice(source.indexOf('const middlewares = fabric.serviceGroup'));
  expect(globalSection).toMatch(/middlewares\.push\(UndoOwnershipMiddleware\(\)\)/);
});
