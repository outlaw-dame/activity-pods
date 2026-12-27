'use strict';

import type { Context } from 'moleculer';

/** An activity, an actor or a stored object: JSON-LD of any shape. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- JSON-LD documents of any shape.
type JsonLdDocument = Record<string, any>;
/** The context of a stand-in action; its params are whatever SemApps' services send. */
type ActionContext = Context<JsonLdDocument>;

// The SemApps services import @semapps/crypto, @semapps/ldp and @semapps/triplestore, whose full module graphs
// need native and ES-module-only dependencies Jest cannot load. Only these helpers are used here.
jest.mock('@semapps/crypto', () => ({ credentialsContext: {} }));
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value === undefined || value === null ? [] : Array.isArray(value) ? value : [value])
}));
jest.mock('@semapps/triplestore', () => ({
  sanitizeSparqlQuery: (strings: readonly string[], ...values: unknown[]) => String.raw({ raw: strings }, ...values)
}));

const fs = require('fs');
const path = require('path');
const { ServiceBroker } = require('moleculer');
const FollowService = require('@semapps/activitypub/dist/services/activitypub/subservices/follow.js').default;
const ReplyService = require('@semapps/activitypub/dist/services/activitypub/subservices/reply.js').default;
const SideEffectsService =
  require('@semapps/activitypub/dist/services/activitypub/subservices/side-effects.js').default;
const matchActivity = require('@semapps/activitypub/dist/utils/matchActivity.js').default;
const { UndoOwnershipMiddleware } = require('../middlewares/undo-ownership.mts');
const { ENV, refusalReason } = require('../lib/undo-ownership.mts');

const BASE = 'https://pod.example/';
const ALICE = `${BASE}alice`; // local Pod user
const DAVE = `${BASE}dave`; // another local Pod user
const BOB = 'https://remote.example/users/bob'; // follows Alice
const CAROL = 'https://remote.example/users/carol'; // followed by Alice
const MALLORY = 'https://evil.example/users/mallory'; // not blocked, follows no one

const ALICE_FOLLOWS_CAROL = `${ALICE}/data/follow-carol`;
const ALICE_FOLLOWS_DAVE = `${ALICE}/data/follow-dave`;
const ALICE_FOLLOWS_BOB_BLOCKED = `${ALICE}/data/follow-bob-blocked`;
const BOB_BLOCKED = `${BOB}/blocked`;

// Follows Alice sent, as her Pod stores them.
const ALICE_SENT: Record<string, JsonLdDocument> = {
  [ALICE_FOLLOWS_CAROL]: { id: ALICE_FOLLOWS_CAROL, type: 'Follow', actor: ALICE, object: CAROL, to: CAROL },
  [ALICE_FOLLOWS_DAVE]: { id: ALICE_FOLLOWS_DAVE, type: 'Follow', actor: ALICE, object: DAVE, to: DAVE },
  // A Follow of a collection, addressed to its owner (FEP-c648 / FEP-efda).
  [ALICE_FOLLOWS_BOB_BLOCKED]: {
    id: ALICE_FOLLOWS_BOB_BLOCKED,
    type: 'Follow',
    actor: ALICE,
    object: BOB_BLOCKED,
    to: BOB
  }
};

const followers = (uri: string) => `${uri}/followers`;
const following = (uri: string) => `${uri}/following`;
const follow = (actor: unknown, object: unknown, extra: JsonLdDocument = {}) => ({
  type: 'Follow',
  actor,
  object,
  ...extra
});
const accept = (actor: unknown, object: unknown, type = 'Accept') => ({ type, ...(actor ? { actor } : {}), object });
const storedOnAlicePod = { recipientUri: ALICE, getStoredActivity: async (id: string) => ALICE_SENT[id] };

describe('refusalReason', () => {
  test('activities with nothing to check are never refused', async () => {
    expect(await refusalReason({ type: 'Follow', actor: MALLORY, object: ALICE })).toBeNull();
    expect(await refusalReason({ type: 'Like', actor: MALLORY, object: `${ALICE}/notes/1` })).toBeNull();
    expect(await refusalReason({ type: 'Accept', actor: MALLORY, object: 'https://evil.example/x' })).toBeNull();
    expect(await refusalReason(undefined)).toBeNull();
  });

  test('Undo{Follow}: the Follow must be by the sender', async () => {
    expect(await refusalReason({ type: 'Undo', actor: BOB, object: follow(BOB, ALICE) })).toBeNull();
    expect(await refusalReason({ type: 'Undo', actor: MALLORY, object: follow(BOB, ALICE) })).toMatch(/another actor/);
    // actor given as an object, types given as full IRIs
    expect(
      await refusalReason({
        type: 'https://www.w3.org/ns/activitystreams#Undo',
        actor: { id: MALLORY },
        object: { type: 'as:Follow', actor: { id: BOB }, object: ALICE }
      })
    ).toMatch(/another actor/);
    // several actors, one of them someone else
    expect(await refusalReason({ type: 'Undo', actor: BOB, object: follow([BOB, CAROL], ALICE) })).toMatch(
      /another actor/
    );
  });

  test('Undo{Follow} with no actor on the Follow: its id must be on the sender server', async () => {
    const withoutActor = { type: 'Follow', id: 'https://remote.example/follows/1', object: ALICE };
    expect(await refusalReason({ type: 'Undo', actor: BOB, object: withoutActor })).toBeNull();
    expect(await refusalReason({ type: 'Undo', actor: MALLORY, object: withoutActor })).toMatch(/no actor/);
    expect(await refusalReason({ type: 'Undo', actor: MALLORY, object: { type: 'Follow', object: ALICE } })).toMatch(
      /no actor/
    );
  });

  test('an undone activity given by an id that was not resolved must be on the sender server', async () => {
    expect(await refusalReason({ type: 'Undo', actor: BOB, object: 'https://remote.example/follows/1' })).toBeNull();
    expect(await refusalReason({ type: 'Undo', actor: MALLORY, object: 'https://remote.example/follows/1' })).toMatch(
      /not on the sender server/
    );
    expect(await refusalReason({ type: 'Undo', actor: MALLORY, object: 'urn:uuid:1' })).toMatch(/not on the sender/);
  });

  test('other undone activities (Announce, Like) follow the same rule', async () => {
    const announce = (actor: string) => ({ type: 'Announce', actor, object: `${ALICE}/notes/1` });
    expect(await refusalReason({ type: 'Undo', actor: BOB, object: announce(BOB) })).toBeNull();
    expect(await refusalReason({ type: 'Undo', actor: MALLORY, object: announce(BOB) })).toMatch(/another actor/);
  });

  test('an Undo, Accept, Create, Update or Delete with no actor, or an Undo with no object, is refused', async () => {
    expect(await refusalReason({ type: 'Undo', object: follow(BOB, ALICE) })).toMatch(/no actor/);
    expect(await refusalReason({ type: 'Delete', object: `${BOB}/notes/1` })).toMatch(/no actor/);
    expect(await refusalReason({ type: 'Undo', actor: BOB })).toMatch(/no object/);
    expect(await refusalReason({ type: 'Undo', actor: BOB, object: [] })).toMatch(/no object/);
    expect(
      await refusalReason({ type: 'Undo', actor: BOB, object: [follow(BOB, ALICE), follow(CAROL, ALICE)] })
    ).toMatch(/another actor/);
  });

  test("Accept{Follow} from the followed account's other URI (Mastodon 4.5 numeric ids) is the followed account's", async () => {
    const stored = ALICE_SENT[ALICE_FOLLOWS_CAROL];
    const CAROL_NUMERIC = 'https://remote.example/ap/users/117770365766511160';
    const resolving = (documents: Record<string, string>) => ({
      ...storedOnAlicePod,
      resolveActorId: async (uri: string) => documents[uri] ?? null
    });
    // Alice followed /users/carol; the server answers as /ap/users/<n>, which /users/carol dereferences to.
    const aliases = resolving({ [CAROL]: CAROL_NUMERIC });
    expect(await refusalReason(accept(CAROL_NUMERIC, stored), aliases)).toBeNull();
    expect(await refusalReason(accept(CAROL_NUMERIC, { ...stored, object: CAROL_NUMERIC }), aliases)).toBeNull();
    // Without the lookup, or when /users/carol is someone else, it is still refused.
    expect(await refusalReason(accept(CAROL_NUMERIC, stored), storedOnAlicePod)).toMatch(/not addressed to the sender/);
    expect(await refusalReason(accept(CAROL_NUMERIC, stored), resolving({ [CAROL]: CAROL }))).toMatch(
      /not addressed to the sender/
    );
    // Another origin never stands in for the followed account, whatever its document says.
    expect(await refusalReason(accept(MALLORY, stored), resolving({ [CAROL]: MALLORY }))).toMatch(
      /not addressed to the sender/
    );
    // A lookup failure is a refusal.
    const failing = {
      ...storedOnAlicePod,
      resolveActorId: async () => {
        throw new Error('offline');
      }
    };
    expect(await refusalReason(accept(CAROL_NUMERIC, stored), failing)).toMatch(/not addressed to the sender/);
  });

  test('Accept/Reject{Follow}: the Follow must be one the recipient stored and sent to the sender', async () => {
    const stored = ALICE_SENT[ALICE_FOLLOWS_CAROL];
    // Genuine: embedded as sent, embedded with the id only, without the Accept's own actor, a Reject.
    expect(await refusalReason(accept(CAROL, stored), storedOnAlicePod)).toBeNull();
    expect(
      await refusalReason(accept(CAROL, { id: ALICE_FOLLOWS_CAROL, type: 'Follow' }), storedOnAlicePod)
    ).toBeNull();
    expect(await refusalReason(accept(CAROL, stored, 'Reject'), storedOnAlicePod)).toBeNull();
    // A Follow of a collection, addressed (to) to its owner.
    expect(await refusalReason(accept(BOB, ALICE_SENT[ALICE_FOLLOWS_BOB_BLOCKED]), storedOnAlicePod)).toBeNull();

    // Someone else answers Alice's Follow of Carol.
    expect(await refusalReason(accept(MALLORY, stored), storedOnAlicePod)).toMatch(/not addressed to the sender/);
    // A Follow Alice never sent, with no id, an id elsewhere, or a made-up id on her Pod.
    expect(await refusalReason(accept(MALLORY, follow(ALICE, MALLORY)), storedOnAlicePod)).toMatch(/has no id/);
    expect(
      await refusalReason(
        accept(MALLORY, follow(ALICE, MALLORY, { id: 'https://evil.example/follows/1' })),
        storedOnAlicePod
      )
    ).toMatch(/not sent from this Pod/);
    expect(
      await refusalReason(accept(MALLORY, follow(ALICE, MALLORY, { id: `${ALICE}/data/made-up` })), storedOnAlicePod)
    ).toMatch(/not a Follow stored on this Pod/);
    // The stored Follow, with another object or actor claimed in the Accept.
    expect(await refusalReason(accept(CAROL, { ...stored, object: MALLORY }), storedOnAlicePod)).toMatch(
      /another object/
    );
    expect(await refusalReason(accept(CAROL, { ...stored, actor: DAVE }), storedOnAlicePod)).toMatch(/another actor/);
    // Delivered to someone other than the Follow's actor.
    expect(await refusalReason(accept(CAROL, stored), { ...storedOnAlicePod, recipientUri: DAVE })).toMatch(
      /not sent by the recipient/
    );
    // The lookup failed.
    expect(
      await refusalReason(accept(CAROL, stored), {
        recipientUri: ALICE,
        getStoredActivity: async () => {
          throw new Error('Not found');
        }
      })
    ).toMatch(/could not be read/);
    expect(await refusalReason(accept(CAROL, stored), { recipientUri: ALICE })).toMatch(/cannot be looked up/);
  });

  test('Undo{Accept{Follow}}: the same check, and the Accept must be by the sender', async () => {
    const stored = ALICE_SENT[ALICE_FOLLOWS_CAROL];
    expect(
      await refusalReason({ type: 'Undo', actor: CAROL, object: accept(CAROL, stored) }, storedOnAlicePod)
    ).toBeNull();
    expect(
      await refusalReason({ type: 'Undo', actor: CAROL, object: accept(null, stored) }, storedOnAlicePod)
    ).toBeNull();
    expect(
      await refusalReason({ type: 'Undo', actor: MALLORY, object: accept(MALLORY, stored) }, storedOnAlicePod)
    ).toMatch(/not addressed to the sender/);
    expect(
      await refusalReason(
        { type: 'Undo', actor: MALLORY, object: accept(null, follow(ALICE, CAROL)) },
        storedOnAlicePod
      )
    ).toMatch(/has no id/);
    expect(
      await refusalReason({ type: 'Undo', actor: CAROL, object: accept(MALLORY, stored) }, storedOnAlicePod)
    ).toMatch(/Accept is by another actor/);
  });

  test('Create/Update/Delete: every object must be on the sender server', async () => {
    const bobNote = 'https://remote.example/users/bob/notes/1';
    for (const type of ['Create', 'Update', 'Delete']) {
      expect(await refusalReason({ type, actor: BOB, object: { id: bobNote, type: 'Note' } })).toBeNull();
      expect(await refusalReason({ type, actor: BOB, object: bobNote })).toBeNull();
      expect(await refusalReason({ type, actor: MALLORY, object: { id: bobNote, type: 'Note' } })).toMatch(
        /not on the sender server/
      );
      expect(await refusalReason({ type, actor: MALLORY, object: bobNote })).toMatch(/not on the sender server/);
      expect(await refusalReason({ type, actor: MALLORY, object: [`${MALLORY}/notes/1`, { id: bobNote }] })).toMatch(
        /not on the sender server/
      );
    }
    // The transient notes of this Pod's canonical bridge, for a Create only.
    const bridgeNote = `${BASE}_bridge/canonical/intent-1#note`;
    const bsky = 'https://bsky.app/profile/did%3Aplc%3Aabc';
    expect(
      await refusalReason({ type: 'Create', actor: bsky, object: { id: bridgeNote, type: 'Note' } }, storedOnAlicePod)
    ).toBeNull();
    expect(
      await refusalReason({ type: 'Update', actor: bsky, object: { id: bridgeNote, type: 'Note' } }, storedOnAlicePod)
    ).toMatch(/not on the sender server/);
    expect(
      await refusalReason(
        { type: 'Create', actor: bsky, object: { id: `${BASE}_bridge/canonical/intent-1`, type: 'Note' } },
        storedOnAlicePod
      )
    ).toMatch(/not on the sender server/);
    // An actor updating or deleting itself; an embedded object without an id.
    expect(await refusalReason({ type: 'Update', actor: BOB, object: { id: BOB, type: 'Person' } })).toBeNull();
    expect(await refusalReason({ type: 'Delete', actor: BOB, object: BOB })).toBeNull();
    expect(await refusalReason({ type: 'Create', actor: BOB, object: { type: 'Note', content: 'hi' } })).toBeNull();
  });
});

/**
 * A broker running SemApps' real activitypub.follow and activitypub.reply services and the real side-effects
 * matcher/runner (runInboxProcessor), with in-memory stand-ins for the services they call.
 */
async function createPod({ guard = true }: { guard?: boolean } = {}) {
  const collections = new Map<string, Set<string>>();
  const logger = { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() };
  const outboxPosts: JsonLdDocument[] = [];
  const tripleStoreUpdates: string[] = [];
  const items = (uri: string) => {
    if (!collections.has(uri)) collections.set(uri, new Set());
    return collections.get(uri)!;
  };

  const broker = new ServiceBroker({
    logger: false,
    // Services start as soon as their dependencies do, not on the default 1 s polling interval.
    dependencyInterval: 5,
    middlewares: guard ? [UndoOwnershipMiddleware({ logger })] : []
  });

  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the queues are left out of the service.
  const { queues, ...sideEffectsSchema } = SideEffectsService;
  broker.createService({ ...sideEffectsSchema, settings: { podProvider: false } });
  broker.createService({
    name: 'activitypub.collections-registry',
    actions: {
      register() {},
      createAndAttachCollection(ctx: ActionContext) {
        return `${ctx.params.objectUri}/replies`;
      }
    }
  });
  broker.createService({
    name: 'activitypub.collection',
    actions: {
      add(ctx: ActionContext) {
        items(ctx.params.collectionUri).add(ctx.params.item);
      },
      remove(ctx: ActionContext) {
        items(ctx.params.collectionUri).delete(ctx.params.item);
      },
      includes(ctx: ActionContext) {
        return items(ctx.params.collectionUri).has(ctx.params.itemUri);
      }
    }
  });
  broker.createService({
    name: 'activitypub.actor',
    actions: {
      get(ctx: ActionContext) {
        const uri = ctx.params.actorUri;
        return { id: uri, followers: followers(uri), following: following(uri), outbox: `${uri}/outbox` };
      }
    }
  });
  broker.createService({
    name: 'activitypub.activity',
    actions: {
      get(ctx: ActionContext) {
        const activity = ALICE_SENT[ctx.params.resourceUri];
        if (!activity) throw new Error(`Not found ${ctx.params.resourceUri}`);
        return activity;
      }
    }
  });
  broker.createService({
    name: 'activitypub.outbox',
    actions: {
      post(ctx: ActionContext) {
        outboxPosts.push(ctx.params);
      }
    }
  });
  broker.createService({
    name: 'triplestore',
    actions: {
      update(ctx: ActionContext) {
        tripleStoreUpdates.push(ctx.params.query);
      }
    }
  });
  broker.createService({ ...FollowService, settings: { ...FollowService.settings, baseUri: BASE } });
  broker.createService({ ...ReplyService, settings: { ...ReplyService.settings, baseUri: BASE } });

  await broker.start();
  const sideEffects = broker.getLocalService('activitypub.side-effects');

  // As activitypub.side-effects.processInbox does for one recipient: every inbox processor, in order.
  async function receive(activity: JsonLdDocument, recipientUri: string, stored: JsonLdDocument = {}) {
    const fetcher = async (uri: string) => stored[uri] || ALICE_SENT[uri] || false;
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
  async function emit(activity: JsonLdDocument, stored: JsonLdDocument = {}) {
    const fetcher = async (uri: string) => stored[uri] || false;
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

  return { broker, collections, items, logger, outboxPosts, tripleStoreUpdates, receive, emit };
}

describe('UndoOwnershipMiddleware with the SemApps follow and reply services', () => {
  // Cleared after each test; every test sets it first, through podWithFollows.
  let pod: Awaited<ReturnType<typeof createPod>>;

  afterEach(async () => {
    delete process.env[ENV];
    if (pod) await pod.broker.stop();
    pod = undefined as unknown as typeof pod;
  });

  async function podWithFollows(options?: { guard?: boolean }) {
    pod = await createPod(options);
    pod.items(followers(ALICE)).add(BOB);
    pod.items(following(ALICE)).add(CAROL);
    return pod;
  }

  describe('Undo', () => {
    test('without the guard, a forged Undo{Follow} removes another actor from the followers (the hole)', async () => {
      await podWithFollows({ guard: false });
      await pod.receive({ id: `${MALLORY}/undo/1`, type: 'Undo', actor: MALLORY, object: follow(BOB, ALICE) }, ALICE);
      expect(pod.items(followers(ALICE)).has(BOB)).toBe(false);
    });

    test('a forged Undo{Follow} naming a victim is refused and logged', async () => {
      await podWithFollows();
      await pod.receive({ id: `${MALLORY}/undo/1`, type: 'Undo', actor: MALLORY, object: follow(BOB, ALICE) }, ALICE);
      expect(pod.items(followers(ALICE)).has(BOB)).toBe(true);
      expect(pod.logger.warn).toHaveBeenCalledWith(
        expect.stringContaining('ignored an activity'),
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
      const stored = ALICE_SENT[ALICE_FOLLOWS_CAROL];
      await pod.receive({ type: 'Undo', actor: MALLORY, object: accept(MALLORY, stored) }, ALICE);
      await pod.receive({ type: 'Undo', actor: MALLORY, object: accept(null, follow(ALICE, CAROL)) }, ALICE);
      expect(pod.items(following(ALICE)).has(CAROL)).toBe(true);
    });

    test('a genuine Undo{Follow} from the follower removes it', async () => {
      await podWithFollows();
      await pod.receive({ type: 'Undo', actor: BOB, object: follow(BOB, ALICE, { id: `${BOB}/follows/1` }) }, ALICE);
      expect(pod.items(followers(ALICE)).has(BOB)).toBe(false);
      expect(pod.logger.warn).not.toHaveBeenCalled();
    });

    test('a genuine Undo{Accept{Follow}} from the followed account removes the following', async () => {
      await podWithFollows();
      await pod.receive({ type: 'Undo', actor: CAROL, object: accept(CAROL, ALICE_SENT[ALICE_FOLLOWS_CAROL]) }, ALICE);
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
  });

  describe('Accept / Reject', () => {
    test('without the guard, a forged Accept{Follow} adds a following the user never asked for (the hole)', async () => {
      await podWithFollows({ guard: false });
      await pod.receive(accept(MALLORY, follow(ALICE, MALLORY)), ALICE);
      expect(pod.items(following(ALICE)).has(MALLORY)).toBe(true);
    });

    test('a forged Accept{Follow} is refused: no stored Follow, or a Follow sent to someone else', async () => {
      await podWithFollows();
      pod.items(following(ALICE)).delete(CAROL);
      // A Follow Alice never sent.
      await pod.receive(accept(MALLORY, follow(ALICE, MALLORY)), ALICE);
      await pod.receive(accept(MALLORY, follow(ALICE, MALLORY, { id: `${ALICE}/data/made-up` })), ALICE);
      // Alice's real Follow of Carol (still pending), answered by Mallory, embedded and by id.
      await pod.receive(accept(MALLORY, ALICE_SENT[ALICE_FOLLOWS_CAROL]), ALICE);
      await pod.receive(accept(MALLORY, ALICE_FOLLOWS_CAROL), ALICE);
      // Mallory serves, from her own server, a Follow that claims to be Alice's.
      const forgedId = 'https://evil.example/follows/2';
      await pod.receive(accept(MALLORY, forgedId), ALICE, { [forgedId]: follow(ALICE, MALLORY, { id: forgedId }) });
      // Carol's Accept claiming another object than the Follow Alice sent her.
      await pod.receive(accept(CAROL, { ...ALICE_SENT[ALICE_FOLLOWS_CAROL], object: MALLORY }), ALICE);

      expect([...pod.items(following(ALICE))]).toEqual([]);
      expect(pod.logger.warn).toHaveBeenCalledTimes(6);
    });

    test('a genuine Accept{Follow}, embedded or by id, adds the following', async () => {
      await podWithFollows();
      pod.items(following(ALICE)).delete(CAROL);
      await pod.receive(accept(CAROL, ALICE_SENT[ALICE_FOLLOWS_CAROL]), ALICE);
      expect(pod.items(following(ALICE)).has(CAROL)).toBe(true);

      pod.items(following(ALICE)).delete(CAROL);
      await pod.receive(accept(CAROL, ALICE_FOLLOWS_CAROL), ALICE);
      expect(pod.items(following(ALICE)).has(CAROL)).toBe(true);

      // A Follow of a collection, accepted by the collection's owner.
      await pod.receive(accept(BOB, ALICE_SENT[ALICE_FOLLOWS_BOB_BLOCKED]), ALICE);
      expect(pod.items(following(ALICE)).has(BOB_BLOCKED)).toBe(true);
      expect(pod.logger.warn).not.toHaveBeenCalled();
    });

    test("a local user's Accept, delivered locally, still works", async () => {
      await podWithFollows();
      // Dave's Pod received Alice's Follow and answers it from Dave's outbox, as SemApps' follow handler does.
      await pod.receive(follow(ALICE, DAVE, { id: ALICE_FOLLOWS_DAVE, to: DAVE }), DAVE);
      const [acceptFromDave] = pod.outboxPosts;
      expect(acceptFromDave).toMatchObject({ type: 'Accept', actor: DAVE });
      // eslint-disable-next-line @typescript-eslint/no-unused-vars -- collectionUri is the outbox's, not the activity's.
      const { collectionUri, ...activity } = acceptFromDave!;
      await pod.receive(activity, ALICE);
      expect(pod.items(following(ALICE)).has(DAVE)).toBe(true);
      expect(pod.logger.warn).not.toHaveBeenCalled();
    });
  });

  describe('Create / Delete of objects', () => {
    const aliceNote = `${ALICE}/data/note-1`;
    const bobReply = 'https://remote.example/users/bob/notes/reply-1';

    test("a forged Delete of someone else's note is refused; the author's own Delete goes through", async () => {
      await podWithFollows();
      const deleteOf = (actor: string) => ({
        type: 'Delete',
        actor,
        object: { id: bobReply, type: 'Tombstone', formerType: 'as:Note' }
      });
      await pod.receive(deleteOf(MALLORY), ALICE);
      expect(pod.tripleStoreUpdates).toHaveLength(0);
      await pod.receive(deleteOf(BOB), ALICE);
      expect(pod.tripleStoreUpdates).toHaveLength(1);
      expect(pod.tripleStoreUpdates[0]).toContain(bobReply);
    });

    test("a Create claiming someone else's note is refused; the author's own reply is filed", async () => {
      await podWithFollows();
      const createOf = (actor: string, id: string) => ({
        type: 'Create',
        actor,
        object: { id, type: 'Note', inReplyTo: aliceNote, attributedTo: actor }
      });
      await pod.receive(createOf(MALLORY, bobReply), ALICE);
      expect(pod.items(`${aliceNote}/replies`).has(bobReply)).toBe(false);
      await pod.receive(createOf(BOB, bobReply), ALICE);
      expect(pod.items(`${aliceNote}/replies`).has(bobReply)).toBe(true);
    });
  });

  test("a local user's outgoing unfollow still works, in the outbox and in a local recipient's inbox", async () => {
    await podWithFollows();
    pod.items(following(ALICE)).add(DAVE);
    pod.items(followers(DAVE)).add(ALICE);

    // Remote followee: only the outbox side effect runs on this Pod.
    await pod.emit({ type: 'Undo', actor: ALICE, object: follow(ALICE, CAROL) });
    expect(pod.items(following(ALICE)).has(CAROL)).toBe(false);

    // Local followee: the outbox side effect, then local delivery to Dave's inbox.
    const undo = { type: 'Undo', actor: ALICE, object: follow(ALICE, DAVE) };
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
    const forged = { type: 'Undo', actor: MALLORY, object: follow(BOB, ALICE) };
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
    await pod.receive(follow(MALLORY, ALICE), ALICE);
    expect(pod.items(followers(ALICE)).has(MALLORY)).toBe(true);
    expect(pod.outboxPosts).toHaveLength(1);
  });

  test(`${ENV}=false turns the check off`, async () => {
    await podWithFollows();
    process.env[ENV] = 'false';
    await pod.receive({ type: 'Undo', actor: MALLORY, object: follow(BOB, ALICE) }, ALICE);
    await pod.receive(accept(MALLORY, follow(ALICE, MALLORY)), ALICE);
    expect(pod.items(followers(ALICE)).has(BOB)).toBe(false);
    expect(pod.items(following(ALICE)).has(MALLORY)).toBe(true);
  });
});

test('is registered on every broker in moleculer.config.js', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'moleculer.config.js'), 'utf8');
  expect(source).toMatch(/require\('\.\/middlewares\/undo-ownership\.mts'\)/);
  // Registered outside createPodCellMiddlewares, so distributed groups that run inbox handlers get it too.
  const globalSection = source.slice(source.indexOf('const middlewares = fabric.serviceGroup'));
  expect(globalSection).toMatch(/middlewares\.push\(UndoOwnershipMiddleware\(\)\)/);
});
