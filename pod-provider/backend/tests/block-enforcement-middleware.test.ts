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

import type { Context, Endpoint, ServiceBroker as Broker } from 'moleculer';

const { BlockEnforcementMiddleware } = require('../middlewares/block-enforcement.mts');
const {
  ActivityPubBlockEnforcementService: serviceDefinition
} = require('../services/activitypub-block-enforcement.service.mts');
const { createFakePodCall, createFakePodState } = require('./fixtures/block-enforcement-fake-pod');

const BASE = 'https://pod.example';
const ALICE = `${BASE}/alice`; // blocked Mallory
const BOB = `${BASE}/bob`; // blocked nobody
const MALLORY = 'https://evil.example/users/mallory';
const CAROL = 'https://good.example/users/carol';

/** A JSON-LD object or activity. */
type JsonLd = Record<string, unknown>;

interface HarnessOptions {
  blockedBy?: Record<string, string[]>;
  objects?: Record<string, JsonLd>;
  digestValid?: boolean;
}

/** The fake broker's call(); params are each action's own shape. */
type BrokerCall = jest.Mock<Promise<unknown>, [action: string, params: any, opts?: unknown]>;

type Harness = ReturnType<typeof createHarness>;

/**
 * The real activitypub.block-enforcement service behind a fake broker, over a triplestore where
 * `blockedBy[owner]` lists the actors in each owner's blocked collection (ALICE and BOB are accounts here).
 */
function createHarness({ blockedBy = { [ALICE]: [MALLORY] }, objects = {}, digestValid = true }: HarnessOptions = {}) {
  const state = createFakePodState({ blockedBy: { [BOB]: [], ...blockedBy } });
  const logger = { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() };
  const service = {
    name: serviceDefinition.name,
    settings: { ...serviceDefinition.settings, baseUrl: BASE },
    logger,
    ...serviceDefinition.methods
  };
  serviceDefinition.created.call(service);
  const fakePod = createFakePodCall(state);

  const podCall = jest.fn(async (action: string, params: any) => {
    if (action === 'blocked-list-members.among') return { lists: 0, blocked: [], settled: true };
    if (action.startsWith('triplestore.') || action.startsWith('auth.account.')) return fakePod(action, params);
    if (action === 'activitypub.actor.get') {
      return { id: params.actorUri, outbox: `${params.actorUri}/outbox` };
    }
    if (action === 'activitypub.outbox.post') return { id: `${params.actor}/activity`, ...params };
    if (action === 'ldp.remote.get' || action === 'ldp.resource.get') {
      if (objects[params.resourceUri]) return objects[params.resourceUri];
      throw new Error(`not found ${params.resourceUri}`);
    }
    if (action === 'signature.verifyDigest') return digestValid;
    throw new Error(`unexpected call ${action}`);
  });

  const broker: { logger: typeof logger; call: BrokerCall } = {
    logger,
    call: jest.fn(async (action: string, params: any) => {
      if (action.startsWith('activitypub.block-enforcement.')) {
        const name = action.slice('activitypub.block-enforcement.'.length);
        const ctx = { params, meta: {}, call: podCall, broadcast: jest.fn() };
        return serviceDefinition.actions[name].handler.call(service, ctx);
      }
      return podCall(action, params);
    })
  };
  const middleware = BlockEnforcementMiddleware();
  return { state, service, broker, podCall, logger, middleware };
}

function queriesRun(harness: Harness) {
  return harness.state.queries.length;
}

function rejectsPosted(podCall: Harness['podCall']) {
  return podCall.mock.calls
    .filter(([action, params]) => action === 'activitypub.outbox.post' && params.type === 'Reject')
    .map(([, params]) => params);
}

function activityFrom(actor: string, type: string, extra: JsonLd = {}) {
  return { id: `${actor}/activities/${type.toLowerCase()}-1`, type, actor, ...extra };
}

describe('BlockEnforcementMiddleware', () => {
  const env = process.env.POD_BLOCK_ENFORCEMENT;
  afterEach(() => {
    if (env === undefined) delete process.env.POD_BLOCK_ENFORCEMENT;
    else process.env.POD_BLOCK_ENFORCEMENT = env;
  });

  describe('activitypub.inbox.post', () => {
    function inboxPost(harness: Harness, activity: JsonLd, meta = {}) {
      const next = jest.fn(async () => 'stored');
      const handler = harness.middleware.localAction(next, { name: 'activitypub.inbox.post' });
      const ctx = {
        params: { collectionUri: `${ALICE}/inbox`, ...activity },
        meta: { webId: activity.actor, skipSignatureValidation: true, ...meta },
        broker: harness.broker
      };
      return { next, result: handler(ctx), ctx };
    }

    test.each(['Create', 'Like', 'Announce'])(
      'a %s from a blocked actor is dropped before anything runs',
      async type => {
        const harness = createHarness();
        const { next, result } = inboxPost(harness, activityFrom(MALLORY, type, { object: `${ALICE}/note-1` }));
        await expect(result).resolves.toBeUndefined();
        expect(next).not.toHaveBeenCalled();
        expect(rejectsPosted(harness.podCall)).toEqual([]);
      }
    );

    test('the same activity from someone else goes through', async () => {
      const harness = createHarness();
      const { next, result } = inboxPost(harness, activityFrom(CAROL, 'Create', { object: `${CAROL}/note-1` }));
      await expect(result).resolves.toBe('stored');
      expect(next).toHaveBeenCalledTimes(1);
    });

    test.each([
      ['Delete', { object: 'https://evil.example/notes/1' }],
      ['Undo', { object: 'https://evil.example/likes/1' }],
      ['Undo', { object: { id: 'https://evil.example/likes/2', type: 'Like', actor: MALLORY, object: `${ALICE}/n` } }],
      ['Update', { object: MALLORY }]
    ])('a %s from a blocked actor is still processed (no check needed)', async (type, extra) => {
      const harness = createHarness();
      const { next, result } = inboxPost(harness, activityFrom(MALLORY, type, extra));
      await expect(result).resolves.toBe('stored');
      expect(next).toHaveBeenCalledTimes(1);
      expect(queriesRun(harness)).toBe(0);
    });

    test('an Update of something other than their own actor is dropped', async () => {
      const harness = createHarness();
      const { next, result } = inboxPost(
        harness,
        activityFrom(MALLORY, 'Update', { object: 'https://evil.example/notes/1' })
      );
      await expect(result).resolves.toBeUndefined();
      expect(next).not.toHaveBeenCalled();
    });

    test('a Follow from a blocked actor gets a Reject and is never stored (no follower added)', async () => {
      const harness = createHarness();
      const follow: JsonLd = {
        '@context': 'https://www.w3.org/ns/activitystreams',
        ...activityFrom(MALLORY, 'Follow')
      };
      follow.object = ALICE;
      const { next, result } = inboxPost(harness, follow);
      await expect(result).resolves.toBeUndefined();
      expect(next).not.toHaveBeenCalled();
      expect(rejectsPosted(harness.podCall)).toEqual([
        expect.objectContaining({
          collectionUri: `${ALICE}/outbox`,
          actor: ALICE,
          type: 'Reject',
          to: MALLORY,
          object: expect.objectContaining({ type: 'Follow', actor: MALLORY, object: ALICE })
        })
      ]);
    });

    test('when the check fails the activity is held with a 503, for the sender to try again', async () => {
      const harness = createHarness();
      harness.state.queryError = new Error('triplestore down');
      const { next, result } = inboxPost(harness, activityFrom(MALLORY, 'Create', { object: 'x' }));
      await expect(result).rejects.toMatchObject({ code: 503 });
      expect(next).not.toHaveBeenCalled();
      expect(harness.logger.warn).toHaveBeenCalled();
      harness.state.queryError = null;
      const again = inboxPost(harness, activityFrom(CAROL, 'Create', { object: 'x' }));
      await expect(again.result).resolves.toBe('stored');
    });

    test('a check that fails once is asked again before anything is held', async () => {
      const harness = createHarness();
      harness.state.queryError = new Error('triplestore restarting');
      const { broker } = harness;
      const { call } = broker;
      broker.call = jest.fn(async (...args) => {
        const answer = await call(...args);
        harness.state.queryError = null;
        return answer;
      });
      const { next, result } = inboxPost(harness, activityFrom(MALLORY, 'Create', { object: 'x' }));
      await expect(result).resolves.toBeUndefined();
      expect(next).not.toHaveBeenCalled();
    });

    test('a sender may always take back what they sent, checked or not', async () => {
      const harness = createHarness();
      harness.state.queryError = new Error('triplestore down');
      const { result } = inboxPost(harness, activityFrom(MALLORY, 'Delete', { object: 'https://evil.example/n/1' }));
      await expect(result).resolves.toBe('stored');
    });

    test('an actor that is not the verified poster is left to inbox.post to refuse', async () => {
      const harness = createHarness();
      const { next, result } = inboxPost(harness, activityFrom(MALLORY, 'Create'), { webId: CAROL });
      await expect(result).resolves.toBe('stored');
      expect(next).toHaveBeenCalledTimes(1);
      expect(queriesRun(harness)).toBe(0);
    });

    test('the off switch disables the check', async () => {
      process.env.POD_BLOCK_ENFORCEMENT = 'false';
      const harness = createHarness();
      const { next, result } = inboxPost(harness, activityFrom(MALLORY, 'Create'));
      await expect(result).resolves.toBe('stored');
      expect(next).toHaveBeenCalledTimes(1);
      expect(harness.broker.call).not.toHaveBeenCalled();
    });

    test.each([
      ['Follow', 'Undo'],
      ['Undo', 'Follow'],
      ['Delete', 'Create'],
      ['Update', 'Like']
    ])('a multi-type %s+%s from a blocked actor is dropped (every type must be exempt)', async (a, b) => {
      const harness = createHarness();
      const activity = { ...activityFrom(MALLORY, 'Follow'), type: [a, b], object: MALLORY };
      const { next, result } = inboxPost(harness, activity);
      await expect(result).resolves.toBeUndefined();
      expect(next).not.toHaveBeenCalled();
    });

    test('an Undo of someone else’s activity from a blocked actor is dropped', async () => {
      const harness = createHarness();
      const forged = activityFrom(MALLORY, 'Undo', {
        object: { id: `${CAROL}/follows/1`, type: 'Follow', actor: CAROL, object: ALICE }
      });
      const byId = activityFrom(MALLORY, 'Undo', { object: `${CAROL}/follows/1` });
      for (const activity of [forged, byId]) {
        const { next, result } = inboxPost(harness, activity);
        // eslint-disable-next-line no-await-in-loop
        await expect(result).resolves.toBeUndefined();
        expect(next).not.toHaveBeenCalled();
      }
    });

    test('Undo{Accept{Follow}} is exempt only from the actor who was followed', async () => {
      const harness = createHarness();
      const own = activityFrom(MALLORY, 'Undo', {
        object: { type: 'Accept', actor: MALLORY, object: { type: 'Follow', actor: ALICE, object: MALLORY } }
      });
      const notOwn = activityFrom(MALLORY, 'Undo', {
        object: { type: 'Accept', actor: MALLORY, object: { type: 'Follow', actor: ALICE, object: CAROL } }
      });
      const kept = inboxPost(harness, own);
      await expect(kept.result).resolves.toBe('stored');
      const dropped = inboxPost(harness, notOwn);
      await expect(dropped.result).resolves.toBeUndefined();
    });

    test('an activity from someone else that carries a blocked actor’s post is dropped', async () => {
      const harness = createHarness();
      const relayed = activityFrom(CAROL, 'Announce', {
        object: { id: `${MALLORY}/notes/1`, type: 'Note', attributedTo: MALLORY }
      });
      const grouped = activityFrom(CAROL, 'Announce', {
        object: { type: 'Create', actor: CAROL, object: { type: 'Note', attributedTo: { id: MALLORY } } }
      });
      for (const activity of [relayed, grouped]) {
        const { next, result } = inboxPost(harness, activity);
        // eslint-disable-next-line no-await-in-loop
        await expect(result).resolves.toBeUndefined();
        expect(next).not.toHaveBeenCalled();
      }
    });

    test('an Announce of a blocked actor’s post given by id is dropped once the post is fetched', async () => {
      const note = `${MALLORY}/notes/2`;
      const harness = createHarness({ objects: { [note]: { id: note, type: 'Note', attributedTo: MALLORY } } });
      const { next, result } = inboxPost(harness, activityFrom(CAROL, 'Announce', { object: note }));
      await expect(result).resolves.toBeUndefined();
      expect(next).not.toHaveBeenCalled();

      // Bob blocks nobody: his copy is stored without fetching anything.
      const bobHarness = createHarness({ objects: { [note]: { id: note, type: 'Note', attributedTo: MALLORY } } });
      const next2 = jest.fn(async () => 'stored');
      const handler = bobHarness.middleware.localAction(next2, { name: 'activitypub.inbox.post' });
      await expect(
        handler({
          params: { collectionUri: `${BOB}/inbox`, ...activityFrom(CAROL, 'Announce', { object: note }) },
          meta: { webId: CAROL, skipSignatureValidation: true },
          broker: bobHarness.broker
        })
      ).resolves.toBe('stored');
      expect(bobHarness.podCall).not.toHaveBeenCalledWith('ldp.remote.get', expect.anything());
    });

    test.each([
      ['an id-only node', (note: string) => ({ id: note })],
      ['an id-only node with a type', (note: string) => ({ id: note, type: 'Note' })],
      ['a one-item array', (note: string) => [{ id: note }]]
    ])('an Announce of a blocked actor’s post given as %s is dropped too', async (_label, wrap) => {
      const note = `${MALLORY}/notes/3`;
      const harness = createHarness({ objects: { [note]: { id: note, type: 'Note', attributedTo: MALLORY } } });
      const { next, result } = inboxPost(harness, activityFrom(CAROL, 'Announce', { object: wrap(note) }));
      await expect(result).resolves.toBeUndefined();
      expect(next).not.toHaveBeenCalled();
    });

    test('an Announce of a Create given by id that embeds a blocked actor’s Note is dropped', async () => {
      // A relay Carol does not block announces, by id, a Create whose actor is not blocked either.
      const create = 'https://relay-source.example/activities/create-1';
      const embedded = {
        [create]: {
          id: create,
          type: 'Create',
          actor: CAROL,
          object: { id: `${MALLORY}/notes/3`, type: 'Note', attributedTo: MALLORY }
        }
      };
      // The same with the Note's author as an embedded actor object.
      const embeddedActor = {
        [create]: {
          id: create,
          type: 'Create',
          actor: CAROL,
          object: { id: `${MALLORY}/notes/3`, type: 'Note', attributedTo: { id: MALLORY, type: 'Person' } }
        }
      };
      // The Create names its Note by id too: that is fetched as well.
      const note = `${MALLORY}/notes/4`;
      const byId = {
        [create]: { id: create, type: 'Create', actor: CAROL, object: note },
        [note]: { id: note, type: 'Note', attributedTo: MALLORY }
      };
      // The Create names its Note by a typed id-only node, or a one-item array of one: fetched as well.
      const typedNode = {
        [create]: { id: create, type: 'Create', actor: CAROL, object: { id: note, type: 'Note' } },
        [note]: { id: note, type: 'Note', attributedTo: MALLORY }
      };
      const arrayNode = {
        [create]: { id: create, type: 'Create', actor: CAROL, object: [{ id: note, type: 'Note' }] },
        [note]: { id: note, type: 'Note', attributedTo: MALLORY }
      };
      for (const objects of [embedded, embeddedActor, byId, typedNode, arrayNode]) {
        const harness = createHarness({ objects });
        const { next, result } = inboxPost(harness, activityFrom(CAROL, 'Announce', { object: create }));
        // eslint-disable-next-line no-await-in-loop
        await expect(result).resolves.toBeUndefined();
        expect(next).not.toHaveBeenCalled();
      }
    });

    test('an Announce of a Create given by id by someone not blocked, of their own Note, is stored', async () => {
      const create = `${CAROL}/activities/create-2`;
      const note = `${CAROL}/notes/5`;
      const harness = createHarness({
        objects: {
          [create]: { id: create, type: 'Create', actor: CAROL, object: note },
          [note]: { id: note, type: 'Note', attributedTo: CAROL }
        }
      });
      const { next, result } = inboxPost(harness, activityFrom(CAROL, 'Announce', { object: create }));
      await expect(result).resolves.toBe('stored');
      expect(next).toHaveBeenCalledTimes(1);
    });

    test.each([
      ['a typed id-only node', (note: string) => ({ id: note, type: 'Note' })],
      ['a bare id', (note: string) => note],
      ['a one-item array', (note: string) => [{ id: note }]]
    ])(
      'an Announce of an embedded Create whose actor is not blocked, of a blocked actor’s Note given as %s, is dropped',
      async (_label, wrap) => {
        // A relay Carol does not block announces an embedded Create by someone she does not block either; only the
        // Note it names by reference is Mallory's.
        const note = `${MALLORY}/notes/6`;
        const harness = createHarness({ objects: { [note]: { id: note, type: 'Note', attributedTo: MALLORY } } });
        const announce = activityFrom(CAROL, 'Announce', {
          object: {
            id: 'https://relay-source.example/activities/create-3',
            type: 'Create',
            actor: CAROL,
            object: wrap(note)
          }
        });
        const { next, result } = inboxPost(harness, announce);
        await expect(result).resolves.toBeUndefined();
        expect(next).not.toHaveBeenCalled();
      }
    );

    test('an Announce of an embedded Create of a Note by someone not blocked, given by id, is stored', async () => {
      const note = `${CAROL}/notes/7`;
      const harness = createHarness({ objects: { [note]: { id: note, type: 'Note', attributedTo: CAROL } } });
      const announce = activityFrom(CAROL, 'Announce', {
        object: { id: `${CAROL}/activities/create-4`, type: 'Create', actor: CAROL, object: note }
      });
      const { next, result } = inboxPost(harness, announce);
      await expect(result).resolves.toBe('stored');
      expect(next).toHaveBeenCalledTimes(1);
    });

    test('over HTTP, nothing is done for a blocked sender until the body digest verifies', async () => {
      const follow = activityFrom(MALLORY, 'Follow', { object: ALICE });
      const httpMeta = { skipSignatureValidation: false, rawBody: '{}', originalHeaders: { digest: 'x' } };

      const tampered = createHarness({ digestValid: false });
      const refused = inboxPost(tampered, follow, httpMeta);
      // Left to inbox.post, which refuses it (401) on the same digest.
      await expect(refused.result).resolves.toBe('stored');
      expect(refused.next).toHaveBeenCalledTimes(1);
      expect(rejectsPosted(tampered.podCall)).toEqual([]);

      const genuine = createHarness({ digestValid: true });
      const dropped = inboxPost(genuine, follow, httpMeta);
      await expect(dropped.result).resolves.toBeUndefined();
      expect(rejectsPosted(genuine.podCall)).toHaveLength(1);
      expect(genuine.podCall).toHaveBeenCalledWith('signature.verifyDigest', { body: '{}', headers: { digest: 'x' } });
    });

    test('a Follow of something other than the owner is dropped but not rejected', async () => {
      const harness = createHarness();
      const follow = activityFrom(MALLORY, 'Follow', { object: `${ALICE}/collections/blocked` });
      const { result } = inboxPost(harness, follow);
      await expect(result).resolves.toBeUndefined();
      expect(rejectsPosted(harness.podCall)).toEqual([]);
    });

    test('a redelivered Follow is rejected once', async () => {
      const harness = createHarness();
      const follow = activityFrom(MALLORY, 'Follow', { object: ALICE });
      await inboxPost(harness, follow).result;
      await inboxPost(harness, follow).result;
      expect(rejectsPosted(harness.podCall)).toHaveLength(1);
    });

    test('the answer is cached: a second delivery costs no query', async () => {
      const harness = createHarness();
      await inboxPost(harness, activityFrom(MALLORY, 'Create')).result;
      await inboxPost(harness, activityFrom(MALLORY, 'Like')).result;
      expect(queriesRun(harness)).toBe(1);
    });
  });

  describe('apdm.inbound-batch.deliver (sidecar once-per-post handover)', () => {
    function deliver(harness: Harness, activity: JsonLd, collectionUris: string[]) {
      const next = jest.fn(async (ctx: { params: { collectionUris: string[] } }) => ({
        batched: true,
        results: ctx.params.collectionUris.map(targetInbox => ({ targetInbox, status: 202 }))
      }));
      const handler = harness.middleware.localAction(next, { name: 'apdm.inbound-batch.deliver' });
      const ctx = {
        params: { collectionUris, activity },
        meta: { webId: activity.actor, skipSignatureValidation: true },
        broker: harness.broker
      };
      return { next, result: handler(ctx) };
    }

    test('inboxes whose owner blocked the actor are dropped and acknowledged; the others are delivered', async () => {
      const harness = createHarness();
      const { next, result } = deliver(harness, activityFrom(MALLORY, 'Announce', { object: 'x' }), [
        `${ALICE}/inbox`,
        `${BOB}/inbox`
      ]);
      await expect(result).resolves.toEqual({
        batched: true,
        results: [
          { targetInbox: `${BOB}/inbox`, status: 202 },
          { targetInbox: `${ALICE}/inbox`, status: 202 }
        ]
      });
      expect(next).toHaveBeenCalledTimes(1);
      expect(next.mock.calls[0]![0].params.collectionUris).toEqual([`${BOB}/inbox`]);
    });

    test('when every recipient blocked the actor nothing is delivered', async () => {
      const harness = createHarness({ blockedBy: { [ALICE]: [MALLORY], [BOB]: [MALLORY] } });
      const { next, result } = deliver(harness, activityFrom(MALLORY, 'Create'), [`${ALICE}/inbox`, `${BOB}/inbox`]);
      await expect(result).resolves.toEqual({
        batched: true,
        results: [
          { targetInbox: `${ALICE}/inbox`, status: 202 },
          { targetInbox: `${BOB}/inbox`, status: 202 }
        ]
      });
      expect(next).not.toHaveBeenCalled();
    });

    test('a Follow is rejected for the owners who blocked the actor only', async () => {
      const harness = createHarness();
      const follow = activityFrom(MALLORY, 'Follow', { object: ALICE });
      await deliver(harness, follow, [`${ALICE}/inbox`, `${BOB}/inbox`]).result;
      expect(rejectsPosted(harness.podCall)).toEqual([expect.objectContaining({ actor: ALICE, to: MALLORY })]);
    });

    test('Delete and Undo go to every inbox', async () => {
      const harness = createHarness();
      for (const type of ['Delete', 'Undo']) {
        const { next, result } = deliver(harness, activityFrom(MALLORY, type, { object: `${MALLORY}/likes/1` }), [
          `${ALICE}/inbox`
        ]);
        await result;
        expect(next).toHaveBeenCalledTimes(1);
      }
      expect(queriesRun(harness)).toBe(0);
    });

    test('when the check fails for an inbox, that one is held and the others are delivered', async () => {
      const harness = createHarness();
      const { call } = harness.broker;
      harness.broker.call = jest.fn(async (action: string, params: any, opts?: unknown) => {
        if (!action.endsWith('.filterRecipients')) return call(action, params, opts);
        return { blocked: [], unknown: params.recipients.filter((uri: string) => uri === ALICE) };
      });
      const { next, result } = deliver(harness, activityFrom(MALLORY, 'Create'), [`${ALICE}/inbox`, `${BOB}/inbox`]);
      const { results } = await result;
      expect(next.mock.calls[0]![0].params.collectionUris).toEqual([`${BOB}/inbox`]);
      expect(results).toContainEqual(expect.objectContaining({ targetInbox: `${ALICE}/inbox`, status: 503 }));
    });

    test('the off switch disables the check', async () => {
      process.env.POD_BLOCK_ENFORCEMENT = 'false';
      const harness = createHarness();
      const { next, result } = deliver(harness, activityFrom(MALLORY, 'Create'), [`${ALICE}/inbox`]);
      await result;
      expect(next).toHaveBeenCalledTimes(1);
      expect(harness.broker.call).not.toHaveBeenCalled();
    });
  });

  describe('local fan-out (activitypub.outbox localPost / localPostToRecipient)', () => {
    const LOCAL_MALLORY = `${BASE}/mallory`;

    function wrapMethod(harness: Harness, name: string, next: (...args: any[]) => unknown) {
      return harness.middleware.localMethod(next, {
        name,
        service: { name: 'activitypub.outbox', broker: harness.broker, logger: harness.logger }
      });
    }

    test('localPost skips the recipients who blocked the actor', async () => {
      const harness = createHarness({ blockedBy: { [ALICE]: [LOCAL_MALLORY] } });
      const next = jest.fn(async recipients => ({ success: recipients, failures: [] }));
      const localPost = wrapMethod(harness, 'localPost', next);
      const activity = activityFrom(LOCAL_MALLORY, 'Create', { object: 'x' });

      await expect(localPost([ALICE, BOB], activity)).resolves.toEqual({ success: [BOB], failures: [] });
      expect(next).toHaveBeenCalledWith([BOB], activity);
    });

    test('localPost with only blocking recipients delivers nothing; a Follow is rejected', async () => {
      const harness = createHarness({ blockedBy: { [ALICE]: [LOCAL_MALLORY] } });
      const next = jest.fn();
      const localPost = wrapMethod(harness, 'localPost', next);

      await expect(localPost([ALICE], activityFrom(LOCAL_MALLORY, 'Follow', { object: ALICE }))).resolves.toEqual({
        success: [],
        failures: []
      });
      expect(next).not.toHaveBeenCalled();
      expect(rejectsPosted(harness.podCall)).toEqual([expect.objectContaining({ actor: ALICE, to: LOCAL_MALLORY })]);
    });

    test('localPostToRecipient (the job path) finishes without delivering, and without an error to retry', async () => {
      const harness = createHarness({ blockedBy: { [ALICE]: [LOCAL_MALLORY] } });
      const next = jest.fn();
      const localPostToRecipient = wrapMethod(harness, 'localPostToRecipient', next);

      await expect(localPostToRecipient(ALICE, activityFrom(LOCAL_MALLORY, 'Like'))).resolves.toBeUndefined();
      expect(next).not.toHaveBeenCalled();

      await localPostToRecipient(BOB, activityFrom(LOCAL_MALLORY, 'Like'));
      expect(next).toHaveBeenCalledTimes(1);
    });

    test('when the check fails the job fails, to run again', async () => {
      const harness = createHarness({ blockedBy: { [ALICE]: [LOCAL_MALLORY] } });
      harness.state.queryError = new Error('triplestore down');
      const next = jest.fn();
      const post = activityFrom(LOCAL_MALLORY, 'Like');
      await expect(wrapMethod(harness, 'localPostToRecipient', next)(ALICE, post)).rejects.toMatchObject({ code: 503 });
      await expect(wrapMethod(harness, 'localPost', next)([ALICE], post)).resolves.toEqual({
        success: [],
        failures: [ALICE]
      });
      expect(next).not.toHaveBeenCalled();
    });

    test('a Delete still reaches everyone', async () => {
      const harness = createHarness({ blockedBy: { [ALICE]: [LOCAL_MALLORY] } });
      const next = jest.fn(async () => 'ok');
      await wrapMethod(harness, 'localPostToRecipient', next)(ALICE, activityFrom(LOCAL_MALLORY, 'Delete'));
      expect(next).toHaveBeenCalledTimes(1);
    });

    test('other services and methods are not wrapped', () => {
      const harness = createHarness();
      const next = jest.fn();
      expect(harness.middleware.localMethod(next, { name: 'localPost', service: { name: 'other' } })).toBe(next);
      expect(
        harness.middleware.localMethod(next, { name: 'addToLocalInbox', service: { name: 'activitypub.outbox' } })
      ).toBe(next);
      expect(harness.middleware.localAction(next, { name: 'activitypub.outbox.post' })).toBe(next);
    });
  });

  describe('outbound recipients (activitypub.activity.getRecipients)', () => {
    function recipientsOf(harness: Harness, activity: JsonLd, expanded: string[]) {
      const next = jest.fn(async () => expanded);
      const handler = harness.middleware.localAction(next, { name: 'activitypub.activity.getRecipients' });
      return handler({ params: { activity }, meta: {}, broker: harness.broker });
    }

    test('a followers-only or public post never reaches a blocked follower', async () => {
      const harness = createHarness();
      const post = {
        id: `${ALICE}/notes/9`,
        type: 'Create',
        actor: ALICE,
        to: ['https://www.w3.org/ns/activitystreams#Public'],
        cc: [`${ALICE}/followers`]
      };
      await expect(recipientsOf(harness, post, [CAROL, MALLORY, BOB])).resolves.toEqual([CAROL, BOB]);
    });

    test('an actor the activity names directly still gets it (the Block, the Undo(Follow), a mention)', async () => {
      const harness = createHarness();
      const block = { id: `${ALICE}/block-1`, type: 'Block', actor: ALICE, object: MALLORY, to: MALLORY };
      await expect(recipientsOf(harness, block, [MALLORY])).resolves.toEqual([MALLORY]);
      const mention = { type: 'Create', actor: ALICE, to: [MALLORY], cc: [`${ALICE}/followers`] };
      await expect(recipientsOf(harness, mention, [MALLORY, CAROL])).resolves.toEqual([MALLORY, CAROL]);
    });

    test('a sender who blocks nobody, and a remote sender, cost one cached lookup and change nothing', async () => {
      const harness = createHarness({ blockedBy: {} });
      const post = { type: 'Create', actor: BOB, cc: [`${BOB}/followers`] };
      await expect(recipientsOf(harness, post, [CAROL, MALLORY])).resolves.toEqual([CAROL, MALLORY]);
      await expect(recipientsOf(harness, post, [CAROL, MALLORY])).resolves.toEqual([CAROL, MALLORY]);
      expect(queriesRun(harness)).toBe(1);
      const remote = { type: 'Create', actor: CAROL, cc: [`${CAROL}/followers`] };
      await expect(recipientsOf(harness, remote, [ALICE])).resolves.toEqual([ALICE]);
      expect(queriesRun(harness)).toBe(1);
    });

    test('when the filter fails, a public post reaches everyone and any other only those it names', async () => {
      const harness = createHarness();
      harness.state.queryError = new Error('triplestore down');
      const post = { type: 'Create', actor: ALICE, to: [CAROL], cc: [`${ALICE}/followers`] };
      await expect(recipientsOf(harness, post, [MALLORY, CAROL])).resolves.toEqual([CAROL]);
      const open = { ...post, to: ['https://www.w3.org/ns/activitystreams#Public'] };
      await expect(recipientsOf(harness, open, [MALLORY, CAROL])).resolves.toEqual([MALLORY, CAROL]);
    });

    test('the off switch keeps every recipient', async () => {
      process.env.POD_BLOCK_ENFORCEMENT = 'false';
      const harness = createHarness();
      const post = { type: 'Create', actor: ALICE, cc: [`${ALICE}/followers`] };
      await expect(recipientsOf(harness, post, [MALLORY])).resolves.toEqual([MALLORY]);
      expect(harness.broker.call).not.toHaveBeenCalled();
    });
  });

  describe('signed GET / HEAD on the pod (ldp.api.get / ldp.api.head)', () => {
    const ldpService = {
      getUriFromSlugParts: (slugParts: string[] | undefined, username: string | undefined) =>
        [BASE, ...(username ? [username] : []), ...(slugParts || [])].join('/')
    };

    function get(harness: Harness, meta: Record<string, unknown>, actionName = 'ldp.api.get') {
      const next = jest.fn(async () => ({ id: `${ALICE}/notes/1` }));
      const handler = harness.middleware.localAction(next, { name: actionName, service: ldpService });
      const ctx = { params: { slugParts: ['alice', 'notes', '1'] }, meta: { ...meta }, broker: harness.broker };
      return { next, ctx, result: handler(ctx) };
    }

    test('signed by an actor the owner blocked: answered like a missing resource', async () => {
      const harness = createHarness();
      const { next, ctx, result } = get(harness, { webId: MALLORY, httpSignatureActor: MALLORY });
      await expect(result).resolves.toBeUndefined();
      expect(next).not.toHaveBeenCalled();
      expect(ctx.meta.$statusCode).toBe(404);
      expect(ctx.meta.$statusMessage).toBe(`Resource not found ${ALICE}/notes/1`);
      expect(ctx.meta.$responseHeaders).toBeUndefined();
    });

    test('HEAD is answered the same way', async () => {
      const harness = createHarness();
      const { next, ctx, result } = get(harness, { webId: MALLORY, httpSignatureActor: MALLORY }, 'ldp.api.head');
      await result;
      expect(next).not.toHaveBeenCalled();
      expect(ctx.meta.$statusCode).toBe(404);
    });

    test('signed by someone else: served normally', async () => {
      const harness = createHarness();
      const { next, ctx, result } = get(harness, { webId: CAROL, httpSignatureActor: CAROL });
      await expect(result).resolves.toEqual({ id: `${ALICE}/notes/1` });
      expect(next).toHaveBeenCalledTimes(1);
      expect(ctx.meta.$statusCode).toBeUndefined();
    });

    test('unsigned: served normally, no check', async () => {
      const harness = createHarness();
      const { next, result } = get(harness, { webId: 'anon' });
      await result;
      expect(next).toHaveBeenCalledTimes(1);
      expect(harness.broker.call).not.toHaveBeenCalled();
    });

    test('a token-authenticated webId (no signature) is not treated as a signed fetch', async () => {
      const harness = createHarness();
      const { next, result } = get(harness, { webId: MALLORY });
      await result;
      expect(next).toHaveBeenCalledTimes(1);
      expect(harness.broker.call).not.toHaveBeenCalled();
    });

    test('an instance actor in the blocked collection is treated like any other actor', async () => {
      const instanceActor = 'https://evil.example/actor';
      const harness = createHarness({ blockedBy: { [ALICE]: [MALLORY, instanceActor] } });
      const { next, ctx, result } = get(harness, { webId: instanceActor, httpSignatureActor: instanceActor });
      await result;
      expect(next).not.toHaveBeenCalled();
      expect(ctx.meta.$statusCode).toBe(404);
    });

    test('a path that is no Pod is served without a query, and the answer is cached', async () => {
      const harness = createHarness();
      const handler = harness.middleware.localAction(
        jest.fn(async () => 'served'),
        { name: 'ldp.api.get', service: ldpService }
      );
      for (let i = 0; i < 3; i += 1) {
        const ctx = {
          params: { slugParts: ['.well-known', 'nodeinfo'] },
          meta: { webId: MALLORY, httpSignatureActor: MALLORY },
          broker: harness.broker
        };
        // eslint-disable-next-line no-await-in-loop
        await expect(handler(ctx)).resolves.toBe('served');
      }
      expect(queriesRun(harness)).toBe(0);
      expect(harness.state.accountLookups).toBe(1);
      expect(harness.logger.warn).not.toHaveBeenCalled();
    });

    test('the off switch serves normally', async () => {
      process.env.POD_BLOCK_ENFORCEMENT = 'false';
      const harness = createHarness();
      const { next, result } = get(harness, { webId: MALLORY, httpSignatureActor: MALLORY });
      await result;
      expect(next).toHaveBeenCalledTimes(1);
    });

    test('when the check fails the request is answered 503 and the failure is logged (debug)', async () => {
      const harness = createHarness();
      harness.state.queryError = new Error('triplestore down');
      const { next, result } = get(harness, { webId: MALLORY, httpSignatureActor: MALLORY });
      await expect(result).rejects.toMatchObject({ code: 503 });
      expect(next).not.toHaveBeenCalled();
      // Signed GETs are frequent: their failures are logged at debug level.
      expect(harness.logger.debug).toHaveBeenCalled();
      expect(harness.logger.warn).not.toHaveBeenCalled();
    });

    test("another owner's resources are served to the same signer", async () => {
      const harness = createHarness();
      const next = jest.fn(async () => 'bob note');
      const handler = harness.middleware.localAction(next, { name: 'ldp.api.get', service: ldpService });
      const ctx = {
        params: { slugParts: ['bob', 'notes', '1'] },
        meta: { webId: MALLORY, httpSignatureActor: MALLORY },
        broker: harness.broker
      };
      await expect(handler(ctx)).resolves.toBe('bob note');
    });
  });

  describe('inside a real Moleculer broker', () => {
    const { ServiceBroker } = require('moleculer');
    let broker: Broker;
    const stored: string[][] = [];

    beforeAll(async () => {
      broker = new ServiceBroker({ logger: false, middlewares: [BlockEnforcementMiddleware()] });
      broker.createService({
        name: 'activitypub.block-enforcement',
        actions: {
          filterRecipients: ctx => ({ blocked: ctx.params.recipients.filter((owner: string) => owner === ALICE) }),
          isBlocked: ctx => ctx.params.ownerUri === ALICE && ctx.params.actorUri === MALLORY,
          rejectFollow: () => ({ rejected: true })
        }
      });
      broker.createService({
        name: 'activitypub.inbox',
        actions: {
          post(ctx) {
            stored.push(['inbox', ctx.params.collectionUri]);
            return 'stored';
          }
        }
      });
      broker.createService({
        name: 'activitypub.outbox',
        actions: {
          deliverLocally(ctx) {
            return this.localPost(ctx.params.recipients, ctx.params.activity);
          }
        },
        methods: {
          localPost(recipients) {
            stored.push(['local', ...recipients]);
            return { success: recipients, failures: [] };
          }
        }
      });
      broker.createService({
        name: 'ldp.api',
        actions: {
          get(ctx) {
            return `served ${this.getUriFromSlugParts(ctx.params.slugParts)}`;
          }
        },
        methods: {
          getUriFromSlugParts(slugParts) {
            return [BASE, ...slugParts].join('/');
          }
        }
      });
      await broker.start();
    });

    afterAll(() => broker.stop());

    test('the action and method hooks apply to the real services', async () => {
      await broker.call(
        'activitypub.inbox.post',
        { collectionUri: `${ALICE}/inbox`, ...activityFrom(MALLORY, 'Create') },
        { meta: { webId: MALLORY, skipSignatureValidation: true } }
      );
      await broker.call(
        'activitypub.inbox.post',
        { collectionUri: `${BOB}/inbox`, ...activityFrom(MALLORY, 'Create') },
        { meta: { webId: MALLORY, skipSignatureValidation: true } }
      );
      await expect(
        broker.call('activitypub.outbox.deliverLocally', {
          recipients: [ALICE, BOB],
          activity: activityFrom(`${BASE}/mallory`, 'Create')
        })
      ).resolves.toEqual({ success: [BOB], failures: [] });
      expect(stored).toEqual([
        ['inbox', `${BOB}/inbox`],
        ['local', BOB]
      ]);
    });

    test('the signed-fetch hook finds the LDP service it wraps', async () => {
      const blockedMeta = { webId: MALLORY, httpSignatureActor: MALLORY };
      // A context with no endpoint, as broker.call() makes one; Moleculer's typings leave out that null.
      const ctx: Context<unknown, { $statusCode?: number }> = broker.ContextFactory.create(
        broker,
        null as unknown as Endpoint,
        {},
        { meta: blockedMeta }
      );
      await expect(
        ctx.call('ldp.api.get', { slugParts: ['alice', 'notes', '1'] }, { meta: blockedMeta })
      ).resolves.toBeUndefined();
      expect(ctx.meta.$statusCode).toBe(404);
      await expect(
        broker.call('ldp.api.get', { slugParts: ['bob', 'notes', '1'] }, { meta: blockedMeta })
      ).resolves.toBe(`served ${BOB}/notes/1`);
    });
  });
});
