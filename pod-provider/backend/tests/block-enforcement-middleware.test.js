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

const BlockEnforcementMiddleware = require('../middlewares/block-enforcement');
const serviceDefinition = require('../services/activitypub-block-enforcement.service');

const BASE = 'https://pod.example';
const ALICE = `${BASE}/alice`; // blocked Mallory
const BOB = `${BASE}/bob`; // blocked nobody
const MALLORY = 'https://evil.example/users/mallory';
const CAROL = 'https://good.example/users/carol';

/**
 * The real activitypub.block-enforcement service behind a fake broker, over a triplestore where
 * `blockedBy[owner]` lists the actors in each owner's blocked collection.
 */
function createHarness({ blockedBy = { [ALICE]: [MALLORY] } } = {}) {
  const state = { blockedBy, queryError: null, asks: 0 };
  const logger = { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() };
  const service = {
    name: serviceDefinition.name,
    settings: { ...serviceDefinition.settings },
    logger,
    ...serviceDefinition.methods
  };
  serviceDefinition.created.call(service);

  const podCall = jest.fn(async (action, params) => {
    if (action === 'triplestore.query') {
      if (state.queryError) throw state.queryError;
      state.asks += 1;
      const owner = /<([^>]+)> <https:\/\/purl\.archive\.org\/socialweb\/blocked#blocked>/u.exec(params.query)[1];
      const actor = /as:object <([^>]+)>/u.exec(params.query)[1];
      return (state.blockedBy[owner] || []).includes(actor);
    }
    if (action === 'activitypub.actor.get') {
      return { id: params.actorUri, outbox: `${params.actorUri}/outbox` };
    }
    if (action === 'activitypub.outbox.post') return { id: `${params.actor}/activity`, ...params };
    throw new Error(`unexpected call ${action}`);
  });

  const broker = {
    logger,
    call: jest.fn(async (action, params) => {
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

function rejectsPosted(podCall) {
  return podCall.mock.calls
    .filter(([action, params]) => action === 'activitypub.outbox.post' && params.type === 'Reject')
    .map(([, params]) => params);
}

function activityFrom(actor, type, extra = {}) {
  return { id: `${actor}/activities/${type.toLowerCase()}-1`, type, actor, ...extra };
}

describe('BlockEnforcementMiddleware', () => {
  const env = process.env.POD_BLOCK_ENFORCEMENT;
  afterEach(() => {
    if (env === undefined) delete process.env.POD_BLOCK_ENFORCEMENT;
    else process.env.POD_BLOCK_ENFORCEMENT = env;
  });

  describe('activitypub.inbox.post', () => {
    function inboxPost(harness, activity, meta = {}) {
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
      ['Update', { object: MALLORY }]
    ])('a %s from a blocked actor is still processed (no check needed)', async (type, extra) => {
      const harness = createHarness();
      const { next, result } = inboxPost(harness, activityFrom(MALLORY, type, extra));
      await expect(result).resolves.toBe('stored');
      expect(next).toHaveBeenCalledTimes(1);
      expect(harness.state.asks).toBe(0);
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
      const follow = { '@context': 'https://www.w3.org/ns/activitystreams', ...activityFrom(MALLORY, 'Follow') };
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

    test('when the check fails the activity is processed normally and the failure is logged', async () => {
      const harness = createHarness();
      harness.state.queryError = new Error('triplestore down');
      const { next, result } = inboxPost(harness, activityFrom(MALLORY, 'Create', { object: 'x' }));
      await expect(result).resolves.toBe('stored');
      expect(next).toHaveBeenCalledTimes(1);
      expect(harness.logger.warn).toHaveBeenCalled();
    });

    test('an actor that is not the verified poster is left to inbox.post to refuse', async () => {
      const harness = createHarness();
      const { next, result } = inboxPost(harness, activityFrom(MALLORY, 'Create'), { webId: CAROL });
      await expect(result).resolves.toBe('stored');
      expect(next).toHaveBeenCalledTimes(1);
      expect(harness.state.asks).toBe(0);
    });

    test('the off switch disables the check', async () => {
      process.env.POD_BLOCK_ENFORCEMENT = 'false';
      const harness = createHarness();
      const { next, result } = inboxPost(harness, activityFrom(MALLORY, 'Create'));
      await expect(result).resolves.toBe('stored');
      expect(next).toHaveBeenCalledTimes(1);
      expect(harness.broker.call).not.toHaveBeenCalled();
    });

    test('the answer is cached: a second delivery costs no query', async () => {
      const harness = createHarness();
      await inboxPost(harness, activityFrom(MALLORY, 'Create')).result;
      await inboxPost(harness, activityFrom(MALLORY, 'Like')).result;
      expect(harness.state.asks).toBe(1);
    });
  });

  describe('apdm.inbound-batch.deliver (sidecar once-per-post handover)', () => {
    function deliver(harness, activity, collectionUris) {
      const next = jest.fn(async ctx => ({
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
      expect(next.mock.calls[0][0].params.collectionUris).toEqual([`${BOB}/inbox`]);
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
        const { next, result } = deliver(harness, activityFrom(MALLORY, type, { object: 'x' }), [`${ALICE}/inbox`]);
        await result;
        expect(next).toHaveBeenCalledTimes(1);
      }
      expect(harness.state.asks).toBe(0);
    });

    test('when the check fails every inbox is delivered', async () => {
      const harness = createHarness();
      harness.state.queryError = new Error('triplestore down');
      const { next, result } = deliver(harness, activityFrom(MALLORY, 'Create'), [`${ALICE}/inbox`, `${BOB}/inbox`]);
      await result;
      expect(next.mock.calls[0][0].params.collectionUris).toEqual([`${ALICE}/inbox`, `${BOB}/inbox`]);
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

    function wrapMethod(harness, name, next) {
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

  describe('signed GET / HEAD on the pod (ldp.api.get / ldp.api.head)', () => {
    const ldpService = {
      getUriFromSlugParts: (slugParts, username) =>
        [BASE, ...(username ? [username] : []), ...(slugParts || [])].join('/')
    };

    function get(harness, meta, actionName = 'ldp.api.get') {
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

    test('an instance actor signer is served normally, even if its URI is in the blocked collection', async () => {
      const instanceActor = 'https://evil.example/actor';
      const harness = createHarness({ blockedBy: { [ALICE]: [MALLORY, instanceActor] } });
      const { next, ctx, result } = get(harness, { webId: instanceActor, httpSignatureActor: instanceActor });
      await result;
      expect(next).toHaveBeenCalledTimes(1);
      expect(ctx.meta.$statusCode).toBeUndefined();
      expect(harness.broker.call).not.toHaveBeenCalled();
    });

    test('the off switch serves normally', async () => {
      process.env.POD_BLOCK_ENFORCEMENT = 'false';
      const harness = createHarness();
      const { next, result } = get(harness, { webId: MALLORY, httpSignatureActor: MALLORY });
      await result;
      expect(next).toHaveBeenCalledTimes(1);
    });

    test('when the check fails the request is served normally and the failure is logged', async () => {
      const harness = createHarness();
      harness.state.queryError = new Error('triplestore down');
      const { next, ctx, result } = get(harness, { webId: MALLORY, httpSignatureActor: MALLORY });
      await result;
      expect(next).toHaveBeenCalledTimes(1);
      expect(ctx.meta.$statusCode).toBeUndefined();
      expect(harness.logger.warn).toHaveBeenCalled();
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
    let broker;
    const stored = [];

    beforeAll(async () => {
      broker = new ServiceBroker({ logger: false, middlewares: [BlockEnforcementMiddleware()] });
      broker.createService({
        name: 'activitypub.block-enforcement',
        actions: {
          filterRecipients: ctx => ({ blocked: ctx.params.recipients.filter(owner => owner === ALICE) }),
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
        { meta: { webId: MALLORY } }
      );
      await broker.call(
        'activitypub.inbox.post',
        { collectionUri: `${BOB}/inbox`, ...activityFrom(MALLORY, 'Create') },
        { meta: { webId: MALLORY } }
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
      const ctx = broker.ContextFactory.create(broker, null, {}, { meta: blockedMeta });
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
