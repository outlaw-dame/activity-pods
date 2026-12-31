'use strict';

jest.mock('../config/config.js', () => ({ BASE_URL: 'https://pods.example/' }));

const {
  ActivityPubConversationContextService: service
} = require('../services/activitypub-conversation-context.service.mts');

const ALICE = 'https://pods.example/alice';
const BOB = 'https://pods.example/bob';
const ROOT = `${ALICE}/data/notes/1`;
const ALICE_REPLY = `${ALICE}/data/notes/2`;
const BOB_REPLY = `${BOB}/data/notes/7`;
const CAROL = 'https://remote.example/users/carol';
const CAROL_REPLY = 'https://remote.example/users/carol/statuses/9';

/** A JSON-LD document that a stubbed read answers. */
type Resource = Record<string, unknown>;

interface BuildServiceOptions {
  settings?: Record<string, unknown>;
  resources?: Record<string, Resource>;
  included?: string[];
  existing?: string[];
}

interface ReceivedCtxOptions {
  recipients?: string[];
  verdict?: { accepted: boolean };
  policyError?: Error;
  rows?: { root: { value: string } }[];
}

function buildService({ settings = {}, resources = {}, included = [], existing = [] }: BuildServiceOptions = {}) {
  const self = {
    ...service.methods,
    settings: { ...service.settings, ...settings },
    logger: { warn: jest.fn(), debug: jest.fn() }
  };
  self.loadResource = jest.fn(async (ctx, uri) => resources[uri] || null);
  self.ensureConversationCollections = jest.fn(async () => undefined);
  self.attachHistoryPointer = jest.fn(async () => undefined);
  self.attachContextCollectionAttributedTo = jest.fn(async () => undefined);
  self.addCollectionItem = jest.fn(async () => undefined);
  self.collectionIncludes = jest.fn(async (ctx, collectionUri, itemUri) =>
    included.includes(`${collectionUri} ${itemUri}`)
  );
  self.collectionExists = jest.fn(async (ctx, collectionUri) => existing.includes(collectionUri));
  return self;
}

function receivedCtx(
  activity: Resource,
  { recipients = [ALICE], verdict = { accepted: true }, policyError, rows = [] }: ReceivedCtxOptions = {}
) {
  return {
    params: { activity, recipients },
    meta: {},
    // Moleculer action params: each action takes its own shape.
    call: jest.fn<Promise<unknown>, [action: string, params: any, opts?: unknown]>(async (action, params) => {
      if (action === 'auth.account.findByWebId') {
        return params.webId.startsWith('https://pods.example/') ? { username: params.webId.split('/').pop() } : null;
      }
      if (action === 'reply-policies.precheckInboundReply') {
        if (policyError) throw policyError;
        return verdict;
      }
      if (action === 'triplestore.query') return rows;
      if (action === 'activitypub.collection.remove') return null;
      throw new Error(`unexpected call ${action}`);
    })
  };
}

const handler = service.events['activitypub.inbox.received'].handler;
const rootNote = { id: ROOT, type: 'Note', attributedTo: ALICE, context: `${ROOT}/context` };

function itemsAdded(self: { addCollectionItem: jest.Mock }) {
  return self.addCollectionItem.mock.calls.map(([, input]) => `${input.collectionUri} ${input.itemUri}`);
}

describe("replies others send into a conversation are added by the root's Pod (FEP-7888)", () => {
  test('a reply from another Pod on this provider makes the conversation and adds root and reply', async () => {
    const self = buildService({ resources: { [ROOT]: rootNote } });
    const reply = { id: BOB_REPLY, type: 'Note', attributedTo: BOB, inReplyTo: ROOT };
    const ctx = receivedCtx({ id: `${BOB}/data/activities/1`, type: 'Create', actor: BOB, object: reply });
    await handler.call(self, ctx);
    expect(self.ensureConversationCollections).toHaveBeenCalledWith(ctx, ROOT, ALICE, 'alice');
    expect(itemsAdded(self)).toEqual([
      `${ROOT}/context ${ROOT}`,
      `${ROOT}/context ${BOB_REPLY}`,
      `${ROOT}/context/history ${BOB}/data/activities/1`
    ]);
    expect(self.attachContextCollectionAttributedTo).toHaveBeenCalledWith(
      ctx,
      expect.objectContaining({ actorUri: ALICE, dataset: 'alice' })
    );
  });

  test('the first reply materializes history with the same stored root Create exposed before any reply', async () => {
    const { resolveStoredRootCreate } = require('../middlewares/lazy-post-collections.mts');
    const ROOT_CREATE = `${ALICE}/data/activities/root-create`;
    const rootActivity = { id: ROOT_CREATE, type: 'Create', actor: ALICE, object: ROOT, context: `${ROOT}/context/history` };
    const self = buildService({ resources: { [ROOT]: rootNote } });
    const reply = { id: BOB_REPLY, type: 'Note', attributedTo: BOB, inReplyTo: ROOT };
    const replyActivity = `${BOB}/data/activities/1`;
    const ctx = receivedCtx({ id: replyActivity, type: 'Create', actor: BOB, object: reply });
    const originalCall = ctx.call.getMockImplementation()!;
    ctx.call.mockImplementation(async (action, params, opts) => {
      if (action === 'triplestore.query') return [
        { outbox: { value: `${ALICE}/outbox` }, activity: { value: ROOT_CREATE } }
      ];
      if (action === 'ldp.resource.get') {
        expect(params.resourceUri).toBe(ROOT_CREATE);
        expect(['anon', ALICE]).toContain(params.webId);
        return rootActivity;
      }
      return originalCall(action, params, opts);
    });
    const before = await resolveStoredRootCreate(ctx, {
      rootUri: ROOT, ownerUri: ALICE, dataset: 'alice', webId: 'anon', baseUrl: 'https://pods.example/'
    });
    expect(before).toBe(ROOT_CREATE);
    expect(self.addCollectionItem).not.toHaveBeenCalled();
    await handler.call(self, ctx);
    expect(itemsAdded(self)).toEqual([
      `${ROOT}/context ${ROOT}`,
      `${ROOT}/context ${BOB_REPLY}`,
      `${ROOT}/context/history ${before}`,
      `${ROOT}/context/history ${replyActivity}`
    ]);
  });

  test('a failed root Create lookup remains retryable after collections exist, without fetching it again once present', async () => {
    const ROOT_CREATE = `${ALICE}/data/activities/root-create`;
    const rootActivity = { id: ROOT_CREATE, type: 'Create', actor: ALICE, object: ROOT, context: `${ROOT}/context/history` };
    const rootRow = { outbox: { value: `${ALICE}/outbox` }, activity: { value: ROOT_CREATE } };
    const existing: string[] = [];
    const self = buildService({ resources: { [ROOT]: rootNote }, existing });
    self.ensureConversationCollections.mockImplementation(async () => {
      existing.push(`${ROOT}/context`, `${ROOT}/context/history`);
    });
    const stages = ['lookup-failed', 'activity-denied', 'available', 'present'] as const;
    let rootReads = 0;
    for (const [index, stage] of stages.entries()) {
      const uri = `${BOB}/data/notes/retry-${index}`;
      const activityId = `${BOB}/data/activities/retry-${index}`;
      const ctx = receivedCtx({
        id: activityId, type: 'Create', actor: BOB,
        object: { id: uri, type: 'Note', attributedTo: BOB, inReplyTo: ROOT }
      });
      const originalCall = ctx.call.getMockImplementation()!;
      ctx.call.mockImplementation(async (action, params, opts) => {
        if (action === 'triplestore.query') {
          expect(params.query).toContain(`OPTIONAL { <${ROOT}/context/history> as:items ?activity`);
          if (stage === 'lookup-failed') throw Object.assign(new Error('store unavailable'), { code: 503 });
          return [stage === 'present' ? { ...rootRow, historyMember: { value: 'present' } } : rootRow];
        }
        if (action === 'ldp.resource.get') {
          // This call must not occur once the same root Create is present.
          rootReads++;
          expect(params.resourceUri).toBe(ROOT_CREATE);
          expect(params.webId).toBe(ALICE);
          if (stage === 'activity-denied') throw Object.assign(new Error('Forbidden'), { code: 403 });
          if (stage !== 'available') throw new Error('unexpected root activity read');
          return rootActivity;
        }
        return originalCall(action, params, opts);
      });
      await handler.call(self, ctx);
      expect(itemsAdded(self)).toContain(`${ROOT}/context ${uri}`);
      expect(itemsAdded(self)).toContain(`${ROOT}/context/history ${activityId}`);
      expect(itemsAdded(self).filter(item => item === `${ROOT}/context/history ${ROOT_CREATE}`)).toHaveLength(
        index < 2 ? 0 : 1
      );
    }
    expect(self.ensureConversationCollections).toHaveBeenCalledTimes(1);
    expect(rootReads).toBe(2);
  });

  test("a reply deeper in the thread follows its parent's context to the root", async () => {
    const aliceReply = {
      id: ALICE_REPLY,
      type: 'Note',
      attributedTo: ALICE,
      inReplyTo: ROOT,
      context: `${ROOT}/context`
    };
    const self = buildService({
      resources: { [ALICE_REPLY]: aliceReply },
      existing: [`${ROOT}/context`, `${ROOT}/context/history`]
    });
    const reply = { id: BOB_REPLY, type: 'Note', attributedTo: BOB, inReplyTo: ALICE_REPLY };
    await handler.call(
      self,
      receivedCtx({ id: `${BOB}/data/activities/1`, type: 'Create', actor: BOB, object: reply })
    );
    expect(self.ensureConversationCollections).not.toHaveBeenCalled();
    expect(itemsAdded(self)).toEqual([
      `${ROOT}/context ${BOB_REPLY}`,
      `${ROOT}/context/history ${BOB}/data/activities/1`
    ]);
  });

  test('a reply to a reply on another server counts only when that reply is already in the conversation', async () => {
    const parent = 'https://remote.example/users/dan/statuses/3';
    const reply = { id: CAROL_REPLY, type: 'Note', attributedTo: CAROL, inReplyTo: parent, context: `${ROOT}/context` };
    const activity = { id: `${CAROL}/activities/1`, type: 'Create', actor: CAROL, object: reply };

    const unknown = buildService();
    await handler.call(unknown, receivedCtx(activity));
    expect(unknown.addCollectionItem).not.toHaveBeenCalled();

    const known = buildService({ included: [`${ROOT}/context ${parent}`], existing: [`${ROOT}/context`] });
    await handler.call(known, receivedCtx(activity));
    expect(itemsAdded(known)).toContain(`${ROOT}/context ${CAROL_REPLY}`);
  });

  test("the parent's reply policy is checked, and a failed check keeps the reply out", async () => {
    const reply = { id: BOB_REPLY, type: 'Note', attributedTo: BOB, inReplyTo: ROOT };
    const activity = { id: `${BOB}/data/activities/1`, type: 'Create', actor: BOB, object: reply };

    const denied = buildService({ resources: { [ROOT]: rootNote } });
    await handler.call(denied, receivedCtx(activity, { verdict: { accepted: false } }));
    expect(denied.addCollectionItem).not.toHaveBeenCalled();

    const broken = buildService({ resources: { [ROOT]: rootNote } });
    await handler.call(broken, receivedCtx(activity, { policyError: new Error('store down') }));
    expect(broken.addCollectionItem).not.toHaveBeenCalled();

    const noService = buildService({ resources: { [ROOT]: rootNote } });
    await handler.call(
      noService,
      receivedCtx(activity, { policyError: Object.assign(new Error('x'), { type: 'SERVICE_NOT_FOUND' }) })
    );
    expect(noService.addCollectionItem).toHaveBeenCalled();
  });

  test("someone can't put another person's post in a conversation", async () => {
    const self = buildService({ resources: { [ROOT]: rootNote } });
    const forgedAuthor = { id: BOB_REPLY, type: 'Note', attributedTo: ALICE, inReplyTo: ROOT };
    await handler.call(
      self,
      receivedCtx({ id: `${BOB}/data/activities/1`, type: 'Create', actor: BOB, object: forgedAuthor })
    );
    const forgedOrigin = { id: 'https://victim.example/notes/1', type: 'Note', attributedTo: CAROL, inReplyTo: ROOT };
    await handler.call(
      self,
      receivedCtx({ id: `${CAROL}/activities/2`, type: 'Create', actor: CAROL, object: forgedOrigin })
    );
    const otherPod = { id: `${ALICE}/data/notes/9`, type: 'Note', attributedTo: BOB, inReplyTo: ROOT };
    await handler.call(
      self,
      receivedCtx({ id: `${BOB}/data/activities/3`, type: 'Create', actor: BOB, object: otherPod })
    );
    expect(self.addCollectionItem).not.toHaveBeenCalled();
  });

  test('a claimed context alone is never trusted, and roots in other Pods are left alone', async () => {
    const self = buildService({ resources: { [ROOT]: rootNote } });
    const claims = {
      id: CAROL_REPLY,
      type: 'Note',
      attributedTo: CAROL,
      inReplyTo: 'https://remote.example/x/1',
      context: `${ROOT}/context`
    };
    await handler.call(self, receivedCtx({ id: `${CAROL}/a/1`, type: 'Create', actor: CAROL, object: claims }));
    const elsewhere = { id: CAROL_REPLY, type: 'Note', attributedTo: CAROL, inReplyTo: `${BOB}/data/notes/1` };
    await handler.call(self, receivedCtx({ id: `${CAROL}/a/2`, type: 'Create', actor: CAROL, object: elsewhere }));
    expect(self.addCollectionItem).not.toHaveBeenCalled();
  });

  test('an edit is recorded only for a post the conversation holds, and never makes it', async () => {
    const reply = { id: BOB_REPLY, type: 'Note', attributedTo: BOB, inReplyTo: ROOT };
    const activity = { id: `${BOB}/data/activities/4`, type: 'Update', actor: BOB, object: reply };

    const notHeld = buildService({ resources: { [ROOT]: rootNote } });
    await handler.call(notHeld, receivedCtx(activity));
    expect(notHeld.addCollectionItem).not.toHaveBeenCalled();

    const held = buildService({
      resources: { [ROOT]: rootNote },
      included: [`${ROOT}/context ${BOB_REPLY}`],
      existing: [`${ROOT}/context`, `${ROOT}/context/history`]
    });
    await handler.call(held, receivedCtx(activity));
    expect(held.ensureConversationCollections).not.toHaveBeenCalled();
    expect(itemsAdded(held)).toEqual([`${ROOT}/context/history ${BOB}/data/activities/4`]);
  });

  test("a delete by the post's author takes it out of the conversation and records it", async () => {
    const self = buildService();
    const ctx = receivedCtx(
      { id: `${BOB}/data/activities/5`, type: 'Delete', actor: BOB, object: BOB_REPLY },
      { rows: [{ root: { value: ROOT } }, { root: { value: `${BOB}/data/notes/1` } }] }
    );
    await handler.call(self, ctx);
    const removes = ctx.call.mock.calls.filter(([action]) => action === 'activitypub.collection.remove');
    expect(removes).toEqual([
      [
        'activitypub.collection.remove',
        { collectionUri: `${ROOT}/context`, itemUri: BOB_REPLY },
        { meta: { dataset: 'alice', webId: 'system' } }
      ]
    ]);
    expect(itemsAdded(self)).toEqual([`${ROOT}/context/history ${BOB}/data/activities/5`]);
  });

  test("a delete of someone else's post does nothing", async () => {
    const self = buildService();
    const ctx = receivedCtx(
      { id: `${CAROL}/a/9`, type: 'Delete', actor: CAROL, object: BOB_REPLY },
      { rows: [{ root: { value: ROOT } }] }
    );
    await handler.call(self, ctx);
    expect(ctx.call.mock.calls.some(([action]) => action === 'activitypub.collection.remove')).toBe(false);
  });

  test("the sender's own copy, remote recipients and other activities are skipped", async () => {
    const self = buildService({ resources: { [ROOT]: rootNote } });
    const reply = { id: BOB_REPLY, type: 'Note', attributedTo: BOB, inReplyTo: ROOT };
    await handler.call(
      self,
      receivedCtx({ id: 'x', type: 'Create', actor: BOB, object: reply }, { recipients: [BOB, CAROL] })
    );
    await handler.call(self, receivedCtx({ id: 'y', type: 'Like', actor: BOB, object: ROOT }));
    expect(self.addCollectionItem).not.toHaveBeenCalled();
  });

  test('can be switched off', async () => {
    const self = buildService({ settings: { recordReceived: false }, resources: { [ROOT]: rootNote } });
    const reply = { id: BOB_REPLY, type: 'Note', attributedTo: BOB, inReplyTo: ROOT };
    const ctx = receivedCtx({ id: 'x', type: 'Create', actor: BOB, object: reply });
    await handler.call(self, ctx);
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('one failing recipient does not stop the others', async () => {
    const self = buildService({ resources: { [ROOT]: rootNote } });
    self.recordReceived = jest.fn().mockRejectedValueOnce(new Error('boom')).mockResolvedValueOnce(undefined);
    await handler.call(
      self,
      receivedCtx({ id: 'x', type: 'Create', actor: CAROL, object: {} }, { recipients: [ALICE, BOB] })
    );
    expect(self.recordReceived).toHaveBeenCalledTimes(2);
    expect(self.logger.warn).toHaveBeenCalledTimes(1);
  });
});

describe('the same reply delivered twice at once (WAFRN)', () => {
  test('the two deliveries are recorded one after the other, so only the first makes the conversation', async () => {
    const existing: string[] = [];
    const self = buildService({ resources: { [ROOT]: rootNote }, existing });
    let making = 0;
    let overlapped = false;
    self.ensureConversationCollections = jest.fn(async () => {
      making += 1;
      if (making > 1) overlapped = true;
      await new Promise(resolve => setTimeout(resolve, 5));
      existing.push(`${ROOT}/context`, `${ROOT}/context/history`);
      making -= 1;
    });
    const reply = { id: CAROL_REPLY, type: 'Note', attributedTo: CAROL, inReplyTo: ROOT };
    const activity = { id: `${CAROL_REPLY}/activity`, type: 'Create', actor: CAROL, object: reply };
    await Promise.all([handler.call(self, receivedCtx(activity)), handler.call(self, receivedCtx(activity))]);
    expect(overlapped).toBe(false);
    expect(self.ensureConversationCollections).toHaveBeenCalledTimes(1);
    expect(self.conversationLocks.size).toBe(0);
  });

  test('a failed recording does not block the next one for that conversation', async () => {
    const self = buildService({
      resources: { [ROOT]: rootNote },
      existing: [`${ROOT}/context`, `${ROOT}/context/history`]
    });
    self.recordInConversationNow = jest
      .fn()
      .mockRejectedValueOnce(new Error('store down'))
      .mockResolvedValueOnce(undefined);
    const input = { rootObjectUri: ROOT, ownerUri: ALICE, dataset: 'alice', itemUri: BOB_REPLY };
    await expect(self.recordInConversation({}, input)).rejects.toThrow('store down');
    await expect(self.recordInConversation({}, input)).resolves.toBeUndefined();
    expect(self.conversationLocks.size).toBe(0);
  });

  test('a conversation left without its history gets one before the activity is added', async () => {
    const self = buildService({ resources: { [ROOT]: rootNote }, existing: [`${ROOT}/context`] });
    const reply = { id: BOB_REPLY, type: 'Note', attributedTo: BOB, inReplyTo: ROOT };
    await handler.call(
      self,
      receivedCtx({ id: `${BOB}/data/activities/1`, type: 'Create', actor: BOB, object: reply })
    );
    expect(self.ensureConversationCollections).toHaveBeenCalledTimes(1);
    expect(self.attachHistoryPointer).toHaveBeenCalledTimes(1);
    expect(itemsAdded(self)).toEqual([
      `${ROOT}/context ${BOB_REPLY}`,
      `${ROOT}/context/history ${BOB}/data/activities/1`
    ]);
  });
});

describe('lazy registration', () => {
  test('collections registered without attachToTypes when made on first use', () => {
    const self = buildService();
    expect(self.registrationOptions({ path: '/context', attachToTypes: ['Note'] })).toEqual({ path: '/context' });
    const eager = buildService({ settings: { lazyCollections: false } });
    expect(eager.registrationOptions({ path: '/context', attachToTypes: ['Note'] })).toEqual({
      path: '/context',
      attachToTypes: ['Note']
    });
  });
});

describe('a reply to a reply on a server that keeps its own context (Mastodon)', () => {
  const R1 = 'https://remote.example/users/carol/statuses/8';
  const R2 = 'https://remote.example/users/carol/statuses/10';
  const r1 = {
    id: R1,
    type: 'Note',
    attributedTo: CAROL,
    inReplyTo: ROOT,
    context: 'https://remote.example/contexts/x'
  };
  const r2 = { id: R2, type: 'Note', attributedTo: CAROL, inReplyTo: R1, context: 'https://remote.example/contexts/x' };
  const activity = { id: `${CAROL}/activities/2`, type: 'Create', actor: CAROL, object: r2 };

  function ctxServing(remote: Record<string, Resource | undefined>) {
    const ctx = receivedCtx(activity);
    const base = ctx.call.getMockImplementation();
    ctx.call.mockImplementation(async (action, params, opts) => {
      if (action === 'ldp.remote.get') {
        expect(params).toMatchObject({ webId: ALICE, strategy: 'networkOnly' });
        return remote[params.resourceUri] || null;
      }
      return base!(action, params, opts);
    });
    return ctx;
  }

  test("follows the chain up from each post's own server to the root in the Pod", async () => {
    const self = buildService({ resources: { [ROOT]: rootNote }, existing: [`${ROOT}/context`] });
    await handler.call(self, ctxServing({ [R1]: r1 }));
    expect(itemsAdded(self)).toEqual([`${ROOT}/context ${R2}`, `${ROOT}/context/history ${CAROL}/activities/2`]);
  });

  test('a chain that never reaches the Pod, loops, or is answered with another post adds nothing', async () => {
    const elsewhere = { ...r1, inReplyTo: 'https://other.example/notes/1' };
    const loop = { ...r1, inReplyTo: R1 };
    const swapped = { ...r1, id: 'https://remote.example/users/carol/statuses/999' };
    for (const served of [{ [R1]: elsewhere }, { [R1]: loop }, { [R1]: swapped }, {}]) {
      const self = buildService({ resources: { [ROOT]: rootNote }, existing: [`${ROOT}/context`] });
      await handler.call(self, ctxServing(served));
      expect(self.addCollectionItem).not.toHaveBeenCalled();
    }
  });

  test('stops after eight posts', async () => {
    const chain: Record<string, Resource> = {};
    let parent = ROOT;
    for (let i = 0; i < 9; i += 1) {
      const id = `https://remote.example/users/carol/statuses/c${i}`;
      chain[id] = { id, type: 'Note', attributedTo: CAROL, inReplyTo: parent };
      parent = id;
    }
    const deep = { ...r2, inReplyTo: parent };
    const self = buildService({ resources: { [ROOT]: rootNote }, existing: [`${ROOT}/context`] });
    const ctx = ctxServing(chain);
    ctx.params.activity = { ...activity, object: deep };
    await handler.call(self, ctx);
    expect(self.addCollectionItem).not.toHaveBeenCalled();
    expect(ctx.call.mock.calls.filter(([a]) => a === 'ldp.remote.get')).toHaveLength(8);
  });
});
