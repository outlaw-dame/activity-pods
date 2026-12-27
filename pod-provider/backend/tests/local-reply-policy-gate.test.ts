'use strict';

jest.mock('../config/config', () => ({ BASE_URL: 'https://pods.example/' }));

const { LocalReplyPolicyGateMiddleware, isInPodOf, podOwnerOf } = require('../middlewares/local-reply-policy-gate.mts');
const { ReplyPoliciesService: replyPolicies } = require('../services/reply-policies.service.mts');

const BASE = 'https://pods.example/';
const ALICE = 'https://pods.example/alice';
const BOB = 'https://pods.example/bob';
const POST = `${ALICE}/data/notes/1`;
const BOB_REPLY = `${BOB}/data/notes/7`;
const ALICE_REPLY = `${ALICE}/data/notes/2`;

function gate(options = {}) {
  const next = jest.fn(async () => 'added');
  const handler = LocalReplyPolicyGateMiddleware({ baseUrl: BASE, ...options }).localAction(next, {
    name: 'activitypub.reply.addReply'
  });
  return { next, handler };
}

interface CtxForOptions {
  objectUri?: string;
  replyUri?: string;
  author?: string | null;
  verdict?: { accepted: boolean; reason?: string };
  policyError?: Error;
}

function ctxFor({
  objectUri = POST,
  replyUri = BOB_REPLY,
  author = BOB,
  verdict = { accepted: true },
  policyError
}: CtxForOptions = {}) {
  return {
    params: { objectUri, replyUri },
    meta: { dataset: 'alice' },
    broker: { logger: { debug: jest.fn(), warn: jest.fn() } },
    call: jest.fn(async (action, params) => {
      if (action === 'triplestore.query') {
        expect(params.dataset).toBe(replyUri.split('/')[3]);
        return author ? [{ author: { value: author } }] : [];
      }
      if (action === 'reply-policies.precheckInboundReply') {
        if (policyError) throw policyError;
        return verdict;
      }
      throw new Error(`unexpected call ${action}`);
    })
  };
}

describe('replies between two Pods on this provider follow the post’s reply policy', () => {
  test('an allowed reply goes in, checked as a Create by its author', async () => {
    const { next, handler } = gate();
    const ctx = ctxFor();
    await expect(handler(ctx)).resolves.toBe('added');
    expect(next).toHaveBeenCalledWith(ctx);
    expect(ctx.call).toHaveBeenCalledWith(
      'reply-policies.precheckInboundReply',
      expect.objectContaining({
        replyActorUri: BOB,
        activity: expect.objectContaining({
          type: 'Create',
          actor: BOB,
          object: expect.objectContaining({ id: BOB_REPLY, inReplyTo: POST, attributedTo: BOB })
        })
      })
    );
    // The reply's Pod is read through a parameter, never by changing the caller's dataset.
    expect(ctx.meta.dataset).toBe('alice');
  });

  test('a reply the policy refuses stays out', async () => {
    const { next, handler } = gate();
    await expect(handler(ctxFor({ verdict: { accepted: false, reason: 'permission_denied' } }))).resolves.toBeNull();
    expect(next).not.toHaveBeenCalled();
  });

  test('a failed check keeps the reply out; no reply-policies service lets it in', async () => {
    const broken = gate();
    await expect(broken.handler(ctxFor({ policyError: new Error('store down') }))).resolves.toBeNull();
    expect(broken.next).not.toHaveBeenCalled();

    const none = gate();
    await none.handler(ctxFor({ policyError: Object.assign(new Error('x'), { type: 'SERVICE_NOT_FOUND' }) }));
    expect(none.next).toHaveBeenCalled();
  });

  test('a reply without attributedTo is its Pod owner’s; one naming someone else stays out', async () => {
    const plain = gate();
    const ctx = ctxFor({ author: null });
    await expect(plain.handler(ctx)).resolves.toBe('added');
    expect(ctx.call).toHaveBeenCalledWith(
      'reply-policies.precheckInboundReply',
      expect.objectContaining({ replyActorUri: BOB })
    );

    const forged = gate();
    const forgedCtx = ctxFor({ author: 'https://pods.example/carol' });
    await expect(forged.handler(forgedCtx)).resolves.toBeNull();
    expect(forged.next).not.toHaveBeenCalled();
  });

  test('podOwnerOf gives the WebID of the Pod that holds a URI', () => {
    expect(podOwnerOf(BOB_REPLY, BASE)).toBe(BOB);
    expect(podOwnerOf('https://elsewhere.example/bob/data/1', BASE)).toBeNull();
    expect(podOwnerOf(BASE, BASE)).toBeNull();
  });

  test("the post's author may always answer under it", async () => {
    const { next, handler } = gate();
    const ctx = ctxFor({ replyUri: ALICE_REPLY, author: ALICE, verdict: { accepted: false } });
    await handler(ctx);
    expect(next).toHaveBeenCalled();
    expect(ctx.call.mock.calls.some(([action]) => action === 'reply-policies.precheckInboundReply')).toBe(false);
  });

  test('replies from other servers (already checked by the inbox) and unsafe URIs pass through', async () => {
    const { next, handler } = gate();
    const remote = ctxFor({ replyUri: 'https://remote.example/notes/1' });
    await handler(remote);
    expect(remote.call).not.toHaveBeenCalled();
    const unsafe = ctxFor({ replyUri: `${BOB}/x> } <y` });
    await handler(unsafe);
    expect(unsafe.call).not.toHaveBeenCalled();
    expect(next).toHaveBeenCalledTimes(2);
  });

  test('other actions, and a gate switched off, are not wrapped', () => {
    const next = jest.fn();
    expect(
      LocalReplyPolicyGateMiddleware({ baseUrl: BASE }).localAction(next, { name: 'activitypub.reply.removeReply' })
    ).toBe(next);
    expect(
      LocalReplyPolicyGateMiddleware({ baseUrl: BASE, enabled: false }).localAction(next, {
        name: 'activitypub.reply.addReply'
      })
    ).toBe(next);
  });

  test('isInPodOf matches the Pod only', () => {
    expect(isInPodOf(POST, ALICE)).toBe(true);
    expect(isInPodOf(POST, `${ALICE}/`)).toBe(true);
    expect(isInPodOf('https://pods.example/alice2/data/notes/1', ALICE)).toBe(false);
    expect(isInPodOf(POST, undefined)).toBe(false);
  });
});

describe('ensureRepliesCollection', () => {
  function service() {
    return {
      ...replyPolicies.methods,
      settings: replyPolicies.settings,
      logger: { debug: jest.fn() }
    };
  }

  test('makes the advertised replies collection of a local post when it does not exist yet', async () => {
    const self = service();
    const ctx = { call: jest.fn(async () => `${POST}/replies`) };
    await expect(self.ensureRepliesCollection(ctx, { id: POST, replies: `${POST}/replies` }, POST)).resolves.toBe(
      `${POST}/replies`
    );
    expect(ctx.call).toHaveBeenCalledWith(
      'activitypub.collections-registry.createAndAttachCollection',
      expect.objectContaining({ objectUri: POST })
    );
  });

  test('keeps a replies collection elsewhere, and a remote post’s, as they are', async () => {
    const self = service();
    const ctx = { call: jest.fn() };
    await expect(self.ensureRepliesCollection(ctx, { id: POST, replies: `${ALICE}/data/other` }, POST)).resolves.toBe(
      `${ALICE}/data/other`
    );
    await expect(
      self.ensureRepliesCollection(ctx, { replies: 'https://remote.example/n/1/replies' }, 'https://remote.example/n/1')
    ).resolves.toBe('https://remote.example/n/1/replies');
    await expect(self.ensureRepliesCollection(ctx, {}, 'https://remote.example/n/1')).resolves.toBeNull();
    expect(ctx.call).not.toHaveBeenCalled();
  });
});
