/**
 * GoToSocial's reply policy (interactionPolicy.canReply): read, completed on what a Pod sends, kept by an edit,
 * enforced on replies, and answered when another server asks (ReplyRequest).
 */
jest.mock('../config/config', () => ({ BASE_URL: 'https://pod.example/', AUTH_ACCOUNTS_DATASET: 'settings' }));
jest.mock('@semapps/activitypub', () => ({
  ...jest.requireActual('@semapps/activitypub/dist/constants.js'),
  ActivitiesHandlerMixin: {},
  matchActivity: jest.requireActual('@semapps/activitypub/dist/utils/matchActivity.js').default
}));
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value === undefined || value === null ? [] : Array.isArray(value) ? value : [value]),
  getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1],
  ControlledContainerMixin: {}
}));

const jsonld = require('jsonld');
const { replyInteractionPolicyOf, withReplyPolicyOnActivity } = require('../utils/reply-interaction-policy.mts');
const { QuotePolicyMiddleware } = require('../middlewares/quote-policy.mts');
const { ReplyPoliciesService } = require('../services/reply-policies.service.mts');
const { ReplyAuthorizationService } = require('../services/reply-authorization.service.mts');
const { ReplyAuthorizationStampsService } = require('../services/reply-authorization-stamps.service.mts');
const { ProviderOntologiesService } = require('../services/core/ontologies.mts');

type Json = Record<string, any>;
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const ALICE = 'https://pod.example/alice';
const CAROL = 'https://pod.example/carol';
const BOB = 'https://remote.example/users/bob';
const MALLORY = 'https://evil.example/users/mallory';
const POST = `${ALICE}/data/notes/1`;
const REPLY = 'https://remote.example/users/bob/statuses/2';
const quiet = { warn: () => {}, info: () => {}, error: () => {}, debug: () => {} };
const note = (automaticApproval: unknown, extra: Json = {}): Json => ({
  id: POST,
  type: 'Note',
  attributedTo: ALICE,
  to: PUBLIC,
  ...(automaticApproval === undefined ? {} : { interactionPolicy: { canReply: { automaticApproval } } }),
  ...extra
});
const create = (object: Json): Json => ({ type: 'Create', actor: ALICE, object });

describe('reading and completing the policy', () => {
  test.each([
    ['no policy', note(undefined)],
    ['an empty canReply', { ...note(undefined), interactionPolicy: { canReply: {} } }],
    ['an empty list', note([])],
    ['Public', note(PUBLIC)]
  ])('%s lets anyone reply', (_name, post) => expect(replyInteractionPolicyOf(post)).toBeNull());

  test('a limit is read, and the older canReply wins over it', () => {
    expect(replyInteractionPolicyOf(note([ALICE]))).toEqual({ automatic: [ALICE], manual: [] });
    expect(replyInteractionPolicyOf(note([ALICE], { canReply: PUBLIC }))).toBeNull();
  });

  test('a post that limits replies names its author and the people it mentions', () => {
    const post = note([`${ALICE}/followers`], { tag: [{ type: 'Mention', href: BOB }] });
    const sent = withReplyPolicyOnActivity(create(post)) as Json;
    expect(sent.object.interactionPolicy.canReply.automaticApproval).toEqual([ALICE, `${ALICE}/followers`, BOB]);
    const open = create(note(PUBLIC));
    expect(withReplyPolicyOnActivity(open)).toBe(open);
  });
});

describe('the outbox', () => {
  const post = async (activity: Json, stored: () => Json) => {
    const next = jest.fn(async (ctx: Json) => ctx.params);
    const handler = QuotePolicyMiddleware({ enabled: true }).localAction(next, { name: 'activitypub.outbox.post' });
    await handler({ params: { collectionUri: `${ALICE}/outbox`, ...activity }, call: async () => stored() });
    return next.mock.calls[0]![0].params as Json;
  };
  const edit = { type: 'Update', actor: ALICE, object: note(undefined, { content: 'new words' }) };

  test('an edit that leaves the limit out keeps it', async () => {
    const sent = await post(edit, () => note([ALICE]));
    expect(sent.object.interactionPolicy.canReply.automaticApproval).toEqual([ALICE]);
    expect(sent.object.content).toBe('new words');
  });
  test('an edit stops when the stored post cannot be read, rather than opening it', async () => {
    await expect(
      post(edit, () => {
        throw new Error('triplestore down');
      })
    ).rejects.toThrow('triplestore down');
  });
  test('the policy survives storage under the Pod context', async () => {
    const AS = 'https://www.w3.org/ns/activitystreams';
    const local: Json = {};
    for (const o of ProviderOntologiesService.settings.ontologies) {
      if (o.preserveContextUri) continue;
      local[o.prefix] = o.namespace;
      if (o.jsonldContext && typeof o.jsonldContext === 'object') Object.assign(local, o.jsonldContext);
    }
    const documentLoader = async (url: string) => {
      if (url !== AS) throw new Error(`unexpected context fetch: ${url}`);
      return { contextUrl: null, documentUrl: url, document: require('../config/context-as.json') };
    };
    const quads = await jsonld.toRDF({ '@context': [AS, local], ...note([ALICE]) }, { documentLoader });
    expect(quads.map((q: Json) => q.predicate.value)).toContain('https://gotosocial.org/ns#canReply');
  });
});

describe('enforcing it', () => {
  const service: Json = { logger: quiet, ...ReplyPoliciesService.methods };
  const verdict = async (
    parent: Json,
    actor: string,
    {
      lists = {},
      reply = {},
      documents = {}
    }: { lists?: Record<string, string[]>; reply?: Json; documents?: Json } = {},
    outbound = false
  ) => {
    const ctx: Json = {
      params: outbound
        ? { objectUri: parent.id, replierActorUri: actor }
        : {
            activity: create({ id: REPLY, type: 'Note', attributedTo: actor, inReplyTo: parent.id, ...reply }),
            replyActorUri: actor
          },
      call: jest.fn(async (action: string, params: Json) => {
        if (action === 'ldp.remote.store' || action === 'ldp.resource.get') return parent;
        if (action === 'activitypub.collection.includes') {
          if (!lists[params.collectionUri]) throw new Error('triplestore down');
          return lists[params.collectionUri]!.includes(params.itemUri);
        }
        if (action === 'ldp.remote.get' && params.strategy === 'networkOnly') return documents[params.resourceUri];
        throw new Error(`unexpected ${action}`);
      })
    };
    const action = ReplyPoliciesService.actions[outbound ? 'resolveOutboundReplyPolicy' : 'precheckInboundReply'];
    return (action.handler ?? action).call(service, ctx);
  };
  const followers = { [`${ALICE}/followers`]: [BOB] };

  test('nobody, mentioned only, followers', async () => {
    expect((await verdict(note([ALICE]), BOB)).accepted).toBe(false);
    expect((await verdict(note([ALICE]), ALICE)).accepted).toBe(true);
    expect((await verdict(note([ALICE], { tag: { type: 'Mention', href: BOB } }), BOB)).accepted).toBe(true);
    expect((await verdict(note([`${ALICE}/followers`]), BOB, { lists: followers })).accepted).toBe(true);
    expect((await verdict(note([`${ALICE}/followers`]), MALLORY, { lists: followers })).accepted).toBe(false);
  });
  test('a list that cannot be read decides nothing', async () => {
    await expect(verdict(note([`${ALICE}/followers`]), BOB)).rejects.toThrow('triplestore down');
  });
  test("a list on someone else's Pod is not read", async () => {
    expect((await verdict(note([`${CAROL}/followers`]), BOB)).accepted).toBe(false);
  });

  const theirs = note([BOB, `${BOB}/followers`], { id: `${BOB}/statuses/1`, attributedTo: BOB });
  const stampUri = `${BOB}/authorizations/1`;
  const stamp = {
    id: stampUri,
    type: 'ReplyAuthorization',
    attributedTo: BOB,
    interactingObject: REPLY,
    interactionTarget: theirs.id
  };
  test("another server's post: a reply needs the author's own approval of it", async () => {
    const check = (document: Json | undefined, uri = stampUri) =>
      verdict(theirs, MALLORY, { reply: { replyAuthorization: uri }, documents: { [uri]: document } });
    expect((await check(stamp)).accepted).toBe(true);
    expect((await check({ ...stamp, interactingObject: `${REPLY}0` })).accepted).toBe(false);
    expect((await check({ ...stamp, attributedTo: MALLORY })).accepted).toBe(false);
    expect((await check({ ...stamp, id: 'https://evil.example/1' }, 'https://evil.example/1')).accepted).toBe(false);
    expect((await check(undefined)).accepted).toBe(false);
  });
  test("replying to another server's post: our own lists say who follows whom", async () => {
    const mine = (following: string[]) => ({ lists: { [`${CAROL}/following`]: following } });
    expect((await verdict(theirs, CAROL, mine([BOB]), true)).mayReply).toBe(true);
    expect((await verdict(theirs, CAROL, mine([]), true)).mayReply).toBe(false);
    const odd = { ...theirs, interactionPolicy: { canReply: { automaticApproval: [`${BOB}/lists/7`] } } };
    expect((await verdict(odd, CAROL, {}, true)).mayReply).toBe(true);
  });
});

describe('answering a ReplyRequest', () => {
  const ask = async (
    options: { accepted?: boolean; post?: Json; reply?: Json; actor?: string; blocked?: boolean; fail?: boolean } = {}
  ) => {
    const {
      accepted = true,
      post = note([`${ALICE}/followers`]),
      actor = BOB,
      blocked = false,
      fail = false
    } = options;
    const reply = options.reply ?? { id: REPLY, type: 'Note', attributedTo: actor, inReplyTo: POST };
    const calls: [string, Json][] = [];
    const ctx = {
      call: async (action: string, params: Json) => {
        calls.push([action, params]);
        if (action === 'activitypub.actor.get') return { id: params.actorUri, outbox: `${params.actorUri}/outbox` };
        if (action === 'ldp.resource.get') return post;
        if (action === 'activitypub.block-enforcement.isBlocked') return blocked;
        if (action === 'triplestore.query') return [];
        if (action === 'reply-policies.precheckInboundReply') {
          if (fail) throw new Error('triplestore down');
          return { accepted, reason: 'x' };
        }
        if (action === 'reply-authorization-stamps.issue') return `${ALICE}/data/reply-authorizations/1`;
        return null;
      }
    };
    const service = { ...ReplyAuthorizationService.methods, logger: quiet };
    await ReplyAuthorizationService.activities.replyRequest.onReceive.call(
      service,
      ctx,
      { id: `${actor}/requests/1`, type: 'ReplyRequest', actor, object: POST, instrument: reply },
      ALICE
    );
    return calls.find(([action]) => action === 'activitypub.outbox.post')?.[1];
  };

  test('an allowed reply is accepted with a stamp, sent to the requester', async () => {
    expect(await ask()).toMatchObject({
      type: 'Accept',
      actor: ALICE,
      object: `${BOB}/requests/1`,
      result: `${ALICE}/data/reply-authorizations/1`,
      to: BOB
    });
  });
  test.each([
    ['the policy refuses', { accepted: false }],
    ['the requester is blocked', { blocked: true }],
    ["the reply is someone else's", { reply: { id: REPLY, type: 'Note', attributedTo: MALLORY, inReplyTo: POST } }],
    ['it answers another post', { reply: { id: REPLY, type: 'Note', attributedTo: BOB, inReplyTo: `${POST}9` } }],
    ["the reply is on another server than the requester's", { actor: MALLORY }]
  ])('rejected when %s', async (_name, options) => {
    const answer = await ask(options);
    expect(answer?.type).toBe('Reject');
    expect(answer).not.toHaveProperty('result');
  });
  test('nothing is said when it cannot be known, or the post is not public or not theirs', async () => {
    expect(await ask({ fail: true })).toBeUndefined();
    expect(await ask({ post: note([ALICE], { to: `${ALICE}/followers` }) })).toBeUndefined();
    expect(await ask({ post: note([ALICE], { attributedTo: CAROL }) })).toBeUndefined();
  });
  test('the stamps have their own container and type', () => {
    expect(ReplyAuthorizationStampsService.name).toBe('reply-authorization-stamps');
    expect(ReplyAuthorizationStampsService.settings.path).toBe('/reply-authorizations');
    expect(ReplyAuthorizationStampsService.settings.acceptedTypes).toEqual([
      'https://gotosocial.org/ns#ReplyAuthorization'
    ]);
  });
});
