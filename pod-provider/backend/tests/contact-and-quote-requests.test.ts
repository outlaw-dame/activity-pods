'use strict';

// The package root of @semapps/activitypub loads every SemApps service; these services only need its constants,
// its handler mixin (registered by a broker, not used here) and matchActivity.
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

const { ContactRequestService: contactRequests } = require('../services/contacts/request.mts');
const { QuoteAuthorizationService: quoteAuthorization } = require('../services/quote-authorization.service.mts');
const {
  QuoteAuthorizationStampsService: quoteAuthorizationStamps
} = require('../services/quote-authorization-stamps.service.mts');
const { QUOTE_AUTHORIZATION_CONTEXT } = require('../lib/quote-authorization.mts');
const { ENV } = require('../lib/actor-binding.mts');

const BASE = 'https://pod.example/';
const ALICE = `${BASE}alice`; // local user
const CAROL = `${BASE}carol`; // another local user
const BOB = 'https://remote.example/users/bob';
const MALLORY = 'https://evil.example/users/mallory';
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';

/** An ActivityStreams activity or object, as JSON-LD. */
type JsonLd = Record<string, any>;
/** Moleculer call params. */
type Params = Record<string, any>;

const quiet = { warn: () => {}, info: () => {}, error: () => {}, debug: () => {} };

async function withBindingOff<T>(run: () => Promise<T>) {
  const previous = process.env[ENV];
  process.env[ENV] = 'false';
  try {
    return await run();
  } finally {
    if (previous === undefined) delete process.env[ENV];
    else process.env[ENV] = previous;
  }
}

const actorDoc = (uri: string) => ({
  id: uri,
  outbox: `${uri}/outbox`,
  followers: `${uri}/followers`,
  'apods:contacts': `${uri}/contacts`,
  'apods:contactRequests': `${uri}/contact-requests`,
  'apods:rejectedContacts': `${uri}/rejected-contacts`,
  blocked: `${uri}/blocked`
});

/** A ctx whose calls are answered by `answers[action](params)` and recorded. */
// Each answer is a function of the call's params; pod() below also keeps its stamps map among them.
function makeCtx(answers: Record<string, any> = {}) {
  const calls: { action: string; params: Params }[] = [];
  return {
    calls,
    called: (action: string) => calls.filter(call => call.action === action).map(call => call.params),
    meta: {},
    call: jest.fn(async (action: string, params: Params) => {
      calls.push({ action, params });
      if (answers[action]) return answers[action](params);
      if (action === 'activitypub.actor.get') return actorDoc(params.actorUri);
      return null;
    })
  };
}

// ---------------------------------------------------------------------------------------------------------------

type FakeCtx = ReturnType<typeof makeCtx>;

describe('contact requests: only a request the user received, and addressed to them, can be accepted', () => {
  const service = { ...contactRequests.methods, logger: quiet };
  const { acceptContactRequest, contactRequest, inviteLinkContactRequest } = contactRequests.activities;

  // Bob asked Alice to be a contact; Alice's inbox filed and stored the request.
  const BOBS_REQUEST = `https://remote.example/users/bob/activities/offer-1`;
  const bobsRequest: JsonLd = {
    id: BOBS_REQUEST,
    type: 'Offer',
    actor: BOB,
    target: ALICE,
    to: ALICE,
    object: { type: 'Add', object: { id: 'https://remote.example/users/bob/profile', type: 'semapps:Profile' } }
  };
  const aliceAccepts = (request: JsonLd = bobsRequest, extra: JsonLd = {}) => ({
    type: 'Accept',
    actor: ALICE,
    object: request,
    to: request.actor,
    ...extra
  });
  const alicesPod = ({
    filed = [BOBS_REQUEST],
    stored = { [BOBS_REQUEST]: bobsRequest },
    fail
  }: { filed?: string[]; stored?: Record<string, JsonLd>; fail?: boolean } = {}) => ({
    'activitypub.collection.includes': (params: Params) => {
      if (fail) throw new Error('triplestore down');
      return params.collectionUri === `${ALICE}/contact-requests` && filed.includes(params.itemUri);
    },
    'ldp.remote.get': (params: Params) => {
      if (!stored[params.resourceUri]) throw Object.assign(new Error('Not found'), { code: 404 });
      return stored[params.resourceUri];
    }
  });
  const emit = (ctx: FakeCtx, activity: JsonLd) => acceptContactRequest.onEmit.call(service, ctx, activity, ALICE);

  test('the request Alice received from Bob is accepted as before', async () => {
    const ctx = makeCtx(alicesPod());
    await emit(ctx, aliceAccepts());
    expect(ctx.called('webacl.group.addMember')).toEqual([
      { groupSlug: '/alice/contacts', memberUri: BOB, webId: ALICE }
    ]);
    expect(ctx.called('activitypub.collection.add')).toEqual([{ collectionUri: `${ALICE}/contacts`, item: BOB }]);
  });

  test('a request Alice never received cannot be accepted', async () => {
    const malloryToCarol = { ...bobsRequest, id: `${MALLORY}/offer-2`, actor: MALLORY, target: CAROL, to: CAROL };
    const ctx = makeCtx(alicesPod());
    await expect(emit(ctx, aliceAccepts(malloryToCarol))).rejects.toMatchObject({
      code: 403,
      type: 'CONTACT_REQUEST_NOT_RECEIVED'
    });
    expect(ctx.called('webacl.group.addMember')).toEqual([]);
    expect(ctx.called('activitypub.collection.add')).toEqual([]);
  });

  test('a request filed for Alice but addressed to someone else cannot be accepted by her', async () => {
    const toCarol = { ...bobsRequest, target: CAROL };
    const ctx = makeCtx(alicesPod({ stored: { [BOBS_REQUEST]: toCarol } }));
    await expect(emit(ctx, aliceAccepts(toCarol))).rejects.toMatchObject({ code: 403 });
    expect(ctx.called('activitypub.collection.add')).toEqual([]);
  });

  test("the Accept must go to the request's actor, as the Pod stored the request", async () => {
    // Sent to someone else (who would join Alice's contacts group).
    let ctx = makeCtx(alicesPod());
    await expect(emit(ctx, aliceAccepts(bobsRequest, { to: MALLORY }))).rejects.toMatchObject({ code: 403 });
    // The request embedded with another actor than the one stored.
    ctx = makeCtx(alicesPod());
    await expect(emit(ctx, aliceAccepts({ ...bobsRequest, actor: MALLORY }, { to: MALLORY }))).rejects.toMatchObject({
      code: 403
    });
    expect(ctx.called('webacl.group.addMember')).toEqual([]);
  });

  test("the request must be on its actor's server (on its actor's own Pod for a local requester)", async () => {
    const elsewhere = { ...bobsRequest, id: 'https://evil.example/offers/1' };
    let ctx = makeCtx(alicesPod({ filed: [elsewhere.id], stored: { [elsewhere.id]: elsewhere } }));
    await expect(emit(ctx, aliceAccepts(elsewhere))).rejects.toMatchObject({ code: 403 });

    const fromCarol = { ...bobsRequest, id: `${CAROL}/data/activities/offer-3`, actor: CAROL };
    ctx = makeCtx(alicesPod({ filed: [fromCarol.id], stored: { [fromCarol.id]: fromCarol } }));
    await emit(ctx, aliceAccepts(fromCarol));
    expect(ctx.called('activitypub.collection.add')).toEqual([{ collectionUri: `${ALICE}/contacts`, item: CAROL }]);

    const carolForDave = { ...fromCarol, id: `${BASE}dave/data/activities/offer-4` };
    ctx = makeCtx(alicesPod({ filed: [carolForDave.id], stored: { [carolForDave.id]: carolForDave } }));
    await expect(emit(ctx, aliceAccepts(carolForDave))).rejects.toMatchObject({ code: 403 });
  });

  test('a lookup that fails refuses (fail closed)', async () => {
    const ctx = makeCtx(alicesPod({ fail: true }));
    await expect(emit(ctx, aliceAccepts())).rejects.toMatchObject({ code: 403 });
    expect(ctx.called('activitypub.collection.add')).toEqual([]);
  });

  test('a request is only filed by the user it is addressed to', async () => {
    const ctx = makeCtx({ 'activitypub.collection.includes': () => false, 'activitypub.collection.get': () => null });
    await contactRequest.onReceive.call(service, ctx, { ...bobsRequest, target: CAROL }, ALICE);
    expect(ctx.called('activitypub.collection.add')).toEqual([]);
    await contactRequest.onReceive.call(service, ctx, bobsRequest, ALICE);
    expect(ctx.called('activitypub.collection.add')).toEqual([
      { collectionUri: `${ALICE}/contact-requests`, item: bobsRequest }
    ]);
  });

  test('an invite-link request is filed as received before it is accepted, so its Accept passes the check', async () => {
    const ctx = makeCtx({ 'activitypub.collection.includes': () => false });
    await inviteLinkContactRequest.onReceive.call(service, ctx, { ...bobsRequest, capability: {} }, ALICE);
    expect(ctx.calls.map(call => call.action)).toEqual(
      expect.arrayContaining(['activitypub.collection.add', 'activitypub.outbox.post'])
    );
    const added = ctx.calls.findIndex(call => call.action === 'activitypub.collection.add');
    const posted = ctx.calls.findIndex(call => call.action === 'activitypub.outbox.post');
    expect(ctx.calls[added]!.params.collectionUri).toBe(`${ALICE}/contact-requests`);
    expect(added).toBeLessThan(posted);
  });

  describe('an Accept received for a contact request', () => {
    // Alice asked Bob; her Pod stored the request it sent.
    const ALICES_REQUEST = `${ALICE}/data/activities/offer-9`;
    const alicesRequest: JsonLd = { id: ALICES_REQUEST, type: 'Offer', actor: ALICE, target: BOB, to: BOB };
    const accept = (actor: string, request: JsonLd) => ({ type: 'Accept', actor, object: request });
    const sentByAlice = (stored: Record<string, JsonLd> = { [ALICES_REQUEST]: alicesRequest }) => ({
      'activitypub.activity.get': (params: Params) => {
        if (!stored[params.resourceUri]) throw new Error('Not found');
        return stored[params.resourceUri];
      },
      'activitypub.actor.get': (params: Params) => ({ ...actorDoc(params.actorUri), url: `${params.actorUri}/profile` })
    });
    const receive = (ctx: FakeCtx, activity: JsonLd) =>
      acceptContactRequest.onReceive.call(service, ctx, activity, ALICE);

    test('from the actor Alice asked, it adds them to her contacts as before', async () => {
      const ctx = makeCtx(sentByAlice());
      await receive(ctx, accept(BOB, alicesRequest));
      expect(ctx.called('activitypub.collection.add')).toEqual([{ collectionUri: `${ALICE}/contacts`, item: BOB }]);
    });

    test('from anyone else, or for a request Alice never sent, it changes nothing', async () => {
      for (const activity of [
        accept(MALLORY, alicesRequest), // Alice did not ask Mallory
        accept(MALLORY, { ...alicesRequest, id: `${ALICE}/data/activities/made-up`, target: MALLORY }), // not stored
        accept(MALLORY, { ...alicesRequest, id: `${MALLORY}/offer`, target: MALLORY }), // not from Alice's Pod
        accept(BOB, { ...alicesRequest, id: `${CAROL}/data/activities/offer-1` }) // Carol's request
      ]) {
        const ctx = makeCtx(
          sentByAlice({
            [ALICES_REQUEST]: alicesRequest,
            [`${CAROL}/data/activities/offer-1`]: { ...alicesRequest, actor: CAROL }
          })
        );
        await receive(ctx, activity);
        expect(ctx.called('activitypub.collection.add')).toEqual([]);
        expect(ctx.called('ldp.remote.store')).toEqual([]);
      }
    });
  });

  test('off switch: any request is accepted as before', async () => {
    await withBindingOff(async () => {
      const ctx = makeCtx(alicesPod({ filed: [] }));
      await emit(ctx, aliceAccepts());
      expect(ctx.called('activitypub.collection.add')).toEqual([{ collectionUri: `${ALICE}/contacts`, item: BOB }]);
    });
  });
});

// ---------------------------------------------------------------------------------------------------------------

describe("quote requests: the quoted post's author answers, with a stamp anyone can fetch", () => {
  const service = { ...quoteAuthorization.methods, logger: quiet };
  const { quoteRequest } = quoteAuthorization.activities;

  const POST = `${ALICE}/data/notes/1`;
  const POST_URL = `${BASE}@alice/1`;
  const QUOTE = 'https://remote.example/users/bob/statuses/2';
  const MALLORYS_QUOTE = 'https://evil.example/users/mallory/statuses/3';
  const STAMPS = `${ALICE}/data/quote-authorizations`;
  const REQUEST_ID = (actor: string) => `${actor}/quote-requests/1`;

  const request = (actor = BOB, extra: JsonLd = {}) => ({
    id: REQUEST_ID(actor),
    type: 'QuoteRequest',
    actor,
    object: POST,
    instrument: actor === MALLORY ? MALLORYS_QUOTE : QUOTE,
    ...extra
  });
  const note = (extra?: JsonLd): JsonLd => ({
    id: POST,
    type: 'Note',
    attributedTo: ALICE,
    to: PUBLIC,
    url: POST_URL,
    ...extra
  });
  const quoting = (id = QUOTE, author: string | undefined = BOB, extra: JsonLd = {}): JsonLd => ({
    id,
    type: 'Note',
    attributedTo: author,
    to: PUBLIC,
    quote: POST,
    ...extra
  });
  const trustSource = (domain: string) => ({
    '@id': `${ALICE}/data/trust-sources/${domain}`,
    sourceType: 'domain-blocklist',
    source: domain,
    enabled: true,
    weight: 1,
    scopes: ['label:actor', 'filter:actor']
  });

  interface PodOptions {
    post?: JsonLd;
    blocked?: string[];
    domainBlocks?: string[];
    followers?: string[];
    remote?: Record<string, JsonLd>;
    local?: Record<string, JsonLd>;
    cached?: Record<string, JsonLd>;
    fail?: string | string[];
    stamps?: Map<string, string>;
  }
  /** Alice's Pod and the network, as the service sees them. `stamps` is shared to see what was stored. */
  const pod = ({
    post = note(),
    blocked = [],
    domainBlocks = [],
    followers = [],
    remote = { [QUOTE]: quoting(), [MALLORYS_QUOTE]: quoting(MALLORYS_QUOTE, MALLORY) },
    local = {},
    cached = {},
    fail = [],
    stamps = new Map()
  }: PodOptions = {}) => {
    const sources = domainBlocks.map(trustSource);
    const failing = (what: string) => ([] as string[]).concat(fail).includes(what);
    return {
      stamps,
      'ldp.resource.get': (params: Params) => {
        const source = sources.find(ts => ts['@id'] === params.resourceUri);
        if (source) return source;
        if (params.resourceUri === POST) {
          if (failing('post')) throw new Error('triplestore down');
          return post;
        }
        if (local[params.resourceUri]) return local[params.resourceUri];
        throw Object.assign(new Error('Not found'), { code: 404 });
      },
      'triplestore.query': () => {
        if (failing('domains')) throw new Error('triplestore down');
        return sources.map(ts => ({ resource: { value: ts['@id'] } }));
      },
      'activitypub.block-enforcement.isBlocked': (params: Params) => {
        if (failing('blocks')) throw new Error('triplestore down');
        return params.ownerUri === ALICE && blocked.includes(params.actorUri);
      },
      'activitypub.collection.includes': (params: Params) => {
        if (failing('collections')) throw new Error('triplestore down');
        return params.collectionUri === `${ALICE}/followers` && followers.includes(params.itemUri);
      },
      'ldp.remote.get': (params: Params) => {
        // What Alice's Pod stores under a remote id is read first, unless the network is asked for.
        if (params.strategy !== 'networkOnly' && cached[params.resourceUri]) return cached[params.resourceUri];
        if (failing('fetch') || !remote[params.resourceUri]) {
          throw Object.assign(new Error('Fetch failed'), { code: failing('fetch') ? 503 : 404 });
        }
        return remote[params.resourceUri];
      },
      'quote-authorization-stamps.issue': (params: Params) => {
        if (failing('stamp')) throw new Error('triplestore down');
        const key = `${params.authorUri} ${params.quotePostUri} ${params.quotedObjectUri}`;
        if (!stamps.has(key)) stamps.set(key, `${STAMPS}/${stamps.size + 1}`);
        return stamps.get(key);
      }
    };
  };
  let lastCtx: FakeCtx; // the ctx of the last request received
  const receive = async (answers: Record<string, any>, activity: JsonLd, recipient = ALICE) => {
    lastCtx = makeCtx(answers);
    await quoteRequest.onReceive.call(service, lastCtx, activity, recipient);
    return lastCtx.called('activitypub.outbox.post');
  };
  const accepted = (posted: Params[]) => posted.length === 1 && posted[0]!.type === 'Accept';
  const rejected = (posted: Params[]) => posted.length === 1 && posted[0]!.type === 'Reject';

  test('the answer is sent as the quoted post’s author, so the outbox takes it from an inbox that runs as the system', async () => {
    await receive(pod(), request());
    const call = (lastCtx.call as jest.Mock).mock.calls.find(([action]) => action === 'activitypub.outbox.post');
    expect(call?.[2]).toEqual({ meta: { webId: ALICE, impersonatedUser: undefined, dataset: expect.any(String) } });
  });

  test('an approved quote gets an Accept whose result is the URI of a stored stamp (FEP-044f form)', async () => {
    const answers = pod();
    const posted = await receive(answers, request());
    expect(posted).toEqual([
      {
        collectionUri: `${ALICE}/outbox`,
        '@context': QUOTE_AUTHORIZATION_CONTEXT,
        type: 'Accept',
        actor: ALICE,
        object: REQUEST_ID(BOB),
        result: `${STAMPS}/1`,
        to: BOB
      }
    ]);
    expect(lastCtx.called('quote-authorization-stamps.issue')).toEqual([
      { authorUri: ALICE, quotePostUri: QUOTE, quotedObjectUri: POST }
    ]);
    // The Accept speaks ActivityStreams, with the FEP-044f terms.
    expect(QUOTE_AUTHORIZATION_CONTEXT[0]).toBe('https://www.w3.org/ns/activitystreams');
    expect(QUOTE_AUTHORIZATION_CONTEXT[1]).toMatchObject({
      QuoteAuthorization: 'https://w3id.org/fep/044f#QuoteAuthorization',
      interactingObject: { '@id': 'gts:interactingObject', '@type': '@id' },
      interactionTarget: { '@id': 'gts:interactionTarget', '@type': '@id' }
    });
    // The quoting post was fetched signed as Alice, through the Pod's remote fetch path.
    expect(lastCtx.called('ldp.remote.get')).toEqual([expect.objectContaining({ resourceUri: QUOTE, webId: ALICE })]);

    // The earlier form (object: the quote, target: the quoted post).
    expect(await receive(pod(), request(BOB, { object: QUOTE, instrument: undefined, target: POST }))).toEqual([
      expect.objectContaining({ type: 'Accept', result: `${STAMPS}/1` })
    ]);
  });

  test('a repeated request for the same quote is answered with the same stamp', async () => {
    const stamps = new Map();
    const first = await receive(pod({ stamps }), request());
    const second = await receive(pod({ stamps }), request());
    expect(first[0]!.result).toBe(`${STAMPS}/1`);
    expect(second[0]!.result).toBe(`${STAMPS}/1`);
    expect(stamps.size).toBe(1);
  });

  test('a refusal of the quote policy is answered with a Reject', async () => {
    const posted = await receive(
      pod({ post: note({ interactionPolicy: { canQuote: { automaticApproval: [CAROL] } } }) }),
      request()
    );
    expect(posted).toEqual([
      {
        collectionUri: `${ALICE}/outbox`,
        '@context': 'https://www.w3.org/ns/activitystreams',
        type: 'Reject',
        actor: ALICE,
        object: REQUEST_ID(BOB),
        to: BOB
      }
    ]);
    expect(lastCtx.called('quote-authorization-stamps.issue')).toEqual([]);
  });

  test('a blocked requester, or one from a blocked domain, gets a Reject', async () => {
    expect(rejected(await receive(pod({ blocked: [MALLORY] }), request(MALLORY)))).toBe(true);
    expect(accepted(await receive(pod({ blocked: [MALLORY] }), request(BOB)))).toBe(true);
    expect(rejected(await receive(pod({ domainBlocks: ['evil.example'] }), request(MALLORY)))).toBe(true);
    expect(accepted(await receive(pod({ domainBlocks: ['evil.example'] }), request(BOB)))).toBe(true);
    // Blocks win over the policy.
    const naming = note({ interactionPolicy: { canQuote: { automaticApproval: [MALLORY] } } });
    expect(rejected(await receive(pod({ post: naming, blocked: [MALLORY] }), request(MALLORY)))).toBe(true);
  });

  test('a post that is not public is its author’s alone to quote, whatever its policy says', async () => {
    const followersOnly = (extra?: JsonLd) => note({ to: `${ALICE}/followers`, ...extra });
    expect(rejected(await receive(pod({ post: followersOnly() }), request()))).toBe(true);
    const publicPolicy = { interactionPolicy: { canQuote: { automaticApproval: PUBLIC } } };
    expect(rejected(await receive(pod({ post: followersOnly(publicPolicy) }), request()))).toBe(true);
    const followersPolicy = { interactionPolicy: { canQuote: { automaticApproval: `${ALICE}/followers` } } };
    expect(rejected(await receive(pod({ post: followersOnly(followersPolicy), followers: [BOB] }), request()))).toBe(
      true
    );
    expect(rejected(await receive(pod({ post: note({ to: BOB }) }), request()))).toBe(true);
    // Unlisted (the public in cc) is public.
    expect(accepted(await receive(pod({ post: note({ to: `${ALICE}/followers`, cc: PUBLIC }) }), request()))).toBe(
      true
    );
  });

  test("on a public post, the post's quote policy decides who is accepted automatically", async () => {
    const withPolicy = (automaticApproval: unknown) => note({ interactionPolicy: { canQuote: { automaticApproval } } });
    expect(accepted(await receive(pod({ post: withPolicy([BOB]) }), request(BOB)))).toBe(true);
    expect(rejected(await receive(pod({ post: withPolicy([BOB]) }), request(MALLORY)))).toBe(true);
    const followers = withPolicy(`${ALICE}/followers`);
    expect(accepted(await receive(pod({ post: followers, followers: [BOB] }), request(BOB)))).toBe(true);
    expect(rejected(await receive(pod({ post: followers, followers: [BOB] }), request(MALLORY)))).toBe(true);
    expect(rejected(await receive(pod({ post: withPolicy([]) }), request(BOB)))).toBe(true);
    expect(accepted(await receive(pod({ post: withPolicy(PUBLIC) }), request()))).toBe(true);
    // A policy written with full IRIs.
    const expanded = note({
      'https://gotosocial.org/ns#interactionPolicy': {
        'https://gotosocial.org/ns#canQuote': { 'https://gotosocial.org/ns#automaticApproval': BOB }
      }
    });
    expect(accepted(await receive(pod({ post: expanded }), request(BOB)))).toBe(true);
    expect(rejected(await receive(pod({ post: expanded }), request(MALLORY)))).toBe(true);
    // A collection of the policy that cannot be read is no answer.
    expect(await receive(pod({ post: followers, followers: [BOB], fail: 'collections' }), request(BOB))).toEqual([]);
  });

  test('a quoting post by someone else than the requester gets a Reject', async () => {
    const byMallory = { [QUOTE]: quoting(QUOTE, MALLORY) };
    expect(rejected(await receive(pod({ remote: byMallory }), request()))).toBe(true);
    const unattributed = { [QUOTE]: { ...quoting(), attributedTo: undefined } };
    expect(rejected(await receive(pod({ remote: unattributed }), request()))).toBe(true);
    // Served under another id than the one requested.
    const otherId = { [QUOTE]: quoting(`${QUOTE}-other`) };
    expect(rejected(await receive(pod({ remote: otherId }), request()))).toBe(true);
    // Or without an id (a document served after a redirect, say).
    const noId = { [QUOTE]: { ...quoting(), id: undefined } };
    expect(rejected(await receive(pod({ remote: noId }), request()))).toBe(true);
    // A quoting post on another server than the requester's is refused without fetching it.
    const elsewhere = await receive(pod(), request(BOB, { instrument: MALLORYS_QUOTE }));
    expect(rejected(elsewhere)).toBe(true);
    expect(lastCtx.called('ldp.remote.get')).toEqual([]);
  });

  test("the quoting post is read from its server, never from what Alice's Pod stores under its id", async () => {
    // An inbound activity stores the nodes it embeds under the ids it gives them: Mallory can make Alice's Pod
    // hold a "copy" of Bob's quote saying anything.
    const forgedByMallory = { [QUOTE]: quoting(QUOTE, MALLORY, { quote: undefined }) };
    expect(accepted(await receive(pod({ cached: forgedByMallory }), request()))).toBe(true);
    expect(lastCtx.called('ldp.remote.get')).toEqual([
      expect.objectContaining({ resourceUri: QUOTE, webId: ALICE, strategy: 'networkOnly' })
    ]);
    // And Bob cannot pass someone else's post on his server off as his own quote through a stored copy.
    const CAROLS_POST = 'https://remote.example/users/carol/statuses/4';
    const remote = { [CAROLS_POST]: quoting(CAROLS_POST, 'https://remote.example/users/carol') };
    const cached = { [CAROLS_POST]: quoting(CAROLS_POST, BOB) };
    expect(rejected(await receive(pod({ remote, cached }), request(BOB, { instrument: CAROLS_POST })))).toBe(true);
  });

  test('a quoting post that does not quote this post gets a Reject', async () => {
    const quotesOther = { [QUOTE]: quoting(QUOTE, BOB, { quote: `${ALICE}/data/notes/9` }) };
    expect(rejected(await receive(pod({ remote: quotesOther }), request()))).toBe(true);
    const quotesNothing = { [QUOTE]: quoting(QUOTE, BOB, { quote: undefined }) };
    expect(rejected(await receive(pod({ remote: quotesNothing }), request()))).toBe(true);
  });

  test('every way a post names the post it quotes is understood', async () => {
    for (const named of [
      { quoteUrl: POST },
      { quoteUri: POST },
      { _misskey_quote: POST },
      { 'https://w3id.org/fep/044f#quote': POST },
      { 'https://w3id.org/fep/044f#quote': { id: POST } },
      { 'as:quoteUrl': POST },
      { 'https://www.w3.org/ns/activitystreams#quoteUrl': POST },
      { 'http://fedibird.com/ns#quoteUri': { '@value': POST } },
      { 'https://misskey-hub.net/ns#_misskey_quote': POST },
      { quoteUrl: POST_URL } // the quoted post's url
    ]) {
      const remote = { [QUOTE]: quoting(QUOTE, BOB, { quote: undefined, ...named }) };
      expect(accepted(await receive(pod({ remote }), request()))).toBe(true);
    }
  });

  test('when the answer cannot be known yet, nothing is sent (the requester may ask again)', async () => {
    for (const fail of ['fetch', 'blocks', 'domains', 'post', 'stamp']) {
      expect(await receive(pod({ fail }), request())).toEqual([]);
    }
  });

  test('a quoting post the recipient may not fetch is checked on the copy in the request, from its server', async () => {
    const embedded = quoting(QUOTE, BOB, { to: `${BOB}/followers` });
    expect(accepted(await receive(pod({ remote: {} }), request(BOB, { instrument: embedded })))).toBe(true);
    // The copy is checked like a fetched post.
    const byMallory = quoting(QUOTE, MALLORY);
    expect(rejected(await receive(pod({ remote: {} }), request(BOB, { instrument: byMallory })))).toBe(true);
    // A fetched post wins over the copy.
    const fetchedByMallory = { [QUOTE]: quoting(QUOTE, MALLORY) };
    expect(rejected(await receive(pod({ remote: fetchedByMallory }), request(BOB, { instrument: embedded })))).toBe(
      true
    );
  });

  test('the author may always quote their own post', async () => {
    const OWN_QUOTE = `${ALICE}/data/notes/2`;
    const own = request(ALICE, { instrument: OWN_QUOTE });
    const local = { [OWN_QUOTE]: quoting(OWN_QUOTE, ALICE) };
    const privatePost = note({ to: `${ALICE}/followers`, interactionPolicy: { canQuote: { automaticApproval: [] } } });
    const posted = await receive(pod({ post: privatePost, local }), own);
    expect(posted).toEqual([expect.objectContaining({ type: 'Accept', to: ALICE, result: `${STAMPS}/1` })]);
    expect(lastCtx.called('ldp.remote.get')).toEqual([]);
    // Still only with a quote that is theirs, on their Pod.
    const carolsQuote = `${CAROL}/data/notes/2`;
    const elsewhere = { [carolsQuote]: quoting(carolsQuote, ALICE) };
    expect(rejected(await receive(pod({ local: elsewhere }), request(ALICE, { instrument: carolsQuote })))).toBe(true);
  });

  test("a request about a post that is not the recipient's own is not theirs to answer", async () => {
    expect(await receive(pod(), request(BOB, { object: `${CAROL}/data/notes/1` }))).toEqual([]);
    expect(await receive(pod({ post: note({ attributedTo: CAROL }) }), request())).toEqual([]);
    expect(await receive(pod(), request(BOB, { object: undefined, instrument: QUOTE }))).toEqual([]);
    expect(await receive(pod(), request(BOB, { object: `${ALICE}/data/notes/missing` }))).toEqual([]);
  });

  test('off switch: every request is accepted, as before, with a proper stamp', async () => {
    await withBindingOff(async () => {
      const posted = await receive(
        pod({ blocked: [MALLORY], post: note({ to: `${ALICE}/followers` }), fail: 'fetch' }),
        request(MALLORY)
      );
      expect(posted).toEqual([
        expect.objectContaining({
          '@context': QUOTE_AUTHORIZATION_CONTEXT,
          type: 'Accept',
          object: REQUEST_ID(MALLORY),
          result: `${STAMPS}/1`,
          to: MALLORY
        })
      ]);
      expect(lastCtx.called('quote-authorization-stamps.issue')).toEqual([
        { authorUri: ALICE, quotePostUri: MALLORYS_QUOTE, quotedObjectUri: POST }
      ]);
      // A stamp that cannot be stored is still no Accept.
      expect(await receive(pod({ fail: 'stamp' }), request(MALLORY))).toEqual([]);
    });
  });
});

// ---------------------------------------------------------------------------------------------------------------

describe('quote authorization stamps: stored once per quote, readable by anyone, served as Mastodon reads them', () => {
  const jsonld = require('jsonld');
  const AS_CONTEXT_DOCUMENT = require('../config/context-as.json');

  const POST = `${ALICE}/data/notes/1`;
  const QUOTE = 'https://remote.example/users/bob/statuses/2';
  const STAMPS = `${ALICE}/data/quote-authorizations`;
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the first stamp's URI, as the tests expect it
  const STAMP = `${STAMPS}/stamp-1`;

  const documentLoader = async (url: string) => {
    if (url === 'https://www.w3.org/ns/activitystreams') {
      return { contextUrl: null, documentUrl: url, document: AS_CONTEXT_DOCUMENT };
    }
    throw new Error(`No network in tests: ${url}`);
  };

  const makeService = () => {
    const service = {
      ...quoteAuthorizationStamps.methods,
      settings: quoteAuthorizationStamps.settings,
      logger: quiet,
      actions: { getContainerUri: jest.fn(async () => STAMPS) }
    };
    quoteAuthorizationStamps.created.call(service);
    return service;
  };

  /** A Pod with a triplestore holding the posted stamps (as quads, after a JSON-LD round trip). */
  const podStore = ({ containerExists = true, failPost = false } = {}) => {
    const stored = new Map<string, string>();
    const answers = {
      'ldp.container.exist': () => containerExists,
      'ldp.container.createAndAttach': () => {
        containerExists = true;
      },
      'ldp.container.post': async (params: Params) => {
        if (failPost) throw new Error('triplestore down');
        const uri = `${STAMPS}/stamp-${stored.size + 1}`;
        const nquads = await jsonld.toRDF(
          { '@id': uri, ...params.resource },
          { format: 'application/n-quads', documentLoader }
        );
        stored.set(uri, nquads);
        return uri;
      },
      'triplestore.query': (params: Params) => {
        const match = [...stored.entries()].find(([, nquads]) =>
          ['interactingObject', 'interactionTarget'].every(term => {
            const iri = new RegExp(`<https://gotosocial.org/ns#${term}> <([^>]+)>`).exec(nquads)?.[1];
            return iri && params.query.includes(`<https://gotosocial.org/ns#${term}> <${iri}>`);
          })
        );
        return match ? [{ stamp: { value: match[0] } }] : [];
      }
    };
    return { stored, answers };
  };
  const issue = (service: ReturnType<typeof makeService>, ctx: FakeCtx, params: Params = {}) =>
    quoteAuthorizationStamps.actions.issue.handler.call(service, {
      ...ctx,
      params: { authorUri: ALICE, quotePostUri: QUOTE, quotedObjectUri: POST, ...params }
    });

  test('each stamp is readable by anyone; the container is the owner’s', () => {
    expect(quoteAuthorizationStamps.settings).toMatchObject({
      path: '/quote-authorizations',
      acceptedTypes: ['https://w3id.org/fep/044f#QuoteAuthorization'],
      newResourcesPermissions: { anon: { read: true } },
      permissions: {}
    });
  });

  test('the LDP write checks leave the stamps service alone and keep everyone else out', async () => {
    const { LdpWritePermissionsMiddleware } = require('../middlewares/ldp-write-permissions.mts');
    const middleware = LdpWritePermissionsMiddleware({ enabled: true });
    // What the service calls internally (as 'system', or with Alice's WebID to create her container) is not the
    // LDP HTTP API, so it is not checked there.
    for (const name of ['ldp.container.createAndAttach', 'ldp.container.post', 'ldp.container.exist']) {
      const next = jest.fn();
      expect(middleware.localAction(next, { name })).toBe(next);
    }
    // Over HTTP: the stamps carry anonymous read only (newResourcesPermissions), the container nothing (permissions).
    const action = (name: string) => ({
      name,
      service: {
        getUriFromSlugParts: (slugParts: string[], username: string) => `${BASE}${[username, ...slugParts].join('/')}`
      }
    });
    const write = async (name: string, webId: string | undefined, slugParts: string[]) => {
      const next = jest.fn(async () => 'written');
      const ctx = {
        params: { username: 'alice', slugParts },
        meta: { webId, parser: 'sparql' },
        call: jest.fn(async () => ({ read: slugParts.length > 2, write: false, append: false }))
      };
      try {
        return await middleware.localAction(next, action(name))(ctx);
      } catch (error) {
        return (error as { code?: unknown }).code;
      }
    };
    const stamp = ['data', 'quote-authorizations', 'stamp-1'];
    const container = ['data', 'quote-authorizations'];
    for (const webId of [undefined, BOB, CAROL]) {
      expect(await write('ldp.api.post', webId, container)).toBe(403);
      expect(await write('ldp.api.put', webId, stamp)).toBe(403);
      expect(await write('ldp.api.patch', webId, stamp)).toBe(403);
      expect(await write('ldp.api.delete', webId, stamp)).toBe(403);
    }
    expect(await write('ldp.api.delete', ALICE, stamp)).toBe('written');
  });

  test('a stamp is stored once per quote, and a repeated request gets the same one', async () => {
    const service = makeService();
    const { stored, answers } = podStore();
    const ctx = makeCtx(answers);
    expect(await issue(service, ctx)).toBe(`${STAMPS}/stamp-1`);
    expect(await issue(service, ctx)).toBe(`${STAMPS}/stamp-1`);
    expect(stored.size).toBe(1);
    // Two requests at once still make one stamp.
    const both = await Promise.all([
      issue(service, ctx, { quotePostUri: `${QUOTE}-b` }),
      issue(service, ctx, { quotePostUri: `${QUOTE}-b` })
    ]);
    expect(both).toEqual([`${STAMPS}/stamp-2`, `${STAMPS}/stamp-2`]);
    // Another quote gets another stamp.
    expect(await issue(service, ctx, { quotePostUri: `${QUOTE}-c` })).toBe(`${STAMPS}/stamp-3`);
    expect(ctx.called('ldp.container.post')).toHaveLength(3);
    expect(ctx.called('ldp.container.post')[0]).toMatchObject({ containerUri: STAMPS, webId: 'system' });
  });

  test('the container of a Pod that predates it is created with the first stamp; failures throw', async () => {
    const service = makeService();
    const { answers } = podStore({ containerExists: false });
    const ctx = makeCtx(answers);
    await issue(service, ctx);
    expect(ctx.called('ldp.container.createAndAttach')).toEqual([{ containerUri: STAMPS, webId: ALICE }]);

    const failing = makeCtx(podStore({ failPost: true }).answers);
    await expect(issue(makeService(), failing)).rejects.toThrow('triplestore down');
    await expect(
      issue(makeService(), makeCtx(podStore().answers), { quotePostUri: 'https://x.example/a b' })
    ).rejects.toThrow('Not a usable IRI');
  });

  test('the stored stamp reads back in the shape Mastodon verifies', async () => {
    const service = makeService();
    const { stored, answers } = podStore();
    const uri = await issue(service, makeCtx(answers));

    // What the container's get asks of ldp.resource.get: the FEP-044f context, unless the client asked another.
    const getCtx = makeCtx({
      'ldp.resource.get': async (params: Params) => {
        if (typeof params.jsonContext === 'string') return {}; // another context, asked by the client
        const expanded = await jsonld.fromRDF(stored.get(params.resourceUri), { format: 'application/n-quads' });
        return jsonld.frame(
          expanded,
          { '@context': params.jsonContext, '@id': params.resourceUri },
          { documentLoader }
        );
      }
    });
    const served = await quoteAuthorizationStamps.actions.get.handler.call(service, {
      ...getCtx,
      params: { resourceUri: uri, accept: 'application/ld+json' }
    });
    expect(getCtx.called('ldp.resource.get')[0]).toMatchObject({
      resourceUri: uri,
      accept: 'application/ld+json',
      jsonContext: QUOTE_AUTHORIZATION_CONTEXT
    });
    expect(served).toEqual({
      '@context': [
        'https://www.w3.org/ns/activitystreams',
        {
          QuoteAuthorization: 'https://w3id.org/fep/044f#QuoteAuthorization',
          QuoteRequest: 'https://w3id.org/fep/044f#QuoteRequest',
          gts: 'https://gotosocial.org/ns#',
          interactingObject: { '@id': 'gts:interactingObject', '@type': '@id' },
          interactionTarget: { '@id': 'gts:interactionTarget', '@type': '@id' }
        }
      ],
      id: uri,
      type: 'QuoteAuthorization',
      attributedTo: ALICE,
      interactingObject: QUOTE,
      interactionTarget: POST
    });
    // As stored: full IRIs, so the stamp is found again by the quote it is for.
    expect(stored.get(uri)).toContain(
      '<http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://w3id.org/fep/044f#QuoteAuthorization>'
    );
    expect(stored.get(uri)).toContain(`<https://gotosocial.org/ns#interactingObject> <${QUOTE}>`);

    // A client asking for another context gets it.
    await quoteAuthorizationStamps.actions.get.handler.call(service, {
      ...getCtx,
      params: { resourceUri: uri, accept: 'application/ld+json', jsonContext: 'https://example.org/ctx' }
    });
    expect(getCtx.called('ldp.resource.get')[1]!.jsonContext).toBe('https://example.org/ctx');
  });
});
