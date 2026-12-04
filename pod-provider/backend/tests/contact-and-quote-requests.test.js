'use strict';

// The package root of @semapps/activitypub loads every SemApps service; these services only need its constants,
// its handler mixin (registered by a broker, not used here) and matchActivity.
jest.mock('@semapps/activitypub', () => ({
  ...jest.requireActual('@semapps/activitypub/dist/constants.js'),
  ActivitiesHandlerMixin: {},
  matchActivity: jest.requireActual('@semapps/activitypub/dist/utils/matchActivity.js').default
}));
jest.mock('@semapps/ldp', () => ({
  arrayOf: value => (value === undefined || value === null ? [] : Array.isArray(value) ? value : [value])
}));

const contactRequests = require('../services/contacts/request');
const quoteAuthorization = require('../services/quote-authorization.service');
const { ENV } = require('../lib/actor-binding');

const BASE = 'https://pod.example/';
const ALICE = `${BASE}alice`; // local user
const CAROL = `${BASE}carol`; // another local user
const BOB = 'https://remote.example/users/bob';
const MALLORY = 'https://evil.example/users/mallory';
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';

const quiet = { warn: () => {}, info: () => {}, error: () => {}, debug: () => {} };

async function withBindingOff(run) {
  const previous = process.env[ENV];
  process.env[ENV] = 'false';
  try {
    return await run();
  } finally {
    if (previous === undefined) delete process.env[ENV];
    else process.env[ENV] = previous;
  }
}

const actorDoc = uri => ({
  id: uri,
  outbox: `${uri}/outbox`,
  followers: `${uri}/followers`,
  'apods:contacts': `${uri}/contacts`,
  'apods:contactRequests': `${uri}/contact-requests`,
  'apods:rejectedContacts': `${uri}/rejected-contacts`,
  blocked: `${uri}/blocked`
});

/** A ctx whose calls are answered by `answers[action](params)` and recorded. */
function makeCtx(answers = {}) {
  const calls = [];
  return {
    calls,
    called: action => calls.filter(call => call.action === action).map(call => call.params),
    meta: {},
    call: jest.fn(async (action, params) => {
      calls.push({ action, params });
      if (answers[action]) return answers[action](params);
      if (action === 'activitypub.actor.get') return actorDoc(params.actorUri);
      return null;
    })
  };
}

// ---------------------------------------------------------------------------------------------------------------

describe('contact requests: only a request the user received, and addressed to them, can be accepted', () => {
  const service = { ...contactRequests.methods, logger: quiet };
  const { acceptContactRequest, contactRequest, inviteLinkContactRequest } = contactRequests.activities;

  // Bob asked Alice to be a contact; Alice's inbox filed and stored the request.
  const BOBS_REQUEST = `https://remote.example/users/bob/activities/offer-1`;
  const bobsRequest = {
    id: BOBS_REQUEST,
    type: 'Offer',
    actor: BOB,
    target: ALICE,
    to: ALICE,
    object: { type: 'Add', object: { id: 'https://remote.example/users/bob/profile', type: 'semapps:Profile' } }
  };
  const aliceAccepts = (request = bobsRequest, extra = {}) => ({
    type: 'Accept',
    actor: ALICE,
    object: request,
    to: request.actor,
    ...extra
  });
  const alicesPod = ({ filed = [BOBS_REQUEST], stored = { [BOBS_REQUEST]: bobsRequest }, fail } = {}) => ({
    'activitypub.collection.includes': params => {
      if (fail) throw new Error('triplestore down');
      return params.collectionUri === `${ALICE}/contact-requests` && filed.includes(params.itemUri);
    },
    'ldp.remote.get': params => {
      if (!stored[params.resourceUri]) throw Object.assign(new Error('Not found'), { code: 404 });
      return stored[params.resourceUri];
    }
  });
  const emit = (ctx, activity) => acceptContactRequest.onEmit.call(service, ctx, activity, ALICE);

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
    expect(ctx.calls[added].params.collectionUri).toBe(`${ALICE}/contact-requests`);
    expect(added).toBeLessThan(posted);
  });

  describe('an Accept received for a contact request', () => {
    // Alice asked Bob; her Pod stored the request it sent.
    const ALICES_REQUEST = `${ALICE}/data/activities/offer-9`;
    const alicesRequest = { id: ALICES_REQUEST, type: 'Offer', actor: ALICE, target: BOB, to: BOB };
    const accept = (actor, request) => ({ type: 'Accept', actor, object: request });
    const sentByAlice = (stored = { [ALICES_REQUEST]: alicesRequest }) => ({
      'activitypub.activity.get': params => {
        if (!stored[params.resourceUri]) throw new Error('Not found');
        return stored[params.resourceUri];
      },
      'activitypub.actor.get': params => ({ ...actorDoc(params.actorUri), url: `${params.actorUri}/profile` })
    });
    const receive = (ctx, activity) => acceptContactRequest.onReceive.call(service, ctx, activity, ALICE);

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

describe("quote requests: automatic acceptance follows the quoted post's author", () => {
  const service = { ...quoteAuthorization.methods, logger: quiet };
  const { quoteRequest } = quoteAuthorization.activities;

  const POST = `${ALICE}/data/notes/1`;
  const QUOTE = 'https://remote.example/users/bob/statuses/2';
  const request = (actor = BOB, extra = {}) => ({
    id: `${actor}/quote-requests/1`,
    type: 'QuoteRequest',
    actor,
    object: POST,
    instrument: QUOTE,
    ...extra
  });
  const note = extra => ({ id: POST, type: 'Note', attributedTo: ALICE, to: PUBLIC, ...extra });
  const pod = ({ post = note(), blocked = [], followers = [], fail } = {}) => ({
    'ldp.resource.get': params => {
      if (fail === 'post') throw new Error('triplestore down');
      if (params.resourceUri !== POST) throw new Error('Not found');
      return post;
    },
    'triplestore.query': params => {
      if (fail === 'blocks') throw new Error('triplestore down');
      return blocked.some(actor => params.query.includes(`<${actor}>`));
    },
    'activitypub.collection.includes': params =>
      params.collectionUri === `${ALICE}/followers` && followers.includes(params.itemUri)
  });
  const receive = async (answers, activity) => {
    const ctx = makeCtx(answers);
    await quoteRequest.onReceive.call(service, ctx, activity, ALICE);
    return ctx.called('activitypub.outbox.post');
  };

  test('a public post of the recipient is quoted automatically by anyone not blocked (FEP-044f form)', async () => {
    const [accept] = await receive(pod(), request());
    expect(accept).toMatchObject({
      collectionUri: `${ALICE}/outbox`,
      type: 'Accept',
      actor: ALICE,
      object: `${BOB}/quote-requests/1`,
      to: BOB,
      result: { attributedTo: ALICE, interactingObject: QUOTE, interactionTarget: POST }
    });
    // The earlier form (object: the quote, target: the quoted post).
    expect(await receive(pod(), request(BOB, { object: QUOTE, instrument: undefined, target: POST }))).toHaveLength(1);
  });

  test('a blocked requester gets no automatic acceptance', async () => {
    expect(await receive(pod({ blocked: [MALLORY] }), request(MALLORY))).toEqual([]);
    expect(await receive(pod({ blocked: [MALLORY] }), request(BOB))).toHaveLength(1);
  });

  test('without a quote policy, a post that is not public is not quoted automatically', async () => {
    expect(await receive(pod({ post: note({ to: `${ALICE}/followers` }) }), request())).toEqual([]);
    expect(await receive(pod({ post: note({ to: BOB, cc: PUBLIC }) }), request())).toHaveLength(1);
  });

  test("the post's quote policy decides who is accepted automatically", async () => {
    const withPolicy = automaticApproval =>
      note({ to: `${ALICE}/followers`, interactionPolicy: { canQuote: { automaticApproval } } });
    expect(await receive(pod({ post: withPolicy([BOB]) }), request(BOB))).toHaveLength(1);
    expect(await receive(pod({ post: withPolicy([BOB]) }), request(MALLORY))).toEqual([]);
    expect(await receive(pod({ post: withPolicy(`${ALICE}/followers`), followers: [BOB] }), request(BOB))).toHaveLength(
      1
    );
    expect(await receive(pod({ post: withPolicy(`${ALICE}/followers`), followers: [BOB] }), request(MALLORY))).toEqual(
      []
    );
    expect(await receive(pod({ post: withPolicy([]) }), request(BOB))).toEqual([]);
    // A public policy on a public post, and a policy written with full IRIs.
    expect(
      await receive(pod({ post: note({ interactionPolicy: { canQuote: { automaticApproval: PUBLIC } } }) }), request())
    ).toHaveLength(1);
    const expanded = note({
      to: `${ALICE}/followers`,
      'https://gotosocial.org/ns#interactionPolicy': {
        'https://gotosocial.org/ns#canQuote': { 'https://gotosocial.org/ns#automaticApproval': BOB }
      }
    });
    expect(await receive(pod({ post: expanded }), request(BOB))).toHaveLength(1);
    // Blocks win over the policy.
    expect(await receive(pod({ post: withPolicy([MALLORY]), blocked: [MALLORY] }), request(MALLORY))).toEqual([]);
  });

  test("a post that is not the recipient's own is never accepted on their behalf", async () => {
    expect(await receive(pod(), request(BOB, { object: `${CAROL}/data/notes/1` }))).toEqual([]);
    expect(await receive(pod({ post: note({ attributedTo: CAROL }) }), request())).toEqual([]);
    expect(await receive(pod(), request(BOB, { object: undefined, instrument: QUOTE }))).toEqual([]);
  });

  test('a lookup that fails accepts nothing', async () => {
    expect(await receive(pod({ fail: 'post' }), request())).toEqual([]);
    expect(await receive(pod({ fail: 'blocks' }), request())).toEqual([]);
  });

  test('off switch: every request is accepted, as before', async () => {
    await withBindingOff(async () => {
      expect(
        await receive(pod({ blocked: [MALLORY], post: note({ to: `${ALICE}/followers` }) }), request(MALLORY))
      ).toHaveLength(1);
    });
  });
});
