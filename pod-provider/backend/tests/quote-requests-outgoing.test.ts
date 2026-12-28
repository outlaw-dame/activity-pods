/**
 * Asking to quote another server's post (services/quote-requests-outgoing.service.mts): the QuoteRequest that
 * leaves with the quote, and the stamp put on the quote post when the quoted post's author approves.
 */
// The package root of @semapps/activitypub loads every SemApps service; this one only needs the handler mixin.
jest.mock('@semapps/activitypub', () => ({ ActivitiesHandlerMixin: {} }));
jest.mock('@semapps/ldp', () => ({ getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1] }));

const { QuoteRequestsOutgoingService: service, remoteQuoteOf, isQuoteRequestsEnabled } = require('../services/quote-requests-outgoing.service.mts');

type Params = Record<string, any>;

const BASE = 'https://pods.example';
const ALICE = `${BASE}/alice`;
const BOB = 'https://mastodon.example/users/bob';
const QUOTED = 'https://mastodon.example/users/bob/statuses/1';
const POST = `${ALICE}/data/q1`;
const REQUEST = `${ALICE}/data/r1`;
const STAMP = 'https://mastodon.example/users/bob/quote_authorizations/9';

const create = (object: Params) => ({ type: 'Create', actor: ALICE, object });
const quotePost = (extra: Params = {}) => ({
  id: POST,
  type: 'Note',
  attributedTo: ALICE,
  content: 'look',
  to: ['https://www.w3.org/ns/activitystreams#Public'],
  cc: [`${ALICE}/followers`],
  quote: QUOTED,
  ...extra
});

const self = {
  settings: { baseUrl: BASE, enabled: true },
  logger: { info: jest.fn(), warn: jest.fn() },
  ownerMeta: service.methods.ownerMeta
};

const makeCtx = (answers: Record<string, (params: Params) => unknown>) => {
  const calls: { action: string; params: Params; opts?: Params }[] = [];
  return {
    calls,
    posted: () => calls.filter(c => c.action === 'activitypub.outbox.post'),
    call: jest.fn(async (action: string, params: Params, opts?: Params) => {
      calls.push({ action, params, opts });
      const answer = answers[action];
      if (!answer) return null;
      return answer(params);
    })
  };
};

describe('which posts ask to quote', () => {
  test('a quote of one post on another server', () => {
    expect(remoteQuoteOf(create(quotePost()), BASE)).toEqual({ post: quotePost(), postUri: POST, quotedUri: QUOTED });
    expect(remoteQuoteOf(create(quotePost({ quote: undefined, quoteUrl: QUOTED, _misskey_quote: QUOTED })), BASE)?.quotedUri).toBe(QUOTED);
  });

  test('not a quote of a post on this provider, a post already stamped, or a plain post', () => {
    expect(remoteQuoteOf(create(quotePost({ quote: `${BASE}/carol/data/p1` })), BASE)).toBeNull();
    expect(remoteQuoteOf(create(quotePost({ quoteAuthorization: STAMP })), BASE)).toBeNull();
    expect(remoteQuoteOf(create(quotePost({ quote: undefined })), BASE)).toBeNull();
    expect(remoteQuoteOf({ type: 'Announce', actor: ALICE, object: QUOTED }, BASE)).toBeNull();
  });

  test('the off switch', () => {
    expect(isQuoteRequestsEnabled({})).toBe(true);
    expect(isQuoteRequestsEnabled({ POD_QUOTE_REQUESTS: 'false' })).toBe(false);
  });
});

describe('the QuoteRequest', () => {
  const answers = {
    'ldp.remote.get': () => ({ id: QUOTED, type: 'Note', attributedTo: BOB }),
    'activitypub.actor.get': () => ({ id: ALICE, outbox: `${ALICE}/outbox` })
  };

  test('goes to the quoted post’s author, from the quoting person', async () => {
    const ctx = makeCtx(answers);
    await service.activities.remoteQuote.onEmit.call(self, ctx, create(quotePost()), ALICE);
    expect(ctx.posted()).toHaveLength(1);
    const { params, opts } = ctx.posted()[0]!;
    expect(params).toEqual(
      expect.objectContaining({ collectionUri: `${ALICE}/outbox`, type: 'QuoteRequest', actor: ALICE, object: QUOTED, instrument: POST, to: BOB })
    );
    expect(opts).toEqual({ meta: { webId: ALICE, impersonatedUser: undefined, dataset: expect.any(String) } });
  });

  test('is not sent when the quoted post cannot be read', async () => {
    const ctx = makeCtx({ ...answers, 'ldp.remote.get': () => { throw new Error('gone'); } });
    await service.activities.remoteQuote.onEmit.call(self, ctx, create(quotePost()), ALICE);
    expect(ctx.posted()).toHaveLength(0);
  });
});

describe('the approval', () => {
  const accept = (extra: Params = {}) => ({ type: 'Accept', actor: BOB, object: REQUEST, result: STAMP, ...extra });
  const stored: Record<string, Params> = {
    [REQUEST]: { id: REQUEST, type: 'QuoteRequest', actor: ALICE, object: QUOTED, instrument: POST, to: BOB },
    [POST]: { '@context': 'https://www.w3.org/ns/activitystreams', ...quotePost() }
  };
  const answers = {
    'ldp.resource.get': (params: Params) => stored[params.resourceUri] ?? null,
    'activitypub.actor.get': () => ({ id: ALICE, outbox: `${ALICE}/outbox` })
  };

  test('puts the stamp on the quote post and sends the update to its audience', async () => {
    const ctx = makeCtx(answers);
    await service.activities.quoteApproved.onReceive.call(self, ctx, accept(), ALICE);
    expect(ctx.posted()).toHaveLength(1);
    const { params } = ctx.posted()[0]!;
    expect(params.type).toBe('Update');
    expect(params.object).toEqual(expect.objectContaining({ id: POST, quote: QUOTED, quoteAuthorization: STAMP }));
    expect(params.object['@context']).toBeUndefined();
    expect(params.to).toEqual(quotePost().to);
    expect(params.cc).toEqual(quotePost().cc);
  });

  test('is ignored from someone who was not asked, for a stamp on another server, or for a request that is not ours', async () => {
    for (const activity of [
      accept({ actor: 'https://elsewhere.example/users/eve' }),
      accept({ result: 'https://elsewhere.example/stamps/1' }),
      accept({ object: 'https://elsewhere.example/requests/1' })
    ]) {
      const ctx = makeCtx(answers);
      await service.activities.quoteApproved.onReceive.call(self, ctx, activity, ALICE);
      expect(ctx.posted()).toHaveLength(0);
    }
  });

  test('is ignored when the post was edited to quote another post, or no post, while the request waited', async () => {
    for (const edited of [
      { ...quotePost(), quote: 'https://elsewhere.example/notes/9', quoteUrl: 'https://elsewhere.example/notes/9', _misskey_quote: undefined },
      { type: 'Note', id: POST, attributedTo: ALICE, content: 'no quote now', to: quotePost().to }
    ]) {
      const ctx = makeCtx({
        ...answers,
        'ldp.resource.get': (params: Params) => (params.resourceUri === POST ? edited : stored[params.resourceUri])
      });
      await service.activities.quoteApproved.onReceive.call(self, ctx, accept(), ALICE);
      expect(ctx.posted()).toHaveLength(0);
    }
  });

  test('is ignored when the post is already stamped', async () => {
    const ctx = makeCtx({
      ...answers,
      'ldp.resource.get': (params: Params) => (params.resourceUri === POST ? { ...quotePost(), quoteAuthorization: STAMP } : stored[params.resourceUri])
    });
    await service.activities.quoteApproved.onReceive.call(self, ctx, accept(), ALICE);
    expect(ctx.posted()).toHaveLength(0);
  });
});
