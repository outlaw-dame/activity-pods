'use strict';

// A post one of our accounts makes in an ATProto app is posted once to that account's outbox, and the event it sets
// off tells the sidecar not to write it to ATProto again.

const { ServiceBroker } = require('moleculer');
const { AtprotoPostReceiverService: receiver } = require('../services/atproto-post-receiver.service.mts');
const { OutboxEmitterService: emitter } = require('../services/outbox-emitter.service.mts');

const ALICE = 'http://localhost:3000/alice';
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const POST = `${ALICE}/data/as/note/1`;
const intent = letter => letter.repeat(64);
const REF = { canonicalRefId: 'ref-1', atUri: 'at://did:plc:alice/app.bsky.feed.post/3k1' };

const note = (fields = {}) => ({
  id: 'https://bsky.app/profile/did:plc:alice/post/3k1',
  type: 'Note',
  attributedTo: ALICE,
  content: '<p>hello</p>',
  published: '2026-12-25T10:00:00.000Z',
  url: 'https://bsky.app/profile/did:plc:alice/post/3k1',
  context: 'https://bsky.app/x/context',
  replies: 'https://bsky.app/x/replies',
  to: [PUBLIC],
  cc: [`${ALICE}/followers`, 'https://remote.example/users/bob'],
  ...fields
});
const body = (type, object, overrides = {}) => ({
  actorUri: ALICE,
  activity: { id: 'urn:x', '@context': ['x'], type, actor: ALICE, object, to: [PUBLIC] },
  bridge: {
    canonicalIntentId: intent('a'),
    sourceProtocol: 'atproto',
    provenance: { originProtocol: 'atproto', originEventId: REF.atUri, projectionMode: 'native' },
    object: REF
  },
  ...overrides
});

let broker;
const saved = {};
const SWITCHES = ['POD_ATPROTO_POSTS_TO_FEDIVERSE', 'SEMAPPS_ACTIVITYPUB_REMOTE_DELIVERY_MODE'];
beforeEach(() => SWITCHES.forEach(key => { saved[key] = process.env[key]; delete process.env[key]; }));
afterEach(async () => {
  SWITCHES.forEach(key => { if (saved[key] === undefined) delete process.env[key]; else process.env[key] = saved[key]; });
  await broker.stop();
});

function fakeRedis() {
  const values = new Map();
  return {
    values,
    get: async key => values.get(key) ?? null,
    del: async key => values.delete(key),
    set: async (key, value, _ex, _ttl, nx) => {
      if (nx && values.has(key)) return null;
      values.set(key, value);
      return 'OK';
    }
  };
}

async function start({ stored, post } = {}) {
  const posted = [];
  const events = [];
  const redis = fakeRedis();
  broker = new ServiceBroker({ logger: false });
  broker.createService({
    ...receiver,
    dependencies: [],
    started() { this.redis = redis; },
    stopped() {}
  });
  broker.createService({
    ...emitter,
    dependencies: [],
    settings: { ...emitter.settings, remoteDeliveryMode: 'native' },
    methods: { ...emitter.methods, async deliverObservationToSidecar(event) { events.push(event); } }
  });
  broker.createService({
    name: 'activitypub.actor',
    actions: {
      // As SemApps does: without the Pod's dataset, an actor counts as remote.
      get: ctx => ctx.meta.dataset === 'alice' &&
        ({ id: ALICE, outbox: `${ALICE}/outbox`, followers: `${ALICE}/followers-list` })
    }
  });
  broker.createService({ name: 'jsonld.context', actions: { get: () => ['as', 'pod'] } });
  broker.createService({
    name: 'auth.account',
    actions: { findByWebId: ctx => (ctx.params.webId === ALICE ? { webId: ALICE, username: 'alice' } : null) }
  });
  broker.createService({
    name: 'ldp.resource',
    actions: {
      get() {
        if (!stored) throw Object.assign(new Error('not found'), { code: 404 });
        return stored;
      }
    }
  });
  broker.createService({
    name: 'activitypub.outbox',
    actions: {
      async post(ctx) {
        posted.push({ params: ctx.params, webId: ctx.meta.webId });
        if (post) await post(ctx);
        const { collectionUri, ...activity } = ctx.params;
        const object = activity.type === 'Create' ? { ...activity.object, id: POST } : activity.object;
        const result = { ...activity, id: `${ALICE}/data/as/activity/${posted.length}`, object };
        // As SemApps does: the event drops the webId and keeps the rest of the caller's meta.
        ctx.emit('activitypub.outbox.posted', { activity: result }, { meta: { webId: null } });
        ctx.emit('activitypub.outbox.posted', { activity: { type: 'QuoteRequest', actor: ALICE, id: 'q' } }, { meta: { webId: null } });
        return result;
      }
    }
  });
  await broker.start();
  const receive = async params => {
    const ctx = { meta: {} };
    const answer = await broker.call('atproto-post-receiver.receive', params, ctx);
    return { status: ctx.meta.$statusCode, ...answer };
  };
  return { posted, events, redis, receive };
}
const settle = () => new Promise(resolve => { setTimeout(resolve, 20); });

test('a new post goes to the outbox with ids and addresses of our own', async () => {
  const { posted, events, receive } = await start();
  expect(await receive(body('Create', note()))).toMatchObject({ status: 200, success: true, objectId: POST });
  expect(posted).toHaveLength(1);
  const { params, webId } = posted[0];
  expect(webId).toBe(ALICE);
  expect(params).toMatchObject({ collectionUri: `${ALICE}/outbox`, type: 'Create', actor: ALICE, to: [PUBLIC] });
  expect(params.cc).toEqual([`${ALICE}/followers-list`, 'https://remote.example/users/bob']);
  expect(params.id).toBeUndefined();
  // The Pod's terms and the sidecar's: the store drops what it has no term for.
  expect(params['@context']).toEqual(['as', 'pod', 'x']);
  expect(params.object['@context']).toEqual(['as', 'pod', 'x']);
  for (const field of ['id', 'url', 'context', 'replies']) expect(params.object[field]).toBeUndefined();
  expect(params.object).toMatchObject({ type: 'Note', attributedTo: ALICE, content: '<p>hello</p>', cc: params.cc });

  await settle();
  const create = events.find(event => event.activityType === 'Create');
  expect(create.meta.protocolBridge).toEqual({
    canonicalIntentId: intent('a'),
    sourceProtocol: 'atproto',
    provenance: { originProtocol: 'atproto', originEventId: REF.atUri, projectionMode: 'mirrored' },
    object: REF
  });
  // Another activity set off in the same call is not the post.
  expect(events.find(event => event.activityType === 'QuoteRequest').meta.protocolBridge).toBeUndefined();
});

test('a post dated in the future is published now', async () => {
  const { posted, receive } = await start();
  await receive(body('Create', note({ published: '2999-01-01T00:00:00.000Z' })));
  expect(Date.parse(posted[0].params.object.published)).toBeLessThanOrEqual(Date.now());
});

test('the same intent is posted once, also while the first is still running', async () => {
  let release;
  const { posted, receive } = await start({ post: () => new Promise(resolve => { release = resolve; }) });
  const first = receive(body('Create', note()));
  while (!release) await settle();
  expect(await receive(body('Create', note()))).toMatchObject({ status: 503, error: 'in_progress' });
  release();
  const answer = await first;
  expect(await receive(body('Create', note()))).toMatchObject({ status: 200, objectId: answer.objectId, activityId: answer.activityId });
  expect(posted).toHaveLength(1);
});

test('a failed post can be tried again; a refused one is final', async () => {
  let failure = new Error('store down');
  const { posted, receive } = await start({ post: () => { if (failure) throw failure; } });
  expect(await receive(body('Create', note()))).toMatchObject({ status: 500 });
  failure = Object.assign(new Error('blocked'), { code: 403 });
  expect(await receive(body('Create', note()))).toMatchObject({ status: 422, error: 'rejected' });
  failure = null;
  expect(await receive(body('Create', note()))).toMatchObject({ status: 200 });
  expect(posted).toHaveLength(3);
});

test('an edit changes what readers see and keeps the rest of the stored post', async () => {
  const stored = {
    id: POST, type: 'Note', attributedTo: ALICE, content: '<p>old</p>', contentMap: { en: '<p>old</p>' }, summary: 'cw', 'as:sensitive': true,
    inReplyTo: 'https://remote.example/n/1', to: [PUBLIC], cc: [`${ALICE}/followers-list`]
  };
  const { posted, receive } = await start({ stored });
  const edit = note({ id: POST, content: '<p>new</p>', updated: '2026-12-25T11:00:00.000Z', inReplyTo: 'https://evil.example/x' });
  expect(await receive(body('Update', edit))).toMatchObject({ status: 200, objectId: POST });
  const { object, to, cc } = posted[0].params;
  expect(object).toEqual({
    '@context': ['as', 'pod', 'x'],
    id: POST, type: 'Note', attributedTo: ALICE, content: '<p>new</p>', updated: '2026-12-25T11:00:00.000Z',
    inReplyTo: 'https://remote.example/n/1', to: [PUBLIC], cc: [`${ALICE}/followers-list`]
  });
  expect([to, cc]).toEqual([stored.to, stored.cc]);
});

test('an edit keeps media it does not state, and people only the fediverse can name who are still in the text', async () => {
  const bob = { type: 'Mention', href: 'https://remote.example/users/bob', name: '@bob@remote.example' };
  const carol = { type: 'Mention', href: 'https://remote.example/users/carol', name: '@carol@remote.example' };
  const tag = { type: 'Hashtag', name: '#new' };
  const attachment = [{ type: 'Image', url: 'https://cdn.example/1' }];
  const stored = { id: POST, type: 'Note', attributedTo: ALICE, content: 'x', to: [PUBLIC], tag: [bob, carol], attachment };
  const { posted, receive } = await start({ stored });
  await receive(body('Update', note({ id: POST, content: '<p>hi @bob@remote.example #new</p>', tag: [tag] })));
  expect(posted[0].params.object).toMatchObject({ tag: [tag, bob], attachment });
  await receive(body('Update', note({ id: POST, attachment: [] }), {
    bridge: { canonicalIntentId: intent('b'), provenance: { originProtocol: 'atproto' } }
  }));
  expect(posted[1].params.object.attachment).toEqual([]);
});

test('a delete names the stored post, and one already gone needs nothing', async () => {
  const stored = { id: POST, type: 'Note', attributedTo: ALICE, to: [PUBLIC], cc: [] };
  const { posted, receive } = await start({ stored });
  expect(await receive(body('Delete', POST))).toMatchObject({ status: 200, objectId: POST });
  expect(posted[0].params).toMatchObject({ type: 'Delete', object: POST, to: [PUBLIC] });
  await broker.stop();
  const gone = await start();
  expect(await gone.receive(body('Delete', POST))).toMatchObject({ status: 200, skipped: 'gone' });
  expect(gone.posted).toHaveLength(0);
});

test.each([
  ['another account\'s post', body('Delete', 'http://localhost:3000/bob/data/as/note/9'), 400],
  ['a Pod whose name starts the same', body('Delete', 'http://localhost:3000/alice2/data/as/note/9'), 400],
  ['the account itself', body('Delete', ALICE), 400],
  ['another author', body('Create', note({ attributedTo: 'http://localhost:3000/bob' })), 400],
  ['another actor', { ...body('Create', note()), actorUri: 'http://localhost:3000/bob' }, 400],
  ['another kind of activity', body('Follow', ALICE), 400],
  ['a profile', body('Update', { id: ALICE, type: 'Person', attributedTo: ALICE }), 400],
  ['a post that began on the fediverse', body('Create', note(), {
    bridge: { canonicalIntentId: intent('a'), provenance: { originProtocol: 'activitypub' } }
  }), 400],
  ['no intent id', body('Create', note(), { bridge: { provenance: { originProtocol: 'atproto' } } }), 400]
])('refuses %s', async (_name, params, status) => {
  const { posted, receive } = await start({ stored: { type: 'Note', attributedTo: 'http://localhost:3000/bob' } });
  expect(await receive(params)).toMatchObject({ status, success: false });
  expect(posted).toHaveLength(0);
});

test('refuses to edit a stored post by someone else, and an account hosted elsewhere', async () => {
  const { posted, receive } = await start({ stored: { type: 'Note', attributedTo: 'http://localhost:3000/bob' } });
  expect(await receive(body('Update', note({ id: POST })))).toMatchObject({ status: 403 });
  const carol = 'https://remote.example/users/carol';
  const theirs = body('Create', note({ attributedTo: carol }), { actorUri: carol });
  theirs.activity.actor = carol;
  expect(await receive(theirs)).toMatchObject({ status: 403 });
  expect(posted).toHaveLength(0);
});

test('switched off it takes nothing, and external delivery is refused', async () => {
  const { posted, receive } = await start();
  process.env.SEMAPPS_ACTIVITYPUB_REMOTE_DELIVERY_MODE = 'external';
  expect(await receive(body('Create', note()))).toMatchObject({ status: 422, error: 'unsupported_delivery_mode' });
  process.env.POD_ATPROTO_POSTS_TO_FEDIVERSE = 'false';
  expect(await receive(body('Create', note()))).toMatchObject({ status: 200, skipped: 'switched_off' });
  expect(posted).toHaveLength(0);
});

test('only the sidecar\'s own credential opens the route', async () => {
  let route;
  broker = { stop: async () => {} };
  const service = {
    settings: { ...receiver.settings, bearerToken: 'the-token', redisUrl: 'redis://127.0.0.1:1' },
    logger: { warn() {} },
    broker: { call: async (_action, params) => { route = params.route; } }
  };
  await receiver.started.call(service);
  service.redis.on('error', () => {});
  service.redis.disconnect();
  const accepts = authorization => { try { route.onBeforeCall({}, {}, { headers: { authorization } }); return true; } catch { return false; } };
  expect(accepts('Bearer the-token')).toBe(true);
  for (const header of [undefined, '', 'Bearer', 'Bearer other-token', 'Basic the-token']) expect(accepts(header)).toBe(false);
});
