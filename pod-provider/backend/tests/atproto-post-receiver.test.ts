'use strict';

// A post one of our accounts makes in an ATProto app is posted once to that account's outbox, and the event it sets
// off tells the sidecar not to write it to ATProto again.

import type { Context, Service, ServiceBroker as Broker } from 'moleculer';

const { ServiceBroker }: typeof import('moleculer') = require('moleculer');
const { AtprotoPostReceiverService: receiver } = require('../services/atproto-post-receiver.service.mts');
const { OutboxEmitterService: emitter } = require('../services/outbox-emitter.service.mts');

const ALICE = 'http://localhost:3000/alice';
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const POST = `${ALICE}/data/as/note/1`;
const intent = (letter: string) => letter.repeat(64);
const REF = { canonicalRefId: 'ref-1', atUri: 'at://did:plc:alice/app.bsky.feed.post/3k1' };

/** A JSON-LD object or activity, as the services pass it on. */
type JsonLd = Record<string, unknown>;

interface StartOptions {
  stored?: JsonLd;
  post?: (ctx: Context<any, any>) => unknown;
  standing?: string[];
  liked?: JsonLd;
}

/** What the receive action answers with, besides the HTTP status it sets. */
interface ReceiveAnswer {
  success?: boolean;
  objectId?: string;
  activityId?: string;
  error?: string;
  skipped?: string;
}

/** What outbox.post was called with; params are the activity (JSON-LD). */
interface OutboxPost {
  params: any;
  webId: string;
  quiet?: boolean;
}

interface StoredPut {
  resource: JsonLd;
  webId: string;
  quiet: boolean;
}

interface TriplestoreQuery {
  dataset: string;
  query: string;
}

/** An outbox observation the emitter hands to the sidecar. */
interface OutboxObservation {
  activityType: string;
  meta: { protocolBridge?: unknown };
}

/** The receiver service's `this`, as the route test builds it. */
interface ReceiverInstance {
  settings: Record<string, unknown>;
  logger: { warn(): void };
  broker: { call: (action: string, params: any) => Promise<void> };
  redis?: { on(event: string, listener: () => void): unknown; disconnect(): void };
}

/** The route the receiver registers on the API gateway, as far as the test calls it. */
interface ReceiverRoute {
  onBeforeCall(ctx: object, route: object, req: { headers: { authorization?: string } }): void;
}

const note = (fields: JsonLd = {}) => ({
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
const body = (type?: string, object?: unknown, overrides: JsonLd = {}) => ({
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

let broker: Broker;
const saved: Record<string, string | undefined> = {};
const SWITCHES = ['POD_ATPROTO_POSTS_TO_FEDIVERSE', 'SEMAPPS_ACTIVITYPUB_REMOTE_DELIVERY_MODE'];
beforeEach(() =>
  SWITCHES.forEach(key => {
    saved[key] = process.env[key];
    delete process.env[key];
  })
);
afterEach(async () => {
  SWITCHES.forEach(key => {
    if (saved[key] === undefined) delete process.env[key];
    else process.env[key] = saved[key];
  });
  await broker.stop();
});

function fakeRedis() {
  const values = new Map<string, string>();
  return {
    values,
    get: async (key: string) => values.get(key) ?? null,
    del: async (key: string) => values.delete(key),
    set: async (key: string, value: string, _ex?: string, _ttl?: number, nx?: string) => {
      if (nx && values.has(key)) return null;
      values.set(key, value);
      return 'OK';
    }
  };
}

async function start({ stored, post, standing = [], liked }: StartOptions = {}) {
  const posted: OutboxPost[] = [];
  const queries: TriplestoreQuery[] = [];
  const put: StoredPut[] = [];
  const events: OutboxObservation[] = [];
  const redis = fakeRedis();
  broker = new ServiceBroker({ logger: false });
  broker.createService({
    ...receiver,
    dependencies: [],
    started(this: Service & { redis?: ReturnType<typeof fakeRedis> }) {
      this.redis = redis;
    },
    stopped() {}
  });
  broker.createService({
    ...emitter,
    dependencies: [],
    settings: { ...emitter.settings, remoteDeliveryMode: 'native' },
    methods: {
      ...emitter.methods,
      async deliverObservationToSidecar(event) {
        events.push(event);
      }
    }
  });
  broker.createService({
    name: 'activitypub.actor',
    actions: {
      // As SemApps does: without the Pod's dataset, an actor counts as remote.
      get: ctx =>
        ctx.meta.dataset === 'alice' && { id: ALICE, outbox: `${ALICE}/outbox`, followers: `${ALICE}/followers-list` }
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
      put(ctx) {
        put.push({ resource: ctx.params.resource, webId: ctx.params.webId, quiet: ctx.meta.skipObjectsWatcher });
      },
      get() {
        if (!stored) throw Object.assign(new Error('not found'), { code: 404 });
        return stored;
      }
    }
  });
  broker.createService({
    name: 'triplestore',
    actions: {
      query(ctx) {
        queries.push(ctx.params);
        return standing.map(value => ({ activity: { value } }));
      }
    }
  });
  broker.createService({
    name: 'activitypub.object',
    actions: { get: () => liked || { type: 'Note', attributedTo: 'https://remote.example/users/bob' } }
  });
  broker.createService({
    name: 'activitypub.outbox',
    actions: {
      async post(ctx) {
        posted.push({ params: ctx.params, webId: ctx.meta.webId, quiet: ctx.meta.quietPost });
        if (post) await post(ctx);
        // eslint-disable-next-line @typescript-eslint/no-unused-vars -- taken off the activity
        const { collectionUri, ...activity } = ctx.params;
        const object = activity.type === 'Create' ? { ...activity.object, id: POST } : activity.object;
        const result = { ...activity, id: `${ALICE}/data/as/activity/${posted.length}`, object };
        // As SemApps does: the event drops the webId and keeps the rest of the caller's meta.
        ctx.emit('activitypub.outbox.posted', { activity: result }, { meta: { webId: null } });
        ctx.emit(
          'activitypub.outbox.posted',
          { activity: { type: 'QuoteRequest', actor: ALICE, id: 'q' } },
          { meta: { webId: null } }
        );
        return result;
      }
    }
  });
  await broker.start();
  const receive = async (params: unknown) => {
    const ctx: { meta: { $statusCode?: number } } = { meta: {} };
    const answer = await broker.call<ReceiveAnswer, unknown>('atproto-post-receiver.receive', params, ctx);
    return { status: ctx.meta.$statusCode, ...answer };
  };
  return { posted, events, redis, receive, queries, put };
}
const settle = () =>
  new Promise(resolve => {
    setTimeout(resolve, 20);
  });

test('a new post goes to the outbox with ids and addresses of our own', async () => {
  const { posted, events, receive } = await start();
  expect(await receive(body('Create', note()))).toMatchObject({ status: 200, success: true, objectId: POST });
  expect(posted).toHaveLength(1);
  const { params, webId } = posted[0]!;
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
  expect(create!.meta.protocolBridge).toEqual({
    canonicalIntentId: intent('a'),
    sourceProtocol: 'atproto',
    provenance: { originProtocol: 'atproto', originEventId: REF.atUri, projectionMode: 'mirrored' },
    object: REF
  });
  // Another activity set off in the same call is not the post.
  expect(events.find(event => event.activityType === 'QuoteRequest')!.meta.protocolBridge).toBeUndefined();
});

test('a post from before the account moved here is added quietly, and nothing else can be', async () => {
  const { posted, receive } = await start();
  const quietly = (type: string, object: unknown, letter: string) => {
    const { bridge, ...rest } = body(type, object);
    return receive({ ...rest, bridge: { ...bridge, canonicalIntentId: intent(letter), quiet: true } });
  };
  expect(await quietly('Create', note(), 'a')).toMatchObject({ status: 200, objectId: POST });
  expect(posted[0]!.quiet).toBe(true);
  expect(posted[0]!.params.object.published).toBe('2026-12-25T10:00:00.000Z');
  expect(await quietly('Like', 'https://remote.example/notes/1', 'b')).toMatchObject({ status: 400 });
  await receive(body('Create', note(), { bridge: { ...body().bridge, canonicalIntentId: intent('c') } }));
  expect(posted).toHaveLength(2);
  expect(posted[1]!.quiet).toBeUndefined();
});

test('a post dated in the future is published now', async () => {
  const { posted, receive } = await start();
  await receive(body('Create', note({ published: '2999-01-01T00:00:00.000Z' })));
  expect(Date.parse(posted[0]!.params.object.published)).toBeLessThanOrEqual(Date.now());
});

test('the same intent is posted once, also while the first is still running', async () => {
  // Set from the outbox's post, which the loop below waits for; typed so that the loop's check narrows it.
  let release = undefined as ((value?: unknown) => void) | undefined;
  const { posted, receive } = await start({
    post: () =>
      new Promise(resolve => {
        release = resolve;
      })
  });
  const first = receive(body('Create', note()));
  while (!release) await settle();
  expect(await receive(body('Create', note()))).toMatchObject({ status: 503, error: 'in_progress' });
  release();
  const answer = await first;
  expect(await receive(body('Create', note()))).toMatchObject({
    status: 200,
    objectId: answer.objectId,
    activityId: answer.activityId
  });
  expect(posted).toHaveLength(1);
});

test('a failed post can be tried again; a refused one is final', async () => {
  let failure: Error | null = new Error('store down');
  const { posted, receive } = await start({
    post: () => {
      if (failure) throw failure;
    }
  });
  expect(await receive(body('Create', note()))).toMatchObject({ status: 500 });
  failure = Object.assign(new Error('blocked'), { code: 403 });
  expect(await receive(body('Create', note()))).toMatchObject({ status: 422, error: 'rejected' });
  failure = null;
  expect(await receive(body('Create', note()))).toMatchObject({ status: 200 });
  expect(posted).toHaveLength(3);
});

test('an edit changes what readers see and keeps the rest of the stored post', async () => {
  const stored = {
    id: POST,
    type: 'Note',
    attributedTo: ALICE,
    content: '<p>old</p>',
    contentMap: { en: '<p>old</p>' },
    summary: 'cw',
    'as:sensitive': true,
    inReplyTo: 'https://remote.example/n/1',
    to: [PUBLIC],
    cc: [`${ALICE}/followers-list`]
  };
  const { posted, receive } = await start({ stored });
  const edit = note({
    id: POST,
    content: '<p>new</p>',
    updated: '2026-12-25T11:00:00.000Z',
    inReplyTo: 'https://evil.example/x'
  });
  expect(await receive(body('Update', edit))).toMatchObject({ status: 200, objectId: POST });
  const { object, to, cc } = posted[0]!.params;
  expect(object).toEqual({
    '@context': ['as', 'pod', 'x'],
    id: POST,
    type: 'Note',
    attributedTo: ALICE,
    content: '<p>new</p>',
    updated: '2026-12-25T11:00:00.000Z',
    inReplyTo: 'https://remote.example/n/1',
    to: [PUBLIC],
    cc: [`${ALICE}/followers-list`]
  });
  expect([to, cc]).toEqual([stored.to, stored.cc]);
});

test('an edit keeps media it does not state, and people only the fediverse can name who are still in the text', async () => {
  const bob = { type: 'Mention', href: 'https://remote.example/users/bob', name: '@bob@remote.example' };
  const carol = { type: 'Mention', href: 'https://remote.example/users/carol', name: '@carol@remote.example' };
  const tag = { type: 'Hashtag', name: '#new' };
  const attachment = [{ type: 'Image', url: 'https://cdn.example/1' }];
  const stored = {
    id: POST,
    type: 'Note',
    attributedTo: ALICE,
    content: 'x',
    to: [PUBLIC],
    tag: [bob, carol],
    attachment
  };
  const { posted, receive } = await start({ stored });
  await receive(body('Update', note({ id: POST, content: '<p>hi @bob@remote.example #new</p>', tag: [tag] })));
  expect(posted[0]!.params.object).toMatchObject({ tag: [tag, bob], attachment });
  await receive(
    body('Update', note({ id: POST, attachment: [] }), {
      bridge: { canonicalIntentId: intent('b'), provenance: { originProtocol: 'atproto' } }
    })
  );
  expect(posted[1]!.params.object.attachment).toEqual([]);
});

test('a delete names the stored post, and one already gone needs nothing', async () => {
  const stored = { id: POST, type: 'Note', attributedTo: ALICE, to: [PUBLIC], cc: [] };
  const { posted, receive } = await start({ stored });
  expect(await receive(body('Delete', POST))).toMatchObject({ status: 200, objectId: POST });
  expect(posted[0]!.params).toMatchObject({ type: 'Delete', object: POST, to: [PUBLIC] });
  await broker.stop();
  const gone = await start();
  expect(await gone.receive(body('Delete', POST))).toMatchObject({ status: 200, skipped: 'gone' });
  expect(gone.posted).toHaveLength(0);
});

test.each([
  ["another account's post", body('Delete', 'http://localhost:3000/bob/data/as/note/9'), 400],
  ['a Pod whose name starts the same', body('Delete', 'http://localhost:3000/alice2/data/as/note/9'), 400],
  ['the account itself', body('Delete', ALICE), 400],
  ['another author', body('Create', note({ attributedTo: 'http://localhost:3000/bob' })), 400],
  ['another actor', { ...body('Create', note()), actorUri: 'http://localhost:3000/bob' }, 400],
  ['another kind of activity', body('Follow', ALICE), 400],
  ['a profile', body('Update', { id: ALICE, type: 'Person', attributedTo: ALICE }), 400],
  [
    'a post that began on the fediverse',
    body('Create', note(), {
      bridge: { canonicalIntentId: intent('a'), provenance: { originProtocol: 'activitypub' } }
    }),
    400
  ],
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

test("only the sidecar's own credential opens the route", async () => {
  let route: ReceiverRoute | undefined;
  broker = { stop: async () => {} } as unknown as Broker;
  const service: ReceiverInstance = {
    settings: { ...receiver.settings, bearerToken: 'the-token', redisUrl: 'redis://127.0.0.1:1' },
    logger: { warn() {} },
    broker: {
      call: async (_action: string, params: any) => {
        route = params.route;
      }
    }
  };
  await receiver.started.call(service);
  // started() made both.
  service.redis!.on('error', () => {});
  service.redis!.disconnect();
  const accepts = (authorization: string | undefined) => {
    try {
      route!.onBeforeCall({}, {}, { headers: { authorization } });
      return true;
    } catch {
      return false;
    }
  };
  expect(accepts('Bearer the-token')).toBe(true);
  for (const header of [undefined, '', 'Bearer', 'Bearer other-token', 'Basic the-token'])
    expect(accepts(header)).toBe(false);
});

const NOTE = 'https://remote.example/notes/1';
const BOB = 'https://remote.example/users/bob';
const undo = (type: string, object: unknown) => body('Undo', { type, actor: ALICE, object });

test('a like, a repost and a follow go to the people concerned, and are not written to ATProto again', async () => {
  const { posted, events, queries, receive } = await start();
  expect(await receive(body('Like', NOTE))).toMatchObject({ status: 200, success: true, objectId: NOTE });
  await receive(body('Announce', NOTE, { bridge: { ...body().bridge, canonicalIntentId: intent('b') } }));
  await receive(body('Follow', BOB, { bridge: { ...body().bridge, canonicalIntentId: intent('c') } }));
  expect(posted.map(({ params: { type, object, to, cc } }) => ({ type, object, to, cc }))).toEqual([
    { type: 'Like', object: NOTE, to: [BOB], cc: undefined },
    { type: 'Announce', object: NOTE, to: [PUBLIC], cc: [`${ALICE}/followers-list`, BOB] },
    { type: 'Follow', object: BOB, to: [BOB], cc: undefined }
  ]);
  expect(queries[0]).toMatchObject({ dataset: 'alice', query: expect.stringContaining(`as:object <${NOTE}>`) });
  await settle();
  const marked = events.filter(event => event.activityType !== 'QuoteRequest');
  expect(marked).toHaveLength(3);
  for (const event of marked) {
    expect(event.meta.protocolBridge).toMatchObject({
      provenance: { originProtocol: 'atproto', projectionMode: 'mirrored' }
    });
  }
});

test('what the Pod has already is not posted again, but a follow is asked for again', async () => {
  const { posted, receive } = await start({ standing: [`${ALICE}/data/like/1`] });
  expect(await receive(body('Like', NOTE))).toMatchObject({
    status: 200,
    skipped: 'already',
    activityId: `${ALICE}/data/like/1`
  });
  expect(posted).toHaveLength(0);
  expect(
    await receive(body('Follow', BOB, { bridge: { ...body().bridge, canonicalIntentId: intent('c') } }))
  ).toMatchObject({ success: true });
  expect(posted).toHaveLength(1);
});

test('taking one back undoes what the account has on that target, wherever it was made', async () => {
  const likes = [`${ALICE}/data/like/2`, `${ALICE}/data/like/1`];
  const { posted, receive } = await start({ standing: likes });
  expect(await receive(undo('Like', NOTE))).toMatchObject({ status: 200, success: true });
  expect(posted.map(({ params }) => params)).toMatchObject(
    likes.map(id => ({ type: 'Undo', object: { id, type: 'Like', actor: ALICE, object: NOTE }, to: [BOB] }))
  );
});

test('taking back what the Pod does not have changes nothing', async () => {
  const { posted, receive } = await start();
  expect(await receive(undo('Follow', BOB))).toMatchObject({ status: 200, skipped: 'gone' });
  expect(posted).toHaveLength(0);
});

test('a profile change touches only its own fields', async () => {
  const actor = {
    '@context': ['as'],
    id: ALICE,
    type: 'Person',
    name: 'Alice',
    'as:summary': 'old',
    icon: { type: 'Image', url: 'x' },
    inbox: `${ALICE}/inbox`
  };
  const { posted, put, receive } = await start({ stored: actor });
  expect(
    await receive(
      body('Update', { id: ALICE, type: 'Person', summary: '<p>new</p>', icon: null, inbox: 'https://evil.example' })
    )
  ).toMatchObject({ status: 200, success: true });
  expect(put).toEqual([
    {
      resource: {
        '@context': ['as', 'pod', 'x'],
        id: ALICE,
        type: 'Person',
        name: 'Alice',
        summary: '<p>new</p>',
        inbox: `${ALICE}/inbox`
      },
      webId: ALICE,
      quiet: true
    }
  ]);
  expect(posted[0]!.params).toMatchObject({
    type: 'Update',
    object: ALICE,
    to: [PUBLIC],
    cc: [`${ALICE}/followers-list`]
  });
});

test('refuses actions without a usable target', async () => {
  const { posted, receive } = await start();
  for (const params of [
    body('Like', 'at://did:plc:x/app.bsky.feed.post/1'),
    body('Like', 'https://remote.example/> . } #'),
    body('Follow', ALICE),
    undo('Block', BOB),
    undo('Like', undefined),
    body('Update', { id: ALICE, type: 'Person', inbox: 'https://evil.example' })
  ]) {
    expect(await receive(params)).toMatchObject({ status: 400, success: false });
  }
  expect(posted).toHaveLength(0);
});
