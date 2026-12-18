'use strict';

// POST /api/internal/atproto-bridge/receive: an action one of our users made on ATProto, projected by the sidecar
// into ActivityPub, goes into their Pod's outbox once, as them, with the bridge metadata that keeps the sidecar from
// sending the Pod's copy back to ATProto.

const { InternalAtprotoBridgeApiService: definition } = require('../services/internal-atproto-bridge-api.service.mts');
const { AtprotoBridgeReceiveStore } = require('../utils/atproto-bridge-receive-store.mts');

const BASE = 'https://pods.example';
const ALICE = `${BASE}/alice`;
const OUTBOX = `${ALICE}/outbox`;
const SOURCE_NOTE = 'at://did:plc:alice/app.bsky.feed.post/3kabc';

function bridge(overrides = {}) {
  return {
    canonicalIntentId: 'intent-1',
    sourceProtocol: 'atproto',
    provenance: {
      originProtocol: 'atproto',
      originEventId: 'at://did:plc:alice/app.bsky.feed.post/3kabc#commit',
      originAccountId: 'did:plc:alice',
      projectionMode: 'mirrored',
      ...(overrides.provenance || {})
    },
    ...Object.fromEntries(Object.entries(overrides).filter(([key]) => key !== 'provenance'))
  };
}

function createNote() {
  return {
    '@context': 'https://www.w3.org/ns/activitystreams',
    id: `${SOURCE_NOTE}#create`,
    type: 'Create',
    actor: ALICE,
    to: ['https://www.w3.org/ns/activitystreams#Public'],
    object: {
      id: SOURCE_NOTE,
      type: 'Note',
      attributedTo: ALICE,
      content: '<p>hello from Bluesky</p>',
      url: SOURCE_NOTE,
      context: `${SOURCE_NOTE}/context`,
      contextHistory: `${SOURCE_NOTE}/context/history`,
      replies: `${SOURCE_NOTE}/replies`,
      to: ['https://www.w3.org/ns/activitystreams#Public']
    }
  };
}

function createService(settings = {}) {
  const merged = { ...definition.settings, baseUrl: BASE, redisUrl: '', ...settings };
  return {
    ...definition.methods,
    settings: merged,
    store: new AtprotoBridgeReceiveStore(null, merged),
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() }
  };
}

function createCtx(params, { post, stored } = {}) {
  let counter = 0;
  const call = jest.fn(async (action, callParams) => {
    if (action === 'auth.account.findByWebId') return callParams.webId === ALICE ? { username: 'alice' } : null;
    if (action === 'activitypub.actor.get') return { id: ALICE, outbox: OUTBOX };
    if (action === 'ldp.resource.get') return stored;
    if (action === 'activitypub.outbox.post') {
      if (post) return post(callParams);
      counter += 1;
      const { collectionUri, ...activity } = callParams;
      const posted = { ...activity, id: `${ALICE}/data/activity-${counter}` };
      if (activity.object && typeof activity.object === 'object' && !activity.object.id) {
        posted.object = { ...activity.object, id: `${ALICE}/data/note-${counter}` };
      }
      return posted;
    }
    throw new Error(`unexpected call ${action}`);
  });
  return { params, meta: {}, call };
}

const receive = (service, ctx) => definition.actions.receive.handler.call(service, ctx);
const outboxPosts = ctx => ctx.call.mock.calls.filter(([action]) => action === 'activitypub.outbox.post');

describe('internal-atproto-bridge-api receive', () => {
  const saved = process.env.ATPROTO_BRIDGE_RECEIVE_ENABLED;
  afterEach(() => {
    if (saved === undefined) delete process.env.ATPROTO_BRIDGE_RECEIVE_ENABLED;
    else process.env.ATPROTO_BRIDGE_RECEIVE_ENABLED = saved;
  });

  test('the route accepts only ACTIVITYPODS_TOKEN, timing-safe, and answers no-store', async () => {
    let route;
    const service = {
      ...createService({ auth: { bearerToken: 'sidecar-to-pods-token' } }),
      broker: {
        call: jest.fn(async (action, params) => {
          if (action === 'api.addRoute') route = params.route;
        })
      }
    };
    await definition.started.call(service);
    expect(route.path).toBe('/api/internal/atproto-bridge');
    expect(route.aliases).toEqual({ 'POST /receive': 'internal-atproto-bridge-api.receive' });
    expect(route.bodyParsers.json.limit).toBe('512kb');

    for (const header of [undefined, 'Bearer wrong-token', 'Basic sidecar-to-pods-token', 'Bearer sidecar-to-pods-tokenX']) {
      expect(() => route.onBeforeCall({ meta: {} }, route, { headers: { authorization: header } })).toThrow();
    }
    const ctx = { meta: {} };
    route.onBeforeCall(ctx, route, { headers: { authorization: 'Bearer sidecar-to-pods-token' } });
    expect(ctx.meta.$responseHeaders['Cache-Control']).toBe('no-store');
  });

  test('no token configured refuses every request', async () => {
    let route;
    const service = {
      ...createService({ auth: { bearerToken: '' } }),
      broker: { call: jest.fn(async (action, params) => { route = params.route; }) }
    };
    await definition.started.call(service);
    expect(() => route.onBeforeCall({ meta: {} }, route, { headers: { authorization: 'Bearer ' } })).toThrow();
    expect(() => route.onBeforeCall({ meta: {} }, route, { headers: { authorization: 'Bearer anything' } })).toThrow();
  });

  test.each([
    ['missing actorUri', { activity: createNote(), bridge: bridge() }, 400],
    ['activity not an object', { actorUri: ALICE, activity: [], bridge: bridge() }, 400],
    ['missing bridge', { actorUri: ALICE, activity: createNote() }, 422],
    ['bridge without canonicalIntentId', { actorUri: ALICE, activity: createNote(), bridge: bridge({ canonicalIntentId: '' }) }, 422],
    ['oversized canonicalIntentId', { actorUri: ALICE, activity: createNote(), bridge: bridge({ canonicalIntentId: 'x'.repeat(513) }) }, 422],
    ['unsupported activity type', { actorUri: ALICE, activity: { ...createNote(), type: 'Block' }, bridge: bridge() }, 422]
  ])('refuses bad input: %s', async (_name, params, status) => {
    const service = createService();
    const ctx = createCtx(params);
    await receive(service, ctx);
    expect(ctx.meta.$statusCode).toBe(status);
    expect(outboxPosts(ctx)).toHaveLength(0);
  });

  test('refuses an activity larger than the limit', async () => {
    const service = createService({ maxActivityBytes: 200 });
    const ctx = createCtx({ actorUri: ALICE, activity: createNote(), bridge: bridge() });
    await receive(service, ctx);
    expect(ctx.meta.$statusCode).toBe(413);
  });

  test('refuses an action made on ActivityPub (only ATProto-origin actions come here)', async () => {
    const service = createService();
    const ctx = createCtx({
      actorUri: ALICE,
      activity: createNote(),
      bridge: bridge({ sourceProtocol: 'activitypub', provenance: { originProtocol: 'activitypub' } })
    });
    const result = await receive(service, ctx);
    expect(ctx.meta.$statusCode).toBe(422);
    expect(result.error).toBe('unsupported_origin');
    expect(outboxPosts(ctx)).toHaveLength(0);
  });

  test('refuses an activity whose actor is not actorUri', async () => {
    const service = createService();
    const ctx = createCtx({ actorUri: ALICE, activity: { ...createNote(), actor: `${BASE}/bob` }, bridge: bridge() });
    const result = await receive(service, ctx);
    expect(ctx.meta.$statusCode).toBe(403);
    expect(result.error).toBe('actor_mismatch');
    expect(outboxPosts(ctx)).toHaveLength(0);
  });

  test.each([
    ['a remote actor', 'https://mastodon.example/users/alice'],
    ['a resource inside a Pod, not its actor', `${ALICE}/data/note`],
    ['a Pod without an account', `${BASE}/nobody`]
  ])('refuses a foreign actor: %s', async (_name, actorUri) => {
    const service = createService();
    const ctx = createCtx({ actorUri, activity: { ...createNote(), actor: actorUri }, bridge: bridge() });
    await receive(service, ctx);
    expect(ctx.meta.$statusCode).toBe(403);
    expect(outboxPosts(ctx)).toHaveLength(0);
  });

  test('the off switch answers 404 and posts nothing', async () => {
    process.env.ATPROTO_BRIDGE_RECEIVE_ENABLED = 'false';
    const service = createService();
    const ctx = createCtx({ actorUri: ALICE, activity: createNote(), bridge: bridge() });
    await receive(service, ctx);
    expect(ctx.meta.$statusCode).toBe(404);
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('posts to the actor’s own outbox as the actor, with the bridge metadata, and without the sidecar’s ids', async () => {
    const service = createService();
    const ctx = createCtx({
      actorUri: ALICE,
      activity: createNote(),
      bridge: { ...bridge(), unknownField: 'dropped' }
    });
    const result = await receive(service, ctx);

    expect(ctx.meta.$statusCode).toBe(202);
    expect(result).toEqual({
      activityId: `${ALICE}/data/activity-1`,
      objectId: `${ALICE}/data/note-1`,
      canonicalIntentId: 'intent-1'
    });
    const posts = outboxPosts(ctx);
    expect(posts).toHaveLength(1);
    const [, params, opts] = posts[0];
    expect(params.collectionUri).toBe(OUTBOX);
    expect(params.id).toBeUndefined();
    expect(params.actor).toBe(ALICE);
    expect(params.object.id).toBeUndefined();
    expect(params.object.url).toBeUndefined();
    expect(params.object.context).toBeUndefined();
    expect(params.object.contextHistory).toBeUndefined();
    expect(params.object.replies).toBeUndefined();
    expect(params.object.content).toBe('<p>hello from Bluesky</p>');
    expect(opts.meta.webId).toBe(ALICE);
    expect(opts.meta.dataset).toBe('alice');
    expect(opts.meta.protocolBridge).toEqual(bridge());
    expect(opts.meta.protocolBridgeActorUri).toBe(ALICE);
    expect(opts.meta.protocolBridgeActivityType).toBe('Create');
  });

  test('a repeated canonicalIntentId returns the first result without posting again', async () => {
    const service = createService();
    const first = createCtx({ actorUri: ALICE, activity: createNote(), bridge: bridge() });
    const firstResult = await receive(service, first);

    const again = createCtx({ actorUri: ALICE, activity: createNote(), bridge: bridge() });
    const againResult = await receive(service, again);

    expect(again.meta.$statusCode).toBe(200);
    expect(againResult).toEqual({ ...firstResult, duplicate: true });
    expect(outboxPosts(again)).toHaveLength(0);
  });

  test('a repeat that arrives while the first is still posting is told to retry', async () => {
    const service = createService();
    let finish;
    const slow = createCtx(
      { actorUri: ALICE, activity: createNote(), bridge: bridge() },
      {
        post: () =>
          new Promise(resolve => {
            finish = () => resolve({ id: `${ALICE}/data/a`, type: 'Create', object: { id: `${ALICE}/data/n` } });
          })
      }
    );
    const pending = receive(service, slow);
    await new Promise(resolve => setImmediate(resolve));
    await new Promise(resolve => setImmediate(resolve));

    const concurrent = createCtx({ actorUri: ALICE, activity: createNote(), bridge: bridge() });
    await receive(service, concurrent);
    expect(concurrent.meta.$statusCode).toBe(503);
    expect(outboxPosts(concurrent)).toHaveLength(0);

    finish();
    await pending;
    expect(slow.meta.$statusCode).toBe(202);
  });

  test('a failed post releases the claim, so the sidecar’s retry posts it', async () => {
    const service = createService();
    const failing = createCtx(
      { actorUri: ALICE, activity: createNote(), bridge: bridge() },
      {
        post: () => {
          throw new Error('triplestore down');
        }
      }
    );
    const failed = await receive(service, failing);
    expect(failing.meta.$statusCode).toBe(500);
    expect(failed.error).toBe('processing_error');

    const retry = createCtx({ actorUri: ALICE, activity: createNote(), bridge: bridge() });
    await receive(service, retry);
    expect(retry.meta.$statusCode).toBe(202);
    expect(outboxPosts(retry)).toHaveLength(1);
  });

  test('a refusal of the outbox is a permanent 4xx for the sidecar', async () => {
    const service = createService();
    const refused = createCtx(
      { actorUri: ALICE, activity: createNote(), bridge: bridge() },
      {
        post: () => {
          const error = new Error('Forbidden');
          error.code = 403;
          throw error;
        }
      }
    );
    await receive(service, refused);
    expect(refused.meta.$statusCode).toBe(403);
  });

  test('a later Delete of the projected post acts on the Pod’s post', async () => {
    const service = createService();
    const created = await receive(service, createCtx({ actorUri: ALICE, activity: createNote(), bridge: bridge() }));

    const deleteCtx = createCtx({
      actorUri: ALICE,
      activity: {
        id: `${SOURCE_NOTE}#delete-intent2`,
        type: 'Delete',
        actor: ALICE,
        object: SOURCE_NOTE
      },
      bridge: bridge({ canonicalIntentId: 'intent-2' })
    });
    await receive(service, deleteCtx);
    const [, params, opts] = outboxPosts(deleteCtx)[0];
    expect(params.object).toBe(created.objectId);
    expect(params.id).toBeUndefined();
    expect(opts.meta.protocolBridgeActivityType).toBe('Delete');
  });

  test('an Undo names the Pod’s Follow when the Follow came through here', async () => {
    const service = createService();
    const followId = `${ALICE}/__bridge/follow/abc`;
    const follow = { id: followId, type: 'Follow', actor: ALICE, object: 'https://mastodon.example/users/bob' };
    const followed = await receive(service, createCtx({ actorUri: ALICE, activity: follow, bridge: bridge({ canonicalIntentId: 'f1' }) }));

    const undoCtx = createCtx({
      actorUri: ALICE,
      activity: { id: `${followId}#undo`, type: 'Undo', actor: ALICE, object: { ...follow } },
      bridge: bridge({ canonicalIntentId: 'f2' })
    });
    await receive(service, undoCtx);
    const [, params] = outboxPosts(undoCtx)[0];
    expect(params.object.id).toBe(followed.activityId);
    expect(params.object.object).toBe('https://mastodon.example/users/bob');
  });

  test('an Update of a post keeps what the Pod stores and replaces the edited properties', async () => {
    const service = createService();
    const created = await receive(service, createCtx({ actorUri: ALICE, activity: createNote(), bridge: bridge() }));
    const stored = {
      '@context': ['https://www.w3.org/ns/activitystreams', { apods: 'http://activitypods.org/ns/core#' }],
      id: created.objectId,
      type: 'Note',
      attributedTo: ALICE,
      content: 'old',
      summary: 'old warning',
      context: `${created.objectId}/context`,
      replies: `${created.objectId}/replies`
    };
    const updateCtx = createCtx(
      {
        actorUri: ALICE,
        activity: {
          '@context': 'https://www.w3.org/ns/activitystreams',
          id: `${SOURCE_NOTE}#update-1`,
          type: 'Update',
          actor: ALICE,
          object: { id: SOURCE_NOTE, type: 'Note', attributedTo: ALICE, content: 'edited', context: 'bogus' }
        },
        bridge: bridge({ canonicalIntentId: 'u1' })
      },
      { stored }
    );
    await receive(service, updateCtx);
    expect(updateCtx.meta.$statusCode).toBe(202);
    const [, params] = outboxPosts(updateCtx)[0];
    expect(params.object.id).toBe(created.objectId);
    expect(params.object.content).toBe('edited');
    expect(params.object.summary).toBeUndefined();
    expect(params.object.context).toBe(`${created.objectId}/context`);
    expect(params.object.replies).toBe(`${created.objectId}/replies`);
    expect(params['@context']).toEqual([
      'https://www.w3.org/ns/activitystreams',
      'https://www.w3.org/ns/activitystreams',
      { apods: 'http://activitypods.org/ns/core#' }
    ]);
  });

  test('an Update of the profile changes only the given properties', async () => {
    const service = createService();
    const stored = {
      '@context': 'https://www.w3.org/ns/activitystreams',
      id: ALICE,
      type: 'Person',
      name: 'Old',
      icon: { type: 'Image', url: 'https://cdn.example/a.png' },
      inbox: `${ALICE}/inbox`,
      outbox: OUTBOX
    };
    const ctx = createCtx(
      {
        actorUri: ALICE,
        activity: { id: `${ALICE}/#profile-update-1`, type: 'Update', actor: ALICE, object: { id: ALICE, type: 'Person', name: 'New' } },
        bridge: bridge({ canonicalIntentId: 'p1' })
      },
      { stored }
    );
    await receive(service, ctx);
    const [, params] = outboxPosts(ctx)[0];
    expect(params.object).toMatchObject({ id: ALICE, name: 'New', inbox: `${ALICE}/inbox`, outbox: OUTBOX });
    expect(params.object.icon).toEqual(stored.icon);
  });
});
