'use strict';

// POST /api/internal/activitypub-bridge/resolve-activity: the sidecar reads an activity of a local Pod (the Follow a
// Pod's Undo names) and gets { activityId, activity } with activityId exactly as asked; 400/404/409/422 read as null.

const { InternalActivityPubBridgeApiService: definition } = require('../services/internal-activitypub-bridge-api.service.mts');

const BASE = 'https://pods.example';
const ALICE = `${BASE}/alice`;
const FOLLOW_ID = `${ALICE}/data/follow-1`;

function createService() {
  return {
    ...definition.methods,
    settings: { ...definition.settings, baseUrl: BASE },
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() }
  };
}

function createCtx(params, get) {
  return { params, meta: {}, call: jest.fn(async (action, callParams, opts) => get(action, callParams, opts)) };
}

const resolve = (ctx) => definition.actions.resolveActivity.handler.call(createService(), ctx);

const follow = {
  '@context': 'https://www.w3.org/ns/activitystreams',
  id: FOLLOW_ID,
  type: 'Follow',
  actor: ALICE,
  object: 'https://mastodon.example/users/bob',
  bcc: ['https://pods.example/secret']
};

describe('internal-activitypub-bridge resolveActivity', () => {
  test('the route is registered on the ActivityPub bridge route', async () => {
    let route;
    const service = {
      ...createService(),
      broker: { call: jest.fn(async (action, params) => { route = params.route; }) }
    };
    await definition.started.call(service);
    expect(route.aliases['POST /resolve-activity']).toBe('internal-activitypub-bridge-api.resolveActivity');
  });

  test('returns a local activity read as system in its own Pod, without bto/bcc', async () => {
    const ctx = createCtx({ activityId: FOLLOW_ID, expectedActorUri: ALICE }, () => ({ ...follow }));
    const result = await resolve(ctx);
    expect(ctx.meta.$statusCode).toBe(200);
    expect(result.activityId).toBe(FOLLOW_ID);
    expect(result.activity).toMatchObject({ id: FOLLOW_ID, type: 'Follow', actor: ALICE });
    expect(result.activity.bcc).toBeUndefined();
    expect(ctx.call).toHaveBeenCalledWith(
      'ldp.resource.get',
      expect.objectContaining({ resourceUri: FOLLOW_ID, webId: 'system' }),
      { meta: { webId: 'system', dataset: 'alice' } }
    );
  });

  test('a missing activity is 404', async () => {
    const ctx = createCtx({ activityId: FOLLOW_ID }, () => {
      const error = new Error('Not found');
      error.code = 404;
      throw error;
    });
    await resolve(ctx);
    expect(ctx.meta.$statusCode).toBe(404);
  });

  test('a non-local activity is 404 and nothing is read', async () => {
    const ctx = createCtx({ activityId: 'https://mastodon.example/users/bob/follows/1' }, () => follow);
    await resolve(ctx);
    expect(ctx.meta.$statusCode).toBe(404);
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('another actor than expectedActorUri is 409', async () => {
    const ctx = createCtx({ activityId: FOLLOW_ID, expectedActorUri: `${BASE}/bob` }, () => ({ ...follow }));
    await resolve(ctx);
    expect(ctx.meta.$statusCode).toBe(409);
  });

  test('a resource that is not an activity is 422', async () => {
    const ctx = createCtx({ activityId: `${ALICE}/data/note` }, () => ({ id: `${ALICE}/data/note`, type: 'Note', attributedTo: ALICE }));
    await resolve(ctx);
    expect(ctx.meta.$statusCode).toBe(422);
  });

  test.each([[{}], [{ activityId: 'not a url' }], [{ activityId: 'ftp://pods.example/alice/x' }], [{ activityId: FOLLOW_ID, expectedActorUri: 42 }]])(
    'bad input is 400: %j',
    async params => {
      const ctx = createCtx(params, () => follow);
      await resolve(ctx);
      expect(ctx.meta.$statusCode).toBe(400);
      expect(ctx.call).not.toHaveBeenCalled();
    }
  );

  test('a store failure is 503 (retry)', async () => {
    const ctx = createCtx({ activityId: FOLLOW_ID }, () => {
      throw new Error('triplestore down');
    });
    await resolve(ctx);
    expect(ctx.meta.$statusCode).toBe(503);
  });
});
