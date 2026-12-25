jest.mock('../lib/local-account.mts', () => ({
  ...jest.requireActual('../lib/local-account.mts'),
  providerBaseUrl: () => 'https://pod.example'
}));

const {
  InternalActivityPubBridgeApiService: serviceDefinition
} = require('../services/internal-activitypub-bridge-api.service.mts');

const ALICE = 'https://pod.example/alice';
const LIKE = 'https://pod.example/alice/data/likes/1';

function service() {
  return {
    settings: { ...serviceDefinition.settings },
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn(), debug: jest.fn() },
    ...serviceDefinition.methods
  };
}

function ctxFor(params, call = jest.fn()) {
  return { params, meta: {}, call };
}

const resolve = (svc, ctx) => serviceDefinition.actions.resolveActivity.handler.call(svc, ctx);

describe('the sidecar resolves the activity an Undo names by id', () => {
  test('the route the sidecar calls is registered and points at a real action', async () => {
    const calls = [];
    const svc = { ...service(), broker: { call: jest.fn(async (action, params) => calls.push({ action, params })) } };
    svc.settings.auth = { bearerToken: 'token' };
    await serviceDefinition.started.call(svc);
    const route = calls.find(c => c.action === 'api.addRoute').params.route;
    expect(route.path).toBe('/api/internal/activitypub-bridge');
    const target = route.aliases['POST /resolve-activity'];
    expect(target).toBe('internal-activitypub-bridge-api.resolveActivity');
    expect(serviceDefinition.actions[target.split('.').pop()]).toBeDefined();
  });

  test('a stored activity by the expected actor is answered whole', async () => {
    const like = {
      '@context': 'https://www.w3.org/ns/activitystreams',
      id: LIKE,
      type: 'Like',
      actor: ALICE,
      object: 'https://remote.example/notes/9'
    };
    const call = jest.fn(async () => like);
    const ctx = ctxFor({ activityId: LIKE, expectedActorUri: ALICE }, call);
    const result = await resolve(service(), ctx);
    expect(ctx.meta.$statusCode).toBeUndefined();
    expect(result).toMatchObject({ activityId: LIKE, activity: { id: LIKE, type: 'Like', actor: ALICE } });
    expect(call).toHaveBeenCalledWith(
      'ldp.resource.get',
      { resourceUri: LIKE, accept: 'application/ld+json', webId: 'system' },
      { meta: { webId: 'system', dataset: 'alice' } }
    );
  });

  test('another actor, an unknown id and an activity on another server answer 404', async () => {
    const svc = service();
    const byBob = ctxFor(
      { activityId: LIKE, expectedActorUri: ALICE },
      jest.fn(async () => ({ id: LIKE, type: 'Like', actor: { id: 'https://pod.example/bob' } }))
    );
    expect(await resolve(svc, byBob)).toMatchObject({ error: 'not_found' });
    expect(byBob.meta.$statusCode).toBe(404);

    const gone = ctxFor(
      { activityId: LIKE, expectedActorUri: ALICE },
      jest.fn(async () => {
        const e = new Error('Not found');
        e.code = 404;
        throw e;
      })
    );
    expect(await resolve(svc, gone)).toMatchObject({ error: 'not_found' });
    expect(gone.meta.$statusCode).toBe(404);

    const remoteCall = jest.fn();
    const remote = ctxFor({ activityId: 'https://remote.example/likes/1', expectedActorUri: ALICE }, remoteCall);
    expect(await resolve(svc, remote)).toMatchObject({ error: 'not_found' });
    expect(remoteCall).not.toHaveBeenCalled();

    const lookalike = ctxFor(
      { activityId: 'https://pod.example.evil/alice/likes/1', expectedActorUri: ALICE },
      remoteCall
    );
    expect(await resolve(svc, lookalike)).toMatchObject({ error: 'not_found' });
    expect(remoteCall).not.toHaveBeenCalled();
  });

  test('a store failure other than not found is not hidden', async () => {
    const ctx = ctxFor(
      { activityId: LIKE, expectedActorUri: ALICE },
      jest.fn(async () => {
        throw new Error('store down');
      })
    );
    await expect(resolve(service(), ctx)).rejects.toThrow('store down');
  });

  test('only an activity an undo can take back is answered, with only the fields the bridge reads', async () => {
    const svc = service();
    const dm = {
      id: LIKE,
      type: 'Create',
      actor: ALICE,
      to: ['https://pod.example/bob'],
      object: { type: 'Note', content: 'secret' }
    };
    const create = ctxFor(
      { activityId: LIKE, expectedActorUri: ALICE },
      jest.fn(async () => dm)
    );
    expect(await resolve(svc, create)).toMatchObject({ error: 'not_found' });
    expect(create.meta.$statusCode).toBe(404);

    const react = {
      id: LIKE,
      type: 'EmojiReact',
      actor: ALICE,
      object: 'https://remote.example/notes/9',
      content: ':blobcat:',
      tag: [{ type: 'Emoji', name: ':blobcat:' }],
      to: ['https://pod.example/bob'],
      bto: ['https://pod.example/carol']
    };
    const result = await resolve(
      svc,
      ctxFor(
        { activityId: LIKE, expectedActorUri: ALICE },
        jest.fn(async () => react)
      )
    );
    expect(result.activity).toEqual({
      id: LIKE,
      type: 'EmojiReact',
      actor: ALICE,
      object: 'https://remote.example/notes/9',
      content: ':blobcat:',
      tag: [{ type: 'Emoji', name: ':blobcat:' }]
    });
  });

  test('the undoing actor is required', async () => {
    const call = jest.fn();
    await expect(resolve(service(), ctxFor({ activityId: LIKE }, call))).rejects.toThrow('Missing expectedActorUri');
    expect(call).not.toHaveBeenCalled();
  });
});
