'use strict';

const {
  CollectionPodDatasetMiddleware,
  podDatasetOf
}: typeof import('../middlewares/collection-pod-dataset.mts') = require('../middlewares/collection-pod-dataset.mts');

const BASE = 'https://pods.example/';
const BOB_FOLLOWERS = 'https://pods.example/bob/followers';

function wrap(options = {}) {
  const middleware = CollectionPodDatasetMiddleware({ baseUrl: BASE, ...options });
  const next = jest.fn(async () => 'next-result');
  const handler = middleware.localAction(next, { name: 'activitypub.collection.exist' });
  return { next, handler };
}

interface ContextOptions {
  params: { resourceUri?: string; webId?: string; acceptTombstones?: boolean };
  meta: { dataset?: string; webId?: string };
  datasetExists?: boolean;
  tripleExists?: boolean;
}

function context({ params, meta, datasetExists = true, tripleExists = true }: ContextOptions) {
  return {
    params,
    meta,
    call: jest.fn<Promise<boolean>, [action: string, params: Record<string, any>]>(async action => {
      if (action === 'triplestore.dataset.exist') return datasetExists;
      if (action === 'triplestore.tripleExist') return tripleExists;
      throw new Error(`unexpected call ${action}`);
    })
  };
}

describe('podDatasetOf', () => {
  test('reads the Pod from a local URI', () => {
    expect(podDatasetOf(BOB_FOLLOWERS, BASE)).toBe('bob');
    expect(podDatasetOf('https://pods.example/bob/data/as/collection/1', 'https://pods.example')).toBe('bob');
  });

  test('honours a base URL with a path', () => {
    expect(podDatasetOf('https://host.example/pods/carol/following', 'https://host.example/pods/')).toBe('carol');
    expect(podDatasetOf('https://host.example/other/carol/following', 'https://host.example/pods/')).toBeNull();
  });

  test('refuses other origins, look-alike hosts and junk', () => {
    expect(podDatasetOf('https://remote.example/bob/followers', BASE)).toBeNull();
    expect(podDatasetOf('https://pods.example.evil/bob/followers', BASE)).toBeNull();
    expect(podDatasetOf('http://pods.example/bob/followers', BASE)).toBeNull();
    expect(podDatasetOf('https://pods.example/', BASE)).toBeNull();
    expect(podDatasetOf('not a url', BASE)).toBeNull();
    expect(podDatasetOf(undefined, BASE)).toBeNull();
    expect(podDatasetOf(BOB_FOLLOWERS, undefined)).toBeNull();
  });
});

describe('CollectionPodDatasetMiddleware', () => {
  test('leaves other actions alone', () => {
    const middleware = CollectionPodDatasetMiddleware({ baseUrl: BASE });
    const next = jest.fn();
    expect(middleware.localAction(next, { name: 'ldp.resource.exist' })).toBe(next);
  });

  test('can be switched off', () => {
    const middleware = CollectionPodDatasetMiddleware({ baseUrl: BASE, enabled: false });
    const next = jest.fn();
    expect(middleware.localAction(next, { name: 'activitypub.collection.exist' })).toBe(next);
  });

  test('same-Pod checks go through SemApps unchanged', async () => {
    const { next, handler } = wrap();
    const ctx = context({
      params: { resourceUri: BOB_FOLLOWERS },
      meta: { dataset: 'bob', webId: 'https://pods.example/bob' }
    });
    await expect(handler(ctx)).resolves.toBe('next-result');
    expect(next).toHaveBeenCalledWith(ctx);
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('remote collections and tombstone-filtered checks go through SemApps unchanged', async () => {
    const { next, handler } = wrap();
    const remote = context({
      params: { resourceUri: 'https://remote.example/bob/followers' },
      meta: { dataset: 'alice' }
    });
    await handler(remote);
    const tombstones = context({
      params: { resourceUri: BOB_FOLLOWERS, acceptTombstones: false },
      meta: { dataset: 'alice' }
    });
    await handler(tombstones);
    expect(next).toHaveBeenCalledTimes(2);
    expect(remote.call).not.toHaveBeenCalled();
    expect(tombstones.call).not.toHaveBeenCalled();
  });

  test("a check from another Pod looks in the collection's own Pod, as the same caller", async () => {
    const { next, handler } = wrap();
    const meta = { dataset: 'alice', webId: 'https://pods.example/alice' };
    const ctx = context({ params: { resourceUri: BOB_FOLLOWERS }, meta });
    await expect(handler(ctx)).resolves.toBe(true);
    expect(next).not.toHaveBeenCalled();
    expect(ctx.call).toHaveBeenCalledWith('triplestore.dataset.exist', { dataset: 'bob' });
    const [action, params] = ctx.call.mock.calls[1]!;
    expect(action).toBe('triplestore.tripleExist');
    expect(params.dataset).toBe('bob');
    expect(params.webId).toBe('https://pods.example/alice');
    expect(params.triple.subject.value).toBe(BOB_FOLLOWERS);
    // The caller's meta is never switched to the other Pod.
    expect(meta).toEqual({ dataset: 'alice', webId: 'https://pods.example/alice' });
    expect(ctx.call.mock.calls.every(call => call.length === 2)).toBe(true);
  });

  test('an explicit webId parameter wins over the caller meta', async () => {
    const { handler } = wrap();
    const ctx = context({
      params: { resourceUri: BOB_FOLLOWERS, webId: 'system' },
      meta: { dataset: 'alice', webId: 'https://pods.example/alice' }
    });
    await handler(ctx);
    expect(ctx.call.mock.calls[1]![1].webId).toBe('system');
  });

  test('answers false, as SemApps does, when the Pod does not exist', async () => {
    const { handler } = wrap();
    const ctx = context({
      params: { resourceUri: 'https://pods.example/nobody/followers' },
      meta: { dataset: 'alice' },
      datasetExists: false
    });
    await expect(handler(ctx)).resolves.toBe(false);
    expect(ctx.call).toHaveBeenCalledTimes(1);
  });

  test('a missing collection in the other Pod still answers false', async () => {
    const { handler } = wrap();
    const ctx = context({ params: { resourceUri: BOB_FOLLOWERS }, meta: { dataset: 'alice' }, tripleExists: false });
    await expect(handler(ctx)).resolves.toBe(false);
  });
});
