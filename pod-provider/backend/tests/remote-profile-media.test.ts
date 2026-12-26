'use strict';

import type { RemoteProfileMediaMiddleware as RemoteProfileMediaMiddlewareFactory } from '../middlewares/remote-profile-media.mts';

const {
  RemoteProfileMediaMiddleware,
  profileMediaUrls,
  imageUrlOf
} = require('../middlewares/remote-profile-media.mts');

const REMOTE = 'https://remote.example/users/bob';
const AVATAR = 'https://files.remote.example/avatar.png';
const BANNER = 'https://files.remote.example/header.jpg';
const SETTINGS = { enabled: true, pipelineOrigin: 'http://media.internal', token: 'test-token' };
const flush = () => new Promise(resolve => setImmediate(resolve));

type Middleware = ReturnType<typeof RemoteProfileMediaMiddlewareFactory>;
interface RefreshInit {
  headers: Record<string, string>;
  body: string;
}
interface RefreshRequest {
  url: string;
  init: RefreshInit;
  body: { items: { url: string }[] };
}

const setup = (options = {}) => {
  const requests: RefreshRequest[] = [];
  const fetchImpl = jest.fn(async (url: string, init: RefreshInit) => {
    requests.push({ url, init, body: JSON.parse(init.body) });
    return { ok: true, status: 200 };
  });
  const logger = { warn: jest.fn() };
  let clock = 1_000_000;
  const middleware = RemoteProfileMediaMiddleware({
    baseUrl: 'https://pod.example/',
    settings: SETTINGS,
    fetchImpl,
    logger,
    now: () => clock,
    ...options
  });
  return { middleware, requests, fetchImpl, logger, advance: (ms: number) => (clock += ms) };
};

const remoteActor = (overrides = {}) => ({
  id: REMOTE,
  type: 'Person',
  icon: { type: 'Image', url: AVATAR },
  image: { type: 'Image', url: BANNER },
  ...overrides
});

const inbound = (middleware: Middleware, activity: Record<string, unknown>, result = 'stored') => {
  const handler = jest.fn(async () => result);
  const wrapped = middleware.localAction(handler, { name: 'activitypub.inbox.post' });
  return wrapped({
    params: { collectionUri: 'https://pod.example/alice/inbox', ...activity },
    meta: {},
    call: jest.fn()
  });
};

describe('profileMediaUrls', () => {
  test('reads Image objects, links, url arrays and bare urls, and skips non-http values', () => {
    expect(profileMediaUrls(remoteActor())).toEqual([AVATAR, BANNER]);
    expect(imageUrlOf({ type: 'Image', url: [{ type: 'Link', href: AVATAR }] })).toBe(AVATAR);
    expect(imageUrlOf([AVATAR])).toBe(AVATAR);
    expect(imageUrlOf({ url: 'javascript:alert(1)' })).toBeNull();
    expect(imageUrlOf({ url: 'data:image/png;base64,AAAA' })).toBeNull();
    expect(profileMediaUrls(remoteActor({ image: { url: AVATAR } }))).toEqual([AVATAR]);
    expect(profileMediaUrls(null)).toEqual([]);
  });
});

describe('RemoteProfileMediaMiddleware', () => {
  test("a remote actor's Update of itself refreshes its avatar and banner, after the inbox stores it", async () => {
    const { middleware, requests } = setup();
    await expect(inbound(middleware, { type: 'Update', actor: REMOTE, object: remoteActor() })).resolves.toBe('stored');
    await flush();
    expect(requests).toHaveLength(1);
    expect(requests[0]!.url).toBe('http://media.internal/internal/remote-media/refresh');
    expect(requests[0]!.init.headers.authorization).toBe('Bearer test-token');
    expect(requests[0]!.body).toEqual({
      items: [
        { url: AVATAR, account: REMOTE },
        { url: BANNER, account: REMOTE }
      ]
    });
  });

  test('the same Update reaching several inboxes asks once within ten minutes, then again after', async () => {
    const { middleware, requests, advance } = setup();
    const update = { type: 'Update', actor: REMOTE, object: remoteActor() };
    await inbound(middleware, update);
    await inbound(middleware, update);
    await flush();
    expect(requests).toHaveLength(1);
    advance(11 * 60 * 1000);
    await inbound(middleware, update);
    await flush();
    expect(requests).toHaveLength(2);
  });

  test('ignores an Update of a note, of someone else, of a local actor, and other activity types', async () => {
    const { middleware, requests } = setup();
    await inbound(middleware, {
      type: 'Update',
      actor: REMOTE,
      object: { id: `${REMOTE}/statuses/1`, type: 'Note', icon: AVATAR }
    });
    await inbound(middleware, {
      type: 'Update',
      actor: REMOTE,
      object: remoteActor({ id: 'https://remote.example/users/eve' })
    });
    await inbound(middleware, {
      type: 'Update',
      actor: 'https://pod.example/alice',
      object: remoteActor({ id: 'https://pod.example/alice' })
    });
    await inbound(middleware, { type: 'Create', actor: REMOTE, object: remoteActor() });
    await inbound(middleware, { type: 'Update', actor: REMOTE, object: REMOTE });
    await flush();
    expect(requests).toHaveLength(0);
  });

  test('a failed or refused refresh never fails the inbox and only logs a warning', async () => {
    const fetchImpl = jest.fn(async () => {
      throw new Error('connect ECONNREFUSED');
    });
    const { middleware, logger } = setup({ fetchImpl });
    await expect(inbound(middleware, { type: 'Update', actor: REMOTE, object: remoteActor() })).resolves.toBe('stored');
    await flush();
    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining('ECONNREFUSED'));

    const refused = setup({ fetchImpl: jest.fn(async () => ({ ok: false, status: 401 })) });
    await inbound(refused.middleware, { type: 'Update', actor: REMOTE, object: remoteActor() });
    await flush();
    expect(refused.logger.warn).toHaveBeenCalledWith(expect.stringContaining('status 401'));
  });

  test('a Follow of a remote actor fetches that actor and refreshes its avatar and banner', async () => {
    const { middleware, requests } = setup();
    const call = jest.fn(async (name, params) => {
      expect(name).toBe('activitypub.actor.get');
      expect(params).toEqual({ actorUri: REMOTE, webId: 'system' });
      return remoteActor();
    });
    const handler = jest.fn(async () => ({ id: 'https://pod.example/alice/data/follow1' }));
    const wrapped = middleware.localAction(handler, { name: 'activitypub.outbox.post' });
    await wrapped({ params: { type: 'Follow', actor: 'https://pod.example/alice', object: REMOTE }, meta: {}, call });
    await flush();
    await flush();
    expect(call).toHaveBeenCalledTimes(1);
    expect(requests[0]!.body.items.map(item => item.url)).toEqual([AVATAR, BANNER]);
  });

  test('a Follow of a local actor, a Like, or an actor that fails to load asks nothing', async () => {
    const { middleware, requests, logger } = setup();
    const handler = jest.fn(async () => 'posted');
    const wrapped = middleware.localAction(handler, { name: 'activitypub.outbox.post' });
    const call = jest.fn(async () => {
      throw new Error('not found');
    });
    await wrapped({ params: { type: 'Follow', object: 'https://pod.example/carol' }, meta: {}, call });
    await wrapped({ params: { type: 'Like', object: REMOTE }, meta: {}, call });
    await expect(wrapped({ params: { type: 'Follow', object: REMOTE }, meta: {}, call })).resolves.toBe('posted');
    await flush();
    await flush();
    expect(call).toHaveBeenCalledTimes(1);
    expect(requests).toHaveLength(0);
    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining('not found'));
  });

  test('stays out of the way when switched off or when the pipeline is not set up', async () => {
    const handler = jest.fn();
    for (const options of [
      { enabled: false },
      { settings: { ...SETTINGS, token: '' } },
      { settings: { ...SETTINGS, enabled: false } }
    ]) {
      const { middleware } = setup(options);
      expect(middleware.localAction(handler, { name: 'activitypub.inbox.post' })).toBe(handler);
      expect(middleware.localAction(handler, { name: 'activitypub.outbox.post' })).toBe(handler);
    }
    const { middleware } = setup();
    expect(middleware.localAction(handler, { name: 'ldp.resource.get' })).toBe(handler);
  });
});
