/**
 * POST /api/followable/follow and /resolve: the account that follows is the caller, or the user behind an app's
 * token, never the app itself.
 */
const { FollowableApiService: service } = require('../services/followable-api.service.mts');

const BASE = 'https://pod.example';
const ALICE = `${BASE}/alice`;
const APP = 'https://memory.example/activitypods/app';
const TARGET = 'https://remote.example/users/bob';

const instance = () => {
  const self = { logger: { info: jest.fn() } };
  for (const [name, fn] of Object.entries(service.methods)) self[name] = fn.bind(self);
  return self;
};

const ctxFor = ({ webId, impersonatedUser, registered = true, rights = ['apods:PostOutbox'] }) => ({
  params: { objectUri: TARGET },
  meta: { webId, impersonatedUser },
  call: jest.fn(async action => {
    if (action === 'app-registrations.isRegistered') return registered;
    if (action === 'access-authorizations.getSpecialRights') return rights;
    return { ok: true };
  })
});

const follow = ctx => service.actions.follow.handler.call(instance(), ctx);
const resolve = ctx => service.actions.resolve.handler.call(instance(), ctx);

let previousHome;
beforeAll(() => {
  previousHome = process.env.SEMAPPS_HOME_URL;
  process.env.SEMAPPS_HOME_URL = BASE;
});
afterAll(() => {
  if (previousHome === undefined) delete process.env.SEMAPPS_HOME_URL;
  else process.env.SEMAPPS_HOME_URL = previousHome;
});

describe('follow', () => {
  test('an account follows as itself', async () => {
    const ctx = ctxFor({ webId: ALICE });
    await follow(ctx);
    expect(ctx.call).toHaveBeenCalledWith('followable.followObject', expect.objectContaining({
      followerActorUri: ALICE,
      webId: ALICE,
      objectUri: TARGET
    }));
    expect(ctx.meta.$statusCode).toBe(202);
  });

  test('a registered app with PostOutbox follows as the user behind its token', async () => {
    const ctx = ctxFor({ webId: APP, impersonatedUser: ALICE });
    await follow(ctx);
    expect(ctx.call).toHaveBeenCalledWith('app-registrations.isRegistered', { appUri: APP, podOwner: ALICE });
    expect(ctx.call).toHaveBeenCalledWith('followable.followObject', expect.objectContaining({
      followerActorUri: ALICE,
      webId: ALICE
    }));
  });

  test('refuses anonymous callers, unregistered apps, apps without PostOutbox and other providers’ accounts', async () => {
    await expect(follow(ctxFor({ webId: 'anon' }))).rejects.toMatchObject({ code: 401 });
    await expect(follow(ctxFor({ webId: APP, impersonatedUser: ALICE, registered: false }))).rejects.toThrow('registered');
    await expect(follow(ctxFor({ webId: APP, impersonatedUser: ALICE, rights: [] }))).rejects.toThrow('PostOutbox');
    await expect(follow(ctxFor({ webId: APP, impersonatedUser: 'https://elsewhere.example/bob' }))).rejects.toThrow(
      'provider'
    );
  });
});

describe('resolve', () => {
  test('an app resolves as the user behind its token', async () => {
    const ctx = ctxFor({ webId: APP, impersonatedUser: ALICE });
    await resolve(ctx);
    expect(ctx.call).toHaveBeenCalledWith('followable.resolveTarget', expect.objectContaining({ webId: ALICE }));
  });

  test('anyone else resolves as themselves', async () => {
    const ctx = ctxFor({ webId: ALICE });
    await resolve(ctx);
    expect(ctx.call).toHaveBeenCalledWith('followable.resolveTarget', expect.objectContaining({ webId: ALICE }));
  });
});
