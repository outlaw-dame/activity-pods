'use strict';

const { FollowTargetAliasMiddleware, canonicalIdFrom } = require('../middlewares/follow-target-alias.mts');

const BASE = 'https://pods.example/';
const ALICE = 'https://pods.example/alice';
const ALIAS = 'https://mastodon.example/users/interop';
const CANONICAL = 'https://mastodon.example/ap/users/117803532090690348';
const ACTION = 'activitypub.follow.removeFollower';

function wrap(options = {}) {
  const middleware = FollowTargetAliasMiddleware({ baseUrl: BASE, ...options });
  const next = jest.fn(async () => 'next-result');
  return { next, handler: middleware.localAction(next, { name: ACTION }) };
}

function context(
  params: Record<string, string | undefined>,
  served: unknown,
  meta = { dataset: 'alice', webId: ALICE }
) {
  return {
    params,
    meta,
    call: jest.fn(async (action, callParams, opts) => {
      if (action === 'ldp.remote.get') {
        if (opts?.meta) Object.assign(meta, opts.meta, { webId: 'changed-by-child' });
        if (served instanceof Error) throw served;
        return served;
      }
      if (action === ACTION) return undefined;
      throw new Error(`unexpected call ${action}`);
    })
  };
}

describe('canonicalIdFrom', () => {
  test('takes another https id on the same origin', () => {
    expect(canonicalIdFrom(ALIAS, { id: CANONICAL })).toBe(CANONICAL);
    expect(canonicalIdFrom(ALIAS, { '@id': CANONICAL })).toBe(CANONICAL);
  });
  test('ignores the same id, other origins, http, fragments and junk', () => {
    expect(canonicalIdFrom(ALIAS, { id: ALIAS })).toBeNull();
    expect(canonicalIdFrom(ALIAS, { id: 'https://evil.example/users/x' })).toBeNull();
    expect(canonicalIdFrom(ALIAS, { id: 'http://mastodon.example/ap/users/1' })).toBeNull();
    expect(canonicalIdFrom(ALIAS, { id: `${CANONICAL}#main` })).toBeNull();
    expect(canonicalIdFrom(ALIAS, { id: 'https://u:p@mastodon.example/ap/users/1' })).toBeNull();
    expect(canonicalIdFrom(ALIAS, null)).toBeNull();
    expect(canonicalIdFrom(ALIAS, { id: 'not a url' })).toBeNull();
  });
});

describe('FollowTargetAliasMiddleware', () => {
  test('leaves other actions and the off switch alone', () => {
    const middleware = FollowTargetAliasMiddleware({ baseUrl: BASE });
    const next = jest.fn();
    expect(middleware.localAction(next, { name: 'activitypub.follow.addFollower' })).toBe(next);
    expect(FollowTargetAliasMiddleware({ baseUrl: BASE, enabled: false }).localAction(next, { name: ACTION })).toBe(
      next
    );
  });

  test("also removes the account's published id when the Pod followed another of its URLs", async () => {
    const { handler, next } = wrap();
    const ctx = context({ follower: ALICE, following: ALIAS }, { id: CANONICAL, type: 'Person' });
    await expect(handler(ctx)).resolves.toBe('next-result');
    expect(next).toHaveBeenCalledWith(ctx);
    expect(ctx.call).toHaveBeenCalledWith(
      'ldp.remote.get',
      expect.objectContaining({ resourceUri: ALIAS, webId: ALICE, strategy: 'networkOnly' }),
      { meta: { webId: ALICE, dataset: 'alice' } }
    );
    expect(ctx.call).toHaveBeenCalledWith(ACTION, { follower: ALICE, following: CANONICAL, canonicalOf: ALIAS });
    expect(ctx.meta).toEqual({ dataset: 'alice', webId: ALICE });
  });

  test('does nothing more when the URL is already the id', async () => {
    const { handler } = wrap();
    const ctx = context({ follower: ALICE, following: CANONICAL }, { id: CANONICAL });
    await handler(ctx);
    expect(ctx.call.mock.calls.map(([a]) => a)).toEqual(['ldp.remote.get']);
  });

  test('skips its own second call, local accounts, remote followers and non-https', async () => {
    for (const params of [
      { follower: ALICE, following: CANONICAL, canonicalOf: ALIAS },
      { follower: ALICE, following: 'https://pods.example/bob' },
      { follower: CANONICAL, following: ALICE },
      { follower: ALICE, following: 'http://mastodon.example/users/interop' },
      { follower: ALICE }
    ]) {
      const { handler, next } = wrap();
      const ctx = context(params, { id: CANONICAL });
      await expect(handler(ctx)).resolves.toBe('next-result');
      expect(next).toHaveBeenCalled();
      expect(ctx.call).not.toHaveBeenCalled();
    }
  });

  test('a fetch error keeps the unfollow as SemApps did it', async () => {
    const warn = jest.fn();
    const { handler } = wrap({ logger: { warn } });
    const ctx = context({ follower: ALICE, following: ALIAS }, new Error('timeout'));
    await expect(handler(ctx)).resolves.toBe('next-result');
    expect(ctx.call).toHaveBeenCalledTimes(1);
    expect(warn).toHaveBeenCalled();
    expect(ctx.meta).toEqual({ dataset: 'alice', webId: ALICE });
  });

  test('an error from SemApps itself is not swallowed', async () => {
    const middleware = FollowTargetAliasMiddleware({ baseUrl: BASE });
    const handler = middleware.localAction(
      async () => {
        throw new Error('refused');
      },
      { name: ACTION }
    );
    const ctx = context({ follower: ALICE, following: ALIAS }, { id: CANONICAL });
    await expect(handler(ctx)).rejects.toThrow('refused');
    expect(ctx.call).not.toHaveBeenCalled();
  });
});
