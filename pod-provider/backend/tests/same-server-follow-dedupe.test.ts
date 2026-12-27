'use strict';

const { SameServerFollowDedupeMiddleware } = require('../middlewares/same-server-follow-dedupe.mts');

const BASE = 'https://pods.example/';
const ALICE = 'https://pods.example/alice';
const BOB = 'https://pods.example/bob';
const REMOTE = 'https://mastodon.example/users/carol';
const ADD = 'activitypub.follow.addFollower';
const REMOVE = 'activitypub.follow.removeFollower';

function wrap(actionName: string, options = {}) {
  const middleware = SameServerFollowDedupeMiddleware({ baseUrl: BASE, ...options });
  const next = jest.fn(async () => 'next-result');
  return { next, handler: middleware.localAction(next, { name: actionName }) };
}

// `members` maps a collection URI to the items in it.
function context(
  params: { follower: string; following: string },
  members: Record<string, string[]>,
  { failIncludes = false } = {}
) {
  return {
    params,
    call: jest.fn(async (action, callParams) => {
      if (action === 'activitypub.actor.get') {
        return {
          id: callParams.actorUri,
          followers: `${callParams.actorUri}/followers`,
          following: `${callParams.actorUri}/following`
        };
      }
      if (action === 'activitypub.collection.includes') {
        if (failIncludes) throw new Error('store down');
        return (members[callParams.collectionUri] || []).includes(callParams.itemUri);
      }
      throw new Error(`unexpected call ${action}`);
    })
  };
}

describe('SameServerFollowDedupeMiddleware', () => {
  test('leaves other actions alone, and everything when off', () => {
    const next = jest.fn();
    expect(
      SameServerFollowDedupeMiddleware({ baseUrl: BASE }).localAction(next, { name: 'activitypub.outbox.post' })
    ).toBe(next);
    expect(SameServerFollowDedupeMiddleware({ baseUrl: BASE, enabled: false }).localAction(next, { name: ADD })).toBe(
      next
    );
  });

  test('a first follow between two Pods here runs', async () => {
    const { next, handler } = wrap(ADD);
    const ctx = context({ follower: ALICE, following: BOB }, {});
    await expect(handler(ctx)).resolves.toBe('next-result');
    expect(next).toHaveBeenCalledTimes(1);
  });

  test('the second run of that follow, with both sides written, writes nothing', async () => {
    const { next, handler } = wrap(ADD);
    const ctx = context(
      { follower: ALICE, following: BOB },
      { [`${BOB}/followers`]: [ALICE], [`${ALICE}/following`]: [BOB] }
    );
    await expect(handler(ctx)).resolves.toBeNull();
    expect(next).not.toHaveBeenCalled();
  });

  test('a follow written on one side only runs, to fix the other side', async () => {
    const { next, handler } = wrap(ADD);
    const ctx = context({ follower: ALICE, following: BOB }, { [`${BOB}/followers`]: [ALICE] });
    await handler(ctx);
    expect(next).toHaveBeenCalledTimes(1);
  });

  test('an unfollow runs while either side still lists the other, and is skipped once both are clear', async () => {
    const first = wrap(REMOVE);
    await first.handler(context({ follower: ALICE, following: BOB }, { [`${ALICE}/following`]: [BOB] }));
    expect(first.next).toHaveBeenCalledTimes(1);

    const second = wrap(REMOVE);
    await expect(second.handler(context({ follower: ALICE, following: BOB }, {}))).resolves.toBeNull();
    expect(second.next).not.toHaveBeenCalled();
  });

  test('a follow with a remote account is left alone, with no reads', async () => {
    const { next, handler } = wrap(ADD);
    const ctx = context({ follower: REMOTE, following: BOB }, { [`${BOB}/followers`]: [REMOTE] });
    await handler(ctx);
    expect(next).toHaveBeenCalledTimes(1);
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('a failed read lets SemApps run as before', async () => {
    const { next, handler } = wrap(REMOVE);
    await handler(context({ follower: ALICE, following: BOB }, {}, { failIncludes: true }));
    expect(next).toHaveBeenCalledTimes(1);
  });
});
