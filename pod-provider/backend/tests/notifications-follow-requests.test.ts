/**
 * Sent follow requests: recorded when the outbox posts a Follow, forgotten on an Accept (the follow is recorded),
 * a Reject from the followed actor, or an Undo. The store tests need Postgres (NOTIFICATIONS_TEST_PG_URL).
 */
import type { FollowRequestsStore as FollowRequestsStoreType } from '../utils/follow-requests-store.mts';
import type { PoolLike } from '../utils/notifications-store.mts';

jest.mock('../config/config', () => ({ BASE_URL: 'https://pod.example/', PORT: 3000 }));

const NotificationsService =
  require('../services/notifications.service.mts').default ?? require('../services/notifications.service.mts');
const { FollowRequestsStore, requestUri } = require('../utils/follow-requests-store.mts');

const ALICE = 'https://pod.example/alice';
const BOB = 'https://remote.example/users/bob';
const FOLLOW = 'https://pod.example/alice/outbox/f1';

function service() {
  const calls: unknown[][] = [];
  const store = {
    put: jest.fn(async (...a) => calls.push(['put', ...a])),
    remove: jest.fn(async (...a) => calls.push(['remove', ...a])),
    removeByFollowId: jest.fn(async (...a) => calls.push(['removeByFollowId', ...a])),
    removeAnswered: jest.fn(async (...a) => calls.push(['removeAnswered', ...a])),
    get: jest.fn(async () => ({ target: BOB, followId: FOLLOW, createdAt: '2026-12-23T08:00:00.000Z' }))
  };
  // The stand-in `this`; the loop below adds the service's methods, which the tests call directly.
  interface ServiceInstance {
    settings: { baseUrl: string };
    followRequestsStore: typeof store;
    logger: { warn: jest.Mock };
    requireWebId: () => Promise<string>;
    followRequestAnswered: (activity: Record<string, unknown>, recipients: unknown[]) => Promise<void>;
    [method: string]: unknown;
  }
  const self = {
    settings: { baseUrl: 'https://pod.example' },
    followRequestsStore: store,
    logger: { warn: jest.fn() }
  } as ServiceInstance;
  for (const [name, fn] of Object.entries<(...args: never[]) => unknown>(NotificationsService.methods))
    self[name] = fn.bind(self);
  self.requireWebId = async () => ALICE;
  return { self, calls };
}

const posted = (self: unknown, activity: Record<string, unknown>) =>
  NotificationsService.events['activitypub.outbox.posted'].handler.call(self, { params: { activity } });

describe('sent follow requests', () => {
  test('a Follow from a local account is recorded, with its id', async () => {
    const { self, calls } = service();
    await posted(self, { id: FOLLOW, type: 'Follow', actor: ALICE, object: BOB });
    expect(calls).toEqual([['put', ALICE, BOB, FOLLOW]]);
  });

  test('a Follow from elsewhere, of itself or of a non-https target is ignored', async () => {
    const { self, calls } = service();
    await posted(self, { type: 'Follow', actor: BOB, object: ALICE });
    await posted(self, { type: 'Follow', actor: ALICE, object: ALICE });
    await posted(self, { type: 'Follow', actor: ALICE, object: 'http://remote.example/users/bob' });
    expect(calls).toEqual([]);
  });

  test('an Undo of the Follow forgets it, embedded or by id', async () => {
    const { self, calls } = service();
    await posted(self, { type: 'Undo', actor: ALICE, object: { type: 'Follow', actor: ALICE, object: BOB } });
    await posted(self, { type: 'Undo', actor: ALICE, object: FOLLOW });
    expect(calls).toEqual([
      ['remove', ALICE, BOB],
      ['removeByFollowId', ALICE, FOLLOW]
    ]);
  });

  test('a recorded follow answers the request', async () => {
    const { self, calls } = service();
    await NotificationsService.events['activitypub.follow.added'].handler.call(self, {
      params: { follower: ALICE, following: BOB }
    });
    expect(calls).toEqual([['remove', ALICE, BOB]]);
  });

  test('only a Reject from the followed actor answers it', async () => {
    const { self, calls } = service();
    await self.followRequestAnswered(
      { type: 'Reject', actor: BOB, object: { id: FOLLOW, type: 'Follow', actor: ALICE, object: BOB } },
      [ALICE]
    );
    await self.followRequestAnswered(
      {
        type: 'Reject',
        actor: 'https://evil.example/eve',
        object: { id: FOLLOW, type: 'Follow', actor: ALICE, object: BOB }
      },
      [ALICE]
    );
    await self.followRequestAnswered(
      { type: 'Reject', actor: BOB, object: { type: 'Follow', actor: 'https://pod.example/carol', object: BOB } },
      [ALICE]
    );
    await self.followRequestAnswered({ type: 'Reject', actor: BOB, object: FOLLOW }, [
      ALICE,
      'https://remote.example/users/x'
    ]);
    expect(calls).toEqual([
      ['removeAnswered', ALICE, BOB, FOLLOW],
      ['removeAnswered', ALICE, BOB, FOLLOW]
    ]);
  });

  test('the route answers pending for the account itself', async () => {
    const { self } = service();
    const answer = await NotificationsService.actions.sentFollowRequest.handler.call(self, {
      params: { target: BOB },
      meta: {}
    });
    expect(answer).toEqual({ target: BOB, pending: true, since: '2026-12-23T08:00:00.000Z' });
    await expect(
      NotificationsService.actions.sentFollowRequest.handler.call(self, { params: { target: 'nope' }, meta: {} })
    ).rejects.toThrow('target');
  });

  test('requestUri keeps https addresses only', () => {
    expect(requestUri(BOB)).toBe(BOB);
    for (const v of ['http://x.example/a', 'https://u:p@x.example/a', 'x', 7, null]) expect(requestUri(v)).toBeNull();
  });
});

const PG = process.env.NOTIFICATIONS_TEST_PG_URL;
(PG ? describe : describe.skip)('the follow request store', () => {
  let pool: PoolLike & { end: () => Promise<void> };
  let store: FollowRequestsStoreType;
  beforeAll(async () => {
    const { Pool } = require('pg');
    pool = new Pool({ connectionString: PG });
    store = new FollowRequestsStore(pool);
    await store.ensureSchema();
    await pool.query('DELETE FROM pod_follow_requests');
  });
  afterAll(async () => pool && pool.end());

  test('keeps one row per target and forgets it every way', async () => {
    await store.put(ALICE, BOB, FOLLOW);
    await store.put(ALICE, BOB, `${FOLLOW}2`);
    expect(await store.get(ALICE, BOB)).toMatchObject({ target: BOB, followId: `${FOLLOW}2` });
    await store.removeAnswered(ALICE, BOB, FOLLOW);
    expect(await store.get(ALICE, BOB)).not.toBeNull();
    await store.removeAnswered(ALICE, BOB, `${FOLLOW}2`);
    expect(await store.get(ALICE, BOB)).toBeNull();
    await store.put(ALICE, BOB, FOLLOW);
    await store.removeByFollowId(ALICE, FOLLOW);
    expect(await store.get(ALICE, BOB)).toBeNull();
    await store.put(ALICE, BOB, null);
    await pool.query("UPDATE pod_follow_requests SET created_at = now() - interval '91 days'");
    expect(await store.get(ALICE, BOB)).toBeNull();
  });
});
