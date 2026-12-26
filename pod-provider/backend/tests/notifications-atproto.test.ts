/**
 * The Pod's notification list as Bluesky apps get it, through the sidecar: the rows a Bluesky app can show (someone
 * with a Bluesky identity and an at:// record behind it), the same mutes and read marker as every other app, and
 * updateSeen. Only the internal route reaches it.
 *
 * The store tests need Postgres: set NOTIFICATIONS_TEST_PG_URL (a throwaway database). Without it they are skipped.
 */
import type { NotificationDraft } from '../utils/notifications-classifier.mts';
import type { NotificationsStore as NotificationsStoreClass, PoolLike } from '../utils/notifications-store.mts';

jest.mock('../config/config', () => ({ BASE_URL: 'https://pod.example/', PORT: 3000 }));

const { NotificationsStore } = require('../utils/notifications-store.mts');
const { NotificationsService } = require('../services/notifications.service.mts');
const { atRecordUri } = require('../services/internal-bridge-canonical-notification-api.service.mts');

const ALICE = 'https://pod.example/alice';
const BOB_DID = 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb';
const CAROL_DID = 'did:plc:cccccccccccccccccccccccc';
const POST = 'at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3kpost';

describe('the record behind a Bluesky notification', () => {
  test('only an at://did/collection/rkey URI is kept', () => {
    expect(atRecordUri(`at://${BOB_DID}/app.bsky.feed.like/3klike`)).toBe(`at://${BOB_DID}/app.bsky.feed.like/3klike`);
    expect(atRecordUri('https://remote.example/likes/1')).toBeNull();
    expect(atRecordUri(`at://${BOB_DID}/app.bsky.feed.like`)).toBeNull();
    expect(atRecordUri(`at://${BOB_DID}/app.bsky.feed.like/../x`)).toBeNull();
    expect(atRecordUri(42)).toBeNull();
  });
});

describe('who may read the list for Bluesky apps', () => {
  const service = { settings: { ...NotificationsService.settings, baseUrl: 'https://pod.example' } };
  const internalAccount = NotificationsService.methods.internalAccount.bind(service);

  test('only the internal route, for one of this provider’s accounts', () => {
    expect(
      internalAccount({ meta: { internalNotificationsCaller: true }, params: { canonicalAccountId: ALICE } })
    ).toBe(ALICE);
    // A signed-in user's own route can't name another account.
    expect(() => internalAccount({ meta: { webId: ALICE }, params: { canonicalAccountId: ALICE } })).toThrow(
      'Not available here'
    );
    expect(() =>
      internalAccount({
        meta: { internalNotificationsCaller: true },
        params: { canonicalAccountId: 'https://other.example/x' }
      })
    ).toThrow('account of this provider');
  });
});

const PG_URL = process.env.NOTIFICATIONS_TEST_PG_URL;
const describePg = PG_URL ? describe : describe.skip;

describePg('store for Bluesky apps (Postgres)', () => {
  let pool: PoolLike & { end: () => Promise<void> };
  let store: NotificationsStoreClass;
  // The rows leave subjectUri out, which the store writes as null.
  const row = (over: Partial<NotificationDraft> = {}) =>
    ({
      kind: 'favourite',
      dedupeKey: `intent:${Math.random()}`,
      groupKey: `favourite:${POST}:1`,
      protocol: 'atproto',
      actorUri: null,
      actorDid: BOB_DID,
      subjectAtUri: POST,
      statusUri: null,
      activityUri: `at://${BOB_DID}/app.bsky.feed.like/${Math.random().toString(36).slice(2)}`,
      createdAt: new Date().toISOString(),
      ...over
    }) as NotificationDraft;

  beforeAll(async () => {
    const { Pool } = require('pg');
    pool = new Pool({ connectionString: PG_URL, max: 4 });
    await pool.query('DROP TABLE IF EXISTS pod_notifications, pod_notification_markers, pod_notification_intents');
    store = new NotificationsStore(pool);
    await store.ensureSchema();
  });
  afterAll(async () => pool && pool.end());
  beforeEach(async () => pool.query('TRUNCATE pod_notifications, pod_notification_markers, pod_notification_intents'));

  test('lists only what a Bluesky app can show, newest first, with the record and the post it is about', async () => {
    await store.insert(ALICE, [row()]);
    // A fediverse-only person (no DID) and an emoji reaction can't be shown there.
    await store.insert(ALICE, [
      row({ actorDid: null, actorUri: 'https://remote.example/users/x', activityUri: 'https://remote.example/likes/1' })
    ]);
    await store.insert(ALICE, [row({ kind: 'reaction' })]);
    // An older like with no record behind it can't either; a reply points at its own post.
    await store.insert(ALICE, [row({ activityUri: null })]);
    const replyUri = `at://${CAROL_DID}/app.bsky.feed.post/3kreply`;
    await store.insert(ALICE, [
      row({ kind: 'reply', actorDid: CAROL_DID, activityUri: null, statusUri: replyUri, groupKey: 'reply:1' })
    ]);

    const { rows } = await store.atprotoPage(ALICE, {});
    expect(rows.map(r => r.kind)).toEqual(['reply', 'favourite']);
    expect(rows[0]).toMatchObject({ actorDid: CAROL_DID, uri: replyUri, reasonSubject: POST, isRead: false });
    expect(rows[1]!.uri).toMatch(/^at:\/\/did:plc:b+\/app\.bsky\.feed\.like\//);
    expect(await store.atprotoUnreadCount(ALICE)).toBe(2);

    // Pages back by id, filters by kind, and leaves out muted accounts.
    expect((await store.atprotoPage(ALICE, { maxId: rows[0]!.id })).rows).toHaveLength(1);
    expect((await store.atprotoPage(ALICE, { types: ['favourite'] })).rows).toHaveLength(1);
    expect((await store.atprotoPage(ALICE, { exclude: { actorUris: [], dids: [CAROL_DID] } })).rows).toHaveLength(1);
    expect(await store.atprotoUnreadCount(ALICE, { actorUris: [], dids: [CAROL_DID] })).toBe(1);
  });

  test('updateSeen marks read what arrived up to then, and only moves the marker forward', async () => {
    await store.insert(ALICE, [row({ createdAt: '2026-12-24T10:00:00Z' })]);
    await store.insert(ALICE, [row({ createdAt: '2026-12-24T12:00:00Z' })]);
    expect(await store.seenAt(ALICE)).toBeNull();
    // created_at defaults when the insert gives it; read the rows' own times.
    const { rows } = await store.atprotoPage(ALICE, {});
    const older = rows[1];
    await store.markSeenUntil(ALICE, new Date(older!.createdAt));
    const after = await store.atprotoPage(ALICE, {});
    expect(after.rows.map(r => r.isRead)).toEqual([false, true]);
    expect(await store.atprotoUnreadCount(ALICE)).toBe(1);
    expect(await store.seenAt(ALICE)).not.toBeNull();
    await store.markSeenUntil(ALICE, new Date('2000-01-01T00:00:00Z'));
    expect((await store.atprotoPage(ALICE, {})).rows.map(r => r.isRead)).toEqual([false, true]);
  });
});
