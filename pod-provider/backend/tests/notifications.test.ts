/**
 * The Pod's notification record: what the inbox writer records for each activity, how the store
 * pages, groups and marks read, and how the canonical endpoint answers the sidecar with a durable
 * receipt.
 *
 * The store tests need Postgres: set NOTIFICATIONS_TEST_PG_URL (a throwaway database). Without it
 * they are skipped; the classifier and endpoint tests always run.
 */
import type { ServiceBroker as Broker } from 'moleculer';
import type { NotificationDraft } from '../utils/notifications-classifier.mts';
import type {
  Exclusions,
  NotificationsStore as NotificationsStoreClass,
  PoolLike
} from '../utils/notifications-store.mts';

jest.mock('../config/config', () => ({ BASE_URL: 'https://pod.example/', PORT: 3000 }));

/** A pg Pool, as far as these tests use it. */
type PgPool = PoolLike & { end: () => Promise<void> };

const { ServiceBroker } = require('moleculer');
const { classifyReceived, excerptOf, quotedUriOf } = require('../utils/notifications-classifier.mts');
const { NotificationsStore, isExcluded, parseId } = require('../utils/notifications-store.mts');
const { parseKinds, NotificationsService } = require('../services/notifications.service.mts');
const {
  InternalBridgeCanonicalNotificationApiService
} = require('../services/internal-bridge-canonical-notification-api.service.mts');

const ALICE = 'https://pod.example/alice';
const BOB = 'https://remote.example/users/bob';
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const POST = `${ALICE}/data/notes/n1`;
const BRIDGE = 'https://pod.example/_bridge/canonical/';

const one = (activity: Record<string, unknown>, recipient = ALICE) =>
  classifyReceived(activity, recipient, { bridgePrefix: BRIDGE });

describe('classifier: what each received activity records', () => {
  test('a like of my post', () => {
    const { add } = one({
      id: `${BOB}/likes/1`,
      type: 'Like',
      actor: BOB,
      object: POST,
      published: '2026-12-20T10:00:00Z'
    });
    expect(add).toHaveLength(1);
    expect(add[0]).toMatchObject({
      kind: 'favourite',
      actorUri: BOB,
      subjectUri: POST,
      dedupeKey: `act:${BOB}/likes/1`
    });
    expect(add[0].groupKey).toBe(`favourite:${POST}:${Math.floor(Date.parse('2026-12-20T10:00:00Z') / 86400000)}`);
  });

  test('an emoji reaction (Pleroma EmojiReact, Misskey Like with content) is a reaction with its emoji', () => {
    const pleroma = one({ id: `${BOB}/r/1`, type: 'EmojiReact', actor: BOB, object: POST, content: '🌊' }).add[0];
    expect(pleroma).toMatchObject({ kind: 'reaction', emoji: '🌊' });
    const misskey = one({
      id: `${BOB}/r/2`,
      type: 'Like',
      actor: BOB,
      object: POST,
      content: ':blobcat:',
      tag: [{ type: 'Emoji', name: ':blobcat:', icon: { type: 'Image', url: 'https://remote.example/e/blobcat.png' } }]
    }).add[0];
    expect(misskey).toMatchObject({
      kind: 'reaction',
      emoji: ':blobcat:',
      emojiUrl: 'https://remote.example/e/blobcat.png'
    });
    expect(one({ id: `${BOB}/r/3`, type: 'Like', actor: BOB, object: POST, content: '❤' }).add[0].kind).toBe(
      'favourite'
    );
  });

  test('a like of someone else’s post records nothing', () => {
    expect(
      one({ id: `${BOB}/likes/2`, type: 'Like', actor: BOB, object: 'https://pod.example/carol/data/n' }).add
    ).toEqual([]);
  });

  test('my own action records nothing', () => {
    expect(one({ id: `${ALICE}/likes/1`, type: 'Like', actor: ALICE, object: POST }).add).toEqual([]);
  });

  test('boost, follow and an accepted follow request', () => {
    expect(one({ id: `${BOB}/a/1`, type: 'Announce', actor: BOB, object: POST }).add[0]).toMatchObject({
      kind: 'reblog'
    });
    expect(one({ id: `${BOB}/f/1`, type: 'Follow', actor: BOB, object: ALICE }).add[0]).toMatchObject({
      kind: 'follow'
    });
    expect(
      one({
        id: `${BOB}/acc/1`,
        type: 'Accept',
        actor: BOB,
        object: { id: `${ALICE}/f/9`, type: 'Follow', actor: ALICE, object: BOB }
      }).add[0]
    ).toMatchObject({ kind: 'follow_accepted' });
  });

  test('a reply, a quote and a mention, each once, with a plain-text excerpt', () => {
    const create = (object: { id: string } & Record<string, unknown>) => ({
      id: `${object.id}/activity`,
      type: 'Create',
      actor: BOB,
      to: [PUBLIC],
      object
    });
    const reply = one(
      create({
        id: `${BOB}/s/1`,
        type: 'Note',
        inReplyTo: POST,
        to: [PUBLIC],
        content: '<p>Age <b>still</b> matters</p>',
        tag: [{ type: 'Mention', href: ALICE }]
      })
    ).add;
    expect(reply).toHaveLength(1);
    expect(reply[0]).toMatchObject({
      kind: 'reply',
      subjectUri: POST,
      statusUri: `${BOB}/s/1`,
      excerpt: 'Age still matters',
      dedupeKey: `post:${BOB}/s/1`
    });
    expect(one(create({ id: `${BOB}/s/2`, type: 'Note', to: [PUBLIC], quote: POST })).add[0]).toMatchObject({
      kind: 'quote',
      subjectUri: POST
    });
    expect(
      one(create({ id: `${BOB}/s/3`, type: 'Note', to: [PUBLIC], tag: [{ type: 'Mention', href: ALICE }] })).add[0]
    ).toMatchObject({ kind: 'mention' });
    expect(one(create({ id: `${BOB}/s/4`, type: 'Note', to: [PUBLIC] })).add).toEqual([]);
  });

  test('a direct message is "direct", and only for someone it is addressed to', () => {
    const dm = {
      id: `${BOB}/dm/1/activity`,
      type: 'Create',
      actor: BOB,
      to: [ALICE],
      object: { id: `${BOB}/dm/1`, type: 'Note', to: [ALICE], content: 'hi' }
    };
    expect(one(dm).add[0]).toMatchObject({ kind: 'direct', statusUri: `${BOB}/dm/1` });
    expect(one(dm, 'https://pod.example/carol').add).toEqual([]);
  });

  test('a quote request (FEP-044f) shares the quoting post’s key with its Create, so it records once', () => {
    const request = one({
      id: `${BOB}/qr/1`,
      type: 'QuoteRequest',
      actor: BOB,
      object: POST,
      instrument: { id: `${BOB}/s/2`, type: 'Note', content: 'yes' }
    }).add[0];
    expect(request).toMatchObject({ kind: 'quote', dedupeKey: `post:${BOB}/s/2` });
  });

  test('Undo and Delete come back as removals', () => {
    expect(
      one({ id: `${BOB}/u/1`, type: 'Undo', actor: BOB, object: { id: `${BOB}/likes/1`, type: 'Like' } }).remove
    ).toEqual([{ actorUri: BOB, activityUri: `${BOB}/likes/1` }]);
    expect(one({ id: `${BOB}/d/1`, type: 'Delete', actor: BOB, object: `${BOB}/s/1` }).remove).toEqual([
      { actorUri: BOB, statusUri: `${BOB}/s/1` }
    ]);
  });

  test('the canonical endpoint’s stand-in activities are left to that endpoint', () => {
    expect(one({ id: `${BRIDGE}intent-1#event`, type: 'Like', actor: BOB, object: POST }).add).toEqual([]);
  });

  test('helpers', () => {
    expect(excerptOf('<p>a &amp; b</p><p>c</p>')).toBe('a & b\n\nc');
    expect(excerptOf('x'.repeat(900)).length).toBe(500);
    expect(quotedUriOf({ _misskey_quote: POST })).toBe(POST);
    expect(parseId('12')).toBe('12');
    expect(parseId('0')).toBeNull();
    expect(parseId('1 OR 1=1')).toBeNull();
    expect(parseKinds('favourite,bogus,reply')).toEqual(['favourite', 'reply']);
  });
});

const PG_URL = process.env.NOTIFICATIONS_TEST_PG_URL;
const describePg = PG_URL ? describe : describe.skip;

describePg('store (Postgres)', () => {
  let pool: PgPool | undefined;
  let store: NotificationsStoreClass;
  const draft = (over: Partial<NotificationDraft> = {}): NotificationDraft => ({
    kind: 'favourite',
    dedupeKey: `act:${Math.random()}`,
    groupKey: `favourite:${POST}:1`,
    protocol: 'activitypub',
    actorUri: BOB,
    subjectUri: POST,
    statusUri: null,
    activityUri: `${BOB}/likes/${Math.random()}`,
    createdAt: new Date().toISOString(),
    ...over
  });

  beforeAll(async () => {
    const { Pool } = require('pg');
    pool = new Pool({ connectionString: PG_URL, max: 4 }) as PgPool;
    await pool.query('DROP TABLE IF EXISTS pod_notifications, pod_notification_markers, pod_notification_intents');
    store = new NotificationsStore(pool);
    await Promise.all([store.ensureSchema(), new NotificationsStore(pool).ensureSchema()]);
  });
  afterAll(async () => pool && pool.end());
  beforeEach(async () => pool!.query('TRUNCATE pod_notifications, pod_notification_markers, pod_notification_intents'));

  test('a redelivered event writes nothing the second time', async () => {
    const d = draft({ dedupeKey: 'act:same' });
    expect(await store.insert(ALICE, [d])).toBe(1);
    expect(await store.insert(ALICE, [d])).toBe(0);
    expect(await store.insert('https://pod.example/carol', [d])).toBe(1);
  });

  test('pages newest first, filters by type, and counts unread after the marker', async () => {
    for (let i = 0; i < 5; i += 1) await store.insert(ALICE, [draft()]);
    await store.insert(ALICE, [draft({ kind: 'reply', groupKey: 'reply:x', statusUri: `${BOB}/s/1` })]);
    const { items } = await store.list(ALICE, { limit: 3 });
    expect(items).toHaveLength(3);
    expect(items[0]!.type).toBe('reply');
    expect(BigInt(items[0]!.id) > BigInt(items[1]!.id)).toBe(true);
    const next = await store.list(ALICE, { limit: 10, maxId: items[2]!.id });
    expect(next.items).toHaveLength(3);
    expect((await store.list(ALICE, { types: ['reply'] })).items).toHaveLength(1);
    expect((await store.list(ALICE, { excludeTypes: ['reply'] })).items).toHaveLength(5);
    expect(await store.unreadCount(ALICE)).toBe(6);
    await store.setMarker(ALICE, items[1]!.id);
    expect(await store.unreadCount(ALICE)).toBe(1);
    // The marker only moves forward.
    expect(await store.setMarker(ALICE, '1')).toBe(items[1]!.id);
    expect((await store.list(ALICE)).items[0]!.unread).toBe(true);
    expect((await store.list(ALICE)).items[1]!.unread).toBe(false);
  });

  test('groups a post’s likes with exact counts and distinct sample accounts', async () => {
    for (let i = 0; i < 4; i += 1) await store.insert(ALICE, [draft({ actorUri: `${BOB}${i % 3}` })]);
    await store.insert(ALICE, [draft({ kind: 'follow', groupKey: 'follow:1', subjectUri: null })]);
    const { groups, nextMaxId } = await store.grouped(ALICE, { limit: 10 });
    expect(groups.map(g => g.type)).toEqual(['follow', 'favourite']);
    expect(groups[1]).toMatchObject({ notifications_count: 4, unread_count: 4 });
    expect(groups[1]!.sample_accounts).toHaveLength(3);
    expect(nextMaxId).toBeNull();
    const firstOnly = await store.grouped(ALICE, { limit: 1 });
    expect(firstOnly.groups).toHaveLength(1);
    expect(firstOnly.nextMaxId).not.toBeNull();
  });

  test('accounts on servers this provider blocks are left out of the list, the groups and the unread count', async () => {
    const gone = [
      'https://blocked.social/u/1',
      'https://Sub.Blocked.social:443/u/2',
      'https://a.b.c.blocked.social./u/3',
      'https://shared.dev/u/4',
      'https://fine.ours.social/u/5'
    ];
    const kept = ['https://notblocked.social/u/6', 'https://someone.shared.dev/u/7', 'https://fine.blocked.social/u/8', BOB];
    for (const actorUri of [...gone, ...kept]) await store.insert(ALICE, [draft({ actorUri })]);
    await store.insert(ALICE, [draft({ actorUri: null as never })]);
    const servers = {
      rejected: ['ours.social'],
      suspended: [
        { domain: 'other.social', exact: false },
        { domain: 'blocked.social', exact: false },
        { domain: 'shared.dev', exact: true }
      ],
      allowed: ['fine.blocked.social', 'fine.ours.social']
    };
    const exclude = { actorUris: [], dids: [], servers, hosts: await store.blockedHosts(ALICE, servers) };
    // The check made here and the one made in SQL agree.
    expect(gone.map(uri => isExcluded(exclude, uri, null))).toEqual(gone.map(() => true));
    expect(kept.map(uri => isExcluded(exclude, uri, null))).toEqual(kept.map(() => false));
    expect((await store.list(ALICE, { exclude })).items.map(item => item.account.uri).sort()).toEqual([...kept, null].sort());
    expect((await store.grouped(ALICE, { limit: 10, exclude })).groups[0]).toMatchObject({ notifications_count: 5 });
    expect(await store.unreadCount(ALICE, exclude)).toBe(5);
  });

  test('muted and blocked accounts are left out of the list, the groups, their counts and the unread count', async () => {
    const MUTED = `${BOB}muted`;
    const MUTED_DID = 'did:plc:mutedmutedmuted';
    await store.insert(ALICE, [draft({ actorUri: `${BOB}1` })]);
    await store.insert(ALICE, [draft({ actorUri: MUTED })]);
    await store.insert(ALICE, [draft({ actorUri: null, actorDid: MUTED_DID, protocol: 'atproto' })]);
    await store.insert(ALICE, [
      draft({ kind: 'reply', groupKey: 'reply:m', actorUri: MUTED, statusUri: `${MUTED}/s/1` })
    ]);
    const exclude = { actorUris: [MUTED], dids: [MUTED_DID] };
    expect((await store.list(ALICE)).items).toHaveLength(4);
    expect((await store.list(ALICE, { exclude })).items.map(i => i.account.uri)).toEqual([`${BOB}1`]);
    const { groups } = await store.grouped(ALICE, { exclude });
    expect(groups).toHaveLength(1);
    expect(groups[0]).toMatchObject({ notifications_count: 1, unread_count: 1 });
    expect(groups[0]!.sample_accounts.map(a => a.uri)).toEqual([`${BOB}1`]);
    expect(await store.unreadCount(ALICE)).toBe(4);
    expect(await store.unreadCount(ALICE, exclude)).toBe(1);
    // Nothing is deleted: an unmute brings them back.
    expect((await store.list(ALICE, { exclude: { actorUris: [], dids: [] } })).items).toHaveLength(4);
  });

  test('Undo and Delete remove what they withdraw; dismiss and clear are per account', async () => {
    await store.insert(ALICE, [draft({ activityUri: `${BOB}/likes/x` })]);
    await store.insert(ALICE, [draft({ kind: 'reply', groupKey: 'reply:y', statusUri: `${BOB}/s/9` })]);
    // Another actor's Undo or Delete naming them removes nothing.
    const MALLORY = 'https://evil.example/users/mallory';
    expect(
      await store.remove(ALICE, [
        { actorUri: MALLORY, activityUri: `${BOB}/likes/x` },
        { actorUri: MALLORY, statusUri: `${BOB}/s/9` }
      ])
    ).toBe(0);
    expect(
      await store.remove(ALICE, [
        { actorUri: BOB, activityUri: `${BOB}/likes/x` },
        { actorUri: BOB, statusUri: `${BOB}/s/9` }
      ])
    ).toBe(2);
    await store.insert(ALICE, [draft()]);
    const { items } = await store.list(ALICE);
    expect(await store.dismiss('https://pod.example/carol', items[0]!.id)).toBe(false);
    expect(await store.dismiss(ALICE, items[0]!.id)).toBe(true);
    await store.insert(ALICE, [draft(), draft()]);
    expect(await store.clear(ALICE)).toBe(2);
  });

  test('a canonical intent and its rows commit together; a replay is a duplicate', async () => {
    const perAccount = [{ account: ALICE, drafts: [draft({ dedupeKey: 'intent:i1', protocol: 'atproto' })] }];
    expect(await store.recordIntent('i1', perAccount)).toEqual({ duplicate: false, recipients: 1 });
    expect(await store.recordIntent('i1', perAccount)).toEqual({ duplicate: true, recipients: 1 });
    expect((await store.list(ALICE)).items).toHaveLength(1);
  });

  test('a replay gets its receipt even when the pool has a single connection', async () => {
    const { Pool } = require('pg');
    const single = new Pool({ connectionString: PG_URL, max: 1, connectionTimeoutMillis: 2000 });
    try {
      const one = new NotificationsStore(single);
      const perAccount = [{ account: ALICE, drafts: [draft({ dedupeKey: 'intent:i2' })] }];
      await one.recordIntent('i2', perAccount);
      await expect(one.recordIntent('i2', perAccount)).resolves.toEqual({ duplicate: true, recipients: 1 });
    } finally {
      await single.end();
    }
  });

  test('a notification with an excerpt but no post address still shows its excerpt', async () => {
    await store.insert(ALICE, [draft({ kind: 'direct', groupKey: 'direct:z', statusUri: null, excerpt: 'hi' })]);
    expect((await store.list(ALICE)).items[0]!.status).toEqual({ uri: null, excerpt: 'hi' });
  });

  test('retention deletes only old rows', async () => {
    await store.insert(ALICE, [draft({ createdAt: '2020-01-01T00:00:00Z' }), draft()]);
    await pool!.query("UPDATE pod_notifications SET created_at = '2020-01-01' WHERE created_at < '2021-01-01'");
    expect(await store.prune(90)).toBe(1);
    expect((await store.list(ALICE)).items).toHaveLength(1);
  });
});

describe('canonical endpoint with the durable record', () => {
  let broker: Broker;
  // What the notifications service was asked to record: Moleculer call params, read back as they came.
  let recorded: any[];
  let inboxPosts: unknown[];

  const start = async ({ durable = true, fail = false }: { durable?: boolean; fail?: boolean } = {}) => {
    broker = new ServiceBroker({ logger: false });
    recorded = [];
    inboxPosts = [];
    const seen = new Set();
    broker.createService({
      name: 'notifications',
      actions: {
        isDurable: () => durable,
        recordIntent(ctx) {
          if (fail) throw new Error('database down');
          if (seen.has(ctx.params.intentId)) return { duplicate: true, recipients: ctx.params.perAccount.length };
          seen.add(ctx.params.intentId);
          recorded.push(ctx.params);
          return { duplicate: false, recipients: ctx.params.perAccount.length };
        }
      }
    });
    broker.createService({ name: 'api', actions: { addRoute: () => undefined } });
    broker.createService({
      name: 'activitypub.actor',
      actions: {
        get: ctx => ({ id: ctx.params.actorUri, inbox: `${ctx.params.actorUri}/inbox` })
      }
    });
    // The Pod's accounts (SemApps' actor service has no isLocal action).
    broker.createService({
      name: 'auth.account',
      actions: {
        findByWebId: ctx => (ctx.params.webId.startsWith('https://pod.example/') ? { webId: ctx.params.webId } : null)
      }
    });
    broker.createService({ name: 'activitypub.inbox', actions: { post: ctx => void inboxPosts.push(ctx.params) } });
    broker.createService({
      name: 'ldp.resource',
      actions: { get: ctx => (ctx.params.resourceUri.startsWith(`${ALICE}/`) ? { attributedTo: ALICE } : null) }
    });
    broker.createService({
      name: 'internal-identity-projection',
      actions: {
        getByDid: ctx =>
          ctx.params.atprotoDid === 'did:plc:alice'
            ? { webId: ALICE, activityPubActorId: ALICE }
            : { activityPubActorId: 'https://bridge.example/ap/did:plc:bob' }
      }
    });
    broker.createService({
      name: 'atproto.block-enforcement',
      actions: { filterRecipients: ctx => ({ allowed: ctx.params.recipients, blocked: [] }) }
    });
    broker.createService({
      ...InternalBridgeCanonicalNotificationApiService,
      settings: {
        ...InternalBridgeCanonicalNotificationApiService.settings,
        auth: { bearerToken: 't' },
        baseUrl: 'https://pod.example'
      }
    });
    await broker.start();
  };
  afterEach(async () => broker && broker.stop());

  const intent = (over = {}) => ({
    canonicalIntentId: 'i-like-1',
    kind: 'ReactionAdd',
    sourceProtocol: 'atproto',
    actor: { did: 'did:plc:bob', handle: 'bob.bsky.social' },
    object: { canonicalObjectId: 'x', atUri: 'at://did:plc:alice/app.bsky.feed.post/3k' },
    createdAt: '2026-12-20T10:00:00Z',
    ...over
  });

  test('a Bluesky like of an ATProto post is recorded for its owner, with a durable 202 receipt', async () => {
    await start();
    const meta = {};
    const res = await broker.call('internal-bridge-canonical-notification-api.ingest', intent(), { meta });
    expect(res).toEqual({
      ok: true,
      durable: true,
      canonicalIntentId: 'i-like-1',
      duplicate: false,
      delivered: false,
      queuedRecipients: 1
    });
    expect(recorded[0].perAccount[0]).toMatchObject({ account: ALICE });
    expect(recorded[0].perAccount[0].drafts[0]).toMatchObject({
      kind: 'favourite',
      protocol: 'atproto',
      actorDid: 'did:plc:bob',
      actorHandle: 'bob.bsky.social',
      subjectAtUri: 'at://did:plc:alice/app.bsky.feed.post/3k',
      dedupeKey: 'intent:i-like-1'
    });
    // Apps on Solid webhooks still get the stand-in activity.
    expect(inboxPosts).toHaveLength(1);
  });

  test('a Bluesky like keeps the like record behind it, so Bluesky apps can be given it', async () => {
    await start();
    await broker.call(
      'internal-bridge-canonical-notification-api.ingest',
      intent({
        canonicalIntentId: 'i-like-src',
        sourceEventId: 'at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/app.bsky.feed.like/3kl'
      }),
      { meta: {} }
    );
    expect(recorded[0].perAccount[0].drafts[0].activityUri).toBe(
      'at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/app.bsky.feed.like/3kl'
    );
    await broker.call(
      'internal-bridge-canonical-notification-api.ingest',
      intent({ canonicalIntentId: 'i-like-bad', sourceEventId: 'https://evil.example/x' }),
      { meta: {} }
    );
    expect(recorded[1].perAccount[0].drafts[0].activityUri).toBeNull();
  });

  test('a Bluesky direct message keeps its message address and excerpt', async () => {
    await start();
    await broker.call(
      'internal-bridge-canonical-notification-api.ingest',
      intent({
        canonicalIntentId: 'i-dm-1',
        kind: 'DirectMessage',
        object: { canonicalObjectId: 'm', atUri: 'at://did:plc:bob/chat.bsky.convo.message/1' },
        recipient: { webId: ALICE },
        text: 'hello'
      })
    );
    expect(recorded[0].perAccount[0].drafts[0]).toMatchObject({
      kind: 'direct',
      statusUri: 'at://did:plc:bob/chat.bsky.convo.message/1',
      excerpt: 'hello'
    });
  });

  test('a replay answers 409 duplicate and writes nothing', async () => {
    await start();
    await broker.call('internal-bridge-canonical-notification-api.ingest', intent());
    const res = await broker.call('internal-bridge-canonical-notification-api.ingest', intent());
    expect(res).toMatchObject({ duplicate: true, durable: true, delivered: false });
    expect(recorded).toHaveLength(1);
    expect(inboxPosts).toHaveLength(1);
  });

  test('a Bluesky reply notifies the parent’s owner as a reply; a DID mention resolves to the account', async () => {
    await start();
    await broker.call(
      'internal-bridge-canonical-notification-api.ingest',
      intent({
        canonicalIntentId: 'i-reply-1',
        kind: 'PostCreate',
        object: { canonicalObjectId: 'y', atUri: 'at://did:plc:bob/app.bsky.feed.post/9' },
        inReplyTo: { canonicalObjectId: 'z', atUri: 'at://did:plc:alice/app.bsky.feed.post/3k' },
        mentions: ['did:plc:alice'],
        content: { text: 'Age still matters' }
      })
    );
    expect(recorded[0].perAccount).toHaveLength(1);
    expect(recorded[0].perAccount[0].drafts[0]).toMatchObject({
      kind: 'reply',
      excerpt: 'Age still matters',
      statusUri: 'at://did:plc:bob/app.bsky.feed.post/9'
    });
  });

  test('an ActivityPub-origin intent records nothing (the inbox writer already did) but still gets a durable receipt', async () => {
    await start();
    const res = await broker.call(
      'internal-bridge-canonical-notification-api.ingest',
      intent({ canonicalIntentId: 'i-ap', sourceProtocol: 'activitypub', kind: 'PostCreate', mentions: [ALICE] })
    );
    expect(res).toMatchObject({ durable: true, duplicate: false, queuedRecipients: 0 });
    expect(recorded).toEqual([]);
    expect(inboxPosts).toEqual([]);
  });

  test('when the record fails, the sidecar gets an error and keeps its offset', async () => {
    await start({ fail: true });
    await expect(broker.call('internal-bridge-canonical-notification-api.ingest', intent())).rejects.toThrow(
      'database down'
    );
    expect(inboxPosts).toEqual([]);
  });

  test('without Postgres the endpoint answers as before', async () => {
    await start({ durable: false });
    const res = await broker.call<{ durable?: boolean }, ReturnType<typeof intent>>(
      'internal-bridge-canonical-notification-api.ingest',
      intent()
    );
    expect(res).toMatchObject({ ok: true, duplicate: false });
    expect(res.durable).toBeUndefined();
    expect(recorded).toEqual([]);
  });
});

/** The context the notifications service's methods are handed, as these tests fake it. */
interface FakeCtx {
  meta: Record<string, unknown>;
  params: Record<string, unknown>;
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}

/** The part of the notifications service that works out whom an account doesn't hear from. */
interface ExclusionsService {
  exclusionsCache: Map<string, unknown>;
  listMembersCache: Map<string, unknown>;
  logger: { warn: () => undefined; info: () => undefined; error: () => undefined };
  listMembers: (ctx: FakeCtx, account: string, protocol: string, uri: string) => Promise<unknown>;
  exclusionsFor: (ctx: FakeCtx, account: string, report?: { complete: boolean }) => Promise<Exclusions>;
}

describe('whom an account doesn’t hear from', () => {
  const make = () => {
    // The methods are bound just below.
    const service = {
      exclusionsCache: new Map(),
      listMembersCache: new Map(),
      logger: { warn: () => undefined, info: () => undefined, error: () => undefined }
    } as ExclusionsService;
    service.listMembers = NotificationsService.methods.listMembers.bind(service);
    service.exclusionsFor = NotificationsService.methods.exclusionsFor.bind(service);
    return service;
  };
  const LIST = 'https://pod.example/alice/lists/noisy';
  const ctxWith = (answers: Record<string, unknown>, calls: string[] = []): FakeCtx => ({
    meta: {},
    params: {},
    call: async (action: string, params: Record<string, unknown>) => {
      calls.push(action);
      const answer = answers[action];
      if (answer instanceof Error) throw answer;
      return typeof answer === 'function' ? answer(params) : answer;
    }
  });

  test('mutes, blocks and the members of muted lists, by actor URI and DID, read once per 30 s', async () => {
    const service = make();
    const calls: string[] = [];
    const ctx = ctxWith(
      {
        'user-settings-api.notificationExclusions': {
          actorUris: [`${BOB}1`],
          dids: ['did:plc:a'],
          lists: [{ protocol: 'activitypub-list', uri: LIST }]
        },
        'moderation-lists.membersOf': {
          members: [
            { subjectCanonicalId: `${BOB}2`, subjectProtocol: 'activitypub' },
            { subjectCanonicalId: 'did:plc:b', subjectProtocol: 'atproto' }
          ]
        }
      },
      calls
    );
    const first = await service.exclusionsFor(ctx, ALICE);
    expect(first.actorUris.sort()).toEqual([`${BOB}1`, `${BOB}2`]);
    expect(first.dids.sort()).toEqual(['did:plc:a', 'did:plc:b']);
    await service.exclusionsFor(ctx, ALICE);
    expect(calls).toEqual(['user-settings-api.notificationExclusions', 'moderation-lists.membersOf']);
  });

  test('when Settings can’t be read, nothing is left out and nothing is kept', async () => {
    const service = make();
    const calls: string[] = [];
    const ctx = ctxWith({ 'user-settings-api.notificationExclusions': new Error('down') }, calls);
    await expect(service.exclusionsFor(ctx, ALICE)).resolves.toEqual({ actorUris: [], dids: [] });
    await service.exclusionsFor(ctx, ALICE);
    expect(calls).toHaveLength(2);
  });

  test('a slow list doesn’t drop the members of lists that answered, and the answer isn’t kept', async () => {
    jest.useFakeTimers({ doNotFake: ['nextTick', 'setImmediate'] });
    try {
      const service = make();
      const SLOW = 'https://pod.example/alice/lists/slow';
      const calls: string[] = [];
      const ctx = ctxWith(
        {
          'user-settings-api.notificationExclusions': {
            actorUris: [],
            dids: [],
            lists: [
              { protocol: 'activitypub-list', uri: LIST },
              { protocol: 'activitypub-list', uri: SLOW }
            ]
          },
          'moderation-lists.membersOf': (params: Record<string, unknown>) =>
            params.uri === SLOW
              ? new Promise(() => undefined)
              : { members: [{ subjectCanonicalId: `${BOB}2`, subjectProtocol: 'activitypub' }] }
        },
        calls
      );
      const pending = service.exclusionsFor(ctx, ALICE);
      await jest.advanceTimersByTimeAsync(2600);
      await expect(pending).resolves.toEqual({ actorUris: [`${BOB}2`], dids: [] });
      expect(service.exclusionsCache.has(ALICE)).toBe(false);
    } finally {
      jest.useRealTimers();
    }
  });

  test('a list that can’t be read leaves out the rest', async () => {
    const service = make();
    const ctx = ctxWith({
      'user-settings-api.notificationExclusions': {
        actorUris: [`${BOB}1`],
        dids: [],
        lists: [{ protocol: 'activitypub-list', uri: LIST }]
      },
      'moderation-lists.membersOf': new Error('gone')
    });
    await expect(service.exclusionsFor(ctx, ALICE)).resolves.toEqual({ actorUris: [`${BOB}1`], dids: [] });
  });

  test('push hears every time that a list or an entry failed: a partial answer is never kept', async () => {
    const service = make();
    const failing = ctxWith({
      'user-settings-api.notificationExclusions': {
        actorUris: [`${BOB}1`],
        dids: [],
        lists: [{ protocol: 'activitypub-list', uri: LIST }]
      },
      'moderation-lists.membersOf': new Error('gone')
    });
    for (let i = 0; i < 2; i += 1) {
      const report = { complete: true };
      await service.exclusionsFor(failing, ALICE, report);
      expect(report.complete).toBe(false);
    }
    const partly = ctxWith({
      'user-settings-api.notificationExclusions': { actorUris: [], dids: [], complete: false }
    });
    for (let i = 0; i < 2; i += 1) {
      const report = { complete: true };
      await service.exclusionsFor(partly, 'https://pod.example/carol', report);
      expect(report.complete).toBe(false);
    }
    const partList = ctxWith({
      'user-settings-api.notificationExclusions': {
        actorUris: [],
        dids: [],
        lists: [{ protocol: 'activitypub-list', uri: LIST }]
      },
      'moderation-lists.membersOf': {
        members: [{ subjectCanonicalId: `${BOB}3`, subjectProtocol: 'activitypub' }],
        complete: false
      }
    });
    for (let i = 0; i < 2; i += 1) {
      const report = { complete: true };
      const value = await service.exclusionsFor(partList, 'https://pod.example/erin', report);
      expect(value.actorUris).toEqual([`${BOB}3`]);
      expect(report.complete).toBe(false);
    }
    const many = ctxWith({
      'user-settings-api.notificationExclusions': {
        actorUris: [],
        dids: [],
        lists: Array.from({ length: 51 }, (_, i) => ({ protocol: 'activitypub-list', uri: `${LIST}${i}` }))
      },
      'moderation-lists.membersOf': { members: [], complete: true }
    });
    const tooMany = { complete: true };
    await service.exclusionsFor(many, 'https://pod.example/fay', tooMany);
    expect(tooMany.complete).toBe(false);
    expect(service.exclusionsCache.has('https://pod.example/fay')).toBe(false);
    const whole = { complete: true };
    await service.exclusionsFor(
      ctxWith({ 'user-settings-api.notificationExclusions': { actorUris: [] } }),
      'https://pod.example/dan',
      whole
    );
    expect(whole.complete).toBe(true);
  });
});

describe('who may read an account’s notifications', () => {
  const service = { settings: { ...NotificationsService.settings, baseUrl: 'https://pod.example' } };
  const requireWebId = NotificationsService.methods.requireWebId.bind(service);
  const ctx = (
    meta: Record<string, unknown>,
    { registered = true, rights = ['apods:ReadInbox'] }: { registered?: boolean; rights?: string[] } = {}
  ): FakeCtx => ({
    meta,
    params: {},
    call: async (action: string) => (action === 'app-registrations.isRegistered' ? registered : rights)
  });
  const APP = 'https://memory.example/activitypods/app';

  test('the signed-in user reads their own', async () => {
    await expect(requireWebId(ctx({ webId: ALICE }))).resolves.toBe(ALICE);
  });
  test('an app reads the user behind its token when it holds apods:ReadInbox', async () => {
    await expect(requireWebId(ctx({ webId: APP, impersonatedUser: ALICE }))).resolves.toBe(ALICE);
  });
  test('an app without the right, or not registered, is refused', async () => {
    await expect(
      requireWebId(ctx({ webId: APP, impersonatedUser: ALICE }, { rights: ['apods:PostOutbox'] }))
    ).rejects.toThrow('apods:ReadInbox');
    await expect(requireWebId(ctx({ webId: APP, impersonatedUser: ALICE }, { registered: false }))).rejects.toThrow(
      'apods:ReadInbox'
    );
  });
  test('anonymous callers and other providers’ accounts are refused', async () => {
    await expect(requireWebId(ctx({ webId: 'anon' }))).rejects.toThrow('Authentication required');
    await expect(requireWebId(ctx({ webId: BOB }))).rejects.toThrow('Only accounts of this provider');
  });
});
