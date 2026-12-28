/**
 * Account alerts (the bell): who may get them, the `status` kind, and the store.
 *
 * The store tests need Postgres: set NOTIFICATIONS_TEST_PG_URL (a throwaway database). Without it they are
 * skipped.
 */
import type { AlertsStore as AlertsStoreClass } from '../utils/alerts-store.mts';
import type { PoolLike } from '../utils/notifications-store.mts';

jest.mock('../config/config', () => ({ BASE_URL: 'https://pod.example/', PORT: 3000 }));

/** A pg Pool, as far as these tests use it. */
type PgPool = PoolLike & { end: () => Promise<void> };

const { classifyReceived } = require('../utils/notifications-classifier.mts');
const {
  allowOf,
  didDocumentUrl,
  fetchPublicJson,
  mayAlert,
  pdsOf,
  remoteAllow
} = require('../utils/alert-permission.mts');
const { TiesStore } = require('../utils/ties-store.mts');
const { AlertsStore, alertDid, alertUri, MAX_ALERTS } = require('../utils/alerts-store.mts');

const ALICE = 'https://pod.example/alice';
const BOB = 'https://remote.example/users/bob';
const DID = 'did:plc:abcdefghijklmnopqrstuvwx';

const create = (object: Record<string, unknown>, over: Record<string, unknown> = {}) => ({
  id: `${BOB}/activities/1`,
  type: 'Create',
  actor: BOB,
  object: { id: `${BOB}/statuses/1`, type: 'Note', attributedTo: BOB, content: '<p>Low tide at four</p>', ...object },
  ...over
});

describe('a new post from someone with alerts on', () => {
  const on = { posts: true, replies: false };

  test('is a status, keyed by the post, with its excerpt', () => {
    const { add } = classifyReceived(create({}), ALICE, { alerts: on });
    expect(add).toHaveLength(1);
    expect(add[0]).toMatchObject({
      kind: 'status',
      dedupeKey: `status:${BOB}/statuses/1`,
      excerpt: 'Low tide at four'
    });
  });

  test('nothing without alerts, and a reply only when replies are on', () => {
    expect(classifyReceived(create({}), ALICE).add).toHaveLength(0);
    const reply = create({ inReplyTo: 'https://elsewhere.example/statuses/9' });
    expect(classifyReceived(reply, ALICE, { alerts: on }).add).toHaveLength(0);
    expect(classifyReceived(reply, ALICE, { alerts: { posts: false, replies: true } }).add[0].kind).toBe('status');
  });

  test('a mention, a reply to the recipient or a direct message stays what it is; a post by someone else is not theirs', () => {
    const mention = create({ tag: [{ type: 'Mention', href: ALICE }] });
    expect(classifyReceived(mention, ALICE, { alerts: on }).add[0].kind).toBe('mention');
    const replyToAlice = create({ inReplyTo: `${ALICE}/data/notes/1` });
    expect(classifyReceived(replyToAlice, ALICE, { alerts: on }).add[0].kind).toBe('reply');
    const forwarded = create({ attributedTo: 'https://third.example/users/carol' });
    expect(classifyReceived(forwarded, ALICE, { alerts: on }).add).toHaveLength(0);
  });
});

describe('who may get alerts', () => {
  test('a poster allows followers by default, or only those they follow back, or nobody', () => {
    expect(allowOf(undefined)).toBe('followers');
    expect(allowOf({ allowSubscriptions: 'mutuals' })).toBe('mutuals');
    expect(allowOf({ allowSubscriptions: 'none' })).toBe('none');
    expect(allowOf({ allowSubscriptions: 'everyone' })).toBe('followers');
    expect(mayAlert({ allow: 'followers', follows: true, followedBack: null })).toBe(true);
    expect(mayAlert({ allow: 'followers', follows: false, followedBack: true })).toBe(false);
    expect(mayAlert({ allow: 'mutuals', follows: true, followedBack: true })).toBe(true);
    expect(mayAlert({ allow: 'mutuals', follows: true, followedBack: null })).toBe(false);
    expect(mayAlert({ allow: 'none', follows: true, followedBack: true })).toBe(false);
    // A choice that couldn't be read gives no alert.
    expect(mayAlert({ allow: null, follows: true, followedBack: true })).toBe(false);
  });

  test("a Bluesky poster's choice is read from their own PDS, https only", async () => {
    expect(didDocumentUrl(DID, 'https://plc.directory')).toBe(`https://plc.directory/${DID}`);
    expect(didDocumentUrl('did:web:example.com')).toBe('https://example.com/.well-known/did.json');
    expect(didDocumentUrl('did:key:z6Mk')).toBeNull();
    const pds = { id: '#atproto_pds', type: 'AtprotoPersonalDataServer', serviceEndpoint: 'https://pds.example' };
    expect(pdsOf({ service: [pds] })).toBe('https://pds.example');
    expect(pdsOf({ service: [{ ...pds, serviceEndpoint: 'http://pds.example' }] })).toBeNull();

    const doc = { id: DID, service: [pds] };
    const reads: string[] = [];
    const fetchJson = (answers: (url: string) => unknown) => async (url: string) => {
      reads.push(url);
      const answer = answers(url);
      if (answer instanceof Error) throw answer;
      return answer;
    };
    expect(
      await remoteAllow(
        DID,
        fetchJson(u => (u.includes('getRecord') ? { value: { allowSubscriptions: 'none' } } : doc))
      )
    ).toBe('none');
    expect(reads[1]).toBe(
      `https://pds.example/xrpc/com.atproto.repo.getRecord?repo=${encodeURIComponent(DID)}&collection=app.bsky.notification.declaration&rkey=self`
    );
    // No record (the PDS answers 400) is the default; a failure or a document for another DID is unknown.
    expect(
      await remoteAllow(
        DID,
        fetchJson(u => (u.includes('getRecord') ? new Error('upstream responded 400') : doc))
      )
    ).toBe('followers');
    expect(
      await remoteAllow(
        DID,
        fetchJson(u => (u.includes('getRecord') ? new Error('upstream responded 502') : doc))
      )
    ).toBeNull();
    expect(
      await remoteAllow(
        DID,
        fetchJson(() => ({ ...doc, id: 'did:plc:zzzzzzzzzzzzzzzzzzzzzzzz' }))
      )
    ).toBeNull();
  });

  test('reads only public https addresses', async () => {
    await expect(fetchPublicJson('https://127.0.0.1/xrpc/x')).rejects.toThrow();
    await expect(fetchPublicJson('http://plc.example/did')).rejects.toThrow();
  });

  test('addresses: https actors and did:plc or did:web only', () => {
    expect(alertUri(BOB)).toBe(BOB);
    expect(alertUri('http://remote.example/users/bob')).toBeNull();
    expect(alertUri('https://user:pw@remote.example/u')).toBeNull();
    expect(alertDid(DID)).toBe(DID);
    expect(alertDid('did:plc:short')).toBeNull();
    expect(alertDid('did:web:example.com')).toBe('did:web:example.com');
  });
});

const PG_URL = process.env.NOTIFICATIONS_TEST_PG_URL;
const describePg = PG_URL ? describe : describe.skip;

describePg('alerts store (Postgres)', () => {
  let pool: PgPool | undefined;
  let store: AlertsStoreClass;
  beforeAll(async () => {
    const { Pool } = require('pg');
    pool = new Pool({ connectionString: PG_URL, max: 3 }) as PgPool;
    await pool.query('DROP TABLE IF EXISTS pod_alert_subscriptions, pod_alert_settings, pod_alert_seen');
    store = new AlertsStore(pool);
    await store.ensureSchema();
  });
  afterAll(async () => {
    await pool?.end();
  });

  test('one row per person: either address finds it, and both off removes it', async () => {
    const first = await store.put(ALICE, { uri: BOB, did: null }, { posts: true, replies: false });
    expect(first).toMatchObject({ subjectUri: BOB, subjectDid: null, posts: true });
    // A second row made by the other address alone, then both are named: one row is kept, with both addresses.
    await store.put(ALICE, { uri: null, did: DID }, { posts: true, replies: false });
    const merged = await store.put(ALICE, { uri: BOB, did: DID }, { posts: true, replies: true });
    expect(merged).toMatchObject({ subjectUri: BOB, subjectDid: DID, replies: true });
    expect((await store.list(ALICE, 50)).items).toHaveLength(1);
    expect((await store.subscribersOf([], [DID])).map(r => r.account)).toEqual([ALICE]);
    expect(await store.subjects(ALICE)).toEqual([{ uri: BOB, did: DID }]);
    expect(await store.put(ALICE, { uri: null, did: DID }, { posts: false, replies: false })).toBe('removed');
    expect(await store.get(ALICE, BOB, null)).toBeNull();
  });

  test('close people: interactions on several days, not one busy one, and only one’s own', async () => {
    const ties = new TiesStore(pool as any);
    await pool!.query('DROP TABLE IF EXISTS pod_ties');
    await ties.ensureSchema();
    const [CAROL, DAVE] = ['https://pod.example/carol', 'https://pod.example/dave'];
    const daysAgo = (days: number, person: string) =>
      pool!.query('UPDATE pod_ties SET day = current_date - $1::int WHERE person = $2 AND day = current_date', [
        days,
        person
      ]);
    for (const days of [9, 4, 0]) {
      await ties.add(ALICE, BOB, 'favourite');
      await ties.add(ALICE, BOB, 'favourite');
      await ties.add(ALICE, BOB, 'follow');
      await daysAgo(days, BOB);
    }
    for (let i = 0; i < 20; i += 1) await ties.add(ALICE, CAROL, 'reply');
    for (const days of [50, 40, 31]) {
      await ties.add(ALICE, DAVE, 'direct');
      await daysAgo(days, DAVE);
    }
    expect(await ties.close(ALICE)).toEqual([BOB]);
    expect(await ties.close(BOB)).toEqual([]);
    await ties.prune();
    expect((await pool!.query('SELECT 1 FROM pod_ties WHERE person = $1', [DAVE])).rows).toEqual([]);
  });

  test('settings default to the list and to followers; seen never moves back', async () => {
    expect(await store.settings(ALICE)).toEqual({ delivery: 'notifications', allow: 'followers' });
    expect(await store.setSettings(ALICE, { delivery: 'stories' })).toEqual({
      delivery: 'stories',
      allow: 'followers'
    });
    expect(await store.setSettings(ALICE, { allow: 'mutuals' })).toEqual({ delivery: 'stories', allow: 'mutuals' });
    await store.markSeen(ALICE, BOB, '20');
    await store.markSeen(ALICE, BOB, '10');
    expect((await store.seen(ALICE, [BOB])).get(BOB)).toBe('20');
  });

  test(`an account keeps at most ${MAX_ALERTS}`, async () => {
    const values: string[] = [];
    for (let i = 0; i < MAX_ALERTS; i += 1)
      values.push(`('https://pod.example/full', 'https://remote.example/u/${i}')`);
    await pool!.query(`INSERT INTO pod_alert_subscriptions (account, subject_uri) VALUES ${values.join(',')}`);
    expect(
      await store.put('https://pod.example/full', { uri: BOB, did: null }, { posts: true, replies: false })
    ).toBeNull();
  });
});
