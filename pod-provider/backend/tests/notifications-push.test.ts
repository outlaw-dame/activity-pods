/**
 * Web Push from the Pod: the RFC 8291 encryption against the RFC's own test vector, VAPID (RFC 8292), what a
 * push says, how the sender treats push services' answers, the subscription store, and who gets pushed.
 *
 * The store tests need Postgres: set NOTIFICATIONS_TEST_PG_URL (a throwaway database). Without it they are
 * skipped; the rest always run.
 */
jest.mock('../config/config', () => ({ BASE_URL: 'https://pod.example/', PORT: 3000 }));

import type { PushStore as PushStoreType } from '../utils/push-store.mts';

const crypto: typeof import('node:crypto') = require('node:crypto');
const {
  encryptPushPayload,
  fromB64url,
  b64url,
  generateVapidKeys,
  parseAuthSecret,
  parseUaPublic,
  vapidAuthorization,
  cachedVapidAuthorization,
  VAPID_REUSE_MS,
  vapidKeysMatch,
  MAX_PLAINTEXT
} = require('../utils/web-push.mts');
const { pushFilterMatch, pushPayload, sendPush, topicOf, urgencyOf } = require('../utils/push-sender.mts');
const { PushStore, normalizeAlerts, MAX_SUBSCRIPTIONS, MAX_FAILURES } = require('../utils/push-store.mts');
const { NotificationsService } = require('../services/notifications.service.mts');

// RFC 8291 Appendix A.
const RFC = {
  plaintext: 'V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24',
  asPrivate: 'yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw',
  uaPublic: 'BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4',
  uaPrivate: 'q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94',
  salt: 'DGv6ra1nlYgDCS1FRnbzlw',
  auth: 'BTBZMqHH6r4Tts7J_aSIgg',
  header:
    'DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8',
  ciphertext: '8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ'
};

/** Decrypts as a browser would (RFC 8291 from the user agent's side), to check fresh messages. */
function decrypt(body: Buffer, uaPrivate: Buffer, uaPublic: Buffer, auth: Buffer) {
  const salt = body.subarray(0, 16);
  const idlen = body[20]!;
  const asPublic = body.subarray(21, 21 + idlen);
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(uaPrivate);
  const secret = ecdh.computeSecret(asPublic);
  const h = (k: Buffer, d: Buffer) => crypto.createHmac('sha256', k).update(d).digest();
  const ikm = h(h(auth, secret), Buffer.concat([Buffer.from('WebPush: info\0'), uaPublic, asPublic, Buffer.from([1])]));
  const prk = h(salt, ikm);
  const cek = h(prk, Buffer.from('Content-Encoding: aes128gcm\0\x01')).subarray(0, 16);
  const nonce = h(prk, Buffer.from('Content-Encoding: nonce\0\x01')).subarray(0, 12);
  const data = body.subarray(21 + idlen);
  const decipher = crypto.createDecipheriv('aes-128-gcm', cek, nonce);
  decipher.setAuthTag(data.subarray(data.length - 16));
  const padded = Buffer.concat([decipher.update(data.subarray(0, data.length - 16)), decipher.final()]);
  return padded.subarray(0, padded.lastIndexOf(2));
}

function device() {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return { ecdh, p256dh: b64url(ecdh.getPublicKey()), auth: b64url(crypto.randomBytes(16)) };
}

describe('Web Push encryption and VAPID', () => {
  test('matches the RFC 8291 test vector byte for byte', () => {
    const out = encryptPushPayload(fromB64url(RFC.plaintext), fromB64url(RFC.uaPublic), fromB64url(RFC.auth), {
      salt: fromB64url(RFC.salt),
      asPrivate: fromB64url(RFC.asPrivate)
    });
    expect(b64url(out)).toBe(b64url(Buffer.concat([fromB64url(RFC.header), fromB64url(RFC.ciphertext)])));
  });

  test('a fresh message decrypts on the device, and two messages never share a key', () => {
    const d = device();
    const text = Buffer.from('{"title":"hello"}');
    const a = encryptPushPayload(text, fromB64url(d.p256dh), fromB64url(d.auth));
    const b = encryptPushPayload(text, fromB64url(d.p256dh), fromB64url(d.auth));
    expect(decrypt(a, d.ecdh.getPrivateKey(), fromB64url(d.p256dh), fromB64url(d.auth)).toString()).toBe(
      '{"title":"hello"}'
    );
    expect(a.subarray(0, 16).equals(b.subarray(0, 16))).toBe(false);
    expect(() => encryptPushPayload(Buffer.alloc(MAX_PLAINTEXT + 1), fromB64url(d.p256dh), fromB64url(d.auth))).toThrow(
      RangeError
    );
  });

  test('VAPID: an ES256 JWT for the endpoint origin, under 24 hours, that verifies with the public key', () => {
    const keys = generateVapidKeys();
    expect(vapidKeysMatch(keys)).toBe(true);
    expect(vapidKeysMatch({ ...keys, publicKey: generateVapidKeys().publicKey })).toBe(false);
    const now = Date.UTC(2026, 11, 22, 12);
    const header = vapidAuthorization('https://web.push.apple.com/QGz/abc?x=1', keys, 'https://pod.example', now);
    const [, jwt, k] = header.match(/^vapid t=([^,]+), k=(.+)$/);
    expect(k).toBe(keys.publicKey);
    const [h, c, sig] = jwt.split('.');
    expect(JSON.parse(fromB64url(h))).toEqual({ typ: 'JWT', alg: 'ES256' });
    const claims = JSON.parse(fromB64url(c));
    expect(claims.aud).toBe('https://web.push.apple.com');
    expect(claims.sub).toBe('https://pod.example');
    expect(claims.exp - now / 1000).toBeLessThanOrEqual(24 * 3600);
    const pub = fromB64url(keys.publicKey);
    const key = crypto.createPublicKey({
      key: { kty: 'EC', crv: 'P-256', x: b64url(pub.subarray(1, 33)), y: b64url(pub.subarray(33)) },
      format: 'jwk'
    });
    expect(crypto.verify('sha256', Buffer.from(`${h}.${c}`), { key, dsaEncoding: 'ieee-p1363' }, fromB64url(sig))).toBe(
      true
    );
  });

  test('subscription keys: only a point on P-256 and a 16-octet secret are taken', () => {
    expect(parseUaPublic(RFC.uaPublic)).not.toBeNull();
    expect(parseUaPublic(b64url(Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 1)])))).toBeNull();
    expect(parseUaPublic(b64url(Buffer.alloc(33, 2)))).toBeNull();
    expect(parseUaPublic('not base64!')).toBeNull();
    expect(parseAuthSecret(RFC.auth)).not.toBeNull();
    expect(parseAuthSecret(b64url(Buffer.alloc(15)))).toBeNull();
  });
});

const ALICE = 'https://pod.example/alice';
const BOB = 'https://remote.example/users/bob';
const row = (over?: Record<string, unknown>) => ({
  id: '42',
  account: ALICE,
  kind: 'reply',
  protocol: 'activitypub',
  actorUri: BOB,
  actorDid: null,
  actorHandle: 'bob@remote.example',
  statusUri: `${BOB}/statuses/1`,
  subjectUri: `${ALICE}/data/notes/1`,
  emoji: null,
  excerpt: 'Low tide is at four',
  groupKey: 'reply:1',
  ...over
});

describe('what a push says', () => {
  const read = (buf: Buffer) => JSON.parse(buf.toString());

  test('a reply: who, what, and the text, with Mastodon names', () => {
    const p = read(pushPayload(row(), { hideText: false, unread: 3 }));
    expect(p).toMatchObject({
      notification_id: '42',
      notification_type: 'mention',
      kind: 'reply',
      title: '@bob@remote.example replied to you',
      body: 'Low tide is at four',
      unread_count: 3
    });
  });

  test('no text when a filter covers it, and never for a direct message', () => {
    expect(read(pushPayload(row(), { hideText: true, unread: null })).body).toBe('');
    expect(read(pushPayload(row({ kind: 'direct' }), { hideText: false, unread: null })).body).toBe('');
  });

  test('a reaction shows its emoji; a Bluesky handle reads as one; no handle falls back to the address', () => {
    expect(read(pushPayload(row({ kind: 'reaction', emoji: '🌊' }), { hideText: false, unread: null })).body).toBe(
      '🌊'
    );
    expect(
      read(pushPayload(row({ kind: 'favourite', actorHandle: 'mara.bsky.social' }), { hideText: false, unread: null }))
        .title
    ).toBe('@mara.bsky.social liked your post');
    expect(read(pushPayload(row({ actorHandle: null }), { hideText: false, unread: null })).title).toBe(
      '@bob@remote.example replied to you'
    );
  });

  test('stays under the size every push service takes', () => {
    const big = pushPayload(row({ excerpt: 'x'.repeat(5000), statusUri: `https://a.example/${'y'.repeat(2000)}` }), {
      hideText: false,
      unread: 1
    });
    expect(big.length).toBeLessThanOrEqual(MAX_PLAINTEXT);
  });

  test('replies wake the phone, likes wait; likes of one post replace each other while undelivered', () => {
    expect(urgencyOf('reply')).toBe('normal');
    expect(urgencyOf('favourite')).toBe('low');
    expect(topicOf(row())).toBeUndefined();
    const t = topicOf(row({ kind: 'favourite', groupKey: 'favourite:p:1' }));
    expect(t).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(topicOf(row({ kind: 'favourite', groupKey: 'favourite:p:1' }))).toBe(t);
  });

  test('keyword filters: hide drops the push, warn drops the text, matching errs toward less', () => {
    const filters = [
      { action: 'warn', terms: ['tide'] },
      { action: 'hide', terms: ['#Spoilers'] }
    ];
    expect(pushFilterMatch('Low TIDE at four', filters)).toBe('warn');
    expect(pushFilterMatch('no spoilers please', filters)).toBe('hide');
    expect(pushFilterMatch('nothing here', filters)).toBeNull();
    expect(pushFilterMatch(null, filters)).toBeNull();
  });
});

// What sendPush hands the fetch it is given.
interface PushRequestInit {
  headers: Record<string, string>;
  body: Buffer;
  [option: string]: unknown;
}
// What sendPush reports of a push that did not go through.
type PushReport = Record<string, unknown>;

describe('sending to a push service', () => {
  const keys = generateVapidKeys();
  const d = device();
  const message = (endpoint: string) => ({
    endpoint,
    p256dh: d.p256dh,
    auth: d.auth,
    payload: Buffer.from('{}'),
    urgency: 'normal',
    topic: 'abc'
  });

  test('posts an aes128gcm body with VAPID, TTL, Urgency and Topic, no redirects', async () => {
    // Set by the fake fetch, which the push below calls.
    let seen!: { url: string; init: PushRequestInit };
    const fetchImpl = jest.fn(async (url: string, init: PushRequestInit) => {
      seen = { url, init };
      return { status: 201 };
    });
    expect(await sendPush(message('https://93.184.216.34/push/1'), keys, 'https://pod.example', fetchImpl)).toBe(
      'sent'
    );
    expect(seen.init).toMatchObject({ method: 'POST', redirect: 'manual' });
    expect(seen.init.headers).toMatchObject({
      'Content-Encoding': 'aes128gcm',
      TTL: String(48 * 3600),
      Urgency: 'normal',
      Topic: 'abc'
    });
    expect(seen.init.headers.Authorization).toMatch(/^vapid t=.+, k=/);
    expect(decrypt(seen.init.body, d.ecdh.getPrivateKey(), fromB64url(d.p256dh), fromB64url(d.auth)).toString()).toBe(
      '{}'
    );
  });

  test('404 and 410 mean the device is gone; other answers and errors are failures', async () => {
    const answer = (status: number) => jest.fn(async () => ({ status }));
    expect(await sendPush(message('https://93.184.216.34/p'), keys, 'https://pod.example', answer(410))).toBe('gone');
    expect(await sendPush(message('https://93.184.216.34/p'), keys, 'https://pod.example', answer(404))).toBe('gone');
    expect(await sendPush(message('https://93.184.216.34/p'), keys, 'https://pod.example', answer(301))).toBe('failed');
    expect(await sendPush(message('https://93.184.216.34/p'), keys, 'https://pod.example', answer(503))).toBe('failed');
    const throws = jest.fn(async () => {
      throw new Error('reset');
    });
    expect(await sendPush(message('https://93.184.216.34/p'), keys, 'https://pod.example', throws)).toBe('failed');
  });

  test("a refused push is reported with the push service's status and reason, without the device's path", async () => {
    const reports: PushReport[] = [];
    const { Readable } = require('node:stream');
    const apple = jest.fn(async () => ({
      status: 403,
      body: Readable.from([JSON.stringify({ reason: 'BadJwtToken' })])
    }));
    expect(
      await sendPush(
        message('https://93.184.216.34/QGz/secret-device'),
        keys,
        'https://pod.example',
        apple,
        (r: PushReport) => reports.push(r)
      )
    ).toBe('failed');
    expect(reports).toEqual([{ outcome: 'failed', host: '93.184.216.34', status: 403, reason: 'BadJwtToken' }]);
    const gone = jest.fn(async () => ({ status: 410, body: Readable.from([]) }));
    await sendPush(message('https://93.184.216.34/p'), keys, 'https://pod.example', gone, (r: PushReport) =>
      reports.push(r)
    );
    expect(reports[1]).toMatchObject({ outcome: 'gone', status: 410 });
    const throws = jest.fn(async () => {
      throw Object.assign(new Error('request to https://93.184.216.34/QGz/secret-device failed, reason: reset'), {
        code: 'ECONNRESET',
        type: 'system'
      });
    });
    await sendPush(
      message('https://93.184.216.34/QGz/secret-device'),
      keys,
      'https://pod.example',
      throws,
      (r: PushReport) => reports.push(r)
    );
    expect(reports[2]).toEqual({ outcome: 'failed', host: '93.184.216.34', error: 'ECONNRESET system' });
    expect(JSON.stringify(reports)).not.toContain('secret-device');
    const ok = jest.fn(async () => ({ status: 201 }));
    await sendPush(message('https://93.184.216.34/p'), keys, 'https://pod.example', ok, (r: PushReport) =>
      reports.push(r)
    );
    expect(reports).toHaveLength(3);
  });

  test("a refused push's answer is read no further than 2 KB", async () => {
    const { Readable } = require('node:stream');
    let pulled = 0;
    const endless = new Readable({
      read() {
        pulled += 1;
        this.push(Buffer.alloc(1024, 'x'));
      }
    });
    const reports: PushReport[] = [];
    const huge = jest.fn(async () => ({ status: 500, body: endless }));
    expect(
      await sendPush(message('https://93.184.216.34/p'), keys, 'https://pod.example', huge, (r: PushReport) =>
        reports.push(r)
      )
    ).toBe('failed');
    expect(pulled).toBeLessThan(10);
    expect(endless.destroyed).toBe(true);
    expect(reports[0]!.reason).toHaveLength(120);
  });

  test('one VAPID header is reused for a push service for under an hour, as Apple asks', () => {
    const t0 = 1_800_000_000_000;
    const first = cachedVapidAuthorization('https://web.push.apple.com/a', keys, 'https://pod.example', t0);
    expect(cachedVapidAuthorization('https://web.push.apple.com/b', keys, 'https://pod.example', t0 + 60_000)).toBe(
      first
    );
    expect(cachedVapidAuthorization('https://fcm.googleapis.com/a', keys, 'https://pod.example', t0 + 60_000)).not.toBe(
      first
    );
    const later = cachedVapidAuthorization(
      'https://web.push.apple.com/a',
      keys,
      'https://pod.example',
      t0 + VAPID_REUSE_MS
    );
    expect(later).not.toBe(first);
    const claims = JSON.parse(Buffer.from(later.split(' ')[1].slice(2).split('.')[1], 'base64url').toString());
    expect(claims.exp - Math.floor((t0 + VAPID_REUSE_MS) / 1000)).toBe(12 * 3600);
  });

  test('never reaches a private address or plain http', async () => {
    const fetchImpl = jest.fn(async () => ({ status: 201 }));
    for (const url of ['https://127.0.0.1/p', 'https://10.0.0.5/p', 'https://[::1]/p', 'http://93.184.216.34/p']) {
      expect(await sendPush(message(url), keys, 'https://pod.example', fetchImpl)).toBe('failed');
    }
    expect(fetchImpl).not.toHaveBeenCalled();
  });
});

// A device's push subscription, as the store gives it.
interface PushSub {
  id: string;
  client: string;
  endpoint: string;
  p256dh: string;
  auth: string;
  alerts: unknown;
}
// A push the service hands its sender.
interface SentPush {
  endpoint: string;
  payload: Buffer;
}
interface PushOptions {
  exclusions?: { actorUris: string[]; dids: string[] } | 'partial';
  filters?: { action: string; terms: string[] }[] | null;
  stories?: boolean;
}

describe('who gets pushed', () => {
  function service(
    subs: PushSub[],
    { exclusions = { actorUris: [], dids: [] }, filters = [], stories = false }: PushOptions = {}
  ) {
    const sent: SentPush[] = [];
    const pushStore = {
      forAccount: jest.fn(async () => subs),
      // What the store holds when a queued push's turn comes (subs may change meanwhile).
      get: jest.fn(async (account: string, endpoint: string) => subs.find(s => s.endpoint === endpoint) ?? null),
      delivered: jest.fn(async () => undefined),
      failed: jest.fn(async () => undefined)
    };
    // The service fields the push methods use; enqueuePush is bound below.
    const self: {
      pushActive: number;
      pushQueue: (() => Promise<void>)[];
      exclusionsFor: jest.Mock;
      enqueuePush?: unknown;
      [field: string]: unknown;
    } = {
      settings: { vapidSubject: 'https://pod.example' },
      store: { unreadCount: jest.fn(async () => 2) },
      pushStore,
      vapidKeys: generateVapidKeys(),
      pushActive: 0,
      pushQueue: [],
      logger: { warn: jest.fn() },
      pushSender: jest.fn(async (m: SentPush) => {
        sent.push(m);
        return m.endpoint.endsWith('gone') ? 'gone' : 'sent';
      }),
      exclusionsFor: jest.fn(async (ctx: unknown, account: string, report: { complete?: boolean }) => {
        if (exclusions === 'partial') {
          report.complete = false;
          return { actorUris: [], dids: [] };
        }
        return exclusions;
      }),
      pushFiltersFor: jest.fn(async () => filters),
      hiddenKinds: jest.fn(async () => (stories ? ['status'] : undefined)),
      appMayRead: jest.fn(async (client: string) =>
        client === 'https://app.example/revoked' ? false : client === 'https://app.example/unknown' ? null : true
      ),
      backgroundCtx: () => ({})
    };
    self.enqueuePush = NotificationsService.methods.enqueuePush.bind(self);
    const run = async (rows: Record<string, unknown>[]) => {
      await NotificationsService.methods.pushCreated.call(self, rows);
      await new Promise(r => setImmediate(r));
      await new Promise(r => setImmediate(r));
    };
    return { self, sent, run, pushStore };
  }
  const sub = (endpoint: string, alerts: Record<string, boolean>, client = ''): PushSub => ({
    id: endpoint,
    client,
    endpoint: `https://93.184.216.34/${endpoint}`,
    p256dh: device().p256dh,
    auth: 'x',
    alerts: normalizeAlerts(alerts)
  });

  test('each device gets only the kinds it asked for', async () => {
    const { run, sent } = service([sub('phone', { reply: true }), sub('laptop', { favourite: true })]);
    await run([row(), row({ id: '43', kind: 'favourite' })]);
    expect(sent.map(m => m.endpoint.split('/').pop()).sort()).toEqual(['laptop', 'phone']);
    expect(JSON.parse(sent.find(m => m.endpoint.endsWith('phone'))!.payload.toString()).kind).toBe('reply');
  });

  test('a new post from an account with alerts is pushed, unless the account keeps those for Stories', async () => {
    const notified = service([sub('phone', { status: true })]);
    await notified.run([row({ kind: 'status', subjectUri: null })]);
    expect(JSON.parse(notified.sent[0]!.payload.toString()).notification_type).toBe('status');
    const stories = service([sub('phone', { status: true })], { stories: true });
    await stories.run([row({ kind: 'status', subjectUri: null })]);
    expect(stories.sent).toHaveLength(0);
  });

  test('nothing from muted or blocked accounts, nothing a hide filter covers, no text a warn filter covers', async () => {
    const muted = service([sub('phone', { reply: true })], { exclusions: { actorUris: [BOB], dids: [] } });
    await muted.run([row()]);
    expect(muted.sent).toHaveLength(0);
    const hidden = service([sub('phone', { reply: true })], { filters: [{ action: 'hide', terms: ['tide'] }] });
    await hidden.run([row()]);
    expect(hidden.sent).toHaveLength(0);
    const warned = service([sub('phone', { reply: true })], { filters: [{ action: 'warn', terms: ['tide'] }] });
    await warned.run([row()]);
    expect(JSON.parse(warned.sent[0]!.payload.toString()).body).toBe('');
    const unknown = service([sub('phone', { reply: true })], { filters: null });
    await unknown.run([row()]);
    expect(JSON.parse(unknown.sent[0]!.payload.toString()).body).toBe('');
  });

  test('a post kept only in part: no push with a hide filter, no text with any other filter', async () => {
    const long = row({ excerpt: `${'a'.repeat(499)}…` });
    const hidden = service([sub('phone', { reply: true })], { filters: [{ action: 'hide', terms: ['tide'] }] });
    await hidden.run([long]);
    expect(hidden.sent).toHaveLength(0);
    // `filter` is the older name for hide.
    const older = service([sub('phone', { reply: true })], { filters: [{ action: 'filter', terms: ['tide'] }] });
    await older.run([long]);
    expect(older.sent).toHaveLength(0);
    const warned = service([sub('phone', { reply: true })], { filters: [{ action: 'warn', terms: ['tide'] }] });
    await warned.run([long]);
    expect(JSON.parse(warned.sent[0]!.payload.toString()).body).toBe('');
    const none = service([sub('phone', { reply: true })], { filters: [] });
    await none.run([long]);
    expect(JSON.parse(none.sent[0]!.payload.toString()).body).not.toBe('');
  });

  test('a push waiting for a slot is dropped if the device was turned off, unsubscribed or changed meanwhile', async () => {
    const subs = [sub('kept', { reply: true }), sub('gone-off', { reply: true }), sub('removed', { reply: true })];
    const { self, sent } = service(subs);
    self.pushActive = 8; // every slot busy: the pushes queue
    await NotificationsService.methods.pushCreated.call(self, [row()]);
    expect(self.pushQueue).toHaveLength(3);
    subs[1] = { ...subs[1]!, alerts: normalizeAlerts({}) };
    subs.splice(2, 1);
    self.pushActive = 0;
    for (const job of self.pushQueue.splice(0)) await job();
    expect(sent.map(m => m.endpoint.split('/').pop())).toEqual(['kept']);
  });

  test('no push while mutes and blocks could not be read in full: a push cannot be taken back', async () => {
    const partial = service([sub('phone', { reply: true })], { exclusions: 'partial' });
    await partial.run([row()]);
    expect(partial.sent).toHaveLength(0);
  });

  test("an app's device is pushed only while the app may still read notifications; a revoked one is dropped", async () => {
    const { run, sent, pushStore } = service([
      sub('ok', { reply: true }, 'https://app.example/ok'),
      sub('revoked', { reply: true }, 'https://app.example/revoked'),
      sub('unknown', { reply: true }, 'https://app.example/unknown')
    ]);
    await run([row()]);
    expect(sent.map(m => m.endpoint.split('/').pop())).toEqual(['ok']);
    expect(pushStore.failed).toHaveBeenCalledWith('revoked', true);
    expect(pushStore.failed).not.toHaveBeenCalledWith('unknown', expect.anything());
  });

  test('a gone device is dropped, a delivered one is marked; no devices means no settings read', async () => {
    const { run, pushStore } = service([sub('gone', { reply: true }), sub('ok', { reply: true })]);
    await run([row()]);
    expect(pushStore.failed).toHaveBeenCalledWith('gone', true);
    expect(pushStore.delivered).toHaveBeenCalledWith('ok');
    const none = service([]);
    await none.run([row()]);
    expect(none.self.exclusionsFor).not.toHaveBeenCalled();
  });
});

const PG_URL = process.env.NOTIFICATIONS_TEST_PG_URL;
const describePg = PG_URL ? describe : describe.skip;

describePg('push subscription store (Postgres)', () => {
  // The parts of a pg Pool the tests use.
  let pool: { query: (sql: string) => Promise<unknown>; end: () => Promise<void> };
  let store: PushStoreType;
  beforeAll(async () => {
    const { Pool } = require('pg');
    pool = new Pool({ connectionString: PG_URL, max: 3 });
    await pool.query('DROP TABLE IF EXISTS pod_push_subscriptions, pod_push_keys');
    store = new PushStore(pool);
    await store.ensureSchema();
  });
  afterAll(async () => {
    await pool?.end();
  });
  const add = (account: string, endpoint: string, alerts: Record<string, boolean> = { reply: true }) =>
    store.upsert({
      account,
      endpoint,
      p256dh: 'k',
      auth: 'a',
      client: '',
      alerts: normalizeAlerts(alerts),
      policy: 'all'
    });

  test('keys are made once and kept', async () => {
    const first = await store.vapidKeys(generateVapidKeys);
    const second = await store.vapidKeys(generateVapidKeys);
    expect(second).toEqual(first);
    expect(vapidKeysMatch(first)).toBe(true);
  });

  test('one row per endpoint: subscribing again replaces it, also for another account', async () => {
    await add(ALICE, 'https://push.example/1');
    await add(ALICE, 'https://push.example/1', { favourite: true });
    expect((await store.forAccount(ALICE)).filter(s => s.endpoint === 'https://push.example/1')).toHaveLength(1);
    expect((await store.get(ALICE, 'https://push.example/1'))!.alerts.favourite).toBe(true);
    await add('https://pod.example/carol', 'https://push.example/1');
    expect(await store.get(ALICE, 'https://push.example/1')).toBeNull();
  });

  test(`at most ${MAX_SUBSCRIPTIONS} devices per account; policy none sends nothing`, async () => {
    for (let i = 0; i < MAX_SUBSCRIPTIONS + 3; i += 1)
      await add('https://pod.example/dan', `https://push.example/d${i}`);
    expect(await store.forAccount('https://pod.example/dan')).toHaveLength(MAX_SUBSCRIPTIONS);
    await store.update('https://pod.example/dan', `https://push.example/d${MAX_SUBSCRIPTIONS + 2}`, { policy: 'none' });
    expect(await store.forAccount('https://pod.example/dan')).toHaveLength(MAX_SUBSCRIPTIONS - 1);
  });

  test(`dropped when gone, or after ${MAX_FAILURES} failures in a row; a delivery resets the count`, async () => {
    const a = await add(ALICE, 'https://push.example/f');
    for (let i = 0; i < MAX_FAILURES - 1; i += 1) await store.failed(a.id, false);
    await store.delivered(a.id);
    for (let i = 0; i < MAX_FAILURES - 1; i += 1) await store.failed(a.id, false);
    expect(await store.get(ALICE, 'https://push.example/f')).not.toBeNull();
    await store.failed(a.id, false);
    expect(await store.get(ALICE, 'https://push.example/f')).toBeNull();
    const b = await add(ALICE, 'https://push.example/g');
    await store.failed(b.id, true);
    expect(await store.get(ALICE, 'https://push.example/g')).toBeNull();
    expect(await store.remove(ALICE, 'https://push.example/none')).toBe(false);
  });
});

// The service fields the live-word methods use.
type BrokerCall = (action: string, params: unknown) => Promise<unknown>;
interface LiveSelf {
  settings: { liveEnabled: boolean };
  logger: { warn: jest.Mock };
  broker: { call: BrokerCall };
  exclusionsFor: jest.Mock;
  backgroundCtx: () => object;
  announce: (...args: unknown[]) => Promise<void>;
  announceCreated: (rows: Record<string, unknown>[]) => Promise<void>;
}

describe('live word to open screens', () => {
  const ALICE_ = 'https://pod.example/alice';
  const make = ({
    exclusions = { actorUris: [], dids: [] },
    live = true
  }: { exclusions?: { actorUris: string[]; dids: string[] }; live?: boolean } = {}) => {
    const published: { action: string; params: unknown }[] = [];
    // A fake service: announce and announceCreated are bound just below.
    const self = {
      settings: { liveEnabled: live },
      logger: { warn: jest.fn() },
      broker: { call: jest.fn(async (action: string, params: unknown) => published.push({ action, params })) },
      exclusionsFor: jest.fn(async () => exclusions),
      backgroundCtx: () => ({})
    } as unknown as LiveSelf;
    self.announce = NotificationsService.methods.announce.bind(self);
    self.announceCreated = NotificationsService.methods.announceCreated.bind(self);
    return { self, published };
  };
  const created = (over?: Record<string, unknown>) => ({
    id: '41',
    account: ALICE_,
    kind: 'reply',
    actorUri: 'https://remote.example/bob',
    actorDid: null,
    ...over
  });

  test('one word per account per write, naming the newest id and the kinds, no text and no actor', async () => {
    const { self, published } = make();
    await self.announceCreated([created(), created({ id: '43', kind: 'favourite' }), created({ id: '42' })]);
    expect(published).toEqual([
      {
        action: 'realtime-private-emitter.publish',
        params: {
          topic: 'notifications',
          event: 'notification',
          principal: ALICE_,
          id: 'notification:43',
          payload: { type: 'notification', id: '43', kinds: ['reply', 'favourite'] }
        }
      }
    ]);
  });

  test('nothing when every row is from a muted or blocked account, and nothing when switched off', async () => {
    const muted = make({ exclusions: { actorUris: ['https://remote.example/bob'], dids: [] } });
    await muted.self.announceCreated([created()]);
    expect(muted.published).toHaveLength(0);
    const off = make({ live: false });
    await off.self.announceCreated([created()]);
    expect(off.published).toHaveLength(0);
  });

  test('a stream that is down loses only the word', async () => {
    const { self } = make();
    self.broker.call = jest.fn(async () => {
      throw new Error('redis down');
    });
    await expect(self.announceCreated([created()])).resolves.toBeUndefined();
    expect(self.logger.warn).toHaveBeenCalled();
  });
});
