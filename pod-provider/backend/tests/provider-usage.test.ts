/** The Overview's Bandwidth and Storage cards: what is counted, for which Pod, and what is kept. */
process.env.SEMAPPS_AVAILABLE_LOCALES ||= 'en';
process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES ||= '';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
const fs: typeof import('node:fs') = require('node:fs');
const http: typeof import('node:http') = require('node:http');
const net: typeof import('node:net') = require('node:net');
const os: typeof import('node:os') = require('node:os');
const path: typeof import('node:path') = require('node:path');
const {
  createTrafficMeter,
  podNameInPath,
  readTraffic,
  trafficDayKey,
  trafficKey
} = require('../utils/pod-traffic.mts');
const { measureStorage, podNameOf, readStorage, saveStorageReading } = require('../utils/pod-storage.mts');
const { describeUsage } = require('../lib/provider-usage.mts');
const { findOwners } = require('../utils/cdn-owners.mts');
const { keepingForMinutes, readCdnFiles, readCdnSettings, readCdnTraffic } = require('../utils/cdn-traffic.mts');
const { readDatabaseSizes, readFederationTraffic, readStoredMedia } = require('../utils/usage-sources.mts');
const { measuresHere } = require('../services/pod-storage.service.mts');
const { UserSettingsApiService } = require('../services/dashboard/user-settings-api.service.mts');

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const NOW = Date.parse('2026-12-27T14:30:00Z');

/** The few Redis commands the cards use, in memory. */
function fakeRedis() {
  const hashes = new Map<string, Map<string, string>>();
  const strings = new Map<string, string>();
  const state = { down: false, daysFail: false };
  const hash = (key: string) => hashes.get(key) ?? hashes.set(key, new Map()).get(key)!;
  const client = {
    get: async (key: string) => strings.get(key) ?? null,
    hgetall: async (key: string) => Object.fromEntries(hashes.get(key) ?? []),
    hmget: async (key: string, ...fields: string[]) => fields.map(field => hashes.get(key)?.get(field) ?? null),
    // The one script: a day's total from its hours (utils/pod-traffic.mts).
    eval: async (_script: string, count: number, ...args: (string | number)[]) => {
      if (state.daysFail) throw new Error('Connection is closed.');
      const [day, first, ...hours] = args.slice(0, count) as string[];
      const sum = (keys: string[], field: string) =>
        keys.reduce((total, key) => total + Number(hashes.get(key)?.get(field) ?? 0), 0);
      const both = (keys: string[]) => sum(keys, ':sent') + sum(keys, ':received');
      if (both(hours) < both([day as string])) return 0;
      for (const field of [':sent', ':received']) hash(day as string).set(field, String(sum(hours, field)));
      if (!strings.has(first as string)) strings.set(first as string, String(args[count + 1]));
      return 1;
    },
    multi() {
      const steps: (() => void)[] = [];
      const multi = {
        hincrby: (key: string, field: string, by: number) =>
          step(() => hash(key).set(field, String(Number(hash(key).get(field) ?? 0) + by))),
        hset: (key: string, ...pairs: string[]) =>
          step(() => pairs.forEach((value, i) => i % 2 && hash(key).set(pairs[i - 1] as string, value))),
        set: (key: string, value: string) => step(() => strings.has(key) || strings.set(key, value)),
        del: (key: string) => step(() => hashes.delete(key)),
        expire: () => multi,
        exec: async () => {
          if (state.down) throw new Error('Connection is closed.');
          steps.forEach(run => run());
        }
      };
      const step = (run: () => void) => {
        steps.push(run);
        return multi;
      };
      return multi;
    }
  };
  return { state, hashes, connect: async () => client };
}

describe('the traffic meter', () => {
  const redis = fakeRedis();
  let now = NOW;
  const meter = createTrafficMeter({ baseUrl: 'http://pods.example', redis: redis.connect, now: () => now });
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  let server: Server;
  let closed = 0;

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      meter.track(req, res);
      res.once('close', () => (closed += 1));
      req.resume();
      req.on('end', () => {
        res.statusCode = req.url?.startsWith('/nobody') ? 404 : 200;
        res.end('x'.repeat(req.url === '/alice/photo' ? 50_000 : 100));
      });
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  });
  afterAll(() => {
    agent.destroy();
    server.close();
  });

  const send = async (url: string, { host = 'pods.example', body = '' } = {}) => {
    const expected = closed + 1;
    await new Promise<void>((resolve, reject) => {
      const { port } = server.address() as AddressInfo;
      const method = body ? 'POST' : 'GET';
      const req = http.request({ port, path: url, agent, method, headers: { host } }, res => {
        res.resume();
        res.on('end', resolve);
      });
      req.on('error', reject);
      req.end(body);
    });
    while (closed < expected) await new Promise(resolve => setImmediate(resolve));
  };
  const hourNow = () => Object.fromEntries(redis.hashes.get(trafficKey(now)) ?? []) as Record<string, string>;

  test('counts each request once on a shared connection, for its Pod and in the total', async () => {
    await send('/alice/photo');
    await send('/bob?page=1', { body: 'y'.repeat(20_000) });
    await send('/nobody');
    await send('/alice', { host: 'pod-backend.internal:3000' });
    await meter.flush();
    const hour = hourNow();
    expect(Number(hour.alice)).toBeGreaterThan(50_000);
    expect(Number(hour.alice)).toBeLessThan(51_000);
    expect(Number(hour.bob)).toBeGreaterThan(20_100);
    expect(Number(hour.bob)).toBeLessThan(21_000);
    expect(hour.nobody).toBeUndefined();
    const total = Number(hour[':sent']) + Number(hour[':received']);
    const ofNobody = total - Number(hour.alice) - Number(hour.bob);
    expect(ofNobody).toBeGreaterThan(100);
    expect(ofNobody).toBeLessThan(1_000);
    expect(Number(hour[':received'])).toBeGreaterThan(20_000);
  });

  test('tells pipelined requests on one connection apart', async () => {
    now = NOW - HOUR;
    const expected = closed + 2;
    const body = 'z'.repeat(20_000);
    const head = 'HTTP/1.1\r\nHost: pods.example\r\n';
    const socket = net.connect((server.address() as AddressInfo).port, '127.0.0.1');
    socket.resume();
    socket.write(`GET /alice ${head}\r\nPOST /bob ${head}Content-Length: ${body.length}\r\n\r\n${body}`);
    while (closed < expected) await new Promise(resolve => setImmediate(resolve));
    socket.destroy();
    await meter.flush();
    expect(Number(hourNow().alice)).toBeLessThan(1_000);
    expect(Number(hourNow().bob)).toBeGreaterThan(20_100);
    expect(Number(hourNow().bob)).toBeLessThan(21_000);
    now = NOW;
  });

  test('keeps the counts while Redis is down', async () => {
    now = NOW + HOUR;
    redis.state.down = true;
    await send('/alice/photo');
    await meter.flush();
    expect(hourNow()).toEqual({});
    redis.state.down = false;
    await meter.flush();
    expect(Number(hourNow().alice)).toBeGreaterThan(50_000);
  });

  test('stops in time when Redis never answers', async () => {
    let connects = 0;
    const never = () => {
      connects += 1;
      return new Promise<never>(() => {});
    };
    const stuck = createTrafficMeter({ baseUrl: 'http://pods.example', redis: never, stopMs: 50 });
    const listener = (req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse) =>
      stuck.track(req, res);
    server.prependListener('request', listener);
    await send('/alice');
    server.off('request', listener);
    // A stop signal can come twice.
    const started = Date.now();
    await expect(Promise.all([stuck.stop(), stuck.stop()])).resolves.toEqual([false, false]);
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(connects).toBe(1);
    await expect(meter.stop()).resolves.toBe(true);
  });

  test('reads the last 24 hours, and none before measuring began', async () => {
    const traffic = await readTraffic({ redis: redis.connect, now: () => now });
    expect(traffic.hours).toHaveLength(24);
    expect(traffic.hours.slice(0, 22).every((hour: unknown) => hour === null)).toBe(true);
    expect(traffic.hours[23].at).toBe('2026-12-27T15:00:00.000Z');
    expect(traffic.averagePerHour).toBe(traffic.total);
    // The day's total is what its three measured hours hold.
    expect(traffic.days).toHaveLength(30);
    expect(traffic.days.slice(0, 29).every((day: unknown) => day === null)).toBe(true);
    expect(traffic.days[29].at).toBe('2026-12-27T00:00:00.000Z');
    const hours = [NOW - HOUR, NOW, NOW + HOUR].map(at => redis.hashes.get(trafficKey(at)));
    const sum = (field: string) => hours.reduce((total, hour) => total + Number(hour?.get(field) ?? 0), 0);
    expect(traffic.days[29].sent).toBe(sum(':sent'));
    expect(traffic.days[29].received).toBe(sum(':received'));
    const alice = traffic.pods.get('alice');
    expect(alice[22]).toBeGreaterThan(50_000);
    expect(alice[23]).toBeGreaterThan(50_000);
    await expect(readTraffic({ redis: fakeRedis().connect })).resolves.toBeNull();
  });

  test('adds up a day again when that failed, without a new request', async () => {
    const day = trafficDayKey(NOW);
    now = NOW + HOUR;
    const before = Number(redis.hashes.get(day)?.get(':sent'));
    redis.state.daysFail = true;
    await send('/alice/photo');
    await meter.flush();
    expect(Number(redis.hashes.get(day)?.get(':sent'))).toBe(before);
    redis.state.daysFail = false;
    await meter.flush();
    expect(Number(redis.hashes.get(day)?.get(':sent'))).toBeGreaterThan(before + 50_000);
  });

  test('has no days from before their totals were kept', async () => {
    const hourly = fakeRedis();
    const client = await hourly.connect();
    await client.multi().set('apods:traffic-since', '2026-12-01T00:00:00Z').exec();
    const { days } = await readTraffic({ redis: hourly.connect, now: () => NOW });
    expect(days.every((day: unknown) => day === null)).toBe(true);
  });

  test('keeps a day after its hours are gone, and shows a measured day without requests as zero', async () => {
    const day = trafficDayKey(NOW);
    const before = redis.hashes.get(day)?.get(':sent');
    redis.hashes.delete(trafficKey(NOW));
    now = NOW + HOUR;
    await send('/alice');
    await meter.flush();
    expect(redis.hashes.get(day)?.get(':sent')).toBe(before);
    const { days } = await readTraffic({ redis: redis.connect, now: () => NOW + 2 * DAY });
    expect(days[27].sent).toBe(Number(before));
    expect(days[28]).toEqual({ at: '2026-12-28T00:00:00.000Z', sent: 0, received: 0 });
    now = NOW;
  });
});

test.each([
  ['/alice', 'alice'],
  ['/alice/inbox?page=1', 'alice'],
  ['/', null],
  ['/.well-known/webfinger', null],
  ['/%2e%2e/x', null],
  [undefined, null]
])('the Pod named by %s is %s', (url, name) => {
  expect(podNameInPath(url)).toBe(name);
});

describe('storage', () => {
  let root: string;
  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'pod-storage-'));
    const write = (file: string, content: string) => {
      fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
      fs.writeFileSync(path.join(root, file), content);
    };
    write('volume/alice/data/a.png', 'a'.repeat(1000));
    write('volume/bob/data/sub/b.png', 'b'.repeat(300));
    fs.symlinkSync(path.join(root, 'volume/alice/data/a.png'), path.join(root, 'volume/bob/data/link.png'));
    fs.symlinkSync(path.join(root, 'volume'), path.join(root, 'uploads'));
    const info = JSON.stringify({ canonicalAccountId: 'https://pods.example/alice' });
    write('repos/0a/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/pod.json', info);
    write('repos/0a/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/repo.sqlite', 's'.repeat(500));
    write('repos/0b/did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/repo.sqlite', 's'.repeat(700));
    write('repos/shard.sqlite', 'x');
  });
  afterEach(() => fs.rmSync(root, { recursive: true, force: true }));

  const measure = (repositoriesDir: string | null, deviceOf: (dir: string) => Promise<number> = async () => 1) =>
    measureStorage({
      uploadsDir: path.join(root, 'uploads'),
      repositoriesDir,
      deviceOf,
      statfs: async () => ({ bsize: 10, blocks: 10_000, bfree: 9_000, bavail: 8_500 })
    });

  test("adds a Pod's uploads and repository, without following links", async () => {
    const reading = await measure(path.join(root, 'repos'));
    const info = fs.statSync(path.join(root, 'repos/0a/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/pod.json')).size;
    expect(Object.fromEntries(reading.pods)).toEqual({ alice: 1500 + info, bob: 300 });
    expect(reading).toMatchObject({ used: 10_000, total: 95_000, repositories: true });
    // On a disk of their own, that disk counts too.
    const twoDisks = await measure(path.join(root, 'repos'), async dir => (dir.endsWith('repos') ? 2 : 1));
    expect(twoDisks).toMatchObject({ used: 20_000, total: 190_000 });
    // Held by other processes: the reading says so.
    const uploads = await measure(null);
    expect(uploads.repositories).toBe(false);
    expect(Object.fromEntries(uploads.pods)).toEqual({ alice: 1000, bob: 300 });
  });

  test('measures the disk before anything was uploaded', async () => {
    fs.rmSync(path.join(root, 'uploads'));
    const reading = await measure(path.join(root, 'repos'));
    expect([...reading.pods.keys()]).toEqual(['alice']);
    expect(reading).toMatchObject({ used: 10_000, total: 95_000 });
  });

  test('keeps one reading a day, the latest, and says which days have none', async () => {
    const { connect } = fakeRedis();
    const save = (at: number, used: number, pods: [string, number][]) =>
      saveStorageReading(
        { files: used, used, total: 1000, repositories: true, pods: new Map(pods), database: null, media: null },
        { redis: connect, now: () => at }
      );
    await expect(readStorage({ redis: connect, now: () => NOW })).resolves.toBeNull();
    await save(NOW - 2 * DAY, 100, [['alice', 40]]);
    await save(NOW - HOUR, 150, [
      ['alice', 50],
      ['gone', 20]
    ]);
    await save(NOW, 200, [['alice', 60]]);
    const storage = await readStorage({ redis: connect, now: () => NOW });
    expect(storage).toMatchObject({
      used: 200,
      total: 1000,
      repositories: true,
      measuredAt: new Date(NOW).toISOString()
    });
    expect(storage.days.slice(27).map((day: { used: number } | null) => day?.used ?? null)).toEqual([100, null, 200]);
    expect([...storage.pods]).toEqual([['alice', 60]]);
    expect((await storage.history(['alice', 'bob'])).get('alice').slice(27)).toEqual([40, null, 60]);
    // Just after midnight, yesterday's reading is still the latest.
    await expect(readStorage({ redis: connect, now: () => NOW + DAY })).resolves.toMatchObject({ used: 200 });
  });
});

test('adds up the uploads, the datasets and the media, and keeps the parts', async () => {
  const { connect, hashes } = fakeRedis();
  // A reading from before the parts were kept was about the disk alone.
  hashes.set('apods:storage:2026-12-26', new Map(Object.entries({ ':used': '70', ':total': '1000', ':at': 'x' })));
  await expect(readStorage({ redis: connect, now: () => NOW })).resolves.toMatchObject({
    bytes: 70,
    sources: { files: 70, database: null, media: null }
  });
  const reading = { files: 100, used: 400, total: 1000, repositories: true, pods: new Map([['alice', 90]]) };
  const database = new Map([
    ['alice', 20],
    ['settings', 5]
  ]);
  await saveStorageReading({ ...reading, database, media: 300 }, { redis: connect, now: () => NOW });
  const storage = await readStorage({ redis: connect, now: () => NOW });
  expect(storage).toMatchObject({ bytes: 425, used: 400, sources: { files: 100, database: 25, media: 300 } });
  expect(storage.days.slice(28).map((day: { bytes: number }) => day.bytes)).toEqual([70, 425]);
  expect(storage.pods.get('alice')).toBe(110);
  const usage = await describeUsage(new Map([['alice', 'https://pods.example/alice']]), null, storage);
  expect(usage.storage.pods[0].bytes).toBe(110);
  expect(usage.storage.other).toBe(315);
});

describe('the other servers', () => {
  const answering = (status: number, body: unknown) => {
    const calls: { url: string; authorization: string | undefined }[] = [];
    const fetchImpl = async (url: string, init: { headers: Record<string, string> }) => {
      calls.push({ url, authorization: init.headers.authorization });
      return { ok: status < 300, status, json: async () => body };
    };
    return { calls, fetchImpl };
  };
  const store = { url: 'http://store:3030/', user: 'admin', password: 'secret' };
  const media = { MEDIA_PIPELINE_INGRESS_URL: 'http://media:8090/internal/media/ingest', MEDIA_PIPELINE_TOKEN: 't' };
  const federation = { baseUrl: 'http://sidecar:8080', token: 't' };

  test('are asked with their own credentials', async () => {
    const sizes = answering(200, { sizes: { alice: 5, bad: 'x' } });
    expect([...(await readDatabaseSizes(store, sizes.fetchImpl))]).toEqual([['alice', 5]]);
    expect(sizes.calls).toEqual([
      { url: 'http://store:3030/$/sizes', authorization: `Basic ${Buffer.from('admin:secret').toString('base64')}` }
    ]);
    const stored = answering(200, { usage: { bytes: 9, objects: 1 } });
    await expect(readStoredMedia(media, stored.fetchImpl)).resolves.toBe(9);
    expect(stored.calls).toEqual([{ url: 'http://media:8090/internal/storage-usage', authorization: 'Bearer t' }]);
  });

  test('that are not set up, or too old to tell, are not counted', async () => {
    const old = answering(404, null).fetchImpl;
    await expect(readDatabaseSizes(store, old)).resolves.toBeNull();
    await expect(readStoredMedia(media, old)).resolves.toBeNull();
    await expect(readFederationTraffic({ ...federation, fetchImpl: old })).resolves.toBeNull();
    const none = answering(200, {});
    await expect(readStoredMedia({}, none.fetchImpl)).resolves.toBeNull();
    await expect(readFederationTraffic({ ...federation, token: '', fetchImpl: none.fetchImpl })).resolves.toBeNull();
    expect(none.calls).toEqual([]);
  });

  test('that fail are an error, so that they are asked again', async () => {
    const failure = async (reading: Promise<unknown>) =>
      reading.then(
        () => null,
        (error: Error) => error.message
      );
    expect(await failure(readDatabaseSizes(store, answering(500, null).fetchImpl))).toBe('/$/sizes answered 500');
    expect(await failure(readStoredMedia(media, answering(200, { usage: null }).fetchImpl))).toBe(
      'the media service has no reading yet'
    );
    const report = { traffic: { hours: [{ at: 'x', sent: -1, received: 0 }], days: [] } };
    expect(await failure(readFederationTraffic({ ...federation, fetchImpl: answering(200, report).fetchImpl }))).toBe(
      'unexpected traffic report'
    );
  });
});

test('adds the federation server to the totals and the charts, and keeps the parts apart', async () => {
  const period = (sent: number) => ({ at: new Date(NOW - 2 * HOUR).toISOString(), sent, received: 0 });
  const traffic = {
    hours: [null, null, period(10)],
    total: 10,
    averagePerHour: 10,
    days: [null, period(40)],
    pods: new Map()
  };
  const federation = { hours: [null, period(200), period(400)], days: [period(1000), period(600)] };
  const { bandwidth } = await describeUsage(new Map(), traffic, null, { federation }, NOW);
  expect(bandwidth.hours).toEqual([null, period(200), period(410)]);
  expect(bandwidth.days).toEqual([period(1000), period(640)]);
  expect(bandwidth.total).toBe(610);
  expect(bandwidth.averagePerHour).toBe(310);
  expect(bandwidth.sources).toEqual({ pods: { day: 10, month: 40 }, federation: { day: 600, month: 1600 }, cdn: null });
  const alone = await describeUsage(new Map(), traffic, null, {}, NOW);
  expect(alone.bandwidth.total).toBe(10);
  expect(alone.bandwidth.sources.federation).toBeNull();
});

test('adds what the CDN served, only for the hours and days in which the rest was counted', async () => {
  const at = (hoursAgo: number, sent: number) => ({
    at: new Date(NOW - hoursAgo * HOUR).toISOString(),
    sent,
    received: 0
  });
  const traffic = {
    hours: [null, at(1, 0), at(0, 10)],
    total: 10,
    averagePerHour: 5,
    days: [null, at(0, 40)],
    pods: new Map()
  };
  const cdn = { hours: [at(2, 9000), at(1, 100), at(0, 300)], days: [at(24, 9000), at(0, 500)] };
  const { bandwidth } = await describeUsage(new Map(), traffic, null, { cdn }, NOW);
  expect(bandwidth.hours).toEqual([null, at(1, 100), at(0, 310)]);
  expect(bandwidth.days).toEqual([null, at(0, 540)]);
  expect(bandwidth.total).toBe(410);
  expect(bandwidth.averagePerHour).toBe(405);
  expect(bandwidth.sources.cdn).toEqual({ day: 400, month: 500 });

  // An answer kept since the hour before: nothing moves into the next hour.
  const kept = { hours: [at(3, 8000), at(2, 9000), at(1, 100)], days: cdn.days };
  const later = await describeUsage(new Map(), traffic, null, { cdn: kept }, NOW);
  expect(later.bandwidth.hours).toEqual([null, at(1, 100), at(0, 10)]);
  expect(later.bandwidth.sources.cdn.day).toBe(100);
});

test("adds each Pod's own media on the CDN, and says what is no Pod's", async () => {
  const at = (hoursAgo: number, sent: number) => ({
    at: new Date(NOW - hoursAgo * HOUR).toISOString(),
    sent,
    received: 0
  });
  const traffic = {
    hours: [null, at(1, 0), at(0, 10)],
    total: 10,
    averagePerHour: 5,
    days: [null, at(0, 10)],
    pods: new Map([['alice', [0, 4, 6]]])
  };
  const accounts = new Map([
    ['alice', 'https://pod.example/alice'],
    ['bob', 'https://pod.example/bob']
  ]);
  const file = (hours: number[], pods: string[], remote = false) => ({ sha256: 'x', hours, pods, remote });
  const cdn = {
    hours: [at(2, 9000), at(1, 500), at(0, 500)],
    days: [at(24, 9000), at(0, 1000)],
    files: [
      file([9000, 100, 0], ['alice']),
      file([0, 0, 301], ['alice', 'bob']),
      // Bob posted a picture that also came in from another server: it is Bob's.
      file([0, 50, 0], ['bob'], true),
      file([0, 200, 0], [], true),
      file([0, 20, 0], ['deleted'])
    ]
  };
  const { bandwidth } = await describeUsage(accounts, traffic, null, { cdn }, NOW);
  expect(bandwidth.pods.map(({ name, bytes, history }: any) => [name, bytes, history])).toEqual([
    ['alice', 261, [null, 104, 157]],
    ['bob', 201, [null, 50, 151]]
  ]);
  expect(bandwidth.media).toEqual({ remote: 200, other: 1000 - 100 - 301 - 50 - 200 });
  expect(traffic.pods.get('alice')).toEqual([0, 4, 6]);

  // Whose they are isn't known: the totals stand, and the Pods' numbers are this server's part.
  const unknown = await describeUsage(accounts, traffic, null, { cdn: { ...cdn, files: null } }, NOW);
  expect(unknown.bandwidth.media).toBeNull();
  expect(unknown.bandwidth.total).toBe(1010);
  expect(unknown.bandwidth.pods.map(({ name, bytes }: any) => [name, bytes])).toEqual([['alice', 10]]);
});

test('asks the media service and the federation server whose files they are, 1,000 at a time', async () => {
  const id = (index: number) => index.toString(16).padStart(64, '0');
  const files = [
    { sha256: null, hours: [1] },
    ...Array.from({ length: 1001 }, (_, index) => ({ sha256: id(index), hours: [1] }))
  ];
  const servers = {
    origin: 'https://pod.example',
    media: { baseUrl: 'http://media', token: 'm' },
    federation: { baseUrl: 'http://federation', token: 'f' }
  };
  const calls: string[] = [];
  const fetchImpl = async (url: string, init: { headers: Record<string, string>; body: string }) => {
    const body = JSON.parse(init.body);
    calls.push(`${url} ${init.headers.authorization} ${body.sha256.length} ${body.origin}`);
    const answer = url.startsWith('http://media')
      ? {
          owners: {
            [id(0)]: { sources: ['https://pod.example/alice/files/1'], remote: false },
            [id(1)]: { sources: [], remote: true }
          }
        }
      : { holders: { [id(0)]: ['https://pod.example/alice', 'https://pod.example/bob'], unasked: ['https://x/y'] } };
    return { ok: true, status: 200, json: async () => answer };
  };
  const owned = await findOwners(files, servers, fetchImpl);
  expect(calls.sort()).toEqual([
    'http://federation/internal/admin/blob-holders Bearer f 1 undefined',
    'http://federation/internal/admin/blob-holders Bearer f 1000 undefined',
    'http://media/internal/media/owners Bearer m 1 https://pod.example',
    'http://media/internal/media/owners Bearer m 1000 https://pod.example'
  ]);
  expect(owned.slice(0, 4).map(({ pods, remote }: any) => [pods, remote])).toEqual([
    [[], false],
    [['alice', 'bob'], false],
    [[], true],
    [[], false]
  ]);

  // One server silent: its files would read as nobody's.
  const silent = async (url: string, init: any) =>
    url.includes('blob-holders') ? { ok: false, status: 503, json: async () => ({}) } : fetchImpl(url, init);
  const error = await findOwners(files, servers, silent).then(
    () => null,
    (problem: Error) => problem.message
  );
  expect(error).toBe('/internal/admin/blob-holders answered 503');
});

describe('the CDN', () => {
  const now = Date.parse('2026-12-28T04:30:00Z');
  const cloudflare = (answer: unknown, zones = [{ id: 'z1', name: 'example.org' }]) => {
    const calls: { url: string; body?: any; headers: Record<string, string> }[] = [];
    const fetchImpl = async (url: string, init: { headers: Record<string, string>; body?: string }) => {
      calls.push({ url, headers: init.headers, body: init.body && JSON.parse(init.body) });
      const body = url.includes('/zones?') ? { result: zones } : answer;
      return { ok: true, status: 200, json: async () => body };
    };
    return { calls, fetchImpl };
  };
  const group = (dimensions: Record<string, string>, edgeResponseBytes: number) => ({
    dimensions,
    sum: { edgeResponseBytes }
  });
  const settings = { token: 'secret', hosts: ['media.example.org'], now };
  const failure = async (promise: Promise<unknown>) =>
    promise.then(
      () => null,
      error => error.message
    );

  test('reads the bytes of the media address by hour and by day', async () => {
    const { calls, fetchImpl } = cloudflare({
      data: {
        viewer: {
          zones: [
            {
              hours: [
                group({ datetimeHour: '2026-12-28T04:00:00Z' }, 7),
                group({ datetimeHour: '2026-12-27T05:00:00Z' }, 5)
              ],
              days: [group({ date: '2026-12-28' }, 7), group({ date: '2026-11-29' }, 3)]
            }
          ]
        }
      },
      errors: null
    });
    const { hours, days } = await readCdnTraffic({ ...settings, fetchImpl });
    expect(hours).toHaveLength(24);
    expect(hours[0]).toEqual({ at: '2026-12-27T05:00:00.000Z', sent: 5, received: 0 });
    expect(hours[22].sent).toBe(0);
    expect(hours[23].sent).toBe(7);
    expect(days).toHaveLength(30);
    expect(days[0]).toEqual({ at: '2026-11-29T00:00:00.000Z', sent: 3, received: 0 });
    expect(days[29].sent).toBe(7);
    expect(calls[1]?.body.variables.zone).toBe('z1');
    expect(calls[1]?.body.variables.hours).toMatchObject({
      clientRequestHTTPHost_in: ['media.example.org'],
      datetime_geq: '2026-12-27T05:00:00.000Z'
    });
    expect(calls[1]?.headers.authorization).toBe('Bearer secret');
  });

  test('reads which files were served, every size and format of one together', async () => {
    const A = 'a'.repeat(64);
    const B = 'b'.repeat(64);
    const at = (hour: string, clientRequestPath: string, bytes: number) =>
      group({ datetimeHour: `2026-12-28T${hour}:00:00Z`, clientRequestPath }, bytes);
    const { calls, fetchImpl } = cloudflare({
      data: {
        viewer: {
          zones: [
            {
              files: [
                at('04', `/${A}/dash/media_0.m4s`, 100),
                at('04', `/${A}-thumb.webp`, 10),
                at('03', `/media/${A}.webp`, 1),
                at('04', `/${B}.mp4`, 7),
                at('04', '/robots.txt', 3),
                at('04', `/${A}f.webp`, 2)
              ]
            }
          ]
        }
      }
    });
    const files = await readCdnFiles({ ...settings, fetchImpl });
    const last = (file: { sha256: string | null; hours: number[] }) => [file.sha256, ...file.hours.slice(-2)];
    expect(files.map(last)).toEqual([
      [A, 1, 110],
      [B, 0, 7],
      [null, 0, 5]
    ]);
    expect(calls[1]?.body.variables.hours.datetime_geq).toBe('2026-12-27T05:00:00.000Z');
    expect(
      await failure(
        readCdnFiles({ ...settings, fetchImpl: cloudflare({ data: { viewer: { zones: [{}] } } }).fetchImpl })
      )
    ).toBe('unexpected answer from Cloudflare');
  });

  test('is an error when Cloudflare refuses or leaves something out, never a zero', async () => {
    const asked = (answer: unknown, zones?: { id: string; name: string }[]) =>
      failure(readCdnTraffic({ ...settings, fetchImpl: cloudflare(answer, zones).fetchImpl }));
    expect(await asked({ data: null, errors: [{ message: 'not authorized' }] })).toBe('Cloudflare: not authorized');
    expect(await asked({ data: { viewer: { zones: [] } } })).toBe('unexpected answer from Cloudflare');
    expect(await asked({}, [{ id: 'z2', name: 'notexample.org' }])).toBe(
      "the Cloudflare token can't read the domain of media.example.org"
    );
  });

  test('is left out until a token and an address are set', async () => {
    const { calls, fetchImpl } = cloudflare({});
    expect(await readCdnTraffic({ ...settings, token: '', fetchImpl })).toBeNull();
    expect(await readCdnTraffic({ ...settings, hosts: [], fetchImpl })).toBeNull();
    expect(calls).toHaveLength(0);
    expect(
      readCdnSettings({
        CLOUDFLARE_ANALYTICS_TOKEN: ' t ',
        CLOUDFLARE_ANALYTICS_HOSTS: 'https://A.example/x, b.example'
      })
    ).toEqual({ token: 't', hosts: ['a.example', 'b.example'] });
    expect(readCdnSettings({ S3_PUBLIC_BASE_URL: 'https://cdn.example/media' })).toEqual({
      token: '',
      hosts: ['cdn.example']
    });
  });

  test('is asked once in five minutes, and again a minute after a failure', async () => {
    let time = 0;
    let asked = 0;
    let fails = false;
    const current = keepingForMinutes(
      async () => {
        asked += 1;
        if (fails) throw new Error('down');
        return { hours: [], days: [] };
      },
      () => time
    );
    await current();
    time = 299_000;
    await current();
    expect(asked).toBe(1);
    time = 300_000;
    fails = true;
    expect(await failure(current())).toBe('down');
    expect(await failure(current())).toBe('down');
    expect(asked).toBe(2);
    time = 361_000;
    fails = false;
    await current();
    expect(asked).toBe(3);
  });
});

test('shows the five largest current Pods, and counts the rest as everything else', async () => {
  const names = ['a', 'b', 'c', 'd', 'e', 'f'];
  const accounts = new Map(names.map(name => [name, `https://pods.example/${name}`]));
  const sizes = new Map<string, number>([
    ...names.map((name, i): [string, number] => [name, 10 * (i + 1)]),
    ['old', 999]
  ]);
  const usage = await describeUsage(accounts, null, {
    measuredAt: 'now',
    bytes: 2000,
    used: 1500,
    total: 5000,
    days: [],
    pods: sizes,
    history: async (top: string[]) => new Map(top.map(name => [name, [1]]))
  });
  expect(usage.bandwidth).toBeNull();
  expect(usage.storage.pods.map((pod: { name: string }) => pod.name)).toEqual(['f', 'e', 'd', 'c', 'b']);
  expect(usage.storage.other).toBe(2000 - 210);
});

test('leaves out names in the traffic that are not Pods, and Pods that moved nothing', async () => {
  const hour = { at: 'x', sent: 1, received: 1 };
  const usage = await describeUsage(
    new Map([['alice', 'https://pods.example/alice']]),
    {
      hours: [null, hour],
      total: 90,
      averagePerHour: 90,
      days: [null, { ...hour, at: 'day' }],
      pods: new Map([
        ['alice', [0, 30]],
        ['login', [0, 60]]
      ])
    },
    null
  );
  expect(usage.bandwidth.pods).toEqual([
    { webId: 'https://pods.example/alice', name: 'alice', bytes: 30, history: [null, 30] }
  ]);
  expect(usage.bandwidth.days).toEqual([null, { at: 'day', sent: 1, received: 1 }]);
});

test('names a Pod by its address', () => {
  expect(podNameOf('https://pods.example/alice')).toBe('alice');
  expect(podNameOf(undefined)).toBeNull();
});

test('is measured by the process that holds the files', () => {
  expect(measuresHere('node-1', {})).toBe(true);
  expect(measuresHere('node-1', { PROVIDER_STORAGE_USAGE: 'false' })).toBe(false);
  const distributed = { SEMAPPS_MOLECULER_MODE: 'distributed' };
  expect(measuresHere('node-1', distributed)).toBe(false);
  expect(measuresHere('node-1', { ...distributed, POD_STORAGE_NODE_ID: 'node-1' })).toBe(true);
});

test('only a provider can read the usage', async () => {
  const service = { ...UserSettingsApiService.methods, providerActors: new Set(['https://pods.example/host']) };
  const ctx = { meta: { webId: 'https://pods.example/alice' }, params: {}, call: jest.fn() };
  await expect(UserSettingsApiService.actions.providerUsage.call(service, ctx)).rejects.toMatchObject({ code: 403 });
  expect(ctx.call).not.toHaveBeenCalled();
});
