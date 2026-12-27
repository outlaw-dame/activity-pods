import type { AddressInfo } from 'node:net';
import type { Context, ServiceBroker as Broker, ServiceSchema } from 'moleculer';
import type { ManifestEntry, ManifestFailure } from '../lib/backup/manifest.mts';
import type { ObjectStore, PutOptions } from '../lib/backup/object-store.mts';
import type { RunSummary } from '../lib/backup/state.mts';
import type { BackupService as BackupServiceSchema } from '../services/backup.service.mts';

const fs: typeof import('node:fs') = require('node:fs');
const http: typeof import('node:http') = require('node:http');
const os: typeof import('node:os') = require('node:os');
const path: typeof import('node:path') = require('node:path');
const BetterSqlite3 = require('better-sqlite3');
const { ServiceBroker }: typeof import('moleculer') = require('moleculer');
const { generateX25519Identity, identityToRecipient } = require('age-encryption');
const { runBackup } = require('../lib/backup/run.mts');
const { createOxigraphSource } = require('../lib/backup/oxigraph-source.mts');
const { emptyState, saveState, loadState } = require('../lib/backup/state.mts');
const { openSealed } = require('../lib/backup/seal.mts');
const { parseManifest } = require('../lib/backup/manifest.mts');
const { snapshotSqlite } = require('../lib/backup/file-sources.mts');
const { BackupService } = require('../services/backup.service.mts');

const PASSWORD = 'stub-oxigraph-password';

/** The running stub and what it serves and saw. */
interface Stub {
  server: import('node:http').Server;
  datasets: Map<string, string[]>;
  modes: Map<string, string>;
  requests: string[];
  url: string;
}
/** The backup service's `this`, as its methods declare it. */
type BackupServiceThis = ThisParameterType<typeof BackupServiceSchema.methods.startRun>;

/** A stand-in for our Oxigraph server: `$/datasets` and `GET /<dataset>/data?backup=1`, with misbehaving modes. */
function startStubOxigraph() {
  const datasets = new Map<string, string[]>();
  const modes = new Map<string, string>();
  const requests: string[] = [];
  const server = http.createServer((req, res) => {
    const url = new URL(req.url!, 'http://stub');
    requests.push(`${req.method} ${url.pathname}${url.search}`);
    if (req.headers.authorization !== `Basic ${Buffer.from(`admin:${PASSWORD}`).toString('base64')}`) {
      res.writeHead(401).end();
      return;
    }
    if (url.pathname === '/$/datasets') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({ datasets: [...datasets.keys()].map(name => ({ 'ds.name': `/${name}`, 'ds.state': true })) })
      );
      return;
    }
    const match = /^\/([^/]+)\/data$/.exec(url.pathname);
    if (!match || !datasets.has(match[1]!) || url.searchParams.get('backup') !== '1') {
      res.writeHead(404).end();
      return;
    }
    const name = match[1]!;
    const quads = datasets.get(name)!;
    const body = quads.join('');
    let mode = modes.get(name) || 'good';
    if (mode.startsWith('fail-once:')) {
      modes.set(name, 'good');
      mode = mode.slice('fail-once:'.length);
    }
    res.writeHead(200, { 'Content-Type': 'application/n-quads' });
    if (mode === 'good') res.end(`${body}# complete quads=${quads.length}\n`);
    else if (mode === 'missing') res.end(body);
    else if (mode === 'mismatch') res.end(`${body}# complete quads=${quads.length + 1}\n`);
    else if (mode === 'truncated') res.end(body.slice(0, body.length - 5));
    // Sends part of the dump and then nothing, until the client gives up.
    else if (mode === 'stall') res.write(body.slice(0, 5));
  });
  return new Promise<Stub>(resolve =>
    server.listen(0, '127.0.0.1', () =>
      resolve({ server, datasets, modes, requests, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}` })
    )
  );
}

function memoryStore() {
  const objects = new Map<string, { body: Buffer; options: PutOptions | undefined }>();
  return {
    objects,
    puts: [] as string[],
    async putFile(key: string, file: string, size: number, options?: PutOptions) {
      const body = fs.readFileSync(file);
      if (body.length !== size) throw new Error('size mismatch');
      if (objects.has(key)) throw new Error(`overwrite of ${key}`);
      objects.set(key, { body, options });
      this.puts.push(key);
    },
    async putBytes(key: string, body: Uint8Array, options?: PutOptions) {
      objects.set(key, { body: Buffer.from(body), options });
      this.puts.push(key);
    }
  };
}

async function decrypt(body: Buffer, identity: string) {
  const chunks: Uint8Array[] = [];
  const { Readable }: typeof import('node:stream') = require('node:stream');
  for await (const chunk of openSealed(Readable.from([body]), [identity])) chunks.push(chunk);
  return Buffer.concat(chunks);
}

const quad = (s: string, o: string) => `<http://pod.test/${s}> <http://a/p> "${o}" .\n`;

describe('a backup run', () => {
  let stub: Stub;
  let dir: string;
  let identity: string;
  let recipient: string;

  beforeAll(async () => {
    stub = await startStubOxigraph();
    identity = await generateX25519Identity();
    recipient = await identityToRecipient(identity);
  });
  afterAll(() => new Promise(resolve => stub.server.close(resolve)));
  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backup-run-test-'));
    stub.datasets.clear();
    stub.modes.clear();
    stub.requests.length = 0;
    stub.datasets.set('alice', [quad('alice', 'a1'), quad('alice', 'a2')]);
    stub.datasets.set('bob', [quad('bob', 'b1')]);
    stub.datasets.set('settings', [quad('settings', 's1')]);
    fs.mkdirSync(path.join(dir, 'jwt'));
    fs.writeFileSync(path.join(dir, 'jwt', 'jwtRS256.key'), 'not really a key');
  });
  afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

  const options = (store: ObjectStore | null, extra: Record<string, unknown> = {}) => ({
    runClass: 'weekly',
    prefix: 'pod-provider/test',
    recipients: [recipient],
    store,
    state: emptyState(),
    sources: {
      oxigraph: createOxigraphSource({ url: stub.url, user: 'admin', password: PASSWORD }),
      atproto: { dir: null, reason: 'no shard in this test' },
      jwtDir: path.join(dir, 'jwt'),
      uploadsDir: null
    },
    objectLockDays: { daily: 30, weekly: 84 },
    concurrency: 1,
    retries: 2,
    retryDelayMs: 0,
    tempRoot: path.join(dir, 'tmp'),
    ...extra
  });

  test('uploads every dataset sealed, then an encrypted manifest, then a plain COMPLETE marker', async () => {
    const store = memoryStore();
    const { summary, manifest } = await runBackup(options(store));
    expect(summary.status).toBe('complete');
    expect(summary.counts).toMatchObject({ oxigraph: 3, files: 1, uploaded: 4, reused: 0, failed: 0 });
    expect(summary.skipped).toEqual({ atproto: 'no shard in this test', uploads: 'no folder configured' });

    const runPrefix = `pod-provider/test/weekly/runs/${summary.runId}`;
    // The manifest and the marker are last.
    expect(store.puts.slice(-2)).toEqual([`${runPrefix}/manifest.json.age`, `${runPrefix}/COMPLETE`]);
    // Object keys are opaque: no Pod name in any key, and nothing in plain text.
    for (const key of store.puts.slice(0, -2)) {
      expect(key).toMatch(new RegExp(`^${runPrefix}/(oxigraph|jwt)/[0-9a-f]{32}\\.(nq|bin)\\.zst\\.age$`));
      expect(store.objects.get(key)!.body.subarray(0, 21).toString()).toBe('age-encryption.org/v1');
    }
    for (const [key, { body, options: put }] of store.objects) {
      expect(key).not.toMatch(/alice|bob|settings|jwtRS256/);
      expect(put!.retainUntil!.getTime() - Date.parse(summary.startedAt)).toBe(84 * 24 * 60 * 60 * 1000);
      if (!key.endsWith('/COMPLETE')) expect(body.toString('latin1')).not.toMatch(/alice|pod\.test/);
    }
    const marker = JSON.parse(store.objects.get(`${runPrefix}/COMPLETE`)!.body.toString());
    expect(marker).toMatchObject({ runId: summary.runId, counts: { oxigraph: 3, failed: 0 } });
    expect(JSON.stringify(marker)).not.toMatch(/alice|bob|jwt/);
    // The plain marker names the kinds of content the run did not cover, never why or for which Pod.
    expect(marker.skipped).toEqual(['atproto', 'uploads']);

    const decrypted = parseManifest(
      (await decrypt(store.objects.get(`${runPrefix}/manifest.json.age`)!.body, identity)).toString()
    );
    expect(decrypted).toEqual(manifest);
    expect(manifest.entries.map((e: ManifestEntry) => [e.id, e.kind, e.quads])).toEqual([
      ['oxigraph:alice', 'oxigraph', 2],
      ['oxigraph:bob', 'oxigraph', 1],
      ['oxigraph:settings', 'oxigraph', 1],
      ['jwt:jwtRS256.key', 'file', undefined]
    ]);
    // Each entry's hashes match the stored object and its content.
    for (const entry of manifest.entries as ManifestEntry[]) {
      const { body } = store.objects.get(entry.key)!;
      expect(require('node:crypto').createHash('sha256').update(body).digest('hex')).toBe(entry.sha256);
      expect(body.length).toBe(entry.bytes);
      const plain = await decrypt(body, identity);
      expect(require('node:crypto').createHash('sha256').update(plain).digest('hex')).toBe(entry.plainSha256);
    }
    const alice = manifest.entries.find((e: ManifestEntry) => e.id === 'oxigraph:alice');
    expect((await decrypt(store.objects.get(alice.key)!.body, identity)).toString()).toBe(
      `${quad('alice', 'a1')}${quad('alice', 'a2')}# complete quads=2\n`
    );
    expect(fs.readdirSync(path.join(dir, 'tmp'))).toEqual([]);
  });

  test.each(['missing', 'mismatch', 'truncated'])(
    'refuses a %s dump, keeps going, and marks the run failed (manifest but no COMPLETE)',
    async mode => {
      stub.modes.set('bob', mode);
      const store = memoryStore();
      const { summary, manifest } = await runBackup(options(store));
      expect(summary.status).toBe('failed');
      expect(summary.failures.map((f: ManifestFailure) => f.id)).toEqual(['oxigraph:bob']);
      expect(manifest.entries.map((e: ManifestEntry) => e.id)).toEqual([
        'oxigraph:alice',
        'oxigraph:settings',
        'jwt:jwtRS256.key'
      ]);
      expect(manifest.failures).toHaveLength(1);
      const runPrefix = `pod-provider/test/weekly/runs/${summary.runId}`;
      expect(store.objects.has(`${runPrefix}/manifest.json.age`)).toBe(true);
      expect(store.objects.has(`${runPrefix}/COMPLETE`)).toBe(false);
      // Three attempts for bob (retries: 2), one for each of the others.
      expect(stub.requests.filter((r: string) => r === 'GET /bob/data?backup=1')).toHaveLength(3);
    }
  );

  /** A source listing `listings` in turn (the last one again after that), dumping through the stub. */
  const listingSource = (...listings: string[][]) => {
    const source = createOxigraphSource({ url: stub.url, user: 'admin', password: PASSWORD });
    let call = 0;
    return {
      ...options(null).sources,
      oxigraph: {
        listDatasets: async () => listings[Math.min(call++, listings.length - 1)],
        openDump: (dataset: string, signal?: AbortSignal) => source.openDump(dataset, signal)
      }
    };
  };

  test('a Pod deleted between the listing and its dump is left out without failing the run', async () => {
    const sources = listingSource(['alice', 'gone', 'settings'], ['alice', 'settings']);
    const { summary, manifest } = await runBackup(options(memoryStore(), { sources }));
    expect(summary.status).toBe('complete');
    expect(manifest.entries.map((e: ManifestEntry) => e.id)).toEqual([
      'oxigraph:alice',
      'oxigraph:settings',
      'jwt:jwtRS256.key'
    ]);
    expect(stub.requests.filter((r: string) => r === 'GET /gone/data?backup=1')).toHaveLength(1);
  });

  test('a dump that answers 404 while the dataset is still listed is a failure, not a deletion', async () => {
    const sources = listingSource(['alice', 'gone', 'settings']);
    const { summary, manifest } = await runBackup(options(memoryStore(), { sources }));
    expect(summary.status).toBe('failed');
    expect(summary.failures).toEqual([{ id: 'oxigraph:gone', error: expect.stringMatching(/still listed/) }]);
    expect(manifest.entries.map((e: ManifestEntry) => e.id)).toEqual([
      'oxigraph:alice',
      'oxigraph:settings',
      'jwt:jwtRS256.key'
    ]);
  });

  test('a listing without the settings dataset fails the run before anything is uploaded', async () => {
    const store = memoryStore();
    const { summary } = await runBackup(options(store, { sources: listingSource(['alice', 'bob']) }));
    expect(summary.status).toBe('failed');
    expect(summary.error).toMatch(/listing failed: the dataset listing lacks settings/);
    expect(store.puts).toEqual([]);
  });

  test('a listing that shrank below half of the last weekly run fails the run', async () => {
    const weekly = await runBackup(options(memoryStore()));
    expect(weekly.state.weeklyDatasetCount).toBe(3);
    // Four or more datasets at the last weekly run: a listing of under half of them is refused.
    const store = memoryStore();
    const shrunk = await runBackup(options(store, { state: { ...weekly.state, weeklyDatasetCount: 8 } }));
    expect(shrunk.summary.status).toBe('failed');
    expect(shrunk.summary.error).toMatch(/3 datasets, fewer than half of the 8/);
    expect(store.puts).toEqual([]);
    // Half is still accepted, and so is any listing when the last weekly run had fewer than four.
    const half = await runBackup(options(memoryStore(), { state: { ...weekly.state, weeklyDatasetCount: 6 } }));
    expect(half.summary.status).toBe('complete');
    const small = await runBackup(options(memoryStore(), { runClass: 'daily', state: weekly.state }));
    expect(small.summary.status).toBe('complete');
  });

  test('weekly copies are reused only in the target that stored them', async () => {
    const weekly = await runBackup(options(memoryStore(), { targetFingerprint: 'target-a' }));
    expect(weekly.state.targetFingerprint).toBe('target-a');
    const same = await runBackup(
      options(memoryStore(), { runClass: 'daily', state: weekly.state, targetFingerprint: 'target-a' })
    );
    expect(same.summary.counts).toMatchObject({ uploaded: 0, reused: 4 });

    const warnings: string[] = [];
    const store = memoryStore();
    const moved = await runBackup(
      options(store, {
        runClass: 'daily',
        state: weekly.state,
        targetFingerprint: 'target-b',
        logger: { info: () => undefined, warn: (line: string) => warnings.push(line) }
      })
    );
    expect(moved.summary.status).toBe('complete');
    expect(moved.summary.counts).toMatchObject({ uploaded: 4, reused: 0 });
    expect(moved.manifest.entries.every((e: ManifestEntry) => e.reusedFrom === undefined)).toBe(true);
    expect(warnings.filter((w: string) => /target or keys changed/.test(w))).toHaveLength(1);
    // The old references are dropped, so the next daily run uploads everything too, without a second warning.
    expect(moved.state).toMatchObject({ weekly: {}, targetFingerprint: 'target-b' });
    const after = await runBackup(
      options(memoryStore(), {
        runClass: 'daily',
        state: moved.state,
        targetFingerprint: 'target-b',
        logger: { info: () => undefined, warn: (line: string) => warnings.push(line) }
      })
    );
    expect(after.summary.counts).toMatchObject({ uploaded: 4, reused: 0 });
    expect(warnings.filter((w: string) => /target or keys changed/.test(w))).toHaveLength(1);
  });

  test('an aborted run stops its dump, writes no manifest and is reported failed', async () => {
    stub.modes.set('bob', 'stall');
    const controller = new AbortController();
    setTimeout(() => controller.abort(new Error('the run passed its deadline')), 150);
    const store = memoryStore();
    const started = Date.now();
    const { summary, manifest } = await runBackup(options(store, { signal: controller.signal }));
    expect(Date.now() - started).toBeLessThan(5000);
    expect(summary).toMatchObject({
      status: 'failed',
      manifestKey: null,
      error: 'aborted: the run passed its deadline'
    });
    expect(manifest).toBeNull();
    expect(store.puts.some(key => key.endsWith('manifest.json.age') || key.endsWith('/COMPLETE'))).toBe(false);
    // bob is not retried once the run is aborted, and settings is never started.
    expect(stub.requests.filter((r: string) => r === 'GET /bob/data?backup=1')).toHaveLength(1);
    expect(stub.requests.filter((r: string) => r === 'GET /settings/data?backup=1')).toHaveLength(0);
    expect(fs.readdirSync(path.join(dir, 'tmp'))).toEqual([]);
  });

  test('retries a dataset whose dump fails once', async () => {
    stub.modes.set('alice', 'fail-once:truncated');
    const { summary } = await runBackup(options(memoryStore()));
    expect(summary.status).toBe('complete');
    expect(stub.requests.filter((r: string) => r === 'GET /alice/data?backup=1')).toHaveLength(2);
  });

  test('a daily run uploads only the Pods that changed since the weekly run', async () => {
    const weekly = await runBackup(options(memoryStore()));
    stub.datasets.get('bob')!.push(quad('bob', 'b2'));
    const store = memoryStore();
    const daily = await runBackup(options(store, { runClass: 'daily', state: weekly.state }));
    expect(daily.summary.status).toBe('complete');
    expect(daily.summary.counts).toMatchObject({ uploaded: 1, reused: 3 });
    const byId = Object.fromEntries(daily.manifest.entries.map((e: ManifestEntry) => [e.id, e]));
    expect(byId['oxigraph:bob'].reusedFrom).toBeUndefined();
    expect(byId['oxigraph:bob'].key).toMatch(new RegExp(`/daily/runs/${daily.summary.runId}/`));
    expect(byId['oxigraph:alice'].reusedFrom).toBe(weekly.summary.runId);
    expect(byId['oxigraph:alice'].key).toBe(
      weekly.manifest.entries.find((e: ManifestEntry) => e.id === 'oxigraph:alice').key
    );
    expect(store.puts).toHaveLength(3); // bob, the manifest, COMPLETE
    // The daily run does not move the weekly references; the next weekly run uploads everything again.
    expect(daily.state.weekly).toEqual(weekly.state.weekly);
    const next = await runBackup(options(memoryStore(), { state: daily.state }));
    expect(next.summary.counts).toMatchObject({ uploaded: 4, reused: 0 });
  });

  test('state saves of one file run one after the other, the last one winning', async () => {
    const file = path.join(dir, 'state', 'backup-state.json');
    const saves: Promise<void>[] = [];
    for (let i = 0; i < 20; i++) {
      saves.push(saveState(file, { ...emptyState(), weeklyDatasetCount: i }));
    }
    await Promise.all(saves);
    expect((await loadState(file)).weeklyDatasetCount).toBe(19);
    expect(fs.readdirSync(path.dirname(file))).toEqual(['backup-state.json']);
  });

  test('an unreachable store fails the run before anything is uploaded', async () => {
    const store = memoryStore();
    const sources = {
      ...options(store).sources,
      oxigraph: createOxigraphSource({ url: 'http://127.0.0.1:9', user: 'a', password: 'b' })
    };
    const { summary } = await runBackup(options(store, { sources }));
    expect(summary.status).toBe('failed');
    expect(summary.error).toMatch(/listing failed/);
    expect(store.puts).toEqual([]);
  });
});

describe('SQLite online backup', () => {
  test('copies a live WAL database, uncheckpointed writes included, into a file that opens', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backup-sqlite-test-'));
    try {
      const source = path.join(dir, 'repo.sqlite');
      const db = new BetterSqlite3(source);
      db.pragma('journal_mode = WAL');
      db.pragma('wal_autocheckpoint = 0');
      db.exec('CREATE TABLE record (uri TEXT PRIMARY KEY, cid TEXT)');
      const insert = db.prepare('INSERT INTO record VALUES (?, ?)');
      for (let i = 0; i < 500; i++) insert.run(`at://did/app.bsky.feed.post/${i}`, `cid${i}`);
      expect(fs.statSync(`${source}-wal`).size).toBeGreaterThan(0);
      const copy = path.join(dir, 'copy.sqlite');
      await snapshotSqlite(source, copy);
      db.close();
      const restored = new BetterSqlite3(copy, { readonly: true });
      expect(restored.pragma('integrity_check', { simple: true })).toBe('ok');
      expect(restored.prepare('SELECT count(*) AS n FROM record').get()).toEqual({ n: 500 });
      restored.close();
      expect((fs.statSync(copy).mode & 0o777).toString(8)).toBe('600');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

/** The service's configuration in these tests: a stub target that never leaves the process. */
function serviceConfig(dir: string, recipient: string, extra: Record<string, unknown> = {}) {
  return {
    prefix: 'pod-provider/test',
    recipients: [recipient],
    objectLockDays: { daily: null, weekly: null },
    objectExpiryDays: { daily: null, weekly: null },
    schedule: require('../lib/backup/schedule.mts').parseCron('30 3 * * *'),
    fullWeekday: 0,
    concurrency: 1,
    retries: 0,
    retryDelayMs: 0,
    runTimeoutMs: 60 * 60 * 1000,
    s3: { endpoint: 'https://s3.example.test', bucket: 'b' },
    stateFile: path.join(dir, 'state.json'),
    tempRoot: path.join(dir, 'tmp'),
    ...extra
  };
}

describe('the backup service', () => {
  test('is off without a target, says why, and refuses to run', async () => {
    const broker = new ServiceBroker({ logger: false });
    // The name comes from the BackupService mixin.
    broker.createService({
      mixins: [BackupService],
      methods: {
        readConfig() {
          return { enabled: false, reason: 'no backup target is configured (missing BACKUP_S3_ENDPOINT)' };
        }
      }
    } as unknown as ServiceSchema);
    await broker.start();
    try {
      await expect(broker.call('backup.status')).resolves.toEqual({
        enabled: false,
        reason: 'no backup target is configured (missing BACKUP_S3_ENDPOINT)'
      });
      await expect(broker.call('backup.run', {})).rejects.toMatchObject({ code: 409, type: 'BACKUP_OFF' });
      await expect(broker.call('backup.deleteDataset', { dataset: 'alice' })).resolves.toEqual({ forgotten: false });
    } finally {
      await broker.stop();
    }
  });

  test('runs on demand, saves its state and emits backup.failed after a failed run', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backup-service-test-'));
    const stub = await startStubOxigraph();
    stub.datasets.set('alice', [quad('alice', 'a1')]);
    const identity = await generateX25519Identity();
    const recipient = await identityToRecipient(identity);
    stub.datasets.set('settings', [quad('settings', 's1')]);
    const store = memoryStore();
    const config = serviceConfig(dir, recipient);
    const failed: unknown[] = [];
    const broker = new ServiceBroker({ logger: false });
    broker.createService({
      mixins: [BackupService],
      methods: {
        readConfig: () => ({ enabled: true, config }),
        createObjectStore: () => store,
        createSources: () => ({
          oxigraph: createOxigraphSource({ url: stub.url, user: 'admin', password: PASSWORD }),
          atproto: { dir: null, reason: 'none' },
          jwtDir: null,
          uploadsDir: null
        })
      }
    } as unknown as ServiceSchema);
    broker.createService({
      name: 'watcher',
      events: {
        'backup.failed': (ctx: Context) => {
          failed.push(ctx.params);
        }
      }
    });
    await broker.start();
    try {
      const summary: RunSummary = await broker.call('backup.run', { full: true });
      expect(summary).toMatchObject({ status: 'complete', runClass: 'weekly', counts: { oxigraph: 2 } });
      const saved = JSON.parse(fs.readFileSync(config.stateFile, 'utf8'));
      expect(Object.keys(saved.weekly)).toEqual(['oxigraph:alice', 'oxigraph:settings']);
      expect(saved.weeklyDatasetCount).toBe(2);
      expect(saved.targetFingerprint).toMatch(/^[0-9a-f]{64}$/);
      expect(saved.lastSuccess.runId).toBe(summary.runId);
      const status: { schedule: { next: Date | null } } = await broker.call('backup.status');
      expect(status).toMatchObject({ enabled: true, running: false, lastRun: { runId: summary.runId } });
      expect(status.schedule.next).toBeInstanceOf(Date);

      stub.modes.set('alice', 'missing');
      const second: RunSummary = await broker.call('backup.run', {});
      expect(second).toMatchObject({ status: 'failed', runClass: 'daily' });
      await new Promise(resolve => setImmediate(resolve));
      expect(failed).toEqual([{ runId: second.runId, runClass: 'daily', failed: 1, error: null }]);

      await expect(broker.call('backup.deleteDataset', { dataset: 'alice' })).resolves.toEqual({ forgotten: true });
      const afterDelete = JSON.parse(fs.readFileSync(config.stateFile, 'utf8'));
      expect(Object.keys(afterDelete.weekly)).toEqual(['oxigraph:settings']);
      // The deleted Pod is not expected in the next listing.
      expect(afterDelete.weeklyDatasetCount).toBe(1);
    } finally {
      await broker.stop();
      await new Promise(resolve => stub.server.close(resolve));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  describe('runs that stall, throw or overlap', () => {
    let dir: string;
    let stub: Stub;
    let recipient: string;
    let broker: Broker | null;
    let failed: unknown[];
    let service: BackupServiceThis;

    async function start(extra = {}, methods = {}) {
      failed = [];
      broker = new ServiceBroker({ logger: false });
      const config = serviceConfig(dir, recipient, extra);
      broker.createService({
        mixins: [BackupService],
        methods: {
          readConfig: () => ({ enabled: true, config }),
          createObjectStore: () => memoryStore(),
          createSources: () => ({
            oxigraph: createOxigraphSource({ url: stub.url, user: 'admin', password: PASSWORD }),
            atproto: { dir: null, reason: 'none' },
            jwtDir: null,
            uploadsDir: null
          }),
          ...methods
        }
      } as unknown as ServiceSchema);
      broker.createService({
        name: 'watcher',
        events: {
          'backup.failed': (ctx: Context) => {
            failed.push(ctx.params);
          }
        }
      });
      await broker.start();
      service = broker.getLocalService('backup') as unknown as BackupServiceThis;
      return config;
    }
    const settle = () => new Promise(resolve => setTimeout(resolve, 20));

    beforeEach(async () => {
      dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backup-service-test-'));
      stub = await startStubOxigraph();
      stub.datasets.set('alice', [quad('alice', 'a1')]);
      stub.datasets.set('settings', [quad('settings', 's1')]);
      recipient = await identityToRecipient(await generateX25519Identity());
    });
    afterEach(async () => {
      await broker?.stop();
      broker = null;
      stub.server.closeAllConnections();
      await new Promise(resolve => stub.server.close(resolve));
      fs.rmSync(dir, { recursive: true, force: true });
    });

    test('removes temporary folders left by an interrupted run when it starts', async () => {
      const tempRoot = path.join(dir, 'tmp');
      fs.mkdirSync(path.join(tempRoot, 'activitypods-backup-old'), { recursive: true });
      fs.writeFileSync(path.join(tempRoot, 'activitypods-backup-old', 'x.age'), 'sealed');
      fs.mkdirSync(path.join(tempRoot, 'something-else'));
      await start();
      expect(fs.readdirSync(tempRoot)).toEqual(['something-else']);
    });

    test('a run past its deadline is aborted and reported failed', async () => {
      stub.modes.set('alice', 'stall');
      await start({ runTimeoutMs: 100 });
      const summary: RunSummary = await broker!.call('backup.run', {});
      expect(summary).toMatchObject({
        status: 'failed',
        error: expect.stringMatching(/^aborted: the run passed its deadline/)
      });
      await settle();
      expect(failed).toEqual([
        { runId: summary.runId, runClass: 'daily', failed: 1, error: expect.stringMatching(/deadline/) }
      ]);
    });

    test('a run that throws emits backup.failed', async () => {
      await start(
        {},
        {
          createSources() {
            throw new Error('no sources here');
          }
        }
      );
      await expect(broker!.call('backup.run', { full: true })).rejects.toThrow('no sources here');
      await settle();
      expect(failed).toEqual([{ runId: null, runClass: 'weekly', failed: null, error: 'no sources here' }]);
      expect(service.running).toBeNull();
    });

    test('a scheduled run is skipped, and reported, while the previous one is still going', async () => {
      stub.modes.set('alice', 'stall');
      await start();
      const first = service.startRun(false);
      await service.runScheduled(false);
      await settle();
      expect(failed).toEqual([
        { runId: null, runClass: 'daily', failed: 0, error: 'skipped: the previous run was still going' }
      ]);
      service.runAbort!.abort(new Error('test over'));
      await expect(first).resolves.toMatchObject({ summary: { status: 'failed' } });
    });

    test('stopping the service aborts the run in progress and arms no timer', async () => {
      stub.modes.set('alice', 'stall');
      await start();
      const run = service.startRun(false);
      while (!stub.requests.some((r: string) => r === 'GET /alice/data?backup=1')) await settle();
      const started = Date.now();
      await broker!.stop();
      broker = null;
      expect(Date.now() - started).toBeLessThan(5000);
      await expect(run).resolves.toMatchObject({
        summary: { status: 'failed', error: 'aborted: the service is stopping' }
      });
      expect(service.timer).toBeNull();
      expect(fs.readdirSync(path.join(dir, 'tmp'))).toEqual([]);
    });
  });
});
