import type { IncomingHttpHeaders, Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { S3TargetConfig } from '../lib/backup/config.mts';
import type { ObjectReader, ObjectStore, ObjectVersion } from '../lib/backup/object-store.mts';
import type { DatasetSource } from '../lib/backup/run.mts';

const crypto: typeof import('node:crypto') = require('node:crypto');
const fs: typeof import('node:fs') = require('node:fs');
const http: typeof import('node:http') = require('node:http');
const os: typeof import('node:os') = require('node:os');
const path: typeof import('node:path') = require('node:path');
const BetterSqlite3 = require('better-sqlite3');
const { generateX25519Identity, identityToRecipient }: typeof import('age-encryption') = require('age-encryption');
const {
  createS3ObjectStore,
  createS3ObjectReader
}: typeof import('../lib/backup/s3-object-store.mts') = require('../lib/backup/s3-object-store.mts');
const { runBackup }: typeof import('../lib/backup/run.mts') = require('../lib/backup/run.mts');
const { emptyState }: typeof import('../lib/backup/state.mts') = require('../lib/backup/state.mts');
const {
  createOxigraphSource
}: typeof import('../lib/backup/oxigraph-source.mts') = require('../lib/backup/oxigraph-source.mts');
const {
  restore,
  directoryReader,
  loadManifest,
  loadManifestFrom,
  readIdentityFile,
  versionCheckedReader,
  oldestVersion
}: typeof import('../scripts/backup-restore.mts') = require('../scripts/backup-restore.mts');

/** A request the stub S3 server received. */
interface StubRequest {
  method: string | undefined;
  path: string;
  query: string;
  headers: IncomingHttpHeaders;
  bytes: number;
}

/** A stored version of a key in the stub S3 server. */
interface StubVersion {
  versionId: string;
  body: Buffer;
  lastModified: string;
}

interface StubS3 {
  server: Server;
  requests: StubRequest[];
  versions: Map<string, StubVersion[]>;
  deleteMarkers: Map<string, number>;
  flags: { noVersionsApi: boolean };
  endpoint: string;
}

const xmlEscape = (text: string) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

/**
 * Records the S3 requests the SDK sends and answers like S3 (single PUT and multipart). For reads, `versions` maps a
 * key to its versions, newest first ({ versionId, body, lastModified }), and `deleteMarkers` a key to a count;
 * `noVersionsApi` answers ListObjectVersions with 501 NotImplemented.
 */
function startStubS3(): Promise<StubS3> {
  const requests: StubRequest[] = [];
  const versions = new Map<string, StubVersion[]>();
  const deleteMarkers = new Map<string, number>();
  const flags = { noVersionsApi: false };
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      // A request that reached an http.Server always has its url.
      const url = new URL(req.url!, 'http://stub');
      requests.push({
        method: req.method,
        path: url.pathname,
        query: url.search,
        headers: req.headers,
        bytes: Buffer.concat(chunks).length
      });
      if (req.method === 'POST' && url.searchParams.has('uploads')) {
        res.writeHead(200, { 'Content-Type': 'application/xml' });
        res.end(
          '<?xml version="1.0"?><InitiateMultipartUploadResult><Bucket>backups</Bucket><Key>k</Key><UploadId>up1</UploadId></InitiateMultipartUploadResult>'
        );
      } else if (req.method === 'POST' && url.searchParams.has('uploadId')) {
        res.writeHead(200, { 'Content-Type': 'application/xml' });
        res.end(
          '<?xml version="1.0"?><CompleteMultipartUploadResult><Bucket>backups</Bucket><Key>k</Key><ETag>"done"</ETag></CompleteMultipartUploadResult>'
        );
      } else if (req.method === 'PUT') {
        res.writeHead(200, { ETag: `"${crypto.randomBytes(4).toString('hex')}"` });
        res.end();
      } else if (req.method === 'GET' && url.searchParams.has('versions')) {
        if (flags.noVersionsApi) {
          res.writeHead(501, { 'Content-Type': 'application/xml' });
          res.end('<?xml version="1.0"?><Error><Code>NotImplemented</Code><Message>no</Message></Error>');
          return;
        }
        const prefix = url.searchParams.get('prefix') || '';
        const keys = [...new Set([...versions.keys(), ...deleteMarkers.keys()])]
          .filter(k => k.startsWith(prefix))
          .sort();
        const body = keys
          .map(key => {
            const markers = Array.from(
              { length: deleteMarkers.get(key) || 0 },
              (_, i) =>
                `<DeleteMarker><Key>${xmlEscape(key)}</Key><VersionId>dm${i}</VersionId><IsLatest>${i === 0}</IsLatest>` +
                '<LastModified>2027-01-01T00:00:00.000Z</LastModified></DeleteMarker>'
            );
            const listed = (versions.get(key) || []).map(
              (v, i) =>
                `<Version><Key>${xmlEscape(key)}</Key><VersionId>${v.versionId}</VersionId>` +
                `<IsLatest>${i === 0 && markers.length === 0}</IsLatest>` +
                `<LastModified>${v.lastModified}</LastModified><ETag>"e"</ETag><Size>${v.body.length}</Size>` +
                '<StorageClass>STANDARD</StorageClass></Version>'
            );
            return [...listed, ...markers].join('');
          })
          .join('');
        res.writeHead(200, { 'Content-Type': 'application/xml' });
        res.end(
          '<?xml version="1.0" encoding="UTF-8"?><ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">' +
            `<Name>backups</Name><Prefix>${xmlEscape(prefix)}</Prefix><MaxKeys>1000</MaxKeys>` +
            `<IsTruncated>false</IsTruncated>${body}</ListVersionsResult>`
        );
      } else if (req.method === 'GET') {
        const key = decodeURIComponent(url.pathname.replace(/^\/backups\//, ''));
        const stored = versions.get(key) || [];
        const wanted = url.searchParams.get('versionId');
        const version = wanted ? stored.find(v => v.versionId === wanted) : stored[0];
        if (!version) {
          res.writeHead(404, { 'Content-Type': 'application/xml' });
          res.end('<?xml version="1.0"?><Error><Code>NoSuchKey</Code><Message>no</Message></Error>');
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': version.body.length });
        res.end(version.body);
      } else {
        res.writeHead(400).end();
      }
    });
  });
  return new Promise(resolve =>
    server.listen(0, '127.0.0.1', () =>
      resolve({
        server,
        requests,
        versions,
        deleteMarkers,
        flags,
        endpoint: `http://127.0.0.1:${(server.address() as AddressInfo).port}`
      })
    )
  );
}

describe('the S3 object store', () => {
  test('sends each object with a COMPLIANCE Object Lock, in multipart above the part size', async () => {
    const stub = await startStubS3();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backup-s3-test-'));
    try {
      // Without checksums and conditionalPut: the SDK's default checksums, and no If-None-Match.
      const store = createS3ObjectStore({
        endpoint: stub.endpoint,
        region: 'us-east-1',
        bucket: 'backups',
        accessKeyId: 'test-key-id',
        secretAccessKey: 'test-secret',
        forcePathStyle: true
      } as S3TargetConfig);
      const retainUntil = new Date('2027-01-24T03:30:00Z');
      await store.putBytes('pod-provider/test/weekly/runs/r1/COMPLETE', Buffer.from('{}'), {
        retainUntil,
        contentType: 'application/json'
      });
      const single = stub.requests[0]!;
      expect(single).toMatchObject({ method: 'PUT', path: '/backups/pod-provider/test/weekly/runs/r1/COMPLETE' });
      expect(single.headers['x-amz-object-lock-mode']).toBe('COMPLIANCE');
      expect(single.headers['x-amz-object-lock-retain-until-date']).toBe('2027-01-24T03:30:00Z');
      expect(single.headers['content-type']).toBe('application/json');
      await store.putBytes('pod-provider/test/daily/runs/r2/COMPLETE', Buffer.from('{}'), {
        expiresAt: new Date('2027-01-24T03:30:00Z')
      });
      const expiring = stub.requests[stub.requests.length - 1]!;
      expect(expiring.headers['x-amz-meta-object-expires']).toBe('2027-01-24T03:30:00.000Z');
      expect(expiring.headers['x-amz-object-lock-mode']).toBeUndefined();
      expect(single.headers.authorization).toMatch(/^AWS4-HMAC-SHA256 Credential=test-key-id\//);

      const big = path.join(dir, 'big.age');
      fs.writeFileSync(big, crypto.randomBytes(17 * 1024 * 1024));
      stub.requests.length = 0;
      await store.putFile('pod-provider/test/weekly/runs/r1/oxigraph/x.nq.zst.age', big, fs.statSync(big).size, {
        retainUntil
      });
      const create = stub.requests.find(r => r.method === 'POST' && r.query.includes('uploads'))!;
      expect(create.headers['x-amz-object-lock-mode']).toBe('COMPLIANCE');
      expect(stub.requests.filter(r => r.method === 'PUT' && r.query.includes('partNumber'))).toHaveLength(2);
      expect(stub.requests.filter(r => r.method === 'POST' && r.query.includes('uploadId'))).toHaveLength(1);

      stub.requests.length = 0;
      await store.putBytes('no-lock', Buffer.from('x'));
      expect(stub.requests[0]!.headers['x-amz-object-lock-mode']).toBeUndefined();
      await expect(store.putFile('k', big, 5)).rejects.toThrow(/changed size/);
    } finally {
      await new Promise(resolve => stub.server.close(resolve));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  const target = (stub: StubS3, extra: Partial<S3TargetConfig> = {}): S3TargetConfig => ({
    endpoint: stub.endpoint,
    region: 'us-east-1',
    bucket: 'backups',
    accessKeyId: 'test-key-id',
    secretAccessKey: 'test-secret',
    forcePathStyle: true,
    checksums: 'when_required',
    conditionalPut: false,
    ...extra
  });

  test('a locked put carries a checksum even when checksums are only sent when required', async () => {
    const stub = await startStubS3();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backup-s3-test-'));
    try {
      const store = createS3ObjectStore(target(stub));
      const retainUntil = new Date('2027-01-24T03:30:00Z');
      await store.putBytes('locked', Buffer.from('{}'), { retainUntil });
      const single = stub.requests[0]!;
      expect(single.headers['x-amz-object-lock-mode']).toBe('COMPLIANCE');
      expect(single.headers['x-amz-checksum-crc32']).toMatch(/^[A-Za-z0-9+/]+=*$/);
      // Without a lock, when_required sends no checksum (gateways that refuse the newer headers).
      await store.putBytes('unlocked', Buffer.from('{}'));
      expect(stub.requests[1]!.headers['x-amz-checksum-crc32']).toBeUndefined();
      expect(stub.requests[1]!.headers['x-amz-sdk-checksum-algorithm']).toBeUndefined();

      const big = path.join(dir, 'big.age');
      fs.writeFileSync(big, crypto.randomBytes(17 * 1024 * 1024));
      stub.requests.length = 0;
      await store.putFile('locked-big', big, fs.statSync(big).size, { retainUntil });
      const create = stub.requests.find(r => r.method === 'POST' && r.query.includes('uploads'))!;
      expect(create.headers['x-amz-checksum-algorithm']).toBe('CRC32');
      const parts = stub.requests.filter(r => r.method === 'PUT' && r.query.includes('partNumber'));
      expect(parts).toHaveLength(2);
      for (const part of parts) expect(part.headers['x-amz-checksum-crc32']).toMatch(/^[A-Za-z0-9+/]+=*$/);
    } finally {
      await new Promise(resolve => stub.server.close(resolve));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('sends If-None-Match: * on single and multipart puts only when conditional puts are on', async () => {
    const stub = await startStubS3();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backup-s3-test-'));
    try {
      await createS3ObjectStore(target(stub)).putBytes('plain', Buffer.from('x'));
      expect(stub.requests[0]!.headers['if-none-match']).toBeUndefined();

      const store = createS3ObjectStore(target(stub, { conditionalPut: true }));
      stub.requests.length = 0;
      await store.putBytes('once', Buffer.from('x'));
      expect(stub.requests[0]!.headers['if-none-match']).toBe('*');
      const big = path.join(dir, 'big.age');
      fs.writeFileSync(big, crypto.randomBytes(17 * 1024 * 1024));
      stub.requests.length = 0;
      await store.putFile('once-big', big, fs.statSync(big).size);
      // S3 checks the condition when the multipart upload completes.
      const complete = stub.requests.find(r => r.method === 'POST' && r.query.includes('uploadId'))!;
      expect(complete.headers['if-none-match']).toBe('*');
    } finally {
      await new Promise(resolve => stub.server.close(resolve));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('an aborted upload stops', async () => {
    const stub = await startStubS3();
    try {
      const controller = new AbortController();
      controller.abort(new Error('deadline'));
      await expect(
        createS3ObjectStore(target(stub)).putBytes('k', Buffer.from('x'), { signal: controller.signal })
      ).rejects.toThrow('deadline');
      expect(stub.requests).toEqual([]);
    } finally {
      await new Promise(resolve => stub.server.close(resolve));
    }
  });
});

describe('checking versions before a restore reads a key', () => {
  const v = (versionId: string, lastModified: string): ObjectVersion => ({
    versionId,
    lastModified: new Date(lastModified),
    isLatest: false
  });

  test('the oldest version is the earliest written, or the last listed', () => {
    expect(oldestVersion([v('c', '2027-01-03'), v('a', '2027-01-01'), v('b', '2027-01-02')]).versionId).toBe('a');
    expect(oldestVersion([v('new', '2027-01-01'), v('old', '2027-01-01')]).versionId).toBe('old');
  });

  test('reads a key with one version at that version, refuses one with more unless allowed', async () => {
    const reads: [key: string, versionId: string | null | undefined][] = [];
    const listings: Record<string, { versions: ObjectVersion[]; deleteMarkers: number }> = {
      one: { versions: [v('v1', '2027-01-01')], deleteMarkers: 0 },
      two: { versions: [v('v2', '2027-01-02'), v('v1', '2027-01-01')], deleteMarkers: 0 },
      deleted: { versions: [v('v1', '2027-01-01')], deleteMarkers: 1 },
      unversioned: { versions: [{ versionId: 'null', lastModified: null, isLatest: true }], deleteMarkers: 0 }
    };
    const reader: ObjectReader = {
      async get(key, versionId) {
        reads.push([key, versionId]);
        return require('node:stream').Readable.from([Buffer.from(key)]);
      },
      async listVersions(key) {
        return listings[key] ?? null;
      }
    };
    const warnings: string[] = [];
    const strict = versionCheckedReader(reader, { warn: line => warnings.push(line) });
    await strict.get('one');
    expect(reads.pop()).toEqual(['one', 'v1']);
    await expect(strict.get('two')).rejects.toThrow(/two has 2 version\(s\).*Refusing.*--allow-overwritten/);
    await expect(strict.get('deleted')).rejects.toThrow(/1 version\(s\) and 1 delete marker/);
    expect(reads).toEqual([]);
    // A bucket that cannot show versions is read with one warning.
    await strict.get('unversioned');
    await strict.get('no-api');
    await strict.get('no-api');
    expect(warnings).toEqual([expect.stringMatching(/not versioned.*cannot tell whether an object was overwritten/)]);

    const lenient = versionCheckedReader(reader, { allowOverwritten: true, warn: line => warnings.push(line) });
    reads.length = 0;
    await lenient.get('two');
    await lenient.get('deleted');
    expect(reads).toEqual([
      ['two', 'v1'],
      ['deleted', 'v1']
    ]);
    expect(warnings.slice(1)).toEqual([
      'warning: two has 2 version(s); reading its oldest version (v1)',
      'warning: deleted has 1 version(s) and 1 delete marker(s); reading its oldest version (v1)'
    ]);
  });
});

describe('restoring a backup', () => {
  let dir: string;
  let identityFile: string;
  let identity: string;
  let recipient: string;
  let bucket: string;
  let store: ObjectStore;

  beforeAll(async () => {
    identity = await generateX25519Identity();
    recipient = await identityToRecipient(identity);
  });
  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backup-restore-test-'));
    identityFile = path.join(dir, 'identity.txt');
    fs.writeFileSync(identityFile, `# drill key\n${identity}\n`, { mode: 0o600 });
    bucket = path.join(dir, 'bucket');
    store = {
      async putFile(key, file) {
        fs.mkdirSync(path.dirname(path.join(bucket, key)), { recursive: true });
        fs.copyFileSync(file, path.join(bucket, key));
      },
      async putBytes(key, body) {
        fs.mkdirSync(path.dirname(path.join(bucket, key)), { recursive: true });
        fs.writeFileSync(path.join(bucket, key), body);
      }
    };
  });
  afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

  const did = 'did:plc:abcdefghijklmnopqrstuvwx';
  function makeShard() {
    const shard = path.join(dir, 'atproto');
    const podDir = path.join(shard, 'e2', did);
    fs.mkdirSync(podDir, { recursive: true });
    const repo = new BetterSqlite3(path.join(podDir, 'repo.sqlite'));
    repo.pragma('journal_mode = WAL');
    repo.exec("CREATE TABLE repo_root (did TEXT, cid TEXT); INSERT INTO repo_root VALUES ('x', 'bafy')");
    repo.close();
    fs.writeFileSync(path.join(podDir, 'pod.json'), JSON.stringify({ did, canonicalAccountId: 'acct-1' }));
    new BetterSqlite3(path.join(shard, 'sequencer.sqlite')).exec('CREATE TABLE repo_seq (seq INTEGER)').close();
    return shard;
  }

  test('restores the ATProto files and the login keys, checked against the manifest', async () => {
    const shard = makeShard();
    fs.mkdirSync(path.join(dir, 'jwt'));
    fs.writeFileSync(path.join(dir, 'jwt', 'jwtRS256.key'), 'key bytes');
    // No datasets, so openDump is never called.
    const empty = { listDatasets: async () => [], openDump: async () => null } as unknown as DatasetSource;
    const { summary } = await runBackup({
      runClass: 'weekly',
      prefix: 'p',
      recipients: [recipient],
      store,
      state: emptyState(),
      sources: { oxigraph: empty, atproto: { dir: shard }, jwtDir: path.join(dir, 'jwt'), uploadsDir: null },
      requiredDatasets: [],
      objectLockDays: { daily: null, weekly: null },
      concurrency: 2,
      retries: 0,
      retryDelayMs: 0,
      tempRoot: path.join(dir, 'tmp')
    });
    expect(summary.status).toBe('complete');
    const manifest = await loadManifest(path.join(bucket, summary.manifestKey!), readIdentityFile(identityFile));
    expect(manifest.entries.map(e => e.id).sort()).toEqual(
      [`atproto:pod-json:${did}`, `atproto:repo:${did}`, 'atproto:sequencer', 'jwt:jwtRS256.key'].sort()
    );

    const filesDir = path.join(dir, 'restored');
    const report = await restore({ manifest, identities: [identity], reader: directoryReader(bucket), filesDir });
    expect(report.failed).toEqual([]);
    const repo = new BetterSqlite3(path.join(filesDir, 'atproto', 'e2', did, 'repo.sqlite'), { readonly: true });
    expect(repo.prepare('SELECT cid FROM repo_root').get()).toEqual({ cid: 'bafy' });
    repo.close();
    expect(fs.readFileSync(path.join(filesDir, 'jwt', 'jwtRS256.key'), 'utf8')).toBe('key bytes');

    // A stored object that does not match the manifest is refused before it is decrypted.
    const entry = manifest.entries.find(e => e.id === 'jwt:jwtRS256.key');
    fs.appendFileSync(path.join(bucket, entry!.key), 'x');
    const again = await restore({
      manifest,
      identities: [identity],
      reader: directoryReader(bucket),
      filesDir: path.join(dir, 'again'),
      only: ['jwt']
    });
    expect(again.failed).toEqual([
      { id: 'jwt:jwtRS256.key', error: expect.stringMatching(/does not match the manifest/) }
    ]);
    expect(() => readIdentityFile(path.join(bucket, summary.manifestKey!))).toThrow(/no age identity/);
  });

  test('reads the manifest and objects from S3 only while each key has a single version', async () => {
    fs.mkdirSync(path.join(dir, 'jwt'));
    fs.writeFileSync(path.join(dir, 'jwt', 'jwtRS256.key'), 'key bytes');
    fs.writeFileSync(path.join(dir, 'jwt', 'other.key'), 'other bytes');
    // No datasets, so openDump is never called.
    const empty = { listDatasets: async () => [], openDump: async () => null } as unknown as DatasetSource;
    const { summary } = await runBackup({
      runClass: 'weekly',
      prefix: 'p',
      recipients: [recipient],
      store,
      state: emptyState(),
      sources: {
        oxigraph: empty,
        atproto: { dir: null, reason: 'test' },
        jwtDir: path.join(dir, 'jwt'),
        uploadsDir: null
      },
      requiredDatasets: [],
      objectLockDays: { daily: null, weekly: null },
      concurrency: 1,
      retries: 0,
      retryDelayMs: 0,
      tempRoot: path.join(dir, 'tmp')
    });
    expect(summary.status).toBe('complete');
    const stub = await startStubS3();
    try {
      // Every object the run wrote, as version v1.
      const walk = (sub: string): string[] =>
        fs.readdirSync(path.join(bucket, sub), { withFileTypes: true }).flatMap(d => {
          const key = sub ? `${sub}/${d.name}` : d.name;
          return d.isDirectory() ? walk(key) : [key];
        });
      for (const key of walk('')) {
        stub.versions.set(key, [
          { versionId: 'v1', body: fs.readFileSync(path.join(bucket, key)), lastModified: '2026-12-25T03:30:00.000Z' }
        ]);
      }
      const s3 = createS3ObjectReader({
        endpoint: stub.endpoint,
        region: 'us-east-1',
        bucket: 'backups',
        accessKeyId: 'read-key',
        secretAccessKey: 'read-secret',
        forcePathStyle: true,
        checksums: 'when_supported',
        conditionalPut: false
      });
      const warnings: string[] = [];
      const checked = (allowOverwritten = false) =>
        versionCheckedReader(s3, { allowOverwritten, warn: line => warnings.push(line) });
      const manifest = await loadManifestFrom(checked(), summary.manifestKey!, [identity]);
      expect(manifest.runId).toBe(summary.runId);
      const first = await restore({
        manifest,
        identities: [identity],
        reader: checked(),
        filesDir: path.join(dir, 'r1')
      });
      expect(first.failed).toEqual([]);
      expect(stub.requests.filter(r => r.method === 'GET' && r.query.includes('versionId=v1'))).toHaveLength(3);
      expect(warnings).toEqual([]);

      // A forged object put at an existing key (a new version) is refused, or with --allow-overwritten skipped over.
      const entry = manifest.entries.find(e => e.id === 'jwt:jwtRS256.key');
      stub.versions.get(entry!.key)!.unshift({
        versionId: 'v2',
        body: Buffer.from('forged'),
        lastModified: '2026-12-26T00:00:00.000Z'
      });
      const strict = await restore({
        manifest,
        identities: [identity],
        reader: checked(),
        filesDir: path.join(dir, 'r2')
      });
      expect(strict.failed).toEqual([
        { id: 'jwt:jwtRS256.key', error: expect.stringMatching(/2 version\(s\).*Refusing/) }
      ]);
      expect(strict.restored.map(r => r.id)).toEqual(['jwt:other.key']);
      const lenient = await restore({
        manifest,
        identities: [identity],
        reader: checked(true),
        filesDir: path.join(dir, 'r3')
      });
      expect(lenient.failed).toEqual([]);
      expect(fs.readFileSync(path.join(dir, 'r3', 'jwt', 'jwtRS256.key'), 'utf8')).toBe('key bytes');
      expect(warnings).toEqual([expect.stringMatching(/2 version\(s\); reading its oldest version \(v1\)/)]);

      // A replaced manifest is refused the same way.
      stub.versions.get(summary.manifestKey!)!.unshift({
        versionId: 'v2',
        body: Buffer.from('forged'),
        lastModified: '2026-12-26T00:00:00.000Z'
      });
      await expect(loadManifestFrom(checked(), summary.manifestKey!, [identity])).rejects.toThrow(/Refusing/);

      // A service without ListObjectVersions: read anyway, with one warning.
      stub.flags.noVersionsApi = true;
      warnings.length = 0;
      const reader = checked();
      const unchecked = await restore({
        manifest,
        identities: [identity],
        reader,
        filesDir: path.join(dir, 'r4'),
        only: ['jwt']
      });
      expect(unchecked.failed.map(f => f.id)).toEqual(['jwt:jwtRS256.key']); // the forged latest version fails its SHA-256
      expect(warnings).toEqual([expect.stringMatching(/answers no version list/)]);
    } finally {
      await new Promise(resolve => stub.server.close(resolve));
    }
  });

  // Against a real Oxigraph server with patch 0005 (e.g. a local build): BACKUP_TEST_OXIGRAPH_URL and
  // BACKUP_TEST_OXIGRAPH_PASSWORD. Backs up its datasets and restores each into a new dataset, fingerprint-checked.
  const oxigraphUrl = process.env.BACKUP_TEST_OXIGRAPH_URL;
  (oxigraphUrl ? test : test.skip)(
    'backs up and restores Oxigraph datasets with the same quads (live server)',
    async () => {
      // Set: the test runs only with it.
      const target = { url: oxigraphUrl!, user: 'admin', password: process.env.BACKUP_TEST_OXIGRAPH_PASSWORD || '' };
      const auth = `Basic ${Buffer.from(`admin:${target.password}`).toString('base64')}`;
      const name = `backup-test-${crypto.randomBytes(4).toString('hex')}`;
      const call = (p: string, init: { method: string; headers: Record<string, string>; body?: string }) =>
        fetch(`${oxigraphUrl}${p}`, { ...init, headers: { Authorization: auth, ...init.headers } });
      await call('/$/datasets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: `dbName=${name}`
      });
      await call(`/${name}/update`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/sparql-update' },
        body: 'INSERT DATA { <http://a/s> <http://a/p> "line\\nbreak"@en . _:b <http://a/p> [ <http://a/q> 1 ] . GRAPH <http://a/g> { <http://a/s> <http://a/p> <http://a/o> } }'
      });
      const source = createOxigraphSource(target);
      const sources = {
        oxigraph: { listDatasets: async () => [name], openDump: (ds: string) => source.openDump(ds) },
        atproto: { dir: null, reason: 'test' },
        jwtDir: null,
        uploadsDir: null
      };
      const { summary } = await runBackup({
        runClass: 'weekly',
        prefix: 'p',
        recipients: [recipient],
        store,
        state: emptyState(),
        sources,
        requiredDatasets: [],
        objectLockDays: { daily: null, weekly: null },
        concurrency: 1,
        retries: 0,
        retryDelayMs: 0,
        tempRoot: path.join(dir, 'tmp')
      });
      expect(summary.status).toBe('complete');
      const manifest = await loadManifest(path.join(bucket, summary.manifestKey!), [identity]);
      expect(manifest.entries[0]!.quads).toBe(4);
      manifest.entries[0]!.name = `${name}-restored`;
      const report = await restore({
        manifest,
        identities: [identity],
        reader: directoryReader(bucket),
        oxigraph: target
      });
      expect(report).toEqual({ restored: [{ id: `oxigraph:${name}`, quads: 4 }], failed: [] });
      const twice = await restore({
        manifest,
        identities: [identity],
        reader: directoryReader(bucket),
        oxigraph: target
      });
      expect(twice.failed[0]!.error).toMatch(/pass --replace/);
      await call(`/$/datasets/${name}`, { method: 'DELETE', headers: {} });
      await call(`/$/datasets/${name}-restored`, { method: 'DELETE', headers: {} });
    }
  );
});
