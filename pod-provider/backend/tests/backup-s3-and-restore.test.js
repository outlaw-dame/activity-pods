const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const BetterSqlite3 = require('better-sqlite3');
const { generateX25519Identity, identityToRecipient } = require('age-encryption');
const { createS3ObjectStore } = require('../lib/backup/s3-object-store.mts');
const { runBackup } = require('../lib/backup/run.mts');
const { emptyState } = require('../lib/backup/state.mts');
const { createOxigraphSource } = require('../lib/backup/oxigraph-source.mts');
const { restore, directoryReader, loadManifest, readIdentityFile } = require('../scripts/backup-restore.mts');

/** Records the S3 requests the SDK sends and answers like S3 (single PUT and multipart). */
function startStubS3() {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => {
      const url = new URL(req.url, 'http://stub');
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
      } else {
        res.writeHead(400).end();
      }
    });
  });
  return new Promise(resolve =>
    server.listen(0, '127.0.0.1', () =>
      resolve({ server, requests, endpoint: `http://127.0.0.1:${server.address().port}` })
    )
  );
}

describe('the S3 object store', () => {
  test('sends each object with a COMPLIANCE Object Lock, in multipart above the part size', async () => {
    const stub = await startStubS3();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backup-s3-test-'));
    try {
      const store = createS3ObjectStore({
        endpoint: stub.endpoint,
        region: 'us-east-1',
        bucket: 'backups',
        accessKeyId: 'test-key-id',
        secretAccessKey: 'test-secret',
        forcePathStyle: true
      });
      const retainUntil = new Date('2027-01-24T03:30:00Z');
      await store.putBytes('pod-provider/test/weekly/runs/r1/COMPLETE', Buffer.from('{}'), {
        retainUntil,
        contentType: 'application/json'
      });
      const single = stub.requests[0];
      expect(single).toMatchObject({ method: 'PUT', path: '/backups/pod-provider/test/weekly/runs/r1/COMPLETE' });
      expect(single.headers['x-amz-object-lock-mode']).toBe('COMPLIANCE');
      expect(single.headers['x-amz-object-lock-retain-until-date']).toBe('2027-01-24T03:30:00Z');
      expect(single.headers['content-type']).toBe('application/json');
      await store.putBytes('pod-provider/test/daily/runs/r2/COMPLETE', Buffer.from('{}'), {
        expiresAt: new Date('2027-01-24T03:30:00Z')
      });
      const expiring = stub.requests[stub.requests.length - 1];
      expect(expiring.headers['x-amz-meta-object-expires']).toBe('2027-01-24T03:30:00.000Z');
      expect(expiring.headers['x-amz-object-lock-mode']).toBeUndefined();
      expect(single.headers.authorization).toMatch(/^AWS4-HMAC-SHA256 Credential=test-key-id\//);

      const big = path.join(dir, 'big.age');
      fs.writeFileSync(big, crypto.randomBytes(17 * 1024 * 1024));
      stub.requests.length = 0;
      await store.putFile('pod-provider/test/weekly/runs/r1/oxigraph/x.nq.zst.age', big, fs.statSync(big).size, {
        retainUntil
      });
      const create = stub.requests.find(r => r.method === 'POST' && r.query.includes('uploads'));
      expect(create.headers['x-amz-object-lock-mode']).toBe('COMPLIANCE');
      expect(stub.requests.filter(r => r.method === 'PUT' && r.query.includes('partNumber'))).toHaveLength(2);
      expect(stub.requests.filter(r => r.method === 'POST' && r.query.includes('uploadId'))).toHaveLength(1);

      stub.requests.length = 0;
      await store.putBytes('no-lock', Buffer.from('x'));
      expect(stub.requests[0].headers['x-amz-object-lock-mode']).toBeUndefined();
      await expect(store.putFile('k', big, 5)).rejects.toThrow(/changed size/);
    } finally {
      await new Promise(resolve => stub.server.close(resolve));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('restoring a backup', () => {
  let dir;
  let identityFile;
  let identity;
  let recipient;
  let bucket;
  let store;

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
    const empty = { listDatasets: async () => [], openDump: async () => null };
    const { summary } = await runBackup({
      runClass: 'weekly',
      prefix: 'p',
      recipients: [recipient],
      store,
      state: emptyState(),
      sources: { oxigraph: empty, atproto: { dir: shard }, jwtDir: path.join(dir, 'jwt'), uploadsDir: null },
      objectLockDays: { daily: null, weekly: null },
      concurrency: 2,
      retries: 0,
      retryDelayMs: 0,
      tempRoot: path.join(dir, 'tmp')
    });
    expect(summary.status).toBe('complete');
    const manifest = await loadManifest(path.join(bucket, summary.manifestKey), readIdentityFile(identityFile));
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
    fs.appendFileSync(path.join(bucket, entry.key), 'x');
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
    expect(() => readIdentityFile(path.join(bucket, summary.manifestKey))).toThrow(/no age identity/);
  });

  // Against a real Oxigraph server with patch 0005 (e.g. a local build): BACKUP_TEST_OXIGRAPH_URL and
  // BACKUP_TEST_OXIGRAPH_PASSWORD. Backs up its datasets and restores each into a new dataset, fingerprint-checked.
  const oxigraphUrl = process.env.BACKUP_TEST_OXIGRAPH_URL;
  (oxigraphUrl ? test : test.skip)(
    'backs up and restores Oxigraph datasets with the same quads (live server)',
    async () => {
      const target = { url: oxigraphUrl, user: 'admin', password: process.env.BACKUP_TEST_OXIGRAPH_PASSWORD || '' };
      const auth = `Basic ${Buffer.from(`admin:${target.password}`).toString('base64')}`;
      const name = `backup-test-${crypto.randomBytes(4).toString('hex')}`;
      const call = (p, init) =>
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
        oxigraph: { listDatasets: async () => [name], openDump: ds => source.openDump(ds) },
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
        objectLockDays: { daily: null, weekly: null },
        concurrency: 1,
        retries: 0,
        retryDelayMs: 0,
        tempRoot: path.join(dir, 'tmp')
      });
      expect(summary.status).toBe('complete');
      const manifest = await loadManifest(path.join(bucket, summary.manifestKey), [identity]);
      expect(manifest.entries[0].quads).toBe(4);
      manifest.entries[0].name = `${name}-restored`;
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
      expect(twice.failed[0].error).toMatch(/pass --replace/);
      await call(`/$/datasets/${name}`, { method: 'DELETE', headers: {} });
      await call(`/$/datasets/${name}-restored`, { method: 'DELETE', headers: {} });
    }
  );
});
