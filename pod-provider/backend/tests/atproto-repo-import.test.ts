'use strict';

// An account that moves here from another ATProto server with its identity: its repository is taken in whole
// (com.atproto.repo.importRepo), quietly, and announced once, when it is activated.

const crypto: typeof import('node:crypto') = require('node:crypto');
const fs: typeof import('node:fs') = require('node:fs');
const http: typeof import('node:http') = require('node:http');
const os: typeof import('node:os') = require('node:os');
const path: typeof import('node:path') = require('node:path');
const { Secp256k1Keypair }: typeof import('@atproto/crypto') = require('@atproto/crypto');
const { decode }: typeof import('@atproto/lex-cbor') = require('@atproto/lex-cbor');
const { parseCid }: typeof import('@atproto/lex-data') = require('@atproto/lex-data');
const {
  BlockMap,
  blocksToCarFile,
  mstUtil,
  readCarWithRoot,
  verifyCommitSig
}: typeof import('@atproto/repo') = require('@atproto/repo');
const {
  SqliteRepoStore
}: typeof import('../lib/atproto-repo/sqlite-repo-store.mts') = require('../lib/atproto-repo/sqlite-repo-store.mts');
const {
  RepoWriter
}: typeof import('../lib/atproto-repo/repo-writer.mts') = require('../lib/atproto-repo/repo-writer.mts');
const {
  OutboxDrainer
}: typeof import('../lib/atproto-repo/outbox-drainer.mts') = require('../lib/atproto-repo/outbox-drainer.mts');
const {
  SqliteEventSequencer,
  decodeFrame
}: typeof import('../lib/atproto-repo/sequencer.mts') = require('../lib/atproto-repo/sequencer.mts');
const {
  createRepoHttpServer
}: typeof import('../lib/atproto-repo/repo-http.mts') = require('../lib/atproto-repo/repo-http.mts');
const {
  keyLayer
}: typeof import('../lib/atproto-repo/repo-import.mts') = require('../lib/atproto-repo/repo-import.mts');
import type { AddressInfo } from 'node:net';
import type { Cid, LexValue } from '@atproto/lex-data';
import type { RepoWriterOptions, WriteInput } from '../lib/atproto-repo/repo-writer.mts';

const OLD_ACCOUNT = 'http://old.example/alice';
const ACCOUNT = 'http://localhost:3000/alice';
const POST = 'app.bsky.feed.post';
const FOLLOW = 'app.bsky.graph.follow';
const PICTURE = 'bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku';

let tmpRoot: string;
const closers: (() => void)[] = [];
beforeAll(() => {
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'atproto-import-test-'));
});
afterEach(() => {
  while (closers.length) closers.pop()!();
});
afterAll(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

let counter = 0;

/** A did:plc of its own for each test. */
function nextDid() {
  counter += 1;
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  const bytes = crypto.createHash('sha256').update(`import-${counter}`).digest();
  return `did:plc:${[...bytes.subarray(0, 24)].map(byte => alphabet[byte % 32]).join('')}`;
}

/** A server: its store, and a writer signing with a key of its own. */
async function server(options: Partial<RepoWriterOptions> = {}) {
  counter += 1;
  const dir = path.join(tmpRoot, `server-${counter}`);
  const keypair = await Secp256k1Keypair.create();
  const store = new SqliteRepoStore({ dir });
  closers.push(() => store.close());
  const writer = new RepoWriter({
    store,
    signer: { commitDidKey: async () => keypair.did(), signCommit: async ({ bytes }) => keypair.sign(bytes) },
    ...options
  });
  return { dir, store, writer, didKey: keypair.did() };
}
type Server = Awaited<ReturnType<typeof server>>;

function post(rkey: string, text: string, extra: Record<string, unknown> = {}): WriteInput {
  const value = { $type: POST, text, createdAt: '2024-05-01T00:00:00.000Z', ...extra };
  return { action: 'create', collection: POST, rkey, value };
}

async function exportCar({ writer }: Server, did: string) {
  const parts: Uint8Array[] = [];
  for await (const chunk of (await writer.openCarStream({ did })).chunks) parts.push(chunk);
  return Buffer.concat(parts);
}

/** The bytes as a network stream would bring them: in pieces that respect nothing. */
async function* pieces(bytes: Uint8Array, size = 1000): AsyncGenerator<Uint8Array> {
  for (let at = 0; at < bytes.length; at += size) yield bytes.subarray(at, at + size);
}

/** An account at its old server, with posts, a picture and a follow; and an empty new server. */
async function moving(options: Partial<RepoWriterOptions> = {}) {
  const did = nextDid();
  const old = await server();
  await old.writer.createRepo({ did, canonicalAccountId: OLD_ACCOUNT });
  const picture = { $type: 'blob', ref: { $link: PICTURE }, mimeType: 'image/png', size: 4 };
  await old.writer.applyWrites({
    did,
    writes: [
      post('first', 'Hello'),
      post('second', 'With a picture', {
        embed: { $type: 'app.bsky.embed.images', images: [{ alt: 'a cat', image: picture }] }
      }),
      {
        action: 'create',
        collection: FOLLOW,
        rkey: 'bob',
        value: { $type: FOLLOW, subject: 'did:plc:abcdefghijklmnopqrstuvwx', createdAt: '2024-05-01T00:00:00.000Z' }
      }
    ]
  });
  const here = await server(options);
  await here.writer.beginImport({ did, canonicalAccountId: ACCOUNT });
  return { did, old, here };
}

async function recordCids({ store }: Server, did: string) {
  return store.use(did, handle =>
    (handle.db.prepare('SELECT uri, cid FROM record ORDER BY uri').all() as { uri: string; cid: string }[]).map(
      row => `${row.uri} ${row.cid}`
    )
  );
}

async function outbox({ store }: Server, did: string) {
  return store.use(
    did,
    handle =>
      handle.db.prepare('SELECT kind, rev, commit_cid, frame_body FROM outbox ORDER BY id').all() as {
        kind: string;
        rev: string;
        commit_cid: string | null;
        frame_body: Uint8Array;
      }[]
  );
}

async function hasStaging({ store }: Server, did: string) {
  return store.use(did, handle =>
    Boolean(handle.db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'import_block'").get())
  );
}

/** A CAR over a hand-made tree node, for trees no honest server makes. */
async function forgedCar(did: string, node: (record: Cid) => LexValue, extra: LexValue[] = []) {
  const blocks = new BlockMap();
  const record = await blocks.add({ $type: POST, text: 'forged', createdAt: '2024-05-01T00:00:00.000Z' });
  for (const value of extra) await blocks.add(value);
  const data = await blocks.add(node(record));
  const root = await blocks.add({ did, version: 3, data, rev: '3kabcdefghi2a', prev: null, sig: new Uint8Array(64) });
  return blocksToCarFile(root, blocks);
}

const ascii = (text: string) => new Uint8Array(Buffer.from(text, 'latin1'));

describe('taking a repository in', () => {
  test('keeps every record as it was, under a commit of our own, and announces nothing', async () => {
    const { did, old, here } = await moving();
    const before = await old.writer.getHead({ did });
    const result = await here.writer.importRepo({
      did,
      car: pieces(await exportCar(old, did)),
      signingKey: old.didKey
    });
    expect(result).toMatchObject({ did, records: 3 });

    const head = await here.writer.getHead({ did });
    expect(head).toMatchObject({ dataCid: before.dataCid, cid: result.cid, rev: result.rev });
    expect(head.cid).not.toBe(before.cid);
    expect(head.rev > before.rev).toBe(true);
    expect(await recordCids(here, did)).toEqual(await recordCids(old, did));
    // The whole export verifies against the key the account has here.
    expect(await here.writer.verifyRepo({ did })).toMatchObject({ complete: true, records: 3 });

    expect(await outbox(here, did)).toEqual([]);
    expect(here.store.pendingDids()).toEqual([]);
    expect(await here.writer.listRepos()).toEqual({ repos: [] });
    expect(await here.writer.getRepoStatus({ did })).toMatchObject({ active: false, status: 'deactivated' });
    expect(await hasStaging(here, did)).toBe(false);
    expect(await here.writer.getImportState({ did })).toMatchObject({
      activated: false,
      importing: true,
      repoCommit: head.cid,
      repoRev: head.rev,
      indexedRecords: 3,
      expectedBlobs: 1
    });
    expect(await here.writer.listRecordBlobs({ did })).toEqual({
      blobs: [{ cid: PICTURE, recordUris: [`at://${did}/${POST}/second`] }]
    });
  });

  test('a repository of many commits and batches comes over whole', async () => {
    const { did, old, here } = await moving();
    for (let commit = 0; commit < 6; commit += 1) {
      const writes = Array.from({ length: 200 }, (_, i) => post(`p${commit}-${i}`, `Post ${i % 50}`));
      await old.writer.applyWrites({ did, writes });
    }
    await old.writer.applyWrites({ did, writes: [{ action: 'delete', collection: POST, rkey: 'p0-0' }] });
    const result = await here.writer.importRepo({ did, car: pieces(await exportCar(old, did), 7919) });
    expect(result.records).toBe(1202);
    expect(await recordCids(here, did)).toEqual(await recordCids(old, did));
    expect(await here.writer.verifyRepo({ did })).toMatchObject({ complete: true, records: 1202 });
  });

  test('pictures of old records count too, whichever way they are named', async () => {
    const { did, old, here } = await moving();
    const legacy = { cid: PICTURE, mimeType: 'image/jpeg' };
    const unsized = { $type: 'blob', ref: { $link: PICTURE }, mimeType: 'image/jpeg', size: -1 };
    await old.writer.applyWrites({
      did,
      writes: [
        { action: 'delete', collection: POST, rkey: 'second' },
        post('aaa-old', 'From 2023', { embed: { images: [{ image: legacy }] } }),
        post('bbb-old', 'No size', { embed: { images: [{ image: unsized }] } })
      ]
    });
    await here.writer.importRepo({ did, car: pieces(await exportCar(old, did)) });
    const named = await here.store.use(did, handle =>
      handle.db.prepare('SELECT record_uri FROM record_blob ORDER BY record_uri').all()
    );
    expect(named).toEqual(['aaa-old', 'bbb-old'].map(rkey => ({ record_uri: `at://${did}/${POST}/${rkey}` })));
  });

  test('importing again brings what changed at the old server meanwhile', async () => {
    const { did, old, here } = await moving();
    const first = await here.writer.importRepo({ did, car: pieces(await exportCar(old, did)) });
    await old.writer.applyWrites({
      did,
      writes: [post('third', 'Written while moving'), { action: 'delete', collection: POST, rkey: 'second' }]
    });
    const second = await here.writer.importRepo({ did, car: pieces(await exportCar(old, did)) });
    expect(second.rev > first.rev).toBe(true);
    expect(await recordCids(here, did)).toEqual(await recordCids(old, did));
    expect((await here.writer.getImportState({ did })).expectedBlobs).toBe(0);
    expect(await outbox(here, did)).toEqual([]);
  });

  test('the account takes no writes, events or status changes while it moves in', async () => {
    const { did, old, here } = await moving();
    await here.writer.importRepo({ did, car: pieces(await exportCar(old, did)) });
    const refused = { type: 'AccountDeactivated' };
    await expect(here.writer.applyWrites({ did, writes: [post('new', 'Too early')] })).rejects.toMatchObject(refused);
    await expect(here.writer.setAccountStatus({ did, active: true })).rejects.toMatchObject(refused);
    await expect(here.writer.createRepo({ did, canonicalAccountId: ACCOUNT })).rejects.toMatchObject(refused);
    expect(await here.writer.emitIdentity({ did, handle: 'alice.example.org' })).toEqual({ did, queued: null });
    expect(await outbox(here, did)).toEqual([]);
  });

  test('an account that is active here is not replaced', async () => {
    const { did, old, here } = await moving();
    await here.writer.importRepo({ did, car: pieces(await exportCar(old, did)) });
    await here.writer.activateRepo({ did });
    const refused = { type: 'RepoAlreadyExists' };
    await expect(here.writer.beginImport({ did, canonicalAccountId: ACCOUNT })).rejects.toMatchObject(refused);
    await expect(
      here.writer.importRepo({ did, car: pieces(await exportCar(old, did)) })
    ).rejects.toMatchObject(refused);
  });

  test('an account a moderator took down here cannot come back by moving in', async () => {
    const { did, old, here } = await moving();
    await here.writer.importRepo({ did, car: pieces(await exportCar(old, did)) });
    await here.writer.activateRepo({ did });
    await here.writer.setAccountStatus({ did, active: false, status: 'takendown' });
    const refused = { type: 'AccountUnavailable' };
    await expect(here.writer.beginImport({ did, canonicalAccountId: ACCOUNT })).rejects.toMatchObject(refused);
    await expect(here.writer.activateRepo({ did })).rejects.toMatchObject(refused);
  });

  test('giving up leaves nothing, and does not announce the account as deleted', async () => {
    const { did, old, here } = await moving();
    await here.writer.importRepo({ did, car: pieces(await exportCar(old, did)) });
    await here.writer.deleteRepo({ did });
    expect(here.store.exists(did)).toBe(false);
    expect(here.store.deletedRepos()).toEqual([]);
  });
});

describe('what is refused', () => {
  test('a refused import leaves the earlier one as it was', async () => {
    const { did, old, here } = await moving();
    const good = await exportCar(old, did);
    await here.writer.importRepo({ did, car: pieces(good) });
    const head = await here.writer.getHead({ did });

    const { root, blocks } = await readCarWithRoot(good);
    const missing = new BlockMap(blocks);
    missing.delete(parseCid((await old.writer.getRecord({ did, collection: POST, rkey: 'first' })).cid as string));
    const other = await server();
    const stranger = nextDid();
    await other.writer.createRepo({ did: stranger, canonicalAccountId: OLD_ACCOUNT });
    const tampered = Buffer.from(good);
    tampered[tampered.length - 1]! ^= 1;

    for (const car of [
      await blocksToCarFile(root, missing),
      await exportCar(other, stranger),
      tampered,
      good.subarray(0, good.length - 10),
      Buffer.from('not a CAR at all'),
      Buffer.alloc(0)
    ]) {
      await expect(here.writer.importRepo({ did, car: pieces(car) })).rejects.toMatchObject({ code: 400 });
    }
    await expect(
      here.writer.importRepo({ did, car: pieces(good), signingKey: here.didKey })
    ).rejects.toMatchObject({ message: expect.stringContaining('signature') });
    expect(await here.writer.getHead({ did })).toEqual(head);
    expect(await recordCids(here, did)).toEqual(await recordCids(old, did));
    expect(await hasStaging(here, did)).toBe(false);
    expect(here.writer.lockedKeys()).toBe(0);
  });

  test('trees whose keys are out of order, on the wrong layer or not record paths', async () => {
    const { did, here } = await moving();
    const layer = (wanted: number, from = 0) => {
      for (let i = from; ; i += 1) if (keyLayer(`${POST}/k${i}`) === wanted) return { key: `${POST}/k${i}`, i };
    };
    const a = layer(0);
    const b = layer(0, a.i + 1);
    const high = layer(1);
    const [low, up] = [a.key, b.key].sort() as [string, string];
    const entry = (key: string, v: Cid) => ({ p: 0, k: ascii(key), v, t: null });

    const accepted = await forgedCar(did, v => ({ l: null, e: [entry(low, v), entry(up, v)] }));
    expect(await here.writer.importRepo({ did, car: pieces(accepted) })).toMatchObject({ records: 2 });
    for (const node of [
      (v: Cid) => ({ l: null, e: [entry(up, v), entry(low, v)] }),
      (v: Cid) => ({ l: null, e: [entry(low, v), entry(low, v)] }),
      (v: Cid) => ({ l: null, e: [entry(low, v), entry(high.key, v)] }),
      (v: Cid) => ({ l: null, e: [entry('no-slash', v)] }),
      (v: Cid) => ({ l: null, e: [entry(`${POST}/a/b`, v)] }),
      (v: Cid) => ({ l: null, e: [{ ...entry(low, v), p: 5 }] }),
      (v: Cid) => ({ l: v, e: [entry(low, v)] }),
      (v: Cid) => v
    ]) {
      await expect(
        here.writer.importRepo({ did, car: pieces(await forgedCar(did, node as (v: Cid) => LexValue)) })
      ).rejects.toMatchObject({ code: 400 });
    }
  });

  test('blocks no record needs are left out', async () => {
    const { did, here } = await moving();
    const key = `${POST}/only`;
    const car = await forgedCar(did, v => ({ l: null, e: [{ p: 0, k: ascii(key), v, t: null }] }), [
      { stowaway: true }
    ]);
    await here.writer.importRepo({ did, car: pieces(car) });
    // The record, its tree node and our commit.
    expect(await here.writer.getImportState({ did })).toMatchObject({ repoBlocks: 3, indexedRecords: 1 });
  });

  test('a repository above the limit, and one that announces a huge block', async () => {
    const { did, old, here } = await moving({ maxImportBytes: 500 });
    await expect(
      here.writer.importRepo({ did, car: pieces(await exportCar(old, did)) })
    ).rejects.toMatchObject({ code: 413 });
    const roomy = await server();
    await roomy.writer.beginImport({ did, canonicalAccountId: ACCOUNT });
    let read = 0;
    async function* endless() {
      yield new Uint8Array([0xff, 0xff, 0xff, 0x7f]);
      for (; read < 1000; read += 1) yield new Uint8Array(1000);
    }
    await expect(roomy.writer.importRepo({ did, car: endless() })).rejects.toMatchObject({ code: 400 });
    expect(read).toBe(0);
  });

  test('more imports at once than allowed', async () => {
    const { did, old, here } = await moving({ maxConcurrentImports: 1 });
    const car = await exportCar(old, did);
    let open!: () => void;
    const gate = new Promise<void>(resolve => {
      open = resolve;
    });
    async function* slow() {
      await gate;
      yield car;
    }
    const first = here.writer.importRepo({ did, car: slow() });
    await expect(here.writer.importRepo({ did, car: pieces(car) })).rejects.toMatchObject({ type: 'RepoBusy' });
    open();
    await expect(first).resolves.toMatchObject({ records: 3 });
  });

  test('an import cut off while it is being written cannot be activated, and can be repeated', async () => {
    const { did, old, here } = await moving();
    const car = await exportCar(old, did);
    await here.writer.importRepo({ did, car: pieces(car) });
    await here.store.use(did, handle =>
      handle.db.exec("CREATE TRIGGER fail BEFORE INSERT ON record BEGIN SELECT RAISE(ABORT, 'disk gone'); END")
    );
    await expect(here.writer.importRepo({ did, car: pieces(car) })).rejects.toMatchObject({
      message: 'disk gone'
    });
    await expect(here.writer.activateRepo({ did })).rejects.toMatchObject({ code: 409 });
    expect(await here.writer.getImportState({ did })).toMatchObject({ repoCommit: null, indexedRecords: 0 });
    await here.store.use(did, handle => handle.db.exec('DROP TRIGGER fail'));
    await here.writer.importRepo({ did, car: pieces(car) });
    expect(await recordCids(here, did)).toEqual(await recordCids(old, did));
  });
});

describe('activation', () => {
  test('announces the account once, as a whole, and ordinary commits follow', async () => {
    const { did, old, here } = await moving();
    const sequencer = new SqliteEventSequencer({ file: path.join(here.dir, 'sequencer.sqlite'), retentionHours: 72 });
    closers.push(() => sequencer.close());
    const drainer = new OutboxDrainer({
      store: here.store,
      sequencer,
      shardId: '0',
      logger: { info: () => undefined, warn: () => undefined, error: () => undefined } as never
    });
    closers.push(() => drainer.stop());
    await here.writer.importRepo({ did, car: pieces(await exportCar(old, did)) });
    // The bootstrap of a shard passes over an account that is still moving in.
    await drainer.sweep();
    expect(sequencer.read({ after: 0, limit: 100 })).toEqual([]);

    const imported = await here.writer.getHead({ did });
    const activated = await here.writer.activateRepo({ did, handle: 'Alice.Example.org' });
    expect(activated).toMatchObject({ did, activated: true });
    expect(activated.rev > imported.rev).toBe(true);
    expect(await here.writer.getHead({ did })).toMatchObject({ cid: activated.cid, dataCid: imported.dataCid });
    expect(await here.writer.activateRepo({ did })).toMatchObject({ activated: false, cid: activated.cid });
    await here.writer.applyWrites({ did, writes: [post('new', 'I moved')] });
    await drainer.sweep();

    const frames = sequencer.read({ after: 0, limit: 100 }).map(({ frame }) => decodeFrame(frame));
    expect(frames.map(frame => frame.header.t)).toEqual(['#identity', '#account', '#sync', '#commit']);
    const [identity, account, sync, commit] = frames.map(frame => frame.body as Record<string, any>);
    expect(identity).toMatchObject({ did, handle: 'alice.example.org' });
    expect(account).toMatchObject({ did, active: true });
    expect(sync).toMatchObject({ did, rev: activated.rev });
    const car = await readCarWithRoot(sync!.blocks);
    expect(car.root.toString()).toBe(activated.cid);
    expect(await verifyCommitSig(decode(car.blocks.get(car.root)!) as never, here.didKey)).toBe(true);
    // Only what is written here is a new post; what came along is not.
    expect(commit).toMatchObject({ repo: did, since: activated.rev });
    expect(commit!.ops).toHaveLength(1);

    expect(await here.writer.verifyRepo({ did })).toMatchObject({ complete: true, records: 4 });
    expect((await here.writer.listRepos()).repos).toMatchObject([{ did, active: true }]);
  });

  test('an account that left can come back with what it wrote elsewhere', async () => {
    const { did, old, here } = await moving();
    await here.writer.importRepo({ did, car: pieces(await exportCar(old, did)) });
    await here.writer.activateRepo({ did });
    await here.writer.setAccountStatus({ did, active: false, status: 'deactivated' });
    await old.writer.applyWrites({ did, writes: [post('away', 'Written elsewhere')] });
    await here.writer.beginImport({ did, canonicalAccountId: ACCOUNT });
    // Held still from the first step, like an account that is new here.
    await expect(here.writer.applyWrites({ did, writes: [post('early', 'Too early')] })).rejects.toMatchObject({
      type: 'AccountDeactivated'
    });
    await expect(here.writer.setAccountStatus({ did, active: true })).rejects.toMatchObject({
      type: 'AccountDeactivated'
    });
    await here.writer.importRepo({ did, car: pieces(await exportCar(old, did)) });
    await here.writer.activateRepo({ did });
    expect(await recordCids(here, did)).toEqual(await recordCids(old, did));
    expect((await outbox(here, did)).map(row => row.kind).slice(-3)).toEqual(['#identity', '#account', '#sync']);
  });

  test('nothing is activated before a repository came over', async () => {
    const { did, here } = await moving();
    await expect(here.writer.activateRepo({ did })).rejects.toMatchObject({ code: 409 });
  });
});

test('keys are on the layers the reference implementation gives them', async () => {
  for (let i = 0; i < 300; i += 1) {
    const key = `${POST}/layer-${i}`;
    expect(keyLayer(key)).toBe(await mstUtil.leadingZerosOnHash(key));
  }
});

test('the internal endpoint takes the CAR as a stream and answers the state', async () => {
  const { did, old, here } = await moving();
  const token = 'e'.repeat(64);
  const listening = createRepoHttpServer({ writer: here.writer, token });
  await new Promise<void>(resolve => {
    listening.listen(0, '127.0.0.1', () => resolve());
  });
  try {
    const { port } = listening.address() as AddressInfo;
    const call = (method: string, route: string, headers: Record<string, string> = {}, body?: Uint8Array) =>
      new Promise<{ status?: number; json: any }>((resolve, reject) => {
        const req = http.request(
          {
            host: '127.0.0.1',
            port,
            method,
            path: `/internal/atproto/repo/${route}`,
            headers: { authorization: `Bearer ${token}`, ...headers }
          },
          res => {
            let text = '';
            res.on('data', chunk => {
              text += chunk;
            });
            res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(text) }));
          }
        );
        req.on('error', reject);
        req.end(body);
      });
    const query = `did=${encodeURIComponent(did)}`;
    const type = { 'content-type': 'application/vnd.ipld.car' };
    const car = await exportCar(old, did);
    expect((await call('POST', `importRepo?${query}`, { authorization: 'Bearer no', ...type }, car)).status).toBe(401);
    expect((await call('POST', `importRepo?${query}`, { 'content-type': 'text/plain' }, car)).status).toBe(415);
    const imported = await call(
      'POST',
      `importRepo?${query}&signingKey=${encodeURIComponent(old.didKey)}`,
      type,
      car
    );
    expect(imported).toMatchObject({ status: 200, json: { did, records: 3 } });
    expect(await call('GET', `getImportState?${query}`)).toMatchObject({ status: 200, json: { indexedRecords: 3 } });
    expect((await call('GET', `listRecordBlobs?${query}&limit=1`)).json).toMatchObject({
      blobs: [{ cid: PICTURE }],
      cursor: PICTURE
    });
  } finally {
    await new Promise<void>(resolve => {
      listening.close(() => resolve());
    });
  }
});
