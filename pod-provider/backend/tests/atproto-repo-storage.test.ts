'use strict';

// The per-Pod SQLite repository (lib/atproto-repo): commits, reads, CAR export, limits, crash and concurrency
// behaviour, the shard lock, the LRU of open files, and the internal HTTP endpoint.
//
// tests/fixtures/atproto-interop/*.json are copied unchanged from
// https://github.com/bluesky-social/atproto-interop-tests (mst/key_heights.json, mst/common_prefix.json,
// data-model/data-model-fixtures.json; CC0 1.0).

const crypto = require('node:crypto');
const fs = require('node:fs');
const http: typeof import('node:http') = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { Secp256k1Keypair } = require('@atproto/crypto');
const { decode, encode } = require('@atproto/lex-cbor');
const { cidForCbor } = require('@atproto/lex-data');
const { jsonToLex } = require('@atproto/lex-json');
const {
  MemoryBlockstore,
  Repo,
  mstUtil,
  readCarWithRoot,
  verifyDiffCar,
  verifyRepoCar,
  MST
} = require('@atproto/repo');
const signingSchema = require('../services/signing.service.mts').SigningService;
const { assertRepoDid, repoDirFor, vshardOf } = require('../lib/atproto-repo/repo-paths.mts');
const { parseShardMap, resolveRepoNode } = require('../lib/atproto-repo/repo-router.mts');
const { REPO_MIGRATIONS } = require('../lib/atproto-repo/repo-schema.mts');
const { SqliteRepoStore } = require('../lib/atproto-repo/sqlite-repo-store.mts');
const { RepoWriter, MAX_WRITES_PER_COMMIT } = require('../lib/atproto-repo/repo-writer.mts');
const { createRepoHttpServer } = require('../lib/atproto-repo/repo-http.mts');
import type { RepoHandle, SqliteRepoStoreOptions } from '../lib/atproto-repo/sqlite-repo-store.mts';
import type {
  CommitSigner,
  RepoWriter as RepoWriterType,
  RepoWriterOptions,
  WriteInput
} from '../lib/atproto-repo/repo-writer.mts';
import type { IncomingHttpHeaders, Server } from 'node:http';
import type { AddressInfo, Socket } from 'node:net';

const FIXTURES = path.join(__dirname, 'fixtures', 'atproto-interop');
const ACCOUNT = 'http://localhost:3000/alice';
const POST = 'app.bsky.feed.post';
const SECP256K1_N = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');

/** A row of a Pod file's outbox table, as the tests select it. */
interface OutboxRow {
  kind: string;
  rev: string;
  commit_cid: string;
  frame_body: Uint8Array;
  internal: string;
}

let tmpRoot: string;
beforeAll(() => {
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'atproto-repo-test-'));
});
afterAll(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

let counter = 0;
function freshDir() {
  counter += 1;
  return path.join(tmpRoot, `shard-${counter}`);
}

/** A did:plc made from a seed (24 base32 characters). */
function plcDid(seed: string) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  const bytes = crypto.createHash('sha256').update(String(seed)).digest();
  let out = '';
  for (let i = 0; i < 24; i += 1) out += alphabet[bytes[i] % 32];
  return `did:plc:${out}`;
}

async function keypairSigner() {
  const keypair = await Secp256k1Keypair.create();
  const signer: CommitSigner = {
    commitDidKey: async () => keypair.did(),
    signCommit: async ({ bytes }) => keypair.sign(bytes)
  };
  return { keypair, signer };
}

/** A signer that goes through the real signing service handlers, with a Node-generated key. */
function signingServiceSigner(did: string): CommitSigner {
  const TOKEN = 'c'.repeat(64);
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const keys = {
    privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' })
  };
  const binding = {
    canonicalAccountId: ACCOUNT,
    webId: ACCOUNT,
    atprotoSource: 'local',
    atprotoManaged: true,
    atprotoDid: did,
    atSigningKeyRef: 'commit-key',
    atRotationKeyRef: 'rotation-key',
    status: 'active'
  };
  const service = { settings: { ...signingSchema.settings, auth: { bearerToken: TOKEN } }, ...signingSchema.methods };
  const ctx = (params: Record<string, unknown>) => ({
    params,
    meta: { $headers: { authorization: `Bearer ${TOKEN}` } },
    call: async (action: string) => {
      if (action === 'identitybindings.getByCanonicalAccountId') return binding;
      if (action === 'keys.getAtprotoKeyPair') return keys;
      throw new Error(`unexpected ${action}`);
    }
  });
  return {
    commitDidKey: async ({ canonicalAccountId }) => {
      const result = await signingSchema.actions.getAtprotoPublicKey.handler.call(
        service,
        ctx({ canonicalAccountId, purpose: 'commit' })
      );
      return `did:key:${result.publicKeyMultibase}`;
    },
    signCommit: async ({ canonicalAccountId, bytes, rev }) => {
      const result = await signingSchema.actions.signAtprotoCommit.handler.call(
        service,
        ctx({ canonicalAccountId, did, rev, unsignedCommitBytesBase64: Buffer.from(bytes).toString('base64') })
      );
      return new Uint8Array(Buffer.from(result.signatureBase64Url, 'base64url'));
    }
  };
}

interface SetupOptions {
  did?: string;
  storeOptions?: Partial<SqliteRepoStoreOptions>;
  writerOptions?: Partial<RepoWriterOptions>;
  signer?: CommitSigner;
}

async function setup({ did = plcDid('alice'), storeOptions = {}, writerOptions = {}, signer }: SetupOptions = {}) {
  const store = new SqliteRepoStore({ dir: freshDir(), ...storeOptions });
  let didKey;
  let used = signer;
  if (!used) {
    const made = await keypairSigner();
    used = made.signer;
    didKey = made.keypair.did();
  } else {
    didKey = await used.commitDidKey({ did, canonicalAccountId: ACCOUNT });
  }
  const writer = new RepoWriter({ store, signer: used, ...writerOptions });
  await writer.createRepo({ did, canonicalAccountId: ACCOUNT, handle: 'alice.example.org' });
  return { store, writer, did, didKey };
}

function post(text: string, extra: Record<string, unknown> = {}) {
  return { $type: POST, text, createdAt: '2026-12-10T00:00:00.000Z', ...extra };
}

async function exportCar(writer: RepoWriterType, did: string, since?: string) {
  const stream = await writer.openCarStream({ did, since });
  const parts = [];
  for await (const chunk of stream.chunks) parts.push(chunk);
  return { car: Buffer.concat(parts), rev: stream.rev, root: stream.root };
}

function count(handle: RepoHandle, table: string) {
  return (handle.db.prepare(`SELECT count(*) AS n FROM ${table}`).get() as { n: number }).n;
}

async function expectType(promise: Promise<unknown>, type: string) {
  await expect(promise).rejects.toMatchObject({ type });
}

describe('DIDs and paths', () => {
  test('only did:plc and lower-case did:web hostnames become directories', () => {
    for (const ok of [
      'did:plc:abcdefghijklmnopqrstuvwx',
      'did:web:alice.example.org',
      'did:web:localhost.test%3A3000'
    ]) {
      expect(assertRepoDid(ok)).toBe(ok);
    }
    for (const bad of [
      'did:plc:../../../../etc/passwd',
      'did:plc:ABCDEFGHIJKLMNOPQRSTUVWX',
      'did:plc:abcdefghijklmnopqrstuvw',
      'did:web:..',
      'did:web:a..b.org',
      'did:web:example.org%2F..%2F..',
      'did:web:example.org:path',
      'did:web:Example.org',
      'did:key:zQ3shabc',
      'did:plc:abcdefghijklmnopqrstuvwx\u0000',
      `did:web:${'a'.repeat(3000)}.org`,
      null,
      42
    ]) {
      expect(() => assertRepoDid(bad)).toThrow(expect.objectContaining({ type: 'InvalidDid' }));
    }
  });

  test('a repository directory is <root>/<vshard>/<did>', () => {
    const did = 'did:plc:abcdefghijklmnopqrstuvwx';
    const root = path.join(tmpRoot, 'paths');
    expect(repoDirFor(root, did)).toBe(path.join(root, vshardOf(did), did));
    expect(vshardOf(did)).toMatch(/^[0-9a-f]{2}$/);
    expect(() => repoDirFor(root, 'did:web:..')).toThrow();
  });
});

describe('shard map and router', () => {
  test('parses ranges, refuses overlaps, leaves gaps without owner', () => {
    const map = parseShardMap('{"0":{"vshards":"00-7f"},"1":{"vshards":"80-fe","url":"http://repo-1:3100/"}}');
    expect(map.ownerOf('00').shardId).toBe('0');
    expect(map.ownerOf('fe').shardId).toBe('1');
    expect(map.ownerOf('fe').url).toBe('http://repo-1:3100');
    expect(map.ownerOf('ff')).toBeNull();
    expect(parseShardMap(undefined).ownerOf('ab').ranges).toBe('00-ff');
    expect(() => parseShardMap('{"0":"00-80","1":"80-ff"}')).toThrow(/owned by both/);
    expect(() => parseShardMap('{"0":"zz"}')).toThrow();
    expect(() => parseShardMap('[]')).toThrow();
    expect(() => parseShardMap('{"0":{"vshards":"00-ff","url":"http://u:p@h"}}')).toThrow();
  });

  test('routes to the single owner and fails closed otherwise', () => {
    const did = 'did:plc:abcdefghijklmnopqrstuvwx';
    const map = parseShardMap('{"0":"00-ff"}');
    const svc = (nodeID: string, shardId: string | null, ranges: string | null = '00-ff') => ({
      name: 'atproto-repo',
      nodeID,
      metadata: { atprotoRepo: { shardId, ranges } }
    });
    const broker = (list: ReturnType<typeof svc>[]) => ({ registry: { getServiceList: () => list } });
    expect(resolveRepoNode(broker([svc('a', null, null), svc('b', '0')]), did, map)).toBe('b');
    expect(() => resolveRepoNode(broker([svc('a', null, null)]), did, map)).toThrow(
      expect.objectContaining({ code: 503, type: 'ShardUnavailable' })
    );
    expect(() => resolveRepoNode(broker([svc('a', '0'), svc('b', '0')]), did, map)).toThrow(
      expect.objectContaining({ code: 503 })
    );
    expect(() => resolveRepoNode(broker([svc('a', '0', '00-7f')]), did, map)).toThrow(
      expect.objectContaining({ code: 503 })
    );
    const gap = parseShardMap(`{"0":"${vshardOf(did) === '00' ? '01-ff' : '00'}"}`);
    expect(() => resolveRepoNode(broker([svc('a', '0')]), did, gap)).toThrow(expect.objectContaining({ code: 503 }));
  });
});

describe('interop fixtures (bluesky-social/atproto-interop-tests)', () => {
  test('MST key heights and prefix lengths', async () => {
    for (const { key, height } of JSON.parse(fs.readFileSync(path.join(FIXTURES, 'key_heights.json'), 'utf8'))) {
      expect(await mstUtil.leadingZerosOnHash(key)).toBe(height);
    }
    for (const { left, right, len } of JSON.parse(fs.readFileSync(path.join(FIXTURES, 'common_prefix.json'), 'utf8'))) {
      expect(mstUtil.countPrefixLen(left, right)).toBe(len);
    }
  });

  test('records written with fixture keys build the expected MST layer in the SQLite storage', async () => {
    const { store, writer, did } = await setup();
    await writer.applyWrites({
      did,
      writes: [
        { action: 'create', collection: POST, rkey: '454397e440ec', value: post('a') },
        { action: 'create', collection: POST, rkey: '9adeb165882c', value: post('b') }
      ]
    });
    await store.use(did, async (handle: RepoHandle) => {
      const head = handle.storage.head();
      const repo = await Repo.load(handle.storage);
      expect(repo.cid.toString()).toBe(head!.cid);
      const mst = MST.load(handle.storage, repo.commit.data);
      // key_heights.json: app.bsky.feed.post/9adeb165882c has height 8, the other 4.
      expect(await mst.getLayer()).toBe(8);
    });
    store.close();
  });

  test('data-model fixtures: JSON → DAG-CBOR → CID, and the stored record reads back unchanged', async () => {
    const fixtures = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'data-model-fixtures.json'), 'utf8'));
    for (const fixture of fixtures) {
      const bytes = encode(jsonToLex(fixture.json));
      expect(Buffer.from(bytes).toString('base64').replace(/=+$/, '')).toBe(fixture.cbor_base64);
      expect((await cidForCbor(bytes)).toString()).toBe(fixture.cid);
    }
    const { store, writer, did } = await setup();
    const value = { $type: POST, ...fixtures[1].json };
    const result = await writer.applyWrites({
      did,
      writes: [{ action: 'create', collection: POST, rkey: 'fixture', value }]
    });
    const expectedCid = (await cidForCbor(encode(jsonToLex(value)))).toString();
    expect(result.results[0].cid).toBe(expectedCid);
    const record = await writer.getRecord({ did, collection: POST, rkey: 'fixture' });
    expect(record).toEqual({ uri: `at://${did}/${POST}/fixture`, cid: expectedCid, value });
    // The blob reference of fixture 2 is indexed with the record, in the same commit.
    await store.use(did, (handle: RepoHandle) => {
      const blobs = handle.db.prepare('SELECT blob_cid FROM record_blob').all() as { blob_cid: string }[];
      expect(blobs.map(b => b.blob_cid)).toEqual([fixtures[1].json.c.ref.$link]);
    });
    store.close();
  });
});

describe('commits', () => {
  test('genesis, creates, updates and deletes export as a CAR that verifyRepoCar accepts', async () => {
    const { store, writer, did, didKey } = await setup();
    const first = await writer.applyWrites({
      did,
      writes: Array.from({ length: 20 }, (_, i) => ({
        action: 'create',
        collection: POST,
        rkey: `r${i}`,
        value: post(`n${i}`)
      }))
    });
    await writer.applyWrites({
      did,
      writes: [
        { action: 'update', collection: POST, rkey: 'r1', value: post('changed') },
        { action: 'delete', collection: POST, rkey: 'r2' },
        {
          action: 'create',
          collection: 'app.bsky.actor.profile',
          rkey: 'self',
          value: { $type: 'app.bsky.actor.profile', displayName: 'A' }
        }
      ]
    });
    const { car, root } = await exportCar(writer, did);
    const verified = await verifyRepoCar(car, did, didKey);
    expect(verified.commit.cid.toString()).toBe(root);
    expect(verified.creates).toHaveLength(20);
    const paths = verified.creates.map((c: { collection: string; rkey: string }) => `${c.collection}/${c.rkey}`);
    expect(paths).toContain('app.bsky.actor.profile/self');
    expect(paths).not.toContain(`${POST}/r2`);
    expect(await writer.getRecord({ did, collection: POST, rkey: 'r1' })).toMatchObject({ value: { text: 'changed' } });
    const listed = await writer.listRecords({ did, collection: POST, limit: 100 });
    expect(listed.records).toHaveLength(19);
    expect(await writer.describeRepo({ did })).toMatchObject({ collections: ['app.bsky.actor.profile', POST] });
    expect(first.commit.rev < (await writer.getHead({ did })).rev).toBe(true);
    // The read-back check used by provisioning.
    expect(await writer.verifyRepo({ did })).toMatchObject({ cid: root, records: 20, complete: true });
    // Above the in-memory limit only the head commit's signature is checked.
    expect(await writer.verifyRepo({ did, maxBytes: 100 })).toMatchObject({ cid: root, complete: false });
    store.close();
  });

  test('records with identical content share a block that survives the deletion of one of them', async () => {
    const { store, writer, did, didKey } = await setup();
    await writer.applyWrites({
      did,
      writes: [
        { action: 'create', collection: POST, rkey: 'a', value: post('same') },
        { action: 'create', collection: POST, rkey: 'b', value: post('same') }
      ]
    });
    await writer.applyWrites({ did, writes: [{ action: 'delete', collection: POST, rkey: 'a' }] });
    expect(await writer.getRecord({ did, collection: POST, rkey: 'b' })).toMatchObject({ value: { text: 'same' } });
    await verifyRepoCar((await exportCar(writer, did)).car, did, didKey);
    store.close();
  });

  test('the outbox row holds since, prevData, op.prev and the commit CAR', async () => {
    const { store, writer, did } = await setup();
    await writer.applyWrites({ did, writes: [{ action: 'create', collection: POST, rkey: 'x', value: post('1') }] });
    const before = await writer.getHead({ did });
    const result = await writer.applyWrites({
      did,
      writes: [{ action: 'update', collection: POST, rkey: 'x', value: post('2') }],
      internal: { canonicalRefId: 'ap:note:1' }
    });
    await store.use(did, async (handle: RepoHandle) => {
      const rows = handle.db
        .prepare('SELECT kind, rev, commit_cid, frame_body, internal FROM outbox ORDER BY id')
        .all() as OutboxRow[];
      expect(rows.map(r => r.kind)).toEqual(['#identity', '#account', '#commit', '#commit', '#commit']);
      const last = rows[rows.length - 1]!;
      const frame = decode(last.frame_body);
      expect(frame.repo).toBe(did);
      expect(frame.rev).toBe(result.commit.rev);
      expect(frame.since).toBe(before.rev);
      expect(frame.commit.toString()).toBe(result.commit.cid);
      expect(frame.prevData.toString()).toBe(before.dataCid);
      expect(frame.ops).toHaveLength(1);
      expect(frame.ops[0].action).toBe('update');
      expect(frame.ops[0].prev).toBeDefined();
      expect(frame.ops[0].cid.toString()).toBe(result.results[0].cid);
      const { root, blocks } = await readCarWithRoot(frame.blocks);
      expect(root.toString()).toBe(result.commit.cid);
      expect(blocks.has(frame.ops[0].cid)).toBe(true);
      expect(JSON.parse(last.internal)).toMatchObject({ since: before.rev, meta: { canonicalRefId: 'ap:note:1' } });
      // Not drained in Phase 1a.
      expect(count(handle, 'outbox')).toBe(5);
    });
    store.close();
  });
});

describe('signing boundary', () => {
  test('commits signed through the signing service are low-S and verify', async () => {
    const did = plcDid('signing');
    const signer = signingServiceSigner(did);
    const signatures: Uint8Array[] = [];
    const sign = signer.signCommit;
    signer.signCommit = async input => {
      const sig = await sign(input);
      signatures.push(sig);
      return sig;
    };
    const { store, writer, didKey } = await setup({ did, signer });
    for (let i = 0; i < 15; i += 1) {
      await writer.applyWrites({
        did,
        writes: [{ action: 'create', collection: POST, rkey: `s${i}`, value: post(`${i}`) }]
      });
    }
    await verifyRepoCar((await exportCar(writer, did)).car, did, didKey);
    expect(signatures).toHaveLength(16); // genesis + 15 commits
    for (const sig of signatures) {
      expect(sig).toHaveLength(64);
      expect(BigInt(`0x${Buffer.from(sig.slice(32)).toString('hex')}`) <= SECP256K1_N >> 1n).toBe(true);
    }
    // The head commit block carries the same kind of signature.
    await store.use(did, (handle: RepoHandle) => {
      const head = handle.storage.head();
      const block = handle.db.prepare('SELECT content FROM repo_block WHERE cid = ?').get(head!.cid) as {
        content: Uint8Array;
      };
      expect(Buffer.from(decode(block.content).sig)).toEqual(Buffer.from(signatures[signatures.length - 1]!));
    });
    store.close();
  });

  test('a high-S or wrong-key signature is refused and nothing is written', async () => {
    const { keypair, signer } = await keypairSigner();
    const { store, writer, did } = await setup({ signer });
    const head = await writer.getHead({ did });
    signer.signCommit = async ({ bytes }) => {
      const sig = Buffer.from(await keypair.sign(bytes));
      const s = BigInt(`0x${sig.subarray(32).toString('hex')}`);
      return new Uint8Array(
        Buffer.concat([sig.subarray(0, 32), Buffer.from((SECP256K1_N - s).toString(16).padStart(64, '0'), 'hex')])
      );
    };
    await expectType(
      writer.applyWrites({ did, writes: [{ action: 'create', collection: POST, value: post('x') }] }),
      'CommitSignatureInvalid'
    );
    const other = await Secp256k1Keypair.create();
    signer.signCommit = async ({ bytes }) => other.sign(bytes);
    await expectType(
      writer.applyWrites({ did, writes: [{ action: 'create', collection: POST, value: post('x') }] }),
      'CommitSignatureInvalid'
    );
    expect(await writer.getHead({ did })).toEqual(head);
    expect(writer.lockedKeys()).toBe(0);
    store.close();
  });

  test('the repository file holds no key material', async () => {
    const did = plcDid('nokeys');
    const { store, writer } = await setup({ did, signer: signingServiceSigner(did) });
    await writer.applyWrites({ did, writes: [{ action: 'create', collection: POST, value: post('x') }] });
    const dir = repoDirFor(store.dir, did);
    for (const file of fs.readdirSync(dir)) {
      const text = fs.readFileSync(path.join(dir, file)).toString('latin1');
      expect(text).not.toMatch(/PRIVATE KEY|privateKeyPem/);
    }
    store.close();
  });
});

describe('write checks', () => {
  let ctx: Awaited<ReturnType<typeof setup>>;
  beforeAll(async () => {
    ctx = await setup({ did: plcDid('checks') });
  });
  afterAll(() => ctx.store.close());

  test('limits: more than 200 writes, records over 1 MB, commits over 2 MB', async () => {
    const { writer, did } = ctx;
    const many = Array.from({ length: MAX_WRITES_PER_COMMIT + 1 }, (_, i) => ({
      action: 'create',
      collection: POST,
      rkey: `m${i}`,
      value: post('m')
    }));
    await expectType(writer.applyWrites({ did, writes: many }), 'InvalidRequest');
    await expect(writer.applyWrites({ did, writes: many.slice(0, 200) })).resolves.toBeDefined();
    await expectType(
      writer.applyWrites({ did, writes: [{ action: 'create', collection: POST, value: post('x'.repeat(1_000_001)) }] }),
      'RecordTooLarge'
    );
    const big = (i: number) => ({
      action: 'create',
      collection: POST,
      rkey: `big${i}`,
      value: post(String(i).repeat(900_000))
    });
    await expectType(writer.applyWrites({ did, writes: [big(1), big(2), big(3)] }), 'CommitTooLarge');
  });

  test('$type must equal the collection; floats, bad keys, bad NSIDs and duplicate paths are refused', async () => {
    const { writer, did } = ctx;
    const bad = [
      [{ action: 'create', collection: POST, value: { $type: 'app.bsky.feed.like', text: 'x' } }],
      [{ action: 'create', collection: POST, value: { text: 'no type' } }],
      [{ action: 'create', collection: POST, value: post('x', { score: 1.5 }) }],
      [{ action: 'create', collection: POST, rkey: '../x', value: post('x') }],
      [{ action: 'create', collection: 'not an nsid', value: post('x') }],
      [{ action: 'upsert', collection: POST, value: post('x') }],
      [
        { action: 'create', collection: POST, rkey: 'dup', value: post('x') },
        { action: 'create', collection: POST, rkey: 'dup', value: post('y') }
      ],
      [null],
      ['not a write'],
      [[{ action: 'create', collection: POST, value: post('x') }]]
    ];
    for (const writes of bad) await expectType(writer.applyWrites({ did, writes }), 'InvalidRequest');
    await expectType(writer.applyWrites({ did, writes: [] }), 'InvalidRequest');
  });

  test('swap errors and missing or existing records', async () => {
    const { writer, did } = ctx;
    const created = await writer.applyWrites({
      did,
      writes: [{ action: 'create', collection: POST, rkey: 'sw', value: post('1') }]
    });
    await expectType(
      writer.applyWrites({
        did,
        swapCommit: 'bafyreinotthehead',
        writes: [{ action: 'delete', collection: POST, rkey: 'sw' }]
      }),
      'InvalidSwap'
    );
    await expectType(
      writer.applyWrites({
        did,
        writes: [{ action: 'update', collection: POST, rkey: 'sw', value: post('2'), swapRecord: 'bafyreiother' }]
      }),
      'InvalidSwap'
    );
    await expectType(
      writer.applyWrites({ did, writes: [{ action: 'delete', collection: POST, rkey: 'sw', swapRecord: null }] }),
      'InvalidSwap'
    );
    await expectType(
      writer.applyWrites({ did, writes: [{ action: 'create', collection: POST, rkey: 'sw', value: post('again') }] }),
      'InvalidRequest'
    );
    await expectType(
      writer.applyWrites({ did, writes: [{ action: 'update', collection: POST, rkey: 'none', value: post('x') }] }),
      'RecordNotFound'
    );
    await expectType(
      writer.applyWrites({ did, writes: [{ action: 'delete', collection: POST, rkey: 'none' }] }),
      'RecordNotFound'
    );
    const updated = await writer.applyWrites({
      did,
      swapCommit: (await writer.getHead({ did })).cid,
      writes: [{ action: 'update', collection: POST, rkey: 'sw', value: post('2'), swapRecord: created.results[0].cid }]
    });
    expect(updated.results[0].cid).not.toBe(created.results[0].cid);
    expect(writer.lockedKeys()).toBe(0);
  });
});

describe('one record per subject', () => {
  const FOLLOW = 'app.bsky.graph.follow';
  const bob = plcDid('bob');
  const carol = plcDid('carol');
  const dan = plcDid('dan');
  const create = (subject: string, rkey: string): WriteInput => ({
    action: 'create',
    collection: FOLLOW,
    rkey,
    value: { $type: FOLLOW, subject, createdAt: '2026-12-10T00:00:00.000Z' }
  });
  const uriOf = (did: string, rkey: string) => `at://${did}/${FOLLOW}/${rkey}`;
  const followsOf = async (writer: RepoWriterType, did: string) =>
    (await writer.listRecords({ did, collection: FOLLOW, limit: 100 })).records
      .map(record => [record.uri.split('/').pop(), (record.value as { subject: string }).subject])
      .sort();

  /** Copies as they were left before the check: both creates in one commit are the caller's own and are kept. */
  const leaveCopies = (writer: RepoWriterType, did: string) =>
    writer.applyWrites({ did, writes: [create(bob, 'b1'), create(bob, 'b2'), create(bob, 'b3'), create(carol, 'c1')] });

  test('a new follow replaces the earlier record of the same account, in the same commit', async () => {
    const { store, writer, did, didKey } = await setup();
    await writer.applyWrites({ did, writes: [create(bob, 'b1'), create(carol, 'c1')] });
    const outboxRows = () => store.use(did, (handle: RepoHandle) => count(handle, 'outbox'));
    const outboxBefore = await outboxRows();
    const request = { did, idempotencyKey: 'follow-bob', writes: [create(bob, 'b2')] };
    const result = await writer.applyWrites(request);
    expect(result.results).toEqual([expect.objectContaining({ action: 'create', uri: uriOf(did, 'b2') })]);
    expect(result.removed).toEqual([uriOf(did, 'b1')]);
    expect(await followsOf(writer, did)).toEqual([
      ['b2', bob],
      ['c1', carol]
    ]);
    expect(await outboxRows()).toBe(outboxBefore + 1);
    expect(await writer.applyWrites(request)).toEqual(result);
    const { car, root } = await exportCar(writer, did);
    const { blocks } = await readCarWithRoot(car);
    const verified = await verifyRepoCar(car, did, didKey);
    expect(blocks.has(root)).toBe(true);
    expect(verified.creates.map((write: { rkey: string }) => write.rkey).sort()).toEqual(['b2', 'c1']);
    store.close();
  });

  test('the next follow clears copies left from before, keeping the oldest', async () => {
    const { store, writer, did } = await setup();
    await leaveCopies(writer, did);
    const result = await writer.applyWrites({ did, writes: [create(dan, 'd1')] });
    expect(result.results).toHaveLength(1);
    expect(result.removed).toEqual([uriOf(did, 'b2'), uriOf(did, 'b3')]);
    expect(await followsOf(writer, did)).toEqual([
      ['b1', bob],
      ['c1', carol],
      ['d1', dan]
    ]);
    store.close();
  });

  test('an unfollow and writes to other collections remove nothing else', async () => {
    const { store, writer, did } = await setup();
    await leaveCopies(writer, did);
    const unfollow = await writer.applyWrites({ did, writes: [{ action: 'delete', collection: FOLLOW, rkey: 'b1' }] });
    const posted = await writer.applyWrites({
      did,
      writes: [{ action: 'create', collection: POST, value: post('x') }]
    });
    expect(unfollow).not.toHaveProperty('removed');
    expect(posted).not.toHaveProperty('removed');
    expect((await followsOf(writer, did)).map(([rkey]) => rkey)).toEqual(['b2', 'b3', 'c1']);
    store.close();
  });

  test('a commit stays within the write limit; the rest goes with the next follow', async () => {
    const { store, writer, did } = await setup();
    await writer.applyWrites({
      did,
      writes: Array.from({ length: MAX_WRITES_PER_COMMIT }, (_, i) => create(bob, `b${String(i).padStart(3, '0')}`))
    });
    const first = await writer.applyWrites({ did, writes: [create(carol, 'c1')] });
    expect(first.removed).toHaveLength(MAX_WRITES_PER_COMMIT - 1);
    expect(await followsOf(writer, did)).toEqual([
      ['b000', bob],
      ['c1', carol]
    ]);
    const full = await writer.applyWrites({
      did,
      writes: Array.from({ length: MAX_WRITES_PER_COMMIT }, (_, i) => create(plcDid(`p${i}`), `p${i}`))
    });
    expect(full).not.toHaveProperty('removed');
    store.close();
  });

  test('likes, reposts, blocks and block lists follow the same rule, each on its own', async () => {
    const { store, writer, did } = await setup();
    const target = `at://${bob}/${POST}/3kpost`;
    const ref = (uri: string) => ({ uri, cid: 'bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454' });
    const cases: [string, unknown, unknown][] = [
      ['app.bsky.feed.like', ref(target), ref(`${target}2`)],
      ['app.bsky.feed.repost', ref(target), ref(`${target}2`)],
      ['app.bsky.graph.block', bob, carol],
      ['app.bsky.graph.listblock', `at://${bob}/app.bsky.graph.list/l1`, `at://${bob}/app.bsky.graph.list/l12`]
    ];
    const write = (collection: string, rkey: string, subject: unknown) =>
      writer.applyWrites({
        did,
        writes: [
          {
            action: 'create',
            collection,
            rkey,
            value: { $type: collection, subject, createdAt: '2026-12-10T00:00:00.000Z' }
          }
        ]
      });
    for (const [collection, subject, other] of cases) {
      expect(await write(collection, 'a', subject)).not.toHaveProperty('removed');
      expect(await write(collection, 'other', other)).not.toHaveProperty('removed');
      expect((await write(collection, 'b', subject)).removed).toEqual([`at://${did}/${collection}/a`]);
      const { records } = await writer.listRecords({ did, collection });
      expect(records.map((record: { uri: string }) => record.uri.split('/').pop()).sort()).toEqual(['b', 'other']);
    }
    store.close();
  });

  test('quoting the same post twice keeps both posts', async () => {
    const { store, writer, did } = await setup();
    const embed = { $type: 'app.bsky.embed.record', record: { uri: `at://${bob}/${POST}/3kpost`, cid: 'bafyx' } };
    for (const text of ['first', 'second']) {
      await writer.applyWrites({ did, writes: [{ action: 'create', collection: POST, value: post(text, { embed }) }] });
    }
    expect((await writer.listRecords({ did, collection: POST })).records).toHaveLength(2);
    store.close();
  });
});

describe('concurrency, crashes and idempotency', () => {
  test('8 concurrent writes with the same swapCommit: exactly one wins', async () => {
    const { store, writer, did, didKey } = await setup();
    const head = await writer.getHead({ did });
    const outcomes = await Promise.allSettled(
      Array.from({ length: 8 }, (_, i) =>
        writer.applyWrites({
          did,
          swapCommit: head.cid,
          writes: [{ action: 'create', collection: POST, rkey: `c${i}`, value: post(`${i}`) }]
        })
      )
    );
    expect(outcomes.filter(o => o.status === 'fulfilled')).toHaveLength(1);
    const rejected = outcomes.filter(o => o.status === 'rejected');
    expect(rejected).toHaveLength(7);
    for (const r of rejected) expect(r.reason.type).toBe('InvalidSwap');
    expect(writer.lockedKeys()).toBe(0);
    const verified = await verifyRepoCar((await exportCar(writer, did)).car, did, didKey);
    expect(verified.creates).toHaveLength(1);
    store.close();
  });

  test('concurrent writes without swapCommit are serialised and all land', async () => {
    const { store, writer, did, didKey } = await setup();
    await Promise.all(
      Array.from({ length: 8 }, (_, i) =>
        writer.applyWrites({
          did,
          writes: [{ action: 'create', collection: POST, rkey: `p${i}`, value: post(`${i}`) }]
        })
      )
    );
    expect((await verifyRepoCar((await exportCar(writer, did)).car, did, didKey)).creates).toHaveLength(8);
    store.close();
  });

  test('a crash inside the transaction leaves nothing behind', async () => {
    let fail = true;
    const { store, writer, did } = await setup({
      writerOptions: {
        faultInjection: stage => {
          if (fail && stage === 'inside-transaction') throw new Error('simulated crash');
        }
      }
    });
    const before = await store.use(did, (handle: RepoHandle) => ({
      head: handle.storage.head(),
      blocks: count(handle, 'repo_block'),
      records: count(handle, 'record'),
      outbox: count(handle, 'outbox'),
      receipts: count(handle, 'write_receipt')
    }));
    const request = {
      did,
      idempotencyKey: 'k1',
      writes: [{ action: 'create', collection: POST, rkey: 'crash', value: post('x') }]
    };
    await expect(writer.applyWrites(request)).rejects.toThrow('simulated crash');
    const after = await store.use(did, (handle: RepoHandle) => ({
      head: handle.storage.head(),
      blocks: count(handle, 'repo_block'),
      records: count(handle, 'record'),
      outbox: count(handle, 'outbox'),
      receipts: count(handle, 'write_receipt')
    }));
    expect(after).toEqual(before);
    fail = false;
    await expect(writer.applyWrites(request)).resolves.toMatchObject({ results: [{ action: 'create' }] });
    expect(writer.lockedKeys()).toBe(0);
    store.close();
  });

  test('a crash after the commit: the commit and its outbox row are kept, and a retry replays the receipt', async () => {
    let fail = true;
    const { store, writer, did } = await setup({
      writerOptions: {
        faultInjection: stage => {
          if (fail && stage === 'after-commit') throw new Error('crash after commit');
        }
      }
    });
    const request = {
      did,
      idempotencyKey: 'once',
      writes: [{ action: 'create', collection: POST, rkey: 'kept', value: post('x') }]
    };
    await expect(writer.applyWrites(request)).rejects.toThrow('crash after commit');
    const head = await writer.getHead({ did });
    fail = false;
    const replay = await writer.applyWrites(request);
    expect(replay.commit).toEqual({ cid: head.cid, rev: head.rev });
    expect(await writer.getHead({ did })).toEqual(head);
    await store.use(did, (handle: RepoHandle) => {
      expect(
        (handle.db.prepare('SELECT count(*) AS n FROM outbox WHERE commit_cid = ?').get(head.cid) as { n: number }).n
      ).toBe(1);
    });
    store.close();
  });

  test('idempotency: a replay returns the stored result; the same key for another request is refused', async () => {
    const { store, writer, did } = await setup();
    const request = {
      did,
      idempotencyKey: 'evt-1',
      writes: [{ action: 'create', collection: POST, value: post('x') }]
    };
    const first = await writer.applyWrites(request);
    const second = await writer.applyWrites(request);
    expect(second).toEqual(first);
    expect((await writer.listRecords({ did, collection: POST })).records).toHaveLength(1);
    await expectType(
      writer.applyWrites({ ...request, writes: [{ action: 'create', collection: POST, value: post('other') }] }),
      'IdempotencyKeyReused'
    );
    store.close();
  });
});

describe('files, migrations and open handles', () => {
  test('one process per shard directory: a second store on the same directory is refused', async () => {
    const dir = freshDir();
    const store = new SqliteRepoStore({ dir });
    expect(() => new SqliteRepoStore({ dir })).toThrow(expect.objectContaining({ type: 'ShardUnavailable' }));
    store.close();
    const again = new SqliteRepoStore({ dir });
    again.close();
  });

  test('pending migrations run on open; a file newer than the code is refused', async () => {
    const dir = freshDir();
    const did = plcDid('migrate');
    const { signer } = await keypairSigner();
    let store = new SqliteRepoStore({ dir });
    await new RepoWriter({ store, signer }).createRepo({ did, canonicalAccountId: ACCOUNT });
    store.close();
    const next = REPO_MIGRATIONS.length + 1;
    const v2 = [
      ...REPO_MIGRATIONS,
      { version: next, sql: 'CREATE TABLE IF NOT EXISTS extra (id INTEGER PRIMARY KEY);' }
    ];
    store = new SqliteRepoStore({ dir, migrations: v2 });
    await store.use(did, (handle: RepoHandle) => {
      expect(
        (handle.db.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get() as { value: string }).value
      ).toBe(String(next));
      expect(handle.db.prepare("SELECT name FROM sqlite_master WHERE name = 'extra'").get()).toBeTruthy();
      expect(handle.storage.head()).toBeTruthy();
    });
    store.close();
    store = new SqliteRepoStore({ dir });
    await expectType(
      store.use(did, () => null),
      'RepoSchemaTooNew'
    );
    store.close();
    // pod.json maps the file to its Pod.
    expect(JSON.parse(fs.readFileSync(path.join(repoDirFor(dir, did), 'pod.json'), 'utf8'))).toMatchObject({
      did,
      canonicalAccountId: ACCOUNT,
      schemaVersion: REPO_MIGRATIONS.length
    });
  });

  test('pragmas: WAL, synchronous=FULL, foreign keys', async () => {
    const { store, did } = await setup();
    await store.use(did, (handle: RepoHandle) => {
      expect(handle.db.pragma('journal_mode', { simple: true })).toBe('wal');
      expect(handle.db.pragma('synchronous', { simple: true })).toBe(2);
      expect(handle.db.pragma('foreign_keys', { simple: true })).toBe(1);
    });
    store.close();
  });

  test('LRU: under load at most maxOpen files stay open, evicted files reopen, idle files close', async () => {
    let now = Date.now();
    const { signer, keypair } = await keypairSigner();
    const store = new SqliteRepoStore({ dir: freshDir(), maxOpen: 4, idleCloseMs: 5000, now: () => now });
    const writer = new RepoWriter({ store, signer });
    const dids = Array.from({ length: 16 }, (_, i) => plcDid(`lru${i}`));
    for (const did of dids) await writer.createRepo({ did, canonicalAccountId: ACCOUNT });
    expect(store.openCount()).toBeLessThanOrEqual(4);
    await Promise.all(
      dids.flatMap(did =>
        [0, 1, 2].map(i =>
          writer.applyWrites({ did, writes: [{ action: 'create', collection: POST, rkey: `l${i}`, value: post(did) }] })
        )
      )
    );
    expect(store.openCount()).toBeLessThanOrEqual(4);
    for (const did of dids) {
      const verified = await verifyRepoCar((await exportCar(writer, did)).car, did, keypair.did());
      expect(verified.creates).toHaveLength(3);
    }
    expect(store.openCount()).toBeGreaterThan(0);
    now += 6000;
    store.closeIdle();
    expect(store.openCount()).toBe(0);
    store.close();
  });

  test('deleteRepo removes the directory, the index row and open handle, and remembers the deletion', async () => {
    const { store, writer, did } = await setup();
    await writer.applyWrites({ did, writes: [{ action: 'create', collection: POST, value: post('bye') }] });
    const head = await writer.getHead({ did });
    const dir = repoDirFor(store.dir, did);
    expect(fs.existsSync(dir)).toBe(true);
    expect(store.indexedAccount(did)).toBe(ACCOUNT);
    expect(await writer.deleteRepo({ did })).toMatchObject({ deleted: true, lastRev: head.rev });
    expect(fs.existsSync(dir)).toBe(false);
    expect(store.indexedAccount(did)).toBeNull();
    expect(store.deletedRepos()).toEqual([expect.objectContaining({ did, lastRev: head.rev })]);
    await expectType(writer.getHead({ did }), 'RepoNotFound');
    expect(await writer.deleteRepo({ did })).toMatchObject({ deleted: false });
    store.close();
  });

  test('a deletion interrupted half-way (pod.json already removed) can be retried', async () => {
    const { store, writer, did } = await setup();
    await writer.applyWrites({ did, writes: [{ action: 'create', collection: POST, value: post('bye') }] });
    const head = await writer.getHead({ did });
    const dir = repoDirFor(store.dir, did);
    store.close();
    // The first attempt remembered the deletion, then stopped after removing pod.json but not repo.sqlite.
    const first = new SqliteRepoStore({ dir: store.dir });
    await new RepoWriter({ store: first, signer: {} }).deleteRepo({ did }).catch(() => undefined);
    first.close();
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'repo.sqlite'), 'left over');
    const again = new SqliteRepoStore({ dir: store.dir });
    expect(await new RepoWriter({ store: again, signer: {} }).deleteRepo({ did })).toMatchObject({ deleted: true });
    expect(fs.existsSync(dir)).toBe(false);
    expect(again.deletedRepos()).toEqual([expect.objectContaining({ did, lastRev: head.rev })]);
    again.close();

    // The same with a real file whose pod.json is gone.
    const other = await setup({ did: plcDid('half-deleted') });
    const otherDir = repoDirFor(other.store.dir, other.did);
    other.store.close();
    fs.rmSync(path.join(otherDir, 'pod.json'));
    const reopened = new SqliteRepoStore({ dir: other.store.dir });
    await expect(new RepoWriter({ store: reopened, signer: {} }).deleteRepo({ did: other.did })).resolves.toMatchObject(
      {
        deleted: true
      }
    );
    expect(fs.existsSync(otherDir)).toBe(false);
    reopened.close();
  });

  test('no file is opened while a repository directory is being removed', async () => {
    const { store, writer, did } = await setup();
    const realRm = fs.promises.rm;
    let unblock!: () => void;
    const gate = new Promise<void>(resolve => {
      unblock = resolve;
    });
    let removing!: () => void;
    const started = new Promise<void>(resolve => {
      removing = resolve;
    });
    const spy = jest.spyOn(fs.promises, 'rm').mockImplementation(async (...args) => {
      removing();
      await gate;
      return realRm(...args);
    });
    try {
      const deletion = writer.deleteRepo({ did });
      await started;
      // A read during the removal must not open (and keep) a handle on the file being removed.
      await expect(writer.getHead({ did })).rejects.toMatchObject({ code: 503 });
      unblock();
      await expect(deletion).resolves.toMatchObject({ deleted: true });
    } finally {
      spy.mockRestore();
    }
    expect(store.openCount()).toBe(0);
    await expectType(writer.getHead({ did }), 'RepoNotFound');
    store.close();
  });
});

describe('getRepo', () => {
  test('since: only blocks after that revision, which verifyDiffCar applies to the older repository', async () => {
    const { store, writer, did, didKey } = await setup();
    await writer.applyWrites({
      did,
      writes: Array.from({ length: 30 }, (_, i) => ({
        action: 'create',
        collection: POST,
        rkey: `a${i}`,
        value: post(`${i}`)
      }))
    });
    const atA = await exportCar(writer, did);
    const older = new MemoryBlockstore();
    const { root, blocks } = await readCarWithRoot(atA.car);
    await older.putMany(blocks, atA.rev);
    const repoA = await Repo.load(older, root);
    await writer.applyWrites({ did, writes: [{ action: 'update', collection: POST, rkey: 'a3', value: post('new') }] });
    await writer.applyWrites({
      did,
      writes: [
        { action: 'delete', collection: POST, rkey: 'a4' },
        { action: 'create', collection: POST, rkey: 'b1', value: post('b') }
      ]
    });
    const diff = await exportCar(writer, did, atA.rev);
    expect(diff.car.length).toBeLessThan(atA.car.length);
    const verified = await verifyDiffCar(repoA, diff.car, did, didKey);
    const writes = verified.writes.map((w: { action: string; rkey: string }) => `${w.action} ${w.rkey}`).sort();
    expect(writes).toEqual(['create b1', 'delete a4', 'update a3']);
    const none = await exportCar(writer, did, diff.rev);
    expect((await readCarWithRoot(none.car)).blocks.size).toBe(0);
    await expectType(writer.openCarStream({ did, since: 'not-a-tid' }), 'InvalidRequest');
    store.close();
  });

  test('a stream is a consistent snapshot while writes go on, and releases its connection', async () => {
    const { store, writer, did, didKey } = await setup({ writerOptions: { streamPageSize: 3 } });
    await writer.applyWrites({
      did,
      writes: Array.from({ length: 40 }, (_, i) => ({
        action: 'create',
        collection: POST,
        rkey: `s${i}`,
        value: post(`${i}`)
      }))
    });
    const stream = await writer.openCarStream({ did });
    const parts = [];
    let wrote = false;
    for await (const chunk of stream.chunks) {
      parts.push(chunk);
      if (!wrote && parts.length === 5) {
        wrote = true;
        await writer.applyWrites({ did, writes: [{ action: 'delete', collection: POST, rkey: 's1' }] });
      }
    }
    const verified = await verifyRepoCar(Buffer.concat(parts), did, didKey);
    expect(verified.commit.cid.toString()).toBe(stream.root);
    expect(verified.creates).toHaveLength(40);
    // An abandoned stream frees its slot too.
    const abandoned = await writer.openCarStream({ did });
    await abandoned.chunks.return(undefined);
    const limited = new RepoWriter({
      store,
      signer: { commitDidKey: async () => didKey, signCommit: async () => new Uint8Array() },
      maxConcurrentStreams: 1
    });
    const held = await limited.openCarStream({ did });
    await expectType(limited.openCarStream({ did }), 'RepoBusy');
    for await (const chunk of held.chunks) void chunk;
    await expect(limited.openCarStream({ did })).resolves.toBeDefined();
    store.close();
  });

  test('a stream abandoned before its first chunk frees its slot and the Pod at once', async () => {
    const { store, writer, did } = await setup({ writerOptions: { maxConcurrentStreams: 1 } });
    const unread = await writer.openCarStream({ did });
    await unread.chunks.return(undefined);
    // The slot is free again.
    const next = await writer.openCarStream({ did });
    // A Node Readable over it, destroyed with an error before it was read (what a failed transfer does).
    const { Readable } = require('node:stream');
    const readable = Readable.from(next.chunks);
    readable.on('error', () => undefined);
    readable.destroy(new Error('transfer failed'));
    await new Promise(resolve => readable.once('close', resolve));
    const last = await writer.openCarStream({ did });
    await last.chunks.return(undefined);
    await expect(writer.deleteRepo({ did })).resolves.toMatchObject({ deleted: true });
    store.close();
  });
});

/** What request() below resolves with. */
interface HttpReply {
  status: number | undefined;
  headers: IncomingHttpHeaders;
  body: Buffer;
}

describe('internal HTTP endpoint', () => {
  const TOKEN = 'd'.repeat(64);
  let ctx: Awaited<ReturnType<typeof setup>>;
  let server: Server;
  let base: string;

  beforeAll(async () => {
    ctx = await setup({ did: plcDid('http') });
    server = createRepoHttpServer({ writer: ctx.writer, token: TOKEN, maxBodyBytes: 64 * 1024 });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/internal/atproto/repo`;
  });
  afterAll(async () => {
    await new Promise(resolve => server.close(resolve));
    ctx.store.close();
  });

  function request(
    method: string,
    url: string,
    { token = TOKEN, body, raw }: { token?: string | null; body?: unknown; raw?: boolean } = {}
  ) {
    return new Promise<HttpReply>((resolve, reject) => {
      const headers: Record<string, string> = {};
      if (token) headers.authorization = `Bearer ${token}`;
      let payload;
      if (body !== undefined) {
        payload = Buffer.from(raw ? (body as string) : JSON.stringify(body));
        headers['content-type'] = 'application/json';
      }
      const req = http.request(url, { method, headers }, res => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
      });
      req.on('error', reject);
      req.end(payload);
    });
  }

  test('refuses requests without the internal token', async () => {
    const did = encodeURIComponent(ctx.did);
    expect((await request('GET', `${base}/getHead?did=${did}`, { token: null })).status).toBe(401);
    expect((await request('GET', `${base}/getHead?did=${did}`, { token: 'wrong' })).status).toBe(401);
    const open = createRepoHttpServer({ writer: ctx.writer, token: '' });
    await new Promise(resolve => open.listen(0, '127.0.0.1', resolve));
    const res = await request(
      'GET',
      `http://127.0.0.1:${open.address().port}/internal/atproto/repo/getHead?did=${did}`
    );
    expect(res.status).toBe(503);
    await new Promise(resolve => open.close(resolve));
  });

  test('applyWrites, reads and a streamed getRepo', async () => {
    const did = encodeURIComponent(ctx.did);
    const write = await request('POST', `${base}/applyWrites`, {
      body: { did: ctx.did, writes: [{ action: 'create', collection: POST, rkey: 'h1', value: post('over http') }] }
    });
    expect(write.status).toBe(200);
    const result = JSON.parse(write.body.toString());
    const record = await request('GET', `${base}/getRecord?did=${did}&collection=${POST}&rkey=h1`);
    expect(JSON.parse(record.body.toString())).toMatchObject({
      cid: result.results[0].cid,
      value: { text: 'over http' }
    });
    const list = await request('GET', `${base}/listRecords?did=${did}&collection=${POST}&limit=10`);
    expect(JSON.parse(list.body.toString()).records).toHaveLength(1);
    const car = await request('GET', `${base}/getRepo?did=${did}`);
    expect(car.status).toBe(200);
    expect(car.headers['content-type']).toBe('application/vnd.ipld.car');
    expect(car.headers['atproto-repo-rev']).toBe(result.commit.rev);
    await verifyRepoCar(car.body, ctx.did, ctx.didKey);
    const missing = await request('GET', `${base}/getRecord?did=${did}&collection=${POST}&rkey=nope`);
    expect(missing.status).toBe(404);
    expect(JSON.parse(missing.body.toString()).error).toBe('RecordNotFound');
    const badDid = await request('GET', `${base}/getHead?did=did:web:..`);
    expect(badDid.status).toBe(400);
    const tooBig = await request('POST', `${base}/applyWrites`, { body: 'x'.repeat(70 * 1024), raw: true });
    expect(tooBig.status).toBe(413);
  });

  test('getRepo releases its export when the client left before the stream started', async () => {
    const one = await setup({ did: plcDid('http-gone'), writerOptions: { maxConcurrentStreams: 1 } });
    let clientGone!: () => void;
    const gone = new Promise<void>(resolve => {
      clientGone = resolve;
    });
    let opening!: () => void;
    const asked = new Promise<void>(resolve => {
      opening = resolve;
    });
    // The export opens only once the client has hung up.
    const slowWriter = {
      openCarStream: async (input: { did: string; since?: string }) => {
        opening();
        await gone;
        return one.writer.openCarStream(input);
      }
    };
    const slow = createRepoHttpServer({ writer: slowWriter, token: TOKEN });
    slow.on('connection', (socket: Socket) => socket.on('close', () => clientGone()));
    await new Promise(resolve => slow.listen(0, '127.0.0.1', resolve));
    const req = http.request(
      `http://127.0.0.1:${slow.address().port}/internal/atproto/repo/getRepo?did=${encodeURIComponent(one.did)}`,
      { headers: { authorization: `Bearer ${TOKEN}` } }
    );
    req.on('error', () => undefined);
    req.end();
    await asked;
    req.destroy();
    await gone;
    // The handler must give the export back: its only slot is free again soon after.
    let reopened = null;
    for (let i = 0; i < 50 && !reopened; i += 1) {
      await new Promise(resolve => setTimeout(resolve, 20));
      reopened = await one.writer.openCarStream({ did: one.did }).catch(() => null);
    }
    expect(reopened).not.toBeNull();
    await reopened.chunks.return(undefined);
    slow.closeAllConnections?.();
    await new Promise(resolve => slow.close(resolve));
    one.store.close();
  });
});
