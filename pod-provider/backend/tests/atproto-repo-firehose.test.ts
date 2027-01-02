'use strict';

// Phase 3: the firehose sequencer, the outbox drainer of a shard, account lifecycle events, the bootstrap of existing
// repositories, and the internal sync reads (events, listRepos, getRepoStatus, getRecordProof).
//
// Every emitted frame is decoded and checked against the com.atproto.sync.subscribeRepos lexicon (Sync 1.1); every
// #commit is verified with @atproto/repo: the signed commit is in its blocks, its signature verifies, and inverting
// its ops on the MST of its blocks gives prevData.

const crypto: typeof import('node:crypto') = require('node:crypto');
const fs: typeof import('node:fs') = require('node:fs');
const http: typeof import('node:http') = require('node:http');
const os: typeof import('node:os') = require('node:os');
const path: typeof import('node:path') = require('node:path');
const { Secp256k1Keypair }: typeof import('@atproto/crypto') = require('@atproto/crypto');
const { decode, encode }: typeof import('@atproto/lex-cbor') = require('@atproto/lex-cbor');
const { isCid, parseCid }: typeof import('@atproto/lex-data') = require('@atproto/lex-data');
const {
  MemoryBlockstore,
  MST,
  readCarWithRoot,
  verifyCommitSig,
  verifyProofs,
  verifyRecords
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
  decodeFrame,
  encodeFrame
}: typeof import('../lib/atproto-repo/sequencer.mts') = require('../lib/atproto-repo/sequencer.mts');
const {
  RemoteSequencer,
  fromWire,
  readSequencerConfig,
  resolveSequencerNode,
  toWire
}: typeof import('../lib/atproto-repo/sequencer-client.mts') = require('../lib/atproto-repo/sequencer-client.mts');
const {
  createRepoHttpServer
}: typeof import('../lib/atproto-repo/repo-http.mts') = require('../lib/atproto-repo/repo-http.mts');
import type { IncomingHttpHeaders, Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Commit } from '@atproto/repo';
import type { OutboxDrainerOptions } from '../lib/atproto-repo/outbox-drainer.mts';
import type { RepoCaller, RepoServiceMetadata, RouterBroker } from '../lib/atproto-repo/repo-router.mts';
import type { RepoHead } from '../lib/atproto-repo/sqlite-repo-store.mts';
import type { Database } from '../lib/atproto-repo/repo-schema.mts';
import type { EventSequencer, SequenceEvent } from '../lib/atproto-repo/sequencer.mts';

type SqliteRepoStoreInstance = InstanceType<typeof SqliteRepoStore>;
type RepoWriterInstance = InstanceType<typeof RepoWriter>;
type OutboxDrainerInstance = InstanceType<typeof OutboxDrainer>;
type SqliteEventSequencerInstance = InstanceType<typeof SqliteEventSequencer>;

/** A shard as setup() makes it; with `sequencer: false`, no sequencer and no drainer. */
interface Shard<Sequenced extends boolean = true> {
  dir: string;
  store: SqliteRepoStoreInstance;
  writer: RepoWriterInstance;
  seq: Sequenced extends true ? SqliteEventSequencerInstance : null;
  drainer: Sequenced extends true ? OutboxDrainerInstance : null;
  didKey: string;
  close: () => void;
}
interface SetupOptions {
  sequencer?: boolean;
  drainerOptions?: Partial<OutboxDrainerOptions>;
  wrapSequencer?: (seq: SqliteEventSequencerInstance) => EventSequencer;
}
/**
 * A frame as allFrames() and parseFrames() decode it. The body is decoded DAG-CBOR, which the tests read field by
 * field as the subscribeRepos lexicon describes each frame type.
 */
interface DecodedFrame {
  seq: number;
  header: ReturnType<typeof decodeFrame>['header'];
  body: Record<string, any>;
}
/** A count(*) row. */
interface CountRow {
  n: number;
}
type Statement = ReturnType<Database['prepare']>;
type AuthInternalSchema = typeof import('../services/auth-internal.service.mts').AuthInternalService;
type AuthInternalThis = ThisParameterType<AuthInternalSchema['methods']['_auth']>;
type AuthInternalContext = Parameters<AuthInternalSchema['methods']['_auth']>[0];
/** A row of a repository file's outbox. */
interface OutboxRow {
  id: number;
  kind: string;
  rev: string | null;
  commit_cid: string | null;
  frame_body: Uint8Array;
  internal: string;
  created_at: string;
}
/** An answer of the internal HTTP server. */
interface HttpAnswer {
  status: number | undefined;
  headers: IncomingHttpHeaders;
  body: Buffer;
}

const ACCOUNT = 'http://localhost:3000/alice';
const POST = 'app.bsky.feed.post';
const TOKEN = 'f'.repeat(64);

let tmpRoot: string;
beforeAll(() => {
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'atproto-firehose-test-'));
});
afterAll(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

let counter = 0;
function freshDir() {
  counter += 1;
  return path.join(tmpRoot, `shard-${counter}`);
}

function plcDid(seed: string) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  const bytes = crypto.createHash('sha256').update(String(seed)).digest();
  let out = '';
  for (let i = 0; i < 24; i += 1) out += alphabet[bytes[i]! % 32];
  return `did:plc:${out}`;
}

function post(text: string) {
  return { $type: POST, text, createdAt: '2026-12-12T00:00:00.000Z' };
}

/** A shard with its writer; a sequencer and drainer unless `sequencer: false`. */
async function setup(options: SetupOptions & { sequencer: false }): Promise<Shard<false>>;
async function setup(options?: SetupOptions): Promise<Shard>;
async function setup({ sequencer = true, drainerOptions = {}, wrapSequencer }: SetupOptions = {}): Promise<
  Shard<boolean>
> {
  const dir = freshDir();
  const store = new SqliteRepoStore({ dir });
  const keypair = await Secp256k1Keypair.create();
  const didKey = keypair.did();
  const writer = new RepoWriter({
    store,
    signer: { commitDidKey: async () => didKey, signCommit: async ({ bytes }) => keypair.sign(bytes) }
  });
  let seq: SqliteEventSequencerInstance | null = null;
  let drainer: OutboxDrainerInstance | null = null;
  if (sequencer) {
    seq = new SqliteEventSequencer({ file: path.join(dir, 'sequencer.sqlite') });
    drainer = new OutboxDrainer({
      store,
      sequencer: wrapSequencer ? wrapSequencer(seq) : seq,
      shardId: '0',
      sweepMs: 3_600_000,
      ...drainerOptions
    });
    writer.events = {
      onCommit: did => drainer!.wake(did),
      afterDelete: () => drainer!.wake()
    };
    await drainer.start();
  }
  const close = () => {
    drainer?.stop();
    seq?.close();
    store.close();
  };
  return { dir, store, writer, seq, drainer, didKey, close };
}

/** Wait until every pending DID is drained. */
async function settle(ctx: Shard) {
  await ctx.drainer.sweep();
  for (const did of ctx.store.pendingDids()) await ctx.drainer.drainDid(did);
}

function allFrames(seq: SqliteEventSequencerInstance): DecodedFrame[] {
  return seq.read({ after: 0, limit: 100000, maxBytes: Infinity }).map(({ seq: n, frame }) => {
    const { header, body } = decodeFrame(frame);
    return { seq: n, header, body };
  });
}

const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const TID_RE = /^[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}$/;

/** Check a decoded frame against the subscribeRepos lexicon. */
function expectLexiconFrame({ seq, header, body }: DecodedFrame) {
  expect(Object.keys(header).sort()).toEqual(['op', 't']);
  expect(header.op).toBe(1);
  expect(body.seq).toBe(seq);
  expect(body.time).toMatch(ISO_RE);
  switch (header.t) {
    case '#commit': {
      const keys = ['blobs', 'blocks', 'commit', 'ops', 'rebase', 'repo', 'rev', 'seq', 'since', 'time', 'tooBig'];
      if (body.prevData !== undefined) keys.push('prevData');
      expect(Object.keys(body).sort()).toEqual(keys.sort());
      expect(body.rebase).toBe(false);
      expect(body.tooBig).toBe(false);
      expect(body.repo).toMatch(/^did:/);
      expect(isCid(body.commit)).toBe(true);
      expect(body.rev).toMatch(TID_RE);
      expect(body.since === null || TID_RE.test(body.since)).toBe(true);
      expect(body.blocks).toBeInstanceOf(Uint8Array);
      expect(body.blobs).toEqual([]);
      expect(Array.isArray(body.ops)).toBe(true);
      expect(body.ops.length).toBeLessThanOrEqual(200);
      for (const op of body.ops) {
        expect(['create', 'update', 'delete']).toContain(op.action);
        expect(op.path).toMatch(/^[a-zA-Z0-9.-]+\/[^/]+$/);
        if (op.action === 'delete') expect(op.cid).toBeNull();
        else expect(isCid(op.cid)).toBe(true);
        if (op.action === 'create') expect(op.prev).toBeUndefined();
        else expect(isCid(op.prev)).toBe(true);
      }
      if (body.since !== null) expect(isCid(body.prevData)).toBe(true);
      break;
    }
    case '#sync':
      expect(Object.keys(body).sort()).toEqual(['blocks', 'did', 'rev', 'seq', 'time']);
      expect(body.blocks).toBeInstanceOf(Uint8Array);
      expect(body.rev).toMatch(TID_RE);
      break;
    case '#identity':
      expect(Object.keys(body).every(k => ['seq', 'did', 'time', 'handle'].includes(k))).toBe(true);
      expect(body.did).toMatch(/^did:/);
      break;
    case '#account':
      expect(Object.keys(body).every(k => ['seq', 'did', 'time', 'active', 'status'].includes(k))).toBe(true);
      expect(typeof body.active).toBe('boolean');
      if (body.active) expect(body.status).toBeUndefined();
      else
        expect(['takendown', 'suspended', 'deleted', 'deactivated', 'desynchronized', 'throttled']).toContain(
          body.status
        );
      break;
    default:
      throw new Error(`unexpected frame type ${header.t}`);
  }
}

/**
 * Verify a #commit as a Sync 1.1 relay does: the signed commit block is in `blocks` and is the CAR root, its
 * signature verifies, its data is the MST of the blocks, and inverting the ops on that MST gives prevData.
 */
async function verifyCommitFrame(body: Record<string, any>, didKey: string) {
  const { root, blocks } = await readCarWithRoot(body.blocks);
  expect(root.equals(body.commit)).toBe(true);
  const commitBytes = blocks.get(body.commit);
  expect(commitBytes).toBeDefined();
  // A signed commit, as the checks below verify.
  const commit = decode(commitBytes!) as unknown as Commit;
  expect(commit.did).toBe(body.repo);
  expect(commit.rev).toBe(body.rev);
  expect(commit.version).toBe(3);
  expect(await verifyCommitSig(commit, didKey)).toBe(true);
  if (body.prevData === undefined) return commit;
  const storage = new MemoryBlockstore(blocks);
  let mst = MST.load(storage, commit.data);
  for (const op of [...body.ops].reverse()) {
    if (op.action === 'create') {
      expect((await mst.get(op.path))!.equals(op.cid)).toBe(true);
      mst = await mst.delete(op.path);
    } else if (op.action === 'update') {
      expect((await mst.get(op.path))!.equals(op.cid)).toBe(true);
      mst = await mst.update(op.path, op.prev);
    } else {
      expect(await mst.get(op.path)).toBeNull();
      mst = await mst.add(op.path, op.prev);
    }
  }
  expect((await mst.getPointer()).equals(body.prevData)).toBe(true);
  return commit;
}

describe('sequencer', () => {
  test('frames are a DAG-CBOR header and body; a resend answers the first seq; bad events are refused', async () => {
    const dir = freshDir();
    fs.mkdirSync(dir, { recursive: true });
    const seq = new SqliteEventSequencer({ file: path.join(dir, 'sequencer.sqlite') });
    const did = plcDid('seq');
    const identity: SequenceEvent = {
      did,
      kind: '#identity',
      eventId: 'e1',
      body: encode({ did, handle: 'a.example.org', extra: 1 })
    };
    const [first] = await seq.append([identity]);
    expect(first).toBe(1);
    expect(await seq.append([identity])).toEqual([1]);
    const frames = allFrames(seq);
    expect(frames).toHaveLength(1);
    expectLexiconFrame(frames[0]!);
    // Only the lexicon's fields are kept.
    expect(frames[0]!.body).toEqual({ seq: 1, did, handle: 'a.example.org', time: expect.stringMatching(ISO_RE) });
    expect(await seq.hasEvents(did)).toBe(true);
    expect(await seq.hasEvents(plcDid('other'))).toBe(false);
    for (const bad of [
      { did, kind: '#identity', body: encode({ did }) },
      { did, kind: '#identity', eventId: 'e2', body: encode({ did: plcDid('x') }) },
      { did, kind: '#account', eventId: 'e3', body: encode({ did, active: false, status: 'gone' }) },
      { did, kind: '#account', eventId: 'e4', body: encode({ did, active: 'yes' }) },
      { did, kind: '#commit', eventId: 'e5', body: encode({ repo: did }) },
      { did, kind: '#info', eventId: 'e6', body: encode({ did }) },
      { did, kind: '#identity', eventId: 'e7', body: new Uint8Array([0xff]) }
      // Deliberately invalid events, one of them of a kind that does not exist.
    ] as SequenceEvent[]) {
      await expect(seq.append([bad])).rejects.toMatchObject({ type: 'InvalidRequest' });
    }
    // A refused batch sequences none of its events.
    await expect(
      seq.append([
        { did, kind: '#identity', eventId: 'ok', body: encode({ did }) },
        { did, kind: '#identity', body: encode({ did }) }
      ])
    ).rejects.toMatchObject({ type: 'InvalidRequest' });
    expect(seq.range()).toEqual({ head: 1, oldest: 1 });
    expect(await seq.getMeta('k')).toBeNull();
    await seq.setMeta('k', 'v');
    expect(await seq.getMeta('k')).toBe('v');
    expect(Buffer.from(encodeFrame('#identity', { did, seq: 1, time: 't' })).length).toBeGreaterThan(0);
    seq.close();
  });

  test('a persisted sequencer restart preserves replay bytes, deduplication and wakes reconnecting readers', async () => {
    const dir = freshDir();
    fs.mkdirSync(dir, { recursive: true });
    const file = path.join(dir, 'sequencer.sqlite');
    const did = plcDid('restart-replay');
    const event = (i: number): SequenceEvent => ({
      did,
      kind: '#identity',
      eventId: `restart-${i}`,
      body: encode({ did, handle: `h${i}.example.org` })
    });
    let seq = new SqliteEventSequencer({ file });
    try {
      expect(await seq.append([event(1), event(2), event(3)])).toEqual([1, 2, 3]);
      const before = seq.read({ after: 1, limit: 10 }).map(f => Buffer.from(f.frame));
      await seq.setMeta('restart-proof', 'checkpoint');
      const waiting = seq.waitForNewer(3, 10000);
      seq.close();
      await expect(waiting).resolves.toBe(false);
      expect(seq.waiting()).toBe(0);
      seq = new SqliteEventSequencer({ file });
      expect(seq.range()).toEqual({ head: 3, oldest: 1 });
      expect(await seq.getMeta('restart-proof')).toBe('checkpoint');
      expect(seq.read({ after: 1, limit: 10 }).map(f => Buffer.from(f.frame))).toEqual(before);
      expect(await seq.append([event(2)])).toEqual([2]);
      const readers = Array.from({ length: 8 }, () => seq.waitForNewer(3, 10000));
      const cancelled = new AbortController();
      const abandoned = seq.waitForNewer(3, 10000, cancelled.signal);
      cancelled.abort();
      await expect(abandoned).resolves.toBe(false);
      expect(await seq.append([event(4), event(5)])).toEqual([4, 5]);
      expect(await Promise.all(readers)).toEqual(Array(8).fill(true));
      expect(seq.waiting()).toBe(0);
      expect(seq.read({ after: 3, limit: 10 }).map(f => f.seq)).toEqual([4, 5]);
      expect(seq.range()).toEqual({ head: 5, oldest: 1 });
    } finally {
      seq.close();
    }
  });

  test('retention sweeps old rows and never reuses a seq; reads are capped by limit and bytes', async () => {
    const dir = freshDir();
    fs.mkdirSync(dir, { recursive: true });
    let now = Date.parse('2026-12-01T00:00:00Z');
    const seq = new SqliteEventSequencer({
      file: path.join(dir, 'sequencer.sqlite'),
      retentionHours: 72,
      now: () => now
    });
    const did = plcDid('retention');
    const ev = (i: number): SequenceEvent => ({
      did,
      kind: '#identity',
      eventId: `r${i}`,
      body: encode({ did, time: '2026-12-01T00:00:00.000Z' })
    });
    await seq.append([ev(1), ev(2), ev(3)]);
    now += 73 * 3600 * 1000;
    await seq.append([ev(4)]);
    expect(seq.sweep()).toBe(3);
    expect(seq.range()).toEqual({ head: 4, oldest: 4 });
    expect(await seq.append([ev(5)])).toEqual([5]);
    expect(seq.read({ after: 0, limit: 1 }).map(f => f.seq)).toEqual([4]);
    expect(seq.read({ after: 0, limit: 10, maxBytes: 1 }).map(f => f.seq)).toEqual([4]);
    now += 73 * 3600 * 1000;
    seq.sweep();
    expect(seq.range()).toEqual({ head: 5, oldest: 6 });
    expect(await seq.append([ev(6)])).toEqual([6]);
    seq.close();
  });

  test('the remote client sends bodies as base64 and fails closed without exactly one owner', async () => {
    const event: SequenceEvent = {
      did: plcDid('wire'),
      kind: '#identity',
      eventId: 'w',
      body: encode({ did: plcDid('wire') })
    };
    expect(fromWire(JSON.parse(JSON.stringify(toWire(event))))).toEqual({ ...event, rev: null, commitCid: null });
    // Services as the registry lists them, with only the metadata the sequencer lookup reads.
    const services: { name: string; nodeID: string; metadata: { atprotoRepo: Partial<RepoServiceMetadata> } }[] = [];
    const broker = { registry: { getServiceList: () => services } } as unknown as RouterBroker;
    expect(() => resolveSequencerNode(broker, '0')).toThrow(expect.objectContaining({ type: 'SequencerUnavailable' }));
    services.push({ name: 'atproto-repo', nodeID: 'n1', metadata: { atprotoRepo: { shardId: '0', sequencer: true } } });
    services.push({
      name: 'atproto-repo',
      nodeID: 'n2',
      metadata: { atprotoRepo: { shardId: '1', sequencer: false } }
    });
    expect(resolveSequencerNode(broker, '0')).toBe('n1');
    const calls: [string, string | undefined][] = [];
    const remote = new RemoteSequencer({
      broker,
      // A caller that answers sequencerAppend.
      caller: {
        call: async (action: string, params: Record<string, unknown>, opts?: { nodeID?: string }) => (
          calls.push([action, opts!.nodeID]),
          { seqs: [7] }
        )
      } as unknown as RepoCaller,
      shardId: '0'
    });
    expect(await remote.append([event])).toEqual([7]);
    expect(calls).toEqual([['atproto-repo.sequencerAppend', 'n1']]);
    services.push({ name: 'atproto-repo', nodeID: 'n3', metadata: { atprotoRepo: { shardId: '0', sequencer: true } } });
    expect(() => resolveSequencerNode(broker, '0')).toThrow(/ambiguous/);
  });

  test('configuration: on by default, ATPROTO_SEQUENCER=false turns it off', () => {
    expect(readSequencerConfig({})).toEqual({ enabled: true, shardId: '0', retentionHours: 72 });
    expect(readSequencerConfig({ ATPROTO_SEQUENCER: 'false' }).enabled).toBe(false);
    expect(readSequencerConfig({ ATPROTO_SEQUENCER_SHARD: '1', ATPROTO_SEQUENCER_RETENTION_HOURS: '24' })).toEqual({
      enabled: true,
      shardId: '1',
      retentionHours: 24
    });
    expect(() => readSequencerConfig({ ATPROTO_SEQUENCER_RETENTION_HOURS: '-1' })).toThrow(/positive/);
  });
});

describe('drainer and lifecycle', () => {
  test('signup, commits and deletion become lexicon frames; every #commit verifies and inverts to prevData', async () => {
    const ctx = await setup();
    const did = plcDid('alice');
    const genesis = await ctx.writer.createRepo({ did, canonicalAccountId: ACCOUNT, handle: 'alice.example.org' });
    const c1 = await ctx.writer.applyWrites({
      did,
      writes: [
        { action: 'create', collection: POST, rkey: 'a', value: post('one') },
        { action: 'create', collection: POST, rkey: 'b', value: post('two') }
      ]
    });
    const c2 = await ctx.writer.applyWrites({
      did,
      writes: [
        { action: 'update', collection: POST, rkey: 'a', value: post('one, edited') },
        { action: 'delete', collection: POST, rkey: 'b' },
        {
          action: 'create',
          collection: 'app.bsky.feed.like',
          rkey: 'l1',
          value: {
            $type: 'app.bsky.feed.like',
            createdAt: '2026-12-12T00:00:00.000Z',
            subject: { uri: `at://${did}/${POST}/a`, cid: c1.results[0]!.cid }
          }
        }
      ]
    });
    await settle(ctx);
    let frames = allFrames(ctx.seq);
    for (const frame of frames) expectLexiconFrame(frame);
    expect(frames.map(f => f.header.t)).toEqual(['#identity', '#account', '#commit', '#sync', '#commit', '#commit']);
    expect(frames[0]!.body).toMatchObject({ did, handle: 'alice.example.org' });
    expect(frames[1]!.body).toMatchObject({ did, active: true });
    // Genesis: a #commit with no ops and a #sync of the same commit.
    expect(frames[2]!.body).toMatchObject({ repo: did, rev: genesis.rev, since: null, ops: [] });
    expect(frames[2]!.body.prevData).toBeUndefined();
    expect(frames[3]!.body).toMatchObject({ did, rev: genesis.rev });
    const syncCar = await readCarWithRoot(frames[3]!.body.blocks);
    expect(syncCar.root.toString()).toBe(genesis.cid);
    expect(syncCar.blocks.size).toBe(1);
    expect(await verifyCommitSig(decode(syncCar.blocks.get(syncCar.root)!) as unknown as Commit, ctx.didKey)).toBe(
      true
    );
    // Commits: since is the previous rev, prevData the previous data, ops carry prev; each verifies and inverts.
    expect(frames[4]!.body).toMatchObject({ rev: c1.commit.rev, since: genesis.rev });
    expect(frames[5]!.body).toMatchObject({ rev: c2.commit.rev, since: c1.commit.rev });
    expect(frames[5]!.body.ops.map((o: { action: string }) => o.action)).toEqual(['update', 'delete', 'create']);
    expect(frames[5]!.body.ops[0].prev.toString()).toBe(c1.results[0]!.cid);
    expect(frames[5]!.body.ops[1].prev.toString()).toBe(c1.results[1]!.cid);
    let previousData = null;
    for (const frame of frames.filter(f => f.header.t === '#commit')) {
      const commit = await verifyCommitFrame(frame.body, ctx.didKey);
      if (previousData) expect(frame.body.prevData.equals(previousData)).toBe(true);
      previousData = commit.data;
    }
    // The outbox is empty and the DID is no longer pending.
    await ctx.store.use(did, h =>
      expect((h.db.prepare('SELECT count(*) AS n FROM outbox').get() as CountRow).n).toBe(0)
    );
    expect(ctx.store.pendingDids()).toEqual([]);

    // Handle change and deactivation go through the same outbox, in order.
    await ctx.writer.emitIdentity({ did, handle: 'Alice2.Example.org' });
    await ctx.writer.setAccountStatus({ did, active: false, status: 'deactivated' });
    expect(await ctx.writer.getRepoStatus({ did })).toEqual({
      did,
      active: false,
      status: 'deactivated',
      rev: c2.commit.rev
    });
    // Whoever asks may not know yet: the repository itself takes no more writes.
    await expect(
      ctx.writer.applyWrites({
        did,
        writes: [{ action: 'create', collection: POST, rkey: 'late', value: { $type: POST, text: 'late' } }]
      } as never)
    ).rejects.toMatchObject({ type: 'AccountDeactivated' });
    await ctx.writer.setAccountStatus({ did, active: true });
    await expect(ctx.writer.setAccountStatus({ did, active: false, status: 'deleted' })).rejects.toMatchObject({
      type: 'InvalidRequest'
    });
    await settle(ctx);
    frames = allFrames(ctx.seq);
    expect(frames.slice(6).map(f => [f.header.t, f.body.handle ?? f.body.status ?? f.body.active])).toEqual([
      ['#identity', 'alice2.example.org'],
      ['#account', 'deactivated'],
      ['#account', true]
    ]);

    // Deletion does not wait for the outbox: a commit not yet sequenced is dropped, superseded by #account deleted.
    const events = ctx.writer.events;
    ctx.writer.events = { ...events, onCommit: () => undefined }; // no wake: the row is still queued at deletion
    await ctx.writer.applyWrites({ did, writes: [{ action: 'delete', collection: POST, rkey: 'a' }] });
    ctx.writer.events = events;
    await ctx.store.use(did, h =>
      expect((h.db.prepare('SELECT count(*) AS n FROM outbox').get() as CountRow).n).toBe(1)
    );
    const before = allFrames(ctx.seq).length;
    await ctx.writer.deleteRepo({ did });
    await ctx.drainer.drainDeleted();
    await settle(ctx);
    frames = allFrames(ctx.seq);
    for (const frame of frames) expectLexiconFrame(frame);
    expect(frames.slice(before).map(f => f.header.t)).toEqual(['#account']);
    expect(frames[frames.length - 1]!.body).toMatchObject({ did, active: false, status: 'deleted' });
    expect(ctx.store.pendingDids()).toEqual([]);
    expect(ctx.store.deletedRepos()).toEqual([]);
    // Sent once.
    await ctx.drainer.drainDeleted();
    expect(allFrames(ctx.seq)).toHaveLength(frames.length);
    await expect(ctx.writer.getRepoStatus({ did })).rejects.toMatchObject({ type: 'RepoNotFound' });
    ctx.close();
  });

  test('a custom feed an account publishes reaches relays like any other record', async () => {
    const ctx = await setup();
    const did = plcDid('feedmaker');
    const collection = 'app.bsky.feed.generator';
    const feed = {
      $type: collection,
      did: 'did:web:feeds.example.org',
      displayName: 'Porch birds',
      description: 'Seen this week',
      acceptsInteractions: true,
      createdAt: '2026-12-27T21:00:00.000Z'
    };
    await ctx.writer.createRepo({ did, canonicalAccountId: ACCOUNT, handle: 'maker.example.org' });
    const { results } = await ctx.writer.applyWrites({
      did,
      writes: [{ action: 'create', collection, rkey: 'porch-birds', value: feed }]
    });
    await settle(ctx);
    const frame = allFrames(ctx.seq).at(-1)!;
    expectLexiconFrame(frame);
    expect(frame.body.ops).toMatchObject([{ action: 'create', path: `${collection}/porch-birds` }]);
    await verifyCommitFrame(frame.body, ctx.didKey);
    const { blocks } = await readCarWithRoot(frame.body.blocks);
    expect(decode(blocks.get(parseCid(results[0]!.cid!))!)).toEqual(feed);
  });

  test('a crash between the sequencer and the outbox deletion, and duplicate drains, give one seq per event', async () => {
    let failAfterAppend = 0;
    const ctx = await setup({
      wrapSequencer: seq => ({
        append: async events => {
          const seqs = await seq.append(events);
          if (failAfterAppend > 0) {
            failAfterAppend -= 1;
            throw new Error('crash after append');
          }
          return seqs;
        },
        hasEvents: did => seq.hasEvents(did),
        getMeta: key => seq.getMeta(key),
        setMeta: (key, value) => seq.setMeta(key, value)
      })
    });
    const did = plcDid('crash');
    failAfterAppend = 1;
    await ctx.writer.createRepo({ did, canonicalAccountId: ACCOUNT, handle: 'crash.example.org' });
    await settle(ctx).catch(() => undefined);
    // The rows are still in the outbox and the DID still pending: drained again, and again concurrently.
    failAfterAppend = 1;
    await ctx.drainer.drainDid(did).catch(() => undefined);
    for (let i = 0; i < 5; i += 1) {
      await ctx.writer.applyWrites({
        did,
        writes: [{ action: 'create', collection: POST, rkey: `r${i}`, value: post(`${i}`) }]
      });
    }
    await Promise.all([ctx.drainer.drainDid(did), ctx.drainer.drainDid(did), settle(ctx)]);
    const frames = allFrames(ctx.seq);
    expect(frames.map(f => f.header.t)).toEqual([
      '#identity',
      '#account',
      '#commit',
      '#sync',
      '#commit',
      '#commit',
      '#commit',
      '#commit',
      '#commit'
    ]);
    expect(frames.map(f => f.seq)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
    ctx.close();
  });

  test('frames of each DID keep their commit order while DIDs commit concurrently', async () => {
    const ctx = await setup();
    const dids = [plcDid('o1'), plcDid('o2'), plcDid('o3')];
    for (const did of dids)
      await ctx.writer.createRepo({
        did,
        canonicalAccountId: `${ACCOUNT}-${did}`,
        handle: `${did.slice(8, 14)}.example.org`
      });
    await Promise.all(
      dids.flatMap(did =>
        Array.from({ length: 6 }, (_, i) =>
          ctx.writer.applyWrites({
            did,
            writes: [{ action: 'create', collection: POST, rkey: `k${i}`, value: post(`${i}`) }]
          })
        )
      )
    );
    await settle(ctx);
    const frames = allFrames(ctx.seq);
    for (const did of dids) {
      const commits = frames.filter(f => f.header.t === '#commit' && f.body.repo === did);
      expect(commits).toHaveLength(7);
      for (let i = 1; i < commits.length; i += 1) {
        expect(commits[i]!.body.since).toBe(commits[i - 1]!.body.rev);
        expect(commits[i]!.body.rev > commits[i - 1]!.body.rev).toBe(true);
        expect(commits[i]!.seq > commits[i - 1]!.seq).toBe(true);
      }
    }
    ctx.close();
  });

  test('bootstrap: repositories from before the sequencer get #identity, #account and #sync at their head, once', async () => {
    // Repositories written with no sequencer (as testr1 on staging): their outbox holds rows never drained.
    const before = await setup({ sequencer: false });
    const dids: [string, string] = [plcDid('b1'), plcDid('b2')];
    for (const did of dids) {
      await before.writer.createRepo({
        did,
        canonicalAccountId: `${ACCOUNT}-${did}`,
        handle: `${did.slice(8, 14)}.example.org`
      });
      await before.writer.applyWrites({
        did,
        writes: [{ action: 'create', collection: POST, rkey: 'x', value: post('x') }]
      });
    }
    await before.writer.setAccountStatus({ did: dids[1], active: false, status: 'takendown' });
    const heads: Record<string, RepoHead> = {};
    for (const did of dids) heads[did] = await before.writer.getHead({ did });
    const dir = before.dir;
    before.store.close();

    const store = new SqliteRepoStore({ dir });
    const seq = new SqliteEventSequencer({ file: path.join(dir, 'sequencer.sqlite') });
    const drainer = new OutboxDrainer({
      store,
      sequencer: seq,
      shardId: '0',
      sweepMs: 3_600_000,
      resolveHandle: async did => (did === dids[0] ? 'renamed.example.org' : null)
    });
    await drainer.start();
    const frames = allFrames(seq);
    for (const frame of frames) expectLexiconFrame(frame);
    expect(frames.map(f => [f.header.t, f.body.did])).toEqual(
      [...dids].sort().flatMap(did => [
        ['#identity', did],
        ['#account', did],
        ['#sync', did]
      ])
    );
    const byDid = (did: string) => frames.filter(f => f.body.did === did);
    // The binding's handle, else the one the repository was created with.
    expect(byDid(dids[0])[0]!.body.handle).toBe('renamed.example.org');
    expect(byDid(dids[1])[0]!.body.handle).toBe(`${dids[1].slice(8, 14)}.example.org`);
    expect(byDid(dids[0])[1]!.body).toMatchObject({ active: true });
    expect(byDid(dids[1])[1]!.body).toMatchObject({ active: false, status: 'takendown' });
    for (const did of dids) {
      const sync = byDid(did)[2]!.body;
      expect(sync.rev).toBe(heads[did]!.rev);
      const car = await readCarWithRoot(sync.blocks);
      expect(car.root.toString()).toBe(heads[did]!.cid);
      await store.use(did, h => expect((h.db.prepare('SELECT count(*) AS n FROM outbox').get() as CountRow).n).toBe(0));
    }
    expect(await seq.getMeta('bootstrap:0')).toMatch(ISO_RE);
    drainer.stop();

    // A second start bootstraps nothing again.
    const again = new OutboxDrainer({ store, sequencer: seq, shardId: '0', sweepMs: 3_600_000 });
    await again.start();
    expect(allFrames(seq)).toHaveLength(frames.length);
    expect(await again.bootstrap()).toBeNull();
    again.stop();
    seq.close();
    store.close();
  });

  test('a repository that already has frames is not bootstrapped; commits during the bootstrap wait for it', async () => {
    const dir = freshDir();
    const store = new SqliteRepoStore({ dir });
    const keypair = await Secp256k1Keypair.create();
    const writer = new RepoWriter({
      store,
      signer: { commitDidKey: async () => keypair.did(), signCommit: async ({ bytes }) => keypair.sign(bytes) }
    });
    const did = plcDid('early');
    await writer.createRepo({ did, canonicalAccountId: ACCOUNT, handle: 'early.example.org' });
    const seq = new SqliteEventSequencer({ file: path.join(dir, 'sequencer.sqlite') });
    await seq.append([{ did, kind: '#identity', eventId: 'pre', body: encode({ did }) }]);
    const drainer = new OutboxDrainer({ store, sequencer: seq, shardId: '0', sweepMs: 3_600_000 });
    writer.events = { onCommit: d => drainer.wake(d) };
    // Woken before the bootstrap: nothing is drained yet.
    await writer.applyWrites({ did, writes: [{ action: 'create', collection: POST, rkey: 'x', value: post('x') }] });
    expect(seq.range().head).toBe(1);
    await drainer.start();
    // Not bootstrapped (it has a frame), so its outbox is drained as is: from its creation on.
    expect(allFrames(seq).map(f => f.header.t)).toEqual([
      '#identity',
      '#identity',
      '#account',
      '#commit',
      '#sync',
      '#commit'
    ]);
    drainer.stop();
    seq.close();
    store.close();
  });
});

/** A sequencer wrapper that records each append and can refuse or fail some of them. */
function scriptedSequencer(
  seq: SqliteEventSequencerInstance,
  {
    refuse = () => false,
    down = () => false
  }: { refuse?: (event: SequenceEvent) => boolean; down?: () => boolean } = {}
) {
  const calls: { events: SequenceEvent[]; refused: boolean }[] = [];
  return {
    calls,
    append: async (events: SequenceEvent[]) => {
      if (down()) throw Object.assign(new Error('sequencer unavailable'), { code: 503, type: 'SequencerUnavailable' });
      const refused = events.find(refuse);
      calls.push({ events, refused: Boolean(refused) });
      if (refused) throw Object.assign(new Error('refused by validation'), { code: 400, type: 'InvalidRequest' });
      return seq.append(events);
    },
    hasEvents: (did: string) => (down() ? Promise.reject(new Error('down')) : seq.hasEvents(did)),
    getMeta: (key: string) => (down() ? Promise.reject(new Error('down')) : seq.getMeta(key)),
    setMeta: (key: string, value: string) => seq.setMeta(key, value)
  };
}

/** Run writes with no drainer wake, so they wait in the outbox. */
async function quietly<T>(ctx: Shard, fn: () => Promise<T>): Promise<T> {
  const events = ctx.writer.events;
  ctx.writer.events = { ...events, onCommit: () => undefined };
  try {
    return await fn();
  } finally {
    ctx.writer.events = events;
  }
}

describe('drainer limits and failures', () => {
  test('bootstrap announces the account status as of its snapshot, not the listed page', async () => {
    const before = await setup({ sequencer: false });
    const did = plcDid('status-race');
    await before.writer.createRepo({ did, canonicalAccountId: ACCOUNT, handle: 'race.example.org' });
    const dir = before.dir;
    before.store.close();

    const store = new SqliteRepoStore({ dir });
    const keypair = await Secp256k1Keypair.create();
    const writer = new RepoWriter({
      store,
      signer: { commitDidKey: async () => keypair.did(), signCommit: async ({ bytes }) => keypair.sign(bytes) }
    });
    const seq = new SqliteEventSequencer({ file: path.join(dir, 'sequencer.sqlite') });
    let raced = false;
    const drainer = new OutboxDrainer({
      store,
      sequencer: {
        append: events => seq.append(events),
        // The status changes after the page was listed and before the outbox snapshot.
        hasEvents: async d => {
          if (!raced) {
            raced = true;
            await writer.setAccountStatus({ did, active: false, status: 'takendown' });
          }
          return seq.hasEvents(d);
        },
        getMeta: key => seq.getMeta(key),
        setMeta: (key, value) => seq.setMeta(key, value)
      },
      shardId: '0',
      sweepMs: 3_600_000
    });
    await drainer.start();
    expect(raced).toBe(true);
    const accounts = allFrames(seq).filter(f => f.header.t === '#account');
    expect(accounts).toHaveLength(1);
    expect(accounts[0]!.body).toMatchObject({ did, active: false, status: 'takendown' });
    drainer.stop();
    seq.close();
    store.close();
  });

  test('rows acknowledged after the repository was deleted and created again never delete the new rows', async () => {
    let reborn: Promise<void> | null = null;
    let ctx: Shard | null = null;
    const did = plcDid('reborn');
    ctx = await setup({
      wrapSequencer: seq => ({
        append: async events => {
          if (!reborn && events.some(e => e.did === did)) {
            // While the sequencer call is out, the DID is deleted and created again (its outbox ids restart).
            reborn = (async () => {
              await ctx!.writer.deleteRepo({ did });
              await ctx!.writer.createRepo({ did, canonicalAccountId: ACCOUNT, handle: 'reborn.example.org' });
            })();
            await reborn;
          }
          return seq.append(events);
        },
        hasEvents: d => seq.hasEvents(d),
        getMeta: key => seq.getMeta(key),
        setMeta: (key, value) => seq.setMeta(key, value)
      })
    });
    await ctx.writer.createRepo({ did, canonicalAccountId: ACCOUNT, handle: 'reborn.example.org' });
    await settle(ctx);
    await settle(ctx);
    // The second repository's own #identity, #account, #commit and #sync were sequenced, not dropped.
    const kinds = allFrames(ctx.seq)
      .filter(f => (f.body.did ?? f.body.repo) === did)
      .map(f => f.header.t);
    expect(kinds.filter(k => k === '#identity')).toHaveLength(2);
    expect(kinds.filter(k => k === '#commit')).toHaveLength(2);
    expect(kinds.filter(k => k === '#sync')).toHaveLength(2);
    await ctx.store.use(did, h =>
      expect((h.db.prepare('SELECT count(*) AS n FROM outbox').get() as CountRow).n).toBe(0)
    );
    ctx.close();
  });

  test('sequencer reads stop at the byte cap: rows are iterated, never all loaded', async () => {
    const dir = freshDir();
    fs.mkdirSync(dir, { recursive: true });
    const seq = new SqliteEventSequencer({ file: path.join(dir, 'sequencer.sqlite') });
    const did = plcDid('big-frames');
    const big = (i: number): SequenceEvent => ({
      did,
      kind: '#identity',
      eventId: `big${i}`,
      body: encode({ did, handle: `${'h'.repeat(60_000)}${i}.example.org` })
    });
    await seq.append(Array.from({ length: 20 }, (_, i) => big(i)));
    // Count the rows the read pulls from SQLite.
    // The sequencer's own SQLite connection, which it keeps private.
    const db = (seq as unknown as { db: Database }).db;
    const prepare = db.prepare.bind(db);
    let pulled = 0;
    db.prepare = sql => {
      const statement = prepare(sql);
      if (!/FROM repo_seq WHERE seq > \?/.test(sql)) return statement;
      // A statement with only the two ways the read could pull its rows.
      const counted: Pick<Statement, 'all' | 'iterate'> = {
        all: () => {
          throw new Error('read must not load every row');
        },
        iterate: (...args) => {
          const inner = statement.iterate(...args);
          return {
            [Symbol.iterator]() {
              return this;
            },
            next: () => {
              const step = inner.next();
              if (!step.done) pulled += 1;
              return step;
            },
            return: (value: unknown) => inner.return!(value)
          };
        }
      };
      return counted as Statement;
    };
    const frames = seq.read({ after: 0, limit: 1000, maxBytes: 150_000 });
    expect(frames.map(f => f.seq)).toEqual([1, 2]);
    expect(pulled).toBeLessThanOrEqual(3);
    // Always at least one frame, even above the cap.
    pulled = 0;
    expect(seq.read({ after: 5, limit: 1000, maxBytes: 10 }).map(f => f.seq)).toEqual([6]);
    expect(pulled).toBeLessThanOrEqual(2);
    db.prepare = prepare;
    seq.close();
  });

  test('each sequencer call carries at most maxBatchBytes of outbox bodies (and always one row)', async () => {
    let wrapped: ReturnType<typeof scriptedSequencer> | undefined;
    const ctx = await setup({
      drainerOptions: { maxBatchBytes: 1 },
      wrapSequencer: seq => (wrapped = scriptedSequencer(seq))
    });
    const did = plcDid('bytes');
    await quietly(ctx, async () => {
      await ctx.writer.createRepo({ did, canonicalAccountId: ACCOUNT, handle: 'bytes.example.org' });
      for (let i = 0; i < 3; i += 1) {
        await ctx.writer.applyWrites({
          did,
          writes: [{ action: 'create', collection: POST, rkey: `b${i}`, value: post(`${i}`) }]
        });
      }
    });
    await settle(ctx);
    // One outbox row per call: #identity, #account, genesis (#commit + its #sync), three commits.
    expect(wrapped!.calls.map(c => c.events.map(e => e.kind))).toEqual([
      ['#identity'],
      ['#account'],
      ['#commit', '#sync'],
      ['#commit'],
      ['#commit'],
      ['#commit']
    ]);
    ctx.close();

    let roomy: ReturnType<typeof scriptedSequencer> | undefined;
    const ctx2 = await setup({
      drainerOptions: { maxBatchBytes: 64 * 1024 * 1024 },
      wrapSequencer: seq => (roomy = scriptedSequencer(seq))
    });
    await quietly(ctx2, () => ctx2.writer.createRepo({ did, canonicalAccountId: ACCOUNT, handle: 'b.example.org' }));
    await settle(ctx2);
    expect(roomy!.calls).toHaveLength(1);
    ctx2.close();
  });

  test('a #commit the sequencer keeps refusing is quarantined and replaced by a #sync at the head', async () => {
    let poisonRev: string | null = null;
    const errors: string[] = [];
    let wrapped: ReturnType<typeof scriptedSequencer> | undefined;
    const ctx = await setup({
      drainerOptions: {
        maxRowAttempts: 3,
        logger: { info: () => undefined, warn: () => undefined, error: (m: string) => errors.push(m) }
      },
      wrapSequencer: seq =>
        (wrapped = scriptedSequencer(seq, { refuse: e => e.kind === '#commit' && e.rev === poisonRev }))
    });
    const did = plcDid('poison');
    const { c1, c2, c3 } = await quietly(ctx, async () => {
      await ctx.writer.createRepo({ did, canonicalAccountId: ACCOUNT, handle: 'poison.example.org' });
      const write = (rkey: string) =>
        ctx.writer.applyWrites({ did, writes: [{ action: 'create', collection: POST, rkey, value: post(rkey) }] });
      return { c1: await write('p1'), c2: await write('p2'), c3: await write('p3') };
    });
    poisonRev = c2.commit.rev;
    const poisonRowId = await ctx.store.use(
      did,
      h =>
        (h.db.prepare('SELECT id FROM outbox WHERE rev = ? AND kind = ?').get(poisonRev, '#commit') as { id: number })
          .id
    );

    // A refused batch goes one row at a time: the rows before the refused one are sequenced at once.
    await expect(ctx.drainer.drainDid(did)).rejects.toMatchObject({ type: 'InvalidRequest' });
    expect(allFrames(ctx.seq).map(f => f.header.t)).toEqual(['#identity', '#account', '#commit', '#sync', '#commit']);
    // Refused a second time (alone now): still kept in the outbox, retried later.
    await expect(ctx.drainer.drainDid(did)).rejects.toMatchObject({ type: 'InvalidRequest' });
    expect(ctx.store.quarantinedOutboxRows()).toEqual([]);
    await ctx.drainer.drainDid(did); // third refusal: quarantined, the DID goes on
    expect(errors).toHaveLength(1);
    expect(errors[0]).toContain(did);
    expect(errors[0]).toContain(`outbox row ${poisonRowId}`);
    const quarantined = ctx.store.quarantinedOutboxRows(did);
    expect(quarantined).toHaveLength(1);
    expect(quarantined[0]).toMatchObject({ rowId: poisonRowId, kind: '#commit', rev: poisonRev, attempts: 3 });
    expect((decode(quarantined[0]!.frameBody) as { rev: string }).rev).toBe(poisonRev); // the data is kept

    let frames = allFrames(ctx.seq);
    for (const frame of frames) expectLexiconFrame(frame);
    // No #commit after c1: c2 is refused and c3's since/prevData would name c2. A #sync at the head (c3) instead.
    expect(frames.map(f => f.header.t)).toEqual(['#identity', '#account', '#commit', '#sync', '#commit', '#sync']);
    expect(frames[4]!.body.rev).toBe(c1.commit.rev);
    const sync = frames[5]!.body;
    expect(sync).toMatchObject({ did, rev: c3.commit.rev });
    const car = await readCarWithRoot(sync.blocks);
    expect(car.root.toString()).toBe(c3.commit.cid);
    expect(await verifyCommitSig(decode(car.blocks.get(car.root)!) as unknown as Commit, ctx.didKey)).toBe(true);
    await ctx.store.use(did, h =>
      expect((h.db.prepare('SELECT count(*) AS n FROM outbox').get() as CountRow).n).toBe(0)
    );
    expect(ctx.store.pendingDids()).toEqual([]);

    // Later commits follow the head the #sync announced.
    const c4 = await ctx.writer.applyWrites({
      did,
      writes: [{ action: 'create', collection: POST, rkey: 'p4', value: post('p4') }]
    });
    await settle(ctx);
    frames = allFrames(ctx.seq);
    expect(frames[frames.length - 1]!.body).toMatchObject({ repo: did, rev: c4.commit.rev, since: c3.commit.rev });
    await verifyCommitFrame(frames[frames.length - 1]!.body, ctx.didKey);
    expect(wrapped!.calls.filter(c => c.refused)).toHaveLength(4); // the first batch, then the row alone three times
    ctx.close();
  });

  test('refusals only count for the same row in a row; an unreachable sequencer never quarantines', async () => {
    let down = false;
    let refuseIdentity = true;
    const ctx = await setup({
      drainerOptions: { maxRowAttempts: 2, logger: { info: () => undefined, warn: () => undefined } },
      wrapSequencer: seq =>
        scriptedSequencer(seq, { refuse: e => refuseIdentity && e.kind === '#identity', down: () => down })
    });
    const did = plcDid('flaky');
    await quietly(ctx, () => ctx.writer.createRepo({ did, canonicalAccountId: ACCOUNT, handle: 'flaky.example.org' }));
    await expect(ctx.drainer.drainDid(did)).rejects.toMatchObject({ type: 'InvalidRequest' });
    down = true;
    for (let i = 0; i < 5; i += 1) {
      await expect(ctx.drainer.drainDid(did)).rejects.toMatchObject({ type: 'SequencerUnavailable' });
    }
    expect(ctx.store.quarantinedOutboxRows()).toEqual([]);
    down = false;
    await ctx.drainer.drainDid(did); // second refusal of the same #identity: quarantined and skipped
    expect(ctx.store.quarantinedOutboxRows(did).map(r => r.kind)).toEqual(['#identity']);
    expect(allFrames(ctx.seq).map(f => f.header.t)).toEqual(['#account', '#commit', '#sync']);

    // A row whose body cannot even be decoded here is dealt with the same way.
    refuseIdentity = false;
    await ctx.store.use(did, h =>
      h.db
        .prepare(
          "INSERT INTO outbox (kind, rev, commit_cid, frame_body, internal, created_at) VALUES ('#account', 'x', NULL, ?, '{}', 't')"
        )
        .run(Buffer.from([0xff, 0x00]))
    );
    ctx.store.markPending(did);
    await expect(ctx.drainer.drainDid(did)).rejects.toThrow();
    await ctx.drainer.drainDid(did);
    expect(ctx.store.quarantinedOutboxRows(did).map(r => r.kind)).toEqual(['#identity', '#account']);
    expect(ctx.store.pendingDids()).toEqual([]);
    ctx.close();
  });

  test('deleting a repository works while the sequencer is down; #account deleted follows when it is back', async () => {
    let down = false;
    const ctx = await setup({
      drainerOptions: { logger: { info: () => undefined, warn: () => undefined } },
      wrapSequencer: seq => scriptedSequencer(seq, { down: () => down })
    });
    const did = plcDid('delete-down');
    await ctx.writer.createRepo({ did, canonicalAccountId: ACCOUNT, handle: 'dd.example.org' });
    await settle(ctx);
    const before = allFrames(ctx.seq).length;
    down = true;
    await ctx.writer.applyWrites({
      did,
      writes: [{ action: 'create', collection: POST, rkey: 'z', value: post('z') }]
    });
    await expect(ctx.writer.deleteRepo({ did })).resolves.toMatchObject({ did, deleted: true });
    await expect(ctx.drainer.drainDeleted()).rejects.toThrow('sequencer unavailable');
    expect(ctx.store.deletedRepos().map(d => d.did)).toEqual([did]);
    expect(allFrames(ctx.seq)).toHaveLength(before);

    down = false;
    await ctx.drainer.sweep();
    const frames = allFrames(ctx.seq).slice(before);
    for (const frame of frames) expectLexiconFrame(frame);
    // The commit still queued at deletion was dropped with the repository; #account deleted supersedes it.
    expect(frames.map(f => [f.header.t, f.body.status])).toEqual([['#account', 'deleted']]);
    expect(ctx.store.deletedRepos()).toEqual([]);
    expect(ctx.store.pendingDids()).toEqual([]);
    ctx.close();
  });

  test('a wake that lands while a drain is finishing is not lost', async () => {
    const ctx = await setup();
    const did = plcDid('wake-race');
    await ctx.writer.createRepo({ did, canonicalAccountId: ACCOUNT, handle: 'wake.example.org' });
    await settle(ctx);
    const before = allFrames(ctx.seq).length;
    // Two commits wait in the outbox; the second is taken out, to land the moment the drain sees the outbox empty.
    let db: Database | null = null;
    let held: OutboxRow | null = null;
    await quietly(ctx, async () => {
      for (const rkey of ['v', 'w']) {
        await ctx.writer.applyWrites({
          did,
          writes: [{ action: 'create', collection: POST, rkey, value: post(rkey) }]
        });
      }
    });
    await ctx.store.use(did, h => {
      db = h.db;
      held = h.db.prepare('SELECT * FROM outbox ORDER BY id DESC LIMIT 1').get() as OutboxRow;
      h.db.prepare('DELETE FROM outbox WHERE id = ?').run(held.id);
    });
    const clearPending = ctx.store.clearPending.bind(ctx.store);
    ctx.store.clearPending = d => {
      clearPending(d);
      if (!held) return;
      // A commit: its row, `pending` marked again after the transaction, and a wake; all before the drain ends.
      db!
        .prepare(
          'INSERT INTO outbox (id, kind, rev, commit_cid, frame_body, internal, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
        )
        .run(held.id, held.kind, held.rev, held.commit_cid, held.frame_body, held.internal, held.created_at);
      held = null;
      ctx.store.markPending(d);
      ctx.drainer.wake(d);
    };
    ctx.drainer.wake(did);
    const deadline = Date.now() + 5000;
    while (allFrames(ctx.seq).length < before + 2 && Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    // Both commits sequenced without waiting for the periodic sweep (an hour in this setup).
    expect(
      allFrames(ctx.seq)
        .slice(before)
        .map(f => f.header.t)
    ).toEqual(['#commit', '#commit']);
    ctx.close();
  });
});

describe('internal HTTP: events and sync reads', () => {
  let ctx: Shard;
  let server: Server;
  let base: string;
  const did = plcDid('http');

  beforeAll(async () => {
    ctx = await setup();
    await ctx.writer.createRepo({ did, canonicalAccountId: ACCOUNT, handle: 'http.example.org' });
    await ctx.writer.applyWrites({
      did,
      writes: [
        { action: 'create', collection: POST, rkey: 'p1', value: post('p1') },
        { action: 'create', collection: POST, rkey: 'p2', value: post('p2') }
      ]
    });
    await settle(ctx);
    server = createRepoHttpServer({ writer: ctx.writer, token: TOKEN, sequencer: ctx.seq });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    // Listening on a TCP port: address() is its AddressInfo.
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/internal/atproto/repo`;
  });
  afterAll(async () => {
    await new Promise(resolve => server.close(resolve));
    ctx.close();
  });

  function get(url: string, { token = TOKEN }: { token?: string | null } = {}) {
    return new Promise<HttpAnswer>((resolve, reject) => {
      const headers = token ? { authorization: `Bearer ${token}` } : {};
      http
        .get(url, { headers }, res => {
          const chunks: Buffer[] = [];
          res.on('data', c => chunks.push(c));
          res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
        })
        .on('error', reject);
    });
  }

  function parseFrames(body: Buffer) {
    const frames: Omit<DecodedFrame, 'seq'>[] = [];
    let offset = 0;
    while (offset < body.length) {
      const length = body.readUInt32BE(offset);
      offset += 4;
      frames.push(decodeFrame(new Uint8Array(body.subarray(offset, offset + length))));
      offset += length;
    }
    expect(offset).toBe(body.length);
    return frames;
  }

  test('events: length-prefixed frames after the cursor, with the head and oldest headers', async () => {
    const head = ctx.seq.range().head;
    expect(head).toBe(5);
    const res = await get(`${base}/events?cursor=0`);
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toBe('application/vnd.atproto.frames');
    expect(res.headers['atproto-seq-head']).toBe('5');
    expect(res.headers['atproto-seq-oldest']).toBe('1');
    expect(res.headers['atproto-outdated-cursor']).toBeUndefined();
    const frames = parseFrames(res.body);
    expect(frames.map(f => f.body.seq)).toEqual([1, 2, 3, 4, 5]);
    for (const frame of frames) expectLexiconFrame({ seq: frame.body.seq, ...frame });
    // Byte for byte what the sequencer stored.
    const stored = ctx.seq.read({ after: 0, limit: 10 });
    expect(Buffer.from(res.body.subarray(4, 4 + stored[0]!.frame.length)).equals(Buffer.from(stored[0]!.frame))).toBe(
      true
    );
    expect(parseFrames((await get(`${base}/events?cursor=2&limit=2`)).body).map(f => f.body.seq)).toEqual([3, 4]);
    // No cursor: from the newest, no backlog.
    const live = await get(`${base}/events`);
    expect(live.status).toBe(200);
    expect(live.body.length).toBe(0);
    expect(live.headers['atproto-seq-head']).toBe('5');
    expect((await get(`${base}/events?cursor=5`)).body.length).toBe(0);
  });

  test('events: a cursor ahead of the head is FutureCursor; bad parameters and tokens are refused', async () => {
    const future = await get(`${base}/events?cursor=99`);
    expect(future.status).toBe(400);
    expect(JSON.parse(future.body.toString())).toMatchObject({ error: 'FutureCursor' });
    expect((await get(`${base}/events?cursor=-1`)).status).toBe(400);
    expect((await get(`${base}/events?limit=1001`)).status).toBe(400);
    expect((await get(`${base}/events?wait=25001`)).status).toBe(400);
    expect((await get(`${base}/events?cursor=abc`)).status).toBe(400);
    expect((await get(`${base}/events`, { token: 'wrong' })).status).toBe(401);
    expect((await get(`${base}/events`, { token: null })).status).toBe(401);
  });

  test('events: long-poll answers as soon as a frame is sequenced, or empty after the wait', async () => {
    const head = ctx.seq.range().head;
    const started = Date.now();
    const empty = await get(`${base}/events?cursor=${head}&wait=300`);
    expect(empty.body.length).toBe(0);
    expect(Date.now() - started).toBeGreaterThanOrEqual(250);
    const pending = get(`${base}/events?cursor=${head}&wait=10000`);
    await new Promise(resolve => setTimeout(resolve, 100));
    const t0 = Date.now();
    const result = await ctx.writer.applyWrites({
      did,
      writes: [{ action: 'create', collection: POST, rkey: 'p3', value: post('p3') }]
    });
    const res = await pending;
    expect(Date.now() - t0).toBeLessThan(5000);
    const frames = parseFrames(res.body);
    expect(frames[0]!.header.t).toBe('#commit');
    expect(frames[0]!.body.rev).toBe(result.commit.rev);
    expect(ctx.seq.waiting()).toBe(0);
  });

  test('events: frames swept by retention give Atproto-Outdated-Cursor and start from the oldest', async () => {
    // The sequencer's own SQLite connection, which it keeps private.
    (ctx.seq as unknown as { db: Database }).db.prepare('DELETE FROM repo_seq WHERE seq <= 2').run();
    const res = await get(`${base}/events?cursor=0`);
    expect(res.headers['atproto-seq-oldest']).toBe('3');
    expect(res.headers['atproto-outdated-cursor']).toBe('true');
    expect(parseFrames(res.body)[0]!.body.seq).toBe(3);
    const fine = await get(`${base}/events?cursor=2`);
    expect(fine.headers['atproto-outdated-cursor']).toBeUndefined();
  });

  test('events: only on the process that owns the sequencer', async () => {
    const other = createRepoHttpServer({ writer: ctx.writer, token: TOKEN });
    await new Promise<void>(resolve => other.listen(0, '127.0.0.1', resolve));
    const res = await get(`http://127.0.0.1:${(other.address() as AddressInfo).port}/internal/atproto/repo/events`);
    expect(res.status).toBe(503);
    expect(JSON.parse(res.body.toString()).error).toBe('SequencerUnavailable');
    await new Promise(resolve => other.close(resolve));
  });

  test('listRepos and getRepoStatus read the shard index', async () => {
    const second = plcDid('http-2');
    await ctx.writer.createRepo({ did: second, canonicalAccountId: `${ACCOUNT}-2`, handle: 'two.example.org' });
    const head = await ctx.writer.getHead({ did });
    const all = JSON.parse((await get(`${base}/listRepos`)).body.toString());
    expect(all.cursor).toBeUndefined();
    expect(all.repos.map((r: { did: string }) => r.did)).toEqual([did, second].sort());
    expect(all.repos.find((r: { did: string }) => r.did === did)).toEqual({
      did,
      head: head.cid,
      rev: head.rev,
      active: true
    });
    const page = JSON.parse((await get(`${base}/listRepos?limit=1`)).body.toString());
    expect(page.repos).toHaveLength(1);
    expect(page.cursor).toBe(page.repos[0].did);
    const rest = JSON.parse(
      (await get(`${base}/listRepos?limit=1&cursor=${encodeURIComponent(page.cursor)}`)).body.toString()
    );
    expect(rest.repos.map((r: { did: string }) => r.did)).toEqual([[did, second].sort()[1]]);
    expect(JSON.parse((await get(`${base}/getRepoStatus?did=${did}`)).body.toString())).toEqual({
      did,
      active: true,
      rev: head.rev
    });
    const missing = await get(`${base}/getRepoStatus?did=${plcDid('nobody')}`);
    expect(missing.status).toBe(404);
    expect(JSON.parse(missing.body.toString()).error).toBe('RepoNotFound');
  });

  test('getRecordProof: a CAR that proves the record, or its absence, with @atproto/repo', async () => {
    const head = await ctx.writer.getHead({ did });
    const record = await ctx.writer.getRecord({ did, collection: POST, rkey: 'p1' });
    const res = await get(`${base}/getRecordProof?did=${did}&collection=${POST}&rkey=p1`);
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toBe('application/vnd.ipld.car');
    expect(res.headers['atproto-repo-rev']).toBe(head.rev);
    const car = new Uint8Array(res.body);
    const { root } = await readCarWithRoot(car);
    expect(root.toString()).toBe(head.cid);
    const claim = { collection: POST, rkey: 'p1', cid: parseCid(record.cid) };
    const checked = await verifyProofs(car, [claim], did, ctx.didKey);
    expect(checked.verified).toEqual([claim]);
    // A claim that the proven record is absent does not verify.
    const denied = await verifyProofs(car, [{ ...claim, cid: null }], did, ctx.didKey);
    expect(denied.unverified).toHaveLength(1);
    const records = await verifyRecords(car, did, ctx.didKey);
    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({ collection: POST, rkey: 'p1', record: { text: 'p1' } });
    // Absence.
    const absent = new Uint8Array((await get(`${base}/getRecordProof?did=${did}&collection=${POST}&rkey=nope`)).body);
    const none = await verifyProofs(absent, [{ collection: POST, rkey: 'nope', cid: null }], did, ctx.didKey);
    expect(none.verified).toHaveLength(1);
    expect(await verifyRecords(absent, did, ctx.didKey)).toEqual([]);
    // Another key does not verify it.
    const other = await Secp256k1Keypair.create();
    await expect(verifyProofs(car, [claim], did, other.did())).rejects.toThrow();
    expect((await get(`${base}/getRecordProof?did=${plcDid('nobody')}&collection=${POST}&rkey=p1`)).status).toBe(404);
    expect((await get(`${base}/getRecordProof?did=${did}&collection=bad&rkey=p1`)).status).toBe(400);
  });
});

describe('/api/internal/auth/verify token', () => {
  function loadWith(env: Record<string, string | undefined>) {
    const saved = Object.fromEntries(Object.keys(env).map(key => [key, process.env[key]]));
    const apply = (values: Record<string, string | undefined>) => {
      for (const [key, value] of Object.entries(values)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    };
    apply(env);
    let service: AuthInternalSchema | undefined;
    try {
      jest.isolateModules(() => {
        service = require('../services/auth-internal.service.mts').AuthInternalService;
      });
    } finally {
      apply(saved);
    }
    // _auth reads only the authorization header and the settings.
    const ctx = (token: string) =>
      ({ meta: { $headers: { authorization: `Bearer ${token}` } } }) as AuthInternalContext;
    const self = { settings: service!.settings } as AuthInternalThis;
    return (token: string) => service!.methods._auth.call(self, ctx(token));
  }

  test('ATPROTO_PASSWORD_VERIFY_TOKEN when set, else ACTIVITYPODS_TOKEN', () => {
    const shared = 'a'.repeat(64);
    const verify = 'b'.repeat(64);
    const withBoth = loadWith({ ACTIVITYPODS_TOKEN: shared, ATPROTO_PASSWORD_VERIFY_TOKEN: verify });
    expect(() => withBoth(verify)).not.toThrow();
    expect(() => withBoth(shared)).toThrow(expect.objectContaining({ code: 403 }));
    const sharedOnly = loadWith({ ACTIVITYPODS_TOKEN: shared, ATPROTO_PASSWORD_VERIFY_TOKEN: undefined });
    expect(() => sharedOnly(shared)).not.toThrow();
    expect(() => sharedOnly(verify)).toThrow(expect.objectContaining({ code: 403 }));
  });
});
