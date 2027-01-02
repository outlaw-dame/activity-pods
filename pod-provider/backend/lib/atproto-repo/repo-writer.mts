/**
 * Commits and reads of Pod repositories (plan v2 §2.4, §2.6).
 *
 * Write path, per commit:
 *  1. Check the writes: at most 200, valid collection NSIDs and record keys, `$type` equal to the collection, the record
 *     encodable as DAG-CBOR (no floats) and at most 1,000,000 bytes, no path written twice.
 *  2. Under the DID's mutex: replay an idempotency key's stored result; check `swapCommit` and each `swapRecord`;
 *     add the deletes that keep one follow, block, like or repost per subject (surplusRecords);
 *     `Repo.load` + `formatCommit` (rev = TID.next(previous rev), so it never goes backwards).
 *  3. The commit is signed by the signing service (the signer below): keys never enter this process or the file. The
 *     signature is verified against the DID's commit key (low-S only) before anything is written.
 *  4. One SQLite transaction: compare-and-swap of `repo_root`, new blocks, removed blocks nothing references, `record`
 *     and `record_blob`, the receipt, and the `#commit` outbox row with `since`, `prevData`, `op.prev` and the
 *     `newBlocks ∪ relevantBlocks` CAR (refused above 2,000,000 bytes).
 *  5. The DID is marked pending in the shard index before the transaction (and again after it), and the outbox drainer
 *     is woken (`onCommit`); it sequences the outbox rows (outbox-drainer.mts, Phase 3).
 * A crash before step 4 commits leaves nothing behind; after it, the commit and its outbox row are both there.
 *
 * Account events (`emitIdentity`, `setAccountStatus`) go through the same outbox, so a DID's frames keep their order.
 * An account that moves here from another server (`beginImport`, `importRepo`, `activateRepo`) is filled quietly: it has
 * the index status `importing`, takes no writes and puts nothing on the firehose until it is activated. Its records came
 * with it, so they are never sequenced as new ones: activation announces the repository as a whole, with a `#sync`.
 * The sync reads of Phase 3 are here too: `listRepos` and `getRepoStatus` (shard index) and `getRecordProof` (the
 * reference PDS's `sync.getRecord` CAR: signed commit, MST path nodes, record block).
 */
import crypto from 'node:crypto';
import { BlockMap, blocksToCarFile, writeCarStream } from '@atproto/car';
import { TID } from '@atproto/common-web';
import { verifySignature } from '@atproto/crypto';
import type { Keypair } from '@atproto/crypto';
import { decode, encode } from '@atproto/lex-cbor';
import type { Cid, LexMap, LexValue } from '@atproto/lex-data';
import { cidForCbor, enumBlobRefs, getBlobCid, getBlobCidString, isBlobRef, isLexMap, parseCid } from '@atproto/lex-data';
import { jsonToLex, lexToJson } from '@atproto/lex-json';
import { def, getRecords, Repo, signCommit, verifyCommitSig, verifyRepoCar, WriteOpAction } from '@atproto/repo';
import { readRepoStar, readSpaceMetaStar, writeRepoStar, writeSpaceMetaStar } from '@atproto/space';
import type { RecordWriteOp } from '@atproto/repo';
import { isValidNsid, isValidRecordKey, isValidTid } from '@atproto/syntax';
import { assertRepoDid, repoError } from './repo-paths.mts';
import { ACCOUNT_STATUSES } from './sequencer.mts';
import {
  clearRepository,
  copyStaged,
  decodeRecord,
  DEFAULT_MAX_IMPORT_BYTES,
  dropStaging,
  fillQuickly,
  readStagedCommit,
  stageCar,
  walkStaged
} from './repo-import.mts';
import { IMPORTING_STATUS, SqliteRepoStorage } from './sqlite-repo-store.mts';
import type { RepoHead, RepoStore } from './sqlite-repo-store.mts';
import type { Database } from './repo-schema.mts';
import {
  applySpaceWrites,
  clearSpaceRecords,
  getSpaceRecord,
  importSpaceRepo,
  listSpaceRecords,
  listSpaceRepoOps,
  listSpaces,
  parseSpace,
  prepareSpaceImport,
  prepareSpaceWrites,
  spaceCommit,
  spaceHasBlob,
  listSpaceBlobs
} from './space-repo.mts';
import type { SpaceBlobChange, SpaceCommitJson, SpaceWriteInput } from './space-repo.mts';
import * as authority from './space-authority.mts';

export const MAX_WRITES_PER_COMMIT = 200;
export const MAX_RECORD_BYTES = 1_000_000;
export const MAX_COMMIT_BLOCKS_BYTES = 2_000_000;
export const MAX_SPACE_STAR_BYTES = 32 * 1024 * 1024;
/** A space meta archive (settings, members and writer set) above this is refused, either way. */
export const MAX_SPACE_META_BYTES = 16 * 1024 * 1024;
const MAX_INTERNAL_BYTES = 16 * 1024;
const MAX_IDEMPOTENCY_KEY_LENGTH = 200;
const FOLLOW_COLLECTION = 'app.bsky.graph.follow';
/** An account has at most one of each of these per subject. Posts, quote posts included, are never replaced. */
const ONE_PER_SUBJECT = new Set([
  FOLLOW_COLLECTION,
  'app.bsky.graph.block',
  'app.bsky.graph.listblock',
  'app.bsky.feed.like',
  'app.bsky.feed.repost'
]);
/** How far ahead of this clock another server's revision may be and still count. */
const MAX_REV_SKEW_MS = 5 * 60 * 1000;
const RECEIPT_TTL_MS = 7 * 24 * 60 * 60 * 1000;

/** Signs commits with the DID's commit key, which only the signing service holds. */
export interface CommitSigner {
  /** The `did:key` of the DID's commit key. */
  commitDidKey(input: { did: string; canonicalAccountId: string }): Promise<string>;
  /** A 64-byte compact signature over the unsigned commit's DAG-CBOR bytes. */
  signCommit(input: { did: string; canonicalAccountId: string; bytes: Uint8Array; rev: string }): Promise<Uint8Array>;
  /**
   * The MAC answer to a space read, from the account's KEM key (signing service, lib/atproto-space-mac.mts): the
   * response headers, or null when `acceptSignature` asks for no MAC of this profile.
   */
  spaceMac?(input: {
    did: string;
    canonicalAccountId: string;
    acceptSignature: string;
    profile: 'atproto-space-commit' | 'atproto-space-record';
    commit?: SpaceCommitJson;
    record?: { uri: string; cid: string };
  }): Promise<Record<string, string> | null>;
}

/** One write of applyWrites, as JSON (records use `$link`/`$bytes` for links and bytes). */
export interface WriteInput {
  action: 'create' | 'update' | 'delete';
  collection: string;
  rkey?: string;
  value?: unknown;
  /** For update/delete: the record CID the caller expects, or null for "must not exist". */
  swapRecord?: string | null;
}

export interface ApplyWritesInput {
  did: string;
  writes: WriteInput[];
  swapCommit?: string;
  idempotencyKey?: string;
  /** Internal enrichment for the `at.commit.v1` event (bridge metadata); stored with the outbox row. */
  internal?: Record<string, unknown>;
}

export interface WriteResult {
  action: 'create' | 'update' | 'delete';
  uri: string;
  cid?: string;
}

export interface ApplyWritesResult {
  commit: { cid: string; rev: string };
  /** One per requested write, in order. */
  results: WriteResult[];
  /** Records the same commit deleted besides: earlier copies of what it writes (see surplusRecords). */
  removed?: string[];
}

/** Hooks of the outbox drainer (Phase 3). */
export interface WriterEvents {
  /** After a transaction that added outbox rows for the DID. */
  onCommit?: (did: string) => void;
  /**
   * After a repository was deleted (its `#account deleted` event waits in the shard index). A deletion never waits
   * for the sequencer: what the outbox still held is dropped with the repository, superseded by that event.
   */
  afterDelete?: (did: string) => void;
}

/** One repository of `listRepos`. */
export interface ListedRepo {
  did: string;
  head: string;
  rev: string;
  active: boolean;
  status?: string;
}

/** A stage at which tests make the writer fail, to prove what a crash leaves behind. */
export type FaultStage = 'inside-transaction' | 'after-commit';

export interface RepoWriterOptions {
  store: RepoStore;
  signer: CommitSigner;
  /** Whether this process owns the DID's vshard; a DID of another shard is refused with 503. */
  ownsDid?: (did: string) => boolean;
  maxConcurrentStreams?: number;
  /** Repositories taken in at once (default 2) and bytes of one, at most (default 1 GiB). */
  maxConcurrentImports?: number;
  maxImportBytes?: number;
  streamPageSize?: number;
  streamMaxMs?: number;
  now?: () => number;
  faultInjection?: (stage: FaultStage) => void;
  events?: WriterEvents;
}

interface PreparedWrite {
  op: RecordWriteOp;
  uri: string;
  swapRecord: string | null | undefined;
  hasSwapRecord: boolean;
  blobCids: string[];
  /** The record's DAG-CBOR bytes (create/update). */
  bytes: Uint8Array | null;
}

/** Serialises async work per key; keys with nothing queued are forgotten. */
export class KeyedMutex {
  private readonly tails = new Map<string, Promise<void>>();

  async run<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.tails.get(key) ?? Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>(resolve => {
      release = resolve;
    });
    const tail = previous.then(() => current);
    this.tails.set(key, tail);
    await previous;
    try {
      return await fn();
    } finally {
      release();
      if (this.tails.get(key) === tail) this.tails.delete(key);
    }
  }

  /** Number of keys with queued or running work (0 when nothing is held: no leak). */
  size(): number {
    return this.tails.size;
  }
}

/** A `Keypair` whose signing is done by the signing service; the result is checked before it is used. */
class SigningServiceKeypair implements Keypair {
  readonly jwtAlg = 'ES256K';
  private readonly didKey: string;
  private readonly sign_: (bytes: Uint8Array, rev: string) => Promise<Uint8Array>;

  constructor(didKey: string, sign: (bytes: Uint8Array, rev: string) => Promise<Uint8Array>) {
    this.didKey = didKey;
    this.sign_ = sign;
  }

  did(): string {
    return this.didKey;
  }

  async sign(msg: Uint8Array): Promise<Uint8Array> {
    const unsigned = decode(msg) as { rev?: unknown };
    if (typeof unsigned?.rev !== 'string') throw repoError('Unsigned commit has no revision', 500, 'RepoStorageError');
    const sig = await this.sign_(msg, unsigned.rev);
    // Strict verification: refuses a high-S (malleable) signature, a wrong key or a wrong length.
    if (!(sig instanceof Uint8Array) || sig.length !== 64 || !(await verifySignature(this.didKey, msg, sig))) {
      throw repoError('The signing service returned an invalid commit signature', 502, 'CommitSignatureInvalid');
    }
    return sig;
  }
}

function sha256Hex(value: string | Uint8Array): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function collectBlobCids(value: LexValue, out: Set<string>, depth = 0) {
  if (depth > 64 || value === null || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (const item of value) collectBlobCids(item, out, depth + 1);
    return;
  }
  if (value instanceof Uint8Array) return;
  if (isBlobRef(value)) {
    out.add(getBlobCid(value).toString());
    return;
  }
  if (isLexMap(value)) for (const child of Object.values(value)) collectBlobCids(child as LexValue, out, depth + 1);
}

function invalid(message: string, data?: unknown): never {
  throw repoError(message, 400, 'InvalidRequest', data);
}

/** What a follow, block, like or repost record points at: a DID, or the at:// URI of a list or post. */
function subjectOf(record: unknown): string | undefined {
  const subject = (record as { subject?: unknown } | null)?.subject;
  const target = typeof subject === 'string' ? subject : (subject as { uri?: unknown } | null | undefined)?.uri;
  return typeof target === 'string' && target ? target : undefined;
}

/** Check one write and turn it into an `@atproto/repo` write op (steps 1 of the write path). */
function prepareWrite(did: string, input: WriteInput, index: number): PreparedWrite {
  if (!input || typeof input !== 'object') invalid(`writes[${index}] must be an object`);
  const { action, collection } = input;
  if (action !== 'create' && action !== 'update' && action !== 'delete') {
    invalid(`writes[${index}].action must be create, update or delete`);
  }
  if (typeof collection !== 'string' || !isValidNsid(collection)) invalid(`writes[${index}].collection is not an NSID`);
  let rkey = input.rkey;
  if (rkey === undefined && action === 'create') rkey = TID.nextStr();
  if (typeof rkey !== 'string' || !isValidRecordKey(rkey)) invalid(`writes[${index}].rkey is not a valid record key`);
  const hasSwapRecord = Object.prototype.hasOwnProperty.call(input, 'swapRecord');
  if (hasSwapRecord && input.swapRecord !== null && typeof input.swapRecord !== 'string') {
    invalid(`writes[${index}].swapRecord must be a CID or null`);
  }
  const uri = `at://${did}/${collection}/${rkey}`;
  if (action === 'delete') {
    return {
      op: { action: WriteOpAction.Delete, collection, rkey } as RecordWriteOp,
      uri,
      swapRecord: input.swapRecord,
      hasSwapRecord,
      blobCids: [],
      bytes: null
    };
  }
  const value = input.value;
  if (!value || typeof value !== 'object' || Array.isArray(value)) invalid(`writes[${index}].value must be an object`);
  if ((value as { $type?: unknown }).$type !== collection) {
    invalid(`writes[${index}].value.$type must equal the collection`, { collection });
  }
  let record: LexValue;
  let bytes: Uint8Array;
  try {
    record = jsonToLex(value as Parameters<typeof jsonToLex>[0]);
    bytes = encode(record);
  } catch (error) {
    invalid(`writes[${index}].value is not a valid ATProto record: ${(error as Error).message}`);
  }
  if (!isLexMap(record)) invalid(`writes[${index}].value must be an object`);
  if (bytes.length > MAX_RECORD_BYTES) {
    throw repoError(`writes[${index}] record is larger than ${MAX_RECORD_BYTES} bytes`, 400, 'RecordTooLarge');
  }
  const blobs = new Set<string>();
  collectBlobCids(record, blobs);
  return {
    op: {
      action: action === 'create' ? WriteOpAction.Create : WriteOpAction.Update,
      collection,
      rkey,
      record: record as LexMap
    } as RecordWriteOp,
    uri,
    swapRecord: input.swapRecord,
    hasSwapRecord,
    blobCids: [...blobs],
    bytes
  };
}

/** The request's fingerprint for idempotency: the same key with another request is refused. */
function requestHash(input: ApplyWritesInput): string {
  return sha256Hex(
    JSON.stringify({
      swapCommit: input.swapCommit ?? null,
      writes: input.writes.map(w => ({
        action: w.action,
        collection: w.collection,
        rkey: w.rkey ?? null,
        swapRecord: w.swapRecord === undefined ? '<unset>' : w.swapRecord,
        value: w.value === undefined ? null : sha256Hex(JSON.stringify(w.value))
      }))
    })
  );
}

export class RepoWriter {
  private readonly store: RepoStore;
  private readonly signer: CommitSigner;
  private readonly ownsDid: (did: string) => boolean;
  private readonly mutex = new KeyedMutex();
  private readonly maxConcurrentStreams: number;
  private readonly streamPageSize: number;
  private readonly streamMaxMs: number;
  private readonly now: () => number;
  private readonly faultInjection?: (stage: FaultStage) => void;
  private readonly didKeys = new Map<string, string>();
  private openStreams = 0;
  private readonly maxConcurrentImports: number;
  private readonly maxImportBytes: number;
  private openImports = 0;
  /** Set after construction by the service, once the drainer exists. */
  events: WriterEvents;

  constructor(options: RepoWriterOptions) {
    this.store = options.store;
    this.signer = options.signer;
    this.ownsDid = options.ownsDid ?? (() => true);
    this.maxConcurrentStreams = options.maxConcurrentStreams ?? 32;
    this.streamPageSize = options.streamPageSize ?? 500;
    this.maxConcurrentImports = options.maxConcurrentImports ?? 2;
    this.maxImportBytes = options.maxImportBytes ?? DEFAULT_MAX_IMPORT_BYTES;
    this.streamMaxMs = options.streamMaxMs ?? 10 * 60 * 1000;
    this.now = options.now ?? Date.now;
    this.faultInjection = options.faultInjection;
    this.events = options.events ?? {};
  }

  /** After a transaction that wrote outbox rows: mark the DID pending again and wake the drainer. */
  private committed(did: string) {
    this.store.markPending(did);
    try {
      this.events.onCommit?.(did);
    } catch {
      // the periodic sweep drains it
    }
  }

  /** Keys with queued work (for tests: must be 0 once every call has settled). */
  lockedKeys(): number {
    return this.mutex.size();
  }

  private checkDid(did: unknown): string {
    const checked = assertRepoDid(did);
    if (!this.ownsDid(checked)) {
      throw repoError('This repository shard does not own the account', 503, 'WrongShard', { retryable: true });
    }
    return checked;
  }

  private async keypairFor(did: string, canonicalAccountId: string): Promise<Keypair> {
    let didKey = this.didKeys.get(did);
    if (!didKey) {
      didKey = await this.signer.commitDidKey({ did, canonicalAccountId });
      if (typeof didKey !== 'string' || !didKey.startsWith('did:key:')) {
        throw repoError('The signing service returned no commit key', 502, 'CommitSignatureInvalid');
      }
      this.didKeys.set(did, didKey);
    }
    return new SigningServiceKeypair(didKey, (bytes, rev) =>
      this.signer.signCommit({ did, canonicalAccountId, bytes, rev })
    );
  }

  /** Forget a cached commit key (after a key rotation). */
  forgetKey(did: string) {
    this.didKeys.delete(did);
  }

  /**
   * Create the repository with its signed genesis commit (`formatInitCommit`), then read it back and verify the exported
   * CAR with `verifyRepoCar` against the commit key. Idempotent: an existing repository is verified and returned.
   */
  async createRepo(input: { did: string; canonicalAccountId: string; handle?: string }) {
    const did = this.checkDid(input.did);
    if (typeof input.canonicalAccountId !== 'string' || !input.canonicalAccountId) {
      invalid('canonicalAccountId is required');
    }
    const created = await this.mutex.run(did, async () => {
      this.assertNotImporting(did);
      this.store.create(did, input.canonicalAccountId);
      return this.store.use(did, async handle => {
        const existing = handle.storage.head();
        if (existing) return { head: existing, created: false };
        const keypair = await this.keypairFor(did, input.canonicalAccountId);
        const commit = await Repo.formatInitCommit(handle.storage, did, keypair);
        const time = new Date(this.now()).toISOString();
        const carBytes = await blocksToCarFile(commit.cid, commit.newBlocks);
        const dataCid = (decode(commit.newBlocks.get(commit.cid) as Uint8Array) as { data: Cid }).data.toString();
        const head: RepoHead = { did, cid: commit.cid.toString(), dataCid, rev: commit.rev };
        this.store.markPending(did);
        handle.db
          .transaction(() => {
            if (handle.storage.head()) throw repoError('Repository was created concurrently', 409, 'RepoAlreadyExists');
            this.insertBlocks(handle.db, commit.newBlocks, commit.rev);
            handle.db
              .prepare('INSERT INTO repo_root (did, cid, data_cid, rev, indexed_at) VALUES (?, ?, ?, ?, ?)')
              .run(did, head.cid, dataCid, commit.rev, time);
            const identity: Record<string, LexValue> = { did, time };
            if (input.handle) identity.handle = input.handle;
            this.insertOutbox(handle.db, '#identity', commit.rev, null, identity, { did });
            this.insertOutbox(handle.db, '#account', commit.rev, null, { did, time, active: true }, { did });
            this.insertOutbox(
              handle.db,
              '#commit',
              commit.rev,
              head.cid,
              this.commitFrame({ did, rev: commit.rev, since: null, commit: commit.cid, carBytes, ops: [], time }),
              { did, rev: commit.rev, commit: head.cid, since: null, ops: [] }
            );
          })
          .immediate();
        this.committed(did);
        return { head, created: true };
      });
    });
    const verified = await this.verifyRepo({ did });
    // A write may land between the creation and this read-back: a later head is fine, an older or other one is not.
    if (verified.cid !== created.head.cid && !(verified.rev > created.head.rev)) {
      throw repoError('Repository read-back does not match its head', 500, 'RepoVerificationFailed');
    }
    return { did, cid: created.head.cid, rev: created.head.rev, created: created.created };
  }

  /** applyWrites (see the module comment). */
  async applyWrites(input: ApplyWritesInput): Promise<ApplyWritesResult> {
    const did = this.checkDid(input?.did);
    if (!Array.isArray(input.writes) || input.writes.length === 0) invalid('writes must be a non-empty array');
    if (input.writes.some(write => !write || typeof write !== 'object' || Array.isArray(write))) {
      invalid('each write must be an object');
    }
    if (input.writes.length > MAX_WRITES_PER_COMMIT) {
      throw repoError(`At most ${MAX_WRITES_PER_COMMIT} writes per commit`, 400, 'InvalidRequest');
    }
    if (input.swapCommit !== undefined && typeof input.swapCommit !== 'string') invalid('swapCommit must be a CID');
    const key = input.idempotencyKey;
    if (key !== undefined && (typeof key !== 'string' || !key || key.length > MAX_IDEMPOTENCY_KEY_LENGTH)) {
      invalid(`idempotencyKey must be 1-${MAX_IDEMPOTENCY_KEY_LENGTH} characters`);
    }
    let internalJson = 'null';
    if (input.internal !== undefined) {
      internalJson = JSON.stringify(input.internal);
      if (!input.internal || typeof input.internal !== 'object' || internalJson.length > MAX_INTERNAL_BYTES) {
        invalid(`internal must be an object of at most ${MAX_INTERNAL_BYTES} bytes`);
      }
    }
    const hash = requestHash(input);
    const requested = input.writes.map((write, index) => prepareWrite(did, write, index));
    const recordCids = await Promise.all(
      requested.map(async p => (p.bytes ? (await cidForCbor(p.bytes)).toString() : null))
    );
    const paths = new Set<string>();
    for (const write of requested) {
      if (paths.has(write.uri)) invalid('A record may be written only once per commit', { uri: write.uri });
      paths.add(write.uri);
    }

    return this.mutex.run(did, () =>
      this.store.use(did, async handle => {
        if (key !== undefined) {
          const replay = this.readReceipt(handle.db, key, hash);
          if (replay) return replay;
        }
        this.assertNotImporting(did);
        // The last word on whether an account still publishes here: whoever asks for a write may not know yet.
        if (this.store.indexEntry(did)?.status === 'deactivated') {
          throw repoError('The account is turned off here', 400, 'AccountDeactivated');
        }
        const head = handle.storage.head();
        if (!head) throw repoError('Repository not found', 404, 'RepoNotFound');
        if (input.swapCommit !== undefined && input.swapCommit !== head.cid) {
          throw repoError('Commit was at a different revision', 400, 'InvalidSwap', { current: head.cid });
        }
        this.checkRecords(handle.db, requested);
        const surplus = this.surplusRecords(handle.db, did, requested);
        const prepared = [...requested, ...surplus];
        const prevCids = this.checkRecords(handle.db, prepared);

        const repo = await Repo.load(handle.storage, parseCid(head.cid));
        const keypair = await this.keypairFor(did, handle.info.canonicalAccountId);
        const commit = await repo.formatCommit(
          prepared.map(p => p.op),
          keypair
        );
        if (!(commit.rev > head.rev)) {
          throw repoError('New revision is not after the current head', 500, 'RepoStorageError');
        }
        const firehoseBlocks = new BlockMap();
        firehoseBlocks.addBlocks(commit.newBlocks);
        firehoseBlocks.addBlocks(commit.relevantBlocks);
        const carBytes = await blocksToCarFile(commit.cid, firehoseBlocks);
        if (carBytes.length > MAX_COMMIT_BLOCKS_BYTES) {
          throw repoError(`Commit is larger than ${MAX_COMMIT_BLOCKS_BYTES} bytes`, 400, 'CommitTooLarge');
        }
        const dataCid = (decode(commit.newBlocks.get(commit.cid) as Uint8Array) as { data: Cid }).data.toString();
        const time = new Date(this.now()).toISOString();
        const results: WriteResult[] = [];
        const frameOps: Record<string, LexValue>[] = [];
        const internalOps: Record<string, unknown>[] = [];
        for (const [index, write] of prepared.entries()) {
          const op = write.op;
          const prev = prevCids.get(write.uri) ?? null;
          const cid = recordCids[index] ?? null;
          results.push(cid ? { action: op.action, uri: write.uri, cid } : { action: op.action, uri: write.uri });
          const frameOp: Record<string, LexValue> = {
            action: op.action,
            path: `${op.collection}/${op.rkey}`,
            cid: cid ? parseCid(cid) : null
          };
          if (prev) frameOp.prev = parseCid(prev);
          frameOps.push(frameOp);
          internalOps.push({ action: op.action, collection: op.collection, rkey: op.rkey, cid, prev });
        }
        const result: ApplyWritesResult = {
          commit: { cid: commit.cid.toString(), rev: commit.rev },
          results: results.slice(0, requested.length),
          ...(surplus.length ? { removed: surplus.map(write => write.uri) } : {})
        };

        this.store.markPending(did);
        handle.db
          .transaction(() => {
            const swapped = handle.db
              .prepare('UPDATE repo_root SET cid = ?, data_cid = ?, rev = ?, indexed_at = ? WHERE did = ? AND cid = ?')
              .run(result.commit.cid, dataCid, commit.rev, time, did, head.cid);
            if (swapped.changes !== 1) throw repoError('Repository head moved during the commit', 409, 'InvalidSwap');
            this.insertBlocks(handle.db, commit.newBlocks, commit.rev);
            this.indexRecords(handle.db, prepared, results, commit.rev, time);
            // A removed block may still be the content of another record (identical records share a CID).
            const removeBlock = handle.db.prepare(
              'DELETE FROM repo_block WHERE cid = ? AND NOT EXISTS (SELECT 1 FROM record WHERE record.cid = repo_block.cid)'
            );
            for (const removed of commit.removedCids.toList()) {
              if (!commit.newBlocks.has(removed)) removeBlock.run(removed.toString());
            }
            if (key !== undefined) {
              handle.db
                .prepare(
                  'INSERT INTO write_receipt (idempotency_key, request_hash, result, created_at) VALUES (?, ?, ?, ?)'
                )
                .run(key, hash, JSON.stringify(result), time);
            }
            handle.db
              .prepare('DELETE FROM write_receipt WHERE created_at < ?')
              .run(new Date(this.now() - RECEIPT_TTL_MS).toISOString());
            this.insertOutbox(
              handle.db,
              '#commit',
              commit.rev,
              result.commit.cid,
              this.commitFrame({
                did,
                rev: commit.rev,
                since: head.rev,
                commit: commit.cid,
                carBytes,
                ops: frameOps,
                prevData: parseCid(head.dataCid),
                time
              }),
              {
                did,
                rev: commit.rev,
                commit: result.commit.cid,
                since: head.rev,
                prevData: head.dataCid,
                ops: internalOps,
                meta: JSON.parse(internalJson)
              }
            );
            this.faultInjection?.('inside-transaction');
          })
          .immediate();
        this.committed(did);
        this.faultInjection?.('after-commit');
        return result;
      })
    );
  }

  // ---------------------------------------------------------------------------------------------------------------
  // Moving in from another server
  // ---------------------------------------------------------------------------------------------------------------

  private assertNotImporting(did: string) {
    if (this.store.indexEntry(did)?.status === IMPORTING_STATUS) {
      throw repoError('The account is still moving in', 409, 'AccountDeactivated');
    }
  }

  /**
   * Make room for an account that moves here with its DID: a file with no commit yet, announced to nobody. Idempotent.
   * An account that is active here is refused. One that left (deactivated) keeps what it has until `importRepo`.
   */
  async beginImport(input: { did: string; canonicalAccountId: string }) {
    const did = this.checkDid(input?.did);
    if (typeof input.canonicalAccountId !== 'string' || !input.canonicalAccountId) {
      invalid('canonicalAccountId is required');
    }
    return this.mutex.run(did, async () => {
      this.assertImportable(did);
      const left = this.store.indexEntry(did);
      if (left?.status === IMPORTING_STATUS && left.canonicalAccountId !== input.canonicalAccountId) {
        // From a sign-up that failed: nothing in it was ever announced.
        await this.store.delete(did);
        this.didKeys.delete(did);
      }
      this.store.create(did, input.canonicalAccountId, IMPORTING_STATUS);
      // An account that comes back has an entry already, which create() leaves alone.
      this.store.setIndexStatus(did, IMPORTING_STATUS);
      return { did, importing: true };
    });
  }

  private assertImportable(did: string) {
    const status = this.store.indexEntry(did)?.status;
    if (status === undefined || status === IMPORTING_STATUS || status === 'deactivated') return;
    if (status === 'active') throw repoError('The account is already active here', 409, 'RepoAlreadyExists');
    throw repoError(`The account is ${status}`, 403, 'AccountUnavailable');
  }

  /**
   * com.atproto.repo.importRepo: make the CAR's repository this account's own (repo-import.mts). The whole repository is
   * checked first; only then does it replace what an earlier import left. Every record is kept as it is, under a new
   * commit signed with the account's key here, whose revision is after the old server's. `signingKey` (a did:key) is the
   * key the old server signs with; when it is given, the CAR's commit must verify against it.
   *
   * An import that stops half-way leaves a repository without a head, which cannot be activated: import it again.
   */
  async importRepo(input: { did: string; car: AsyncIterable<Uint8Array>; signingKey?: string }) {
    const did = this.checkDid(input?.did);
    if (this.openImports >= this.maxConcurrentImports) {
      throw repoError('Too many repository imports in progress', 503, 'RepoBusy', { retryable: true });
    }
    this.openImports += 1;
    try {
      return await this.mutex.run(did, () =>
        this.store.use(did, async handle => {
          this.assertImportable(did);
          const { db } = handle;
          const settings = fillQuickly(db);
          try {
            const root = await stageCar(db, input.car, this.maxImportBytes);
            const source = readStagedCommit(db, root);
            if (source.did !== did) invalid('The repository belongs to another account');
            if (
              input.signingKey !== undefined &&
              !(await verifyCommitSig(source.commit as unknown as Parameters<typeof verifyCommitSig>[0], input.signingKey))
            ) {
              invalid('The signature of the repository does not verify');
            }
            for await (const step of walkStaged(db, source.data)) if (step.kind === 'record') decodeRecord(step);

            const rev = this.nextRev(source.rev, handle.storage.head()?.rev);
            const commit = await this.signedCommit(did, handle.info.canonicalAccountId, source.data, rev);
            const time = new Date(this.now()).toISOString();
            this.store.setIndexStatus(did, IMPORTING_STATUS);
            db.prepare('DELETE FROM repo_root WHERE did = ?').run(did);
            await clearRepository(db);
            const records = await copyStaged(db, {
              did,
              data: source.data,
              rev,
              time,
              // Records from Bluesky's first months name their pictures the old way ({cid, mimeType}), or with no size.
              blobCids: record =>
                Array.from(enumBlobRefs(record, { allowLegacy: true, strict: false }), blob => getBlobCidString(blob))
            });
            // From here on it counts: this commit is on disk, and everything before it, once it returns.
            settings.restore();
            db.transaction(() => {
              this.insertBlocks(db, commit.blocks, rev);
              db.prepare('INSERT INTO repo_root (did, cid, data_cid, rev, indexed_at) VALUES (?, ?, ?, ?, ?)').run(
                did,
                commit.cid.toString(),
                source.data.toString(),
                rev,
                time
              );
            }).immediate();
            return { did, cid: commit.cid.toString(), rev, records };
          } finally {
            settings.restore();
            await dropStaging(db);
          }
        })
      );
    } finally {
      this.openImports -= 1;
    }
  }

  /** A revision after each of `earlier`. One from a clock far ahead is passed over: relays refused it as well. */
  private nextRev(...earlier: (string | null | undefined)[]): string {
    let latest: string | undefined;
    const limit = (this.now() + MAX_REV_SKEW_MS) * 1000;
    for (const rev of earlier) {
      if (!rev || !isValidTid(rev) || new TID(rev).timestamp() > limit) continue;
      if (!latest || rev > latest) latest = rev;
    }
    return TID.nextStr(latest);
  }

  /** A signed commit over an existing tree. */
  private async signedCommit(did: string, canonicalAccountId: string, data: Cid, rev: string) {
    const keypair = await this.keypairFor(did, canonicalAccountId);
    const commit = await signCommit({ did, version: 3, data, rev, prev: null } as Parameters<typeof signCommit>[0], keypair);
    const blocks = new BlockMap();
    const cid = await blocks.add(commit as unknown as LexValue);
    return { cid, blocks };
  }

  /**
   * com.atproto.server.activateAccount for an account that moved in: a fresh commit over the imported tree (its revision
   * is after anything the old server signed meanwhile), then `#identity`, `#account` and a `#sync` at that commit, from
   * which relays and AppViews read the repository again. Nothing is announced as a new record. An account that was only
   * deactivated comes back the same way; for an active one nothing happens.
   *
   * Call it once the DID document names this server and this server's key: until then relays refuse these events.
   */
  async activateRepo(input: { did: string; handle?: string }) {
    const did = this.checkDid(input?.did);
    if (input.handle !== undefined && (typeof input.handle !== 'string' || !input.handle)) {
      invalid('handle must be a string');
    }
    return this.mutex.run(did, () =>
      this.store.use(did, async handle => {
        const { db } = handle;
        const head = handle.storage.head();
        if (this.store.indexEntry(did)?.status === 'active') {
          if (!head) throw repoError('Repository not found', 404, 'RepoNotFound');
          return { did, activated: false, cid: head.cid, rev: head.rev };
        }
        this.assertImportable(did);
        if (!head) throw repoError('The repository has not been imported yet', 409, 'RepoNotFound');
        const data = parseCid(head.dataCid);
        // Left behind when the process stopped during an import.
        await dropStaging(db);
        // The key may have been read before the move: ask for it again.
        this.forgetKey(did);
        const rev = this.nextRev(head.rev);
        const commit = await this.signedCommit(did, handle.info.canonicalAccountId, data, rev);
        const cid = commit.cid.toString();
        const carBytes = await blocksToCarFile(commit.cid, commit.blocks);
        const time = new Date(this.now()).toISOString();
        const identity: Record<string, LexValue> = { did, time };
        if (input.handle) identity.handle = input.handle.toLowerCase();
        this.store.markPending(did);
        db.transaction(() => {
          const swapped = db
            .prepare('UPDATE repo_root SET cid = ?, rev = ?, indexed_at = ? WHERE did = ? AND cid = ?')
            .run(cid, rev, time, did, head.cid);
          if (swapped.changes !== 1) throw repoError('Repository head moved during the commit', 409, 'InvalidSwap');
          this.insertBlocks(db, commit.blocks, rev);
          db.prepare('DELETE FROM repo_block WHERE cid = ?').run(head.cid);
          this.insertOutbox(db, '#identity', rev, null, identity, { did });
          this.insertOutbox(db, '#account', rev, null, { did, time, active: true }, { did });
          this.insertOutbox(db, '#sync', rev, cid, { did, rev, blocks: carBytes, time }, { did, rev, commit: cid });
        }).immediate();
        // After the events are safely queued: a crash in between announces the account once more, never not at all.
        this.store.setIndexStatus(did, 'active');
        this.committed(did);
        return { did, activated: true, cid, rev };
      })
    );
  }

  /** The repository's part of com.atproto.server.checkAccountStatus. */
  async getImportState(input: { did: string }) {
    const did = this.checkDid(input?.did);
    const entry = this.store.indexEntry(did);
    if (!entry) throw repoError('Repository not found', 404, 'RepoNotFound');
    return this.store.use(did, handle => {
      const head = handle.storage.head();
      const count = (sql: string) => (handle.db.prepare(sql).get() as { n: number }).n;
      return {
        did,
        activated: entry.status === 'active',
        importing: entry.status === IMPORTING_STATUS,
        repoCommit: head?.cid ?? null,
        repoRev: head?.rev ?? null,
        // Before a head there may be parts of an import that stopped: they count for nothing.
        repoBlocks: head ? count('SELECT count(*) AS n FROM repo_block') : 0,
        indexedRecords: head ? count('SELECT count(*) AS n FROM record') : 0,
        expectedBlobs: head ? count('SELECT count(DISTINCT blob_cid) AS n FROM record_blob') : 0
      };
    });
  }

  /** The blobs the records name, each with every record naming it, by CID after `cursor` (for a move here). */
  async listRecordBlobs(input: { did: string; limit?: number; cursor?: string }) {
    const did = this.checkDid(input?.did);
    const limit = Math.min(1000, Math.max(1, Math.floor(Number(input.limit ?? 500)) || 500));
    if (input.cursor !== undefined && (typeof input.cursor !== 'string' || input.cursor.length > 200)) {
      invalid('Invalid cursor');
    }
    return this.store.use(did, handle => {
      if (!handle.storage.head()) throw repoError('Repository not found', 404, 'RepoNotFound');
      const rows = handle.db
        .prepare(
          `SELECT blob_cid, json_group_array(record_uri) AS record_uris FROM record_blob
           WHERE blob_cid > ? GROUP BY blob_cid ORDER BY blob_cid LIMIT ?`
        )
        .all(input.cursor ?? '', limit) as { blob_cid: string; record_uris: string }[];
      const blobs = rows.map(row => ({ cid: row.blob_cid, recordUris: (JSON.parse(row.record_uris) as string[]).sort() }));
      const last = rows[rows.length - 1];
      return rows.length === limit && last ? { blobs, cursor: last.blob_cid } : { blobs };
    });
  }

  private readReceipt(db: Database, key: string, hash: string): ApplyWritesResult | null {
    const row = db.prepare('SELECT request_hash, result FROM write_receipt WHERE idempotency_key = ?').get(key) as
      | { request_hash: string; result: string }
      | undefined;
    if (!row) return null;
    if (row.request_hash !== hash) {
      throw repoError('Idempotency key was used for another request', 409, 'IdempotencyKeyReused');
    }
    return JSON.parse(row.result) as ApplyWritesResult;
  }

  /** Check existence and swapRecord of every write; answers the current CID of each written path. */
  private checkRecords(db: Database, prepared: PreparedWrite[]): Map<string, string> {
    const current = new Map<string, string>();
    const stmt = db.prepare('SELECT cid FROM record WHERE uri = ?');
    for (const write of prepared) {
      const row = stmt.get(write.uri) as { cid: string } | undefined;
      const cid = row?.cid ?? null;
      if (cid) current.set(write.uri, cid);
      if (write.op.action === WriteOpAction.Create && cid) {
        throw repoError('Record already exists', 400, 'InvalidRequest', { uri: write.uri });
      }
      if (write.op.action !== WriteOpAction.Create && !cid) {
        throw repoError('Record not found', 400, 'RecordNotFound', { uri: write.uri });
      }
      if (write.hasSwapRecord && (write.swapRecord ?? null) !== cid) {
        throw repoError('Record was at a different version', 400, 'InvalidSwap', { uri: write.uri, current: cid });
      }
    }
    return current;
  }

  /**
   * Deletes that leave one record per subject in the ONE_PER_SUBJECT collections this commit writes to. As in the
   * reference PDS (createRecord, getBacklinkConflicts), a new record replaces the account's earlier ones of the same
   * subject, whichever app wrote them. Follow copies left from before this check go too, except the oldest, the one
   * Bluesky's AppView indexed. What does not fit in one commit waits for the next one.
   */
  private surplusRecords(db: Database, did: string, requested: PreparedWrite[]): PreparedWrite[] {
    const uris = new Set(requested.map(write => write.uri));
    // A delete (an unfollow, an unlike) removes only the record it names, so a client that deletes every copy itself
    // still finds them all.
    const subjects = new Map<string, Set<string>>();
    for (const { op } of requested) {
      if (op.action === WriteOpAction.Delete || !ONE_PER_SUBJECT.has(op.collection)) continue;
      const subject = subjectOf(op.record);
      if (subject) subjects.set(op.collection, (subjects.get(op.collection) ?? new Set()).add(subject));
    }
    const replaced: PreparedWrite[] = [];
    const leftovers: PreparedWrite[] = [];
    for (const [collection, written] of subjects) {
      const sweep = collection === FOLLOW_COLLECTION;
      // DAG-CBOR holds a string's UTF-8 bytes as they are, so SQLite can pass over the records that do not name the
      // one subject; an account may have very many likes.
      const only = !sweep && written.size === 1 ? [...written][0] : '';
      const rows = db
        .prepare(
          `SELECT record.uri, record.rkey, repo_block.content FROM record JOIN repo_block ON repo_block.cid = record.cid
           WHERE record.collection = ? AND instr(repo_block.content, CAST(? AS BLOB)) > 0
           ORDER BY record.repo_rev, record.rkey`
        )
        .iterate(collection, only) as IterableIterator<{ uri: string; rkey: string; content: Uint8Array }>;
      const kept = new Set<string>();
      for (const row of rows) {
        const subject = uris.has(row.uri) ? undefined : subjectOf(decode(row.content));
        if (!subject) continue;
        const remove = () => prepareWrite(did, { action: 'delete', collection, rkey: row.rkey }, replaced.length);
        if (written.has(subject)) replaced.push(remove());
        else if (sweep && kept.has(subject)) leftovers.push(remove());
        else kept.add(subject);
      }
    }
    return [...replaced, ...leftovers].slice(0, MAX_WRITES_PER_COMMIT - requested.length);
  }

  private insertBlocks(db: Database, blocks: BlockMap, rev: string) {
    const stmt = db.prepare('INSERT OR IGNORE INTO repo_block (cid, repo_rev, size, content) VALUES (?, ?, ?, ?)');
    for (const { cid, bytes } of blocks) stmt.run(cid.toString(), rev, bytes.length, Buffer.from(bytes));
  }

  private indexRecords(db: Database, prepared: PreparedWrite[], results: WriteResult[], rev: string, time: string) {
    const upsert = db.prepare(
      `INSERT INTO record (uri, cid, collection, rkey, repo_rev, indexed_at) VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT (uri) DO UPDATE SET cid = excluded.cid, repo_rev = excluded.repo_rev, indexed_at = excluded.indexed_at`
    );
    const remove = db.prepare('DELETE FROM record WHERE uri = ?');
    const clearBlobs = db.prepare('DELETE FROM record_blob WHERE record_uri = ?');
    const addBlob = db.prepare('INSERT OR IGNORE INTO record_blob (blob_cid, record_uri) VALUES (?, ?)');
    prepared.forEach((write, index) => {
      const op = write.op;
      if (op.action === WriteOpAction.Delete) {
        remove.run(write.uri);
        return;
      }
      upsert.run(write.uri, results[index]?.cid, op.collection, op.rkey, rev, time);
      clearBlobs.run(write.uri);
      for (const blob of write.blobCids) addBlob.run(blob, write.uri);
    });
  }

  private insertOutbox(
    db: Database,
    kind: string,
    rev: string,
    commitCid: string | null,
    body: Record<string, LexValue>,
    internal: Record<string, unknown>
  ) {
    db.prepare(
      'INSERT INTO outbox (kind, rev, commit_cid, frame_body, internal, created_at) VALUES (?, ?, ?, ?, ?, ?)'
    ).run(
      kind,
      rev,
      commitCid,
      Buffer.from(encode(body)),
      JSON.stringify(internal),
      new Date(this.now()).toISOString()
    );
  }

  /** The `#commit` body without `seq` (assigned by the sequencer). Deprecated fields kept as the reference. */
  private commitFrame(input: {
    did: string;
    rev: string;
    since: string | null;
    commit: Cid;
    carBytes: Uint8Array;
    ops: Record<string, LexValue>[];
    prevData?: Cid;
    time: string;
  }): Record<string, LexValue> {
    const frame: Record<string, LexValue> = {
      repo: input.did,
      rev: input.rev,
      since: input.since,
      commit: input.commit,
      blocks: input.carBytes,
      ops: input.ops,
      blobs: [],
      tooBig: false,
      rebase: false,
      time: input.time
    };
    if (input.prevData) frame.prevData = input.prevData;
    return frame;
  }

  // ---------------------------------------------------------------------------------------------------------------
  // Reads
  // ---------------------------------------------------------------------------------------------------------------

  async getHead(input: { did: string }): Promise<RepoHead> {
    const did = this.checkDid(input?.did);
    return this.store.use(did, handle => {
      const head = handle.storage.head();
      if (!head) throw repoError('Repository not found', 404, 'RepoNotFound');
      return head;
    });
  }

  // -------------------------------------------------------------------------------------------------------------
  // Permissioned spaces, member side (space-repo.mts): the account's repos in spaces. Never on the firehose.
  // -------------------------------------------------------------------------------------------------------------

  /** com.atproto.space.applyWrites (and createRecord, putRecord, deleteRecord): one commit, under the DID's lock. */
  async spaceApplyWrites(input: { did: string; space: string; writes: SpaceWriteInput[]; allowBlobs?: boolean }) {
    const did = this.checkDid(input?.did);
    const { ref, prepared } = await prepareSpaceWrites(did, input.space, input.writes, input?.allowBlobs === true);
    if (prepared.length === 0) invalid('writes must be a non-empty array');
    return this.mutex.run(did, () =>
      this.store.use(did, handle => {
        if (!handle.storage.head()) throw repoError('Repository not found', 404, 'RepoNotFound');
        let result: ReturnType<typeof applySpaceWrites> = null;
        handle.db
          .transaction(() => {
            result = applySpaceWrites(handle.db, did, ref, prepared, this.now);
          })
          .immediate();
        return result as unknown as NonNullable<ReturnType<typeof applySpaceWrites>>;
      })
    );
  }

  /** com.atproto.space.clearRecords: null when there was nothing to delete. */
  async spaceClearRecords(input: { did: string; space: string; keep?: string[] }) {
    const did = this.checkDid(input?.did);
    const ref = parseSpace(input.space);
    return this.mutex.run(did, () =>
      this.store.use(did, handle => {
        let result: ReturnType<typeof clearSpaceRecords> = null;
        handle.db
          .transaction(() => {
            result = clearSpaceRecords(handle.db, did, ref, input.keep ?? []);
          })
          .immediate();
        return result;
      })
    );
  }

  /** The MAC headers a space read asked for, if any (none without `acceptSignature`). */
  private async spaceMacFor(
    did: string,
    canonicalAccountId: string,
    acceptSignature: string | undefined,
    profile: 'atproto-space-commit' | 'atproto-space-record',
    subject: { commit?: SpaceCommitJson; record?: { uri: string; cid: string } }
  ): Promise<Record<string, string> | null> {
    if (acceptSignature === undefined || acceptSignature === '') return null;
    if (typeof acceptSignature !== 'string' || acceptSignature.length > 4096) invalid('Malformed Accept-Signature');
    if (!this.signer.spaceMac) throw repoError('Space MACs are not available here', 501, 'InvalidSpaceMac');
    return this.signer.spaceMac({ did, canonicalAccountId, acceptSignature, profile, ...subject });
  }

  async spaceGetRecord(input: {
    did: string;
    space: string;
    collection: string;
    rkey: string;
    cid?: string;
    acceptSignature?: string;
  }) {
    const did = this.checkDid(input?.did);
    return this.store.use(did, async handle => {
      const record = getSpaceRecord(handle.db, did, input);
      if (!record) throw repoError('Record not found', 404, 'RecordNotFound');
      const macHeaders = await this.spaceMacFor(
        did,
        handle.info.canonicalAccountId,
        input.acceptSignature,
        'atproto-space-record',
        {
          record: { uri: record.uri, cid: record.cid }
        }
      );
      return macHeaders ? { ...record, macHeaders } : record;
    });
  }

  async spaceListRecords(input: {
    did: string;
    space: string;
    collection?: string;
    limit?: number;
    cursor?: string;
    excludeValues?: boolean;
  }) {
    const did = this.checkDid(input?.did);
    return this.store.use(did, handle => listSpaceRecords(handle.db, did, input));
  }

  async spaceGetLatestCommit(input: { did: string; space: string; acceptSignature?: string }) {
    const did = this.checkDid(input?.did);
    const space = parseSpace(input.space).toString();
    return this.store.use(did, async handle => {
      const commit = spaceCommit(handle.db, did, space);
      if (!commit) throw repoError(`Could not find repo for space: ${space}`, 404, 'RepoNotFound');
      const macHeaders = await this.spaceMacFor(
        did,
        handle.info.canonicalAccountId,
        input.acceptSignature,
        'atproto-space-commit',
        {
          commit
        }
      );
      return macHeaders ? { commit, macHeaders } : { commit };
    });
  }

  async spaceListRepoOps(input: {
    did: string;
    space: string;
    since?: string;
    cursor?: string;
    limit?: number;
    excludeValues?: boolean;
    acceptSignature?: string;
  }) {
    const did = this.checkDid(input?.did);
    return this.store.use(did, async handle => {
      const result = listSpaceRepoOps(handle.db, did, input);
      if (!result) throw repoError(`Could not find repo for space: ${String(input.space)}`, 404, 'RepoNotFound');
      const macHeaders = await this.spaceMacFor(
        did,
        handle.info.canonicalAccountId,
        input.acceptSignature,
        'atproto-space-commit',
        {
          commit: result.commit
        }
      );
      return macHeaders ? { ...result, macHeaders } : result;
    });
  }

  /**
   * com.atproto.space.getRepo: the whole repo as a STAR archive (@atproto/space writeRepoStar), read from one
   * snapshot so it matches its commit. Space repos are small; one above MAX_SPACE_STAR_BYTES is refused.
   */
  async spaceGetRepo(input: { did: string; space: string; acceptSignature?: string }) {
    const did = this.checkDid(input?.did);
    const space = parseSpace(input.space).toString();
    return this.store.use(did, async handle => {
      const snapshot = this.store.openSnapshot(did);
      try {
        snapshot.exec('BEGIN');
        const commit = spaceCommit(snapshot, did, space);
        if (!commit) throw repoError(`Could not find repo for space: ${space}`, 404, 'RepoNotFound');
        const page = snapshot.prepare(
          'SELECT uri, collection, rkey, value FROM space_record WHERE space = ? AND uri > ? ORDER BY uri ASC LIMIT 500'
        );
        const records = async function* () {
          let after = '';
          for (;;) {
            const rows = page.all(space, after) as {
              uri: string;
              collection: string;
              rkey: string;
              value: Uint8Array;
            }[];
            for (const row of rows)
              yield { collection: row.collection as never, rkey: row.rkey as never, bytes: row.value };
            const last = rows[rows.length - 1];
            if (!last) return;
            after = last.uri;
          }
        };
        const chunks: Uint8Array[] = [];
        let size = 0;
        for await (const chunk of writeRepoStar(
          { ...commit, data: new Uint8Array(Buffer.from(commit.data, 'base64')) } as never,
          records()
        )) {
          size += chunk.length;
          if (size > MAX_SPACE_STAR_BYTES) {
            throw repoError(`Space repo is larger than ${MAX_SPACE_STAR_BYTES} bytes`, 413, 'RepoTooLarge');
          }
          chunks.push(chunk);
        }
        const macHeaders = await this.spaceMacFor(
          did,
          handle.info.canonicalAccountId,
          input.acceptSignature,
          'atproto-space-commit',
          {
            commit
          }
        );
        return { commit, star: Buffer.concat(chunks), ...(macHeaders ? { macHeaders } : {}) };
      } finally {
        try {
          if (snapshot.inTransaction) snapshot.exec('COMMIT');
          snapshot.close();
        } catch {
          // already closed
        }
      }
    });
  }

  // -------------------------------------------------------------------------------------------------------------
  // Permissioned spaces, authority side (space-authority.mts): the spaces this account governs.
  // -------------------------------------------------------------------------------------------------------------

  /** Run a planned authority change: plan, prepare its published records' writes, apply, all under the DID's lock. */
  private async spaceAuthorityChange<T>(
    did: string,
    ref: import('@atproto/syntax').SpaceRef,
    plan: (db: Database) => SpaceWriteInput[],
    apply: (db: Database, prepared: authority.PreparedWrites) => T
  ): Promise<T> {
    return this.mutex.run(did, () =>
      this.store.use(did, async handle => {
        if (!handle.storage.head()) throw repoError('Repository not found', 404, 'RepoNotFound');
        const prepared = await authority.preparePublished(ref, plan(handle.db));
        let result: T | undefined;
        handle.db
          .transaction(() => {
            result = apply(handle.db, prepared);
          })
          .immediate();
        return result as T;
      })
    );
  }

  /** com.atproto.space.createSpace. */
  async spaceCreate(input: { did: string; spaceType: string; skey?: string; policy: unknown }) {
    const did = this.checkDid(input?.did);
    const { ref, policy } = authority.checkCreateInput(did, input);
    const commit = await this.spaceAuthorityChange(
      did,
      ref,
      db => authority.planCreateSpace(db, ref, policy),
      (db, prepared) => authority.createSpace(db, ref, policy, prepared, this.now)
    );
    return { space: ref.toString(), commit };
  }

  /** com.atproto.space.updateSpace. */
  async spaceUpdate(input: { did: string; space: string; policy: unknown }) {
    const did = this.checkDid(input?.did);
    const ref = authority.ownSpace(did, input.space);
    const policy = authority.normalizePolicy(input.policy);
    const commit = await this.spaceAuthorityChange(
      did,
      ref,
      db => authority.planUpdateSpace(db, ref, policy),
      (db, prepared) => authority.updateSpace(db, ref, policy, prepared, this.now)
    );
    return { commit };
  }

  /** The provider's moderators hide a space this account governs, or show it again (space-authority.setSpaceHidden). */
  async spaceSetHidden(input: { did: string; space: string; hidden: boolean }) {
    const did = this.checkDid(input?.did);
    return this.mutex.run(did, () =>
      this.store.use(did, handle => {
        let result: ReturnType<typeof authority.setSpaceHidden> | undefined;
        handle.db
          .transaction(() => {
            result = authority.setSpaceHidden(handle.db, did, input, this.now);
          })
          .immediate();
        return result as ReturnType<typeof authority.setSpaceHidden>;
      })
    );
  }

  /** com.atproto.space.deleteSpace: the syncers owed a deletion notice (deleted false: already deleted). */
  async spaceDelete(input: { did: string; space: string }) {
    const did = this.checkDid(input?.did);
    return this.mutex.run(did, () =>
      this.store.use(did, handle => {
        let result: ReturnType<typeof authority.deleteSpace> = null;
        handle.db
          .transaction(() => {
            result = authority.deleteSpace(handle.db, did, input.space, this.now);
          })
          .immediate();
        const deleted = result as ReturnType<typeof authority.deleteSpace>;
        return deleted
          ? {
              deleted: true,
              registrations: deleted.registrations,
              ...(deleted.blobs ? { blobs: deleted.blobs } : {})
            }
          : { deleted: false, registrations: [] };
      })
    );
  }

  /** com.atproto.memberspace.putMembers. */
  async spacePutMembers(input: { did: string; space: string; members: unknown }) {
    const did = this.checkDid(input?.did);
    const ref = authority.ownSpace(did, input.space);
    const members = authority.checkMembers(input.members);
    return this.spaceAuthorityChange(
      did,
      ref,
      db => authority.planPutMembers(db, ref, members),
      (db, prepared) => authority.putMembers(db, ref, members, prepared, this.now)
    );
  }

  /** com.atproto.memberspace.removeMembers. */
  async spaceRemoveMembers(input: { did: string; space: string; dids: unknown }) {
    const did = this.checkDid(input?.did);
    const ref = authority.ownSpace(did, input.space);
    const dids = authority.checkDids(input.dids);
    return this.spaceAuthorityChange(
      did,
      ref,
      db => authority.planRemoveMembers(db, ref, dids),
      (db, prepared) => authority.removeMembers(db, ref, dids, prepared, this.now)
    );
  }

  /** A synchronous authority write (writer set, registrations) in one transaction under the DID's lock. */
  private async spaceAuthorityWrite<T>(did: string, write: (db: Database) => T): Promise<T> {
    return this.mutex.run(did, () =>
      this.store.use(did, handle => {
        let result: T | undefined;
        handle.db
          .transaction(() => {
            result = write(handle.db);
          })
          .immediate();
        return result as T;
      })
    );
  }

  /** Record a member's newer repo state (notifyRepoUpdate, already authorized): the sequenced entry, or null. */
  async spaceRecordWriter(input: { did: string; space: string; repo: string; repoRev: string; data: string }) {
    const did = this.checkDid(input?.did);
    return { entry: await this.spaceAuthorityWrite(did, db => authority.recordWriter(db, did, input, this.now)) };
  }

  /** com.atproto.space.removeWriter: the sequenced removal, or null when the repo was not a writer. */
  async spaceRemoveWriter(input: { did: string; space: string; repo: string }) {
    const did = this.checkDid(input?.did);
    return { entry: await this.spaceAuthorityWrite(did, db => authority.removeWriter(db, did, input, this.now)) };
  }

  /** Register, renew or withdraw a syncer's endpoint for a space's notices. */
  async spacePutNotifyRegistration(input: {
    did: string;
    space: string;
    endpoint: string;
    token: string;
    expiresAt?: string;
    remove?: boolean;
  }) {
    const did = this.checkDid(input?.did);
    return this.spaceAuthorityWrite(did, db => authority.putNotifyRegistration(db, did, input));
  }

  /** The registrations a writer-set update goes to; lapsed ones are claimed for their one expiry notice. */
  async spaceClaimNotifyTargets(input: { did: string; space: string }) {
    const did = this.checkDid(input?.did);
    return this.spaceAuthorityWrite(did, db => authority.claimNotifyTargets(db, did, input, this.now));
  }

  async spaceGet(input: { did: string; space: string }) {
    const did = this.checkDid(input?.did);
    return this.store.use(did, handle => authority.getSpace(handle.db, did, input.space));
  }

  async spaceListMembers(input: { did: string; space: string; limit?: number; cursor?: string }) {
    const did = this.checkDid(input?.did);
    return this.store.use(did, handle => authority.listMembers(handle.db, did, input));
  }

  async spaceGetMember(input: { did: string; space: string; member: string }) {
    const did = this.checkDid(input?.did);
    return this.store.use(did, handle => authority.getMember(handle.db, did, input));
  }

  async spaceListWriters(input: { did: string; space: string; limit?: number; cursor?: string }) {
    const did = this.checkDid(input?.did);
    return this.store.use(did, handle => authority.listWriters(handle.db, did, input));
  }

  async spaceSyncState(input: { did: string; space: string; endpoint?: string; token?: string }) {
    const did = this.checkDid(input?.did);
    return this.store.use(did, handle => authority.syncState(handle.db, did, input));
  }

  // -------------------------------------------------------------------------------------------------------------
  // Permissioned spaces, moving between hosts with the account (com.atproto.space.exportSpaceMeta, importSpaceMeta,
  // importRepo). A Pod that moves as a whole takes its repository file along; these serve the ATProto way of moving
  // an account, so a space moves with its authority to or from any PDS.
  // -------------------------------------------------------------------------------------------------------------

  /** com.atproto.space.exportSpaceMeta: a space this account governs, as a STAR archive (atproto-space-meta). */
  async spaceExportMeta(input: { did: string; space: string }): Promise<Buffer> {
    const did = this.checkDid(input?.did);
    const archive = await this.store.use(did, handle => authority.exportSpaceMeta(handle.db, did, input.space));
    const chunks: Uint8Array[] = [];
    let size = 0;
    for await (const chunk of writeSpaceMetaStar(archive as never)) {
      size += chunk.length;
      if (size > MAX_SPACE_META_BYTES) {
        throw repoError(`Space settings are larger than ${MAX_SPACE_META_BYTES} bytes`, 413, 'ArchiveTooLarge');
      }
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  }

  /** com.atproto.space.importSpaceMeta: govern a space of this account's own here, from its previous host's archive. */
  async spaceImportMeta(input: { did: string; star: Uint8Array }) {
    const did = this.checkDid(input?.did);
    if (!(input.star instanceof Uint8Array) || input.star.length > MAX_SPACE_META_BYTES) {
      throw repoError(
        `Space settings must be a STAR archive of at most ${MAX_SPACE_META_BYTES} bytes`,
        413,
        'ArchiveTooLarge'
      );
    }
    let archive: authority.SpaceMetaArchiveJson;
    try {
      archive = (await readSpaceMetaStar([input.star])) as never;
    } catch (error) {
      throw repoError(`Invalid space settings archive: ${(error as Error).message}`, 400, 'InvalidSpaceMeta');
    }
    const meta = authority.checkSpaceMeta(did, archive);
    await this.mutex.run(did, () =>
      this.store.use(did, handle => {
        if (!handle.storage.head()) throw repoError('Repository not found', 404, 'RepoNotFound');
        handle.db.transaction(() => authority.importSpaceMeta(handle.db, meta, this.now)).immediate();
      })
    );
    return { space: meta.ref.toString() };
  }

  /**
   * com.atproto.space.importRepo: this account's repo in a space, from its previous host's STAR archive. In a space
   * this account governs, its settings come first (importSpaceMeta), and the policy and member records are published
   * again from them rather than taken from the archive. The commit answers the writer set and the space's syncers.
   */
  async spaceImportRepo(input: { did: string; star: Uint8Array }) {
    const did = this.checkDid(input?.did);
    if (!(input.star instanceof Uint8Array) || input.star.length > MAX_SPACE_STAR_BYTES) {
      throw repoError(
        `A space repo must be a STAR archive of at most ${MAX_SPACE_STAR_BYTES} bytes`,
        413,
        'RepoTooLarge'
      );
    }
    let repo: Awaited<ReturnType<typeof readRepoStar>>;
    try {
      repo = await readRepoStar([input.star]);
    } catch (error) {
      throw repoError(`Invalid space repo archive: ${(error as Error).message}`, 400, 'InvalidRepoFile');
    }
    let ref: ReturnType<typeof parseSpace>;
    let records: Awaited<ReturnType<typeof prepareSpaceImport>>;
    try {
      if (repo.commit.repo !== did) {
        throw repoError('Repo does not match the authenticated account', 400, 'RepoMismatch');
      }
      ref = parseSpace(repo.commit.space);
      // Consuming every record lets readRepoStar check them against the commit's data when the archive ends.
      records = await prepareSpaceImport(did, ref, repo.records as never, authority.PUBLISHED_COLLECTIONS);
    } catch (error) {
      if (typeof (error as { code?: unknown }).code === 'number') throw error; // already answered (repoError)
      throw repoError(`Invalid space repo archive: ${(error as Error).message}`, 400, 'InvalidRepoFile');
    } finally {
      await Promise.resolve(repo[Symbol.asyncDispose]?.()).catch(() => undefined);
    }
    const own = ref.spaceDid === did;
    const imported: { blobs?: SpaceBlobChange } = {};
    return this.mutex.run(did, () =>
      this.store.use(did, async handle => {
        if (!handle.storage.head()) throw repoError('Repository not found', 404, 'RepoNotFound');
        let commit: SpaceCommitJson | null = null;
        handle.db
          .transaction(() => {
            commit = importSpaceRepo(
              handle.db,
              did,
              ref,
              records,
              own ? authority.PUBLISHED_COLLECTIONS : [],
              this.now,
              imported
            );
          })
          .immediate();
        if (own) {
          // Their CIDs are computed outside the transaction; a failure here leaves the import done and the published
          // records as they were, and importing again republishes them.
          const prepared = await authority.preparePublished(ref, authority.planRepublish(handle.db, ref));
          handle.db
            .transaction(() => {
              commit = authority.republish(handle.db, ref, prepared, this.now) ?? commit;
            })
            .immediate();
        }
        return {
          space: ref.toString(),
          commit: commit as unknown as SpaceCommitJson,
          ...(imported.blobs ? { blobs: imported.blobs } : {})
        };
      })
    );
  }

  /** com.atproto.space.getBlob: whether a record of the space in this account's repo references the blob. */
  async spaceHasBlob(input: { did: string; space: string; cid: string }) {
    const did = this.checkDid(input?.did);
    return this.store.use(did, handle => ({ referenced: spaceHasBlob(handle.db, input) }));
  }

  /** com.atproto.space.listBlobs. */
  async spaceListBlobs(input: { did: string; space: string; limit?: number; cursor?: string }) {
    const did = this.checkDid(input?.did);
    return this.store.use(did, handle => listSpaceBlobs(handle.db, input));
  }

  async spaceListSpaces(input: {
    did: string;
    limit?: number;
    cursor?: string;
    spaceType?: string;
    spaceDid?: string;
  }) {
    const did = this.checkDid(input?.did);
    return this.store.use(did, handle => listSpaces(handle.db, did, input));
  }

  async getRecord(input: { did: string; collection: string; rkey: string; cid?: string }) {
    const did = this.checkDid(input?.did);
    if (!isValidNsid(input.collection) || !isValidRecordKey(input.rkey)) invalid('Invalid collection or record key');
    const uri = `at://${did}/${input.collection}/${input.rkey}`;
    return this.store.use(did, async handle => {
      const row = handle.db.prepare('SELECT cid FROM record WHERE uri = ?').get(uri) as { cid: string } | undefined;
      if (!row || (input.cid && input.cid !== row.cid)) throw repoError('Record not found', 404, 'RecordNotFound');
      const value = await handle.storage.readRecord(parseCid(row.cid));
      return { uri, cid: row.cid, value: lexToJson(value) };
    });
  }

  async listRecords(input: { did: string; collection: string; limit?: number; cursor?: string; reverse?: boolean }) {
    const did = this.checkDid(input?.did);
    if (!isValidNsid(input.collection)) invalid('Invalid collection');
    const limit = Math.min(100, Math.max(1, Math.floor(Number(input.limit ?? 50)) || 50));
    if (input.cursor !== undefined && (typeof input.cursor !== 'string' || !isValidRecordKey(input.cursor))) {
      invalid('Invalid cursor');
    }
    // Newest first by default (record keys are usually TIDs), as the reference PDS lists them.
    const ascending = input.reverse === true;
    const sql = `SELECT uri, cid, rkey FROM record WHERE collection = ?${
      input.cursor ? (ascending ? ' AND rkey > ?' : ' AND rkey < ?') : ''
    } ORDER BY rkey ${ascending ? 'ASC' : 'DESC'} LIMIT ?`;
    return this.store.use(did, async handle => {
      const params: unknown[] = [input.collection];
      if (input.cursor) params.push(input.cursor);
      params.push(limit);
      const rows = handle.db.prepare(sql).all(...params) as { uri: string; cid: string; rkey: string }[];
      const records = [];
      for (const row of rows) {
        records.push({
          uri: row.uri,
          cid: row.cid,
          value: lexToJson(await handle.storage.readRecord(parseCid(row.cid)))
        });
      }
      const last = rows[rows.length - 1];
      return rows.length === limit && last ? { records, cursor: last.rkey } : { records };
    });
  }

  async describeRepo(input: { did: string }) {
    const did = this.checkDid(input?.did);
    return this.store.use(did, handle => {
      const head = handle.storage.head();
      if (!head) throw repoError('Repository not found', 404, 'RepoNotFound');
      const rows = handle.db.prepare('SELECT DISTINCT collection FROM record ORDER BY collection').all() as {
        collection: string;
      }[];
      return { did, rev: head.rev, collections: rows.map(r => r.collection) };
    });
  }

  /**
   * A streamed CAR of the repository (or, with `since`, of the blocks written after that revision). The blocks are
   * read in pages inside one read transaction of a separate read-only connection, so the CAR is a consistent snapshot
   * while writes go on and memory stays bounded. The snapshot is released when the stream ends, fails, is abandoned
   * (return()), or after streamMaxMs.
   */
  async openCarStream(input: { did: string; since?: string }) {
    const did = this.checkDid(input?.did);
    if (input.since !== undefined && (typeof input.since !== 'string' || !isValidTid(input.since))) {
      invalid('since must be a revision (TID)');
    }
    if (this.openStreams >= this.maxConcurrentStreams) {
      throw repoError('Too many repository exports in progress', 503, 'RepoBusy', { retryable: true });
    }
    this.openStreams += 1;
    let released = false;
    let releaseLease: () => void = () => undefined;
    const leased = new Promise<void>(resolve => {
      releaseLease = resolve;
    });
    const state: { snapshot: Database | null } = { snapshot: null };
    const release = () => {
      if (released) return;
      released = true;
      this.openStreams -= 1;
      try {
        if (state.snapshot?.inTransaction) state.snapshot.exec('COMMIT');
        state.snapshot?.close();
      } catch {
        // already closed
      }
      releaseLease();
    };
    // Hold the main handle (and its -wal/-shm files) open for as long as the stream lives.
    let leaseError: unknown = null;
    const ready = new Promise<{ head: RepoHead; db: Database }>((resolve, reject) => {
      this.store
        .use(did, async () => {
          try {
            const snapshot = this.store.openSnapshot(did);
            state.snapshot = snapshot;
            snapshot.exec('BEGIN');
            const root = snapshot.prepare('SELECT did, cid, data_cid, rev FROM repo_root WHERE did = ?').get(did) as
              | { did: string; cid: string; data_cid: string; rev: string }
              | undefined;
            if (!root) throw repoError('Repository not found', 404, 'RepoNotFound');
            resolve({ head: { did, cid: root.cid, dataCid: root.data_cid, rev: root.rev }, db: snapshot });
          } catch (error) {
            reject(error);
            return;
          }
          await leased;
        })
        .catch(error => {
          leaseError = error;
          reject(error);
        });
    });
    let opened: { head: RepoHead; db: Database };
    try {
      opened = await ready;
    } catch (error) {
      release();
      throw leaseError ?? error;
    }
    const timer = setTimeout(release, this.streamMaxMs);
    timer.unref();
    const { db } = opened;
    const pageSize = this.streamPageSize;
    const since = input.since;
    const deadline = this.now() + this.streamMaxMs;
    const now = this.now;
    async function* blocks() {
      const stmt = since
        ? db.prepare('SELECT cid, content FROM repo_block WHERE repo_rev > ? AND cid > ? ORDER BY cid LIMIT ?')
        : db.prepare('SELECT cid, content FROM repo_block WHERE cid > ? ORDER BY cid LIMIT ?');
      let after = '';
      for (;;) {
        if (released || now() > deadline) throw repoError('Repository export took too long', 503, 'RepoBusy');
        const rows = (since ? stmt.all(since, after, pageSize) : stmt.all(after, pageSize)) as {
          cid: string;
          content: Buffer;
        }[];
        for (const row of rows) yield { cid: parseCid(row.cid), bytes: new Uint8Array(row.content) };
        const last = rows[rows.length - 1];
        if (!last || rows.length < pageSize) return;
        after = last.cid;
      }
    }
    let started = false;
    async function* chunks() {
      started = true;
      try {
        yield* writeCarStream(parseCid(opened.head.cid), blocks());
      } finally {
        clearTimeout(timer);
        release();
      }
    }
    const stream = chunks();
    // return() on a generator that never started does not run its finally block: release here, or an export abandoned
    // before its first chunk would hold its slot, its snapshot and the Pod's handle until streamMaxMs.
    // (throw() likewise: a Node Readable destroyed with an error calls it.)
    const releaseIfNotStarted = () => {
      if (!started) {
        clearTimeout(timer);
        release();
      }
    };
    const returnStream = stream.return.bind(stream);
    const throwStream = stream.throw.bind(stream);
    stream.return = value => {
      releaseIfNotStarted();
      return returnStream(value);
    };
    stream.throw = error => {
      releaseIfNotStarted();
      return throwStream(error);
    };
    return { root: opened.head.cid, rev: opened.head.rev, chunks: stream };
  }

  /**
   * Export the whole repository and verify it (`verifyRepoCar`) against the DID's commit key. A repository larger than
   * `maxBytes` (default 64 MiB) is not buffered: only its head commit's signature is checked (`complete: false`).
   */
  async verifyRepo(input: { did: string; maxBytes?: number }) {
    const did = this.checkDid(input?.did);
    const maxBytes = input.maxBytes ?? 64 * 1024 * 1024;
    const canonicalAccountId = await this.store.use(did, handle => handle.info.canonicalAccountId);
    const keypair = await this.keypairFor(did, canonicalAccountId);
    const stream = await this.openCarStream({ did });
    const parts: Uint8Array[] = [];
    let size = 0;
    for await (const chunk of stream.chunks) {
      size += chunk.length;
      if (size > maxBytes) {
        await stream.chunks.return(undefined);
        const commit = await this.store.use(did, handle => handle.storage.readObj(parseCid(stream.root), def.commit));
        if (commit.did !== did || !(await verifyCommitSig(commit, keypair.did()))) {
          throw repoError('Repository head commit does not verify', 500, 'RepoVerificationFailed');
        }
        return { did, cid: stream.root, rev: commit.rev, complete: false };
      }
      parts.push(chunk);
    }
    const verified = await verifyRepoCar(Buffer.concat(parts), did, keypair.did());
    return {
      did,
      cid: verified.commit.cid.toString(),
      rev: verified.commit.rev,
      records: verified.creates.length,
      complete: true
    };
  }

  /**
   * Delete the repository: its directory and index row. It does not wait for the firehose sequencer (an account
   * deletion must work while it is down): frames still in the outbox are dropped with the repository, and the
   * `#account {active: false, status: "deleted"}` event that supersedes them is remembered in the shard index
   * (`deleted_repo`) and sequenced by the drainer whenever the sequencer takes it.
   */
  async deleteRepo(input: { did: string }) {
    const did = this.checkDid(input?.did);
    const result = await this.mutex.run(did, async () => {
      const deleted = await this.store.delete(did);
      this.didKeys.delete(did);
      return { did, ...deleted };
    });
    try {
      this.events.afterDelete?.(did);
    } catch {
      // the periodic sweep sends it
    }
    return result;
  }

  // ---------------------------------------------------------------------------------------------------------------
  // Account events (Phase 3)
  // ---------------------------------------------------------------------------------------------------------------

  /**
   * Queue an `#identity` event (handle change, key rotation) in the DID's outbox, after its earlier frames. The cached
   * commit key is forgotten: the DID document may name another one now.
   */
  async emitIdentity(input: { did: string; handle?: string | null }) {
    const did = this.checkDid(input?.did);
    if (input.handle !== undefined && input.handle !== null && (typeof input.handle !== 'string' || !input.handle)) {
      invalid('handle must be a string');
    }
    this.didKeys.delete(did);
    return this.mutex.run(did, () =>
      this.store.use(did, handle => {
        const head = handle.storage.head();
        // Its identity is announced when it is activated.
        if (this.store.indexEntry(did)?.status === IMPORTING_STATUS) return { did, queued: null };
        if (!head) throw repoError('Repository not found', 404, 'RepoNotFound');
        const time = new Date(this.now()).toISOString();
        const body: Record<string, LexValue> = { did, time };
        if (input.handle) body.handle = input.handle.toLowerCase();
        this.store.markPending(did);
        handle.db
          .transaction(() => this.insertOutbox(handle.db, '#identity', head.rev, null, body, { did }))
          .immediate();
        this.committed(did);
        return { did, queued: '#identity' };
      })
    );
  }

  /**
   * Set the account's status in the shard index and queue its `#account` event: `{active: true}`, or
   * `{active: false, status}` with a status of the lexicon other than `deleted` (deletion is `deleteRepo`).
   */
  async setAccountStatus(input: { did: string; active: boolean; status?: string }) {
    const did = this.checkDid(input?.did);
    if (typeof input.active !== 'boolean') invalid('active must be a boolean');
    if (input.active && input.status !== undefined) invalid('An active account has no status');
    if (!input.active && (!ACCOUNT_STATUSES.includes(String(input.status)) || input.status === 'deleted')) {
      invalid('status must be one of takendown, suspended, deactivated, desynchronized, throttled');
    }
    return this.mutex.run(did, () =>
      this.store.use(did, handle => {
        // Only activateRepo ends a move in.
        this.assertNotImporting(did);
        const head = handle.storage.head();
        if (!head) throw repoError('Repository not found', 404, 'RepoNotFound');
        const time = new Date(this.now()).toISOString();
        const body: Record<string, LexValue> = { did, time, active: input.active };
        if (!input.active) body.status = input.status as string;
        this.store.setIndexStatus(did, input.active ? 'active' : (input.status as string));
        this.store.markPending(did);
        handle.db
          .transaction(() => this.insertOutbox(handle.db, '#account', head.rev, null, body, { did }))
          .immediate();
        this.committed(did);
        return { did, active: input.active, ...(input.active ? {} : { status: input.status }) };
      })
    );
  }

  // ---------------------------------------------------------------------------------------------------------------
  // Sync reads (Phase 3)
  // ---------------------------------------------------------------------------------------------------------------

  /** `active` and `status` of a shard index entry. */
  private static accountState(status: string): { active: boolean; status?: string } {
    if (status === 'active') return { active: true };
    return { active: false, status: ACCOUNT_STATUSES.includes(status) ? status : 'deactivated' };
  }

  /** This shard's repositories, by DID ascending after `cursor` (a DID); at most `limit` (default 500, max 1000). */
  async listRepos(input: { limit?: number; cursor?: string } = {}): Promise<{ repos: ListedRepo[]; cursor?: string }> {
    const limit = Math.min(1000, Math.max(1, Math.floor(Number(input.limit ?? 500)) || 500));
    if (input.cursor !== undefined && (typeof input.cursor !== 'string' || input.cursor.length > 2048)) {
      invalid('Invalid cursor');
    }
    const entries = this.store.listIndex({ limit, after: input.cursor || undefined });
    const repos: ListedRepo[] = [];
    for (const entry of entries) {
      if (!this.ownsDid(entry.did) || entry.status === IMPORTING_STATUS) continue;
      let head: RepoHead | null = null;
      try {
        head = await this.store.use(entry.did, handle => handle.storage.head());
      } catch (error) {
        if ((error as { type?: string }).type !== 'RepoNotFound') throw error;
      }
      if (!head) continue;
      repos.push({ did: entry.did, head: head.cid, rev: head.rev, ...RepoWriter.accountState(entry.status) });
    }
    const last = entries[entries.length - 1];
    return entries.length === limit && last ? { repos, cursor: last.did } : { repos };
  }

  /** `{did, active, status?, rev?}` of a hosted repository; 404 RepoNotFound otherwise. */
  async getRepoStatus(input: { did: string }) {
    const did = this.checkDid(input?.did);
    const entry = this.store.indexEntry(did);
    if (!entry) throw repoError('Repository not found', 404, 'RepoNotFound');
    let head: RepoHead | null = null;
    try {
      head = await this.store.use(did, handle => handle.storage.head());
    } catch (error) {
      if ((error as { type?: string }).type !== 'RepoNotFound') throw error;
    }
    return { did, ...RepoWriter.accountState(entry.status), ...(head ? { rev: head.rev } : {}) };
  }

  /**
   * The proof CAR of one record at the head, as the reference PDS's `sync.getRecord`: root the signed commit, then the
   * MST nodes on the record's path and the record block when it exists (else the path proves its absence). Read from
   * one snapshot of the file.
   */
  async getRecordProof(input: { did: string; collection: string; rkey: string }) {
    const did = this.checkDid(input?.did);
    if (!isValidNsid(input.collection) || !isValidRecordKey(input.rkey)) invalid('Invalid collection or record key');
    return this.store.use(did, async () => {
      const snapshot = this.store.openSnapshot(did);
      try {
        snapshot.exec('BEGIN');
        const storage = new SqliteRepoStorage(snapshot, did);
        const head = storage.head();
        if (!head) throw repoError('Repository not found', 404, 'RepoNotFound');
        const parts: Uint8Array[] = [];
        for await (const chunk of getRecords(storage, parseCid(head.cid), [
          { collection: input.collection, rkey: input.rkey }
        ])) {
          parts.push(chunk);
        }
        return { did, cid: head.cid, rev: head.rev, car: Buffer.concat(parts) };
      } finally {
        try {
          if (snapshot.inTransaction) snapshot.exec('COMMIT');
        } finally {
          snapshot.close();
        }
      }
    });
  }
}
