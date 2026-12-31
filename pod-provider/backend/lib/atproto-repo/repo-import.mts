/**
 * Taking in a whole repository from another server: the CAR of `com.atproto.repo.importRepo`, for an account that moves
 * here with its identity.
 *
 * The CAR is never held in memory. Its blocks (each checked against its CID while it is read) go to a staging table of
 * the Pod's own file, in small transactions, and the tree is then walked from the commit down. The walk checks what
 * later commits rely on: keys in strict order, valid `collection/rkey` paths, each key on the layer its hash gives it,
 * and no missing block. Only blocks the walk reaches are copied into the repository, so a CAR cannot leave anything else
 * behind.
 *
 * This runs in the process that also serves everyone else here, so a large account must not stall them: both walks and
 * every copy work in short batches, and rest between them (`rest`).
 */
import crypto from 'node:crypto';
import { setImmediate as nextTurn, setTimeout as sleep } from 'node:timers/promises';
import { readCarStream } from '@atproto/car';
import { decode } from '@atproto/lex-cbor';
import type { Cid, LexMap, LexValue } from '@atproto/lex-data';
import { isCid, isLexMap } from '@atproto/lex-data';
import { isValidNsid, isValidRecordKey } from '@atproto/syntax';
import { repoError } from './repo-paths.mts';
import type { Database } from './repo-schema.mts';

/** Bytes of one CAR, at most, unless configured otherwise (ATPROTO_REPO_IMPORT_MAX_BYTES). */
export const DEFAULT_MAX_IMPORT_BYTES = 1024 * 1024 * 1024;
/** One block (a record, a tree node or the commit), at most: twice what a record may be when it is written here. */
export const MAX_IMPORT_BLOCK_BYTES = 2_000_000;
/** A CAR frame holds the block's CID before its bytes. */
const CID_BYTES = 36;
/** Rows or bytes per transaction, at most: about ten milliseconds of work. */
const BATCH_ROWS = 100;
const BATCH_BYTES = 512 * 1024;
/** After this much work, others get REST_MS for theirs: a request takes several turns, not one. */
const WORK_MS = 10;
const REST_MS = 5;
/** A key's layer is half the leading zero bits of its SHA-256 hash; nobody finds a key above this. */
const MAX_LAYER = 40;

function badCar(message: string): Error {
  return repoError(message, 400, 'InvalidRequest');
}

/** Lets the rest of the process go on, for longer when `since` is a while ago. Answers when it is over. */
async function rest(since: number): Promise<number> {
  if (performance.now() - since < WORK_MS) {
    await nextTurn();
    return since;
  }
  await sleep(REST_MS);
  return performance.now();
}

/** The commit a CAR is rooted at. */
export interface ImportedCommit {
  cid: Cid;
  did: string;
  data: Cid;
  rev: string | null;
  /** The commit as it was signed, for checking its signature. */
  commit: LexMap;
}

/** A step of the walk: a tree node, or a record. Both carry the block to keep. */
export type ImportStep =
  | { kind: 'node'; cid: Cid; bytes: Uint8Array }
  | { kind: 'record'; cid: Cid; bytes: Uint8Array; collection: string; rkey: string };

/**
 * Refuse a stream that grows past `maxBytes`, or that announces a block above MAX_IMPORT_BLOCK_BYTES. The CAR reader
 * buffers a whole block before it answers it, so the announced length is checked here, before any of it is kept.
 */
async function* limited(input: AsyncIterable<Uint8Array>, maxBytes: number): AsyncGenerator<Uint8Array> {
  let size = 0;
  let skip = 0;
  let length = 0;
  let scale = 1;
  for await (const chunk of input) {
    size += chunk.length;
    if (size > maxBytes) throw repoError(`The repository is larger than ${maxBytes} bytes`, 413, 'PayloadTooLarge');
    let at = 0;
    while (at < chunk.length) {
      if (skip > 0) {
        const step = Math.min(skip, chunk.length - at);
        skip -= step;
        at += step;
        continue;
      }
      // A frame starts with its length: seven bits per byte, the lowest first, the high bit set on all but the last.
      const byte = chunk[at] as number;
      at += 1;
      length += (byte & 0x7f) * scale;
      scale *= 128;
      if (length > MAX_IMPORT_BLOCK_BYTES + CID_BYTES || scale > 128 ** 5) {
        throw badCar(`The repository has a block larger than ${MAX_IMPORT_BLOCK_BYTES} bytes`);
      }
      if (byte < 0x80) {
        skip = length;
        length = 0;
        scale = 1;
      }
    }
    yield chunk;
  }
}

/** Memory for one repository while it is filled: its keys come in no order, so a small cache is read over and over. */
const IMPORT_CACHE_KIB = 32 * 1024;

/**
 * Settings of a repository's file while it is filled: no wait for the disk after each batch, since an import that broke
 * off starts again anyway, and more memory. `restore` has to come before the commit that makes the repository count.
 */
export function fillQuickly(db: Database): { restore: () => void } {
  const synchronous = db.pragma('synchronous', { simple: true }) as number;
  const cacheSize = db.pragma('cache_size', { simple: true }) as number;
  db.pragma('synchronous = NORMAL');
  db.pragma(`cache_size = -${IMPORT_CACHE_KIB}`);
  return {
    restore: () => {
      db.pragma(`synchronous = ${synchronous}`);
      db.pragma(`cache_size = ${cacheSize}`);
    }
  };
}

/** Emptied in batches first: dropping a large table at once holds everything up. */
export async function dropStaging(db: Database) {
  if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'import_block'").get()) return;
  await empty(db, 'import_block');
  db.exec('DROP TABLE import_block');
}

/** Read the CAR into the staging table; answers its root. */
export async function stageCar(db: Database, car: AsyncIterable<Uint8Array>, maxBytes: number): Promise<Cid> {
  await dropStaging(db);
  db.exec('CREATE TABLE import_block (cid TEXT PRIMARY KEY, content BLOB NOT NULL)');
  const insert = db.prepare('INSERT OR IGNORE INTO import_block (cid, content) VALUES (?, ?)');
  let batch: { cid: string; bytes: Uint8Array }[] = [];
  let batchBytes = 0;
  let since = performance.now();
  const flush = () => {
    const rows = batch;
    batch = [];
    batchBytes = 0;
    db.transaction(() => {
      for (const row of rows) insert.run(row.cid, Buffer.from(row.bytes));
    }).immediate();
  };
  try {
    const reader = await readCarStream(limited(car, maxBytes));
    try {
      const [root] = reader.roots;
      if (!root || reader.roots.length !== 1) throw badCar(`Expected one root in the CAR, got ${reader.roots.length}`);
      for await (const { cid, bytes } of reader.blocks) {
        batch.push({ cid: cid.toString(), bytes });
        batchBytes += bytes.length;
        if (batch.length >= BATCH_ROWS || batchBytes >= BATCH_BYTES) {
          flush();
          since = await rest(since);
        }
      }
      if (batch.length) flush();
      return root;
    } finally {
      await reader.destroy();
    }
  } catch (error) {
    // An error of ours, or of the database, keeps its own type; the CAR reader's are the caller's fault.
    const { type, code } = error as { type?: unknown; code?: unknown };
    if (typeof type === 'string' || typeof code === 'string') throw error;
    throw badCar(`The repository could not be read: ${(error as Error).message}`);
  }
}

function stagedBlocks(db: Database): (cid: Cid) => Uint8Array {
  const select = db.prepare('SELECT content FROM import_block WHERE cid = ?');
  return cid => {
    const row = select.get(cid.toString()) as { content: Buffer } | undefined;
    if (!row) throw badCar(`The repository is incomplete: block ${cid.toString()} is missing`);
    return new Uint8Array(row.content);
  };
}

function decodeCbor(cid: Cid, bytes: Uint8Array): LexValue {
  try {
    return decode(bytes);
  } catch (error) {
    throw badCar(`Block ${cid.toString()} is not valid DAG-CBOR: ${(error as Error).message}`);
  }
}

/** The staged CAR's commit, checked for shape only (the DID and signature are the caller's to check). */
export function readStagedCommit(db: Database, root: Cid): ImportedCommit {
  const commit = decodeCbor(root, stagedBlocks(db)(root));
  if (!isLexMap(commit)) throw badCar('The CAR is not rooted at a commit');
  const { did, version, data, rev } = commit;
  if (typeof did !== 'string' || !isCid(data) || (version !== 3 && version !== 2)) {
    throw badCar('The CAR is not rooted at a repository commit');
  }
  return { cid: root, did, data, rev: typeof rev === 'string' ? rev : null, commit };
}

/** The layer of a key: pairs of leading zero bits in its SHA-256 hash. */
export function keyLayer(key: string): number {
  let layer = 0;
  for (const byte of crypto.createHash('sha256').update(key, 'ascii').digest()) {
    if (byte === 0) {
      layer += 4;
      continue;
    }
    return layer + ((Math.clz32(byte) - 24) >> 1);
  }
  return layer;
}

interface TreeEntry {
  key: string;
  value: Cid;
  right: Cid | null;
}

function parseNode(cid: Cid, bytes: Uint8Array): { left: Cid | null; entries: TreeEntry[] } {
  const bad = () => badCar(`Block ${cid.toString()} is not a valid tree node`);
  const node = decodeCbor(cid, bytes);
  if (!isLexMap(node) || !Array.isArray(node.e) || !(node.l === null || isCid(node.l))) throw bad();
  let last = '';
  const entries = node.e.map((entry: LexValue): TreeEntry => {
    if (!isLexMap(entry)) throw bad();
    const { p, k, v, t } = entry;
    if (typeof p !== 'number' || !Number.isInteger(p) || p < 0 || p > last.length) throw bad();
    if (!(k instanceof Uint8Array) || !isCid(v) || !(t === null || isCid(t))) throw bad();
    last = last.slice(0, p) + Buffer.from(k).toString('latin1');
    return { key: last, value: v, right: t };
  });
  return { left: node.l, entries };
}

/** Walk the staged repository's tree in key order, checking it on the way (see the module comment). */
export async function* walkStaged(db: Database, data: Cid): AsyncGenerator<ImportStep, void, undefined> {
  const read = stagedBlocks(db);
  const state = { lastKey: '', steps: 0, since: performance.now() };

  // `layer` is what the parent says it must be; the root's follows from its first key, or from the nodes under it.
  async function* visit(cid: Cid, layer: number | null): AsyncGenerator<ImportStep, void, undefined> {
    const bytes = read(cid);
    const { left, entries } = parseNode(cid, bytes);
    let own = layer;
    if (own === null) {
      const first = entries[0];
      if (first) own = keyLayer(first.key);
      else if (left) throw badCar('The repository tree has an empty root');
      else own = 0;
    }
    if (own > MAX_LAYER || ((left || entries.some(entry => entry.right)) && own === 0)) {
      throw badCar(`Block ${cid.toString()} is on the wrong layer of the tree`);
    }
    yield { kind: 'node', cid, bytes };
    if (left) yield* visit(left, own - 1);
    else if (entries.length === 0 && layer !== null) throw badCar('The repository tree has an empty node');
    for (const { key, value, right } of entries) {
      if (!(key > state.lastKey)) throw badCar('The repository tree is not in key order');
      if (keyLayer(key) !== own) throw badCar(`Record ${key} is on the wrong layer of the tree`);
      state.lastKey = key;
      const [collection = '', rkey = '', extra] = key.split('/');
      if (extra !== undefined || !isValidNsid(collection) || !isValidRecordKey(rkey)) {
        throw badCar(`Invalid record path: ${key.slice(0, 200)}`);
      }
      state.steps += 1;
      if (state.steps % BATCH_ROWS === 0) state.since = await rest(state.since);
      yield { kind: 'record', cid: value, bytes: read(value), collection, rkey };
      if (right) yield* visit(right, own - 1);
    }
  }

  yield* visit(data, null);
}

/** The record of a step; every record must be readable, or the import is refused naming it. */
export function decodeRecord(step: Extract<ImportStep, { kind: 'record' }>): LexMap {
  let record: LexValue;
  try {
    record = decode(step.bytes);
  } catch (error) {
    throw badCar(`Record ${step.collection}/${step.rkey} cannot be read: ${(error as Error).message}`);
  }
  if (!isLexMap(record)) throw badCar(`Record ${step.collection}/${step.rkey} is not an object`);
  return record;
}

/** Empty the repository's own tables, in batches. Spaces and their records are not touched. */
export async function clearRepository(db: Database) {
  // record_blob goes with its record (ON DELETE CASCADE).
  for (const table of ['record', 'repo_block', 'write_receipt']) await empty(db, table);
}

async function empty(db: Database, table: string) {
  let since = performance.now();
  const remove = db.prepare(`DELETE FROM ${table} WHERE rowid IN (SELECT rowid FROM ${table} LIMIT ${BATCH_ROWS})`);
  while (remove.run().changes > 0) since = await rest(since);
}

/** Copy the staged repository into the (empty) repository tables; answers how many records it holds. */
export async function copyStaged(
  db: Database,
  input: { did: string; data: Cid; rev: string; time: string; blobCids: (record: LexMap) => Iterable<string> }
): Promise<number> {
  const { did, rev, time } = input;
  const insertBlock = db.prepare('INSERT OR IGNORE INTO repo_block (cid, repo_rev, size, content) VALUES (?, ?, ?, ?)');
  const insertRecord = db.prepare(
    'INSERT INTO record (uri, cid, collection, rkey, repo_rev, indexed_at) VALUES (?, ?, ?, ?, ?, ?)'
  );
  const insertBlob = db.prepare('INSERT OR IGNORE INTO record_blob (blob_cid, record_uri) VALUES (?, ?)');
  let records = 0;
  let batch: ImportStep[] = [];
  let batchBytes = 0;
  let since = performance.now();
  const flush = () => {
    const steps = batch;
    batch = [];
    batchBytes = 0;
    db.transaction(() => {
      for (const step of steps) {
        const cid = step.cid.toString();
        insertBlock.run(cid, rev, step.bytes.length, Buffer.from(step.bytes));
        if (step.kind !== 'record') continue;
        const uri = `at://${did}/${step.collection}/${step.rkey}`;
        insertRecord.run(uri, cid, step.collection, step.rkey, rev, time);
        for (const blob of input.blobCids(decodeRecord(step))) insertBlob.run(blob, uri);
        records += 1;
      }
    }).immediate();
  };
  for await (const step of walkStaged(db, input.data)) {
    batch.push(step);
    batchBytes += step.bytes.length;
    if (batch.length >= BATCH_ROWS || batchBytes >= BATCH_BYTES) {
      flush();
      since = await rest(since);
    }
  }
  if (batch.length) flush();
  return records;
}
