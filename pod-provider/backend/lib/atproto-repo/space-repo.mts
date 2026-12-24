/**
 * An account's repos in permissioned spaces (com.atproto.space), member side: the records this account wrote into a
 * space, whoever the space's authority is. They live in the Pod's own repository file, beside its public repo, so a
 * Pod that moves takes them along.
 *
 * A space repo follows the reference PDS (0.6.0 and later, actor-store/space):
 *  - not a Merkle tree and not signed: its state is a set hash (LtHash, @atproto/space) over (collection, rkey, cid),
 *    and a commit is { ver: 1, repo, space, rev, data } where data is the SHA-256 of that hash. A reader checks it
 *    with a MAC, keyed by a secret agreed with the account's #atproto_kem key (signing service), not a signature;
 *  - every write batch moves the repo to one new rev (a TID, never going backwards) and appends its ops to an op log,
 *    so a reader can catch up with listRepoOps(since);
 *  - records are canonical DAG-CBOR, at most MAX_RECORD_SIZE bytes, `$type` equal to their collection;
 *  - none of it is ever sequenced on the public firehose.
 *
 * Blobs: which blob each record references is kept in space_record_blob, as the reference PDS does. A write that
 * references blobs is taken only from a caller that has checked them (allowBlobs: the sidecar, which keeps their bytes
 * private and serves them through com.atproto.space.getBlob). Every change answers which blobs are still referenced by
 * this account's space records (held) and which no longer are (released), for the blob store's bookkeeping.
 *
 * Everything here runs inside a caller's better-sqlite3 transaction, under the DID's write lock (repo-writer.mts).
 */
import { TID } from '@atproto/common-web';
import { decode, encode } from '@atproto/lex-cbor';
import type { LexMap, LexValue } from '@atproto/lex-data';
import { cidForCbor, getBlobCidString, isBlobRef, isLexMap, parseCid } from '@atproto/lex-data';
import { jsonToLex, lexToJson } from '@atproto/lex-json';
import { MAX_RECORD_SIZE, RepoCommit } from '@atproto/space';
import { SpaceRef, isValidNsid, isValidRecordKey, isValidTid } from '@atproto/syntax';
import { repoError } from './repo-paths.mts';
import type { Database } from './repo-schema.mts';

/** At most this many writes per space commit, as com.atproto.space.applyWrites and com.atproto.repo.applyWrites. */
export const MAX_SPACE_WRITES = 200;
export const MAX_SPACE_LIST_LIMIT = 100;
export const MAX_SPACE_RECORDS_LIMIT = 1000;
const SPACE_DID_RE = /^did:[a-z]+:[a-zA-Z0-9._:%-]{1,2000}$/;
export const MAX_SPACE_OPS_LIMIT = 1000;

/** One write, as com.atproto.space.applyWrites (and createRecord, putRecord, deleteRecord) carry it, in JSON. */
export interface SpaceWriteInput {
  action: 'create' | 'update' | 'delete';
  collection: string;
  rkey?: string;
  value?: unknown;
}

/** A space commit, with its set hash digest base64-encoded for JSON. */
export interface SpaceCommitJson {
  ver: 1;
  repo: string;
  space: string;
  rev: string;
  data: string;
}

export interface SpaceWriteResult {
  action: 'create' | 'update' | 'delete';
  uri: string;
  cid?: string;
}

function invalid(message: string, type = 'InvalidRequest'): never {
  throw repoError(message, 400, type);
}

/** The space a request names, parsed and normalized; refuses anything that is not an at:space reference. */
export function parseSpace(space: unknown): SpaceRef {
  if (typeof space !== 'string' || space.length > 2048) invalid('space must be a space reference', 'InvalidSpaceUri');
  let ref: SpaceRef;
  try {
    ref = SpaceRef.parse(space);
  } catch {
    invalid('space must be a space reference', 'InvalidSpaceUri');
  }
  if (ref.toString() !== space) invalid('space must be in its canonical form', 'InvalidSpaceUri');
  return ref;
}

/** The CIDs of the blobs a record references. */
function blobCids(value: LexValue, out: Set<string> = new Set(), depth = 0): Set<string> {
  if (depth > 64 || value === null || typeof value !== 'object' || value instanceof Uint8Array) return out;
  if (Array.isArray(value)) {
    for (const item of value) blobCids(item, out, depth + 1);
    return out;
  }
  if (isBlobRef(value)) {
    out.add(getBlobCidString(value));
    return out;
  }
  if (isLexMap(value)) for (const child of Object.values(value)) blobCids(child as LexValue, out, depth + 1);
  return out;
}

/** Which of these blobs this account's space records still reference, and which none does. */
export interface SpaceBlobChange {
  held: string[];
  released: string[];
}

function blobChange(db: Database, cids: Iterable<string>): SpaceBlobChange | undefined {
  const unique = [...new Set(cids)];
  if (unique.length === 0) return undefined;
  const linked = db.prepare('SELECT 1 FROM space_record_blob WHERE blob_cid = ? LIMIT 1');
  const held: string[] = [];
  const released: string[] = [];
  for (const cid of unique) (linked.get(cid) ? held : released).push(cid);
  return { held, released };
}

/** Replace a record's blob links with `cids` (none for a deleted record); answers every blob it touched. */
function relinkBlobs(db: Database, uri: string, cids: readonly string[]): string[] {
  const old = (
    db.prepare('SELECT blob_cid FROM space_record_blob WHERE record_uri = ?').all(uri) as {
      blob_cid: string;
    }[]
  ).map(row => row.blob_cid);
  if (old.length === 0 && cids.length === 0) return [];
  db.prepare('DELETE FROM space_record_blob WHERE record_uri = ?').run(uri);
  const insert = db.prepare('INSERT OR IGNORE INTO space_record_blob (record_uri, blob_cid) VALUES (?, ?)');
  for (const cid of cids) insert.run(uri, cid);
  return [...old, ...cids];
}

/** Unlink the blobs of every record of `space` the WHERE clause picks; answers the blobs touched. */
function unlinkSpaceBlobs(db: Database, where: string, ...params: unknown[]): string[] {
  const rows = db
    .prepare(`SELECT b.blob_cid FROM space_record_blob b JOIN space_record r ON r.uri = b.record_uri WHERE ${where}`)
    .all(...params) as { blob_cid: string }[];
  if (rows.length === 0) return [];
  db.prepare(`DELETE FROM space_record_blob WHERE record_uri IN (SELECT r.uri FROM space_record r WHERE ${where})`).run(
    ...params
  );
  return rows.map(row => row.blob_cid);
}

/** Unlink every blob of a deleted space (space-authority.mts deleteSpace); call before its records are deleted. */
export function unlinkDeletedSpaceBlobs(db: Database, space: string): SpaceBlobChange | undefined {
  return blobChange(db, unlinkSpaceBlobs(db, 'r.space = ?', space));
}

/** Whether a record of `space` in this account's repo references the blob (com.atproto.space.getBlob). */
export function spaceHasBlob(db: Database, input: { space: unknown; cid: unknown }): boolean {
  const ref = parseSpace(input.space);
  if (typeof input.cid !== 'string' || input.cid.length > 256) invalid('cid is required');
  return !!db
    .prepare(
      'SELECT 1 FROM space_record_blob b JOIN space_record r ON r.uri = b.record_uri WHERE b.blob_cid = ? AND r.space = ? LIMIT 1'
    )
    .get(input.cid, ref.toString());
}

/** The blobs the records of `space` in this account's repo reference, in CID order (com.atproto.space.listBlobs). */
export function listSpaceBlobs(db: Database, input: { space: unknown; limit?: unknown; cursor?: unknown }) {
  const ref = parseSpace(input.space);
  const limit = Math.min(MAX_SPACE_RECORDS_LIMIT, Math.max(1, Number(input.limit ?? 500) || 500));
  const cursor = typeof input.cursor === 'string' && input.cursor !== '' ? input.cursor : undefined;
  const rows = db
    .prepare(
      `SELECT DISTINCT b.blob_cid FROM space_record_blob b JOIN space_record r ON r.uri = b.record_uri
       WHERE r.space = ?${cursor ? ' AND b.blob_cid > ?' : ''} ORDER BY b.blob_cid LIMIT ?`
    )
    .all(...(cursor ? [ref.toString(), cursor, limit] : [ref.toString(), limit])) as { blob_cid: string }[];
  const cids = rows.map(row => row.blob_cid);
  return cids.length === limit ? { cids, cursor: cids[cids.length - 1] } : { cids };
}

interface PreparedSpaceWrite {
  action: 'create' | 'update' | 'delete';
  collection: string;
  rkey: string;
  uri: string;
  bytes: Uint8Array | null;
  cid: string | null;
  blobs: string[];
}

async function prepare(
  did: string,
  ref: SpaceRef,
  input: SpaceWriteInput,
  index: number,
  allowBlobs: boolean
): Promise<PreparedSpaceWrite> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) invalid(`writes[${index}] must be an object`);
  const { action, collection } = input;
  if (action !== 'create' && action !== 'update' && action !== 'delete') {
    invalid(`writes[${index}].action must be create, update or delete`);
  }
  if (typeof collection !== 'string' || !isValidNsid(collection)) invalid(`writes[${index}].collection is not an NSID`);
  let rkey = input.rkey;
  if (rkey === undefined && action === 'create') rkey = TID.nextStr();
  if (typeof rkey !== 'string' || !isValidRecordKey(rkey)) invalid(`writes[${index}].rkey is not a valid record key`);
  const uri = ref.recordUri(did as never, collection as never, rkey as never).toString();
  if (action === 'delete') return { action, collection, rkey, uri, bytes: null, cid: null, blobs: [] };

  const value = input.value;
  if (!value || typeof value !== 'object' || Array.isArray(value)) invalid(`writes[${index}].value must be an object`);
  if ((value as { $type?: unknown }).$type !== collection) {
    invalid(`writes[${index}].value.$type must equal the collection`);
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
  if (bytes.length > MAX_RECORD_SIZE) {
    throw repoError(`writes[${index}] record is larger than ${MAX_RECORD_SIZE} bytes`, 400, 'RecordTooLarge');
  }
  const blobs = [...blobCids(record)];
  // Only a caller that has checked the blobs, and keeps their bytes private, may reference them in a space.
  if (blobs.length > 0 && !allowBlobs) {
    throw repoError('Records with blobs in spaces must come through the space methods', 400, 'SpaceBlobsNotSupported');
  }
  const cid = (await cidForCbor(bytes)).toString();
  return { action, collection, rkey, uri, bytes, cid, blobs };
}

/** Check a batch of writes before taking the write lock (their CIDs are computed here, outside the transaction). */
export async function prepareSpaceWrites(
  did: string,
  space: unknown,
  writes: unknown,
  allowBlobs = false
): Promise<{
  ref: SpaceRef;
  prepared: PreparedSpaceWrite[];
}> {
  const ref = parseSpace(space);
  if (!Array.isArray(writes)) invalid('writes must be an array');
  if (writes.length > MAX_SPACE_WRITES) invalid(`At most ${MAX_SPACE_WRITES} writes per commit`);
  const prepared: PreparedSpaceWrite[] = [];
  for (const [index, write] of writes.entries())
    prepared.push(await prepare(did, ref, write as SpaceWriteInput, index, allowBlobs));
  return { ref, prepared };
}

interface RepoState {
  set_hash: Uint8Array | null;
  rev: string | null;
}

function repoState(db: Database, space: string): RepoState | null {
  return (
    (db.prepare('SELECT set_hash, rev FROM space_repo WHERE space = ?').get(space) as RepoState | undefined) ?? null
  );
}

/** The commit over a repo's current state, or null when this account has no repo in the space. */
export function spaceCommit(db: Database, did: string, space: string): SpaceCommitJson | null {
  const state = repoState(db, space);
  if (!state?.set_hash || !state.rev) return null;
  const commit = RepoCommit.fromState(state.set_hash).toCommit({
    space: space as never,
    repo: did as never,
    rev: state.rev as never
  });
  return { ver: 1, repo: did, space, rev: commit.rev, data: Buffer.from(commit.data).toString('base64') };
}

/**
 * Apply a batch of writes as one commit, all with one new rev. Must run in a transaction. A create of a record that
 * exists, or an update or delete of one that does not, refuses the whole batch. Returns null for an empty batch.
 */
export function applySpaceWrites(
  db: Database,
  did: string,
  ref: SpaceRef,
  prepared: PreparedSpaceWrite[],
  now: () => number = Date.now
): { commit: SpaceCommitJson; results: SpaceWriteResult[]; blobs?: SpaceBlobChange } | null {
  if (!db.inTransaction) throw repoError('A space write must run in a transaction', 500, 'RepoStorageError');
  if (prepared.length === 0) return null;
  const space = ref.toString();
  const time = new Date(now()).toISOString();
  // A write into another authority's space makes this account's repo there without checking the space exists (its
  // host decides on notifyRepoUpdate). A space of this account's own must already exist: a write must neither make an
  // ungoverned space nor bring back a deleted one, as the reference PDS refuses it.
  if (ref.spaceDid === did) {
    const own = db.prepare('SELECT deleted_at FROM space WHERE uri = ?').get(space) as
      | { deleted_at: string | null }
      | undefined;
    if (!own || own.deleted_at) throw repoError('Space not found', 400, 'SpaceNotFound');
  }
  db.prepare(
    'INSERT INTO space (uri, type, created_at, deleted_at) VALUES (?, ?, ?, NULL) ON CONFLICT (uri) DO UPDATE SET deleted_at = NULL'
  ).run(space, ref.spaceType, time);
  db.prepare('INSERT INTO space_repo (space, set_hash, rev) VALUES (?, NULL, NULL) ON CONFLICT (space) DO NOTHING').run(
    space
  );

  const state = repoState(db, space);
  const repo = RepoCommit.fromState(state?.set_hash);
  const rev = TID.nextStr(state?.rev ?? undefined);
  const getCid = db.prepare('SELECT cid FROM space_record WHERE uri = ?');
  const remove = db.prepare('DELETE FROM space_record WHERE uri = ?');
  const upsert = db.prepare(
    `INSERT INTO space_record (uri, space, collection, rkey, cid, value, repo_rev, indexed_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT (uri) DO UPDATE SET cid = excluded.cid, value = excluded.value, repo_rev = excluded.repo_rev,
       indexed_at = excluded.indexed_at`
  );
  const log = db.prepare(
    'INSERT INTO space_record_oplog (space, rev, idx, collection, rkey, cid, prev) VALUES (?, ?, ?, ?, ?, ?, ?)'
  );
  const results: SpaceWriteResult[] = [];
  const touched: string[] = [];
  prepared.forEach((write, idx) => {
    // Each write lands before the next is read: a batch can create a record and then update it.
    const prev = (getCid.get(write.uri) as { cid: string } | undefined)?.cid ?? null;
    if (write.action === 'delete') {
      if (!prev) throw repoError(`Record not found: ${write.collection}/${write.rkey}`, 400, 'RecordNotFound');
      remove.run(write.uri);
    } else {
      if (write.action === 'create' && prev) {
        throw repoError(`Record already exists: ${write.collection}/${write.rkey}`, 400, 'RecordAlreadyExists');
      }
      if (write.action === 'update' && !prev) {
        throw repoError(`Record not found: ${write.collection}/${write.rkey}`, 400, 'RecordNotFound');
      }
      upsert.run(write.uri, space, write.collection, write.rkey, write.cid, write.bytes, rev, time);
    }
    touched.push(...relinkBlobs(db, write.uri, write.blobs));
    repo.applyOp({
      collection: write.collection as never,
      rkey: write.rkey as never,
      cid: write.cid ? parseCid(write.cid) : null,
      prev: prev ? parseCid(prev) : null
    });
    log.run(space, rev, idx, write.collection, write.rkey, write.cid, prev);
    results.push(
      write.action === 'delete'
        ? { action: 'delete', uri: write.uri }
        : { action: write.action, uri: write.uri, cid: write.cid as string }
    );
  });
  db.prepare('UPDATE space_repo SET set_hash = ?, rev = ? WHERE space = ?').run(
    Buffer.from(repo.setHash.state()),
    rev,
    space
  );
  const blobs = blobChange(db, touched);
  return { commit: spaceCommit(db, did, space) as SpaceCommitJson, results, ...(blobs ? { blobs } : {}) };
}

/**
 * Delete every record of the repo outside the `keep` collections and clear its op log, at a new rev (com.atproto.space
 * .clearRecords): a reader then finds its state no longer matches and syncs from the full repo. Must run in a
 * transaction. Returns null when there was nothing to delete.
 */
export function clearSpaceRecords(db: Database, did: string, ref: SpaceRef, keep: unknown = []) {
  if (!db.inTransaction) throw repoError('A space write must run in a transaction', 500, 'RepoStorageError');
  if (!Array.isArray(keep) || keep.length > 50 || !keep.every(item => typeof item === 'string' && isValidNsid(item))) {
    invalid('keep must be a list of NSIDs');
  }
  const space = ref.toString();
  const state = repoState(db, space);
  if (!state) return null;
  const placeholders = keep.map(() => '?').join(', ');
  const touched = unlinkSpaceBlobs(
    db,
    `r.space = ?${keep.length ? ` AND r.collection NOT IN (${placeholders})` : ''}`,
    space,
    ...keep
  );
  const deleted = db
    .prepare(`DELETE FROM space_record WHERE space = ?${keep.length ? ` AND collection NOT IN (${placeholders})` : ''}`)
    .run(space, ...keep);
  if (deleted.changes === 0) return null;
  db.prepare('DELETE FROM space_record_oplog WHERE space = ?').run(space);
  const kept = db.prepare('SELECT collection, rkey, cid FROM space_record WHERE space = ?').all(space) as {
    collection: string;
    rkey: string;
    cid: string;
  }[];
  const repo = new RepoCommit();
  for (const row of kept) repo.add(row.collection as never, row.rkey as never, parseCid(row.cid));
  const rev = TID.nextStr(state.rev ?? undefined);
  db.prepare('UPDATE space_repo SET set_hash = ?, rev = ? WHERE space = ?').run(
    Buffer.from(repo.setHash.state()),
    rev,
    space
  );
  const blobs = blobChange(db, touched);
  return { commit: spaceCommit(db, did, space) as SpaceCommitJson, ...(blobs ? { blobs } : {}) };
}

function recordJson(row: { uri: string; cid: string; value: Uint8Array }) {
  return { uri: row.uri, cid: row.cid, value: lexToJson(decode(row.value) as LexMap) };
}

/** One record of this account's repo in the space, or null. */
export function getSpaceRecord(
  db: Database,
  did: string,
  input: { space: unknown; collection: unknown; rkey: unknown; cid?: unknown }
) {
  const ref = parseSpace(input.space);
  if (typeof input.collection !== 'string' || !isValidNsid(input.collection)) invalid('Invalid collection');
  if (typeof input.rkey !== 'string' || !isValidRecordKey(input.rkey)) invalid('Invalid record key');
  if (input.cid !== undefined && typeof input.cid !== 'string') invalid('Invalid cid');
  const uri = ref.recordUri(did as never, input.collection as never, input.rkey as never).toString();
  const row = db.prepare('SELECT uri, cid, value FROM space_record WHERE uri = ?').get(uri) as
    | { uri: string; cid: string; value: Uint8Array }
    | undefined;
  if (!row || (input.cid && input.cid !== row.cid)) return null;
  return recordJson(row);
}

/**
 * A page of this account's records in the space (com.atproto.space.listRecords): one collection or all of them,
 * newest record URI first, as the reference PDS lists them. The cursor is the last record URI of the page.
 */
export function listSpaceRecords(
  db: Database,
  did: string,
  input: { space: unknown; collection?: unknown; limit?: unknown; cursor?: unknown; excludeValues?: unknown }
) {
  const ref = parseSpace(input.space);
  const space = ref.toString();
  if (input.collection !== undefined && (typeof input.collection !== 'string' || !isValidNsid(input.collection))) {
    invalid('Invalid collection');
  }
  const limit = Math.min(MAX_SPACE_RECORDS_LIMIT, Math.max(1, Math.floor(Number(input.limit ?? 50)) || 50));
  const prefix = `${space}/${did}/${input.collection ? `${input.collection}/` : ''}`;
  if (
    input.cursor !== undefined &&
    (typeof input.cursor !== 'string' || input.cursor.length > 4096 || !input.cursor.startsWith(prefix))
  ) {
    invalid('Malformed cursor', 'InvalidCursor');
  }
  const excludeValues = input.excludeValues === true || input.excludeValues === 'true';
  const params: unknown[] = [space];
  let where = 'space = ?';
  if (input.collection) {
    where += ' AND collection = ?';
    params.push(input.collection);
  }
  if (input.cursor) {
    where += ' AND uri < ?';
    params.push(input.cursor);
  }
  params.push(limit);
  const rows = db
    .prepare(
      `SELECT uri, collection, rkey, cid${excludeValues ? '' : ', value'} FROM space_record WHERE ${where} ORDER BY uri DESC LIMIT ?`
    )
    .all(...params) as { uri: string; collection: string; rkey: string; cid: string; value?: Uint8Array }[];
  const records = rows.map(row => ({
    collection: row.collection,
    rkey: row.rkey,
    cid: row.cid,
    ...(row.value ? { value: lexToJson(decode(row.value) as LexMap) } : {})
  }));
  const last = rows[rows.length - 1];
  return rows.length === limit && last ? { records, cursor: last.uri } : { records };
}

/**
 * The repo's ops after `since` (a rev) or after a cursor (`rev/idx`), oldest first, with the commit over the current
 * state. An op's value is the record's current value, left off when it has changed since or with `excludeValues`.
 */
export function listSpaceRepoOps(
  db: Database,
  did: string,
  input: { space: unknown; since?: unknown; cursor?: unknown; limit?: unknown; excludeValues?: unknown }
) {
  const ref = parseSpace(input.space);
  const space = ref.toString();
  if (input.since !== undefined && (typeof input.since !== 'string' || !isValidTid(input.since))) {
    invalid('since must be a TID');
  }
  let cursor: { rev: string; idx: number } | undefined;
  if (input.cursor !== undefined) {
    const match = typeof input.cursor === 'string' ? /^([a-z2-7]{13})\/(\d{1,6})$/.exec(input.cursor) : null;
    if (!match) invalid('Malformed cursor', 'InvalidCursor');
    cursor = { rev: match[1] as string, idx: Number(match[2]) };
  }
  const limit = Math.min(MAX_SPACE_OPS_LIMIT, Math.max(1, Math.floor(Number(input.limit ?? 100)) || 100));
  const excludeValues = input.excludeValues === true || input.excludeValues === 'true';
  const commit = spaceCommit(db, did, space);
  if (!commit) return null;
  const since = input.since as string | undefined;
  let where = 'o.space = ?';
  const params: unknown[] = [space];
  if (cursor && (!since || cursor.rev > since)) {
    where += ' AND (o.rev > ? OR (o.rev = ? AND o.idx > ?))';
    params.push(cursor.rev, cursor.rev, cursor.idx);
  } else if (since) {
    where += ' AND o.rev > ?';
    params.push(since);
  }
  params.push(limit);
  const rows = db
    .prepare(
      `SELECT o.rev, o.idx, o.collection, o.rkey, o.cid, o.prev${excludeValues ? '' : ', r.value'}
       FROM space_record_oplog o
       LEFT JOIN space_record r ON r.space = o.space AND r.collection = o.collection AND r.rkey = o.rkey AND r.cid = o.cid
       WHERE ${where} ORDER BY o.rev ASC, o.idx ASC LIMIT ?`
    )
    .all(...params) as {
    rev: string;
    idx: number;
    collection: string;
    rkey: string;
    cid: string | null;
    prev: string | null;
    value?: Uint8Array | null;
  }[];
  const ops = rows.map(row => ({
    rev: row.rev,
    collection: row.collection,
    rkey: row.rkey,
    cid: row.cid,
    prev: row.prev,
    ...(row.value ? { value: lexToJson(decode(row.value) as LexMap) } : {})
  }));
  const last = rows[rows.length - 1];
  return { ops, commit, ...(last && rows.length === limit ? { cursor: `${last.rev}/${last.idx}` } : {}) };
}

/**
 * The spaces this account holds a repo in, or is the authority of (com.atproto.space.listSpaces), by space URI, with
 * the rev and state digest of its repo in each. `spaceDid` keeps one authority's spaces, `spaceType` one type.
 */
export function listSpaces(
  db: Database,
  _did: string,
  input: { limit?: unknown; cursor?: unknown; spaceType?: unknown; spaceDid?: unknown }
) {
  const limit = Math.min(MAX_SPACE_LIST_LIMIT, Math.max(1, Math.floor(Number(input.limit ?? 50)) || 50));
  if (input.cursor !== undefined) {
    try {
      parseSpace(input.cursor);
    } catch {
      invalid('Malformed cursor', 'InvalidCursor');
    }
  }
  if (input.spaceType !== undefined && (typeof input.spaceType !== 'string' || !isValidNsid(input.spaceType))) {
    invalid('Invalid spaceType');
  }
  if (input.spaceDid !== undefined && (typeof input.spaceDid !== 'string' || !SPACE_DID_RE.test(input.spaceDid))) {
    invalid('Invalid spaceDid');
  }
  let sql =
    'SELECT s.uri, r.rev, r.set_hash FROM space s LEFT JOIN space_repo r ON r.space = s.uri WHERE s.deleted_at IS NULL';
  const params: unknown[] = [];
  if (input.spaceDid !== undefined) {
    // URIs of one authority's spaces share the prefix at:space/<did>/ ('/' + 1 is '0').
    sql += ' AND s.uri > ? AND s.uri < ?';
    params.push(`at:space/${input.spaceDid}/`, `at:space/${input.spaceDid}0`);
  }
  if (input.cursor !== undefined) {
    sql += ' AND s.uri > ?';
    params.push(input.cursor);
  }
  if (input.spaceType !== undefined) {
    sql += ' AND s.type = ?';
    params.push(input.spaceType);
  }
  sql += ' ORDER BY s.uri ASC LIMIT ?';
  params.push(limit);
  const rows = db.prepare(sql).all(...params) as { uri: string; rev: string | null; set_hash: Uint8Array | null }[];
  const spaces = rows.map(row => ({
    space: row.uri,
    ...(row.rev && row.set_hash
      ? { repoRev: row.rev, data: Buffer.from(RepoCommit.fromState(row.set_hash).setHash.digest()).toString('base64') }
      : {})
  }));
  const last = rows[rows.length - 1];
  return rows.length === limit && last ? { spaces, cursor: last.uri } : { spaces };
}

// ---------------------------------------------------------------------------------------------------------------
// Moving a repo in: com.atproto.space.importRepo (reference PDS api/com/atproto/space/importRepo.ts).
// ---------------------------------------------------------------------------------------------------------------

/** At most this many records in one imported space repo. */
export const MAX_SPACE_IMPORT_RECORDS = 100_000;

export interface ImportedSpaceRecord {
  collection: string;
  rkey: string;
  uri: string;
  cid: string;
  bytes: Uint8Array;
  blobs: string[];
}

/**
 * Check the records of an imported repo STAR (already checked against its commit by @atproto/space readRepoStar)
 * before taking the write lock. Each is stored re-encoded, as any write is, so a record that was not canonical
 * DAG-CBOR in the archive, and so would no longer match its cid, refuses the import. The `skip` collections (the
 * records this host publishes from a space's settings) are left out.
 */
export async function prepareSpaceImport(
  did: string,
  ref: SpaceRef,
  records: AsyncIterable<{ collection: string; rkey: string; cid: { toString(): string }; record: unknown }>,
  skip: readonly string[] = []
): Promise<ImportedSpaceRecord[]> {
  const imported: ImportedSpaceRecord[] = [];
  const seen = new Set<string>();
  for await (const { collection, rkey, cid, record } of records) {
    if (!isValidNsid(collection)) invalid(`Invalid STAR: ${collection} is not an NSID`, 'InvalidRepoFile');
    if (!isValidRecordKey(rkey)) invalid(`Invalid STAR: ${rkey} is not a record key`, 'InvalidRepoFile');
    if (skip.includes(collection)) continue;
    if (imported.length >= MAX_SPACE_IMPORT_RECORDS) {
      throw repoError(`A space repo may hold at most ${MAX_SPACE_IMPORT_RECORDS} records`, 413, 'RepoTooLarge');
    }
    const path = `${collection}/${rkey}`;
    if (seen.has(path)) invalid(`Invalid STAR: ${path} appears twice`, 'InvalidRepoFile');
    seen.add(path);
    if (!isLexMap(record as LexValue) || (record as { $type?: unknown }).$type !== collection) {
      invalid(`Invalid STAR: the record at ${path} does not name its collection as $type`, 'InvalidRepoFile');
    }
    const bytes = encode(record as LexValue);
    if (bytes.length > MAX_RECORD_SIZE) {
      throw repoError(`The record at ${path} is larger than ${MAX_RECORD_SIZE} bytes`, 400, 'RecordTooLarge');
    }
    // As the reference PDS, an import's blobs are linked unchecked: they are uploaded after it.
    const blobs = [...blobCids(record as LexValue)];
    const computed = (await cidForCbor(bytes)).toString();
    if (computed !== cid.toString()) {
      invalid(`Invalid STAR: record is not canonical DRISL at ${path}`, 'InvalidRepoFile');
    }
    const uri = ref.recordUri(did as never, collection as never, rkey as never).toString();
    imported.push({ collection, rkey, uri, cid: computed, bytes, blobs });
  }
  return imported;
}

/**
 * com.atproto.space.importRepo: replace this account's repo in the space with the imported records. Must run in a
 * transaction. As the reference PDS does, the op log is cleared and the repo moves to a new rev, so a reader finds its
 * state no longer matches and syncs from the full repo. Records in the `keep` collections are not touched (the
 * records this host publishes from its own space's settings; the caller republishes them). Returns the new commit.
 */
export function importSpaceRepo(
  db: Database,
  did: string,
  ref: SpaceRef,
  records: ImportedSpaceRecord[],
  keep: readonly string[] = [],
  now: () => number = Date.now,
  out: { blobs?: SpaceBlobChange } = {}
): SpaceCommitJson {
  if (!db.inTransaction) throw repoError('A space write must run in a transaction', 500, 'RepoStorageError');
  const space = ref.toString();
  const time = new Date(now()).toISOString();
  if (ref.spaceDid === did) {
    // A space of this account's own must be governed here first (importSpaceMeta), as a write requires.
    const own = db.prepare('SELECT deleted_at FROM space WHERE uri = ?').get(space) as
      | { deleted_at: string | null }
      | undefined;
    const policy = db.prepare('SELECT 1 FROM space_policy WHERE uri = ?').get(space);
    if (!own || own.deleted_at || !policy) throw repoError('Space not found', 400, 'SpaceNotFound');
  } else {
    db.prepare(
      'INSERT INTO space (uri, type, created_at, deleted_at) VALUES (?, ?, ?, NULL) ON CONFLICT (uri) DO UPDATE SET deleted_at = NULL'
    ).run(space, ref.spaceType, time);
  }
  db.prepare('INSERT INTO space_repo (space, set_hash, rev) VALUES (?, NULL, NULL) ON CONFLICT (space) DO NOTHING').run(
    space
  );
  const state = repoState(db, space);
  const rev = TID.nextStr(state?.rev ?? undefined);

  const existing = db.prepare('SELECT uri, collection, cid FROM space_record WHERE space = ?').all(space) as {
    uri: string;
    collection: string;
    cid: string;
  }[];
  const current = new Map(existing.filter(row => !keep.includes(row.collection)).map(row => [row.uri, row.cid]));
  const upsert = db.prepare(
    `INSERT INTO space_record (uri, space, collection, rkey, cid, value, repo_rev, indexed_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT (uri) DO UPDATE SET cid = excluded.cid, value = excluded.value, repo_rev = excluded.repo_rev,
       indexed_at = excluded.indexed_at`
  );
  const touched: string[] = [];
  for (const record of records) {
    const prev = current.get(record.uri);
    current.delete(record.uri);
    if (prev === record.cid) continue;
    upsert.run(record.uri, space, record.collection, record.rkey, record.cid, record.bytes, rev, time);
    touched.push(...relinkBlobs(db, record.uri, record.blobs));
  }
  const remove = db.prepare('DELETE FROM space_record WHERE uri = ?');
  for (const uri of current.keys()) {
    touched.push(...relinkBlobs(db, uri, []));
    remove.run(uri);
  }
  out.blobs = blobChange(db, touched);

  db.prepare('DELETE FROM space_record_oplog WHERE space = ?').run(space);
  const all = db.prepare('SELECT collection, rkey, cid FROM space_record WHERE space = ?').all(space) as {
    collection: string;
    rkey: string;
    cid: string;
  }[];
  const repo = new RepoCommit();
  for (const row of all) repo.add(row.collection as never, row.rkey as never, parseCid(row.cid));
  db.prepare('UPDATE space_repo SET set_hash = ?, rev = ? WHERE space = ?').run(
    Buffer.from(repo.setHash.state()),
    rev,
    space
  );
  return spaceCommit(db, did, space) as SpaceCommitJson;
}
