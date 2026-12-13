/**
 * The firehose sequencer (plan v2 §2.5, Phase 3 contract §1): one numbering for every `subscribeRepos` frame.
 *
 * Every frame (`#commit`, `#sync`, `#identity`, `#account`) of every Pod goes through one `EventSequencer`, owned by
 * one process: the shard named by ATPROTO_SEQUENCER_SHARD (default "0"). The default is SQLite: `sequencer.sqlite` in
 * that shard's ATPROTO_REPO_DIR, table `repo_seq`. Each row's `frame` is the complete WebSocket message, encoded once
 * at sequencing time with `@atproto/lex-cbor` (tag-42 CID links, no floats): the DAG-CBOR header `{op: 1, t}` followed
 * by the DAG-CBOR body, with `seq` and `time`, of the `com.atproto.sync.subscribeRepos` lexicon (Sync 1.1). Only the
 * lexicon's fields are written: a body is rebuilt from a whitelist of its kind's fields.
 *
 * A resend is idempotent: `#commit` and `#sync` are unique on `(did, kind, rev, commit_cid)`, `#identity` and
 * `#account` on a caller-supplied `event_id`. A resend answers the seq of the first copy.
 *
 * Rows older than the retention window (ATPROTO_SEQUENCER_RETENTION_HOURS, default 72) are swept; AUTOINCREMENT keeps
 * numbering after a sweep, so a seq is never reused.
 */
import { EventEmitter } from 'node:events';
import BetterSqlite3 from 'better-sqlite3';
import { decode, decodeAll, encode } from '@atproto/lex-cbor';
import type { LexValue } from '@atproto/lex-data';
import { isLexMap } from '@atproto/lex-data';
import { repoError } from './repo-paths.mts';
import { applyPragmas } from './repo-schema.mts';
import type { Database } from './repo-schema.mts';

export type FrameKind = '#commit' | '#sync' | '#identity' | '#account';
export const FRAME_KINDS: readonly FrameKind[] = Object.freeze(['#commit', '#sync', '#identity', '#account']);

/** `#account` status values of the lexicon. */
export const ACCOUNT_STATUSES: readonly string[] = Object.freeze([
  'takendown',
  'suspended',
  'deleted',
  'deactivated',
  'desynchronized',
  'throttled'
]);

/** One event to sequence. `body` is the DAG-CBOR body without `seq` (its `time` is kept when present). */
export interface SequenceEvent {
  did: string;
  kind: FrameKind;
  /** `#commit`/`#sync`: the commit's revision and CID (part of the unique key). */
  rev?: string | null;
  commitCid?: string | null;
  /** `#identity`/`#account`: a unique id of the event, so a resend is recognised. */
  eventId?: string | null;
  body: Uint8Array;
}

/** What the drainer of a shard needs from the sequencer, wherever it runs. */
export interface EventSequencer {
  /** Sequence the events in order; answers their seq (the existing seq for a resend). */
  append(events: SequenceEvent[]): Promise<number[]>;
  /** Whether any frame of the DID has been sequenced (and not swept). */
  hasEvents(did: string): Promise<boolean>;
  getMeta(key: string): Promise<string | null>;
  setMeta(key: string, value: string): Promise<void>;
}

export interface SequencedFrame {
  seq: number;
  frame: Uint8Array;
}

/** The numbering of the retained frames: `head` is the latest seq (0 before any), `oldest` the oldest retained one
 * (`head + 1` when none is retained). */
export interface SequenceRange {
  head: number;
  oldest: number;
}

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS repo_seq (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    did TEXT NOT NULL,
    kind TEXT NOT NULL,
    rev TEXT,
    commit_cid TEXT,
    event_id TEXT UNIQUE,
    frame BLOB NOT NULL,
    sequenced_at TEXT NOT NULL,
    UNIQUE (did, kind, rev, commit_cid)
  );
  CREATE INDEX IF NOT EXISTS repo_seq_did_idx ON repo_seq (did, seq);
  CREATE INDEX IF NOT EXISTS repo_seq_sequenced_at_idx ON repo_seq (sequenced_at);
  CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
`;

/** The fields of each frame kind's body (lexicon `com.atproto.sync.subscribeRepos`), besides seq and time. */
const BODY_FIELDS: Record<FrameKind, { required: string[]; optional: string[] }> = {
  '#commit': {
    required: ['rebase', 'tooBig', 'repo', 'commit', 'rev', 'since', 'blocks', 'ops', 'blobs'],
    optional: ['prevData']
  },
  '#sync': { required: ['did', 'blocks', 'rev'], optional: [] },
  '#identity': { required: ['did'], optional: ['handle'] },
  '#account': { required: ['did', 'active'], optional: ['status'] }
};

/** The complete WebSocket message of a frame: DAG-CBOR header `{op: 1, t: kind}` then the DAG-CBOR body. */
export function encodeFrame(kind: FrameKind, body: Record<string, LexValue>): Uint8Array {
  const header = encode({ op: 1, t: kind });
  const payload = encode(body);
  const out = new Uint8Array(header.length + payload.length);
  out.set(header, 0);
  out.set(payload, header.length);
  return out;
}

/** Split a frame into its header and body (for tests and tools). */
export function decodeFrame(frame: Uint8Array): { header: Record<string, LexValue>; body: Record<string, LexValue> } {
  const parts = [...decodeAll(frame)];
  if (parts.length !== 2 || !isLexMap(parts[0]) || !isLexMap(parts[1])) {
    throw new Error('A frame is a DAG-CBOR header followed by a DAG-CBOR body');
  }
  return { header: parts[0] as Record<string, LexValue>, body: parts[1] as Record<string, LexValue> };
}

function invalid(message: string): never {
  throw repoError(message, 400, 'InvalidRequest');
}

/** The lexicon body of a frame, from the caller's body: only the kind's fields, with `seq` and `time`. */
export function frameBody(event: SequenceEvent, seq: number, fallbackTime: string): Record<string, LexValue> {
  let decoded: LexValue;
  try {
    decoded = decode(event.body);
  } catch {
    invalid('Event body is not DAG-CBOR');
  }
  if (!isLexMap(decoded)) invalid('Event body must be a map');
  const source = decoded as Record<string, LexValue>;
  const fields = BODY_FIELDS[event.kind];
  const body: Record<string, LexValue> = { seq };
  for (const name of fields.required) {
    if (!(name in source) || source[name] === undefined) invalid(`${event.kind} body has no ${name}`);
    body[name] = source[name] as LexValue;
  }
  for (const name of fields.optional) {
    if (source[name] !== undefined && source[name] !== null) body[name] = source[name] as LexValue;
  }
  const subject = event.kind === '#commit' ? body.repo : body.did;
  if (subject !== event.did) invalid(`${event.kind} body is about another DID`);
  if ((event.kind === '#commit' || event.kind === '#sync') && body.rev !== event.rev) {
    invalid(`${event.kind} body has another revision`);
  }
  if (event.kind === '#commit' && String(body.commit) !== event.commitCid) invalid('#commit body has another commit');
  if (event.kind === '#account') {
    if (typeof body.active !== 'boolean') invalid('#account active must be a boolean');
    if (body.status !== undefined && !ACCOUNT_STATUSES.includes(body.status as string)) {
      invalid('#account status is not a status of the lexicon');
    }
  }
  body.time = typeof source.time === 'string' && source.time ? source.time : fallbackTime;
  return body;
}

export interface SqliteEventSequencerOptions {
  file: string;
  retentionHours?: number;
  now?: () => number;
}

/** The SQLite `EventSequencer`, with the read side the `events` endpoint serves. Owned by one process. */
export class SqliteEventSequencer implements EventSequencer {
  readonly file: string;
  readonly retentionMs: number;
  private readonly db: Database;
  private readonly now: () => number;
  private readonly emitter = new EventEmitter();
  private closed = false;

  constructor(options: SqliteEventSequencerOptions) {
    this.file = options.file;
    this.retentionMs = Math.max(1, options.retentionHours ?? 72) * 60 * 60 * 1000;
    this.now = options.now ?? Date.now;
    this.emitter.setMaxListeners(0);
    this.db = new BetterSqlite3(this.file, { timeout: 5000 });
    try {
      applyPragmas(this.db, { cacheKib: 8192, busyTimeoutMs: 5000 });
      this.db.exec(SCHEMA);
    } catch (error) {
      this.db.close();
      throw error;
    }
  }

  private assertOpen() {
    if (this.closed) throw repoError('The sequencer is closed', 503, 'SequencerUnavailable', { retryable: true });
  }

  async append(events: SequenceEvent[]): Promise<number[]> {
    return this.appendSync(events);
  }

  /** append(), synchronously: one transaction for the batch. */
  appendSync(events: SequenceEvent[]): number[] {
    this.assertOpen();
    if (!Array.isArray(events)) invalid('events must be an array');
    for (const event of events) {
      if (!event || typeof event.did !== 'string' || !event.did) invalid('Each event needs a did');
      if (!FRAME_KINDS.includes(event.kind)) invalid(`Unknown frame kind ${String(event.kind)}`);
      if (!(event.body instanceof Uint8Array)) invalid('Each event needs a body');
      if (event.kind === '#commit' || event.kind === '#sync') {
        if (typeof event.rev !== 'string' || typeof event.commitCid !== 'string') {
          invalid(`${event.kind} needs rev and commitCid`);
        }
      } else if (typeof event.eventId !== 'string' || !event.eventId) {
        invalid(`${event.kind} needs an eventId`);
      }
    }
    // Looked up before inserting (one writer, inside the transaction): an INSERT that does nothing on a conflict
    // still uses up an AUTOINCREMENT value, which would leave a gap in the numbering.
    const insert = this.db.prepare(
      `INSERT INTO repo_seq (did, kind, rev, commit_cid, event_id, frame, sequenced_at) VALUES (?, ?, ?, ?, ?, x'', ?)`
    );
    const byKey = this.db.prepare('SELECT seq FROM repo_seq WHERE did = ? AND kind = ? AND rev = ? AND commit_cid = ?');
    const byEventId = this.db.prepare('SELECT seq FROM repo_seq WHERE event_id = ?');
    const setFrame = this.db.prepare('UPDATE repo_seq SET frame = ? WHERE seq = ?');
    let added = 0;
    const seqs = this.db
      .transaction(() =>
        events.map(event => {
          const isCommitLike = event.kind === '#commit' || event.kind === '#sync';
          const existing = (
            isCommitLike ? byKey.get(event.did, event.kind, event.rev, event.commitCid) : byEventId.get(event.eventId)
          ) as { seq: number } | undefined;
          if (existing) return existing.seq;
          const sequencedAt = new Date(this.now()).toISOString();
          const result = insert.run(
            event.did,
            event.kind,
            isCommitLike ? event.rev : null,
            isCommitLike ? event.commitCid : null,
            isCommitLike ? null : event.eventId,
            sequencedAt
          );
          const seq = Number(result.lastInsertRowid);
          setFrame.run(Buffer.from(encodeFrame(event.kind, frameBody(event, seq, sequencedAt))), seq);
          added += 1;
          return seq;
        })
      )
      .immediate();
    if (added > 0) this.emitter.emit('appended', this.range().head);
    return seqs;
  }

  async hasEvents(did: string): Promise<boolean> {
    this.assertOpen();
    return Boolean(this.db.prepare('SELECT 1 FROM repo_seq WHERE did = ? LIMIT 1').get(did));
  }

  async getMeta(key: string): Promise<string | null> {
    this.assertOpen();
    const row = this.db.prepare('SELECT value FROM meta WHERE key = ?').get(key) as { value: string } | undefined;
    return row?.value ?? null;
  }

  async setMeta(key: string, value: string): Promise<void> {
    this.assertOpen();
    this.db
      .prepare('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value')
      .run(key, value);
  }

  /** The latest seq and the oldest retained one. */
  range(): SequenceRange {
    this.assertOpen();
    const head =
      (this.db.prepare("SELECT seq FROM sqlite_sequence WHERE name = 'repo_seq'").get() as { seq: number } | undefined)
        ?.seq ?? 0;
    const oldest = (this.db.prepare('SELECT min(seq) AS seq FROM repo_seq').get() as { seq: number | null }).seq;
    return { head, oldest: oldest ?? head + 1 };
  }

  /**
   * Frames with seq > `after`, in seq order: at most `limit` of them and about `maxBytes` (always at least one). Rows
   * are read one by one and the read stops at the byte cap, so a page of large frames never loads more than it sends.
   */
  read({ after, limit, maxBytes = 8 * 1024 * 1024 }: { after: number; limit: number; maxBytes?: number }) {
    this.assertOpen();
    const rows = this.db
      .prepare('SELECT seq, frame FROM repo_seq WHERE seq > ? ORDER BY seq LIMIT ?')
      .iterate(after, Math.max(1, Math.floor(limit))) as IterableIterator<{ seq: number; frame: Buffer }>;
    const frames: SequencedFrame[] = [];
    let size = 0;
    try {
      for (const row of rows) {
        if (frames.length > 0 && size + row.frame.length > maxBytes) break;
        size += row.frame.length;
        frames.push({ seq: row.seq, frame: new Uint8Array(row.frame) });
        if (size >= maxBytes) break;
      }
    } finally {
      // Ends the statement when the loop stopped early (a `break` already does; this also covers a throw).
      rows.return?.();
    }
    return frames;
  }

  /**
   * Resolves when a frame with seq > `after` exists, after `ms`, or when `signal` aborts (answers whether there is a
   * newer frame).
   */
  waitForNewer(after: number, ms: number, signal?: AbortSignal): Promise<boolean> {
    if (this.closed || this.range().head > after) return Promise.resolve(!this.closed);
    if (ms <= 0 || signal?.aborted) return Promise.resolve(false);
    return new Promise<boolean>(resolve => {
      const finish = (value: boolean) => {
        clearTimeout(timer);
        this.emitter.off('appended', onAppended);
        this.emitter.off('closed', onClosed);
        signal?.removeEventListener('abort', onAbort);
        resolve(value);
      };
      const onAppended = (head: number) => {
        if (head > after) finish(true);
      };
      const onClosed = () => finish(false);
      const onAbort = () => finish(false);
      const timer = setTimeout(() => finish(false), ms);
      this.emitter.on('appended', onAppended);
      this.emitter.on('closed', onClosed);
      signal?.addEventListener('abort', onAbort, { once: true });
    });
  }

  /** Delete rows older than the retention window; answers how many. */
  sweep(): number {
    this.assertOpen();
    const cutoff = new Date(this.now() - this.retentionMs).toISOString();
    return this.db.prepare('DELETE FROM repo_seq WHERE sequenced_at < ?').run(cutoff).changes;
  }

  /** Number of listeners waiting for new frames (for tests: 0 once every wait has settled). */
  waiting(): number {
    return this.emitter.listenerCount('appended');
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    this.emitter.emit('closed');
    this.db.close();
  }
}
