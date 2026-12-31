/**
 * Per-Pod SQLite storage of ATProto repositories (plan v2 §2.2, §2.7, §2.9).
 *
 * - `SqliteRepoStorage` is `@atproto/repo`'s `RepoStorage` over one Pod file, so `Repo.load`/`formatCommit` read the
 *   MST and records straight from it. Commits are not written through it: the writer (repo-writer.mts) writes a whole
 *   commit, record index, receipt and outbox row in one transaction of its own.
 * - `SqliteRepoStore` (the `RepoStore` of this backend) owns the directory: one file per Pod at
 *   `<dir>/<vshard>/<did>/repo.sqlite` with `pod.json` beside it, a `shard.sqlite` index, and an LRU of open handles
 *   closed after an idle time. Only one process may own a directory: the shard index is opened in SQLite's exclusive
 *   locking mode and keeps its lock until the process ends, so a second process on the same volume fails at start.
 */
import fs from 'node:fs';
import path from 'node:path';
import BetterSqlite3 from 'better-sqlite3';
import { BlockMap } from '@atproto/car';
import type { Cid } from '@atproto/lex-data';
import { parseCid } from '@atproto/lex-data';
import { ReadableBlockstore } from '@atproto/repo';
import type { CommitData, RepoStorage } from '@atproto/repo';
import { assertRepoDid, repoDirFor, repoError, vshardOf } from './repo-paths.mts';
import { applyPragmas, migrateRepoFile, migrateShardIndex, REPO_MIGRATIONS } from './repo-schema.mts';
import type { Database, RepoMigration } from './repo-schema.mts';

/** The head of a repository, as `repo_root` holds it. */
export interface RepoHead {
  did: string;
  cid: string;
  dataCid: string;
  rev: string;
}

/** What `pod.json` holds: lets an operator map a file to a Pod and the index be rebuilt from disk. */
export interface PodFileInfo {
  did: string;
  canonicalAccountId: string;
  createdAt: string;
  schemaVersion: number;
}

/** One row of the shard index. */
export interface IndexEntry {
  did: string;
  vshard: string;
  canonicalAccountId: string;
  status: string;
  createdAt: string;
}

/** `@atproto/repo` storage over one Pod file. Reads only; see the module comment. */
export class SqliteRepoStorage extends ReadableBlockstore implements RepoStorage {
  readonly db: Database;
  readonly did: string;

  constructor(db: Database, did: string) {
    super();
    this.db = db;
    this.did = did;
  }

  async getRoot(): Promise<Cid | null> {
    const head = this.head();
    return head ? parseCid(head.cid) : null;
  }

  /** The repository head, or null before genesis. */
  head(): RepoHead | null {
    const row = this.db.prepare('SELECT did, cid, data_cid, rev FROM repo_root WHERE did = ?').get(this.did) as
      | { did: string; cid: string; data_cid: string; rev: string }
      | undefined;
    return row ? { did: row.did, cid: row.cid, dataCid: row.data_cid, rev: row.rev } : null;
  }

  async getBytes(cid: Cid): Promise<Uint8Array | null> {
    const row = this.db.prepare('SELECT content FROM repo_block WHERE cid = ?').get(cid.toString()) as
      | { content: Buffer }
      | undefined;
    return row ? new Uint8Array(row.content) : null;
  }

  async has(cid: Cid): Promise<boolean> {
    return Boolean(this.db.prepare('SELECT 1 FROM repo_block WHERE cid = ?').get(cid.toString()));
  }

  async getBlocks(cids: Iterable<Cid>): Promise<{ blocks: BlockMap; missing: Cid[] }> {
    const blocks = new BlockMap();
    const missing: Cid[] = [];
    const stmt = this.db.prepare('SELECT content FROM repo_block WHERE cid = ?');
    for (const cid of cids) {
      const row = stmt.get(cid.toString()) as { content: Buffer } | undefined;
      if (row) blocks.set(cid, new Uint8Array(row.content));
      else missing.push(cid);
    }
    return { blocks, missing };
  }

  // Writes go through the writer's own transaction. These exist because RepoStorage requires them; they are correct
  // but write no record index or outbox row, so the service never calls them.
  async putBlock(cid: Cid, block: Uint8Array, rev: string): Promise<void> {
    this.db
      .prepare('INSERT OR IGNORE INTO repo_block (cid, repo_rev, size, content) VALUES (?, ?, ?, ?)')
      .run(cid.toString(), rev, block.length, Buffer.from(block));
  }

  async putMany(blocks: BlockMap, rev: string): Promise<void> {
    const stmt = this.db.prepare('INSERT OR IGNORE INTO repo_block (cid, repo_rev, size, content) VALUES (?, ?, ?, ?)');
    this.db.transaction(() => {
      for (const { cid, bytes } of blocks) stmt.run(cid.toString(), rev, bytes.length, Buffer.from(bytes));
    })();
  }

  async updateRoot(cid: Cid, rev: string): Promise<void> {
    void cid;
    void rev;
    throw repoError('updateRoot is not used: commits are written by the repository writer', 500, 'RepoStorageError');
  }

  async applyCommit(commit: CommitData): Promise<void> {
    void commit;
    throw repoError('applyCommit is not used: commits are written by the repository writer', 500, 'RepoStorageError');
  }
}

/**
 * The index status of an account that is moving in: its repository is being filled and nothing about it has gone on the
 * firehose. Everyone but this service sees it as `deactivated`.
 */
export const IMPORTING_STATUS = 'importing';

/** An open Pod file. */
export interface RepoHandle {
  did: string;
  dir: string;
  file: string;
  db: Database;
  storage: SqliteRepoStorage;
  info: PodFileInfo;
}

/** The storage interface the repository service is written against (plan v2 §2.9). */
export interface RepoStore {
  readonly backend: string;
  /** Whether the DID has a repository file. */
  exists(did: string): boolean;
  /**
   * Create the DID's directory, `pod.json` and an empty, migrated file (idempotent). `status` is the index status a new
   * entry gets (default `active`); an existing entry keeps its own.
   */
  create(did: string, canonicalAccountId: string, status?: string): PodFileInfo;
  /** Run `fn` with the DID's open file; throws RepoNotFound when there is none. */
  use<T>(did: string, fn: (handle: RepoHandle) => Promise<T> | T): Promise<T>;
  /**
   * A separate read-only connection to the DID's file (a stable snapshot while writes go on); close it after use. Call
   * it inside `use()` so the main handle (and with it the -wal and -shm files) stays open meanwhile.
   */
  openSnapshot(did: string): Database;
  /** Remove the DID's directory and index row, remembering the deletion for the `#account` event. */
  delete(did: string): Promise<{ deleted: boolean; lastRev: string | null }>;
  /** Close every handle and the shard index. */
  close(): void;
  // The shard index, for the outbox drainer and the sync reads (Phase 3).
  markPending(did: string): void;
  clearPending(did: string): void;
  pendingDids(): string[];
  listIndex(input: { limit: number; after?: string }): IndexEntry[];
  indexEntry(did: string): IndexEntry | null;
  setIndexStatus(did: string, status: string): boolean;
  deletedRepos(): { did: string; lastRev: string | null; deletedAt: string }[];
  clearDeleted(did: string, deletedAt: string): void;
  quarantineOutboxRow(did: string, row: QuarantinedOutboxRow): void;
  quarantinedOutboxRows(did?: string): QuarantinedOutboxRow[];
}

/** An outbox row the drainer gave up on, as kept in the shard index's `outbox_quarantine`. */
export interface QuarantinedOutboxRow {
  rowId: number;
  kind: string;
  rev: string;
  commitCid: string | null;
  frameBody: Uint8Array;
  internal: string | null;
  createdAt: string | null;
  error: string;
  attempts: number;
  quarantinedAt?: string;
}

export interface SqliteRepoStoreOptions {
  dir: string;
  maxOpen?: number;
  idleCloseMs?: number;
  cacheKib?: number;
  busyTimeoutMs?: number;
  migrations?: readonly RepoMigration[];
  now?: () => number;
}

interface CacheEntry {
  handle: RepoHandle;
  lastUsed: number;
  inUse: number;
}

function writeFileAtomic(file: string, content: string) {
  const tmp = `${file}.${process.pid}.tmp`;
  const fd = fs.openSync(tmp, 'w', 0o600);
  try {
    fs.writeSync(fd, content);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
}

export class SqliteRepoStore implements RepoStore {
  readonly backend = 'sqlite';
  readonly dir: string;
  readonly maxOpen: number;
  readonly idleCloseMs: number;
  private readonly cacheKib: number;
  private readonly busyTimeoutMs: number;
  private readonly migrations: readonly RepoMigration[];
  private readonly now: () => number;
  private readonly open = new Map<string, CacheEntry>();
  /** DIDs whose directory is being removed: no handle is opened for them meanwhile. */
  private readonly deleting = new Set<string>();
  private readonly shardDb: Database;
  private idleTimer: NodeJS.Timeout | null = null;
  private closed = false;

  constructor(options: SqliteRepoStoreOptions) {
    this.dir = path.resolve(options.dir);
    this.maxOpen = Math.max(1, Math.floor(options.maxOpen ?? 2000));
    this.idleCloseMs = Math.max(1000, Math.floor(options.idleCloseMs ?? 10 * 60 * 1000));
    this.cacheKib = options.cacheKib ?? 512;
    this.busyTimeoutMs = options.busyTimeoutMs ?? 5000;
    this.migrations = options.migrations ?? REPO_MIGRATIONS;
    this.now = options.now ?? Date.now;
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    this.shardDb = this.openShardIndex();
    this.idleTimer = setInterval(() => this.closeIdle(), Math.min(60_000, this.idleCloseMs));
    this.idleTimer.unref();
  }

  private openShardIndex(): Database {
    // A short timeout: another live process holding the lock must stop this one at once, not after a wait.
    const db = new BetterSqlite3(path.join(this.dir, 'shard.sqlite'), { timeout: 100 });
    try {
      db.pragma('locking_mode = EXCLUSIVE');
      applyPragmas(db, { cacheKib: 2048, busyTimeoutMs: 100 });
      // The first write takes the exclusive lock; in exclusive locking mode it is kept until the connection closes.
      db.transaction(() => migrateShardIndex(db)).immediate();
    } catch (error) {
      db.close();
      if ((error as { code?: string }).code === 'SQLITE_BUSY') {
        throw repoError(
          `Another process owns the repository directory ${this.dir}; one process per shard volume`,
          503,
          'ShardUnavailable'
        );
      }
      throw error;
    }
    return db;
  }

  /**
   * Copy the shard index to `destination` with SQLite's online backup. The index is held in exclusive locking mode,
   * so this connection is the only one that can read it (the backup service copies it through here).
   */
  async backupShardIndex(destination: string): Promise<void> {
    this.assertOpen();
    await this.shardDb.backup(destination);
  }

  exists(did: string): boolean {
    return fs.existsSync(path.join(repoDirFor(this.dir, did), 'repo.sqlite'));
  }

  /** Number of open Pod files (for tests and metrics). */
  openCount(): number {
    return this.open.size;
  }

  create(did: string, canonicalAccountId: string, status = 'active'): PodFileInfo {
    this.assertOpen();
    const dir = repoDirFor(this.dir, did);
    if (this.deleting.has(did)) throw repoError('Repository is being deleted', 503, 'RepoBusy', { retryable: true });
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const infoFile = path.join(dir, 'pod.json');
    if (fs.existsSync(infoFile)) {
      const existing = this.readInfo(dir);
      if (existing.canonicalAccountId !== canonicalAccountId) {
        throw repoError('Repository already exists for another account', 409, 'RepoAlreadyExists');
      }
    } else {
      const latest = this.migrations.reduce((max, m) => Math.max(max, m.version), 0);
      const info: PodFileInfo = {
        did,
        canonicalAccountId,
        createdAt: new Date(this.now()).toISOString(),
        schemaVersion: latest
      };
      writeFileAtomic(infoFile, `${JSON.stringify(info, null, 2)}\n`);
    }
    this.shardDb
      .prepare(
        `INSERT INTO repo (did, vshard, canonical_account_id, status, created_at) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT (did) DO NOTHING`
      )
      .run(did, vshardOf(did), canonicalAccountId, status, new Date(this.now()).toISOString());
    this.shardDb.prepare('DELETE FROM deleted_repo WHERE did = ?').run(did);
    return this.acquire(did, true).handle.info;
  }

  async use<T>(did: string, fn: (handle: RepoHandle) => Promise<T> | T): Promise<T> {
    const entry = this.acquire(did, false);
    entry.inUse += 1;
    try {
      return await fn(entry.handle);
    } finally {
      entry.inUse -= 1;
      entry.lastUsed = this.now();
      this.evictOverflow();
    }
  }

  openSnapshot(did: string): Database {
    this.assertOpen();
    const file = path.join(repoDirFor(this.dir, did), 'repo.sqlite');
    if (!fs.existsSync(file)) throw repoError('Repository not found', 404, 'RepoNotFound');
    const db = new BetterSqlite3(file, { readonly: true, fileMustExist: true, timeout: this.busyTimeoutMs });
    db.pragma(`cache_size = -${Math.max(64, Math.floor(this.cacheKib))}`);
    return db;
  }

  async delete(did: string): Promise<{ deleted: boolean; lastRev: string | null }> {
    this.assertOpen();
    const dir = repoDirFor(this.dir, did);
    const entry = this.open.get(did);
    if (entry && entry.inUse > 0) throw repoError('Repository is in use', 503, 'RepoBusy', { retryable: true });
    if (this.deleting.has(did)) throw repoError('Repository is being deleted', 503, 'RepoBusy', { retryable: true });
    // No handle may be opened while the directory is removed: an open during the removal would recreate an empty
    // file in it (and leave a directory the next attempt cannot read).
    this.deleting.add(did);
    try {
      let lastRev: string | null = null;
      let lastCid: string | null = null;
      let canonicalAccountId: string | null = null;
      this.closeHandle(did);
      if (fs.existsSync(path.join(dir, 'repo.sqlite'))) {
        // A directory left half-removed by an interrupted deletion (pod.json gone, or the file unreadable) must not
        // stop the deletion from being retried: what can be read is remembered, the rest is removed regardless.
        try {
          const handle = this.openHandle(did, dir, path.join(dir, 'repo.sqlite'));
          try {
            const head = handle.storage.head();
            lastRev = head?.rev ?? null;
            lastCid = head?.cid ?? null;
            canonicalAccountId = handle.info.canonicalAccountId;
          } finally {
            handle.db.close();
          }
        } catch {
          // unreadable: deleted without its last revision
        }
      }
      const existed = fs.existsSync(dir);
      if (existed) {
        // Remembered first, so the `#account deleted` event (sequenced by the outbox drainer) is never lost. A retry
        // that could not read the file keeps what an earlier attempt remembered.
        // Except for an account that was still moving in: it lives on at its old server, and nothing was announced here.
        if (this.indexEntry(did)?.status !== IMPORTING_STATUS) {
          this.shardDb
            .prepare(
              `INSERT INTO deleted_repo (did, canonical_account_id, last_rev, last_commit_cid, deleted_at) VALUES (?, ?, ?, ?, ?)
               ON CONFLICT (did) DO UPDATE SET
                 canonical_account_id = COALESCE(excluded.canonical_account_id, deleted_repo.canonical_account_id),
                 last_rev = COALESCE(excluded.last_rev, deleted_repo.last_rev),
                 last_commit_cid = COALESCE(excluded.last_commit_cid, deleted_repo.last_commit_cid),
                 deleted_at = excluded.deleted_at`
            )
            .run(did, canonicalAccountId, lastRev, lastCid, new Date(this.now()).toISOString());
        }
        await fs.promises.rm(dir, { recursive: true, force: true });
      }
      this.shardDb.prepare('DELETE FROM repo WHERE did = ?').run(did);
      return { deleted: existed, lastRev };
    } finally {
      this.deleting.delete(did);
    }
  }

  /** Mark a DID as having outbox rows that may not be sequenced yet (before and after each commit transaction). */
  markPending(did: string): void {
    this.assertOpen();
    this.shardDb
      .prepare('INSERT INTO pending (did, marked_at) VALUES (?, ?) ON CONFLICT (did) DO NOTHING')
      .run(did, new Date(this.now()).toISOString());
  }

  /** Forget a pending DID (its outbox is empty). */
  clearPending(did: string): void {
    this.assertOpen();
    this.shardDb.prepare('DELETE FROM pending WHERE did = ?').run(did);
  }

  /** The DIDs whose outbox may hold unsequenced rows. */
  pendingDids(): string[] {
    this.assertOpen();
    return (this.shardDb.prepare('SELECT did FROM pending ORDER BY did').all() as { did: string }[]).map(r => r.did);
  }

  /** A page of the shard index, by DID ascending, after `after`. */
  listIndex({ limit, after }: { limit: number; after?: string }): IndexEntry[] {
    this.assertOpen();
    const rows = (
      after
        ? this.shardDb
            .prepare(
              'SELECT did, vshard, canonical_account_id, status, created_at FROM repo WHERE did > ? ORDER BY did LIMIT ?'
            )
            .all(after, limit)
        : this.shardDb
            .prepare('SELECT did, vshard, canonical_account_id, status, created_at FROM repo ORDER BY did LIMIT ?')
            .all(limit)
    ) as { did: string; vshard: string; canonical_account_id: string; status: string; created_at: string }[];
    return rows.map(row => ({
      did: row.did,
      vshard: row.vshard,
      canonicalAccountId: row.canonical_account_id,
      status: row.status,
      createdAt: row.created_at
    }));
  }

  /** The DID's shard index entry, or null. */
  indexEntry(did: string): IndexEntry | null {
    this.assertOpen();
    const row = this.shardDb
      .prepare('SELECT did, vshard, canonical_account_id, status, created_at FROM repo WHERE did = ?')
      .get(did) as
      | { did: string; vshard: string; canonical_account_id: string; status: string; created_at: string }
      | undefined;
    return row
      ? {
          did: row.did,
          vshard: row.vshard,
          canonicalAccountId: row.canonical_account_id,
          status: row.status,
          createdAt: row.created_at
        }
      : null;
  }

  /** Set the account status of an indexed DID (`active`, or an `#account` status such as `deactivated`). */
  setIndexStatus(did: string, status: string): boolean {
    this.assertOpen();
    return this.shardDb.prepare('UPDATE repo SET status = ? WHERE did = ?').run(status, did).changes === 1;
  }

  /** Forget a deleted repository once its `#account deleted` event is sequenced (unless it was deleted again). */
  clearDeleted(did: string, deletedAt: string): void {
    this.assertOpen();
    this.shardDb.prepare('DELETE FROM deleted_repo WHERE did = ? AND deleted_at = ?').run(did, deletedAt);
  }

  /** Keep an outbox row the drainer gave up on (idempotent: a second copy of the same row replaces the first). */
  quarantineOutboxRow(did: string, row: QuarantinedOutboxRow): void {
    this.assertOpen();
    this.shardDb
      .prepare(
        `INSERT INTO outbox_quarantine
           (did, row_id, kind, rev, commit_cid, frame_body, internal, created_at, error, attempts, quarantined_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (did, row_id) DO UPDATE SET
           error = excluded.error, attempts = excluded.attempts, quarantined_at = excluded.quarantined_at`
      )
      .run(
        did,
        row.rowId,
        row.kind,
        row.rev,
        row.commitCid,
        Buffer.from(row.frameBody),
        row.internal,
        row.createdAt,
        row.error.slice(0, 2000),
        row.attempts,
        new Date(this.now()).toISOString()
      );
  }

  /** The quarantined outbox rows (of one DID, or all), oldest first. */
  quarantinedOutboxRows(did?: string): QuarantinedOutboxRow[] {
    this.assertOpen();
    const sql =
      'SELECT did, row_id, kind, rev, commit_cid, frame_body, internal, created_at, error, attempts, quarantined_at ' +
      'FROM outbox_quarantine' +
      (did ? ' WHERE did = ?' : '') +
      ' ORDER BY did, row_id';
    const statement = this.shardDb.prepare(sql);
    const rows = (did ? statement.all(did) : statement.all()) as {
      row_id: number;
      kind: string;
      rev: string;
      commit_cid: string | null;
      frame_body: Buffer;
      internal: string | null;
      created_at: string | null;
      error: string;
      attempts: number;
      quarantined_at: string;
    }[];
    return rows.map(row => ({
      rowId: row.row_id,
      kind: row.kind,
      rev: row.rev,
      commitCid: row.commit_cid,
      frameBody: new Uint8Array(row.frame_body),
      internal: row.internal,
      createdAt: row.created_at,
      error: row.error,
      attempts: row.attempts,
      quarantinedAt: row.quarantined_at
    }));
  }

  /** Repositories deleted whose `#account deleted` event has not been sequenced (drained by the outbox drainer). */
  deletedRepos(): { did: string; lastRev: string | null; deletedAt: string }[] {
    return (
      this.shardDb.prepare('SELECT did, last_rev, deleted_at FROM deleted_repo ORDER BY deleted_at').all() as {
        did: string;
        last_rev: string | null;
        deleted_at: string;
      }[]
    ).map(row => ({ did: row.did, lastRev: row.last_rev, deletedAt: row.deleted_at }));
  }

  /** The canonical account of an indexed DID, or null. */
  indexedAccount(did: string): string | null {
    const row = this.shardDb.prepare('SELECT canonical_account_id FROM repo WHERE did = ?').get(did) as
      | { canonical_account_id: string }
      | undefined;
    return row?.canonical_account_id ?? null;
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.idleTimer) clearInterval(this.idleTimer);
    for (const did of [...this.open.keys()]) this.closeHandle(did);
    this.shardDb.close();
  }

  /** Close handles idle for longer than idleCloseMs. */
  closeIdle(): void {
    const cutoff = this.now() - this.idleCloseMs;
    for (const [did, entry] of this.open) {
      if (entry.inUse === 0 && entry.lastUsed <= cutoff) this.closeHandle(did);
    }
  }

  private assertOpen() {
    if (this.closed) throw repoError('Repository store is closed', 503, 'ShardUnavailable', { retryable: true });
  }

  private readInfo(dir: string): PodFileInfo {
    try {
      const info = JSON.parse(fs.readFileSync(path.join(dir, 'pod.json'), 'utf8')) as PodFileInfo;
      if (typeof info?.did !== 'string' || typeof info.canonicalAccountId !== 'string') throw new Error('bad pod.json');
      return info;
    } catch {
      throw repoError('Repository metadata is unreadable', 500, 'RepoStorageError');
    }
  }

  private acquire(did: string, allowCreate: boolean): CacheEntry {
    this.assertOpen();
    assertRepoDid(did);
    const cached = this.open.get(did);
    if (cached) {
      // Re-insert to mark it most recently used.
      this.open.delete(did);
      this.open.set(did, cached);
      cached.lastUsed = this.now();
      return cached;
    }
    if (this.deleting.has(did)) throw repoError('Repository is being deleted', 503, 'RepoBusy', { retryable: true });
    const dir = repoDirFor(this.dir, did);
    const file = path.join(dir, 'repo.sqlite');
    if (!allowCreate && !fs.existsSync(file)) throw repoError('Repository not found', 404, 'RepoNotFound');
    const entry: CacheEntry = { handle: this.openHandle(did, dir, file), lastUsed: this.now(), inUse: 0 };
    this.open.set(did, entry);
    this.evictOverflow(did);
    return entry;
  }

  /** Open (and migrate) a Pod file; not cached. */
  private openHandle(did: string, dir: string, file: string): RepoHandle {
    const info = this.readInfo(dir);
    if (info.did !== did) throw repoError('Repository metadata names another DID', 500, 'RepoStorageError');
    const db = new BetterSqlite3(file, { timeout: this.busyTimeoutMs });
    try {
      applyPragmas(db, { cacheKib: this.cacheKib, busyTimeoutMs: this.busyTimeoutMs });
      migrateRepoFile(db, did, this.migrations);
    } catch (error) {
      db.close();
      throw error;
    }
    return { did, dir, file, db, storage: new SqliteRepoStorage(db, did), info };
  }

  /** Close least recently used handles that are not in use until at most maxOpen are open. */
  private evictOverflow(keep?: string) {
    if (this.open.size <= this.maxOpen) return;
    for (const [did, entry] of this.open) {
      if (this.open.size <= this.maxOpen) break;
      if (entry.inUse === 0 && did !== keep) this.closeHandle(did);
    }
  }

  private closeHandle(did: string) {
    const entry = this.open.get(did);
    if (!entry) return;
    this.open.delete(did);
    try {
      entry.handle.db.close();
    } catch {
      // already closed
    }
  }
}
