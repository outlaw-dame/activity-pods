/**
 * The schema of a Pod's repository file and of the shard index, and how a file is opened.
 *
 * Every file records its schema version in `meta.schema_version`. Opening a file runs the migrations it lacks, in one
 * transaction, before anything reads it; a failed migration leaves that one Pod unavailable, not the shard. A file
 * with a newer version than this code knows is refused (it was written by a newer release). Migrations must be
 * additive and idempotent.
 */
import type BetterSqlite3 from 'better-sqlite3';
import { repoError } from './repo-paths.mts';

export type Database = BetterSqlite3.Database;

/** One schema migration of a Pod file. */
export interface RepoMigration {
  version: number;
  sql: string;
}

/**
 * Schema version 1 (plan v2 §2.2). Table shapes follow the reference PDS's actor store, plus outbox and receipts.
 * Version 2: permissioned spaces (member side). Version 3: permissioned spaces (authority side).
 */
export const REPO_MIGRATIONS: readonly RepoMigration[] = Object.freeze([
  {
    version: 1,
    sql: `
      CREATE TABLE IF NOT EXISTS repo_root (
        did TEXT PRIMARY KEY,
        cid TEXT NOT NULL,
        data_cid TEXT NOT NULL,
        rev TEXT NOT NULL,
        indexed_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS repo_block (
        cid TEXT PRIMARY KEY,
        repo_rev TEXT NOT NULL,
        size INTEGER NOT NULL,
        content BLOB NOT NULL
      );
      CREATE INDEX IF NOT EXISTS repo_block_repo_rev_idx ON repo_block (repo_rev, cid);
      CREATE TABLE IF NOT EXISTS record (
        uri TEXT PRIMARY KEY,
        cid TEXT NOT NULL,
        collection TEXT NOT NULL,
        rkey TEXT NOT NULL,
        repo_rev TEXT NOT NULL,
        indexed_at TEXT NOT NULL,
        takedown_ref TEXT
      );
      CREATE UNIQUE INDEX IF NOT EXISTS record_collection_rkey_idx ON record (collection, rkey);
      CREATE INDEX IF NOT EXISTS record_cid_idx ON record (cid);
      CREATE INDEX IF NOT EXISTS record_repo_rev_idx ON record (repo_rev);
      CREATE TABLE IF NOT EXISTS record_blob (
        blob_cid TEXT NOT NULL,
        record_uri TEXT NOT NULL REFERENCES record (uri) ON DELETE CASCADE,
        PRIMARY KEY (blob_cid, record_uri)
      );
      CREATE INDEX IF NOT EXISTS record_blob_record_uri_idx ON record_blob (record_uri);
      CREATE TABLE IF NOT EXISTS outbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        rev TEXT NOT NULL,
        commit_cid TEXT,
        frame_body BLOB NOT NULL,
        internal TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS write_receipt (
        idempotency_key TEXT PRIMARY KEY,
        request_hash TEXT NOT NULL,
        result TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS write_receipt_created_at_idx ON write_receipt (created_at);
      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
    `
  },
  {
    // Permissioned spaces, member side (space-repo.mts): the account's repos in spaces, as the reference PDS's actor
    // store keeps them (space, space_repo, space_record, space_record_oplog).
    version: 2,
    sql: `
      CREATE TABLE IF NOT EXISTS space (
        uri TEXT PRIMARY KEY,
        type TEXT NOT NULL,
        created_at TEXT NOT NULL,
        deleted_at TEXT
      );
      CREATE INDEX IF NOT EXISTS space_type_idx ON space (type, uri);
      CREATE TABLE IF NOT EXISTS space_repo (
        space TEXT PRIMARY KEY REFERENCES space (uri),
        set_hash BLOB,
        rev TEXT
      );
      CREATE TABLE IF NOT EXISTS space_record (
        uri TEXT PRIMARY KEY,
        space TEXT NOT NULL REFERENCES space (uri),
        collection TEXT NOT NULL,
        rkey TEXT NOT NULL,
        cid TEXT NOT NULL,
        value BLOB NOT NULL,
        repo_rev TEXT NOT NULL,
        indexed_at TEXT NOT NULL
      );
      CREATE UNIQUE INDEX IF NOT EXISTS space_record_path_idx ON space_record (space, collection, rkey);
      CREATE TABLE IF NOT EXISTS space_record_oplog (
        space TEXT NOT NULL REFERENCES space (uri),
        rev TEXT NOT NULL,
        idx INTEGER NOT NULL,
        collection TEXT NOT NULL,
        rkey TEXT NOT NULL,
        cid TEXT,
        prev TEXT,
        PRIMARY KEY (space, rev, idx)
      );
    `
  },
  {
    // Permissioned spaces, authority side (space-authority.mts): the spaces this account governs, as the reference
    // PDS's actor store keeps them (space_policy, memberspace_member, space_writer, space_notify_registration).
    version: 3,
    sql: `
      CREATE TABLE IF NOT EXISTS space_policy (
        uri TEXT PRIMARY KEY REFERENCES space (uri),
        policy_json TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS memberspace_member (
        space TEXT NOT NULL REFERENCES space (uri),
        did TEXT NOT NULL,
        read INTEGER NOT NULL,
        write INTEGER NOT NULL,
        PRIMARY KEY (space, did)
      );
      CREATE TABLE IF NOT EXISTS space_writer (
        space TEXT NOT NULL REFERENCES space (uri),
        did TEXT NOT NULL,
        space_rev TEXT NOT NULL,
        repo_rev TEXT NOT NULL,
        data BLOB NOT NULL,
        removed_at TEXT,
        PRIMARY KEY (space, did)
      );
      CREATE INDEX IF NOT EXISTS space_writer_space_rev_idx ON space_writer (space, space_rev);
      CREATE TABLE IF NOT EXISTS space_notify_registration (
        space TEXT NOT NULL REFERENCES space (uri),
        endpoint TEXT NOT NULL,
        token TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        expiry_notified INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (space, endpoint, token)
      );
    `
  },
  {
    // Blobs in spaces (space-repo.mts): which blob each space record references, as the reference PDS's actor store
    // keeps space_record_blob. A space blob is served only to readers of a space whose records reference it.
    version: 4,
    sql: `
      CREATE TABLE IF NOT EXISTS space_record_blob (
        record_uri TEXT NOT NULL,
        blob_cid TEXT NOT NULL,
        PRIMARY KEY (record_uri, blob_cid)
      );
      CREATE INDEX IF NOT EXISTS space_record_blob_cid_idx ON space_record_blob (blob_cid, record_uri);
    `
  },
  {
    // A space this account governs, hidden by the provider's moderators (reversible): nobody but its authority reads
    // or writes it while hidden_at is set.
    version: 5,
    sql: `ALTER TABLE space ADD COLUMN hidden_at TEXT;`
  }
]);

/**
 * The shard index: which Pods this shard holds, repositories deleted before their `#account` event is sent, and the
 * DIDs whose outbox may hold rows not yet sequenced (`pending`, Phase 3: marked before every commit transaction), and
 * outbox rows the drainer gave up on (`outbox_quarantine`: the sequencer kept refusing them; kept for inspection).
 */
const SHARD_SCHEMA = `
  CREATE TABLE IF NOT EXISTS repo (
    did TEXT PRIMARY KEY,
    vshard TEXT NOT NULL,
    canonical_account_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS repo_vshard_idx ON repo (vshard, did);
  CREATE TABLE IF NOT EXISTS deleted_repo (
    did TEXT PRIMARY KEY,
    canonical_account_id TEXT,
    last_rev TEXT,
    last_commit_cid TEXT,
    deleted_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS pending (
    did TEXT PRIMARY KEY,
    marked_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS outbox_quarantine (
    did TEXT NOT NULL,
    row_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    rev TEXT NOT NULL,
    commit_cid TEXT,
    frame_body BLOB NOT NULL,
    internal TEXT,
    created_at TEXT,
    error TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    quarantined_at TEXT NOT NULL,
    PRIMARY KEY (did, row_id)
  );
`;

/** The pragmas of every file: WAL, fsync on every commit (a commit is signed and may already be announced). */
export function applyPragmas(db: Database, { cacheKib, busyTimeoutMs }: { cacheKib: number; busyTimeoutMs: number }) {
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = FULL');
  db.pragma('foreign_keys = ON');
  db.pragma(`busy_timeout = ${Math.max(0, Math.floor(busyTimeoutMs))}`);
  // Negative cache_size is in KiB: keep each open Pod small so thousands of handles fit in memory.
  db.pragma(`cache_size = -${Math.max(64, Math.floor(cacheKib))}`);
  if (db.pragma('journal_mode', { simple: true }) !== 'wal') {
    throw repoError('Repository file could not be switched to WAL mode', 500, 'RepoStorageError');
  }
}

/** Read the file's schema version (0 for a new, empty file). */
export function schemaVersion(db: Database): number {
  const hasMeta = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'").get();
  if (!hasMeta) return 0;
  const row = db.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get() as { value?: string } | undefined;
  return row?.value ? Number(row.value) : 0;
}

/**
 * Bring a Pod file to the newest schema in `migrations`, in one transaction, and record its DID. Refuses a file of a
 * newer version, and a file that belongs to another DID.
 */
export function migrateRepoFile(db: Database, did: string, migrations: readonly RepoMigration[] = REPO_MIGRATIONS) {
  const latest = migrations.reduce((max, m) => Math.max(max, m.version), 0);
  db.transaction(() => {
    const current = schemaVersion(db);
    if (current > latest) {
      throw repoError(
        `Repository file has schema version ${current}, newer than this release supports (${latest})`,
        503,
        'RepoSchemaTooNew'
      );
    }
    for (const migration of [...migrations].sort((a, b) => a.version - b.version)) {
      if (migration.version <= current) continue;
      db.exec(migration.sql);
      db.prepare(
        "INSERT INTO meta (key, value) VALUES ('schema_version', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value"
      ).run(String(migration.version));
    }
    const owner = db.prepare("SELECT value FROM meta WHERE key = 'did'").get() as { value?: string } | undefined;
    if (owner?.value && owner.value !== did) {
      throw repoError('Repository file belongs to another DID', 500, 'RepoStorageError');
    }
    if (!owner?.value) db.prepare("INSERT INTO meta (key, value) VALUES ('did', ?)").run(did);
  }).immediate();
}

/** Create the shard index tables. */
export function migrateShardIndex(db: Database) {
  db.exec(SHARD_SCHEMA);
}
