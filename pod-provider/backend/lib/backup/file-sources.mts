/**
 * The files a backup copies besides the Pods' datasets: each Pod's ATProto repository (`<dir>/<vshard>/<did>/
 * repo.sqlite` with its `pod.json`), the shard's `shard.sqlite` and `sequencer.sqlite`, the login keys folder and the
 * uploads folder.
 *
 * A SQLite file is never copied as it lies on disk, where a commit could be half-written: SQLite's online backup API
 * (better-sqlite3's `db.backup`) copies a consistent snapshot into a temporary file, page by page, while the owner
 * keeps writing. `shard.sqlite` is held in exclusive locking mode by the process that owns the shard, so only that
 * connection can copy it (SqliteRepoStore.backupShardIndex).
 */
import fs from 'node:fs';
import path from 'node:path';
import BetterSqlite3 from 'better-sqlite3';

/** did:plc with 24 base32 characters, or did:web of a lower-case host (the repository service's own rule). */
const REPO_DID = /^did:(?:plc:[a-z2-7]{24}|web:[a-z0-9.-]+(?:%3A[0-9]{1,5})?)$/;
const VSHARD = /^[0-9a-f]{2}$/;

export function isRegularFile(file: string): boolean {
  try {
    return fs.lstatSync(file).isFile();
  } catch {
    return false;
  }
}

export interface RepoFiles {
  did: string;
  vshard: string;
  repoFile: string;
  /** pod.json, when it exists. */
  infoFile: string | null;
}

/** Every Pod repository file under the shard directory, in a stable order. */
export function listRepoFiles(dir: string): RepoFiles[] {
  if (!fs.existsSync(dir)) return [];
  const found: RepoFiles[] = [];
  for (const vshard of fs
    .readdirSync(dir)
    .filter(name => VSHARD.test(name))
    .sort()) {
    const shardDir = path.join(dir, vshard);
    if (!fs.lstatSync(shardDir).isDirectory()) continue;
    for (const did of fs.readdirSync(shardDir).sort()) {
      if (!REPO_DID.test(did)) continue;
      const repoFile = path.join(shardDir, did, 'repo.sqlite');
      if (!isRegularFile(repoFile)) continue;
      const infoFile = path.join(shardDir, did, 'pod.json');
      found.push({ did, vshard, repoFile, infoFile: isRegularFile(infoFile) ? infoFile : null });
    }
  }
  return found;
}

/** Copy a consistent snapshot of a SQLite file to `dest` with the online backup API (read-only on the source). */
export async function snapshotSqlite(source: string, dest: string): Promise<void> {
  const db = new BetterSqlite3(source, { readonly: true, fileMustExist: true, timeout: 5000 });
  try {
    await db.backup(dest);
  } finally {
    db.close();
  }
  await fs.promises.chmod(dest, 0o600);
}

/** Every regular file under `dir` (symbolic links are skipped), as paths relative to it, in a stable order. */
export function listFiles(dir: string): string[] {
  if (!fs.existsSync(dir)) return [];
  const out: string[] = [];
  const walk = (relative: string) => {
    for (const entry of fs.readdirSync(path.join(dir, relative), { withFileTypes: true })) {
      const child = relative ? `${relative}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(child);
      else if (entry.isFile()) out.push(child);
    }
  };
  walk('');
  return out.sort();
}
