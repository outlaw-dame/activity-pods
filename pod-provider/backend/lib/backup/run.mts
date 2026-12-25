/**
 * One backup run: every Oxigraph dataset (each Pod and `settings`), each Pod's ATProto repository with its pod.json,
 * the shard and sequencer files, the login keys and the uploads, each sealed (zstd, then age) into a private temporary
 * file and uploaded as its own object; then the encrypted manifest, then the plain COMPLETE marker.
 *
 * - A dataset dump is accepted only with its completion line and a matching count (DumpVerifier); the sealed file is
 *   uploaded only once the dump has been verified, so a truncated dump never reaches the bucket.
 * - Items run `concurrency` at a time (default 1). A failing item is retried (`retries` more times, with doubling
 *   delay), then recorded as failed; the run goes on and is marked failed.
 * - A daily run uploads only what changed since the last weekly run: an item whose content hashes the same as that
 *   run's copy is listed in the manifest with that copy's key (`reusedFrom`). It still reads the item, which for a
 *   dataset is a full dump; marking Pods as changed on write would avoid that (a follow-up). A weekly run uploads
 *   everything and becomes the reference.
 * - Object keys are opaque (`<prefix>/<class>/runs/<runId>/<group>/<random>.<ext>.zst.age`): only the encrypted
 *   manifest says which Pod an object holds.
 */
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import type { Transform } from 'node:stream';
import { DumpVerifier } from './dump-verifier.mts';
import { countEntries, completionMarker, MANIFEST_FORMAT, MANIFEST_VERSION } from './manifest.mts';
import type { EntryGroup, EntryKind, Manifest, ManifestEntry, ManifestFailure, RunClass } from './manifest.mts';
import type { ObjectStore } from './object-store.mts';
import { DigestStream, sealToFile } from './seal.mts';
import type { Digest } from './seal.mts';
import { isRegularFile, listFiles, listRepoFiles, snapshotSqlite } from './file-sources.mts';
import type { BackupState, RunSummary } from './state.mts';
import { weeklyCopyOf } from './state.mts';

const DAY_MS = 24 * 60 * 60 * 1000;
/** A daily run points to a weekly copy no older than this (one missed weekly run is tolerated). */
const REUSE_MAX_AGE_MS = 14 * DAY_MS;

export interface DatasetSource {
  listDatasets(): Promise<string[]>;
  openDump(dataset: string): Promise<Readable>;
}

export interface RunSources {
  oxigraph: DatasetSource;
  /** The ATProto shard directory this process owns, or null with the reason it is not backed up here. */
  atproto: { dir: string; backupShardIndex?: (dest: string) => Promise<void> } | { dir: null; reason: string };
  jwtDir: string | null;
  uploadsDir: string | null;
}

export interface RunOptions {
  runClass: RunClass;
  prefix: string;
  recipients: readonly string[];
  store: ObjectStore;
  sources: RunSources;
  state: BackupState;
  objectLockDays: { daily: number | null; weekly: number | null };
  /** Days until each object asks the service to delete it (services without lifecycle rules); omitted: never. */
  objectExpiryDays?: { daily: number | null; weekly: number | null };
  concurrency: number;
  retries: number;
  retryDelayMs: number;
  tempRoot: string;
  now?: () => Date;
  logger?: { info: (...a: unknown[]) => void; warn: (...a: unknown[]) => void };
  sleep?: (ms: number) => Promise<void>;
}

export interface RunResult {
  summary: RunSummary;
  manifest: Manifest | null;
  /** The state to save: the new weekly references after a weekly run, the old ones after a daily run. */
  state: BackupState;
}

/** What an item produces when sealed: the sealed file and its plaintext digest. */
interface Sealed {
  file: string;
  sealed: Digest;
  plain: Digest;
  quads?: number;
}

interface Item {
  id: string;
  kind: EntryKind;
  group: EntryGroup;
  name: string;
  did?: string;
  ext: string;
  /** A plaintext file to digest before sealing (files and SQLite snapshots); absent for streamed dumps. */
  plainFile?: (tempDir: string) => Promise<{ file: string; temporary: boolean }>;
  /** A streamed source with its checks (dataset dumps). */
  stream?: () => Promise<{ source: Readable; verifier: DumpVerifier }>;
}

export function newRunId(now: Date): string {
  return `${now.toISOString().replace(/[:.]/g, '-')}-${randomBytes(3).toString('hex')}`;
}

function retainUntil(now: Date, days: number | null): Date | null {
  return days ? new Date(now.getTime() + days * DAY_MS) : null;
}

const message = (error: unknown) => (error instanceof Error ? error.message : String(error)).slice(0, 300);

async function collectItems(sources: RunSources, skipped: Record<string, string>): Promise<Item[]> {
  const items: Item[] = [];
  for (const dataset of await sources.oxigraph.listDatasets()) {
    items.push({
      id: `oxigraph:${dataset}`,
      kind: 'oxigraph',
      group: 'oxigraph',
      name: dataset,
      ext: 'nq',
      stream: async () => ({ source: await sources.oxigraph.openDump(dataset), verifier: new DumpVerifier() })
    });
  }
  const atproto = sources.atproto;
  if (atproto.dir === null) {
    skipped.atproto = atproto.reason;
  } else {
    const dir = atproto.dir;
    const snapshot = (source: string, name: string) => async (tempDir: string) => {
      const file = path.join(tempDir, `${randomBytes(8).toString('hex')}-${name}`);
      await snapshotSqlite(source, file);
      return { file, temporary: true };
    };
    for (const repo of listRepoFiles(dir)) {
      items.push({
        id: `atproto:repo:${repo.did}`,
        kind: 'sqlite',
        group: 'atproto',
        name: `${repo.vshard}/${repo.did}/repo.sqlite`,
        did: repo.did,
        ext: 'sqlite',
        plainFile: snapshot(repo.repoFile, 'repo.sqlite')
      });
      const infoFile = repo.infoFile;
      if (infoFile) {
        items.push({
          id: `atproto:pod-json:${repo.did}`,
          kind: 'file',
          group: 'atproto',
          name: `${repo.vshard}/${repo.did}/pod.json`,
          did: repo.did,
          ext: 'json',
          plainFile: async () => ({ file: infoFile, temporary: false })
        });
      }
    }
    if (atproto.backupShardIndex || isRegularFile(path.join(dir, 'shard.sqlite'))) {
      const backupShardIndex = atproto.backupShardIndex;
      items.push({
        id: 'atproto:shard',
        kind: 'sqlite',
        group: 'atproto',
        name: 'shard.sqlite',
        ext: 'sqlite',
        plainFile: backupShardIndex
          ? async tempDir => {
              const file = path.join(tempDir, `${randomBytes(8).toString('hex')}-shard.sqlite`);
              await backupShardIndex(file);
              return { file, temporary: true };
            }
          : snapshot(path.join(dir, 'shard.sqlite'), 'shard.sqlite')
      });
    }
    if (isRegularFile(path.join(dir, 'sequencer.sqlite'))) {
      items.push({
        id: 'atproto:sequencer',
        kind: 'sqlite',
        group: 'atproto',
        name: 'sequencer.sqlite',
        ext: 'sqlite',
        plainFile: snapshot(path.join(dir, 'sequencer.sqlite'), 'sequencer.sqlite')
      });
    }
  }
  for (const [group, dir] of [
    ['jwt', sources.jwtDir],
    ['uploads', sources.uploadsDir]
  ] as const) {
    if (!dir) {
      skipped[group] = 'no folder configured';
      continue;
    }
    for (const relative of listFiles(dir)) {
      items.push({
        id: `${group}:${relative}`,
        kind: 'file',
        group,
        name: relative,
        ext: 'bin',
        plainFile: async () => ({ file: path.join(dir, relative), temporary: false })
      });
    }
  }
  return items;
}

async function sealItem(item: Item, tempDir: string, recipients: readonly string[]): Promise<Sealed> {
  const dest = path.join(tempDir, `${randomBytes(8).toString('hex')}.age`);
  if (item.stream) {
    const { source, verifier } = await item.stream();
    const sealed = await sealToFile(source, dest, recipients, [verifier]);
    const result = verifier.result;
    if (!result) throw new Error('the dump was not verified');
    return { file: dest, sealed, plain: { bytes: result.bytes, sha256: result.sha256 }, quads: result.quads };
  }
  if (!item.plainFile) throw new Error(`${item.id} has no source`);
  const { file, temporary } = await item.plainFile(tempDir);
  try {
    // The digest of what was sealed, not of a first read: a file can change in between.
    const plainDigest = new DigestStream();
    const checks: Transform[] = [plainDigest];
    const sealed = await sealToFile(fs.createReadStream(file), dest, recipients, checks);
    if (!plainDigest.digest) throw new Error('no plaintext digest');
    return { file: dest, sealed, plain: plainDigest.digest };
  } finally {
    if (temporary) await fs.promises.rm(file, { force: true });
  }
}

export async function runBackup(options: RunOptions): Promise<RunResult> {
  const now = options.now ?? (() => new Date());
  const sleep = options.sleep ?? ((ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms)));
  const logger = options.logger ?? { info: () => undefined, warn: () => undefined };
  const startedAt = now();
  const runId = newRunId(startedAt);
  const { runClass, prefix, recipients, store } = options;
  const runPrefix = `${prefix}/${runClass}/runs/${runId}`;
  const lock = {
    retainUntil: retainUntil(startedAt, options.objectLockDays[runClass]),
    expiresAt: retainUntil(startedAt, options.objectExpiryDays?.[runClass] ?? null)
  };
  const entries: ManifestEntry[] = [];
  const failures: ManifestFailure[] = [];
  const skipped: Record<string, string> = {};
  const previous = options.state.weekly;
  const nextWeekly: BackupState['weekly'] = {};

  await fs.promises.mkdir(options.tempRoot, { recursive: true });
  const tempDir = await fs.promises.mkdtemp(path.join(options.tempRoot, 'activitypods-backup-'));
  await fs.promises.chmod(tempDir, 0o700);

  const finish = (manifest: Manifest | null, manifestKey: string | null, error?: string): RunResult => {
    const summary: RunSummary = {
      runId,
      runClass,
      status: manifestKey && failures.length === 0 && !error ? 'complete' : 'failed',
      startedAt: startedAt.toISOString(),
      finishedAt: now().toISOString(),
      manifestKey,
      counts: { ...countEntries(entries, failures) },
      failures: failures.slice(0, 50),
      skipped
    };
    if (error) summary.error = error;
    const state: BackupState = { ...options.state, lastRun: summary };
    if (runClass === 'weekly' && manifestKey) {
      // Items that failed this week keep last week's copy as their reference.
      for (const failure of failures) if (previous[failure.id]) nextWeekly[failure.id] = previous[failure.id]!;
      state.weekly = nextWeekly;
    }
    if (summary.status === 'complete') state.lastSuccess = { runId, finishedAt: summary.finishedAt };
    return { summary, manifest, state };
  };

  try {
    let items: Item[];
    try {
      items = await collectItems(options.sources, skipped);
    } catch (error) {
      failures.push({ id: 'listing', error: message(error) });
      logger.warn(`[backup] ${runId}: could not list what to back up: ${message(error)}`);
      return finish(null, null, `listing failed: ${message(error)}`);
    }

    const backUpItem = async (item: Item) => {
      let lastError: unknown;
      for (let attempt = 0; attempt <= options.retries; attempt++) {
        if (attempt > 0) await sleep(options.retryDelayMs * 2 ** (attempt - 1));
        let sealed: Sealed | null = null;
        try {
          sealed = await sealItem(item, tempDir, recipients);
          const base = {
            id: item.id,
            kind: item.kind,
            group: item.group,
            name: item.name,
            plainBytes: sealed.plain.bytes,
            plainSha256: sealed.plain.sha256,
            compression: 'zstd' as const,
            encryption: 'age' as const
          };
          const entry: ManifestEntry = { ...base, key: '', bytes: 0, sha256: '' };
          if (item.did) entry.did = item.did;
          if (sealed.quads !== undefined) entry.quads = sealed.quads;
          const reference = previous[item.id];
          if (
            runClass === 'daily' &&
            reference &&
            reference.plainSha256 === sealed.plain.sha256 &&
            startedAt.getTime() - Date.parse(reference.at) <= REUSE_MAX_AGE_MS
          ) {
            entry.key = reference.key;
            entry.bytes = reference.bytes;
            entry.sha256 = reference.sha256;
            entry.reusedFrom = reference.runId;
          } else {
            entry.key = `${runPrefix}/${item.group}/${randomBytes(16).toString('hex')}.${item.ext}.zst.age`;
            entry.bytes = sealed.sealed.bytes;
            entry.sha256 = sealed.sealed.sha256;
            await store.putFile(entry.key, sealed.file, sealed.sealed.bytes, lock);
          }
          entries.push(entry);
          if (runClass === 'weekly') nextWeekly[item.id] = weeklyCopyOf(entry, runId, startedAt.toISOString());
          return;
        } catch (error) {
          if ((error as Error)?.name === 'DatasetGoneError') {
            // Deleted since the listing: nothing to back up, and not a failure.
            logger.info(`[backup] ${runId}: ${item.id} was deleted during the run`);
            return;
          }
          lastError = error;
          logger.warn(`[backup] ${runId}: ${item.id} attempt ${attempt + 1} failed: ${message(error)}`);
        } finally {
          if (sealed) await fs.promises.rm(sealed.file, { force: true });
        }
      }
      failures.push({ id: item.id, error: message(lastError) });
    };

    let next = 0;
    const worker = async () => {
      while (next < items.length) {
        const item = items[next++]!;
        await backUpItem(item);
      }
    };
    await Promise.all(Array.from({ length: Math.max(1, Math.min(options.concurrency, items.length)) }, worker));

    const order = new Map(items.map((item, i) => [item.id, i]));
    entries.sort((a, b) => (order.get(a.id) ?? 0) - (order.get(b.id) ?? 0));
    const manifest: Manifest = {
      format: MANIFEST_FORMAT,
      version: MANIFEST_VERSION,
      runId,
      runClass,
      prefix,
      startedAt: startedAt.toISOString(),
      finishedAt: now().toISOString(),
      entries,
      failures,
      counts: countEntries(entries, failures),
      skipped
    };
    const manifestKey = `${runPrefix}/manifest.json.age`;
    try {
      const sealedManifest = path.join(tempDir, 'manifest.json.age');
      const digest = await sealToFile(
        Readable.from([Buffer.from(JSON.stringify(manifest))]),
        sealedManifest,
        recipients
      );
      await store.putFile(manifestKey, sealedManifest, digest.bytes, lock);
      if (failures.length === 0) {
        const marker = Buffer.from(`${JSON.stringify(completionMarker(manifest), null, 2)}\n`);
        await store.putBytes(`${runPrefix}/COMPLETE`, marker, { ...lock, contentType: 'application/json' });
      }
    } catch (error) {
      logger.warn(`[backup] ${runId}: the manifest was not stored: ${message(error)}`);
      return finish(manifest, null, `manifest not stored: ${message(error)}`);
    }
    return finish(manifest, manifestKey);
  } finally {
    await fs.promises.rm(tempDir, { recursive: true, force: true });
  }
}
