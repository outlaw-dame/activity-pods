/**
 * The backup's small state file on the volume: what the last weekly run stored for each item (so a daily run can
 * point to an unchanged copy instead of uploading it again) and the last run's summary (for backup.status after a
 * restart). It holds hashes and object keys, never content. Written atomically (temporary file, then rename), one
 * save at a time within the process.
 *
 * The weekly references are tied to the target they were stored in: `targetFingerprint` hashes the endpoint, bucket,
 * prefix, recipients and weekly retention, and a run whose target differs drops them (see runBackup).
 */
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { ManifestEntry } from './manifest.mts';

export interface WeeklyCopy {
  key: string;
  bytes: number;
  sha256: string;
  plainBytes: number;
  plainSha256: string;
  quads?: number;
  runId: string;
  /** When that weekly run started (ISO). */
  at: string;
}

export interface RunSummary {
  runId: string;
  runClass: 'daily' | 'weekly';
  status: 'complete' | 'failed';
  startedAt: string;
  finishedAt: string;
  manifestKey: string | null;
  counts: Record<string, number>;
  failures: { id: string; error: string }[];
  skipped: Record<string, string>;
  error?: string;
}

/** What a weekly copy's reuse depends on: where it is stored, who can open it and how long it is kept. */
export interface TargetIdentity {
  endpoint: string;
  bucket: string;
  prefix: string;
  recipients: readonly string[];
  weeklyLockDays: number | null;
  weeklyExpiryDays: number | null;
}

/** SHA-256 over the target identity, with the recipients in sorted order. */
export function targetFingerprint(target: TargetIdentity): string {
  const canonical = JSON.stringify([
    target.endpoint,
    target.bucket,
    target.prefix,
    [...target.recipients].sort(),
    target.weeklyLockDays,
    target.weeklyExpiryDays
  ]);
  return createHash('sha256').update(canonical).digest('hex');
}

export interface BackupState {
  version: 1;
  weekly: Record<string, WeeklyCopy>;
  /** targetFingerprint() of the target the weekly copies are in; absent in a state file from before it existed. */
  targetFingerprint?: string;
  /**
   * How many datasets the last weekly run listed (less one for each account deleted since), so a listing that shrinks
   * suddenly fails the run instead of silently backing up less.
   */
  weeklyDatasetCount?: number;
  lastRun: RunSummary | null;
  lastSuccess: { runId: string; finishedAt: string } | null;
}

export const emptyState = (): BackupState => ({ version: 1, weekly: {}, lastRun: null, lastSuccess: null });

export async function loadState(file: string): Promise<BackupState> {
  let text: string;
  try {
    text = await fs.promises.readFile(file, 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return emptyState();
    throw error;
  }
  const value = JSON.parse(text) as Partial<BackupState>;
  if (value.version !== 1 || typeof value.weekly !== 'object' || value.weekly === null) return emptyState();
  return { ...emptyState(), ...value } as BackupState;
}

const saving = new Map<string, Promise<void>>();

async function writeState(file: string, text: string): Promise<void> {
  await fs.promises.mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
  const temp = `${file}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
  try {
    await fs.promises.writeFile(temp, text, { mode: 0o600 });
    await fs.promises.rename(temp, file);
  } catch (error) {
    await fs.promises.rm(temp, { force: true });
    throw error;
  }
}

/** Save the state; saves of the same file within this process run one after the other, in call order. */
export function saveState(file: string, state: BackupState): Promise<void> {
  // Serialized now, so a later change to `state` does not leak into this save.
  const text = `${JSON.stringify(state)}\n`;
  const previous = saving.get(file) ?? Promise.resolve();
  const next = previous.catch(() => undefined).then(() => writeState(file, text));
  saving.set(file, next);
  const settle = () => {
    if (saving.get(file) === next) saving.delete(file);
  };
  next.then(settle, settle);
  return next;
}

export function weeklyCopyOf(entry: ManifestEntry, runId: string, at: string): WeeklyCopy {
  const copy: WeeklyCopy = {
    key: entry.key,
    bytes: entry.bytes,
    sha256: entry.sha256,
    plainBytes: entry.plainBytes,
    plainSha256: entry.plainSha256,
    runId,
    at
  };
  if (entry.quads !== undefined) copy.quads = entry.quads;
  return copy;
}
