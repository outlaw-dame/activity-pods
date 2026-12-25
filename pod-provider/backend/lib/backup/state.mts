/**
 * The backup's small state file on the volume: what the last weekly run stored for each item (so a daily run can
 * point to an unchanged copy instead of uploading it again) and the last run's summary (for backup.status after a
 * restart). It holds hashes and object keys, never content. Written atomically (temporary file, then rename).
 */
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

export interface BackupState {
  version: 1;
  weekly: Record<string, WeeklyCopy>;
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

export async function saveState(file: string, state: BackupState): Promise<void> {
  await fs.promises.mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
  const temp = `${file}.${process.pid}.tmp`;
  await fs.promises.writeFile(temp, `${JSON.stringify(state)}\n`, { mode: 0o600 });
  await fs.promises.rename(temp, file);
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
