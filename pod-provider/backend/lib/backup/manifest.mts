/**
 * A backup run's manifest and its completion marker.
 *
 * The manifest is uploaded last and encrypted like everything else, because it names the Pods (datasets and DIDs)
 * that the opaque object keys hide. It lists every object the run's restore needs: those uploaded by this run, and,
 * on a daily run, the unchanged ones it points to in the last weekly run. A run without a manifest is a failed run.
 * The COMPLETE marker beside it is plain JSON with counts, times and skipped kinds only, so an operator or a monitor
 * can see that a run finished without any key; it is written only when no item failed.
 */

export const MANIFEST_FORMAT = 'activitypods-backup';
export const MANIFEST_VERSION = 1;

export type EntryKind = 'oxigraph' | 'sqlite' | 'file';
export type EntryGroup = 'oxigraph' | 'atproto' | 'jwt' | 'uploads';
export type RunClass = 'daily' | 'weekly';

export interface ManifestEntry {
  /** Stable identity across runs, e.g. `oxigraph:alice`, `atproto:repo:did:plc:...`, `uploads:alice/a.png`. */
  id: string;
  kind: EntryKind;
  group: EntryGroup;
  /** The dataset, DID or path (relative to its folder) the object restores. */
  name: string;
  did?: string;
  key: string;
  /** Size and SHA-256 of the object as stored (compressed, then encrypted). */
  bytes: number;
  sha256: string;
  /** Size and SHA-256 of the restored content. */
  plainBytes: number;
  plainSha256: string;
  /** Oxigraph datasets: the number of quads in the dump. */
  quads?: number;
  /** Set when the object was not uploaded by this run but is the unchanged copy from this weekly run. */
  reusedFrom?: string;
  compression: 'zstd';
  encryption: 'age';
}

export interface ManifestFailure {
  id: string;
  error: string;
}

export interface Counts {
  oxigraph: number;
  sqlite: number;
  files: number;
  uploaded: number;
  reused: number;
  failed: number;
  bytesUploaded: number;
}

export interface Manifest {
  format: typeof MANIFEST_FORMAT;
  version: typeof MANIFEST_VERSION;
  runId: string;
  runClass: RunClass;
  prefix: string;
  startedAt: string;
  finishedAt: string;
  entries: ManifestEntry[];
  failures: ManifestFailure[];
  counts: Counts;
  /** Parts this process could not back up and why (e.g. no ATProto shard here). */
  skipped: Record<string, string>;
}

export function countEntries(entries: readonly ManifestEntry[], failures: readonly ManifestFailure[]): Counts {
  const counts: Counts = {
    oxigraph: 0,
    sqlite: 0,
    files: 0,
    uploaded: 0,
    reused: 0,
    failed: failures.length,
    bytesUploaded: 0
  };
  for (const entry of entries) {
    if (entry.kind === 'oxigraph') counts.oxigraph += 1;
    else if (entry.kind === 'sqlite') counts.sqlite += 1;
    else counts.files += 1;
    if (entry.reusedFrom) counts.reused += 1;
    else {
      counts.uploaded += 1;
      counts.bytesUploaded += entry.bytes;
    }
  }
  return counts;
}

/**
 * The plain completion marker: counts, times and the kinds of content the run did not cover (e.g. `atproto` on a
 * process that owns no repository shard), never a Pod name.
 */
export function completionMarker(manifest: Manifest): Record<string, unknown> {
  return {
    format: MANIFEST_FORMAT,
    version: MANIFEST_VERSION,
    runId: manifest.runId,
    runClass: manifest.runClass,
    startedAt: manifest.startedAt,
    finishedAt: manifest.finishedAt,
    counts: manifest.counts,
    skipped: Object.keys(manifest.skipped).sort()
  };
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const HEX64 = /^[0-9a-f]{64}$/;

/** Check a decrypted manifest's shape before a restore trusts it; throws on the first problem. */
export function parseManifest(text: string): Manifest {
  const value: unknown = JSON.parse(text);
  if (!isRecord(value) || value.format !== MANIFEST_FORMAT || value.version !== MANIFEST_VERSION) {
    throw new Error('not an ActivityPods backup manifest (format or version)');
  }
  if (typeof value.runId !== 'string' || !Array.isArray(value.entries))
    throw new Error('manifest without runId or entries');
  for (const entry of value.entries as unknown[]) {
    if (
      !isRecord(entry) ||
      typeof entry.id !== 'string' ||
      typeof entry.key !== 'string' ||
      typeof entry.name !== 'string' ||
      !['oxigraph', 'sqlite', 'file'].includes(entry.kind as string) ||
      !['oxigraph', 'atproto', 'jwt', 'uploads'].includes(entry.group as string) ||
      typeof entry.sha256 !== 'string' ||
      !HEX64.test(entry.sha256) ||
      typeof entry.plainSha256 !== 'string' ||
      !HEX64.test(entry.plainSha256) ||
      !Number.isInteger(entry.bytes) ||
      !Number.isInteger(entry.plainBytes)
    ) {
      throw new Error(`manifest entry is malformed: ${JSON.stringify(entry).slice(0, 120)}`);
    }
  }
  return value as unknown as Manifest;
}
