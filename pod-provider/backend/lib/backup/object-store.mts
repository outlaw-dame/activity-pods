/**
 * Where sealed backup objects go. The backup only ever writes new objects under new random keys: it never reads,
 * overwrites, lists or deletes, so its credentials can be limited to writing, and retention belongs to the bucket's
 * lifecycle and Object Lock rules. Object Lock protects versions, not keys: whoever holds the write key can still put a
 * new version at an existing key, which is why the restore tool checks each key's versions (scripts/backup-restore.mts).
 */
import type { Readable } from 'node:stream';

export interface PutOptions {
  /** With Object Lock: keep the object in COMPLIANCE mode until this date. */
  retainUntil?: Date | null;
  /**
   * Ask the service to delete the object at this date, for services without bucket lifecycle rules (Storj's
   * `X-Amz-Meta-Object-Expires`). Never earlier than retainUntil.
   */
  expiresAt?: Date | null;
  contentType?: string;
  /** Abort the upload (the run's deadline, or the service stopping). */
  signal?: AbortSignal;
}

export interface ObjectStore {
  /** Upload a file of known size (multipart above the part size). */
  putFile(key: string, file: string, size: number, options?: PutOptions): Promise<void>;
  /** Upload a small object held in memory (the manifest and the completion marker). */
  putBytes(key: string, body: Uint8Array, options?: PutOptions): Promise<void>;
}

/** One stored version of a key. `versionId` is null (or "null") in a bucket without versioning. */
export interface ObjectVersion {
  versionId: string | null;
  lastModified: Date | null;
  isLatest: boolean;
}

/** A readable object store, for the restore tool. */
export interface ObjectReader {
  /** The object at `key`, or that version of it. */
  get(key: string, versionId?: string | null): Promise<Readable>;
  /**
   * Every stored version of exactly `key`, newest first, and how many delete markers it has; null when the service
   * answers no version list. Absent for a reader that cannot tell (a local copy of the bucket).
   */
  listVersions?(key: string): Promise<{ versions: ObjectVersion[]; deleteMarkers: number } | null>;
}
