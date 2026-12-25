/**
 * Where sealed backup objects go. The backup only ever writes new objects: it never overwrites, lists or deletes,
 * so its credentials can be limited to writing, and retention belongs to the bucket's lifecycle and Object Lock rules.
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
}

export interface ObjectStore {
  /** Upload a file of known size (multipart above the part size). */
  putFile(key: string, file: string, size: number, options?: PutOptions): Promise<void>;
  /** Upload a small object held in memory (the manifest and the completion marker). */
  putBytes(key: string, body: Uint8Array, options?: PutOptions): Promise<void>;
}

/** A readable object store, for the restore tool. */
export interface ObjectReader {
  get(key: string): Promise<Readable>;
}
