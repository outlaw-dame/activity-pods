/**
 * The backup's object store on any S3-compatible service (Backblaze B2, Cloudflare R2, Railway buckets, AWS S3):
 * uploads stream from the sealed temporary file through @aws-sdk/lib-storage, in multipart above 16 MiB, and each
 * object can carry an Object Lock retention in COMPLIANCE mode (x-amz-object-lock-mode / -retain-until-date). The
 * bucket must have Object Lock enabled for that; without BACKUP_OBJECT_LOCK_DAYS no lock header is sent. On a
 * service without lifecycle rules (Storj), each object also carries its deletion date as X-Amz-Meta-Object-Expires.
 *
 * - A put with a lock always carries a CRC32 checksum (x-amz-checksum-crc32, on each part in multipart), whatever
 *   BACKUP_S3_CHECKSUMS says: AWS and MinIO-like gateways refuse a locked put without Content-MD5 or a checksum.
 * - With BACKUP_S3_CONDITIONAL_PUT=true, each put carries `If-None-Match: *`, so the service refuses to replace an
 *   existing key. lib-storage passes it on the single PUT and on CompleteMultipartUpload, where S3 checks it.
 * - Every request has a connection timeout (30 s) and a request timeout (5 min, for a 16 MiB part) that fail it.
 */
import fs from 'node:fs';
import type { Readable } from 'node:stream';
import { GetObjectCommand, ListObjectVersionsCommand, S3Client } from '@aws-sdk/client-s3';
import type { PutObjectCommandInput } from '@aws-sdk/client-s3';
import { Upload } from '@aws-sdk/lib-storage';
import type { S3TargetConfig } from './config.mts';
import type { ObjectReader, ObjectStore, ObjectVersion, PutOptions } from './object-store.mts';

const PART_SIZE = 16 * 1024 * 1024;
export const CONNECTION_TIMEOUT_MS = 30_000;
export const REQUEST_TIMEOUT_MS = 5 * 60_000;
/** Pages of ListObjectVersions read for one key before giving up. */
const MAX_VERSION_PAGES = 10;

export function createS3Client(target: S3TargetConfig): S3Client {
  return new S3Client({
    endpoint: target.endpoint,
    region: target.region,
    forcePathStyle: target.forcePathStyle,
    credentials: { accessKeyId: target.accessKeyId, secretAccessKey: target.secretAccessKey },
    requestChecksumCalculation: target.checksums === 'when_required' ? 'WHEN_REQUIRED' : 'WHEN_SUPPORTED',
    responseChecksumValidation: target.checksums === 'when_required' ? 'WHEN_REQUIRED' : 'WHEN_SUPPORTED',
    maxAttempts: 4,
    // Options for the SDK's NodeHttpHandler: a stalled connection or request fails instead of hanging the run.
    requestHandler: {
      connectionTimeout: CONNECTION_TIMEOUT_MS,
      requestTimeout: REQUEST_TIMEOUT_MS,
      throwOnRequestTimeout: true
    }
  });
}

function params(target: S3TargetConfig, key: string, options: PutOptions = {}): PutObjectCommandInput {
  const input: PutObjectCommandInput = {
    Bucket: target.bucket,
    Key: key,
    ContentType: options.contentType || 'application/octet-stream'
  };
  if (options.retainUntil) {
    input.ObjectLockMode = 'COMPLIANCE';
    input.ObjectLockRetainUntilDate = options.retainUntil;
    // Required with lock parameters; WHEN_REQUIRED alone would send none.
    input.ChecksumAlgorithm = 'CRC32';
  }
  if (target.conditionalPut) input.IfNoneMatch = '*';
  // Sent as X-Amz-Meta-Object-Expires, which Storj reads as the object's deletion date.
  if (options.expiresAt) input.Metadata = { 'object-expires': options.expiresAt.toISOString() };
  return input;
}

export function createS3ObjectStore(target: S3TargetConfig, client: S3Client = createS3Client(target)): ObjectStore {
  const upload = async (key: string, body: Readable | Uint8Array, options?: PutOptions) => {
    const signal = options?.signal;
    signal?.throwIfAborted();
    const task = new Upload({
      client,
      params: { ...params(target, key, options), Body: body },
      partSize: PART_SIZE,
      queueSize: 2,
      leavePartsOnError: false
    });
    const abort = () => {
      task.abort().catch(() => undefined);
    };
    signal?.addEventListener('abort', abort, { once: true });
    try {
      await task.done();
    } finally {
      signal?.removeEventListener('abort', abort);
    }
  };
  return {
    async putFile(key, file, size, options) {
      const stat = await fs.promises.stat(file);
      if (stat.size !== size) throw new Error(`${key}: the sealed file changed size before upload`);
      await upload(key, fs.createReadStream(file), options);
    },
    async putBytes(key, body, options) {
      await upload(key, body, options);
    }
  };
}

/** Errors that mean the service has no ListObjectVersions, rather than that this call failed. */
function noVersionsApi(error: unknown): boolean {
  const e = error as { name?: string; Code?: string; $metadata?: { httpStatusCode?: number } };
  const status = e?.$metadata?.httpStatusCode;
  return e?.name === 'NotImplemented' || e?.Code === 'NotImplemented' || status === 501 || status === 405;
}

export function createS3ObjectReader(target: S3TargetConfig, client: S3Client = createS3Client(target)): ObjectReader {
  return {
    async get(key, versionId) {
      const input = { Bucket: target.bucket, Key: key, ...(versionId ? { VersionId: versionId } : {}) };
      const response = await client.send(new GetObjectCommand(input));
      if (!response.Body) throw new Error(`${key}: empty response`);
      return response.Body as Readable;
    },

    async listVersions(key) {
      const versions: ObjectVersion[] = [];
      let deleteMarkers = 0;
      let keyMarker: string | undefined;
      let versionIdMarker: string | undefined;
      for (let page = 0; page < MAX_VERSION_PAGES; page++) {
        let response;
        try {
          response = await client.send(
            new ListObjectVersionsCommand({
              Bucket: target.bucket,
              Prefix: key,
              KeyMarker: keyMarker,
              VersionIdMarker: versionIdMarker
            })
          );
        } catch (error) {
          if (noVersionsApi(error)) return null;
          throw new Error(`could not list the versions of ${key}: ${(error as Error).message}`);
        }
        for (const version of response.Versions ?? []) {
          if (version.Key !== key) continue;
          versions.push({
            versionId: version.VersionId ?? null,
            lastModified: version.LastModified ?? null,
            isLatest: Boolean(version.IsLatest)
          });
        }
        deleteMarkers += (response.DeleteMarkers ?? []).filter(marker => marker.Key === key).length;
        // Keys are listed in order, so once a later key appears this one is complete.
        const later = [...(response.Versions ?? []), ...(response.DeleteMarkers ?? [])].some(
          entry => entry.Key !== undefined && entry.Key > key
        );
        if (!response.IsTruncated || later) return { versions, deleteMarkers };
        keyMarker = response.NextKeyMarker;
        versionIdMarker = response.NextVersionIdMarker;
      }
      throw new Error(`${key}: more versions than the restore tool reads; inspect the bucket by hand`);
    }
  };
}
