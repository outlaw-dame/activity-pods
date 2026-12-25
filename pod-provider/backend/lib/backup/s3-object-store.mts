/**
 * The backup's object store on any S3-compatible service (Backblaze B2, Cloudflare R2, Railway buckets, AWS S3):
 * uploads stream from the sealed temporary file through @aws-sdk/lib-storage, in multipart above 16 MiB, and each
 * object can carry an Object Lock retention in COMPLIANCE mode (x-amz-object-lock-mode / -retain-until-date). The
 * bucket must have Object Lock enabled for that; without BACKUP_OBJECT_LOCK_DAYS no lock header is sent. On a
 * service without lifecycle rules (Storj), each object also carries its deletion date as X-Amz-Meta-Object-Expires.
 */
import fs from 'node:fs';
import type { Readable } from 'node:stream';
import { GetObjectCommand, S3Client } from '@aws-sdk/client-s3';
import type { PutObjectCommandInput } from '@aws-sdk/client-s3';
import { Upload } from '@aws-sdk/lib-storage';
import type { S3TargetConfig } from './config.mts';
import type { ObjectReader, ObjectStore, PutOptions } from './object-store.mts';

const PART_SIZE = 16 * 1024 * 1024;

export function createS3Client(target: S3TargetConfig): S3Client {
  return new S3Client({
    endpoint: target.endpoint,
    region: target.region,
    forcePathStyle: target.forcePathStyle,
    credentials: { accessKeyId: target.accessKeyId, secretAccessKey: target.secretAccessKey },
    requestChecksumCalculation: target.checksums === 'when_required' ? 'WHEN_REQUIRED' : 'WHEN_SUPPORTED',
    responseChecksumValidation: target.checksums === 'when_required' ? 'WHEN_REQUIRED' : 'WHEN_SUPPORTED',
    maxAttempts: 4
  });
}

function params(bucket: string, key: string, options: PutOptions = {}): PutObjectCommandInput {
  const input: PutObjectCommandInput = {
    Bucket: bucket,
    Key: key,
    ContentType: options.contentType || 'application/octet-stream'
  };
  if (options.retainUntil) {
    input.ObjectLockMode = 'COMPLIANCE';
    input.ObjectLockRetainUntilDate = options.retainUntil;
  }
  // Sent as X-Amz-Meta-Object-Expires, which Storj reads as the object's deletion date.
  if (options.expiresAt) input.Metadata = { 'object-expires': options.expiresAt.toISOString() };
  return input;
}

export function createS3ObjectStore(target: S3TargetConfig, client: S3Client = createS3Client(target)): ObjectStore {
  const upload = async (key: string, body: Readable | Uint8Array, options?: PutOptions) => {
    const task = new Upload({
      client,
      params: { ...params(target.bucket, key, options), Body: body },
      partSize: PART_SIZE,
      queueSize: 2,
      leavePartsOnError: false
    });
    await task.done();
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

export function createS3ObjectReader(target: S3TargetConfig, client: S3Client = createS3Client(target)): ObjectReader {
  return {
    async get(key) {
      const response = await client.send(new GetObjectCommand({ Bucket: target.bucket, Key: key }));
      if (!response.Body) throw new Error(`${key}: empty response`);
      return response.Body as Readable;
    }
  };
}
