/**
 * Sealing a backup object: zstd compression, then age encryption to the configured recipients, streamed to a private
 * temporary file; and opening one again at restore time with the operator's identity. Nothing is held in memory
 * whole: age-encryption encrypts streams in 64 KiB chunks (STREAM), so a truncated or altered file fails to decrypt.
 *
 * zstd is Node's built-in (zlib.createZstdCompress, Node 22.15 and later; the backend requires 22.18).
 */
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { Duplex, PassThrough, Readable, Transform } from 'node:stream';
import type { TransformCallback } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { ReadableStream as NodeWebReadableStream } from 'node:stream/web';
import zlib from 'node:zlib';
import { Decrypter, Encrypter } from 'age-encryption';

/** zstd level 3 (zstd's default): fast, and most of the size gain on N-Quads and SQLite pages. */
export const ZSTD_LEVEL = 3;

export interface Digest {
  bytes: number;
  sha256: string;
}

/** Passes bytes through and counts and hashes them; `digest` is set once the stream has ended. */
export class DigestStream extends Transform {
  digest: Digest | null = null;
  private readonly hash = createHash('sha256');
  private bytes = 0;

  override _transform(chunk: Buffer, _encoding: BufferEncoding, callback: TransformCallback): void {
    this.hash.update(chunk);
    this.bytes += chunk.length;
    callback(null, chunk);
  }

  override _flush(callback: TransformCallback): void {
    this.digest = { bytes: this.bytes, sha256: this.hash.digest('hex') };
    callback();
  }
}

type WebStream = ReadableStream<Uint8Array>;

/** Turn age's web-stream API into a Node duplex: plaintext in, ciphertext (or plaintext, for `open`) out. */
function webTransform(start: (input: WebStream) => Promise<WebStream>): Duplex {
  const input = new PassThrough();
  const output = new PassThrough();
  start(Readable.toWeb(input) as unknown as WebStream).then(
    stream =>
      pipeline(Readable.fromWeb(stream as unknown as NodeWebReadableStream), output).catch(error =>
        output.destroy(error)
      ),
    error => output.destroy(error)
  );
  return Duplex.from({ writable: input, readable: output });
}

/** A stream that age-encrypts what is written to it for the recipients (public keys only). */
export function encryptStream(recipients: readonly string[]): Duplex {
  const encrypter = new Encrypter();
  for (const recipient of recipients) encrypter.addRecipient(recipient);
  return webTransform(input => encrypter.encrypt(input));
}

/** A stream that decrypts age ciphertext with the identities (private keys, read by the restore tool only). */
export function decryptStream(identities: readonly string[]): Duplex {
  const decrypter = new Decrypter();
  for (const identity of identities) decrypter.addIdentity(identity);
  return webTransform(input => decrypter.decrypt(input));
}

/** Check that each recipient is one age accepts (throws on the first it refuses). */
export function assertRecipients(recipients: readonly string[]): void {
  const encrypter = new Encrypter();
  for (const recipient of recipients) encrypter.addRecipient(recipient);
}

/**
 * Compress, encrypt and write `source` to `dest` (created, owner-only; it must not exist), passing it first through
 * `checks` (e.g. the dump verifier), which can fail the whole write; `signal` aborts it. Returns the size and SHA-256 of the file, i.e. of
 * the bytes that will be uploaded.
 */
export async function sealToFile(
  source: Readable,
  dest: string,
  recipients: readonly string[],
  checks: Transform[] = [],
  signal?: AbortSignal
): Promise<Digest> {
  const digest = new DigestStream();
  try {
    await pipeline(
      [
        source,
        ...checks,
        zlib.createZstdCompress({ params: { [zlib.constants.ZSTD_c_compressionLevel]: ZSTD_LEVEL } }),
        encryptStream(recipients),
        digest,
        fs.createWriteStream(dest, { flags: 'wx', mode: 0o600 })
      ],
      signal ? { signal } : {}
    );
  } catch (error) {
    await fs.promises.rm(dest, { force: true });
    throw error;
  }
  if (!digest.digest) throw new Error('sealing ended without a digest');
  return digest.digest;
}

/** The plaintext of a sealed object: decrypt with the identities, then decompress. */
export function openSealed(source: Readable, identities: readonly string[]): Readable {
  const output = new PassThrough();
  pipeline(source, decryptStream(identities), zlib.createZstdDecompress(), output).catch(error =>
    output.destroy(error)
  );
  return output;
}
