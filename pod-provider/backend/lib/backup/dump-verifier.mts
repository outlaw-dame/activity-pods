/**
 * Checks an Oxigraph backup dump as it streams past, without holding it in memory.
 *
 * `GET /<dataset>/data?backup=1` (our patch 0005 to the Oxigraph server) ends a dump with `# complete quads=<n>` only
 * when the whole dataset was written; the HTTP response itself ends normally even when the dump failed half-way. So a
 * dump is accepted only if its last line is that line, nothing follows it, every other line is a quad (one per line in
 * N-Quads) and the count matches. The bytes pass through unchanged; the SHA-256 and size of everything that passed are
 * in `result` once the stream has ended.
 */
import { createHash } from 'node:crypto';
import { Transform } from 'node:stream';
import type { TransformCallback } from 'node:stream';

export const COMPLETION_LINE = /^# complete quads=(\d{1,15})$/;
const NEWLINE = 0x0a;
const HASH = 0x23;
/** The completion line is short; a longer comment line is refused before it can grow without bound. */
const MAX_COMMENT_BYTES = 64;

export class DumpIncompleteError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DumpIncompleteError';
  }
}

export interface DumpResult {
  quads: number;
  bytes: number;
  sha256: string;
}

export class DumpVerifier extends Transform {
  result: DumpResult | null = null;
  private readonly hash = createHash('sha256');
  private bytes = 0;
  private quads = 0;
  private atLineStart = true;
  private lineLength = 0;
  private comment: Buffer[] | null = null;
  private commentBytes = 0;
  private declared: number | null = null;

  override _transform(chunk: Buffer, _encoding: BufferEncoding, callback: TransformCallback): void {
    try {
      this.scan(chunk);
    } catch (error) {
      callback(error as Error);
      return;
    }
    this.hash.update(chunk);
    this.bytes += chunk.length;
    callback(null, chunk);
  }

  override _flush(callback: TransformCallback): void {
    if (!this.atLineStart) {
      callback(new DumpIncompleteError('the dump ends in the middle of a line'));
      return;
    }
    if (this.declared === null) {
      callback(
        new DumpIncompleteError('the dump has no completion line (it was cut short, or the server is not patched)')
      );
      return;
    }
    if (this.declared !== this.quads) {
      callback(
        new DumpIncompleteError(`the completion line counts ${this.declared} quads, the dump holds ${this.quads}`)
      );
      return;
    }
    this.result = { quads: this.quads, bytes: this.bytes, sha256: this.hash.digest('hex') };
    callback();
  }

  private scan(chunk: Buffer): void {
    let start = 0;
    while (start < chunk.length) {
      if (this.atLineStart) {
        if (this.declared !== null) throw new DumpIncompleteError('data follows the completion line');
        this.atLineStart = false;
        this.lineLength = 0;
        if (chunk[start] === HASH) {
          this.comment = [];
          this.commentBytes = 0;
        }
      }
      const end = chunk.indexOf(NEWLINE, start);
      const stop = end === -1 ? chunk.length : end;
      this.lineLength += stop - start;
      if (this.comment) {
        this.commentBytes += stop - start;
        if (this.commentBytes > MAX_COMMENT_BYTES) throw new DumpIncompleteError('unexpected comment in the dump');
        this.comment.push(chunk.subarray(start, stop));
      }
      if (end === -1) return;
      this.endLine();
      start = end + 1;
    }
  }

  private endLine(): void {
    this.atLineStart = true;
    if (this.comment) {
      const text = Buffer.concat(this.comment).toString('utf8');
      this.comment = null;
      const match = COMPLETION_LINE.exec(text);
      if (!match) throw new DumpIncompleteError('unexpected comment in the dump');
      this.declared = Number(match[1]);
      return;
    }
    // Oxigraph writes no empty lines; one would not be a quad.
    if (this.lineLength === 0) throw new DumpIncompleteError('unexpected empty line in the dump');
    this.quads += 1;
  }
}
