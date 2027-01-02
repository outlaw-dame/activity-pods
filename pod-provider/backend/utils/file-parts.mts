/**
 * Sends a stored file as a stream, whole or the part a player asks for (HTTP Range).
 *
 * SemApps reads a whole file into memory for every request and always answers with all of it. Safari on iPhone, iPad and
 * Mac plays no video or sound from a server that can't send a part, and every other player must read a video from its
 * start to jump ahead.
 */
import fs from 'node:fs';
import path from 'node:path';

/** What a Range header asks for: null when it asks for all of it (or for more than one part), false when it can't be had. */
export function rangeOf(header: unknown, size: number): [number, number] | null | false {
  const match = typeof header === 'string' ? /^bytes=(\d*)-(\d*)$/u.exec(header.trim()) : null;
  if (!match || (!match[1] && !match[2])) return null;
  const start = match[1] ? Number(match[1]) : Math.max(0, size - Number(match[2]));
  const end = match[1] && match[2] ? Math.min(Number(match[2]), size - 1) : size - 1;
  return start <= end && start < size ? [start, end] : false;
}

/** The parts of a Moleculer Context's meta that an answer over HTTP is made with. */
export interface AnswerMeta {
  $statusCode?: number;
  $responseType?: unknown;
  $responseHeaders?: Record<string, unknown>;
  [key: string]: unknown;
}

/** Answers with the file at `filePath`, `size` bytes long, or with the part of it that `range` (a Range header) asks for. */
export function sendFile(meta: AnswerMeta, filePath: string, size: number, range: unknown): fs.ReadStream | string {
  const wanted = rangeOf(range, size);
  const headers: Record<string, unknown> = { ...meta.$responseHeaders, 'Accept-Ranges': 'bytes' };
  if (wanted === false) {
    meta.$statusCode = 416;
    meta.$responseHeaders = { ...headers, 'Content-Range': `bytes */${size}` };
    return '';
  }
  const [start, end] = wanted ?? [0, size - 1];
  if (wanted) {
    meta.$statusCode = 206;
    headers['Content-Range'] = `bytes ${start}-${end}/${size}`;
  }
  meta.$responseHeaders = { ...headers, 'Content-Length': String(end - start + 1) };
  return fs.createReadStream(filePath, { start, end });
}

/** Where an uploaded file is on this server's disk and how long it is; null for anything that isn't a file with bytes there. */
export async function uploadedFile(localPath: unknown, uploadsRoot: string) {
  if (typeof localPath !== 'string') return null;
  const root = path.resolve(uploadsRoot);
  const filePath = path.resolve(localPath);
  if (!filePath.startsWith(`${root}${path.sep}`)) return null;
  const stat = await fs.promises.stat(filePath).catch(() => null);
  return stat?.isFile() && stat.size > 0 ? { filePath, size: stat.size } : null;
}
