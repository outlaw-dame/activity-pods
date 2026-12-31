/**
 * Fetches a picture, video or sound of an old post, to keep it on the account's own Pod.
 *
 * The address comes from another server's post, so it may lead anywhere: only https to public addresses is asked, each
 * redirect is checked again, and only media of a bounded size is taken.
 */
import { randomUUID } from 'node:crypto';
import type { Readable } from 'node:stream';
import fetch from 'node-fetch';
import type { Response } from 'node-fetch';
import { retryWithBackoff } from '../utils/backoff.mts';
import { isTransientError } from '../utils/fediverse-move.mts';
import { assertSafeTarget, guardedAgent } from '../utils/oauth-http.mts';

export interface FetchedMedia {
  bytes: Buffer;
  mimeType: string;
  /** Unlike any other: for a name that is taken the container tries one after another. */
  fileName: string;
}

export const MAX_MEDIA_BYTES = 40 * 1024 * 1024;
const TIMEOUT_MS = 60_000;
const MAX_REDIRECTS = 3;
/** Development only, the same switch as services/fediverse-move.service.mts: old servers on a private network. */
const privateTargets = () => process.env.FEDIVERSE_MOVE_ALLOW_INSECURE_TARGETS === 'true';
/** What browsers show as a picture, video or sound. No SVG: it can hold scripts. */
const EXTENSIONS: Record<string, string> = {
  'image/jpeg': 'jpg',
  'image/png': 'png',
  'image/gif': 'gif',
  'image/webp': 'webp',
  'image/avif': 'avif',
  'video/mp4': 'mp4',
  'video/webm': 'webm',
  'video/quicktime': 'mov',
  'audio/mpeg': 'mp3',
  'audio/mp4': 'm4a',
  'audio/ogg': 'ogg',
  'audio/wav': 'wav',
  'audio/flac': 'flac'
};

/** An answer that isn't read would keep its connection from the next request. */
const discard = (response: Response): void => {
  (response.body as Readable | null)?.destroy?.();
};

async function fetchOnce(address: string): Promise<FetchedMedia | null> {
  let current = address;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    if (!current.startsWith('https://')) return null;
    if (!privateTargets()) await assertSafeTarget(current, false, { rejectIpLiteral: true });
    const response = await fetch(current, {
      headers: { Accept: 'image/*, video/*, audio/*', 'User-Agent': 'ActivityPods' },
      redirect: 'manual',
      timeout: TIMEOUT_MS,
      size: MAX_MEDIA_BYTES,
      ...(privateTargets() ? {} : { agent: guardedAgent })
    });
    const location = response.headers.get('location');
    if (response.status >= 300 && response.status < 400 && location) {
      discard(response);
      current = new URL(location, current).href;
      continue;
    }
    if (!response.ok) {
      discard(response);
      throw Object.assign(new Error(`media: ${response.status}`), { status: response.status });
    }
    const mimeType = (response.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
    const extension = EXTENSIONS[mimeType];
    if (!extension || Number(response.headers.get('content-length')) > MAX_MEDIA_BYTES) {
      discard(response);
      return null;
    }
    const bytes = await response.buffer();
    return bytes.length > 0 ? { bytes, mimeType, fileName: `${randomUUID()}.${extension}` } : null;
  }
  return null;
}

/** The file, or null when it can't be had: the post then goes on showing it from where it is. */
export async function fetchOldMedia(address: string): Promise<FetchedMedia | null> {
  return retryWithBackoff(() => fetchOnce(address), {
    maxRetries: 2,
    baseDelayMs: 1000,
    maxDelayMs: 5000,
    retryIf: isTransientError
  }).catch(() => null);
}
