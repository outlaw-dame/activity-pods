/**
 * Link-card images of our own posts, kept as our copy (as Bluesky does).
 *
 * When a post gets a link card, its image (the page's og:image) is pinned in
 * the media pipeline: the pipeline fetches it now, strips its metadata, keeps
 * it while the post exists, and serves it from our media origin through the
 * signed proxy link it returns. The card then names that link, on both
 * networks: readers never contact the linked site, the picture can't be
 * swapped after the post is made, and takedowns apply to it like any other
 * media. A deleted post releases its images (they then expire like other
 * unviewed remote media).
 *
 * When the pipeline can't answer (down, proxy off, timed out), the card keeps
 * the page's own image URL, as before; readers of our apps still get it
 * through the remote-media proxy.
 *
 * Settings: those of utils/remote-media-links.mts (MEDIA_PIPELINE_INGRESS_URL,
 * MEDIA_PIPELINE_TOKEN, POD_REMOTE_MEDIA_PROXY=false turns this off too).
 */

import { randomUUID } from 'crypto';
import { readRemoteMediaSettings, type RemoteMediaSettings } from './remote-media-links.mts';

const PIN_TIMEOUT_MS = 3000;

interface PinResponseLike {
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}

type PinFetch = (
  url: string,
  init: { method: string; headers: Record<string, string>; body: string; signal: AbortSignal }
) => Promise<PinResponseLike>;

interface WarnLogger {
  warn(message: string): void;
}

export interface CardImagePinsOptions {
  settings?: Pick<RemoteMediaSettings, 'enabled' | 'pipelineOrigin' | 'token'>;
  fetchImpl?: PinFetch;
  logger?: WarnLogger;
}

const isHttpsUrl = (value: unknown): boolean => {
  try {
    return new URL(value as string).protocol === 'https:';
  } catch {
    return false;
  }
};

const isHttpUrl = (value: unknown): boolean => {
  try {
    const { protocol } = new URL(value as string);
    return protocol === 'https:' || protocol === 'http:';
  } catch {
    return false;
  }
};

export class CardImagePins {
  settings: Pick<RemoteMediaSettings, 'enabled' | 'pipelineOrigin' | 'token'>;
  fetchImpl: PinFetch;
  logger: WarnLogger;

  constructor({
    settings = readRemoteMediaSettings(),
    fetchImpl = fetch,
    logger = console
  }: CardImagePinsOptions = {}) {
    this.settings = settings;
    this.fetchImpl = fetchImpl;
    this.logger = logger;
  }

  get enabled(): boolean {
    return Boolean(this.settings.enabled && this.settings.pipelineOrigin && this.settings.token);
  }

  async call(action: string, body: unknown): Promise<unknown> {
    const response = await this.fetchImpl(`${this.settings.pipelineOrigin}/internal/remote-media/${action}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${this.settings.token}`, 'content-type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(PIN_TIMEOUT_MS)
    });
    if (!response.ok) throw new Error(`status ${response.status}`);
    return response.json();
  }

  /**
   * Pins imageUrl for holder (a post id) and returns our link for it, or null
   * when the pipeline gave none.
   */
  async pin(imageUrl: unknown, holder: unknown): Promise<string | null> {
    if (!this.enabled || !isHttpUrl(imageUrl) || !isHttpUrl(holder)) return null;
    try {
      const answer = (await this.call('pin', { url: imageUrl, holder })) as { link?: unknown } | null | undefined;
      return typeof answer?.link === 'string' && isHttpsUrl(answer.link) ? answer.link : null;
    } catch (error) {
      this.logger.warn(
        `[CardImagePins] Pin failed (${(error as Error | null | undefined)?.message || error}); the card keeps the page's image URL`
      );
      return null;
    }
  }

  /** Releases the images a post held. Never throws. */
  async release(holder: unknown): Promise<void> {
    if (!this.enabled || !isHttpUrl(holder)) return;
    try {
      await this.call('unpin', { holder });
    } catch (error) {
      this.logger.warn(`[CardImagePins] Release failed (${(error as Error | null | undefined)?.message || error})`);
    }
  }

  /**
   * A holder for a post that has no id yet (a Create): an address under the
   * author's actor, replaced by the post's id once it is stored.
   */
  static pendingHolder(actorUri: unknown): string | null {
    if (!isHttpUrl(actorUri)) return null;
    const url = new URL(actorUri as string);
    url.hash = '';
    url.searchParams.set('card-pending', randomUUID());
    return url.toString();
  }
}
