'use strict';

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

const { randomUUID } = require('crypto');
const { readRemoteMediaSettings } = require('./remote-media-links.mts');

const PIN_TIMEOUT_MS = 3000;

const isHttpsUrl = value => {
  try {
    return new URL(value).protocol === 'https:';
  } catch {
    return false;
  }
};

const isHttpUrl = value => {
  try {
    const { protocol } = new URL(value);
    return protocol === 'https:' || protocol === 'http:';
  } catch {
    return false;
  }
};

class CardImagePins {
  constructor({ settings = readRemoteMediaSettings(), fetchImpl = fetch, logger = console } = {}) {
    this.settings = settings;
    this.fetchImpl = fetchImpl;
    this.logger = logger;
  }

  get enabled() {
    return Boolean(this.settings.enabled && this.settings.pipelineOrigin && this.settings.token);
  }

  async call(action, body) {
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
  async pin(imageUrl, holder) {
    if (!this.enabled || !isHttpUrl(imageUrl) || !isHttpUrl(holder)) return null;
    try {
      const answer = await this.call('pin', { url: imageUrl, holder });
      return typeof answer?.link === 'string' && isHttpsUrl(answer.link) ? answer.link : null;
    } catch (error) {
      this.logger.warn(`[CardImagePins] Pin failed (${error?.message || error}); the card keeps the page's image URL`);
      return null;
    }
  }

  /** Releases the images a post held. Never throws. */
  async release(holder) {
    if (!this.enabled || !isHttpUrl(holder)) return;
    try {
      await this.call('unpin', { holder });
    } catch (error) {
      this.logger.warn(`[CardImagePins] Release failed (${error?.message || error})`);
    }
  }

  /**
   * A holder for a post that has no id yet (a Create): an address under the
   * author's actor, replaced by the post's id once it is stored.
   */
  static pendingHolder(actorUri) {
    if (!isHttpUrl(actorUri)) return null;
    const url = new URL(actorUri);
    url.hash = '';
    url.searchParams.set('card-pending', randomUUID());
    return url.toString();
  }
}

module.exports = { CardImagePins };
