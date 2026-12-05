'use strict';

/**
 * Proxy links for remote media, from the media pipeline.
 *
 * The pipeline signs `/media/proxy/<sig>/<url>` links (its key never leaves
 * it); a link serves the pipeline's processed copy of the remote file
 * (metadata removed, cached for 45 days after the last view, takedowns
 * enforced). Links are deterministic, so they are cached here.
 *
 * When the pipeline can't answer (unreachable, timed out, or an error status:
 * a pipeline without this endpoint answers 404, one with the proxy off 409),
 * linksFor throws LinksUnavailableError and callers pass media through as it
 * was (fail open, as before remote media was proxied). The failure is
 * remembered for `failureTtlMs` so reads don't each wait for the timeout.
 * Only a URL the pipeline was asked about and gave no link for (refused) is
 * missing from a successful answer.
 *
 * Settings:
 *   MEDIA_PIPELINE_INGRESS_URL   the pipeline's internal origin is taken from it
 *   MEDIA_PIPELINE_TOKEN         bearer for the pipeline's internal API
 *   MEDIA_PUBLIC_ORIGINS         comma-separated origins of our own media (CDN); the
 *                                pipeline's public/private base settings, when set
 *                                here, count too (utils/media-delivery-binding.mts)
 *   POD_REMOTE_MEDIA_PROXY       "false" turns the rewrite off
 */

const { readMediaOrigins } = require('./media-delivery-binding.mts');

const DEFAULT_CACHE_SIZE = 10000;

const originOf = value => {
  try {
    return new URL(value).origin;
  } catch {
    return null;
  }
};

class LinksUnavailableError extends Error {
  constructor(message, { links, answered }) {
    super(message);
    this.name = 'LinksUnavailableError';
    this.links = links; // links obtained before the failure
    this.answered = answered; // keys the pipeline did answer for (a missing link there is a refusal)
  }
}

const readRemoteMediaSettings = (env = process.env) => {
  const ingress = env.MEDIA_PIPELINE_INGRESS_URL || '';
  const { publicOrigins, privateOrigins } = readMediaOrigins(env);
  return {
    enabled: env.POD_REMOTE_MEDIA_PROXY !== 'false' && Boolean(ingress) && Boolean(env.MEDIA_PIPELINE_TOKEN),
    pipelineOrigin: originOf(ingress),
    token: env.MEDIA_PIPELINE_TOKEN || '',
    localOrigins: [...new Set([...publicOrigins, ...privateOrigins, originOf(ingress)].filter(Boolean))],
    timeoutMs: Number(env.POD_REMOTE_MEDIA_LINK_TIMEOUT_MS) || 2000
  };
};

class RemoteMediaLinks {
  constructor({
    pipelineOrigin,
    token,
    timeoutMs = 2000,
    cacheSize = DEFAULT_CACHE_SIZE,
    failureTtlMs = 30000,
    fetchImpl = fetch,
    logger = console
  }) {
    this.pipelineOrigin = pipelineOrigin;
    this.token = token;
    this.timeoutMs = timeoutMs;
    this.cacheSize = cacheSize;
    this.fetchImpl = fetchImpl;
    this.logger = logger;
    this.cache = new Map();
    this.failureTtlMs = failureTtlMs;
    this.unavailableUntil = 0;
  }

  /**
   * Proxy links for [{ url, account? }] entries, as a Map keyed by
   * linkKey(url, account). The account (the post's author) is signed into the
   * link, so suspending the account stops its media. A missing key has no
   * link: the pipeline refused that URL; callers leave that media out.
   * Throws LinksUnavailableError when the pipeline could not answer.
   */
  async linksFor(entries) {
    const result = new Map();
    const missing = new Map();
    for (const entry of entries) {
      const key = linkKey(entry.url, entry.account);
      const cached = this.cache.get(key);
      if (cached) result.set(key, cached);
      else missing.set(key, entry.account ? { url: entry.url, account: entry.account } : { url: entry.url });
    }
    const pending = [...missing.values()];
    const answered = new Set();
    const unavailable = reason => {
      this.unavailableUntil = Date.now() + this.failureTtlMs;
      this.logger.warn(`[RemoteMedia] Proxy links unavailable (${reason}); remote media passed through`);
      return new LinksUnavailableError(`proxy links unavailable (${reason})`, { links: result, answered });
    };
    if (pending.length > 0 && this.unavailableUntil > Date.now()) {
      throw new LinksUnavailableError('proxy links unavailable (recent failure)', { links: result, answered });
    }
    for (let start = 0; start < pending.length; start += 100) {
      const batch = pending.slice(start, start + 100);
      let body;
      try {
        const response = await this.fetchImpl(`${this.pipelineOrigin}/internal/remote-media/links`, {
          method: 'POST',
          headers: { authorization: `Bearer ${this.token}`, 'content-type': 'application/json' },
          body: JSON.stringify({ items: batch }),
          signal: AbortSignal.timeout(this.timeoutMs)
        });
        if (!response.ok) throw unavailable(`status ${response.status}`);
        body = await response.json();
        if (!body || !Array.isArray(body.items)) throw unavailable('unexpected answer');
      } catch (error) {
        if (error instanceof LinksUnavailableError) throw error;
        throw unavailable(error.message);
      }
      for (const entry of batch) answered.add(linkKey(entry.url, entry.account));
      for (const item of body.items) {
        if (typeof item?.url !== 'string' || typeof item?.link !== 'string' || !item.link.startsWith('https://'))
          continue;
        const key = linkKey(item.url, typeof item.account === 'string' ? item.account : undefined);
        if (!missing.has(key)) continue;
        this.remember(key, item.link);
        result.set(key, item.link);
      }
    }
    return result;
  }

  remember(url, link) {
    if (this.cache.size >= this.cacheSize) {
      const oldest = this.cache.keys().next().value;
      if (oldest !== undefined) this.cache.delete(oldest);
    }
    this.cache.set(url, link);
  }
}

const linkKey = (url, account) => (account ? `${url}\n${account}` : url);

module.exports = { RemoteMediaLinks, LinksUnavailableError, readRemoteMediaSettings, originOf, linkKey };
