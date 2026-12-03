'use strict';

/**
 * Proxy links for remote media, from the media pipeline.
 *
 * The pipeline signs `/media/proxy/<sig>/<url>` links (its key never leaves
 * it); a link serves the pipeline's processed copy of the remote file
 * (metadata removed, cached for 45 days after the last view, takedowns
 * enforced). Links are deterministic, so they are cached here.
 *
 * Settings:
 *   MEDIA_PIPELINE_INGRESS_URL   the pipeline's internal origin is taken from it
 *   MEDIA_PIPELINE_TOKEN         bearer for the pipeline's internal API
 *   MEDIA_PUBLIC_ORIGINS         comma-separated origins of our own media (CDN)
 *   POD_REMOTE_MEDIA_PROXY       "false" turns the rewrite off
 */

const DEFAULT_CACHE_SIZE = 10000;

const originOf = value => {
  try {
    return new URL(value).origin;
  } catch {
    return null;
  }
};

const readRemoteMediaSettings = (env = process.env) => {
  const ingress = env.MEDIA_PIPELINE_INGRESS_URL || '';
  return {
    enabled: env.POD_REMOTE_MEDIA_PROXY !== 'false' && Boolean(ingress) && Boolean(env.MEDIA_PIPELINE_TOKEN),
    pipelineOrigin: originOf(ingress),
    token: env.MEDIA_PIPELINE_TOKEN || '',
    localOrigins: (env.MEDIA_PUBLIC_ORIGINS || '')
      .split(',')
      .map(value => originOf(value.trim()))
      .filter(Boolean),
    timeoutMs: Number(env.POD_REMOTE_MEDIA_LINK_TIMEOUT_MS) || 2000
  };
};

class RemoteMediaLinks {
  constructor({
    pipelineOrigin,
    token,
    timeoutMs = 2000,
    cacheSize = DEFAULT_CACHE_SIZE,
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
  }

  /**
   * Proxy links for [{ url, account? }] entries, as a Map keyed by
   * linkKey(url, account). The account (the post's author) is signed into the
   * link, so suspending the account stops its media. A missing key has no
   * link (pipeline unreachable or URL refused); callers leave that media out.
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
    for (let start = 0; start < pending.length; start += 100) {
      const batch = pending.slice(start, start + 100);
      try {
        const response = await this.fetchImpl(`${this.pipelineOrigin}/internal/remote-media/links`, {
          method: 'POST',
          headers: { authorization: `Bearer ${this.token}`, 'content-type': 'application/json' },
          body: JSON.stringify({ items: batch }),
          signal: AbortSignal.timeout(this.timeoutMs)
        });
        if (!response.ok) {
          this.logger.warn(`[RemoteMedia] Proxy links unavailable (status ${response.status}); remote media left out`);
          break;
        }
        const body = await response.json();
        for (const item of Array.isArray(body?.items) ? body.items : []) {
          if (typeof item?.url !== 'string' || typeof item?.link !== 'string' || !item.link.startsWith('https://'))
            continue;
          const key = linkKey(item.url, typeof item.account === 'string' ? item.account : undefined);
          if (!missing.has(key)) continue;
          this.remember(key, item.link);
          result.set(key, item.link);
        }
      } catch (error) {
        this.logger.warn(`[RemoteMedia] Proxy links unavailable (${error.message}); remote media left out`);
        break;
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

module.exports = { RemoteMediaLinks, readRemoteMediaSettings, originOf, linkKey };
