/**
 * Asks the media pipeline whether a file this pod holds has been taken down
 * by moderation (by its URL, the hash of its original bytes, or the hash of
 * its processed copy). Answers are cached briefly; a takedown therefore
 * reaches every reader within `ttlMs`.
 *
 * If the pipeline can't be reached the file is served (fail open, logged):
 * a pipeline outage must not make every pod's media unavailable. A failed
 * check is remembered for `failureTtlMs`, during which files are served
 * without asking, so an outage doesn't add the timeout to every file GET. The public
 * copies of taken-down media are also moved out of the CDN bucket by the
 * pipeline itself, so an outage here doesn't re-expose those.
 */

const SHA256_IN_URL = /(?:^|\/)([0-9a-f]{64})(?:[.\-/]|$)/;

const sha256FromUrl = url => {
  if (typeof url !== 'string') return null;
  try {
    const match = SHA256_IN_URL.exec(new URL(url).pathname);
    return match ? match[1] : null;
  } catch {
    return null;
  }
};

class MediaTakedownStatus {
  constructor({
    pipelineOrigin,
    token,
    timeoutMs = 2000,
    ttlMs = 30000,
    failureTtlMs = 15000,
    maxEntries = 5000,
    fetchImpl = globalThis.fetch,
    logger = console
  }) {
    this.pipelineOrigin = pipelineOrigin;
    this.token = token;
    this.timeoutMs = timeoutMs;
    this.ttlMs = ttlMs;
    this.failureTtlMs = failureTtlMs;
    this.unavailableUntil = 0;
    this.maxEntries = maxEntries;
    this.fetchImpl = fetchImpl;
    this.logger = logger;
    this.cache = new Map();
    this.lastWarnAt = 0;
  }

  async isTakenDown({ sourceUrl, deliveryUrl }) {
    const sha256 = sha256FromUrl(deliveryUrl);
    if (!sourceUrl && !sha256) return false;
    const key = `${sourceUrl || ''}\n${sha256 || ''}`;
    const now = Date.now();
    const hit = this.cache.get(key);
    if (hit && hit.expiresAt > now) return hit.blocked;
    if (this.unavailableUntil > now) return false; // pipeline failed recently: serve without waiting

    let blocked = false;
    try {
      const response = await this.fetchImpl(`${this.pipelineOrigin}/internal/remote-media/status`, {
        method: 'POST',
        headers: { authorization: `Bearer ${this.token}`, 'content-type': 'application/json' },
        body: JSON.stringify({ ...(sourceUrl ? { sourceUrl } : {}), ...(sha256 ? { sha256 } : {}) }),
        signal: AbortSignal.timeout(this.timeoutMs)
      });
      if (!response.ok) throw new Error(`status ${response.status}`);
      const body = await response.json();
      blocked = body?.blocked === true;
    } catch (error) {
      if (now - this.lastWarnAt > 60000) {
        this.lastWarnAt = now;
        this.logger.warn(`[MediaTakedown] status check failed, serving: ${error.message}`);
      }
      // Negative cache: for a short while every file is served without asking.
      this.unavailableUntil = Date.now() + this.failureTtlMs;
      return false;
    }

    if (this.cache.size >= this.maxEntries) this.cache.delete(this.cache.keys().next().value);
    this.cache.set(key, { blocked, expiresAt: now + this.ttlMs });
    return blocked;
  }
}

module.exports = { MediaTakedownStatus, sha256FromUrl };
