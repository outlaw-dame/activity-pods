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

import { readMediaOrigins } from './media-delivery-binding.mts';

export interface RemoteMediaSettings {
  enabled: boolean;
  pipelineOrigin: string | null;
  token: string;
  localOrigins: string[];
  timeoutMs: number;
}

export interface RemoteMediaEntry {
  url: string;
  account?: string;
}

interface FetchResponseLike {
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}

type FetchLike = (
  url: string,
  init: { method: string; headers: Record<string, string>; body: string; signal: AbortSignal }
) => Promise<FetchResponseLike>;

interface WarnLogger {
  warn(message: string): void;
}

export interface RemoteMediaLinksOptions {
  pipelineOrigin: string | null;
  token: string;
  timeoutMs?: number;
  cacheSize?: number;
  failureTtlMs?: number;
  fetchImpl?: FetchLike;
  logger?: WarnLogger;
}

const DEFAULT_CACHE_SIZE = 10000;

export const originOf = (value: unknown): string | null => {
  try {
    return new URL(value as string).origin;
  } catch {
    return null;
  }
};

export class LinksUnavailableError extends Error {
  // Declared only: the constructor sets them after `name`, which keeps their order.
  declare links: Map<string, string>;
  declare answered: Set<string>;

  constructor(message: string, { links, answered }: { links: Map<string, string>; answered: Set<string> }) {
    super(message);
    this.name = 'LinksUnavailableError';
    this.links = links; // links obtained before the failure
    this.answered = answered; // keys the pipeline did answer for (a missing link there is a refusal)
  }
}

export const readRemoteMediaSettings = (env: NodeJS.ProcessEnv = process.env): RemoteMediaSettings => {
  const ingress = env.MEDIA_PIPELINE_INGRESS_URL || '';
  const { publicOrigins, privateOrigins } = readMediaOrigins(env);
  return {
    enabled: env.POD_REMOTE_MEDIA_PROXY !== 'false' && Boolean(ingress) && Boolean(env.MEDIA_PIPELINE_TOKEN),
    pipelineOrigin: originOf(ingress),
    token: env.MEDIA_PIPELINE_TOKEN || '',
    localOrigins: [
      ...new Set(
        [...publicOrigins, ...privateOrigins, originOf(ingress)].filter((origin): origin is string => Boolean(origin))
      )
    ],
    timeoutMs: Number(env.POD_REMOTE_MEDIA_LINK_TIMEOUT_MS) || 2000
  };
};

export class RemoteMediaLinks {
  pipelineOrigin: string | null;
  token: string;
  timeoutMs: number;
  cacheSize: number;
  fetchImpl: FetchLike;
  logger: WarnLogger;
  cache: Map<string, string>;
  failureTtlMs: number;
  unavailableUntil: number;

  constructor({
    pipelineOrigin,
    token,
    timeoutMs = 2000,
    cacheSize = DEFAULT_CACHE_SIZE,
    failureTtlMs = 30000,
    fetchImpl = fetch,
    logger = console
  }: RemoteMediaLinksOptions) {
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
  async linksFor(entries: Iterable<RemoteMediaEntry>): Promise<Map<string, string>> {
    const result = new Map<string, string>();
    const missing = new Map<string, RemoteMediaEntry>();
    for (const entry of entries) {
      const key = linkKey(entry.url, entry.account);
      const cached = this.cache.get(key);
      if (cached) result.set(key, cached);
      else missing.set(key, entry.account ? { url: entry.url, account: entry.account } : { url: entry.url });
    }
    const pending = [...missing.values()];
    const answered = new Set<string>();
    const unavailable = (reason: string): LinksUnavailableError => {
      this.unavailableUntil = Date.now() + this.failureTtlMs;
      this.logger.warn(`[RemoteMedia] Proxy links unavailable (${reason}); remote media passed through`);
      return new LinksUnavailableError(`proxy links unavailable (${reason})`, { links: result, answered });
    };
    if (pending.length > 0 && this.unavailableUntil > Date.now()) {
      throw new LinksUnavailableError('proxy links unavailable (recent failure)', { links: result, answered });
    }
    for (let start = 0; start < pending.length; start += 100) {
      const batch = pending.slice(start, start + 100);
      let body: { items: unknown[] };
      try {
        const response = await this.fetchImpl(`${this.pipelineOrigin}/internal/remote-media/links`, {
          method: 'POST',
          headers: { authorization: `Bearer ${this.token}`, 'content-type': 'application/json' },
          body: JSON.stringify({ items: batch }),
          signal: AbortSignal.timeout(this.timeoutMs)
        });
        if (!response.ok) throw unavailable(`status ${response.status}`);
        const answer = (await response.json()) as { items?: unknown } | null;
        if (!answer || !Array.isArray(answer.items)) throw unavailable('unexpected answer');
        body = answer as { items: unknown[] };
      } catch (error) {
        if (error instanceof LinksUnavailableError) throw error;
        throw unavailable((error as Error).message);
      }
      for (const entry of batch) answered.add(linkKey(entry.url, entry.account));
      for (const entry of body.items) {
        const item = entry as { url?: unknown; link?: unknown; account?: unknown } | null | undefined;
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

  remember(url: string, link: string): void {
    if (this.cache.size >= this.cacheSize) {
      const oldest = this.cache.keys().next().value;
      if (oldest !== undefined) this.cache.delete(oldest);
    }
    this.cache.set(url, link);
  }
}

export const linkKey = (url: unknown, account: unknown): string => (account ? `${url}\n${account}` : (url as string));
