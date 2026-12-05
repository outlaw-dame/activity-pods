import fetch from 'node-fetch';
import { requestDeadline } from './oauth-http.mts';

export interface LinkSafetySettings {
  baseUrl: string;
  token: string;
  timeoutMs: number;
  failClosed: boolean;
  enabled: boolean;
}

interface LinkSafetyResponse {
  ok: boolean;
  json(): Promise<unknown>;
  body?: { on?: (event: string, listener: () => void) => unknown } | null;
}

type LinkSafetyFetch = (
  url: string,
  init: {
    method: string;
    headers: Record<string, string>;
    body: string;
    signal: AbortSignal;
    timeout: number;
  }
) => Promise<LinkSafetyResponse>;

export interface LinkSafety {
  isListed(url: unknown): Promise<boolean>;
}

/**
 * Is a link one Google lists (malware, phishing, unwanted software)?
 *
 * Asks the federation sidecar (POST /internal/link-safety/check), which holds
 * the Google key, checks by hash prefix only (the link never goes to Google)
 * and caches answers for every replica. See docs/LINK-SAFETY.md in
 * mastopod-federation-architecture.
 *
 * True only when the sidecar says "unsafe". Without a token, or when the
 * sidecar or Google can't answer, the link is not treated as listed, as the
 * sidecar's own previews do by default (LINK_SAFETY_FAIL_CLOSED=true here
 * treats an unanswered link as listed instead).
 */
export const readLinkSafetySettings = (env: NodeJS.ProcessEnv = process.env): LinkSafetySettings => ({
  baseUrl: (
    env.LINK_SAFETY_SIDECAR_URL ||
    env.ATPROTO_BLOCKS_SIDECAR_URL ||
    env.MRF_ADMIN_BASE_URL ||
    'http://fedify-sidecar:8080'
  ).replace(/\/$/u, ''),
  token: env.ACTIVITYPODS_TOKEN || env.INTERNAL_API_TOKEN || env.SIDECAR_TOKEN || '',
  timeoutMs: Number(env.LINK_SAFETY_TIMEOUT_MS) > 0 ? Number(env.LINK_SAFETY_TIMEOUT_MS) : 2500,
  failClosed: /^(1|true|yes)$/iu.test(env.LINK_SAFETY_FAIL_CLOSED || ''),
  enabled: env.LINK_SAFETY !== 'false'
});

export const createLinkSafety = ({
  settings = readLinkSafetySettings(),
  fetchImpl = fetch
}: { settings?: LinkSafetySettings; fetchImpl?: LinkSafetyFetch } = {}): LinkSafety => {
  const unanswered = (): boolean => settings.failClosed;
  return {
    async isListed(url) {
      if (!settings.enabled || !settings.token) return false;
      const deadline = requestDeadline(settings.timeoutMs);
      let response: LinkSafetyResponse | undefined;
      try {
        response = await fetchImpl(`${settings.baseUrl}/internal/link-safety/check`, {
          method: 'POST',
          headers: { authorization: `Bearer ${settings.token}`, 'content-type': 'application/json' },
          body: JSON.stringify({ urls: [String(url)] }),
          signal: deadline.signal,
          timeout: settings.timeoutMs
        });
        if (!response.ok) return unanswered();
        const body = (await response.json()) as { results?: unknown } | null | undefined;
        const result = (Array.isArray(body?.results) ? body.results[0] : null) as
          | { verdict?: unknown; reason?: unknown }
          | null
          | undefined;
        if (result?.verdict === 'unsafe') return true;
        if (result?.verdict === 'safe') return false;
        // "unknown": not a web link, no key on the sidecar, or Google didn't answer.
        return result?.reason === 'provider-error' ? unanswered() : false;
      } catch {
        return unanswered();
      } finally {
        deadline.release(response);
      }
    }
  };
};

let shared: LinkSafety | undefined;
/** The pod's own checker, from the environment. */
export const linkSafety = (): LinkSafety => {
  shared ||= createLinkSafety();
  return shared;
};
