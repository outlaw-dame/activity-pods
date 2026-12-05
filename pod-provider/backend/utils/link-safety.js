'use strict';

const fetch = require('node-fetch');
const { requestDeadline } = require('./oauth-http.mts');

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
const readLinkSafetySettings = (env = process.env) => ({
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

const createLinkSafety = ({ settings = readLinkSafetySettings(), fetchImpl = fetch } = {}) => {
  const unanswered = () => settings.failClosed;
  return {
    async isListed(url) {
      if (!settings.enabled || !settings.token) return false;
      const deadline = requestDeadline(settings.timeoutMs);
      let response;
      try {
        response = await fetchImpl(`${settings.baseUrl}/internal/link-safety/check`, {
          method: 'POST',
          headers: { authorization: `Bearer ${settings.token}`, 'content-type': 'application/json' },
          body: JSON.stringify({ urls: [String(url)] }),
          signal: deadline.signal,
          timeout: settings.timeoutMs
        });
        if (!response.ok) return unanswered();
        const body = await response.json();
        const result = Array.isArray(body?.results) ? body.results[0] : null;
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

let shared;
/** The pod's own checker, from the environment. */
const linkSafety = () => {
  shared ||= createLinkSafety();
  return shared;
};

module.exports = { createLinkSafety, linkSafety, readLinkSafetySettings };
