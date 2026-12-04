'use strict';

/**
 * Matching for `domain-blocklist` trust sources.
 *
 * A source is either a domain pattern or the URL of a remote blocklist (see
 * lib/user-settings-validators.js and the Trust sources page: "example.org or
 * *.example.org or https://example.org/blocklist.txt").
 *
 *   example.org     matches example.org and every subdomain (sub.example.org),
 *                   like a Mastodon domain block
 *   *.example.org   matches subdomains of example.org only
 *
 * A blocklist URL is not fetched here, so it matches nothing locally.
 */

const DOMAIN_PATTERN_RE = /^(\*\.)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})$/u;

/**
 * Returns { domain, subdomainsOnly } for a domain pattern, or null for a URL
 * or anything else that is not a domain pattern.
 */
const parseDomainPattern = source => {
  if (typeof source !== 'string') return null;
  const value = source.trim().toLowerCase().replace(/\.$/u, '');
  if (value.length === 0 || value.length > 255) return null;
  const match = DOMAIN_PATTERN_RE.exec(value);
  if (!match) return null;
  return { domain: match[2], subdomainsOnly: Boolean(match[1]) };
};

/** Lower-cased hostname of an http(s) URI, without port or trailing dot. */
const hostOf = uri => {
  if (typeof uri !== 'string' || uri.length === 0) return null;
  try {
    const url = new URL(uri);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    return url.hostname.toLowerCase().replace(/\.$/u, '') || null;
  } catch {
    return null;
  }
};

const domainPatternMatchesHost = (source, host) => {
  const pattern = parseDomainPattern(source);
  const normalizedHost = typeof host === 'string' ? host.toLowerCase().replace(/\.$/u, '') : '';
  if (!pattern || !normalizedHost) return false;
  const isSubdomain = normalizedHost.endsWith(`.${pattern.domain}`);
  if (pattern.subdomainsOnly) return isSubdomain;
  return normalizedHost === pattern.domain || isSubdomain;
};

module.exports = {
  parseDomainPattern,
  hostOf,
  domainPatternMatchesHost
};
