const dns = require('dns');
const net = require('net');
const http = require('http');
const https = require('https');
const fetch = require('node-fetch');
const { assertHttpsUrl } = require('./oauth-security.mts');

/**
 * SSRF guard for server-side fetches of user- or remote-supplied URLs.
 *
 * Only public unicast addresses are allowed. Everything below is refused:
 * IPv4 this-network, private, shared (CGNAT), loopback, link-local, IETF
 * protocol assignments, documentation, benchmarking, 6to4 relay, multicast,
 * reserved and broadcast; IPv6 unspecified, loopback, IPv4-compatible,
 * NAT64, discard, IETF protocol assignments (Teredo included), documentation,
 * 6to4, ULA, link-local, site-local and multicast. IPv4-mapped IPv6
 * addresses (::ffff:a.b.c.d) are unmapped first and checked as IPv4.
 *
 * Checking the name before the request is not enough on its own: the name can
 * resolve differently when the socket connects (DNS rebinding). guardedAgent()
 * therefore gives the request an https.Agent whose `lookup` validates every
 * address the name resolves to, at connection time.
 */
const BLOCKED_IPV4 = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4]
];
const BLOCKED_IPV6 = [
  // ::/96 covers ::, ::1 and the deprecated IPv4-compatible addresses.
  ['::', 96],
  ['64:ff9b::', 96],
  ['64:ff9b:1::', 48],
  ['100::', 64],
  ['2001::', 23],
  ['2001:db8::', 32],
  ['2002::', 16],
  ['3fff::', 20],
  ['5f00::', 16],
  ['fc00::', 7],
  ['fe80::', 10],
  ['fec0::', 10],
  ['ff00::', 8]
];

const blockedRanges = new net.BlockList();
for (const [prefix, bits] of BLOCKED_IPV4) blockedRanges.addSubnet(prefix, bits, 'ipv4');
for (const [prefix, bits] of BLOCKED_IPV6) blockedRanges.addSubnet(prefix, bits, 'ipv6');

const MAPPED_IPV4_RE = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/u;

/**
 * Returns the address in canonical form, with an IPv4-mapped IPv6 address
 * turned into its IPv4 form. Returns null for anything that is not an IP
 * address (including IPv6 with a zone index such as fe80::1%eth0).
 */
function canonicalIp(ip) {
  if (typeof ip !== 'string') return null;
  const bare = ip.startsWith('[') && ip.endsWith(']') ? ip.slice(1, -1) : ip;
  const family = net.isIP(bare);
  if (family === 4) return { address: bare, family: 4 };
  if (family !== 6 || bare.includes('%')) return null;

  let canonical;
  try {
    // The WHATWG URL serializer lowercases and compresses IPv6 addresses.
    canonical = new URL(`http://[${bare}]/`).hostname.slice(1, -1);
  } catch {
    return null;
  }
  const mapped = MAPPED_IPV4_RE.exec(canonical);
  if (mapped) {
    const high = Number.parseInt(mapped[1], 16);
    const low = Number.parseInt(mapped[2], 16);
    return { address: `${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`, family: 4 };
  }
  return { address: canonical, family: 6 };
}

/**
 * True when the address is not a public unicast address. Anything that does
 * not parse as an IP address is treated as not public.
 */
function isPrivateIp(ip) {
  const parsed = canonicalIp(ip);
  if (!parsed) return true;
  return blockedRanges.check(parsed.address, parsed.family === 4 ? 'ipv4' : 'ipv6');
}

function isLoopbackIp(ip) {
  const parsed = canonicalIp(ip);
  if (!parsed) return false;
  return parsed.family === 4 ? parsed.address.startsWith('127.') : parsed.address === '::1';
}

/** True when the URL host is an IP literal (IPv4, or bracketed IPv6). */
function isIpLiteralHost(hostname) {
  const value = String(hostname || '');
  const bare = value.startsWith('[') && value.endsWith(']') ? value.slice(1, -1) : value;
  return net.isIP(bare) !== 0;
}

class UnsafeTargetError extends Error {
  constructor(message, reason) {
    super(message);
    this.name = 'UnsafeTargetError';
    this.code = 'UNSAFE_TARGET';
    this.reason = reason;
  }
}

/**
 * dns.lookup replacement for https.Agent: resolves every address, refuses the
 * connection when any of them is not public, then answers in the shape the
 * caller asked for (Node 22's autoSelectFamily asks for `all: true`).
 */
function guardedLookup(hostname, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  const opts = typeof options === 'number' ? { family: options } : options || {};
  dns.lookup(hostname, { all: true, verbatim: true }, (error, rows) => {
    if (error) return callback(error);
    const addresses = Array.isArray(rows) ? rows : [];
    if (addresses.length === 0) {
      return callback(Object.assign(new Error(`no address for ${hostname}`), { code: 'ENOTFOUND' }));
    }
    if (addresses.some(row => isPrivateIp(row.address))) {
      return callback(new UnsafeTargetError('target resolves to private network address', 'private_address'));
    }
    const usable = opts.family ? addresses.filter(row => row.family === opts.family) : addresses;
    if (usable.length === 0) {
      return callback(Object.assign(new Error(`no address for ${hostname}`), { code: 'ENOTFOUND' }));
    }
    if (opts.all) return callback(null, usable);
    return callback(null, usable[0].address, usable[0].family);
  });
}

const guardedHttpsAgent = new https.Agent({
  keepAlive: true,
  maxSockets: 16,
  maxTotalSockets: 64,
  lookup: guardedLookup
});

/**
 * node-fetch `agent` option. As a function it is called for the first request
 * and for every redirect hop: plain http is refused; an IP-literal host (for
 * which the Agent's lookup is never called) is checked here directly; every
 * other https request goes through the guarded agent. Callers that must not
 * reach IP literals at all also pass { rejectIpLiteral: true } to
 * assertSafeTarget for each hop.
 */
function guardedAgent(parsedUrl) {
  if (parsedUrl.protocol !== 'https:') {
    throw new UnsafeTargetError('target url must use https', 'not_https');
  }
  if (isIpLiteralHost(parsedUrl.hostname) && isPrivateIp(parsedUrl.hostname)) {
    throw new UnsafeTargetError('target resolves to private network address', 'private_address');
  }
  return guardedHttpsAgent;
}

// Pages and images that posts link to are on arbitrary, mostly one-off hosts:
// these agents keep no idle connections, so many hosts can't fill a shared
// pool and hold up new ones, and they never share a pool with the OAuth
// fetches above. A stalled request is ended by its requestDeadline().
const webAgentOptions = { keepAlive: false, maxSockets: 16, lookup: guardedLookup };
const guardedWebHttpsAgent = new https.Agent(webAgentOptions);
const guardedWebHttpAgent = new http.Agent(webAgentOptions);

/**
 * node-fetch `agent` option for fetches of pages and images that posts link
 * to (link previews, their images): like guardedAgent, but plain http is
 * allowed too, since many linked pages and images are still served over
 * http. Called again for every redirect hop, so each hop is checked.
 */
function guardedWebAgent(parsedUrl) {
  if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
    throw new UnsafeTargetError('target url must use http(s)', 'not_http');
  }
  if (parsedUrl.username || parsedUrl.password) {
    throw new UnsafeTargetError('target url must not contain credentials', 'credentials');
  }
  if (isIpLiteralHost(parsedUrl.hostname) && isPrivateIp(parsedUrl.hostname)) {
    throw new UnsafeTargetError('target resolves to private network address', 'private_address');
  }
  return parsedUrl.protocol === 'https:' ? guardedWebHttpsAgent : guardedWebHttpAgent;
}

/**
 * A deadline for a whole node-fetch request, body included, and a way to free
 * its connection when the body is not (or not fully) read. node-fetch 2's
 * `timeout` stops at the headers for a body read from response.body, and an
 * unread body keeps its keep-alive socket busy. Aborting after the headers
 * makes node-fetch abort the request, which closes that socket; after a body
 * was read to its end the abort is a no-op. Call release(response) in a
 * finally block.
 */
function requestDeadline(timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  return {
    signal: controller.signal,
    release(response) {
      clearTimeout(timer);
      // node-fetch reports the abort as an error on the body; nobody may be listening.
      response?.body?.on?.('error', () => {});
      controller.abort();
    }
  };
}

/**
 * Validates a URL before a request: https only (http only for localhost when
 * allowLocalhostHttp), and every address the host resolves to must be public.
 * With { rejectIpLiteral: true } the host must be a DNS name, which is what
 * user-triggered fetches of ActivityPub actors and WebFinger documents use.
 * Pair with `agent: guardedAgent` so the address is validated again when the
 * socket connects. Resolves to the validated addresses.
 */
async function assertSafeTarget(url, allowLocalhostHttp, { rejectIpLiteral = false } = {}) {
  const parsed = assertHttpsUrl(url, { allowLocalhostHttp, field: 'target url' });
  if (parsed.username || parsed.password) {
    throw new UnsafeTargetError('target url must not contain credentials', 'credentials');
  }
  const hostname = parsed.hostname.startsWith('[') ? parsed.hostname.slice(1, -1) : parsed.hostname;
  const literal = isIpLiteralHost(hostname);
  if (literal && rejectIpLiteral) {
    throw new UnsafeTargetError('target url must not be an IP address', 'ip_literal');
  }

  const addresses = literal
    ? [{ address: hostname, family: net.isIP(hostname) }]
    : await dns.promises.lookup(hostname, { all: true, verbatim: true });
  if (!addresses.length) {
    throw new Error('target host has no resolvable address');
  }

  for (const item of addresses) {
    if (isPrivateIp(item.address) && !(allowLocalhostHttp && isLoopbackIp(item.address))) {
      throw new UnsafeTargetError('target resolves to private network address', 'private_address');
    }
  }
  return addresses;
}

function isRetryableStatus(status) {
  return status === 429 || status >= 500;
}

function isRetryableError(error) {
  if (!(error instanceof Error)) return false;
  const msg = error.message.toLowerCase();
  return (
    msg.includes('timeout') ||
    msg.includes('network') ||
    msg.includes('econnreset') ||
    msg.includes('econnrefused') ||
    msg.includes('fetch failed')
  );
}

async function sleep(ms) {
  await new Promise(resolve => setTimeout(resolve, ms));
}

async function fetchJsonWithRetry(url, options) {
  const {
    timeoutMs = 5000,
    maxAttempts = 5,
    baseDelayMs = 250,
    maxDelayMs = 5000,
    allowLocalhostHttp = false,
    headers = {}
  } = options || {};

  await assertSafeTarget(url, allowLocalhostHttp);
  const isLocalDevTarget = Boolean(allowLocalhostHttp) && ['localhost', '127.0.0.1'].includes(new URL(url).hostname);

  let lastError;

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), timeoutMs);
      const response = await fetch(url, {
        method: 'GET',
        redirect: 'error',
        signal: controller.signal,
        // Localhost development targets were allowed above; everything else is
        // pinned to validated public addresses at connection time.
        ...(isLocalDevTarget ? {} : { agent: guardedAgent }),
        headers: {
          Accept: 'application/json',
          ...headers
        }
      });
      clearTimeout(timeout);

      if (!response.ok) {
        if (isRetryableStatus(response.status) && attempt < maxAttempts) {
          const cap = Math.min(maxDelayMs, baseDelayMs * 2 ** (attempt - 1));
          await sleep(Math.floor(Math.random() * cap));
          continue;
        }
        throw new Error(`upstream responded ${response.status}`);
      }

      const contentType = String(response.headers.get('content-type') || '').toLowerCase();
      if (!contentType.includes('application/json')) {
        throw new Error('upstream content type must be application/json');
      }

      return await response.json();
    } catch (error) {
      lastError = error;
      if (attempt >= maxAttempts || !isRetryableError(error)) {
        break;
      }
      const cap = Math.min(maxDelayMs, baseDelayMs * 2 ** (attempt - 1));
      await sleep(Math.floor(Math.random() * cap));
    }
  }

  throw lastError || new Error('fetch failed');
}

module.exports = {
  fetchJsonWithRetry,
  assertSafeTarget,
  isPrivateIp,
  isIpLiteralHost,
  canonicalIp,
  guardedLookup,
  guardedAgent,
  guardedWebAgent,
  requestDeadline,
  UnsafeTargetError
};
