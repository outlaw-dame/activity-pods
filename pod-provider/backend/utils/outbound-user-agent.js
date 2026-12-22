'use strict';

// Node's fetch sends "User-Agent: node" and node-fetch, which SemApps uses for its fetches of actors, keys
// and deliveries, sends "node-fetch/1.0" unless told otherwise; neither names the Pod provider. Some servers' front doors refuse that outright: flipboard.social
// answered 403 to every fetch of a sender's key, signed or not, so none of its deliveries could be
// checked. Every outbound fetch from the Pod provider now names itself the way Mastodon does, with the
// provider's address, unless the caller set its own. ACTIVITYPODS_OUTBOUND_USER_AGENT=off turns it off;
// any other value replaces the default. scripts/patch-node-fetch-user-agent.js has node-fetch read the
// value published here under VALUE_KEY.

const MARKER = Symbol.for('activitypods.outboundUserAgent');
const VALUE_KEY = Symbol.for('activitypods.outboundUserAgent.value');

function defaultUserAgent(env = process.env) {
  let version = '1.0';
  try {
    version = require('../package.json').version || version;
  } catch {
    // keep the placeholder
  }
  let home = '';
  try {
    home = env.SEMAPPS_HOME_URL ? ` (+${new URL(env.SEMAPPS_HOME_URL).origin}/)` : '';
  } catch {
    home = '';
  }
  return `ActivityPods/${version}${home}`;
}

function resolveUserAgent(env = process.env) {
  const configured = typeof env.ACTIVITYPODS_OUTBOUND_USER_AGENT === 'string' ? env.ACTIVITYPODS_OUTBOUND_USER_AGENT.trim() : '';
  if (configured.toLowerCase() === 'off') return null;
  // A header value with a line break or control character could split the request.
  if (configured && /^[\x20-\x7e]{1,200}$/u.test(configured)) return configured;
  return defaultUserAgent(env);
}

function withUserAgent(fetchImpl, userAgent) {
  const wrapped = function fetchWithUserAgent(input, init) {
    const RequestCtor = globalThis.Request;
    const fromRequest = RequestCtor && input instanceof RequestCtor ? input.headers : undefined;
    const headers = new Headers(init && init.headers !== undefined ? init.headers : fromRequest);
    if (headers.has('user-agent')) return fetchImpl(input, init);
    headers.set('user-agent', userAgent);
    return fetchImpl(input, { ...(init || {}), headers });
  };
  wrapped[MARKER] = true;
  return wrapped;
}

function installOutboundUserAgent(env = process.env, target = globalThis) {
  const userAgent = resolveUserAgent(env);
  if (!userAgent) return false;
  // Read by the patched node-fetch on each request that sets no User-Agent of its own.
  target[VALUE_KEY] = userAgent;
  if (typeof target.fetch !== 'function' || target.fetch[MARKER]) return false;
  target.fetch = withUserAgent(target.fetch.bind(target), userAgent);
  return true;
}

module.exports = { installOutboundUserAgent, resolveUserAgent, withUserAgent, defaultUserAgent, VALUE_KEY };
