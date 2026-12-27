import { createRequire } from 'node:module';

// Node's fetch sends "User-Agent: node" and node-fetch, which SemApps uses for its fetches of actors, keys
// and deliveries, sends "node-fetch/1.0" unless told otherwise; neither names the Pod provider. Some servers' front doors refuse that outright: flipboard.social
// answered 403 to every fetch of a sender's key, signed or not, so none of its deliveries could be
// checked. Every outbound fetch from the Pod provider now names itself the way Mastodon does, with the
// provider's address, unless the caller set its own. ACTIVITYPODS_OUTBOUND_USER_AGENT=off turns it off;
// any other value replaces the default. scripts/patch-node-fetch-user-agent.js has node-fetch read the
// value published here under VALUE_KEY.

// package.json is read with require(), as before.
const require = createRequire(import.meta.url);

type FetchFunction = (input: unknown, init?: { headers?: unknown; [key: string]: unknown }) => unknown;
/** Where installOutboundUserAgent publishes the value and replaces fetch (globalThis by default). */
type UserAgentTarget = { fetch?: unknown } & Record<symbol, unknown>;

const MARKER = Symbol.for('activitypods.outboundUserAgent');
export const VALUE_KEY = Symbol.for('activitypods.outboundUserAgent.value');

export function defaultUserAgent(env: NodeJS.ProcessEnv = process.env): string {
  let version = '1.0';
  try {
    version = (require('../package.json') as { version?: string }).version || version;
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

export function resolveUserAgent(env: NodeJS.ProcessEnv = process.env): string | null {
  const configured = typeof env.ACTIVITYPODS_OUTBOUND_USER_AGENT === 'string' ? env.ACTIVITYPODS_OUTBOUND_USER_AGENT.trim() : '';
  if (configured.toLowerCase() === 'off') return null;
  // A header value with a line break or control character could split the request.
  if (configured && /^[\x20-\x7e]{1,200}$/u.test(configured)) return configured;
  return defaultUserAgent(env);
}

export function withUserAgent(fetchImpl: FetchFunction, userAgent: string) {
  const wrapped = function fetchWithUserAgent(input: unknown, init?: { headers?: unknown; [key: string]: unknown }) {
    const RequestCtor = globalThis.Request;
    const fromRequest = RequestCtor && input instanceof RequestCtor ? input.headers : undefined;
    const headers = new Headers((init && init.headers !== undefined ? init.headers : fromRequest) as ConstructorParameters<typeof Headers>[0]);
    if (headers.has('user-agent')) return fetchImpl(input, init);
    headers.set('user-agent', userAgent);
    return fetchImpl(input, { ...(init || {}), headers });
  };
  (wrapped as unknown as Record<symbol, unknown>)[MARKER] = true;
  return wrapped;
}

export function installOutboundUserAgent(
  env: NodeJS.ProcessEnv = process.env,
  target: UserAgentTarget = globalThis as unknown as UserAgentTarget
): boolean {
  const userAgent = resolveUserAgent(env);
  if (!userAgent) return false;
  // Read by the patched node-fetch on each request that sets no User-Agent of its own.
  target[VALUE_KEY] = userAgent;
  if (typeof target.fetch !== 'function' || (target.fetch as unknown as Record<symbol, unknown>)[MARKER]) return false;
  target.fetch = withUserAgent((target.fetch as FetchFunction).bind(target), userAgent);
  return true;
}
