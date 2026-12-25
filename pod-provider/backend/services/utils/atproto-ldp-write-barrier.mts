import moleculer from 'moleculer';

const { MoleculerError } = moleculer.Errors;

/** The provider origin and base path LDP URIs are checked against. */
interface ProviderBase {
  origin: string;
  protocol: string;
  path: string;
}
/** A URI's path below the provider base, split into segments, or marked unusable. */
interface LocalPath {
  invalid?: boolean;
  segments?: string[];
}
/** The parts of a Moleculer Context the barrier reads. */
interface LdpMutationContext {
  params?: {
    resourceUri?: unknown;
    resource?: { '@id'?: unknown; id?: unknown } | null;
    forcedResourceUri?: unknown;
    containerUri?: unknown;
  } | null;
}
/** Which of the mutation's URIs to check. */
interface LdpMutationChecks {
  checkResource?: boolean;
  checkContainer?: boolean;
  protectAncestors?: boolean;
}

// Only one parsed provider origin is retained per process. Normal LDP writes
// return before reaching this cache when repository fencing is disabled.
let cachedBaseUrl: unknown;
let cachedBase: ProviderBase | null | undefined;

function providerBase(baseUrl: unknown): ProviderBase | null | undefined {
  if (baseUrl === cachedBaseUrl) return cachedBase;
  let parsed: ProviderBase | undefined;
  try {
    if (typeof baseUrl === 'string' && baseUrl.length <= 2048) {
      const u = new URL(baseUrl);
      const loopback = u.protocol === 'http:' &&
        ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
      if ((u.protocol === 'https:' || loopback) &&
          !u.username && !u.password && !u.search && !u.hash) {
        parsed = Object.freeze({
          origin: u.origin,
          protocol: u.protocol,
          path: u.pathname.endsWith('/') ? u.pathname : u.pathname + '/'
        });
      }
    }
  } catch {
    // Invalid provider configuration is reported by the enabled write gate.
  }
  cachedBaseUrl = baseUrl;
  cachedBase = parsed || null;
  return cachedBase;
}

function localPath(uri: unknown, base: ProviderBase): LocalPath | null {
  if (typeof uri !== 'string') return null;
  // Never interpret overlong, malformed paths as safe under enforcement.
  if (uri.length > 4096) return { invalid: true };
  let target;
  try { target = new URL(uri); } catch { return null; }
  if (target.origin !== base.origin || target.protocol !== base.protocol) return null;
  if (target.username || target.password ||
      !target.pathname.startsWith(base.path)) return null;
  let tail = target.pathname.slice(base.path.length);
  // SemApps, HTTP routing, and reverse proxies need not decode the same
  // number of times. Recognize encoded container names and separators before
  // any of those layers can reinterpret them.
  for (let i = 0; i < 4; i++) {
    let decoded;
    try { decoded = decodeURIComponent(tail); }
    catch { return { invalid: true }; }
    if (decoded === tail) return { segments: tail.split('/').filter(Boolean) };
    tail = decoded;
  }
  // Further encodings are ambiguous. Reject instead of guessing.
  return { invalid: /%[0-9a-f]{2}/iu.test(tail), segments: tail.split('/').filter(Boolean) };
}

export function protectedPath(uri: unknown, baseUrl: unknown): boolean {
  const base = providerBase(baseUrl);
  if (!base) return false;
  const path = localPath(uri, base);
  if (!path) return false;
  return Boolean(path.invalid || path.segments?.includes('identity-bindings'));
}

export function isPodStorageAncestor(uri: unknown, baseUrl: unknown): boolean {
  const base = providerBase(baseUrl);
  if (!base) return false;
  const path = localPath(uri, base);
  if (!path) return false;
  if (path.invalid) return true;
  // A path that is not invalid always has its segments.
  const segments = path.segments as string[];
  // The provider root, Pod root and Pod data root can contain the protected
  // container. Guard bulk deletion before it enumerates any resources.
  return segments.length === 0 || segments.length === 1 ||
    (segments.length === 2 && segments[1] === 'data');
}

export function assertNotManagedLdpMutation(ctx: LdpMutationContext | null | undefined, baseUrl: unknown, {
  checkResource = true, checkContainer = true, protectAncestors = false
}: LdpMutationChecks = {}): void {
  if (process.env.APODS_ATPROTO_SAI_NATIVE_FENCE_ENABLED !== 'true') return;
  if (!providerBase(baseUrl)) {
    throw new MoleculerError(
      'ATProto LDP fencing requires a canonical HTTPS or loopback provider URL',
      503, 'ATPROTO_LDP_FENCE_CONFIG_INVALID'
    );
  }
  const params = ctx?.params || {};
  // O(1) URI checks: no account listing, graph traversal, network call,
  // database query, or persistent per-user state in the hot path.
  if (
    (checkResource && (
      protectedPath(params.resourceUri, baseUrl) ||
      protectedPath(params.resource?.['@id'], baseUrl) ||
      protectedPath(params.resource?.id, baseUrl) ||
      protectedPath(params.forcedResourceUri, baseUrl)
    )) ||
    (checkContainer && protectedPath(params.containerUri, baseUrl)) ||
    (protectAncestors && isPodStorageAncestor(params.containerUri, baseUrl))
  ) {
    throw new MoleculerError(
      'Managed repository identity bindings cannot be changed through the general LDP API',
      409, 'ATPROTO_MANAGED_BINDING_WRITE_FENCED'
    );
  }
}
