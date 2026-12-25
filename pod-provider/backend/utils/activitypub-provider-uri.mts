export interface ProviderBase {
  origin: string;
  path: string;
}

export type ProviderUriMatcher = (value: unknown) => boolean;

let cachedBaseUri: unknown;
let cachedMatcher: ProviderUriMatcher | undefined;

export function normalizeProviderPath(pathname: string): string {
  const normalized = pathname.replace(/\/+$/u, '');
  return normalized.length > 0 ? normalized : '/';
}

export function parseProviderBaseUrl(baseUri: unknown): ProviderBase {
  if (typeof baseUri !== 'string' || baseUri.length === 0) {
    throw new Error('ActivityPub provider URI matcher requires a configured base URI');
  }

  let parsed: URL;
  try {
    parsed = new URL(baseUri);
  } catch {
    throw new Error('ActivityPub provider base URI must be an absolute URL');
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('ActivityPub provider base URI must use HTTP or HTTPS');
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error('ActivityPub provider base URI must not contain credentials, query, or fragment');
  }

  return {
    origin: parsed.origin,
    path: normalizeProviderPath(parsed.pathname)
  };
}

export function createProviderUriMatcher(baseUri: unknown): ProviderUriMatcher {
  const provider = parseProviderBaseUrl(baseUri);

  return value => {
    if (typeof value !== 'string' || value.length === 0) return false;

    let candidate: URL;
    try {
      candidate = new URL(value);
    } catch {
      return false;
    }

    if (!['http:', 'https:'].includes(candidate.protocol)) return false;
    if (candidate.username || candidate.password) return false;
    if (candidate.origin !== provider.origin) return false;

    if (provider.path === '/') return true;
    return candidate.pathname === provider.path || candidate.pathname.startsWith(`${provider.path}/`);
  };
}

function cachedProviderMatcher(baseUri: unknown): ProviderUriMatcher {
  if (baseUri !== cachedBaseUri || typeof cachedMatcher !== 'function') {
    const matcher = createProviderUriMatcher(baseUri);
    cachedBaseUri = baseUri;
    cachedMatcher = matcher;
    return matcher;
  }
  return cachedMatcher;
}

export function isProviderOwnedUri(value: unknown, baseUri: unknown): boolean {
  return cachedProviderMatcher(baseUri)(value);
}

export function partitionProviderUris<T>(
  values: Iterable<T> | null | undefined,
  baseUri: unknown
): { localUris: T[]; remoteUris: T[] } {
  const matcher = cachedProviderMatcher(baseUri);
  const localUris: T[] = [];
  const remoteUris: T[] = [];

  for (const value of values || []) {
    if (matcher(value)) localUris.push(value);
    else remoteUris.push(value);
  }

  return { localUris, remoteUris };
}
