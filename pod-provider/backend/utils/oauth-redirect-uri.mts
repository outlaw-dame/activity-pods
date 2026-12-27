/**
 * Which redirect URIs an OAuth client may register, following the atproto
 * OAuth spec, RFC 8252 (native apps) and Bluesky's reference provider
 * (@atproto/oauth-provider client-manager and @atproto/oauth-types).
 *
 * - Web apps (application_type "web", the default) use https URLs.
 * - Native apps (application_type "native"), such as phone apps, may also use
 *   a private-use scheme, written as the client_id's hostname in reverse order
 *   with a single slash ("com.example.app:/callback"), or a loopback http URL
 *   on 127.0.0.1 or [::1].
 * - "localhost" is refused as a hostname, and https URLs on local hostnames
 *   are refused.
 */

export class RedirectUriError extends Error {
  readonly code = 'INVALID_REDIRECT_URI';
}

export interface RedirectUriPolicy {
  /** Lets web clients use http://localhost and http://127.0.0.1 in local development. */
  allowLocalhostHttp?: boolean;
}

const LOCAL_SUFFIXES = ['.local', '.localhost', '.internal', '.test', '.example', '.invalid', '.home.arpa'];

export function isLocalHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  if (!host.includes('.')) return true;
  return LOCAL_SUFFIXES.some(suffix => host.endsWith(suffix));
}

export function isLoopbackHost(hostname: string): boolean {
  return hostname === '127.0.0.1' || hostname === '[::1]';
}

export function reverseDomain(domain: string): string {
  return domain.split('.').reverse().join('.');
}

function parse(redirectUri: string): URL {
  // A private-use scheme needs a "." before the first ":" (RFC 8252 §8.4).
  if (!redirectUri.includes(':')) throw new RedirectUriError(`Invalid redirect_uri "${redirectUri}"`);
  try {
    return new URL(redirectUri);
  } catch {
    throw new RedirectUriError(`Invalid redirect_uri "${redirectUri}"`);
  }
}

/**
 * Throws RedirectUriError when the client may not register these redirect URIs.
 * `clientId` is the https URL of the client's metadata document.
 */
export function assertRedirectUris(
  redirectUris: readonly string[],
  applicationType: unknown,
  clientId: string,
  { allowLocalhostHttp = false }: RedirectUriPolicy = {}
): void {
  const native = applicationType === 'native';
  const clientHost = new URL(clientId).hostname;

  for (const redirectUri of redirectUris) {
    const url = parse(redirectUri);

    if (url.username || url.password) {
      throw new RedirectUriError(`redirect_uri ${redirectUri} must not contain credentials`);
    }

    // As the reference provider: a loopback IP is only for native apps, over http.
    if (isLoopbackHost(url.hostname) && url.protocol !== 'http:') {
      throw new RedirectUriError(`Loopback redirect URI ${redirectUri} must use http`);
    }

    if (url.protocol === 'https:') {
      if (isLocalHostname(url.hostname) && !(allowLocalhostHttp && url.hostname === 'localhost')) {
        throw new RedirectUriError(`redirect_uri ${redirectUri} must not use a local hostname`);
      }
      continue;
    }

    if (url.protocol === 'http:') {
      if (allowLocalhostHttp && !native && (url.hostname === 'localhost' || url.hostname === '127.0.0.1')) {
        continue;
      }
      if (url.hostname === 'localhost') {
        throw new RedirectUriError(`redirect_uri ${redirectUri} must use 127.0.0.1 or [::1], not localhost`);
      }
      if (!isLoopbackHost(url.hostname)) {
        throw new RedirectUriError('Only loopback redirect URIs may use http');
      }
      if (!native) {
        throw new RedirectUriError('Loopback redirect URIs are only allowed for native apps');
      }
      continue;
    }

    if (url.protocol.slice(0, -1).includes('.')) {
      if (!native) {
        throw new RedirectUriError('Private-use URI scheme redirect URIs are only allowed for native apps');
      }
      // RFC 8252 §7.1: no naming authority, so a single slash after the scheme.
      if (redirectUri.startsWith(`${url.protocol}//`) || url.hostname || url.port) {
        throw new RedirectUriError(
          `redirect_uri ${redirectUri} must be in the form <scheme>:/<path>, with a single slash`
        );
      }
      // atproto spec: the scheme is the client_id's hostname in reverse order.
      const expected = `${reverseDomain(clientHost)}:`;
      if (url.protocol !== expected) {
        throw new RedirectUriError(
          `redirect_uri ${redirectUri} must use the client_id's hostname in reverse order (${expected})`
        );
      }
      continue;
    }

    throw new RedirectUriError(`Invalid redirect_uri scheme "${url.protocol}"`);
  }
}

/**
 * Whether a requested redirect_uri matches a registered one. Exact match, except
 * that a loopback URI registered without a port takes any port (RFC 8252 §7.3).
 */
export function redirectUriMatches(registered: string, requested: string): boolean {
  if (registered === requested) return true;
  let allowed: URL;
  let asked: URL;
  try {
    allowed = new URL(registered);
    asked = new URL(requested);
  } catch {
    return false;
  }
  // RFC 8252 §7.3's any-port rule is for http loopback redirects only.
  if (allowed.protocol !== 'http:' || !isLoopbackHost(allowed.hostname) || allowed.port) return false;
  return (
    allowed.protocol === asked.protocol &&
    allowed.hostname === asked.hostname &&
    allowed.pathname === asked.pathname &&
    allowed.search === asked.search &&
    allowed.hash === asked.hash &&
    !asked.username &&
    !asked.password
  );
}
