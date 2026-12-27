/**
 * The address the app should be opened at instead of the current one, or null when it is already there.
 *
 * The server names the app's address (CONFIG.APP_URL, the backend's SEMAPPS_FRONTEND_URL). When the app is served
 * from the backend's own address, its reads need no CORS preflight; a copy opened at an older address moves there,
 * keeping the page the person asked for. Only an HTTP(S) address with no credentials is followed.
 */
export default function canonicalAddress(
  appUrl: unknown,
  location: Pick<Location, 'origin' | 'pathname' | 'search' | 'hash'>
): string | null {
  if (typeof appUrl !== 'string' || !appUrl) return null;
  let target: URL;
  try {
    target = new URL(appUrl);
  } catch {
    return null;
  }
  if (!['https:', 'http:'].includes(target.protocol) || target.username || target.password) return null;
  if (target.origin === location.origin) return null;
  return `${target.origin}${location.pathname}${location.search}${location.hash}`;
}
