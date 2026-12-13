/** Configured origins, never string prefixes, authorize post-login navigation. */
// First path segments of the app's pages (App.js routes and resource screens), as the backend's app shell
// (backend/utils/app-shell.mts) lists them.
const APP_PAGES = new Set(['', 'actor', 'apps', 'authorize', 'data', 'group', 'groups', 'i', 'initialize', 'invite',
  'location', 'login', 'network', 'profile', 'r', 'reset-password', 'settings', 'tag', 'u']);

function isAppPath(pathname) {
  return APP_PAGES.has((pathname.split('/')[1] || '').toLowerCase());
}

function sameOrigin(frontend, backendUrl) {
  try {
    return new URL(backendUrl).origin === frontend.origin;
  } catch {
    return false;
  }
}

export function resolveLoginReturn(value, { backendUrl, frontendOrigin }) {
  const fallback = { mode: 'internal', url: '/network' };
  if (typeof value !== 'string' || !value || value.length > 4096 || value !== value.trim() ||
      /[\s\\]/u.test(value) || value.startsWith('//')) return fallback;
  try {
    const frontend = new URL(frontendOrigin);
    const parsed = new URL(value, frontend.origin);
    const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname);
    if (parsed.username || parsed.password ||
        (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && loopback))) return fallback;
    if (parsed.origin === frontend.origin) {
      const internal = `${parsed.pathname}${parsed.search}${parsed.hash}`;
      // Dot-segment normalization can turn /safe/..//host into //host.
      // Recheck the exact string passed to location.href or the router.
      if (new URL(internal, frontend.origin).origin !== frontend.origin) return fallback;
      // When the app is served from the backend's own address, a path outside the app's pages (an OIDC return URL,
      // say) belongs to the backend and needs a full page load, not the app's router.
      if (!isAppPath(parsed.pathname) && sameOrigin(frontend, backendUrl)) {
        return { mode: 'external', url: parsed.href };
      }
      return { mode: 'internal', url: internal };
    }
    const backend = new URL(backendUrl);
    if (!backend.username && !backend.password && parsed.origin === backend.origin) {
      return { mode: 'external', url: parsed.href };
    }
  } catch { return fallback; }
  return fallback;
}
