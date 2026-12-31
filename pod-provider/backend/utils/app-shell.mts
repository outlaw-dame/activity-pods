/**
 * Serves the web app (the pod-provider frontend) from the backend's own address.
 *
 * Pod resources live at absolute URLs on the backend's address, so the app reads them from there. While the app is
 * served from another address, every authenticated read is a cross-origin request, and the browser sends a CORS
 * preflight before the first read of each URL. Serving the app from the backend's address makes those reads
 * same-origin, so they need no preflight.
 *
 * The frontend keeps running as its own service. The backend forwards to it the few paths that belong to the app:
 * its static files, the root, and the pages of the app when a browser navigates to them. The page names are
 * reserved usernames (config/moderation/reserved-names.json), so no Pod can live at those paths.
 *
 * Enabled by SEMAPPS_APP_SHELL_URL, the frontend service's internal URL (for example
 * http://pod-frontend.railway.internal:5001). Left unset, the backend behaves as before.
 *
 * Because the app's sign-in token then lives on the same address as files people upload to their Pods, the backend's
 * other responses carry headers that stop an uploaded file from running script there: see
 * applyContentIsolationHeaders. Those apply whether or not the app is served here.
 */
import http from 'node:http';
import { pipeline } from 'node:stream';
import https from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';

/** Files of the frontend build that sit at the root of its address. */
const APP_FILES = new Set([
  'asset-manifest.json',
  'bluesky-logo.svg',
  'index.html',
  'logo192.png',
  'logo512.png',
  'manifest.json',
  'memory-pwa.client.json'
]);

/** Folders of the frontend build. */
const APP_FOLDERS = new Set(['static', 'fonts']);

/**
 * First path segments of the app's own pages (frontend/src/App.tsx): its custom routes and the React Admin resources
 * with screens (frontend/src/resources: Actor, Location, Profile, Tag). Matched without regard to case, as usernames
 * are. Each one longer than two letters is also a reserved username.
 */
export const APP_PAGES = new Set([
  'actor',
  'apps',
  'authorize',
  'data',
  'group',
  'groups',
  'i',
  'initialize',
  'invite',
  'location',
  'login',
  'move-in',
  'network',
  'profile',
  'r',
  'reset-password',
  'settings',
  'tag',
  'u'
]);

/** Headers of the browser's request that the frontend may need. Nothing that identifies the user is forwarded. */
const FORWARDED_REQUEST_HEADERS = [
  'accept',
  'accept-encoding',
  'accept-language',
  'if-modified-since',
  'if-none-match',
  'range',
  'user-agent'
];

/** Headers that describe one connection only and must not be passed on. */
const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade'
]);

const UPSTREAM_TIMEOUT_MS = 10_000;
// Hashed file names under /static change whenever their content does, so browsers can keep them for a year.
const IMMUTABLE = 'public, max-age=31536000, immutable';

export type AppShellTarget = 'file' | 'page' | null;

function wantsHtml(req: IncomingMessage): boolean {
  return String(req.headers.accept || '')
    .toLowerCase()
    .includes('text/html');
}

function hostWithoutPort(value: string | undefined): string {
  if (!value) return '';
  try {
    return new URL(`http://${value}`).hostname.toLowerCase();
  } catch {
    return '';
  }
}

/**
 * Says whether a request belongs to the app, and how. Only GET and HEAD requests to the backend's own host qualify,
 * so a Pod's handle subdomain never serves the app.
 */
export function classifyAppShellRequest(req: IncomingMessage, baseHost: string): AppShellTarget {
  if (req.method !== 'GET' && req.method !== 'HEAD') return null;
  if (req.headers.upgrade) return null;
  if (hostWithoutPort(req.headers.host) !== baseHost) return null;

  const rawPath = String(req.url || '/').split(/[?#]/u)[0] || '/';
  // A file path that could be read as climbing out of a folder, encoded or not, is refused before URL parsing tidies
  // it. A page is forwarded as / whatever its path, so it may carry an encoded URI (/data/https%3A%2F%2F...).
  const suspicious = /(^|\/)\.\.?(\/|$)|%2e|%2f|%5c|\\/iu.test(rawPath);
  let pathname: string;
  try {
    pathname = new URL(rawPath, 'http://app.invalid').pathname;
  } catch {
    return null;
  }

  const segments = pathname.split('/');
  const first = segments[1] ?? '';

  if (pathname === '/' && !suspicious) return 'page';
  if (!suspicious && segments.length === 2 && APP_FILES.has(first)) return 'file';
  if (!suspicious && segments.length > 2 && APP_FOLDERS.has(first)) return 'file';
  // A page of the app is only served to a browser that navigates there; anything else keeps reaching the backend.
  if (APP_PAGES.has(first.toLowerCase()) && wantsHtml(req)) return 'page';
  return null;
}

export interface AppShellProxyOptions {
  baseUrl: string;
  upstreamUrl: string;
  logger?: { warn: (message: string) => void };
}

export type AppShellProxy = (req: IncomingMessage, res: ServerResponse) => boolean;

/**
 * Returns a handler that forwards the app's requests to the frontend and reports whether it took the request, or
 * null when SEMAPPS_APP_SHELL_URL is not usable.
 */
export function createAppShellProxy({ baseUrl, upstreamUrl, logger }: AppShellProxyOptions): AppShellProxy | null {
  if (!upstreamUrl) return null;
  let upstream: URL;
  let baseHost: string;
  try {
    upstream = new URL(upstreamUrl);
    baseHost = new URL(baseUrl).hostname.toLowerCase();
  } catch {
    logger?.warn('[AppShell] SEMAPPS_APP_SHELL_URL or SEMAPPS_HOME_URL is not a valid URL; the app is not served here');
    return null;
  }
  if (!['http:', 'https:'].includes(upstream.protocol) || upstream.username || upstream.password) {
    logger?.warn('[AppShell] SEMAPPS_APP_SHELL_URL must be HTTP(S) without credentials; the app is not served here');
    return null;
  }
  const client = upstream.protocol === 'https:' ? https : http;

  return (req, res) => {
    const target = classifyAppShellRequest(req, baseHost);
    if (!target) return false;

    const incoming = new URL(req.url || '/', 'http://app.invalid');
    // The frontend's static server answers every page of the app with index.html.
    const path = target === 'page' ? '/' : incoming.pathname;
    const headers: Record<string, string> = {};
    for (const name of FORWARDED_REQUEST_HEADERS) {
      const value = req.headers[name];
      if (typeof value === 'string') headers[name] = value;
    }

    const upstreamRequest = client.request(
      {
        protocol: upstream.protocol,
        hostname: upstream.hostname,
        port: upstream.port,
        method: req.method,
        path,
        headers,
        timeout: UPSTREAM_TIMEOUT_MS
      },
      upstreamResponse => {
        const status = upstreamResponse.statusCode || 502;
        for (const [name, value] of Object.entries(upstreamResponse.headers)) {
          if (value === undefined || HOP_BY_HOP.has(name.toLowerCase())) continue;
          res.setHeader(name, value);
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        if (target === 'page') {
          // Always ask for the newest app, so a release reaches people on their next visit.
          res.setHeader('Cache-Control', 'no-cache');
          res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
        } else if (status === 200 && incoming.pathname.startsWith('/static/')) {
          res.setHeader('Cache-Control', IMMUTABLE);
        }
        res.writeHead(status);
        // pipeline, not pipe: when the frontend's answer breaks off, the browser's response is closed too instead of
        // being left open.
        pipeline(upstreamResponse, res, error => {
          if (error) {
            logger?.warn(`[AppShell] The frontend's answer for ${path} broke off: ${error.message}`);
            res.destroy();
          }
        });
      }
    );
    upstreamRequest.on('timeout', () => upstreamRequest.destroy(new Error('timed out')));
    upstreamRequest.on('error', error => {
      logger?.warn(`[AppShell] Could not reach the frontend for ${path}: ${error.message}`);
      if (res.headersSent) {
        res.destroy();
        return;
      }
      res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end('The app is not available right now.');
    });
    // The browser gave up: stop fetching for it.
    res.on('close', () => {
      if (!res.writableFinished) upstreamRequest.destroy();
    });
    upstreamRequest.end();
    return true;
  };
}

/** Types a browser can run script in when it opens them as a page. */
const ACTIVE_CONTENT =
  /^\s*(text\/html|application\/xhtml\+xml|image\/svg\+xml|text\/xml|application\/xml|text\/xsl|application\/[\w.-]+\+xml)\s*(;|$)/iu;

/** Paths where the backend renders its own pages (OIDC and OAuth sign-in), not files people stored. */
function isBackendPagePath(url: string | undefined): boolean {
  const pathname = String(url || '/').split(/[?#]/u)[0] || '/';
  return pathname.startsWith('/.') || pathname === '/oauth' || pathname.startsWith('/oauth/');
}

function contentTypeOf(res: ServerResponse, headers: unknown): string {
  if (headers && typeof headers === 'object' && !Array.isArray(headers)) {
    for (const [name, value] of Object.entries(headers as Record<string, unknown>)) {
      if (name.toLowerCase() === 'content-type') return String(value);
    }
  }
  return String(res.getHeader('content-type') || '');
}

/**
 * Protects the address the app shares with Pods. A Pod can hold files people upload, HTML and SVG included. Every
 * response gets nosniff, so a file is never read as a type it was not stored as. A response that is a page a browser
 * could run script in gets Content-Security-Policy: sandbox, so it opens with no address of its own and a script in
 * it can neither run nor read the app's sign-in. A response that sets its own Content-Security-Policy keeps it, and
 * the backend's own sign-in pages are left as they are.
 */
export function applyContentIsolationHeaders(req: IncomingMessage, res: ServerResponse): void {
  if (res.headersSent) return;
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (isBackendPagePath(req.url)) return;
  const writeHead = res.writeHead;
  res.writeHead = function writeHeadWithSandbox(this: ServerResponse, ...args: unknown[]) {
    const headers = args.find((arg, index) => index > 0 && arg && typeof arg === 'object');
    if (!this.getHeader('content-security-policy') && ACTIVE_CONTENT.test(contentTypeOf(this, headers))) {
      this.setHeader('Content-Security-Policy', 'sandbox');
    }
    return (writeHead as (...a: unknown[]) => ServerResponse).apply(this, args);
  } as ServerResponse['writeHead'];
}
