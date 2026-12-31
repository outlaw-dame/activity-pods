/**
 * The web page at a profile's own address (https://pods.example/alice).
 *
 * The address answered only with data, so a server that checks a rel="me" link had no page to read: Mastodon
 * asks for text/html and looks for a link back to its account. Threads solved this by putting rel="me" on every
 * link a person adds to their profile, with nothing for them to set up. This page does the same: the person adds
 * their Mastodon address or website to their profile, and the page links there with rel="me".
 *
 * It shows only what anyone may read without signing in, has no scripts, and asks search engines not to list it
 * (the address was not a page before, so nobody chose to have it listed). Every other kind of request, those of
 * ActivityPub servers and Solid apps among them, goes to the gateway as before.
 * Off switch: APDM_PROFILE_PAGE=false.
 */
import { shownAddress } from './shown-address.mts';
import sanitizeHtml from 'sanitize-html';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { hasActorType, normalizeLinkMetadata, normalizeNoteMetadata } from './actor-metadata.mts';
import { orderAttachments } from './actor-attachment-order.mts';
import { escapeHtml, isProfilePageEnabled, relMeAnchor } from './actor-profile-fields.mts';

type JsonRecord = Record<string, unknown>;

/** Reads a profile as someone who is not signed in; null when there is none or it is not public. */
export type PublicProfileReader = (username: string, actorUri: string) => Promise<unknown>;

export interface ProfilePageOptions {
  baseUrl: string;
  read: PublicProfileReader;
  env?: NodeJS.ProcessEnv;
  logger?: { warn?: (message: string) => void };
}

/** Answers the request and gives true, or gives false when it is for the gateway. */
export type ProfilePage = (req: IncomingMessage, res: ServerResponse) => Promise<boolean>;

const PAGE_POLICY =
  "default-src 'none'; img-src https: http:; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
const DATA_TYPES = /json|turtle|n-triples|n-quads|trig|rdf/iu;
// What SemApps allows in a username; anything else at the root is not an account.
const USERNAME = /^[a-z0-9_+-][a-z0-9_.+-]{0,127}$/u;

const asArray = (value: unknown): unknown[] => (value == null ? [] : Array.isArray(value) ? value : [value]);
/** What a person wrote, as plain text; it is escaped again where it is shown. */
const text = (value: unknown): string =>
  typeof value === 'string'
    ? sanitizeHtml(value.replace(/<(?:br|\/p|\/li|\/div)\b[^<>]*>/giu, ' $&'), {
        allowedTags: [],
        allowedAttributes: {}
      })
        .replace(/&lt;/gu, '<')
        .replace(/&gt;/gu, '>')
        .replace(/&quot;/gu, '"')
        .replace(/&amp;/gu, '&')
        .replace(/\s+/gu, ' ')
        .trim()
    : '';

/** The username whose page the request asks for, or null when it is not a request for a profile page. */
export function profilePageUsername(req: IncomingMessage, baseUrl: string): string | null {
  if (req.method !== 'GET' && req.method !== 'HEAD') return null;
  // Someone who says who they are is a server or an app, and wants the data.
  if (req.headers.authorization || req.headers.signature || req.headers['signature-input']) return null;
  const accept = req.headers.accept;
  if (typeof accept !== 'string' || !/text\/html/iu.test(accept) || DATA_TYPES.test(accept)) return null;
  let base: URL;
  let url: URL;
  try {
    base = new URL(baseUrl);
    url = new URL(req.url ?? '', base.origin);
  } catch {
    return null;
  }
  if ((req.headers.host ?? '').toLowerCase() !== base.host) return null;
  const basePath = base.pathname.endsWith('/') ? base.pathname : `${base.pathname}/`;
  if (url.origin !== base.origin || url.search || !url.pathname.startsWith(basePath)) return null;
  const username = url.pathname.slice(basePath.length);
  return USERNAME.test(username) ? username : null;
}

const imageUrl = (value: unknown): string | null => {
  for (const item of asArray(value)) {
    const url = typeof item === 'string' ? item : (item as JsonRecord | null)?.url;
    const first = asArray(url)[0];
    const href = typeof first === 'string' ? first : (first as JsonRecord | undefined)?.href;
    if (typeof href === 'string' && /^https?:\/\//iu.test(href)) return href;
  }
  return null;
};

/** The page of a public profile. */
export function renderProfilePage(actor: JsonRecord, actorUri: string): string {
  const { host } = new URL(actorUri);
  const username = text(actor.preferredUsername) || (new URL(actorUri).pathname.split('/').pop() ?? '');
  const handle = `@${shownAddress(username, host, actor.webfinger)}`;
  const name = text(asArray(actor.name)[0]) || username;
  const bio = text(asArray(actor.summary)[0]);
  const icon = imageUrl(actor.icon);
  const attachments = asArray(actor.attachment);
  const row = (label: string, value: string) => `<dt>${escapeHtml(label)}</dt><dd>${value}</dd>`;
  const rows = attachments.flatMap(item => {
    const link = normalizeLinkMetadata(item);
    if (link) return [row(link.name ?? new URL(link.href).hostname, relMeAnchor(link.href))];
    const note = normalizeNoteMetadata(item);
    return note ? [row(note.name, escapeHtml(text(note.content)))] : [];
  });
  return `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>${escapeHtml(name)} (${escapeHtml(handle)})</title>
<link rel="canonical" href="${escapeHtml(actorUri)}">
<link rel="alternate" type="application/activity+json" href="${escapeHtml(actorUri)}">
<style>
:root{color-scheme:light dark}
body{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:0 auto;padding:2rem 1.25rem;overflow-wrap:anywhere}
img{width:80px;height:80px;border-radius:50%;object-fit:cover}
h1{font-size:1.5rem;line-height:1.2;margin:.75rem 0 0}
.handle,dt{opacity:.7}
.handle{margin:.25rem 0 1rem}
dt{font-size:.875rem;margin-top:.75rem}
dd{margin:0}
</style>
</head>
<body>
<main>
${icon ? `<img src="${escapeHtml(icon)}" alt="">\n` : ''}<h1 dir="auto">${escapeHtml(name)}</h1>
<p class="handle">${escapeHtml(handle)}</p>
${bio ? `<p dir="auto">${escapeHtml(bio)}</p>\n` : ''}${rows.length ? `<dl>${rows.join('\n')}</dl>\n` : ''}</main>
</body>
</html>
`;
}

export function createProfilePage({
  baseUrl,
  read,
  env = process.env,
  logger
}: ProfilePageOptions): ProfilePage | null {
  if (!isProfilePageEnabled(env)) return null;
  const root = baseUrl.replace(/\/+$/u, '');
  return async (req, res) => {
    const username = profilePageUsername(req, baseUrl);
    if (!username) return false;
    const actorUri = `${root}/${username}`;
    let html: string;
    try {
      const actor = await read(username, actorUri);
      // A deleted account reads as a Tombstone, a private one not at all: the gateway answers those.
      if (!actor || !hasActorType(actor)) return false;
      const { id, '@id': atId } = actor as JsonRecord;
      if ((id ?? atId) !== actorUri) return false;
      html = renderProfilePage(orderAttachments(actor as JsonRecord), actorUri);
    } catch (error) {
      // A private or missing profile is an ordinary answer, and the gateway gives it.
      const code = Number((error as { code?: unknown } | null)?.code);
      if (!(code >= 400 && code < 500))
        logger?.warn?.(`[ProfilePage] Could not show a profile: ${(error as Error)?.message}`);
      return false;
    }
    if (res.headersSent || res.destroyed) return true;
    const body = Buffer.from(html, 'utf8');
    // Set first, so that applyContentIsolationHeaders keeps it and does not add its own.
    res.setHeader('Content-Security-Policy', PAGE_POLICY);
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Length': body.length,
      // The same address also answers with data, and some caches in front of a server ignore Vary.
      'Cache-Control': 'private, max-age=60',
      Vary: 'Accept',
      Link: `<${actorUri}>; rel="alternate"; type="application/activity+json"`,
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'X-Robots-Tag': 'noindex'
    });
    res.end(req.method === 'HEAD' ? undefined : body);
    return true;
  };
}
