import dns from 'node:dns';
import { isIP } from 'node:net';
import fetch from 'node-fetch';
import type { RequestInit, Response } from 'node-fetch';
import { guardedWebAgent, isPrivateIp, requestDeadline } from './oauth-http.mts';
import { cleanText, decodeHtmlEntities } from './text-sanitize.mts';
import { getAttributionDomains, isAuthorizedAttributionDomain } from './author-attribution.mts';
import { linkSafety } from './link-safety.mts';

type JsonRecord = Record<string, unknown>;

interface CheckedFetch {
  response: Response;
  url: URL;
  release: () => void;
}

interface CreatorHandle {
  handle: string;
  acct: string;
  username: string;
  domain: string;
  authority: string;
}

export interface PreviewAuthorAccount {
  acct: string;
  uri: string | null;
  url: string | null;
  displayName: string;
  avatarUrl: string | null;
  attributionDomains: string[];
}

export interface PreviewAuthor {
  name: string;
  url: string;
  handle: string;
  account?: PreviewAuthorAccount;
  verified: boolean;
  verificationState: 'verified' | 'claimed';
  verificationReason: string;
}

export interface OpenGraphCard {
  uri: string;
  title: string;
  description: string | undefined;
  thumbUrl: string | undefined;
  authorName: string | undefined;
  authorUrl: string | undefined;
  authors: PreviewAuthor[] | undefined;
}

const USER_AGENT = 'ActivityPods/1.0 (+https://activitypods.org; +bot)';
const TIMEOUT_MS = 4_000;
const AUTHOR_ATTRIBUTION_TIMEOUT_MS = 3_000;
const MAX_READ_BYTES = 256_000;
const MAX_REDIRECTS = 3;
const MAX_JSON_READ_BYTES = 100_000;
const MAX_PREVIEW_AUTHORS = 4;
const ALLOW_PRIVATE_PREVIEW_FETCHES_ENV = 'ALLOW_PRIVATE_PREVIEW_FETCHES';

const asRecord = (value: unknown): JsonRecord | null =>
  value && typeof value === 'object' && !Array.isArray(value) ? (value as JsonRecord) : null;

const isPrivatePreviewAllowed = (): boolean => process.env[ALLOW_PRIVATE_PREVIEW_FETCHES_ENV] === '1';

const sanitizeHttpUrl = (value: unknown): string | null => {
  if (!value || typeof value !== 'string') return null;

  try {
    const parsed = new URL(value);
    if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.username || parsed.password) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
};

/**
 * Cheap check before a request: http(s), no userinfo, no internal names and
 * no private literal address. Names are checked again, for every address
 * they resolve to, at connect time by guardedWebAgent, on every redirect hop.
 */
export const isPreviewTargetAllowed = (url: URL): boolean => {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
  if (url.username || url.password) return false;
  if (isPrivatePreviewAllowed()) return true;
  const host = String(url.hostname || '')
    .toLowerCase()
    .replace(/^\[(.*)\]$/, '$1')
    .replace(/\.$/, '');
  if (
    !host ||
    host === 'localhost' ||
    /\.(localhost|local|internal|localdomain|home\.arpa|lan|corp|intranet)$/.test(host)
  )
    return false;
  if (isIP(host)) return !isPrivateIp(host);
  return host.includes('.');
};

const IMAGE_DNS_TIMEOUT_MS = 2000;

/** node-fetch options that keep every hop on public addresses. */
const guardedFetchOptions = (timeout: number): Pick<RequestInit, 'timeout' | 'follow' | 'agent'> => ({
  timeout,
  follow: MAX_REDIRECTS,
  ...(isPrivatePreviewAllowed() ? {} : { agent: guardedWebAgent })
});

const MAX_JSON_BYTES = 1_000_000;

/**
 * A JSON document from a public server someone names, such as a list they want to trust; never from an internal
 * address, nor from one `refuses` turns down. Both are asked again wherever it redirects to.
 */
export const fetchPublicJson = async (
  value: string,
  accept: string,
  refuses: (url: string) => Promise<boolean>
): Promise<unknown> => {
  let url = new URL(value);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    if (!isPreviewTargetAllowed(url)) throw new Error('not a public address');
    if (await refuses(url.href)) throw new Error('this provider blocks that server');
    const response = await fetch(url.href, {
      headers: { Accept: accept },
      size: MAX_JSON_BYTES,
      ...guardedFetchOptions(5000),
      redirect: 'manual'
    });
    const location = response.status >= 300 && response.status < 400 ? response.headers.get('location') : null;
    if (!location) {
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return response.json();
    }
    (response.body as unknown as { destroy?: () => void } | null)?.destroy?.();
    url = new URL(location, url);
  }
  throw new Error('too many redirects');
};

/** For URLs we hand on to be fetched later (the card image): every address must be public now. */
export const isPublicUrl = async (value: unknown): Promise<boolean> => {
  const url = sanitizeHttpUrl(value);
  if (!url) return false;
  const parsed = new URL(url);
  if (!isPreviewTargetAllowed(parsed)) return false;
  if (isPrivatePreviewAllowed()) return true;
  const host = parsed.hostname.replace(/^\[(.*)\]$/, '$1');
  if (isIP(host)) return !isPrivateIp(host);
  // The card is optional: a slow or stalled resolver drops the image instead
  // of holding up the post (dns.lookup itself has no deadline).
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timedOut = new Promise<null>(resolve => {
    timer = setTimeout(() => resolve(null), IMAGE_DNS_TIMEOUT_MS);
    timer.unref?.();
  });
  try {
    const answers = await Promise.race([dns.promises.lookup(host, { all: true, verbatim: true }), timedOut]);
    return Array.isArray(answers) && answers.length > 0 && answers.every(answer => !isPrivateIp(answer.address));
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
};

const sameHost = (value: string, pageUrl: URL): boolean => {
  try {
    return new URL(value).hostname.toLowerCase() === pageUrl.hostname.toLowerCase();
  } catch {
    return false;
  }
};

const readBodyLimited = async (stream: AsyncIterable<unknown>, maxBytes: number): Promise<string> => {
  const chunks: Buffer[] = [];
  let totalBytes = 0;

  for await (const chunk of stream) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as string);
    chunks.push(buffer);
    totalBytes += buffer.length;
    if (totalBytes >= maxBytes) break;
  }

  return Buffer.concat(chunks, Math.min(totalBytes, maxBytes)).toString('utf8');
};

/**
 * GET with redirects followed one hop at a time, each target checked before
 * it is requested: a public address (the agent checks again at connect) and
 * not a page Google lists. Returns the final response, its URL and release()
 * (call it once the body is read or dropped), or null.
 *
 * budgetMs bounds the page's own requests, the final body read included.
 * Safety lookups have their own timeout and don't count against it, so a
 * slow lookup that fails open doesn't leave the page too little time.
 */
const fetchCheckedHops = async (startUrl: URL, init: RequestInit, budgetMs: number): Promise<CheckedFetch | null> => {
  let current = startUrl;
  let remainingMs = budgetMs;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    if (current.protocol !== 'http:' && current.protocol !== 'https:') return null;
    if (current.username || current.password) return null;
    if (!isPreviewTargetAllowed(current)) return null;
    if (await linkSafety().isListed(current.toString())) return null;
    if (remainingMs <= 0) return null;
    const deadline = requestDeadline(remainingMs);
    const startedAt = Date.now();
    let response: Response;
    try {
      response = await fetch(current.toString(), { ...init, redirect: 'manual', signal: deadline.signal });
    } catch (error) {
      deadline.release();
      throw error;
    }
    const location = response.status >= 300 && response.status < 400 ? response.headers.get('location') : null;
    if (!location) return { response, url: current, release: () => deadline.release(response) };
    // Not read: aborting frees the socket.
    deadline.release(response);
    remainingMs -= Date.now() - startedAt;
    try {
      current = new URL(location, current);
    } catch {
      return null;
    }
  }
  return null;
};

const fetchJsonRecord = async (url: string, headers: Record<string, string>): Promise<JsonRecord | null> => {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(url);
  } catch {
    return null;
  }

  let fetched: CheckedFetch | null | undefined;
  try {
    fetched = await fetchCheckedHops(
      parsedUrl,
      {
        method: 'GET',
        ...guardedFetchOptions(AUTHOR_ATTRIBUTION_TIMEOUT_MS),
        headers: {
          'User-Agent': USER_AGENT,
          ...headers
        }
      },
      AUTHOR_ATTRIBUTION_TIMEOUT_MS
    );
    if (!fetched) return null;
    const { response } = fetched;

    if (!response.ok) return null;

    const payload = await readBodyLimited(response.body, MAX_JSON_READ_BYTES);
    const parsed: unknown = JSON.parse(payload);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as JsonRecord) : null;
  } catch {
    return null;
  } finally {
    fetched?.release();
  }
};

const extractMetaTags = (html: string): Record<string, string> => {
  const tags: Record<string, string> = {};

  for (const metaMatch of html.matchAll(/<meta\b([^>]*?)>/gi)) {
    const attrs = metaMatch[1] ?? '';
    const keyMatch = /(?:property|name)\s*=\s*["']([^"']+)["']/i.exec(attrs);
    const valueMatch = /content\s*=\s*["']([^"']*)["']/i.exec(attrs);
    if (!keyMatch || !valueMatch) continue;

    const key = (keyMatch[1] as string).toLowerCase();
    if (key && !tags[key]) {
      tags[key] = unescapeHtml(valueMatch[1]);
    }
  }

  return tags;
};

const extractMetaTagValues = (html: string, key: unknown): string[] => {
  const values: string[] = [];
  const targetKey = String(key || '').toLowerCase();

  for (const metaMatch of html.matchAll(/<meta\b([^>]*?)>/gi)) {
    const attrs = metaMatch[1] ?? '';
    const keyMatch = /(?:property|name)\s*=\s*["']([^"']+)["']/i.exec(attrs);
    const valueMatch = /content\s*=\s*["']([^"']*)["']/i.exec(attrs);
    if (!keyMatch || !valueMatch) continue;
    if ((keyMatch[1] as string).toLowerCase() !== targetKey) continue;
    values.push(unescapeHtml(valueMatch[1]));
  }

  return [...new Set(values)];
};

const extractPageTitle = (html: string): string | undefined => {
  const match = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  return match ? unescapeHtml(match[1]?.trim() || '') : undefined;
};

const extractFirstHttpUrl = (value: unknown): string | null => {
  if (typeof value === 'string') {
    return sanitizeHttpUrl(value);
  }

  if (Array.isArray(value)) {
    for (const item of value) {
      const resolved = extractFirstHttpUrl(item);
      if (resolved) return resolved;
    }
    return null;
  }

  const record = asRecord(value);
  if (!record) return null;

  return sanitizeHttpUrl(
    typeof record.href === 'string' ? record.href : typeof record.url === 'string' ? record.url : null
  );
};

const resolveActorUrlFromWebFinger = (payload: JsonRecord): string | null => {
  const links: unknown[] = Array.isArray(payload?.links) ? payload.links : [];
  for (const link of links) {
    const record = asRecord(link);
    if (!record || record.rel !== 'self') continue;
    const type = typeof record.type === 'string' ? record.type : '';
    if (!type.includes('activity+json') && !type.includes('ld+json')) continue;
    const href = sanitizeHttpUrl(typeof record.href === 'string' ? record.href : null);
    if (href) return href;
  }
  return null;
};

const resolveProfileUrlFromWebFinger = (payload: JsonRecord): string | null => {
  const links: unknown[] = Array.isArray(payload?.links) ? payload.links : [];
  for (const link of links) {
    const record = asRecord(link);
    if (!record) continue;
    const rel = typeof record.rel === 'string' ? record.rel : '';
    if (rel !== 'http://webfinger.net/rel/profile-page' && rel !== 'profile-page') continue;
    const href = sanitizeHttpUrl(typeof record.href === 'string' ? record.href : null);
    if (href) return href;
  }
  return null;
};

const normalizeCreatorAuthority = (value: unknown): { domain: string; authority: string } | null => {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;

  try {
    const parsed = new URL(`https://${trimmed}`);
    if (parsed.username || parsed.password || !parsed.hostname) return null;
    const domain = parsed.hostname.toLowerCase().replace(/\.+$/, '');
    if (!domain) return null;
    return {
      domain,
      authority: parsed.port ? `${domain}:${parsed.port}` : domain
    };
  } catch {
    return null;
  }
};

const normalizeCreatorHandle = (value: unknown): CreatorHandle | null => {
  if (!value || typeof value !== 'string') return null;
  const trimmed = value
    .trim()
    .replace(/^acct:/i, '')
    .replace(/^@/, '');
  const match = /^([^@\s]+)@([^@\s]+)$/.exec(trimmed);
  if (!match) return null;

  const username = (match[1] as string).trim();
  const parsedAuthority = normalizeCreatorAuthority(match[2]);
  if (!username || !parsedAuthority) return null;

  return {
    handle: `@${username}@${parsedAuthority.authority}`,
    acct: `${username}@${parsedAuthority.authority}`,
    username,
    domain: parsedAuthority.domain,
    authority: parsedAuthority.authority
  };
};

const buildAuthorResolutionBaseUrls = (authority: string): string[] => {
  const bases = [`https://${authority}`];
  if (isPrivatePreviewAllowed()) {
    bases.push(`http://${authority}`);
  }
  return bases;
};

const buildPreviewAuthorAccount = (actorDocument: JsonRecord, creator: CreatorHandle): PreviewAuthorAccount => {
  const icon = asRecord(actorDocument.icon);
  const avatarUrl = sanitizeHttpUrl(typeof icon?.url === 'string' ? icon.url : null);
  const attributionDomains = getAttributionDomains(actorDocument);

  return {
    acct: creator.acct,
    uri: sanitizeHttpUrl(typeof actorDocument.id === 'string' ? actorDocument.id : null),
    url:
      extractFirstHttpUrl(actorDocument.url) ||
      sanitizeHttpUrl(typeof actorDocument.id === 'string' ? actorDocument.id : null),
    displayName:
      typeof actorDocument.name === 'string' && actorDocument.name.trim()
        ? cleanText(actorDocument.name, 300) || creator.handle
        : creator.handle,
    avatarUrl: avatarUrl || null,
    attributionDomains
  };
};

const resolvePreviewAuthor = async (creator: CreatorHandle, pageHost: string): Promise<PreviewAuthor> => {
  const fallbackBase = buildAuthorResolutionBaseUrls(creator.authority)[0];
  const fallbackUrl = new URL(`/@${encodeURIComponent(creator.username)}`, fallbackBase).toString();
  const fallback: PreviewAuthor = {
    name: creator.handle,
    url: fallbackUrl,
    handle: creator.handle,
    verified: false,
    verificationState: 'claimed',
    verificationReason: 'actor_unresolved'
  };

  let jrd: JsonRecord | null = null;
  for (const baseUrl of buildAuthorResolutionBaseUrls(creator.authority)) {
    const webfingerUrl = new URL('/.well-known/webfinger', baseUrl);
    webfingerUrl.searchParams.set('resource', `acct:${creator.acct}`);
    if (!isPreviewTargetAllowed(webfingerUrl)) continue;

    jrd = await fetchJsonRecord(webfingerUrl.toString(), {
      Accept: 'application/jrd+json, application/json;q=0.9'
    });
    if (jrd) break;
  }
  if (!jrd) return fallback;

  const actorUrl = resolveActorUrlFromWebFinger(jrd);
  const profileUrl = resolveProfileUrlFromWebFinger(jrd) || fallbackUrl;
  if (!actorUrl) {
    return { ...fallback, url: profileUrl, verificationReason: 'actor_url_unresolved' };
  }

  const actorDocument = await fetchJsonRecord(actorUrl, {
    Accept: 'application/activity+json, application/ld+json;q=0.9, application/json;q=0.5'
  });
  if (!actorDocument) {
    return { ...fallback, url: profileUrl, verificationReason: 'actor_document_unresolved' };
  }

  const account = buildPreviewAuthorAccount(actorDocument, creator);
  const authorUrl = account.url || profileUrl;
  const authorName = account.displayName || creator.handle;
  const verified = isAuthorizedAttributionDomain(pageHost, account.attributionDomains || []);

  return {
    name: authorName,
    url: authorUrl,
    handle: creator.handle,
    account,
    verified,
    verificationState: verified ? 'verified' : 'claimed',
    verificationReason: verified ? 'domain_authorized' : 'domain_not_authorized'
  };
};

const resolvePreviewAuthors = async (pageUrl: URL, html: string): Promise<PreviewAuthor[]> => {
  const pageHost = pageUrl.hostname.toLowerCase().replace(/\.+$/, '');
  const handles = extractMetaTagValues(html, 'fediverse:creator')
    .map(normalizeCreatorHandle)
    .filter((handle): handle is CreatorHandle => Boolean(handle))
    .slice(0, MAX_PREVIEW_AUTHORS);

  if (handles.length === 0) return [];

  const authors = await Promise.all(handles.map(handle => resolvePreviewAuthor(handle, pageHost)));
  return authors.filter(Boolean);
};

const parseOpenGraph = async (originalUrl: URL, html: string): Promise<OpenGraphCard | null> => {
  const og = extractMetaTags(html);
  const title = cleanText(og['og:title'] ?? og['twitter:title'] ?? extractPageTitle(html), 300);
  if (!title) return null;

  const fallbackUri = sanitizeHttpUrl(originalUrl.toString());
  if (!fallbackUri) return null;

  const authors = await resolvePreviewAuthors(originalUrl, html);
  const primaryAuthor = authors[0];

  // og:url may only name a page on the site fetched; the image must be on a
  // public address (the pod and the media pipeline fetch it later).
  const declaredUri = sanitizeHttpUrl(og['og:url']);
  let imageCandidate: string | null = null;
  try {
    const rawImage = og['og:image'] ?? og['twitter:image'];
    imageCandidate = rawImage ? sanitizeHttpUrl(new URL(rawImage, originalUrl).toString()) : null;
  } catch {
    imageCandidate = null;
  }
  const thumbUrl = imageCandidate && (await isPublicUrl(imageCandidate)) ? imageCandidate : undefined;

  return {
    uri: declaredUri && sameHost(declaredUri, originalUrl) ? declaredUri : fallbackUri,
    title,
    description: cleanText(og['og:description'] ?? og['twitter:description'] ?? og.description, 1000, {
      multiline: true
    }),
    thumbUrl,
    authorName: primaryAuthor?.name,
    authorUrl: primaryAuthor?.url,
    authors: authors.length > 0 ? authors : undefined
  };
};

export const fetchOpenGraph = async (url: unknown): Promise<OpenGraphCard | null> => {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(url as string);
  } catch {
    return null;
  }

  // No card for (and no fetch of) a page Google lists as malware or phishing,
  // whether linked or reached by a redirect: each hop is checked first.
  let fetched: CheckedFetch | null | undefined;
  try {
    fetched = await fetchCheckedHops(
      parsedUrl,
      {
        method: 'GET',
        ...guardedFetchOptions(TIMEOUT_MS),
        headers: {
          'User-Agent': USER_AGENT,
          Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5'
        }
      },
      TIMEOUT_MS
    );
    if (!fetched) return null;
    const { response, url: pageUrl } = fetched;

    if (!response.ok) return null;

    const contentType = response.headers.get('content-type') || '';
    if (!contentType.includes('text/html') && !contentType.includes('application/xhtml+xml')) {
      return null;
    }

    const html = await readBodyLimited(response.body, MAX_READ_BYTES);
    return parseOpenGraph(pageUrl, html);
  } catch {
    return null;
  } finally {
    fetched?.release();
  }
};

const unescapeHtml = (value: unknown): string => decodeHtmlEntities(value);
