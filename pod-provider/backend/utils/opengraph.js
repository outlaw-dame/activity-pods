'use strict';

const dns = require('node:dns');
const fetch = require('node-fetch');
const { isIP } = require('node:net');
const { guardedWebAgent, isPrivateIp, requestDeadline } = require('./oauth-http');
const { cleanText, decodeHtmlEntities } = require('./text-sanitize');
const { getAttributionDomains, isAuthorizedAttributionDomain } = require('./author-attribution.mts');
const { linkSafety } = require('./link-safety');

const USER_AGENT = 'ActivityPods/1.0 (+https://activitypods.org; +bot)';
const TIMEOUT_MS = 4_000;
const AUTHOR_ATTRIBUTION_TIMEOUT_MS = 3_000;
const MAX_READ_BYTES = 256_000;
const MAX_REDIRECTS = 3;
const MAX_JSON_READ_BYTES = 100_000;
const MAX_PREVIEW_AUTHORS = 4;
const ALLOW_PRIVATE_PREVIEW_FETCHES_ENV = 'ALLOW_PRIVATE_PREVIEW_FETCHES';

const asRecord = value => (value && typeof value === 'object' && !Array.isArray(value) ? value : null);

const isPrivatePreviewAllowed = () => process.env[ALLOW_PRIVATE_PREVIEW_FETCHES_ENV] === '1';

const sanitizeHttpUrl = value => {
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
const isPreviewTargetAllowed = url => {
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
const guardedFetchOptions = timeout => ({
  timeout,
  follow: MAX_REDIRECTS,
  ...(isPrivatePreviewAllowed() ? {} : { agent: guardedWebAgent })
});

/** For URLs we hand on to be fetched later (the card image): every address must be public now. */
const isPublicUrl = async value => {
  const url = sanitizeHttpUrl(value);
  if (!url) return false;
  const parsed = new URL(url);
  if (!isPreviewTargetAllowed(parsed)) return false;
  if (isPrivatePreviewAllowed()) return true;
  const host = parsed.hostname.replace(/^\[(.*)\]$/, '$1');
  if (isIP(host)) return !isPrivateIp(host);
  // The card is optional: a slow or stalled resolver drops the image instead
  // of holding up the post (dns.lookup itself has no deadline).
  let timer;
  const timedOut = new Promise(resolve => {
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

const sameHost = (value, pageUrl) => {
  try {
    return new URL(value).hostname.toLowerCase() === pageUrl.hostname.toLowerCase();
  } catch {
    return false;
  }
};

const readBodyLimited = async (stream, maxBytes) => {
  const chunks = [];
  let totalBytes = 0;

  for await (const chunk of stream) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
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
const fetchCheckedHops = async (startUrl, init, budgetMs) => {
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
    let response;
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

const fetchJsonRecord = async (url, headers) => {
  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch {
    return null;
  }

  let fetched;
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
    const parsed = JSON.parse(payload);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  } finally {
    fetched?.release();
  }
};

const extractMetaTags = html => {
  const tags = {};

  for (const metaMatch of html.matchAll(/<meta\b([^>]*?)>/gi)) {
    const attrs = metaMatch[1] ?? '';
    const keyMatch = /(?:property|name)\s*=\s*["']([^"']+)["']/i.exec(attrs);
    const valueMatch = /content\s*=\s*["']([^"']*)["']/i.exec(attrs);
    if (!keyMatch || !valueMatch) continue;

    const key = keyMatch[1].toLowerCase();
    if (key && !tags[key]) {
      tags[key] = unescapeHtml(valueMatch[1]);
    }
  }

  return tags;
};

const extractMetaTagValues = (html, key) => {
  const values = [];
  const targetKey = String(key || '').toLowerCase();

  for (const metaMatch of html.matchAll(/<meta\b([^>]*?)>/gi)) {
    const attrs = metaMatch[1] ?? '';
    const keyMatch = /(?:property|name)\s*=\s*["']([^"']+)["']/i.exec(attrs);
    const valueMatch = /content\s*=\s*["']([^"']*)["']/i.exec(attrs);
    if (!keyMatch || !valueMatch) continue;
    if (keyMatch[1].toLowerCase() !== targetKey) continue;
    values.push(unescapeHtml(valueMatch[1]));
  }

  return [...new Set(values)];
};

const extractPageTitle = html => {
  const match = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  return match ? unescapeHtml(match[1]?.trim() || '') : undefined;
};

const extractFirstHttpUrl = value => {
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

const resolveActorUrlFromWebFinger = payload => {
  const links = Array.isArray(payload?.links) ? payload.links : [];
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

const resolveProfileUrlFromWebFinger = payload => {
  const links = Array.isArray(payload?.links) ? payload.links : [];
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

const normalizeCreatorAuthority = value => {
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

const normalizeCreatorHandle = value => {
  if (!value || typeof value !== 'string') return null;
  const trimmed = value
    .trim()
    .replace(/^acct:/i, '')
    .replace(/^@/, '');
  const match = /^([^@\s]+)@([^@\s]+)$/.exec(trimmed);
  if (!match) return null;

  const username = match[1].trim();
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

const buildAuthorResolutionBaseUrls = authority => {
  const bases = [`https://${authority}`];
  if (isPrivatePreviewAllowed()) {
    bases.push(`http://${authority}`);
  }
  return bases;
};

const buildPreviewAuthorAccount = (actorDocument, creator) => {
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

const resolvePreviewAuthor = async (creator, pageHost) => {
  const fallbackBase = buildAuthorResolutionBaseUrls(creator.authority)[0];
  const fallbackUrl = new URL(`/@${encodeURIComponent(creator.username)}`, fallbackBase).toString();
  const fallback = {
    name: creator.handle,
    url: fallbackUrl,
    handle: creator.handle,
    verified: false,
    verificationState: 'claimed',
    verificationReason: 'actor_unresolved'
  };

  let jrd = null;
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

const resolvePreviewAuthors = async (pageUrl, html) => {
  const pageHost = pageUrl.hostname.toLowerCase().replace(/\.+$/, '');
  const handles = extractMetaTagValues(html, 'fediverse:creator')
    .map(normalizeCreatorHandle)
    .filter(Boolean)
    .slice(0, MAX_PREVIEW_AUTHORS);

  if (handles.length === 0) return [];

  const authors = await Promise.all(handles.map(handle => resolvePreviewAuthor(handle, pageHost)));
  return authors.filter(Boolean);
};

const parseOpenGraph = async (originalUrl, html) => {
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
  let imageCandidate = null;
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

const fetchOpenGraph = async url => {
  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch {
    return null;
  }

  // No card for (and no fetch of) a page Google lists as malware or phishing,
  // whether linked or reached by a redirect: each hop is checked first.
  let fetched;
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

const unescapeHtml = value => decodeHtmlEntities(value);

module.exports = { fetchOpenGraph, isPreviewTargetAllowed, isPublicUrl };
