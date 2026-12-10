const HASHTAG_HASH_RE = /^[#＃]/u;
const HASHTAG_SCAN_RE = /[#＃]([\p{L}\p{M}\p{N}\p{Pc}\u00B7\u30FB\u200C]+)/gu;
const HASHTAG_STRIP_URL_RE = /\bhttps?:\/\/[^\s<>'"]+/giu;
const HASHTAG_SEPARATOR_TRAILING_RE = /[\u00B7\u30FB\u200C]+$/gu;
const HASHTAG_INVALID_EDGE_RE = /^[^\p{L}\p{N}]|[^\p{L}\p{M}\p{N}\p{Pc}]$/u;
const HASHTAG_ALLOWED_BODY_RE = /^[\p{L}\p{M}\p{N}\p{Pc}\u00B7\u30FB\u200C]+$/u;
const HASHTAG_REQUIRES_LETTER_RE = /[\p{L}\p{M}]/u;

const PUBLIC_HASHTAG_TYPE = 'Hashtag';
const HASHTAG_LINK_SCAN_RE = /(^|[^\p{L}\p{M}\p{N}\p{Pc}\u00B7\u30FB\u200C&;/])[#＃]([\p{L}\p{M}\p{N}\p{Pc}\u00B7\u30FB\u200C]+)/gu;

type JsonRecord = Record<string, unknown>;

export interface HashtagTag {
  type: 'Hashtag';
  name: string;
  href: string | undefined;
}

export interface NormalizeHashtagOptions {
  allowMissingHash?: boolean;
}

export interface LinkifyHashtagsOptions {
  baseUrl?: unknown;
}

const toArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : value ? [value] : []);

const parseOrigin = (value: unknown): string | null => {
  if (typeof value !== 'string') return null;
  try {
    return new URL(value).origin;
  } catch {
    return null;
  }
};

export const deriveHashtagBaseUrl = (object: unknown): string | null => {
  if (!object || typeof object !== 'object') {
    return null;
  }
  const record = object as JsonRecord;

  const urlValues = toArray(record.url);
  for (const entry of urlValues) {
    if (typeof entry === 'string') {
      const origin = parseOrigin(entry);
      if (origin) return origin;
      continue;
    }
    if (entry && typeof entry === 'object' && typeof (entry as JsonRecord).href === 'string') {
      const origin = parseOrigin((entry as JsonRecord).href);
      if (origin) return origin;
    }
  }

  const idOrigin = parseOrigin(record.id);
  if (idOrigin) return idOrigin;

  const attributedTo = record.attributedTo;
  if (typeof attributedTo === 'string') {
    return parseOrigin(attributedTo);
  }
  if (attributedTo && typeof attributedTo === 'object') {
    const actor = attributedTo as JsonRecord;
    return parseOrigin(actor.id || actor['@id'] || actor.href);
  }

  return null;
};

export const buildHashtagHref = (baseUrl: unknown, hashtagBody: string): string | undefined => {
  if (!baseUrl || typeof baseUrl !== 'string') {
    return undefined;
  }
  return `${baseUrl.replace(/\/$/, '')}/tags/${encodeURIComponent(hashtagBody)}`;
};

const escapeHtml = (value: string): string =>
  value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

const stripHtml = (text: unknown): string =>
  typeof text === 'string'
    ? text
        .replace(/<[^>]*>?/gm, ' ')
        .replace(/\s+/g, ' ')
        .trim()
    : '';

// Returns html unchanged unless it is a non-empty string and baseUrl has an origin.
export const linkifyHashtagsInHtml = <T,>(html: T, { baseUrl }: LinkifyHashtagsOptions = {}): T | string => {
  if (typeof html !== 'string' || html.length === 0) {
    return html;
  }

  const origin = parseOrigin(baseUrl);
  if (!origin) return html;

  const segments = html.split(/(<[^>]+>)/g);
  let insideExcluded = 0;

  return segments
    .map(segment => {
      if (!segment) return '';
      if (segment.startsWith('<')) {
        const tagName = segment.match(/^<\/?([a-z0-9]+)/i)?.[1]?.toLowerCase();
        if (['pre', 'code', 'a'].includes(tagName as string)) {
          if (segment.startsWith('</')) {
            insideExcluded = Math.max(0, insideExcluded - 1);
          } else if (!segment.endsWith('/>')) {
            insideExcluded++;
          }
        }
        return segment;
      }

      if (insideExcluded > 0) return segment;

      return segment.replace(HASHTAG_LINK_SCAN_RE, (match: string, prefix: string, body: string) => {
        const normalized = normalizeHashtagBody(body);
        if (!normalized) {
          return match;
        }

        const href = buildHashtagHref(origin, normalized);
        if (!href) {
          return `${prefix}#${escapeHtml(body)}`;
        }

        return `${prefix}<a href="${escapeHtml(href)}" class="mention hashtag" rel="tag">#${escapeHtml(body)}</a>`;
      });
    })
    .join('');
};

const normalizeHashtagBody = (value: string): string | null => {
  const normalized = value.normalize('NFKC').replace(HASHTAG_SEPARATOR_TRAILING_RE, '');

  if (!normalized) {
    return null;
  }

  if (!HASHTAG_ALLOWED_BODY_RE.test(normalized)) {
    return null;
  }

  if (HASHTAG_INVALID_EDGE_RE.test(normalized)) {
    return null;
  }

  if (!HASHTAG_REQUIRES_LETTER_RE.test(normalized)) {
    return null;
  }

  return normalized.toLowerCase();
};

export const normalizeHashtag = (
  value: unknown,
  { allowMissingHash = false }: NormalizeHashtagOptions = {}
): string | null => {
  if (typeof value !== 'string') {
    return null;
  }

  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }

  if (HASHTAG_HASH_RE.test(trimmed)) {
    return normalizeHashtagBody(trimmed.slice(1));
  }

  if (!allowMissingHash) {
    return null;
  }

  return normalizeHashtagBody(trimmed);
};

export const extractHashtagsFromText = (text: unknown): string[] => {
  const input = stripHtml(text).replace(HASHTAG_STRIP_URL_RE, ' ');
  if (!input) {
    return [];
  }

  const hashtags = new Set<string>();
  const matches = input.matchAll(HASHTAG_SCAN_RE);

  for (const match of matches) {
    const body = match[1];
    if (!body) {
      continue;
    }
    const normalized = normalizeHashtagBody(body);
    if (normalized) {
      hashtags.add(normalized);
    }
  }

  return Array.from(hashtags);
};

export const extractHashtagsFromActivityPubTags = (tags: unknown): string[] => {
  const hashtagSet = new Set<string>();

  for (const tag of toArray(tags)) {
    if (!tag || typeof tag !== 'object') {
      continue;
    }
    const record = tag as JsonRecord;
    if (record.type !== PUBLIC_HASHTAG_TYPE || typeof record.name !== 'string') {
      continue;
    }
    const normalized = normalizeHashtag(record.name);
    if (normalized) {
      hashtagSet.add(normalized);
    }
  }

  return Array.from(hashtagSet);
};

// Returns the object unchanged, or a copy whose Hashtag tags are normalized.
export const normalizeActivityPubObjectHashtags = <T,>(object: T): T | (T & { tag: unknown[] }) => {
  if (!object || typeof object !== 'object') {
    return object;
  }
  const record = object as JsonRecord;

  const fromTags = extractHashtagsFromActivityPubTags(record.tag);
  const fromContent = extractHashtagsFromText(record.content);
  const normalizedHashtags = Array.from(new Set([...fromTags, ...fromContent]));

  if (normalizedHashtags.length === 0) {
    return object;
  }

  const existingTags = toArray(record.tag);
  const baseUrl = deriveHashtagBaseUrl(object);
  const nonHashtagTags = existingTags.filter(tag => {
    if (!tag || typeof tag !== 'object') {
      return true;
    }
    return (tag as JsonRecord).type !== PUBLIC_HASHTAG_TYPE;
  });

  const hashtagTags = normalizedHashtags.map(
    (tag): HashtagTag => ({
      type: PUBLIC_HASHTAG_TYPE,
      name: `#${escapeHtml(tag)}`,
      href: buildHashtagHref(baseUrl, tag) // buildHashtagHref already handles URI encoding
    })
  );

  return {
    ...object,
    tag: [...nonHashtagTags, ...hashtagTags]
  };
};
