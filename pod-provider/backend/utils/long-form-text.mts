import MarkdownIt from 'markdown-it';
import sanitizeHtml from 'sanitize-html';
import { deriveHashtagBaseUrl, linkifyHashtagsInHtml } from './hashtags.mts';

export const ARTICLE_TYPE = 'Article';
export const NOTE_TYPE = 'Note';

type JsonRecord = Record<string, unknown>;

type ContentKind = 'html' | 'markdown' | 'mfm';

interface LinkObject extends JsonRecord {
  type: unknown;
  href: string;
}

interface AttachmentLink extends JsonRecord {
  type: unknown;
  href?: unknown;
  id?: unknown;
  mediaType: unknown;
}

export interface MediaAttachmentLink {
  type: 'Image' | 'Video' | 'Audio';
  href: string;
  mediaType: string | undefined;
}

export const FEP_B2B8_ALLOWED_TAGS = [
  'p',
  'span',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'br',
  'a',
  'del',
  'pre',
  'code',
  'em',
  'strong',
  'b',
  'i',
  'u',
  'ul',
  'ol',
  'li',
  'blockquote',
  'img',
  'video',
  'audio',
  'source',
  'ruby',
  'rt',
  'rp'
];

export const FEP_B2B8_ALLOWED_ATTRIBUTES: Record<string, string[]> = {
  span: ['class'],
  a: ['href', 'rel', 'class'],
  ol: ['start', 'reversed'],
  li: ['value'],
  img: ['src', 'alt', 'title', 'width', 'height', 'class'],
  video: ['src', 'controls', 'loop', 'poster', 'width', 'height', 'class'],
  audio: ['src', 'controls', 'loop', 'class'],
  source: ['src', 'type']
};

const SUMMARY_ALLOWED_TAGS = [
  'p',
  'span',
  'br',
  'a',
  'em',
  'strong',
  'b',
  'i',
  'u',
  'ul',
  'ol',
  'li',
  'blockquote',
  'code'
];

const SUMMARY_ALLOWED_ATTRIBUTES: Record<string, string[]> = {
  span: ['class'],
  a: ['href', 'rel', 'class'],
  ol: ['start', 'reversed'],
  li: ['value']
};

const PREVIEW_ALLOWED_TAGS = ['p', 'span', 'br', 'em', 'strong', 'b', 'i', 'u', 'ul', 'ol', 'li', 'blockquote', 'code'];

const PREVIEW_ALLOWED_ATTRIBUTES: Record<string, string[]> = {
  span: ['class'],
  ol: ['start', 'reversed'],
  li: ['value']
};

const URL_RE = /^https?:\/\//i;
const HTTPS_RE = /^https:\/\//i;

const MARKDOWN_MEDIA_TYPES = new Set(['text/markdown', 'text/x-markdown', 'text/plain+markdown']);

const MFM_MEDIA_TYPES = new Set(['text/x.misskeymarkdown', 'text/x-misskey-markdown', 'text/mfm']);

const markdownRenderer = new MarkdownIt({
  html: true,
  linkify: true,
  breaks: true
});

const toArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : value ? [value] : []);

const safeType = (value: unknown): string => (typeof value === 'string' ? value : '');

const normalizeMediaType = (value: unknown): string =>
  typeof value === 'string' ? (value.split(';')[0] as string).trim().toLowerCase() : '';

const detectContentFormat = (object: unknown): { kind: ContentKind; value: unknown } => {
  if (!object || typeof object !== 'object') {
    return { kind: 'html', value: (object as JsonRecord | null | undefined)?.content };
  }
  const record = object as JsonRecord;

  const source = record.source && typeof record.source === 'object' ? (record.source as JsonRecord) : null;
  const sourceType = normalizeMediaType(source?.mediaType);
  const objectType = normalizeMediaType(record.mediaType);

  if (source && typeof source.content === 'string') {
    if (MFM_MEDIA_TYPES.has(sourceType)) {
      return { kind: 'mfm', value: source.content };
    }
    if (MARKDOWN_MEDIA_TYPES.has(sourceType)) {
      return { kind: 'markdown', value: source.content };
    }
  }

  if (typeof record.content === 'string') {
    if (MFM_MEDIA_TYPES.has(objectType)) {
      return { kind: 'mfm', value: record.content };
    }
    if (MARKDOWN_MEDIA_TYPES.has(objectType)) {
      return { kind: 'markdown', value: record.content };
    }
  }

  return { kind: 'html', value: record.content };
};

const preprocessMisskeyFlavoredMarkdown = (input: string): string => {
  if (typeof input !== 'string') {
    return input;
  }

  // Minimal but useful MFM support (styling operators) while staying safe.
  // $[x2 text] -> <span class="mfm-x2">text</span>
  // $[center text] -> <span class="mfm-center">text</span>
  return input.replace(/\$\[([A-Za-z0-9_-]+)\s+([^\]]+)]/g, (_all: string, op: string, text: string) => {
    const opClass = String(op)
      .toLowerCase()
      .replace(/[^a-z0-9_-]/g, '');
    return `<span class="mfm-${opClass}">${text}</span>`;
  });
};

const renderRichTextToHtml = (object: JsonRecord, raw: string, kind: ContentKind): string => {
  if (typeof raw !== 'string') {
    return raw;
  }

  let html = raw;
  if (kind === 'markdown' || kind === 'mfm') {
    const markdownInput = kind === 'mfm' ? preprocessMisskeyFlavoredMarkdown(raw) : raw;
    html = markdownRenderer.render(markdownInput);
  }

  const baseUrl = deriveHashtagBaseUrl(object);
  return linkifyHashtagsInHtml(html, { baseUrl });
};

const normalizeName = (value: string): string | undefined => {
  if (typeof value !== 'string') return value;

  const noMarkup = sanitizeHtml(value, { allowedTags: [], allowedAttributes: {} }).trim();
  if (!noMarkup) return undefined;

  // Keep stream cards compact while preserving meaningful titles.
  return noMarkup.length > 160 ? `${noMarkup.slice(0, 157)}...` : noMarkup;
};

const sanitizeSummary = (value: string): string => {
  if (typeof value !== 'string') return value;
  return sanitizeHtml(value, {
    allowedTags: SUMMARY_ALLOWED_TAGS,
    allowedAttributes: SUMMARY_ALLOWED_ATTRIBUTES,
    disallowedTagsMode: 'discard',
    allowedSchemes: ['http', 'https']
  });
};

// Sanitizes a string to the FEP-b2b8 allow-list; any other value is returned as it is.
export const sanitizeLongFormContent = <T,>(value: T): T | string => {
  if (typeof value !== 'string') return value;

  return sanitizeHtml(value, {
    allowedTags: FEP_B2B8_ALLOWED_TAGS,
    allowedAttributes: FEP_B2B8_ALLOWED_ATTRIBUTES,
    disallowedTagsMode: 'discard',
    allowedSchemes: ['http', 'https']
  });
};

const sanitizePreviewContent = (value: string): string => {
  if (typeof value !== 'string') return value;
  return sanitizeHtml(value, {
    allowedTags: PREVIEW_ALLOWED_TAGS,
    allowedAttributes: PREVIEW_ALLOWED_ATTRIBUTES,
    disallowedTagsMode: 'discard',
    allowedSchemes: ['http', 'https']
  });
};

const normalizeLinkValue = (item: unknown): string | LinkObject | null => {
  if (typeof item === 'string') {
    if (!URL_RE.test(item)) return null;
    return item;
  }

  if (!item || typeof item !== 'object') return null;
  const record = item as JsonRecord;

  if (record.type === 'Link' || record.href || record.mediaType) {
    const href = typeof record.href === 'string' && URL_RE.test(record.href) ? record.href : null;
    if (!href) return null;

    const normalized: LinkObject = { ...record, type: record.type || 'Link', href };
    return normalized;
  }

  return null;
};

const isLinkValue = (value: string | LinkObject | null): value is string | LinkObject => Boolean(value);

const hasHtmlRepresentation = (url: unknown): boolean => {
  const links = toArray(url).map(normalizeLinkValue).filter(isLinkValue);
  if (links.length === 0) return false;

  return links.some(link => {
    if (typeof link === 'string') {
      return HTTPS_RE.test(link);
    }
    return HTTPS_RE.test(link.href) && (link.mediaType === 'text/html' || !link.mediaType);
  });
};

export const normalizeArticleUrl = (url: unknown, fallbackId: unknown): unknown => {
  const normalized: (string | LinkObject)[] = toArray(url).map(normalizeLinkValue).filter(isLinkValue);

  if (normalized.length === 0 && typeof fallbackId === 'string' && HTTPS_RE.test(fallbackId)) {
    return fallbackId;
  }

  if (normalized.length === 0) {
    return url;
  }

  if (!hasHtmlRepresentation(normalized) && typeof fallbackId === 'string' && HTTPS_RE.test(fallbackId)) {
    normalized.unshift({ type: 'Link', href: fallbackId, mediaType: 'text/html' });
  }

  return normalized.length === 1 ? normalized[0] : normalized;
};

const inferMediaType = (src: unknown): string | undefined => {
  if (typeof src !== 'string') return undefined;

  const lower = src.toLowerCase();
  if (lower.endsWith('.jpg') || lower.endsWith('.jpeg')) return 'image/jpeg';
  if (lower.endsWith('.png')) return 'image/png';
  if (lower.endsWith('.gif')) return 'image/gif';
  if (lower.endsWith('.webp')) return 'image/webp';
  if (lower.endsWith('.svg')) return 'image/svg+xml';
  if (lower.endsWith('.mp4')) return 'video/mp4';
  if (lower.endsWith('.webm')) return 'video/webm';
  if (lower.endsWith('.ogg')) return 'audio/ogg';
  if (lower.endsWith('.mp3')) return 'audio/mpeg';
  return undefined;
};

export const extractMediaAttachmentLinks = (html: unknown): MediaAttachmentLink[] => {
  if (typeof html !== 'string' || html.length === 0) return [];

  const found = new Map<string, MediaAttachmentLink>();
  const mediaRe = /<(img|video|audio|source)\b[^>]*\s(?:src)=['"]([^'"]+)['"][^>]*>/gi;

  let match: RegExpExecArray | null;
  while ((match = mediaRe.exec(html)) !== null) {
    const tagName = match[1]?.toLowerCase();
    const src = match[2];

    if (!src || !URL_RE.test(src) || found.has(src)) continue;

    const type = tagName === 'img' ? 'Image' : tagName === 'video' ? 'Video' : 'Audio';
    found.set(src, {
      type,
      href: src,
      mediaType: inferMediaType(src)
    });
  }

  return Array.from(found.values());
};

const normalizeAttachment = (item: unknown): AttachmentLink | null => {
  if (typeof item === 'string') {
    if (!URL_RE.test(item)) return null;
    return { type: 'Link', href: item, mediaType: inferMediaType(item) };
  }

  if (!item || typeof item !== 'object') return null;
  const record = item as JsonRecord;

  if (typeof record.href === 'string' && URL_RE.test(record.href)) {
    return { ...record, type: record.type || 'Link', mediaType: record.mediaType || inferMediaType(record.href) };
  }

  if (typeof record.id === 'string' && URL_RE.test(record.id)) {
    return {
      ...record,
      id: record.id,
      type: record.type || 'Link',
      mediaType: record.mediaType || inferMediaType(record.id)
    };
  }

  return null;
};

const mergeAttachments = (existing: unknown, fromContent: unknown): unknown => {
  const merged: AttachmentLink[] = [];
  const seen = new Set<unknown>();

  for (const item of [...toArray(existing), ...toArray(fromContent)]) {
    const normalized = normalizeAttachment(item);
    if (!normalized) continue;

    const key = normalized.href || normalized.id;
    if (!key || seen.has(key)) continue;

    seen.add(key);
    merged.push(normalized);
  }

  if (merged.length === 0) return existing;
  return merged.length === 1 ? merged[0] : merged;
};

const toText = (value: unknown): string => {
  if (typeof value !== 'string') return '';
  return sanitizeHtml(value, { allowedTags: [], allowedAttributes: {} }).replace(/\s+/g, ' ').trim();
};

export const buildArticlePreview = (article: JsonRecord): JsonRecord | undefined => {
  if (article.preview && typeof article.preview === 'object') {
    const preview: JsonRecord = {
      ...article.preview,
      type: NOTE_TYPE
    };

    if (typeof preview.content === 'string') {
      preview.content = sanitizePreviewContent(preview.content);
    }
    if (article.image && !preview.attachment) {
      preview.attachment = article.image;
    }

    return preview;
  }

  const nameText = toText(article.name);
  const summaryText = toText(article.summary);

  if (!nameText && !summaryText) {
    return undefined;
  }

  const parts: string[] = [];
  if (nameText) parts.push(`<p><strong>${nameText}</strong></p>`);
  if (summaryText) parts.push(`<p>${summaryText}</p>`);

  const preview: JsonRecord = {
    type: NOTE_TYPE,
    content: parts.join('')
  };

  if (article.attributedTo) preview.attributedTo = article.attributedTo;
  if (article.published) preview.published = article.published;
  if (article.updated) preview.updated = article.updated;
  if (article.tag) preview.tag = article.tag;
  if (article.image) {
    preview.attachment = article.image;
  }

  return preview;
};

const isArticleType = (object: JsonRecord): boolean => {
  const type = object?.type || object?.['@type'];
  if (type === ARTICLE_TYPE) return true;
  if (Array.isArray(type)) return type.includes(ARTICLE_TYPE);
  return false;
};

// Returns non-Article values unchanged, otherwise a normalized copy of the Article.
export const normalizeArticleObject = <T,>(object: T): T | JsonRecord => {
  if (!object || typeof object !== 'object' || !isArticleType(object as JsonRecord)) {
    return object;
  }

  const next: JsonRecord = { ...(object as JsonRecord) };
  const { kind, value } = detectContentFormat(next);

  if (typeof next.name === 'string') {
    const normalizedName = normalizeName(next.name);
    if (normalizedName) next.name = normalizedName;
  }

  if (typeof next.summary === 'string') {
    next.summary = sanitizeSummary(next.summary);
  }

  if (typeof value === 'string') {
    next.content = sanitizeLongFormContent(renderRichTextToHtml(next, value, kind));
  }

  if (next.url || next.id) {
    next.url = normalizeArticleUrl(next.url, safeType(next.id));
  }

  if (typeof next.content === 'string') {
    const extractedMedia = extractMediaAttachmentLinks(next.content);
    if (extractedMedia.length > 0) {
      next.attachment = mergeAttachments(next.attachment, extractedMedia);
    }
  }

  next.preview = buildArticlePreview(next);

  return next;
};

export const normalizeLongFormActivity = <T,>(activity: T): T | JsonRecord => {
  if (!activity || typeof activity !== 'object') return activity;
  const record = activity as JsonRecord;

  const type = record.type || record['@type'];
  if (type === 'Create' || type === 'Update') {
    if (!record.object || typeof record.object !== 'object') return activity;
    return {
      ...record,
      object: normalizeArticleObject(record.object)
    };
  }

  return normalizeArticleObject(activity);
};
