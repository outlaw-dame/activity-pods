import textSanitize from './text-sanitize.js';

const { cleanText } = textSanitize;

/**
 * FEP-1311: Media Attachments normalization for AP-side objects.
 *
 * Normalizes attachment items on ActivityPub Notes and Articles to comply with
 * FEP-1311, which requires:
 *   - type MUST be "Image", "Video", or "Audio" (not "Document")
 *   - url MUST be present (not href)
 *   - name SHOULD be present (alt text / caption)
 *   - mediaType SHOULD be present
 *   - width, height (images/video), duration (audio/video) SHOULD be included when known
 *   - size (bytes), digestMultibase SHOULD be included when known
 *   - focalPoint, blurhash (Mastodon extensions) are preserved when present;
 *     the camel-case `blurHash` some software sends is read as `blurhash`
 *   - Multiple media versions: url as array of Link objects is valid and preserved
 *   - presentation "gif" (utils/media-jsonld-terms.js) is kept on a Video only:
 *     an animated GIF published as a silent MP4, shown like a GIF
 *   - an Image whose mediaType is video/* (or a Video whose mediaType is
 *     image/*) is re-typed to match the bytes its mediaType names
 *
 * Non-media attachments (e.g. FEP-0ea0 payment Links, OG-preview Links from
 * LinkPreviewMiddleware) are passed through unchanged.
 */

type JsonRecord = Record<string, unknown>;

export type MediaApType = 'Image' | 'Video' | 'Audio';

const URL_RE = /^https?:\/\//i;

// MIME main type → ActivityStreams object type per FEP-1311
const MIME_MAIN_TO_AP_TYPE: Readonly<Record<string, MediaApType>> = Object.freeze({
  image: 'Image',
  video: 'Video',
  audio: 'Audio'
});

// AP types that are valid FEP-1311 media attachment types
const MEDIA_AP_TYPES = new Set<unknown>(['Image', 'Video', 'Audio']);

const IMAGE_OR_VIDEO: ReadonlySet<string> = new Set(['Image', 'Video']);

// AP types that MAY represent media if their MIME type indicates it
const CONVERTIBLE_AP_TYPES = new Set<unknown>(['Document', 'Link']);

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/**
 * Infer MIME type from a URL's file extension (query-string stripped).
 * Returns undefined when not recognized.
 *
 * @param {string} url
 * @returns {string | undefined}
 */
export const inferMimeFromUrl = (url: unknown): string | undefined => {
  if (typeof url !== 'string') return undefined;
  const path = (url.split('?')[0] as string).toLowerCase();
  if (path.endsWith('.jpg') || path.endsWith('.jpeg')) return 'image/jpeg';
  if (path.endsWith('.png')) return 'image/png';
  if (path.endsWith('.gif')) return 'image/gif';
  if (path.endsWith('.webp')) return 'image/webp';
  if (path.endsWith('.svg')) return 'image/svg+xml';
  if (path.endsWith('.avif')) return 'image/avif';
  if (path.endsWith('.mp4')) return 'video/mp4';
  if (path.endsWith('.webm')) return 'video/webm';
  if (path.endsWith('.mov')) return 'video/quicktime';
  if (path.endsWith('.ogg')) return 'audio/ogg';
  if (path.endsWith('.mp3')) return 'audio/mpeg';
  if (path.endsWith('.flac')) return 'audio/flac';
  if (path.endsWith('.wav')) return 'audio/wav';
  if (path.endsWith('.m4a')) return 'audio/mp4';
  return undefined;
};

/**
 * Map a MIME type's main component to the corresponding AP object type.
 * Returns null if the MIME type is not audio/image/video.
 *
 * @param {string | undefined} mimeType
 * @returns {'Image' | 'Video' | 'Audio' | null}
 */
export const inferApTypeFromMime = (mimeType: unknown): MediaApType | null => {
  if (typeof mimeType !== 'string') return null;
  const main = (mimeType.split('/')[0] as string).toLowerCase();
  return MIME_MAIN_TO_AP_TYPE[main] ?? null;
};

/**
 * Resolve the single canonical media URL string from a (possibly old-style) item.
 * Returns null for multi-version url arrays (handled separately).
 *
 * @param {object} item
 * @returns {string | null}
 */
const resolveSingleUrl = (item: JsonRecord): string | null => {
  if (Array.isArray(item.url)) return null; // multi-version array — keep as-is
  if (typeof item.url === 'string' && URL_RE.test(item.url)) return item.url;
  if (typeof item.href === 'string' && URL_RE.test(item.href)) return item.href;
  return null;
};

/**
 * Copy the optional FEP-1311 SHOULD fields from source to target when present.
 *
 * @param {object} src
 * @param {object} dst
 */
const copyOptionalFields = (src: JsonRecord, dst: JsonRecord, type: unknown = dst.type ?? src.type): void => {
  const normalizedAlt = resolveAttachmentAltText(src);
  if (normalizedAlt != null) dst.name = normalizedAlt;
  // Values from other servers are only kept when they are what they claim:
  // they are re-published and handed to clients, which size boxes and decode
  // placeholders with them.
  const width = toDimension(src.width);
  const height = toDimension(src.height);
  if (width != null) dst.width = width;
  if (height != null) dst.height = height;
  const duration = toDuration(src.duration);
  if (duration != null) dst.duration = duration;
  if (Number.isSafeInteger(src.size) && (src.size as number) >= 0) dst.size = src.size;
  if (typeof src.digestMultibase === 'string' && DIGEST_MULTIBASE_RE.test(src.digestMultibase)) {
    dst.digestMultibase = src.digestMultibase;
  }
  const focalPoint = toFocalPoint(src.focalPoint);
  if (focalPoint != null) dst.focalPoint = focalPoint;
  // Mastodon, Pleroma/Akkoma and Misskey write `blurhash`; accept `blurHash` too.
  const blurhash = src.blurhash ?? src.blurHash;
  if (typeof blurhash === 'string' && BLURHASH_RE.test(blurhash)) dst.blurhash = blurhash;
  // Only "gif", and only on a Video: anything else is not ours to pass on. The
  // key keeps its spelling, which the object's own @context gives a meaning.
  for (const key of PRESENTATION_KEYS) {
    if (src[key] === GIF_PRESENTATION && type === 'Video') dst[key] = GIF_PRESENTATION;
  }
  // A video's poster frame (Mastodon reads `icon` as the thumbnail): one
  // https image, as a URL or an Image with an image/* type.
  const icon = toPoster(src.icon);
  if (icon != null) dst.icon = icon;
};

const toPoster = (value: unknown): string | JsonRecord | null => {
  const candidate: unknown = Array.isArray(value) ? value[0] : value;
  if (typeof candidate === 'string') return /^https:\/\/\S+$/.test(candidate) ? candidate : null;
  if (!candidate || typeof candidate !== 'object') return null;
  const item = candidate as JsonRecord;
  if (item.type !== undefined && item.type !== 'Image') return null;
  const url = typeof item.url === 'string' ? item.url : null;
  if (!url || !/^https:\/\/\S+$/.test(url)) return null;
  const poster: JsonRecord = { type: 'Image', url };
  if (typeof item.mediaType === 'string' && /^image\/[\w.+-]+$/.test(item.mediaType)) {
    poster.mediaType = item.mediaType;
  }
  return poster;
};

const GIF_PRESENTATION = 'gif';
const PRESENTATION_KEYS = ['presentation', 'apods:presentation'];

// Mastodon allows 1,500 characters of alt text.
const MAX_ALT_TEXT = 1500;
const MAX_DIMENSION = 20_000;
// BlurHash's base-83 alphabet; 1x1 components is 6 characters, 9x9 is 166.
const BLURHASH_RE = /^[0-9A-Za-z#$%*+,\-.:;=?@[\]^_{|}~]{6,166}$/;
const DIGEST_MULTIBASE_RE = /^[zuUmMfF][0-9A-Za-z+/=_-]{8,200}$/;

const toDimension = (value: unknown): number | null => {
  const number = typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : value;
  return Number.isInteger(number) && (number as number) > 0 && (number as number) <= MAX_DIMENSION
    ? (number as number)
    : null;
};

// xsd:duration (ActivityStreams) or seconds.
const toDuration = (value: unknown): number | string | null => {
  if (typeof value === 'number') return Number.isFinite(value) && value >= 0 && value <= 86_400 * 7 ? value : null;
  if (
    typeof value === 'string' &&
    value.length <= 40 &&
    /^-?P(?!$)(\d+Y)?(\d+M)?(\d+W)?(\d+D)?(T(?=\d)(\d+H)?(\d+M)?(\d+(\.\d+)?S)?)?$/.test(value)
  ) {
    return value.startsWith('-') ? null : value;
  }
  return null;
};

// Mastodon's focal point: [x, y], each from -1 to 1.
const toFocalPoint = (value: unknown): [number, number] | null => {
  if (!Array.isArray(value) || value.length !== 2) return null;
  const [x, y] = value;
  // Numbers only: coercing an object could run (or throw from) its toString.
  if (typeof x !== 'number' || typeof y !== 'number') return null;
  return Number.isFinite(x) && Number.isFinite(y) && Math.abs(x) <= 1 && Math.abs(y) <= 1 ? [x, y] : null;
};

/**
 * Resolve a normalized alt text/caption from common AP/Mastodon aliases.
 * AP convention is `name`; Mastodon API commonly uses `description`.
 *
 * @param {object} src
 * @returns {string | null}
 */
const OPTIONAL_FIELDS = [
  'name',
  'width',
  'height',
  'duration',
  'size',
  'digestMultibase',
  'focalPoint',
  'blurhash',
  'icon',
  ...PRESENTATION_KEYS
];

/**
 * The item itself when its optional fields are already clean, otherwise a copy
 * with every other property kept and the optional fields checked as in
 * copyOptionalFields (anything that fails is dropped).
 */
const withCleanOptionalFields = (item: JsonRecord): JsonRecord => {
  const clean: JsonRecord = {};
  copyOptionalFields(item, clean);
  const hasCamelBlurhash = Object.prototype.hasOwnProperty.call(item, 'blurHash');
  const unchanged =
    !hasCamelBlurhash && OPTIONAL_FIELDS.every(key => JSON.stringify(item[key]) === JSON.stringify(clean[key]));
  if (unchanged) return item;
  const next = { ...item };
  for (const key of OPTIONAL_FIELDS) delete next[key];
  delete next.blurHash;
  return Object.assign(next, clean);
};

const resolveAttachmentAltText = (src: JsonRecord): string | null => {
  const candidates = [src?.name, src?.description, src?.alt, src?.altText, src?.alt_text, src?.summary];

  for (const value of candidates) {
    const normalized = cleanText(value, MAX_ALT_TEXT, { multiline: true });
    if (normalized) return normalized;
  }

  return null;
};

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Normalize a single attachment item to FEP-1311 format.
 *
 * Rules:
 *   - Already-typed Image/Video/Audio items: migrate `href` → `url` if needed;
 *     multi-version `url` arrays are left untouched.
 *   - Document or Link items whose mediaType or URL extension indicates media:
 *     convert type to Image/Video/Audio and use `url` instead of `href`.
 *   - Bare http/https string URLs with a recognizable media extension:
 *     promoted to a typed object with `url` and `mediaType`.
 *   - All other items (non-media Links, payment links, etc.): returned unchanged.
 *   - Truly invalid inputs (null, non-string/object, no resolvable URL):
 *     returned as-is (caller decides whether to drop).
 *
 * @param {unknown} item
 * @returns {unknown} normalized item (same reference when nothing needs changing)
 */
export const normalizeMediaAttachment = (item: unknown): unknown => {
  // ── Bare string URL ───────────────────────────────────────────────────────
  if (typeof item === 'string') {
    if (!URL_RE.test(item)) return item;
    const mime = inferMimeFromUrl(item);
    const apType = inferApTypeFromMime(mime);
    if (!apType) return item; // not a recognizable media URL, leave as-is
    const normalized: JsonRecord = { type: apType, url: item };
    if (mime) normalized.mediaType = mime;
    return normalized;
  }

  if (!item || typeof item !== 'object') return item;
  const record = item as JsonRecord;

  const existingType = record.type;

  // ── Already a FEP-1311 media type (Image / Video / Audio) ─────────────────
  if (MEDIA_AP_TYPES.has(existingType)) {
    // An Image that names video bytes (a GIF the media pipeline published as
    // an MP4, say), or a Video that names image bytes: the type follows the
    // bytes. Audio is left alone (audio is often labelled video/mp4).
    const typeOfBytes = inferApTypeFromMime(record.mediaType);
    if (
      typeof existingType === 'string' &&
      typeOfBytes != null &&
      IMAGE_OR_VIDEO.has(existingType) &&
      IMAGE_OR_VIDEO.has(typeOfBytes) &&
      typeOfBytes !== existingType
    ) {
      return normalizeMediaAttachment({ ...record, type: typeOfBytes });
    }

    // Multi-version url array is valid FEP-1311: keep its versions as they
    // are, but its alt text and sizes are checked like any other.
    if (Array.isArray(record.url)) return withCleanOptionalFields(record);

    const url = resolveSingleUrl(record);
    if (!url) return withCleanOptionalFields(record); // no resolvable URL — pass through

    const mime = record.mediaType || inferMimeFromUrl(url);
    const needsUrlFix = !record.url && record.href; // only href present
    const needsMimeFix = !record.mediaType && mime;

    if (!needsUrlFix && !needsMimeFix) return withCleanOptionalFields(record); // already conformant

    const normalized: JsonRecord = { type: existingType, url };
    if (mime) normalized.mediaType = mime;
    copyOptionalFields(record, normalized);
    return normalized;
  }

  // ── Convertible types: Document, Link ─────────────────────────────────────
  if (CONVERTIBLE_AP_TYPES.has(existingType)) {
    // Try to determine AP media type from existing MIME first
    let apType = inferApTypeFromMime(record.mediaType);

    // Fall back to inferring from the URL extension
    if (!apType) {
      const url = resolveSingleUrl(record);
      if (!url) return record; // no URL, can't determine — pass through
      apType = inferApTypeFromMime(inferMimeFromUrl(url));
    }

    if (!apType) return record; // not a media attachment — pass through unchanged

    const url = resolveSingleUrl(record);
    if (!url) return record;

    const mime = record.mediaType || inferMimeFromUrl(url);
    const normalized: JsonRecord = { type: apType, url };
    if (mime) normalized.mediaType = mime;
    copyOptionalFields(record, normalized);
    return normalized;
  }

  // ── Unknown / unrecognized type ────────────────────────────────────────────
  return item; // pass through unchanged
};

/**
 * Normalize all media attachments on an ActivityPub object (Note or Article)
 * to comply with FEP-1311.
 *
 * Non-media attachments are preserved in their original position.
 * Returns the same object reference when no attachment required changing.
 *
 * @param {object} apObject - ActivityPub object with optional `attachment` field
 * @returns {object}
 */
export const normalizeObjectMediaAttachments = <T,>(apObject: T): T | JsonRecord => {
  if (!apObject || typeof apObject !== 'object') return apObject;

  const raw = (apObject as JsonRecord).attachment;
  if (raw == null) return apObject;

  const items = Array.isArray(raw) ? raw : [raw];
  let anyChanged = false;

  const normalized = items.map(item => {
    const result = normalizeMediaAttachment(item);
    if (result !== item) anyChanged = true;
    return result;
  });

  if (!anyChanged) return apObject;

  return {
    ...(apObject as JsonRecord),
    attachment: normalized.length === 1 ? normalized[0] : normalized
  };
};
