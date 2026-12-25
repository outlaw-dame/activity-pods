/**
 * One cleaner for text from other servers and web pages (card titles and
 * descriptions, alt text, author names): NFC; control characters (C0, C1,
 * DEL) and bidirectional overrides, embeddings and isolates removed (they
 * reorder what a reader sees, e.g. to disguise a domain); cut on a grapheme
 * boundary so an emoji or accented letter is never split. Same rules as the
 * sidecar's utils/textSanitize.ts.
 */
// eslint-disable-next-line no-control-regex -- stripping control characters is the point
const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;
const BIDI = /[\u202A-\u202E\u2066-\u2069]/g;
const segmenter: Intl.Segmenter | null =
  typeof Intl !== 'undefined' && 'Segmenter' in Intl
    ? new Intl.Segmenter(undefined, { granularity: 'grapheme' })
    : null;

export function truncateGraphemes(text: string, max: number): string {
  if (max <= 0) return '';
  if (text.length <= max) return text;
  if (!segmenter) return Array.from(text).slice(0, max).join('');
  let out = '';
  let count = 0;
  for (const { segment } of segmenter.segment(text)) {
    if (count >= max) break;
    out += segment;
    count += 1;
  }
  return out;
}

export function cleanText(
  value: unknown,
  max: number,
  { multiline = false }: { multiline?: boolean } = {}
): string | undefined {
  if (typeof value !== 'string') return undefined;
  let text = value.normalize('NFC').replace(BIDI, '');
  text = multiline
    ? text
        .replace(/\r\n?/g, '\n')
        .replace(CONTROL, '')
        .replace(/[ \t\u00A0]+/g, ' ')
        .replace(/\n{3,}/g, '\n\n')
    : text
        .replace(/[\r\n\t]+/g, ' ')
        .replace(CONTROL, '')
        .replace(/\s+/g, ' ');
  text = truncateGraphemes(text.trim(), max).trim();
  return text.length > 0 ? text : undefined;
}

/** Decodes HTML character references; bad ones become U+FFFD instead of throwing. */
export function decodeHtmlEntities(value: unknown): string {
  return String(value || '').replace(
    /&(#x[0-9a-f]{1,8}|#[0-9]{1,10}|amp|lt|gt|quot|apos|nbsp);/gi,
    (_match: string, entity: string) => {
      const lower = entity.toLowerCase();
      if (lower.startsWith('#')) {
        const code = lower.startsWith('#x') ? Number.parseInt(lower.slice(2), 16) : Number.parseInt(lower.slice(1), 10);
        return Number.isInteger(code) && code > 0 && code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff)
          ? String.fromCodePoint(code)
          : '�';
      }
      return ({ amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' } as Record<string, string>)[lower] ?? '';
    }
  );
}
