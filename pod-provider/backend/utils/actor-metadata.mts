/**
 * FEP-fb2a: Actor metadata normalization helpers.
 *
 * Canonical metadata entries are represented as:
 *   - { type: 'Note', name, content }
 *   - { type: 'Link', href, name?, rel? }
 *
 * Backward compatibility supported for legacy Mastodon-style profile fields:
 *   - type: PropertyValue / http://schema.org#PropertyValue / https://schema.org/PropertyValue
 *   - value: value / http://schema.org#value / https://schema.org/value
 */

import { orderAttachments } from './actor-attachment-order.mts';

type JsonRecord = Record<string, unknown>;

export interface NoteMetadata {
  type: 'Note';
  name: string;
  content: string;
}

export interface LinkMetadata {
  type: 'Link';
  href: string;
  name?: string;
  rel?: string[];
}

const URL_RE = /^https?:\/\//i;
const REL_ME_TOKEN = 'me';

export const ACTOR_TYPES = new Set<unknown>(['Application', 'Group', 'Organization', 'Person', 'Service']);

export const LEGACY_PROPERTY_VALUE_TYPES = new Set([
  'PropertyValue',
  'schema:PropertyValue',
  'http://schema.org#PropertyValue',
  'https://schema.org/PropertyValue'
]);

const LEGACY_VALUE_KEYS = ['value', 'http://schema.org#value', 'https://schema.org/value'];

const toArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : value != null ? [value] : []);

const normalizeString = (value: unknown): string | null => {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  // Strip C0/C1 control chars and nulls to reduce log/storage risks.
  // eslint-disable-next-line no-control-regex
  return trimmed.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g, '');
};

const normalizeName = (value: unknown): string | null => {
  const normalized = normalizeString(value);
  if (!normalized) return null;
  return normalized.slice(0, 256);
};

const normalizeContent = (value: unknown): string | null => {
  const normalized = normalizeString(value);
  if (!normalized) return null;
  return normalized.slice(0, 5000);
};

const normalizeHref = (value: unknown): string | null => {
  const normalized = normalizeString(value);
  if (!normalized || !URL_RE.test(normalized)) return null;
  try {
    const parsed = new URL(normalized);
    if (!['http:', 'https:'].includes(parsed.protocol)) return null;
    return parsed.href;
  } catch {
    return null;
  }
};

const normalizeRel = (value: unknown): string[] | undefined => {
  const rel = toArray(value)
    .map(v => normalizeString(v))
    .filter((v): v is string => Boolean(v))
    .map(v => v.toLowerCase())
    .slice(0, 16);
  if (rel.length === 0) return undefined;
  return [...new Set(rel)];
};

const hasRelMe = (value: unknown): boolean => normalizeRel(value)?.includes(REL_ME_TOKEN) || false;

const normalizeComparableHref = (value: unknown): string | null => {
  const href = normalizeHref(value);
  if (!href) return null;

  try {
    const parsed = new URL(href);
    if (parsed.pathname !== '/') {
      parsed.pathname = parsed.pathname.replace(/\/+$/, '') || '/';
    }
    parsed.hash = '';
    return parsed.href;
  } catch {
    return href;
  }
};

const hasType = (item: unknown, type: string): boolean =>
  toArray((item as JsonRecord | null | undefined)?.type || (item as JsonRecord | null | undefined)?.['@type']).includes(
    type
  );

export const hasActorType = (object: unknown): boolean => {
  if (!object || typeof object !== 'object') return false;
  const types = toArray((object as JsonRecord).type || (object as JsonRecord)['@type']);
  return types.some(type => ACTOR_TYPES.has(type));
};

export const isLegacyPropertyValue = (item: unknown): boolean => {
  if (!item || typeof item !== 'object') return false;
  return [...LEGACY_PROPERTY_VALUE_TYPES].some(type => hasType(item, type));
};

export const normalizeNoteMetadata = (item: unknown): NoteMetadata | null => {
  if (!item || typeof item !== 'object') return null;
  if (!hasType(item, 'Note')) return null;

  const name = normalizeName((item as JsonRecord).name);
  const content = normalizeContent((item as JsonRecord).content);
  if (!name || !content) return null;

  return {
    type: 'Note',
    name,
    content
  };
};

export const normalizeLinkMetadata = (item: unknown): LinkMetadata | null => {
  if (!item || typeof item !== 'object') return null;
  if (!hasType(item, 'Link')) return null;
  const record = item as JsonRecord;

  const href = normalizeHref(record.href || record.url);
  if (!href) return null;

  const normalized: LinkMetadata = {
    type: 'Link',
    href
  };

  const name = normalizeName(record.name);
  if (name) normalized.name = name;

  const rel = normalizeRel(record.rel);
  if (rel) normalized.rel = rel;

  return normalized;
};

export const hasRelMeLinkMetadata = (actorObject: unknown): boolean => {
  if (!hasActorType(actorObject)) return false;
  return toArray((actorObject as JsonRecord).attachment).some(
    item => hasType(item, 'Link') && hasRelMe((item as JsonRecord).rel)
  );
};

export const normalizeLegacyPropertyValue = (item: unknown): NoteMetadata | null => {
  if (!isLegacyPropertyValue(item)) return null;
  const record = item as JsonRecord;

  const name = normalizeName(record.name);
  if (!name) return null;

  let legacyValue: string | null = null;
  for (const key of LEGACY_VALUE_KEYS) {
    if (key in record) {
      legacyValue = normalizeContent(record[key]);
      if (legacyValue) break;
    }
  }

  if (!legacyValue) return null;

  return {
    type: 'Note',
    name,
    content: legacyValue
  };
};

/** The address of a field whose whole value is one link, as Mastodon and our own Pods write them. */
const linkedAddress = (value: string): string | null => {
  const href = /^\s*<a\s[^>]*?href="([^"]*)"[^>]*>[^<]*<\/a>\s*$/iu.exec(value.slice(0, 5000))?.[1];
  return href
    ? normalizeComparableHref(
        href
          .replace(/&lt;/g, '<')
          .replace(/&gt;/g, '>')
          .replace(/&quot;/g, '"')
          .replace(/&#39;/g, "'")
          .replace(/&amp;/g, '&')
      )
    : null;
};

/**
 * Normalize attachment entries that represent actor metadata according to
 * FEP-fb2a while keeping non-metadata attachments untouched.
 *
 * @param {object} actorObject
 * @returns {object}
 */
export const normalizeActorMetadataAttachments = <T,>(stored: T): T | JsonRecord => {
  if (!hasActorType(stored)) return stored;
  // Entries are rebuilt below from the fields they are known to have, so their order has to be applied before.
  const actorObject = orderAttachments(stored);
  const raw = (actorObject as JsonRecord).attachment;
  if (raw == null) return actorObject;

  const items: unknown[] = Array.isArray(raw) ? raw : [raw];
  const passOne: unknown[] = [];
  const leftovers: unknown[] = [];
  const seenNames = new Set<string>();
  const seenLinks = new Set<string | null>();
  let anyChanged = false;

  for (const item of items) {
    const note = normalizeNoteMetadata(item);
    if (note) {
      passOne.push(note);
      seenNames.add(note.name.toLowerCase());
      if (note !== item) anyChanged = true;
      continue;
    }

    const link = normalizeLinkMetadata(item);
    if (link) {
      passOne.push(link);
      if (link.name) seenNames.add(link.name.toLowerCase());
      seenLinks.add(normalizeComparableHref(link.href));
      if (link !== item) anyChanged = true;
      continue;
    }

    leftovers.push(item);
  }

  for (const item of leftovers) {
    const legacy = normalizeLegacyPropertyValue(item);
    if (legacy) {
      const key = legacy.name.toLowerCase();
      // A copy of a link without a title is named after its site, so its address is what gives it away.
      const address = linkedAddress(legacy.content);
      if (!seenNames.has(key) && !(address && seenLinks.has(address))) {
        passOne.push(legacy);
        seenNames.add(key);
        anyChanged = true;
      } else {
        anyChanged = true;
      }
      continue;
    }

    passOne.push(item);
  }

  const nextAttachment = passOne.length === 1 ? passOne[0] : passOne;

  const sameLength = passOne.length === items.length;
  const sameRefs = sameLength && passOne.every((item, i) => item === items[i]);
  if (!anyChanged && sameRefs) return actorObject;

  return {
    ...(actorObject as JsonRecord),
    attachment: nextAttachment
  };
};

// Returns the actor unchanged, or a copy whose rel="me" links carry the verification results.
export const annotateActorMetadataVerification = <T,>(actorObject: T, verification: unknown): T | JsonRecord => {
  if (!hasActorType(actorObject)) return actorObject;

  const raw = (actorObject as JsonRecord).attachment;
  if (raw == null) return actorObject;

  const items: unknown[] = Array.isArray(raw) ? raw : [raw];
  const links = (verification as JsonRecord | null | undefined)?.links;
  const verificationLinks: unknown[] = Array.isArray(links) ? links : [];
  if (verificationLinks.length === 0) return actorObject;

  const resultsByHref = new Map(
    verificationLinks
      .map((item): [string | null, unknown] => [
        normalizeComparableHref((item as JsonRecord | null | undefined)?.href),
        item
      ])
      .filter(([href]) => Boolean(href))
  );

  let anyChanged = false;
  const nextItems = items.map(entry => {
    if (!entry || typeof entry !== 'object') return entry;
    const item = entry as JsonRecord;
    if (!hasType(item, 'Link') || !hasRelMe(item.rel)) return item;

    const href = normalizeComparableHref(item.href || item.url);
    const result = (href ? resultsByHref.get(href) : null) as JsonRecord | null | undefined;
    if (!result) return item;

    const verified = Boolean(result.verified);
    const verificationReason = normalizeName(result.reason);
    const verifiedAt = normalizeString(result.checkedAt);

    if (
      item.verified === verified &&
      item.verificationReason === verificationReason &&
      item.verifiedAt === verifiedAt
    ) {
      return item;
    }

    anyChanged = true;
    return {
      ...item,
      verified,
      ...(verificationReason ? { verificationReason } : {}),
      ...(verifiedAt ? { verifiedAt } : {})
    };
  });

  if (!anyChanged) return actorObject;

  return {
    ...(actorObject as JsonRecord),
    attachment: Array.isArray(raw) ? nextItems : nextItems[0]
  };
};
