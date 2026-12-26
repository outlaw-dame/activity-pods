/** A profile metadata field as the profile form edits it. */
export interface ProfileField {
  name: string;
  value: string;
  kind: 'link' | 'text';
  relMe: boolean;
  verified?: boolean;
  verificationReason?: string;
  verifiedAt?: string;
}

/** An entry of an actor's attachment list, as written here (a Link or a Note). */
export type ProfileAttachment =
  | { type: 'Link'; name: string; href: string; rel?: string[] }
  | { type: 'Note'; name: string; content: string };

/** A JSON-LD object read from a Pod or a remote server: any property may hold anything. */
type JsonObject = Record<string, unknown>;

/** A field as the profile form hands it back, before it is checked. */
type ProfileFieldInput = Partial<ProfileField> | null | undefined;

/** An Error carrying the code the profile form shows a message for. */
type CodedError = Error & { code?: string };

const LEGACY_PROPERTY_VALUE_TYPES = new Set<unknown>([
  'PropertyValue',
  'schema:PropertyValue',
  'http://schema.org#PropertyValue',
  'https://schema.org/PropertyValue'
]);

const LEGACY_VALUE_KEYS = ['value', 'http://schema.org#value', 'https://schema.org/value'];
const MAX_ATTRIBUTION_DOMAINS = 10;

const toArray = <T>(value: T | T[] | null | undefined): T[] =>
  Array.isArray(value) ? value : value != null ? [value] : [];

const normalizeString = (value: unknown): string => {
  if (typeof value !== 'string') return '';
  return value.trim();
};

const splitRel = (rel: unknown): string[] =>
  toArray(rel)
    .flatMap(value => (typeof value === 'string' ? value.split(/\s+/) : []))
    .map(value => value.trim().toLowerCase())
    .filter(Boolean);

const hasRelMe = (rel: unknown): boolean => splitRel(rel).includes('me');

const normalizeUrl = (value: unknown): string | null => {
  if (typeof value !== 'string') return null;
  try {
    const parsed = new URL(value.trim());
    if (!['http:', 'https:'].includes(parsed.protocol)) return null;
    return parsed.href;
  } catch {
    return null;
  }
};

const normalizeDomain = (value: unknown): string | null => {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;

  const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed.replace(/^\/+/, '')}`;

  try {
    const parsed = new URL(candidate);
    if (parsed.username || parsed.password || !parsed.hostname) return null;
    return parsed.hostname.toLowerCase().replace(/\.+$/, '') || null;
  } catch {
    return null;
  }
};

const extractLegacyValue = (item: JsonObject): string => {
  for (const key of LEGACY_VALUE_KEYS) {
    const value = item?.[key];
    if (typeof value === 'string' && value.trim()) {
      return value.trim();
    }
  }
  return '';
};

const inferFieldFromLegacyValue = (name: string, value: string): ProfileField => {
  const normalizedHref = normalizeUrl(value);
  if (normalizedHref) {
    return {
      name,
      value: normalizedHref,
      kind: 'link',
      relMe: /\brel\s*=\s*['"][^'"]*\bme\b/i.test(value)
    };
  }

  const anchorMatch = value.match(/href\s*=\s*['"]([^'"]+)['"]/i);
  if (anchorMatch?.[1]) {
    const href = normalizeUrl(anchorMatch[1]);
    if (href) {
      return {
        name,
        value: href,
        kind: 'link',
        relMe: /\brel\s*=\s*['"][^'"]*\bme\b/i.test(value)
      };
    }
  }

  return {
    name,
    value,
    kind: 'text',
    relMe: false
  };
};

export const attachmentToProfileField = (entry: unknown): ProfileField | null => {
  if (!entry || typeof entry !== 'object') return null;
  const item = entry as JsonObject;

  const name = normalizeString(item.name);
  if (!name) return null;

  const types = toArray<unknown>(item.type || item['@type']);

  if (types.includes('Note')) {
    const content = normalizeString(item.content);
    if (!content) return null;
    return { name, value: content, kind: 'text', relMe: false };
  }

  if (types.includes('Link')) {
    const href = normalizeUrl(item.href || item.url);
    if (!href) return null;
    return {
      name,
      value: href,
      kind: 'link',
      relMe: hasRelMe(item.rel),
      verified: Boolean(item.verified),
      verificationReason: normalizeString(item.verificationReason) || undefined,
      verifiedAt: normalizeString(item.verifiedAt) || undefined
    };
  }

  if (types.some(type => LEGACY_PROPERTY_VALUE_TYPES.has(type))) {
    const value = extractLegacyValue(item);
    if (!value) return null;
    return inferFieldFromLegacyValue(name, value);
  }

  return null;
};

export const extractProfileFields = (attachment: unknown): ProfileField[] =>
  toArray<unknown>(attachment)
    .map(attachmentToProfileField)
    .filter((field): field is ProfileField => Boolean(field));

export const createEmptyProfileField = (): ProfileField => ({
  name: '',
  value: '',
  kind: 'text',
  relMe: false
});

// Discoverable is opt-out: only an explicit false turns it off. The Pod may hand back a stored boolean as a string.
export const readDiscoverable = (actor: JsonObject | null | undefined): boolean => {
  const raw = actor?.discoverable ?? actor?.['toot:discoverable'];
  return !(raw === false || raw === 'false');
};

export const buildProfileFormDefaults = <Actor extends JsonObject>(actor: Actor | null | undefined) => ({
  ...actor,
  metadataFields: extractProfileFields(actor?.attachment),
  attributionDomains: extractAuthorAttributionDomains(actor?.attributionDomains),
  discoverable: readDiscoverable(actor)
});

export const extractAuthorAttributionDomains = (value: unknown): string[] => [
  ...new Set(
    toArray<unknown>(value)
      .map(normalizeDomain)
      .filter((domain): domain is string => Boolean(domain))
  )
];

export const normalizeAuthorAttributionDomains = (value: unknown): string[] => {
  const normalized: string[] = [];
  let invalid = false;

  for (const item of toArray<unknown>(value)) {
    if (item == null) continue;
    if (typeof item !== 'string') {
      invalid = true;
      continue;
    }

    const trimmed = item.trim();
    if (!trimmed) continue;

    const domain = normalizeDomain(trimmed);
    if (!domain) {
      invalid = true;
      continue;
    }

    normalized.push(domain);
  }

  const unique = [...new Set(normalized)];
  if (invalid) {
    const error: CodedError = new Error('Invalid author attribution domain');
    error.code = 'INVALID_AUTHOR_ATTRIBUTION_DOMAIN';
    throw error;
  }
  if (unique.length > MAX_ATTRIBUTION_DOMAINS) {
    const error: CodedError = new Error('Too many author attribution domains');
    error.code = 'TOO_MANY_AUTHOR_ATTRIBUTION_DOMAINS';
    throw error;
  }

  return unique;
};

export const mergeProfileFieldsIntoAttachment = (
  existingAttachment: unknown,
  metadataFields: ProfileFieldInput | ProfileFieldInput[]
): unknown[] => {
  const preserved = toArray<unknown>(existingAttachment).filter(item => !attachmentToProfileField(item));

  const generated = toArray<ProfileFieldInput>(metadataFields)
    .map(field => ({
      name: normalizeString(field?.name),
      value: normalizeString(field?.value),
      kind: field?.kind === 'link' ? 'link' : 'text',
      relMe: Boolean(field?.relMe)
    }))
    .filter(field => field.name && field.value)
    .map((field): ProfileAttachment => {
      if (field.kind === 'link') {
        const href = normalizeUrl(field.value);
        if (!href) {
          const error: CodedError = new Error(`Invalid URL for metadata field "${field.name}"`);
          error.code = 'INVALID_PROFILE_METADATA_URL';
          throw error;
        }

        return {
          type: 'Link',
          name: field.name,
          href,
          ...(field.relMe ? { rel: ['me'] } : {})
        };
      }

      return {
        type: 'Note',
        name: field.name,
        content: field.value
      };
    });

  return [...preserved, ...generated];
};
