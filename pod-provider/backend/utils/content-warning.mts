import sanitizeHtml from 'sanitize-html';

const NORMALIZABLE_TYPES = new Set(['Note', 'Article', 'Page']);

type JsonRecord = Record<string, unknown>;

const toArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : value ? [value] : []);

const hasType = (value: unknown, type: string): boolean => toArray(value).includes(type);

export const supportsContentWarning = (object: unknown): boolean => {
  if (!object || typeof object !== 'object') return false;
  return [...NORMALIZABLE_TYPES].some(type =>
    hasType((object as JsonRecord).type || (object as JsonRecord)['@type'], type)
  );
};

export const sanitizeWarningText = (value: unknown): string | undefined => {
  if (typeof value !== 'string') return undefined;

  // CW / spoiler text should be plain text for broad compatibility.
  const plain = sanitizeHtml(value, { allowedTags: [], allowedAttributes: {} }).replace(/\s+/g, ' ').trim();

  if (!plain) return undefined;
  return plain.length > 500 ? `${plain.slice(0, 497)}...` : plain;
};

const readExplicitWarningAlias = (object: JsonRecord): string | undefined => {
  const candidates = [
    object.spoiler_text,
    object.spoilerText,
    object.contentWarning,
    object.content_warning,
    object.cw
  ];

  for (const value of candidates) {
    const normalized = sanitizeWarningText(value);
    if (normalized) return normalized;
  }

  return undefined;
};

const readSummaryWarning = (object: JsonRecord): string | undefined => sanitizeWarningText(object.summary);

const readExplicitSensitive = (object: JsonRecord): boolean | undefined => {
  if (typeof object.sensitive === 'boolean') return object.sensitive;
  if (typeof object.nsfw === 'boolean') return object.nsfw;
  return undefined;
};

export interface CanonicalWarning {
  summary: string | undefined;
  sensitive: boolean | undefined;
}

export const deriveCanonicalWarningAndSensitive = (object: JsonRecord): CanonicalWarning => {
  const aliasWarning = readExplicitWarningAlias(object);
  const summaryWarning = readSummaryWarning(object);
  const explicitSensitive = readExplicitSensitive(object);

  // Alias fields represent explicit user intent for CW and should win over summary.
  const summary = aliasWarning ?? summaryWarning;

  // We only infer sensitive=true from explicit CW aliases, not from summary alone,
  // because Article/Page summary can be a plain abstract.
  let sensitive = explicitSensitive;
  if (typeof sensitive !== 'boolean' && aliasWarning) {
    sensitive = true;
  }

  return { summary, sensitive };
};

const stripAliasFields = (object: JsonRecord): JsonRecord => {
  const next = { ...object };
  delete next.spoiler_text;
  delete next.spoilerText;
  delete next.contentWarning;
  delete next.content_warning;
  delete next.cw;
  delete next.nsfw;
  return next;
};

export const normalizeObjectContentWarning = <T,>(input: T): T => {
  if (!supportsContentWarning(input)) return input;
  const object = input as JsonRecord;

  const { summary, sensitive } = deriveCanonicalWarningAndSensitive(object);

  // No canonicalization needed and no aliases present.
  if (
    summary === object.summary &&
    (typeof sensitive !== 'boolean' || sensitive === object.sensitive) &&
    object.spoiler_text == null &&
    object.spoilerText == null &&
    object.contentWarning == null &&
    object.content_warning == null &&
    object.cw == null &&
    object.nsfw == null
  ) {
    return input;
  }

  const next = stripAliasFields(object);

  if (summary) {
    next.summary = summary;
  } else if (typeof next.summary === 'string' && !sanitizeWarningText(next.summary)) {
    delete next.summary;
  }

  if (typeof sensitive === 'boolean') {
    next.sensitive = sensitive;
  }

  return next as T;
};

export const normalizeActivityContentWarning = <T,>(input: T): T => {
  if (!input || typeof input !== 'object') return input;
  const activity = input as JsonRecord;

  const type = activity.type || activity['@type'];
  if (type === 'Create' || type === 'Update') {
    if (!activity.object || typeof activity.object !== 'object') return input;

    const normalizedObject = normalizeObjectContentWarning(activity.object);
    if (normalizedObject === activity.object) return input;
    return { ...activity, object: normalizedObject } as T;
  }

  return normalizeObjectContentWarning(input);
};
