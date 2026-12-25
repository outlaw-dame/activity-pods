import { hasType } from '@semapps/ldp';

type JsonRecord = Record<string, unknown>;

export interface PollOption {
  type: 'Note';
  name: string;
  replies: {
    type: 'Collection';
    totalItems: number;
  };
}

export interface NormalizePollObjectOptions {
  now?: (() => Date) | undefined;
  ensureUpdated?: boolean;
}

export interface NormalizePollActivityOptions {
  now?: (() => Date) | undefined;
}

const OBJECT_BEARING_TYPES = new Set<unknown>(['Create', 'Update']);

const isObject = (value: unknown): value is JsonRecord =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value);

const normalizeText = (value: unknown): string | null => {
  if (typeof value !== 'string') return null;
  const normalized = value.trim();
  return normalized.length > 0 ? normalized : null;
};

const normalizeDateTime = (value: unknown): string | null => {
  if (typeof value !== 'string') return null;
  const normalized = value.trim();
  if (!normalized) return null;
  const parsed = new Date(normalized);
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed.toISOString();
};

const normalizeCount = (value: unknown): number => {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return Math.max(0, Math.floor(value));
  }
  if (typeof value === 'string') {
    const parsed = Number.parseInt(value, 10);
    if (Number.isFinite(parsed)) return Math.max(0, parsed);
  }
  return 0;
};

export const isQuestion = (object: unknown): boolean => hasType(object, 'Question');

export const getActivityObject = (activity: unknown): JsonRecord | null => {
  if (!isObject(activity)) return null;
  const isWrapped = OBJECT_BEARING_TYPES.has(activity.type) || OBJECT_BEARING_TYPES.has(activity['@type']);
  if (isWrapped && isObject(activity.object)) return activity.object;
  return activity;
};

const extractVoteOptionName = (object: JsonRecord): string | null =>
  normalizeText(object.name) || normalizeText(object.option) || normalizeText(object.choice) || null;

export const isVoteNote = (object: unknown): boolean => {
  if (!isObject(object) || !hasType(object, 'Note')) return false;
  const inReplyTo = normalizeText(object.inReplyTo);
  const optionName = extractVoteOptionName(object);
  return Boolean(inReplyTo && optionName);
};

const toNormalizedPollOption = (option: unknown): PollOption | null => {
  if (typeof option === 'string') {
    const name = normalizeText(option);
    if (!name) return null;
    return {
      type: 'Note',
      name,
      replies: {
        type: 'Collection',
        totalItems: 0
      }
    };
  }

  if (!isObject(option)) return null;

  const name = normalizeText(option.name);
  if (!name) return null;

  const repliesSource: JsonRecord = isObject(option.replies) ? option.replies : {};
  const normalized: PollOption = {
    type: 'Note',
    name,
    replies: {
      type: 'Collection',
      totalItems: normalizeCount(repliesSource.totalItems)
    }
  };

  return normalized;
};

const normalizePollOptions = (
  object: JsonRecord
): { options: PollOption[]; mode: 'anyOf' | 'oneOf' } | { options: null; mode: null } => {
  const sourceOptions = Array.isArray(object.oneOf) ? object.oneOf : Array.isArray(object.anyOf) ? object.anyOf : [];

  const uniqueNames = new Set<string>();
  const options: PollOption[] = [];

  for (const sourceOption of sourceOptions) {
    const option = toNormalizedPollOption(sourceOption);
    if (!option) continue;
    if (uniqueNames.has(option.name)) continue;
    uniqueNames.add(option.name);
    options.push(option);
  }

  if (options.length === 0) {
    return {
      options: null,
      mode: null
    };
  }

  const mode: 'anyOf' | 'oneOf' = Array.isArray(object.anyOf) ? 'anyOf' : 'oneOf';
  return {
    options,
    mode
  };
};

const normalizeQuestionObject = (
  object: JsonRecord,
  { now, ensureUpdated }: { now: () => Date; ensureUpdated: boolean }
): JsonRecord => {
  if (!isQuestion(object)) return object;

  const { options, mode } = normalizePollOptions(object);
  if (!options || !mode) return object;

  const normalizedEndTime = normalizeDateTime(object.endTime);
  const normalizedClosed = normalizeDateTime(object.closed);
  const effectiveEnd = normalizedEndTime || normalizedClosed;

  const normalized: JsonRecord = { ...object };
  delete normalized.oneOf;
  delete normalized.anyOf;
  normalized[mode] = options;

  if (effectiveEnd) {
    normalized.endTime = effectiveEnd;
    normalized.closed = effectiveEnd;
  } else {
    delete normalized.endTime;
    delete normalized.closed;
  }

  if (ensureUpdated) {
    const updated = normalizeDateTime(object.updated) || now().toISOString();
    normalized.updated = updated;
  }

  return normalized;
};

const normalizeVoteObject = (object: JsonRecord): JsonRecord => {
  if (!isVoteNote(object)) return object;

  const inReplyTo = normalizeText(object.inReplyTo);
  const name = extractVoteOptionName(object);
  if (!inReplyTo || !name) return object;

  const normalized: JsonRecord = {
    ...object,
    type: 'Note',
    inReplyTo,
    name
  };

  delete normalized.content;
  delete normalized.option;
  delete normalized.choice;

  return normalized;
};

// Returns non-objects unchanged, otherwise the poll (Question) or vote (Note) normalized.
export const normalizePollObject = <T,>(object: T, options: NormalizePollObjectOptions = {}): T | JsonRecord => {
  if (!isObject(object)) return object;

  const normalizedQuestion = normalizeQuestionObject(object, {
    now: options.now || (() => new Date()),
    ensureUpdated: options.ensureUpdated === true
  });
  const normalizedVote = normalizeVoteObject(normalizedQuestion);
  return normalizedVote;
};

export const normalizePollActivity = <T,>(activity: T, options: NormalizePollActivityOptions = {}): T | JsonRecord => {
  if (!isObject(activity)) return activity;

  const isWrapped = OBJECT_BEARING_TYPES.has(activity.type) || OBJECT_BEARING_TYPES.has(activity['@type']);
  if (isWrapped && isObject(activity.object)) {
    const ensureUpdated = activity.type === 'Update' || activity['@type'] === 'Update';
    const normalizedObject = normalizePollObject(activity.object, {
      now: options.now,
      ensureUpdated
    });
    if (normalizedObject === activity.object) return activity;
    return {
      ...activity,
      object: normalizedObject
    };
  }

  return normalizePollObject(activity, {
    now: options.now
  });
};
