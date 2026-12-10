export const FOLLOWABLE_ERRORS = Object.freeze({
  OBJECT_HAS_UNKNOWN_FOLLOWERS_COLLECTION: 'OBJECT_HAS_UNKNOWN_FOLLOWERS_COLLECTION',
  MAX_RECURSION_LIMIT: 'MAX_RECURSION_LIMIT',
  TARGET_NOT_RESOLVABLE: 'TARGET_NOT_RESOLVABLE'
});

const ACTOR_TYPES: ReadonlySet<string> = new Set(['Person', 'Group', 'Organization', 'Application', 'Service']);
const DEFAULT_RECURSION_LIMIT = 1;
const MAX_RECURSION_LIMIT = 1;

type JsonRecord = Record<string, unknown>;

export type FollowableErrorCode = (typeof FOLLOWABLE_ERRORS)[keyof typeof FOLLOWABLE_ERRORS];

export interface FollowDeliveryTarget {
  inboxUri: string;
  recipientUri: string;
  recursionDepthUsed: number;
  objectId: string | null;
  followersUri: string | null;
}

export interface FollowResolutionOptions {
  recursionLimit?: unknown;
  requireFollowersCollection?: unknown;
}

const isObject = (value: unknown): value is JsonRecord =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value);

const normalizeIri = (value: unknown): string | null => {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
};

export const firstIri = (value: unknown): string | null => {
  if (typeof value === 'string') return normalizeIri(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      const iri = firstIri(item);
      if (iri) return iri;
    }
    return null;
  }
  if (isObject(value)) {
    return normalizeIri(value.id) || normalizeIri(value['@id']) || null;
  }
  return null;
};

export const getObjectType = (object: unknown): string | null => {
  if (!isObject(object)) return null;
  const type = object.type || object['@type'];
  if (typeof type === 'string') return type;
  if (Array.isArray(type)) {
    for (const entry of type) {
      if (typeof entry === 'string' && entry.trim().length > 0) {
        return entry.trim();
      }
    }
  }
  return null;
};

export const isActorType = (value: unknown): boolean => typeof value === 'string' && ACTOR_TYPES.has(value.trim());

export const normalizeRecursionLimit = (value: unknown): number => {
  if (!Number.isInteger(value)) return DEFAULT_RECURSION_LIMIT;
  if ((value as number) < 0) return 0;
  return Math.min(value as number, MAX_RECURSION_LIMIT);
};

const findInboxOnObject = (object: unknown): string | null => {
  if (!isObject(object)) return null;
  return firstIri(object.inbox) || null;
};

const resolveAttributedToRef = (object: unknown): string | null => {
  if (!isObject(object)) return null;
  return firstIri(object.attributedTo);
};

/**
 * Resolve follow delivery target from a potentially followable object.
 */
export const resolveFollowDeliveryTarget = async (
  objectToFollow: unknown,
  dereferenceByUri: (uri: string) => Promise<unknown>,
  options: FollowResolutionOptions = {}
): Promise<FollowDeliveryTarget> => {
  const recursionLimit = normalizeRecursionLimit(options.recursionLimit);
  const requireFollowersCollection = options.requireFollowersCollection !== false;

  if (!isObject(objectToFollow)) {
    throw Object.assign(new Error('Target object is not resolvable'), { code: FOLLOWABLE_ERRORS.TARGET_NOT_RESOLVABLE });
  }

  const objectId = firstIri(objectToFollow.id) || firstIri(objectToFollow['@id']) || null;
  const followersUri = firstIri(objectToFollow.followers) || null;

  if (requireFollowersCollection && !followersUri) {
    throw Object.assign(new Error('Target object has unknown followers collection'), { code: FOLLOWABLE_ERRORS.OBJECT_HAS_UNKNOWN_FOLLOWERS_COLLECTION });
  }

  const directInbox = findInboxOnObject(objectToFollow);
  if (directInbox) {
    return {
      inboxUri: directInbox,
      recipientUri: objectId || directInbox,
      recursionDepthUsed: 0,
      objectId,
      followersUri
    };
  }

  let depthRemaining = recursionLimit;
  let depthUsed = 0;
  let current: JsonRecord = objectToFollow;

  while (!findInboxOnObject(current)) {
    if (depthRemaining <= 0) {
      throw Object.assign(new Error('Maximum recursion limit reached while resolving follow inbox'), { code: FOLLOWABLE_ERRORS.MAX_RECURSION_LIMIT });
    }

    const attributedToUri = resolveAttributedToRef(current);
    if (!attributedToUri) {
      throw Object.assign(new Error('Target object is not resolvable'), { code: FOLLOWABLE_ERRORS.TARGET_NOT_RESOLVABLE });
    }

    const resolved = await dereferenceByUri(attributedToUri);
    if (!isObject(resolved)) {
      throw Object.assign(new Error('Target object is not resolvable'), { code: FOLLOWABLE_ERRORS.TARGET_NOT_RESOLVABLE });
    }

    current = resolved;
    depthRemaining -= 1;
    depthUsed += 1;
  }

  const resolvedInbox = findInboxOnObject(current) as string;
  const recipientUri =
    firstIri(current.id) || firstIri(current['@id']) || resolveAttributedToRef(objectToFollow) || resolvedInbox;

  return {
    inboxUri: resolvedInbox,
    recipientUri,
    recursionDepthUsed: depthUsed,
    objectId,
    followersUri
  };
};
