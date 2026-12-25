/**
 * FEP-268d: Search consent signals for objects
 * https://w3id.org/fep/268d
 *
 * Implements the searchableBy property as defined in FEP-268d and its
 * interaction with FEP-5feb (toot:indexable).
 *
 * Public API:
 *   getSearchableBy(object) → string[]
 *   getIndexableValue(actor) → boolean | null
 *   isSearchableBy(object, actorUri, opts?) → boolean
 *   injectSearchableBy(object, searchableBy) → object
 *   normalizeSearchableByForOutput(searchableBy) → string | string[] | undefined
 *   resolvePublicSearchConsent(object, opts?) → consent descriptor
 *   normalizeActorSearchConsentForOutput(actor) → actor with normalized fields
 */

import { extractHashtagsFromActivityPubTags, extractHashtagsFromText } from './hashtags.mts';

type JsonRecord = Record<string, unknown>;

export type SearchConsentSource = 'object_searchableBy' | 'actor_searchableBy' | 'actor_indexable' | 'none';

export interface PublicSearchConsent {
  raw: string[];
  isPublic: boolean;
  explicitlySet: boolean;
  source: SearchConsentSource;
  objectSearchableBy: string[];
  actorSearchableBy: string[];
  actorIndexable: boolean | null;
  actorIndexableExplicit: boolean;
  actorDiscoverable?: boolean | null;
  policyOptOut?: boolean;
  /** The author's profile could not be read just now: their choice is unknown, not refused. */
  unresolved?: boolean;
  /**
   * The post may be found by its hashtags even though its author's account is out of search, as on Mastodon. Only
   * true when the author's profile was read and neither it nor the post opts out by tag, noindex or a narrower
   * searchableBy of the post's own. The sidecar cannot tell this from policyOptOut, which also covers account search.
   */
  hashtagDiscoverable?: boolean;
}

export interface PublicSearchConsentOptions {
  attributedToActor?: unknown;
  /** A provider-owned local actor lookup is required for global indexing. */
  localActor?: boolean;
  /** The lookup of the author's profile failed, as opposed to finding none. */
  actorUnavailable?: boolean;
}

export interface IsSearchableByOptions {
  searchingActorFollowersUri?: string | null;
  attributedToActor?: unknown;
}

export const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const AS_PUBLIC_ALIASES = new Set([AS_PUBLIC, 'as:Public', 'Public']);
export const FEP_268D_CONTEXT = 'https://w3id.org/fep/268d';
const FEDIBIRD_NS = 'http://fedibird.com/ns#';
export const SEARCHABLE_BY_IRI = `${FEDIBIRD_NS}searchableBy`;
export const TOOT_INDEXABLE_IRI = 'http://joinmastodon.org/ns#indexable';
export const TOOT_INDEXABLE_SHORT = 'toot:indexable';
export const TOOT_CONTEXT = {
  toot: 'http://joinmastodon.org/ns#',
  indexable: TOOT_INDEXABLE_SHORT,
  discoverable: 'toot:discoverable'
};

export const toArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : value != null ? [value] : []);

const asRecord = (value: unknown): JsonRecord | null =>
  value && typeof value === 'object' && !Array.isArray(value) ? (value as JsonRecord) : null;

const expandIri = (iri: unknown): string | null => {
  if (!iri || typeof iri !== 'string') return null;
  const trimmed = iri.trim();
  if (!trimmed) return null;
  if (AS_PUBLIC_ALIASES.has(trimmed)) return AS_PUBLIC;
  return trimmed;
};

const unique = <V,>(values: V[]): V[] => [...new Set(values)];

export const resolveSearchableBy = (rawValue: unknown): string[] => {
  if (rawValue == null || (Array.isArray(rawValue) && rawValue.length === 0)) {
    return [];
  }

  return unique(
    toArray(rawValue)
      .map(item => {
        if (typeof item === 'string') {
          return expandIri(item);
        }

        const record = asRecord(item);
        if (!record) return null;
        return expandIri(record.id || record['@id'] || record.href);
      })
      .filter((uri): uri is string => Boolean(uri))
  );
};

const extractSearchableByRaw = (object: unknown): unknown => {
  const record = asRecord(object);
  if (!record) return undefined;
  if (Object.prototype.hasOwnProperty.call(record, 'searchableBy')) return record.searchableBy;
  if (Object.prototype.hasOwnProperty.call(record, SEARCHABLE_BY_IRI)) return record[SEARCHABLE_BY_IRI];
  return undefined;
};

export const getSearchableBy = (object: unknown): string[] => resolveSearchableBy(extractSearchableByRaw(object));

export const getIndexableValue = (actor: unknown): boolean | null => {
  const record = asRecord(actor);
  if (!record) return null;

  const raw = record.indexable ?? record[TOOT_INDEXABLE_IRI] ?? record[TOOT_INDEXABLE_SHORT] ?? null;

  if (typeof raw === 'boolean') return raw;
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  return null;
};

export const TOOT_DISCOVERABLE_IRI = 'http://joinmastodon.org/ns#discoverable';
export const TOOT_DISCOVERABLE_SHORT = 'toot:discoverable';

/** The actor's toot:discoverable, or null when it does not say. */
export const getDiscoverableValue = (actor: unknown): boolean | null => {
  const record = asRecord(actor);
  if (!record) return null;

  const raw = record.discoverable ?? record[TOOT_DISCOVERABLE_IRI] ?? record[TOOT_DISCOVERABLE_SHORT] ?? null;

  if (typeof raw === 'boolean') return raw;
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  return null;
};

const isActorIncludedIn = (searchableByUris: string[], actorUri: unknown, actorFollowersUri: unknown): boolean => {
  for (const uri of searchableByUris) {
    if (uri === AS_PUBLIC) return true;
    if (uri === actorUri) return true;
    if (actorFollowersUri && uri === actorFollowersUri) return true;
  }
  return false;
};

export const isPublicAddressed = (object: unknown): boolean => {
  const record = asRecord(object);
  if (!record) return false;

  return ['to', 'cc'].some(field =>
    toArray(record[field]).some(entry => {
      if (typeof entry === 'string') {
        return expandIri(entry) === AS_PUBLIC;
      }

      const node = asRecord(entry);
      return expandIri(node?.id || node?.['@id'] || node?.href) === AS_PUBLIC;
    })
  );
};

const includesPublic = (searchableBy: string[]): boolean => searchableBy.includes(AS_PUBLIC);
// The same tags the sidecar honours (SEARCH_OPTOUT_TAGS there): it never sees a local author's bio, so a tag
// missing here would not be respected.
const SEARCH_OPTOUT_TAGS = new Set([
  'noai', 'noindex', 'noindexing', 'nocrawl', 'nocrawling', 'noscrape', 'noscraping',
  'nobot', 'nobots', 'robotstxt', 'nollm', 'nollms', 'nosearch'
]);
const isFalse = (value: unknown): boolean => value === false || value === 'false';

/**
 * Local global-index policy only. Do not alter permissioned personal search.
 * ignoreIndexable: read only the tags and noindex, for an author whose post states its own searchableBy, which
 * FEP-268d puts above the account's indexable.
 */
export const hasPublicSearchOptOut = (value: unknown, opts: { ignoreIndexable?: boolean } = {}): boolean => {
  const record = asRecord(value);
  if (!record) return false;
  if (record.noindex === true || record.noindex === 'true' ||
      (opts.ignoreIndexable !== true &&
        [record.indexable, record[TOOT_INDEXABLE_IRI], record[TOOT_INDEXABLE_SHORT]].some(isFalse))) return true;
  const tags = extractHashtagsFromActivityPubTags(record.tag);
  for (const field of ['summary', 'content', 'name']) tags.push(...extractHashtagsFromText(record[field]));
  return tags.some(tag => SEARCH_OPTOUT_TAGS.has(tag));
};

const allowsHashtagDiscovery = (object: unknown, actor: JsonRecord | null): boolean => {
  const own = getSearchableBy(object);
  return actor !== null && (own.length === 0 || includesPublic(own)) &&
    !hasPublicSearchOptOut(object) && !hasPublicSearchOptOut(actor, { ignoreIndexable: true });
};

export const resolvePublicSearchConsent = (
  object: unknown,
  opts: PublicSearchConsentOptions = {}
): PublicSearchConsent => {
  const consent = resolveSearchConsent(object, opts);
  return allowsHashtagDiscovery(object, asRecord(opts.attributedToActor))
    ? { ...consent, hashtagDiscoverable: true }
    : consent;
};

const resolveSearchConsent = (
  object: unknown,
  opts: PublicSearchConsentOptions
): PublicSearchConsent => {
  const objectSearchableBy = getSearchableBy(object);
  const actor = asRecord(opts.attributedToActor);
  const actorSearchableBy = getSearchableBy(actor);
  const actorIndexable = getIndexableValue(actor);
  const actorDiscoverable = getDiscoverableValue(actor);
  // The Discoverable switch is this provider's account setting for search, so a post's own choice goes before it
  // too. Relays still leave the author out (actorDiscoverable).
  const postGrantsSearch = includesPublic(objectSearchableBy);
  const localDiscoveryDisabled = opts.localActor === true && !!actor && !postGrantsSearch &&
    [actor.discoverable, actor[TOOT_DISCOVERABLE_IRI], actor[TOOT_DISCOVERABLE_SHORT]].some(isFalse);
  const optOut = hasPublicSearchOptOut(object) ||
    hasPublicSearchOptOut(actor, { ignoreIndexable: postGrantsSearch }) || localDiscoveryDisabled;
  if (optOut || (opts.localActor === true && !actor)) {
    return {
      raw: [], isPublic: false, explicitlySet: optOut, source: 'none',
      objectSearchableBy, actorSearchableBy, actorIndexable,
      actorIndexableExplicit: actorIndexable !== null, actorDiscoverable,
      ...(optOut ? { policyOptOut: true } : opts.actorUnavailable === true ? { unresolved: true } : {})
    };
  }
  if (objectSearchableBy.length > 0) {
    return {
      raw: objectSearchableBy,
      isPublic: includesPublic(objectSearchableBy),
      explicitlySet: true,
      source: 'object_searchableBy',
      objectSearchableBy,
      actorSearchableBy,
      actorIndexable,
      actorIndexableExplicit: actorIndexable !== null,
      actorDiscoverable
    };
  }

  if (actorSearchableBy.length > 0) {
    return {
      raw: actorSearchableBy,
      isPublic: includesPublic(actorSearchableBy),
      explicitlySet: true,
      source: 'actor_searchableBy',
      objectSearchableBy: [],
      actorSearchableBy,
      actorIndexable,
      actorIndexableExplicit: actorIndexable !== null,
      actorDiscoverable
    };
  }

  if (actorIndexable !== null) {
    return {
      raw: [],
      isPublic: actorIndexable === true,
      explicitlySet: true,
      source: 'actor_indexable',
      objectSearchableBy: [],
      actorSearchableBy: [],
      actorIndexable,
      actorIndexableExplicit: true,
      actorDiscoverable
    };
  }

  return {
    raw: [],
    isPublic: false,
    explicitlySet: false,
    source: 'none',
    objectSearchableBy: [],
    actorSearchableBy: [],
    actorIndexable: null,
    actorIndexableExplicit: false,
    actorDiscoverable,
    ...(opts.actorUnavailable === true ? { unresolved: true } : {})
  };
};

export const isSearchableBy = (
  object: unknown,
  searchingActorUri: unknown,
  opts: IsSearchableByOptions = {}
): boolean => {
  const { searchingActorFollowersUri = null, attributedToActor = null } = opts;

  const objectSearchableBy = getSearchableBy(object);
  if (objectSearchableBy.length > 0) {
    const attributedTo = (object as JsonRecord | null | undefined)?.attributedTo;
    if (attributedTo) {
      const attributedToId =
        typeof attributedTo === 'string'
          ? attributedTo
          : (attributedTo as JsonRecord).id || (attributedTo as JsonRecord)['@id'];
      if (attributedToId && attributedToId === searchingActorUri) {
        return true;
      }
    }

    return isActorIncludedIn(objectSearchableBy, searchingActorUri, searchingActorFollowersUri);
  }

  if (attributedToActor) {
    const actorSearchableBy = getSearchableBy(attributedToActor);
    if (actorSearchableBy.length > 0) {
      const actorId =
        typeof attributedToActor === 'string'
          ? attributedToActor
          : (attributedToActor as JsonRecord).id || (attributedToActor as JsonRecord)['@id'] || null;
      if (actorId && actorId === searchingActorUri) {
        return true;
      }
      return isActorIncludedIn(actorSearchableBy, searchingActorUri, searchingActorFollowersUri);
    }

    const indexable = getIndexableValue(attributedToActor);
    if (indexable !== null) {
      if (indexable) return true;

      const actorId =
        typeof attributedToActor === 'string'
          ? attributedToActor
          : (attributedToActor as JsonRecord).id || (attributedToActor as JsonRecord)['@id'] || null;
      return actorId != null && actorId === searchingActorUri;
    }
  }

  return isPublicAddressed(object);
};

const withContextEntry = (record: JsonRecord, entry: unknown): JsonRecord => {
  const existingContext = record['@context'];
  if (Array.isArray(existingContext)) {
    return { ...record, '@context': [...existingContext, entry] };
  }
  if (existingContext != null) {
    return { ...record, '@context': [existingContext, entry] };
  }
  return {
    ...record,
    '@context': ['https://www.w3.org/ns/activitystreams', entry]
  };
};

const contextIncludesFep268d = (value: unknown): boolean => {
  if (Array.isArray(value)) {
    return value.some(entry => contextIncludesFep268d(entry));
  }

  if (value === FEP_268D_CONTEXT) {
    return true;
  }

  const record = asRecord(value);
  if (!record) return false;
  return record.searchableBy === SEARCHABLE_BY_IRI;
};

const contextIncludesTootIndexable = (value: unknown): boolean => {
  if (Array.isArray(value)) {
    return value.some(entry => contextIncludesTootIndexable(entry));
  }

  const record = asRecord(value);
  if (!record) return false;
  return (
    record.toot === TOOT_CONTEXT.toot ||
    record.indexable === TOOT_CONTEXT.indexable ||
    record.indexable === TOOT_INDEXABLE_IRI
  );
};

// Returns the object unchanged, or a copy carrying searchableBy and the FEP-268d context.
export const injectSearchableBy = <T,>(object: T, searchableBy: unknown): T | JsonRecord => {
  const record = asRecord(object);
  if (!record) return object;

  const normalized = normalizeSearchableByForOutput(searchableBy);
  if (normalized === undefined) return object;

  let enriched: JsonRecord = { ...record, searchableBy: normalized };
  if (!contextIncludesFep268d(enriched['@context'])) {
    enriched = withContextEntry(enriched, FEP_268D_CONTEXT);
  }
  return enriched;
};

export const normalizeSearchableByForOutput = (value: unknown): string | string[] | undefined => {
  const normalized = resolveSearchableBy(value);
  if (normalized.length === 0) return undefined;
  return normalized.length === 1 ? normalized[0] : normalized;
};

export interface ActorSearchConsentOutputOptions {
  /**
   * The actor is one of this provider's own accounts. Our accounts are discoverable unless their owner turned the
   * Discoverable setting off (opt-out), so a missing indexable / discoverable reads as true. Remote actors keep
   * FEP-5feb's default: missing consent is not indexable.
   */
  local?: boolean;
}

export const normalizeActorSearchConsentForOutput = <T,>(
  actor: T,
  opts: ActorSearchConsentOutputOptions = {}
): T | JsonRecord => {
  const record = asRecord(actor);
  if (!record) return actor;

  const searchableBy = getSearchableBy(record);
  const storedIndexable = getIndexableValue(record);
  const storedDiscoverable = getDiscoverableValue(record);
  // For our own accounts, Discoverable off also turns indexing off, so the one setting keeps the account out of
  // search, directories and relays. A remote actor's two values are taken as they are.
  let indexable = storedIndexable;
  if (opts.local === true) {
    if (storedDiscoverable === false) indexable = false;
    else if (storedIndexable === null && searchableBy.length === 0) indexable = true;
  }
  const discoverable = storedDiscoverable !== null ? storedDiscoverable : opts.local === true ? true : null;
  const nextRecord: JsonRecord = { ...record };

  delete nextRecord[SEARCHABLE_BY_IRI];
  delete nextRecord[TOOT_INDEXABLE_IRI];
  delete nextRecord[TOOT_INDEXABLE_SHORT];
  delete nextRecord[TOOT_DISCOVERABLE_IRI];
  delete nextRecord[TOOT_DISCOVERABLE_SHORT];
  if (discoverable !== null) {
    nextRecord.discoverable = discoverable;
  } else {
    delete nextRecord.discoverable;
  }

  if (searchableBy.length > 0) {
    nextRecord.searchableBy = normalizeSearchableByForOutput(searchableBy);
  } else {
    delete nextRecord.searchableBy;
  }

  if (indexable !== null) {
    nextRecord.indexable = indexable;
  } else if (searchableBy.length === 0) {
    nextRecord.indexable = false;
  } else {
    delete nextRecord.indexable;
  }

  let enriched = nextRecord;
  if (searchableBy.length > 0 && !contextIncludesFep268d(enriched['@context'])) {
    enriched = withContextEntry(enriched, FEP_268D_CONTEXT);
  }
  if (
    (typeof enriched.indexable === 'boolean' && !contextIncludesTootIndexable(enriched['@context'])) ||
    (typeof enriched.discoverable === 'boolean' && !contextDefinesDiscoverable(enriched['@context']))
  ) {
    enriched = withContextEntry(enriched, TOOT_CONTEXT);
  }

  return enriched;
};

const contextDefinesDiscoverable = (value: unknown): boolean => {
  if (Array.isArray(value)) return value.some(entry => contextDefinesDiscoverable(entry));
  const record = asRecord(value);
  if (!record) return false;
  const term = record.discoverable;
  const id = asRecord(term)?.['@id'] ?? term;
  return id === TOOT_DISCOVERABLE_SHORT || id === TOOT_DISCOVERABLE_IRI;
};

export const deriveDefaultSearchableBy = (object: unknown): unknown => {
  if (!asRecord(object)) return undefined;
  if (isPublicAddressed(object)) return AS_PUBLIC;

  const attributedTo = (object as JsonRecord).attributedTo;
  if (!attributedTo) return undefined;

  if (typeof attributedTo === 'string') return attributedTo;
  return (attributedTo as JsonRecord).id || (attributedTo as JsonRecord)['@id'] || undefined;
};
