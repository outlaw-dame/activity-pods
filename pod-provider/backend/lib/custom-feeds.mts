/**
 * The feeds a person makes: what goes in, what stays out, and how the feed is called. Pure functions only; the service
 * is services/custom-feeds.service.mts.
 *
 * A feed is one small private resource of type apods:CustomFeed in <pod>/data/custom-feeds/: its name, description,
 * whether it is a tab on Home, its dates, and its rules as one JSON text (apods:feedRules). The rules are read and
 * changed as a whole and nothing else in the Pod points into them, so they are not written as triples of their own.
 *
 * An entry of the rules is
 *   { "type": "word", "value": "NieR" }                          a name, word, phrase or hashtag: one entry finds both
 *                                                                the word and the #
 *   { "type": "account", "value": <actor URI or DID>, "handle"? } an account on either network
 * An app that finds a type it doesn't know leaves the entry as it is. What stays out always wins over what goes in.
 */
import {
  ModerationListInputError,
  normalizeListDescription,
  normalizeMember,
  sameMember
} from './moderation-lists.mts';
import { APODS, AS_CONTEXT, graphemeLength, isDirectChild, isPackId } from './starter-packs.mts';
import { normalizeHashtag } from '../utils/hashtags.mts';

export { isDirectChild };

export const FEEDS_SERVICE = 'custom-feeds';
export const FEEDS_PATH = '/custom-feeds';
export const FEED_TYPE = `${APODS}CustomFeed`;
export const FEED_RULES = `${APODS}feedRules`;
export const FEED_ON_HOME = `${APODS}feedOnHome`;

export const RULES_VERSION = 1;
export const FEEDS_MAX = 20;
/** Entries on each side of one feed. */
export const ENTRIES_MAX = 50;
export const NAME_MAX_GRAPHEMES = 24;
export const WORD_MAX_LENGTH = 100;
export const HANDLE_MAX_LENGTH = 320;
/** Hashtags of one person's feeds that the sidecar is told, on top of the ones they follow. */
export const FEED_TAGS_MAX = 200;

type JsonObject = Record<string, unknown>;

export interface FeedWord {
  type: 'word';
  value: string;
}
export interface FeedAccount {
  type: 'account';
  value: string;
  /** How the account was called when it was added, for when its profile can't be read. */
  handle?: string;
}
export type FeedEntry = FeedWord | FeedAccount;

export interface FeedRules {
  include: FeedEntry[];
  exclude: FeedEntry[];
}

export interface FeedFields extends FeedRules {
  name: string;
  description: string | null;
  onHome: boolean;
}

export interface CustomFeed extends FeedFields {
  uri: string | null;
  owner: string;
  createdAt: string;
  updatedAt: string;
}

export class FeedInputError extends Error {
  field: string;
  constructor(field: string, message: string) {
    super(message);
    this.field = field;
  }
}

export const customFeedContext = (): [string, JsonObject] => [
  AS_CONTEXT,
  { apods: APODS, CustomFeed: 'apods:CustomFeed', feedRules: 'apods:feedRules', feedOnHome: 'apods:feedOnHome' }
];

// ---------------------------------------------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------------------------------------------

// Control characters, line breaks included, and bidi overrides, which can disguise a name.
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001F\u007F\u2028\u2029\u202A-\u202E\u2066-\u2069]+/gu;

const oneLine = (value: string) => value.normalize('NFC').replace(CONTROL, ' ').replace(/\s+/gu, ' ').trim();

export function normalizeFeedName(value: unknown): string {
  const name = typeof value === 'string' ? oneLine(value) : '';
  if (!name) throw new FeedInputError('name', 'name is required');
  if (graphemeLength(name) > NAME_MAX_GRAPHEMES) {
    throw new FeedInputError('name', `name must be at most ${NAME_MAX_GRAPHEMES} characters`);
  }
  return name;
}

const lettersOf = (word: string) => word.normalize('NFKC').replace(/[^\p{L}\p{M}\p{N}_]+/gu, '');

/**
 * The hashtag that goes with a word or name ("Final Fantasy": finalfantasy), or null when it can't be one. What already
 * is a hashtag stays as it is written: some have a dot or joiner inside ("初音ミク・ライブ").
 */
export const tagOfWord = (word: string): string | null =>
  normalizeHashtag(word, { allowMissingHash: true }) ?? normalizeHashtag(lettersOf(word), { allowMissingHash: true });

/** What two entries for the same thing share: "NieR", "#nier" and "nier" are one. */
export const entryKey = (entry: FeedEntry): string =>
  entry.type === 'account'
    ? `account:${entry.value}`
    : `word:${tagOfWord(entry.value) ?? lettersOf(entry.value).toLowerCase()}`;

function normalizeEntry(raw: unknown, field: string, localOrigin: string | null): FeedEntry {
  const entry = (raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {}) as JsonObject;
  if (entry.type === 'word') {
    const value = typeof entry.value === 'string' ? oneLine(entry.value).replace(/^[#＃]+\s*/u, '') : '';
    if (!/[\p{L}\p{N}]/u.test(value)) throw new FeedInputError(field, 'a word needs at least one letter or number');
    if (value.length > WORD_MAX_LENGTH) {
      throw new FeedInputError(field, `a word or phrase must be at most ${WORD_MAX_LENGTH} characters`);
    }
    return { type: 'word', value };
  }
  if (entry.type === 'account') {
    let value: string;
    try {
      value = normalizeMember(entry.value, localOrigin).subjectCanonicalId;
    } catch {
      throw new FeedInputError(field, 'an account must be the https URI of an ActivityPub account or an ATProto DID');
    }
    const handle = typeof entry.handle === 'string' ? oneLine(entry.handle).slice(0, HANDLE_MAX_LENGTH) : '';
    return { type: 'account', value, ...(handle ? { handle } : {}) };
  }
  throw new FeedInputError(field, 'type must be word or account');
}

function normalizeEntries(raw: unknown, field: 'include' | 'exclude', localOrigin: string | null): FeedEntry[] {
  if (!Array.isArray(raw)) throw new FeedInputError(field, `${field} must be a list`);
  if (raw.length > ENTRIES_MAX) throw new FeedInputError(field, `${field} can have at most ${ENTRIES_MAX} entries`);
  const entries: FeedEntry[] = [];
  for (const item of raw) {
    const entry = normalizeEntry(item, field, localOrigin);
    const known = entries.some(other =>
      entry.type === 'account' && other.type === 'account'
        ? sameMember(entry.value, other.value)
        : entryKey(entry) === entryKey(other)
    );
    if (!known) entries.push(entry);
  }
  return entries;
}

const FIELDS = ['name', 'description', 'onHome', 'include', 'exclude'] as const;

/**
 * The fields of a new feed (name and what goes in are required), or with `partial` the ones a change gives. Unknown
 * fields are refused, so that a typo is not silently dropped.
 */
export function prepareFeed(
  input: unknown,
  { partial = false, localOrigin = null }: { partial?: boolean; localOrigin?: string | null } = {}
): Partial<FeedFields> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new FeedInputError('body', 'a JSON object is required');
  }
  const data = input as JsonObject;
  const unknown = Object.keys(data).find(key => !(FIELDS as readonly string[]).includes(key));
  if (unknown) throw new FeedInputError(unknown, `unknown field: ${unknown}`);
  const given = (field: (typeof FIELDS)[number]) => data[field] !== undefined;

  const feed: Partial<FeedFields> = {};
  if (!partial || given('name')) feed.name = normalizeFeedName(data.name);
  if (!partial || given('description')) {
    try {
      feed.description = normalizeListDescription(data.description);
    } catch (error) {
      if (error instanceof ModerationListInputError) throw new FeedInputError(error.field, error.message);
      throw error;
    }
  }
  if (!partial || given('onHome')) {
    if (given('onHome') && typeof data.onHome !== 'boolean') {
      throw new FeedInputError('onHome', 'onHome must be true or false');
    }
    feed.onHome = data.onHome === true;
  }
  if (!partial || given('include')) {
    feed.include = normalizeEntries(data.include, 'include', localOrigin);
    if (feed.include.length === 0) throw new FeedInputError('include', 'a feed needs something that goes in');
  }
  if (!partial || given('exclude')) feed.exclude = normalizeEntries(data.exclude ?? [], 'exclude', localOrigin);
  if (Object.keys(feed).length === 0) throw new FeedInputError('body', 'nothing to change');
  return feed;
}

// ---------------------------------------------------------------------------------------------------------------
// Storage and answers
// ---------------------------------------------------------------------------------------------------------------

export const isFeedId = isPackId;

/** The resource a feed is stored as. */
export function feedToResource(feed: CustomFeed): JsonObject {
  return {
    '@context': customFeedContext(),
    ...(feed.uri ? { id: feed.uri } : {}),
    type: 'CustomFeed',
    attributedTo: feed.owner,
    name: feed.name,
    ...(feed.description ? { summary: feed.description } : {}),
    feedOnHome: feed.onHome,
    feedRules: JSON.stringify({ version: RULES_VERSION, include: feed.include, exclude: feed.exclude }),
    published: feed.createdAt,
    updated: feed.updatedAt
  };
}

/** Stored rules, read back; null when they can't be (never taken for a feed without rules, which an edit would save). */
export function rulesFromText(text: unknown): FeedRules | null {
  try {
    const stored = JSON.parse(String(text)) as { version?: unknown; include?: unknown; exclude?: unknown };
    if (stored.version !== RULES_VERSION || !Array.isArray(stored.include) || !Array.isArray(stored.exclude)) {
      return null;
    }
    return { include: stored.include as FeedEntry[], exclude: stored.exclude as FeedEntry[] };
  } catch {
    return null;
  }
}

/** A feed as the API answers it. */
export function feedView(feed: CustomFeed) {
  const { uri, name, description, onHome, include, exclude, createdAt, updatedAt } = feed;
  return {
    id: (uri || '').split('/').pop() || '',
    uri,
    name,
    description,
    onHome,
    include,
    exclude,
    createdAt,
    updatedAt
  };
}

/** The hashtags of what goes into these feeds, each feed in turn, so that no feed is left without when there are many. */
export function tagsOfFeeds(feeds: readonly FeedRules[]): string[] {
  const perFeed = feeds.map(feed =>
    feed.include.flatMap(entry => (entry.type === 'word' ? (tagOfWord(entry.value) ?? []) : []))
  );
  const tags = new Set<string>();
  for (let at = 0; at < ENTRIES_MAX; at += 1) {
    for (const own of perFeed) {
      const tag = own[at];
      if (tag && tags.size < FEED_TAGS_MAX) tags.add(tag);
    }
  }
  return [...tags];
}
