/**
 * The feeds a person makes: what goes in, what stays out, and how the feed is called. Pure functions only; the service
 * is services/custom-feeds.service.mts.
 *
 * A feed is one small private resource of type apods:CustomFeed in <pod>/data/custom-feeds/: its name, description,
 * whether it is a tab on Home, its picture and banner when it has its own (files on the same Pod), its dates, the address
 * of its ATProto record once it is published (apods:publishedAs; the record is written by the app), and its
 * rules as one JSON text (apods:feedRules). The rules are read and
 * changed as a whole and nothing else in the Pod points into them, so they are not written as triples of their own.
 *
 * An entry of the rules is
 *   { "type": "word", "value": "NieR" }                          a name, word, phrase or hashtag: one entry finds both
 *                                                                the word and the #; with "about": { "id": "Q1798592",
 *                                                                "name": "Cloud Strife" } it means that one thing, by its
 *                                                                Wikidata item (only what goes in)
 *   { "type": "account", "value": <actor URI or DID>, "handle"? } an account on either network
 *   { "type": "list", "value": <at:// or https URI>, "name"? }    everyone on a public ATProto list, or on a list a
 *                                                                person made here (lib/people-lists.mts)
 *   { "type": "pack", "value": <at:// or https URI>, "name"? }    everyone in a starter pack of either network
 *   { "type": "community", "value": <actor URI>, "name"? }        what people post to a group: a fediverse one by its
 *                                                                actor, an ATProto one by its at:// profile record
 * The last three only go in. A list or pack is named itself: who is on it is read when the feed is, so it keeps up.
 * With "together": true beside the entries, a post must have one of the words and be by one of the people or in one
 * of the communities.
 * "order" is "popular" or "mixed" (new and popular); without it, the newest come first.
 * An app that finds a type it doesn't know leaves the entry as it is. What stays out always wins over what goes in.
 */
import {
  ModerationListInputError,
  isListId,
  normalizeListDescription,
  normalizeMember,
  sameMember
} from './moderation-lists.mts';
import { isSparqlSafeIri } from './actor-binding.mts';
import { APODS, AS_CONTEXT, graphemeLength, isDirectChild, isPackId } from './starter-packs.mts';
import { normalizeHashtag } from '../utils/hashtags.mts';

export { isDirectChild };

export const FEEDS_SERVICE = 'custom-feeds';
export const FEEDS_PATH = '/custom-feeds';
export const FEED_TYPE = `${APODS}CustomFeed`;
export const FEED_RULES = `${APODS}feedRules`;
export const FEED_ON_HOME = `${APODS}feedOnHome`;
export const FEED_PUBLISHED_AS = `${APODS}publishedAs`;

export const RULES_VERSION = 1;
export const FEEDS_MAX = 20;
/** Entries on each side of one feed. */
export const ENTRIES_MAX = 50;
export const NAME_MAX_GRAPHEMES = 24;
export const WORD_MAX_LENGTH = 100;
export const HANDLE_MAX_LENGTH = 320;
/** Lists, starter packs and communities in one feed: each is read whenever the feed is. */
export const SOURCES_MAX = 10;
export const SOURCE_NAME_MAX_LENGTH = 100;
/** Hashtags of one person's feeds that the sidecar is told, on top of the ones they follow. */
export const FEED_TAGS_MAX = 200;

type JsonObject = Record<string, unknown>;

export interface FeedWord {
  type: 'word';
  value: string;
  /** The one thing the word means in this feed: a Wikidata item, and how it was called when it was chosen. */
  about?: { id: string; name: string };
}
export interface FeedAccount {
  type: 'account';
  value: string;
  /** How the account was called when it was added, for when its profile can't be read. */
  handle?: string;
}
/** A list or starter pack: everyone in it. A community: what is posted to it. */
export interface FeedSource {
  type: 'list' | 'pack' | 'community';
  value: string;
  /** How it was called when it was added, for when it can't be read. */
  name?: string;
}
export type FeedEntry = FeedWord | FeedAccount | FeedSource;

export const FEED_ORDERS = ['newest', 'popular', 'mixed'] as const;
export type FeedOrder = (typeof FEED_ORDERS)[number];

export interface FeedRules {
  include: FeedEntry[];
  exclude: FeedEntry[];
  /** Only posts that have one of the words and are by one of the people or in one of the communities; otherwise either is enough. */
  together: boolean;
  order: FeedOrder;
}

export interface FeedFields extends FeedRules {
  name: string;
  description: string | null;
  onHome: boolean;
  /** Pictures of its own: the addresses of image files on the owner's Pod. Without an avatar, an app makes one. */
  avatar: string | null;
  banner: string | null;
  /** The at:// address of its app.bsky.feed.generator record when everyone may see the feed; null while only its maker may. */
  publishedAs: string | null;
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
  {
    apods: APODS,
    CustomFeed: 'apods:CustomFeed',
    feedRules: 'apods:feedRules',
    feedOnHome: 'apods:feedOnHome',
    publishedAs: 'apods:publishedAs'
  }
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
  entry.type === 'word'
    ? `word:${tagOfWord(entry.value) ?? lettersOf(entry.value).toLowerCase()}`
    : `${entry.type}:${entry.value}`;

const AT_RECORD =
  /^at:\/\/did:(?:plc:[a-z2-7]{24}|web:[A-Za-z0-9.%:-]{1,253})\/app\.bsky\.graph\.(list|starterpack)\/[A-Za-z0-9._:~-]{1,512}$/;

/** A community on ATProto, by a record in the community's own repo: its profile on Coves, its feed's settings on Blacksky. */
const AT_COMMUNITY =
  /^at:\/\/did:(?:plc:[a-z2-7]{24}|web:[A-Za-z0-9.%:-]{1,253})\/(?:social\.coves\.community\.profile\/self|community\.blacksky\.feed\.config\/[A-Za-z0-9._:~-]{1,512})$/;

/** The address of a list, starter pack or community, or null when it can't be one. */
function sourceAddress(type: FeedSource['type'], raw: unknown, localOrigin: string | null): string | null {
  const value = typeof raw === 'string' ? raw.trim() : '';
  if (value.length > 2048) return null;
  const record = AT_RECORD.exec(value);
  if (record) return record[1] === { list: 'list', pack: 'starterpack', community: null }[type] ? value : null;
  if (type === 'community' && AT_COMMUNITY.test(value)) return value;
  if (type === 'list') {
    // One a person made on this provider: its own Pod says who may see it.
    const cut = localOrigin && value.startsWith(`${localOrigin}/`) ? value.indexOf('/data/people-lists/') : -1;
    return cut > (localOrigin?.length ?? 0) && isListId(value.slice(cut + 19)) && isSparqlSafeIri(value) ? value : null;
  }
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password ? url.href : null;
  } catch {
    return null;
  }
}

function meaningOf(raw: unknown, field: string): { id: string; name: string } {
  if (field !== 'include') throw new FeedInputError(field, 'only a word that goes in can have about');
  const { id, name } = (typeof raw === 'object' && !Array.isArray(raw) ? raw : {}) as JsonObject;
  const called = typeof name === 'string' ? oneLine(name).slice(0, SOURCE_NAME_MAX_LENGTH).trim() : '';
  if (typeof id !== 'string' || !/^Q[1-9][0-9]{0,14}$/.test(id) || !called) {
    throw new FeedInputError(field, 'about must be a Wikidata item with its name: { id, name }');
  }
  return { id, name: called };
}

function normalizeEntry(raw: unknown, field: string, localOrigin: string | null): FeedEntry {
  const entry = (raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {}) as JsonObject;
  if (entry.type === 'word') {
    const value = typeof entry.value === 'string' ? oneLine(entry.value).replace(/^[#＃]+\s*/u, '') : '';
    if (!/[\p{L}\p{N}]/u.test(value)) throw new FeedInputError(field, 'a word needs at least one letter or number');
    if (value.length > WORD_MAX_LENGTH) {
      throw new FeedInputError(field, `a word or phrase must be at most ${WORD_MAX_LENGTH} characters`);
    }
    const about = entry.about === undefined || entry.about === null ? null : meaningOf(entry.about, field);
    return { type: 'word', value, ...(about ? { about } : {}) };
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
  if (entry.type === 'list' || entry.type === 'pack' || entry.type === 'community') {
    if (field !== 'include') throw new FeedInputError(field, 'a list, starter pack or community can only go in');
    const value = sourceAddress(entry.type, entry.value, localOrigin);
    if (!value) throw new FeedInputError(field, 'a list, starter pack or community needs its at:// or https address');
    const name = typeof entry.name === 'string' ? oneLine(entry.name).slice(0, SOURCE_NAME_MAX_LENGTH).trim() : '';
    return { type: entry.type, value, ...(name ? { name } : {}) };
  }
  throw new FeedInputError(field, 'type must be word, account, list, pack or community');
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
  if (entries.filter(({ type }) => type !== 'word' && type !== 'account').length > SOURCES_MAX) {
    throw new FeedInputError(field, `a feed can have at most ${SOURCES_MAX} lists, starter packs and communities`);
  }
  return entries;
}

/** The pictures a feed can have. */
export const FEED_PICTURES = ['avatar', 'banner'] as const;
export type FeedPictureKind = (typeof FEED_PICTURES)[number];

const FIELDS = [
  'name',
  'description',
  'onHome',
  ...FEED_PICTURES,
  'publishedAs',
  'include',
  'exclude',
  'together',
  'order'
] as const;

const FEED_RECORD =
  /^at:\/\/did:(?:plc:[a-z2-7]{24}|web:[A-Za-z0-9.%:-]{1,253})\/app\.bsky\.feed\.generator\/[A-Za-z0-9._:~-]{1,512}$/;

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
  for (const kind of FEED_PICTURES) {
    if (partial && !given(kind)) continue;
    const value = data[kind] ?? null;
    // Whose file it is and what is in it, the service checks.
    if (value !== null && (typeof value !== 'string' || !value || value.length > 2048)) {
      throw new FeedInputError(kind, `${kind} must be the address of an image on your Pod`);
    }
    feed[kind] = value;
  }
  if (!partial || given('publishedAs')) {
    const value = data.publishedAs ?? null;
    if (value !== null && (typeof value !== 'string' || !FEED_RECORD.test(value))) {
      throw new FeedInputError('publishedAs', 'publishedAs must be the at:// address of a feed record');
    }
    feed.publishedAs = value;
  }
  if (!partial || given('include')) {
    feed.include = normalizeEntries(data.include, 'include', localOrigin);
    if (feed.include.length === 0) throw new FeedInputError('include', 'a feed needs something that goes in');
  }
  if (!partial || given('exclude')) feed.exclude = normalizeEntries(data.exclude ?? [], 'exclude', localOrigin);
  if (!partial || given('together')) {
    if (given('together') && typeof data.together !== 'boolean') {
      throw new FeedInputError('together', 'together must be true or false');
    }
    feed.together = data.together === true;
  }
  if (!partial || given('order')) {
    const order = FEED_ORDERS.find(known => known === (data.order ?? 'newest'));
    if (!order) throw new FeedInputError('order', `order must be ${FEED_ORDERS.join(', ')}`);
    feed.order = order;
  }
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
    ...(feed.avatar ? { icon: feed.avatar } : {}),
    ...(feed.banner ? { image: feed.banner } : {}),
    ...(feed.publishedAs ? { publishedAs: feed.publishedAs } : {}),
    feedRules: JSON.stringify({
      version: RULES_VERSION,
      include: feed.include,
      exclude: feed.exclude,
      ...(feed.together ? { together: true } : {}),
      ...(feed.order && feed.order !== 'newest' ? { order: feed.order } : {})
    }),
    published: feed.createdAt,
    updated: feed.updatedAt
  };
}

/** Stored rules, read back; null when they can't be (never taken for a feed without rules, which an edit would save). */
export function rulesFromText(text: unknown): FeedRules | null {
  try {
    const stored = JSON.parse(String(text)) as {
      version?: unknown;
      include?: unknown;
      exclude?: unknown;
      together?: unknown;
      order?: unknown;
    };
    if (stored.version !== RULES_VERSION || !Array.isArray(stored.include) || !Array.isArray(stored.exclude)) {
      return null;
    }
    return {
      include: stored.include as FeedEntry[],
      exclude: stored.exclude as FeedEntry[],
      together: stored.together === true,
      order: FEED_ORDERS.find(known => known === stored.order) ?? 'newest'
    };
  } catch {
    return null;
  }
}

/** A feed as the API answers it. */
export function feedView(feed: CustomFeed) {
  const { uri, name, description, onHome, avatar, banner, publishedAs, ...rest } = feed;
  const { include, exclude, together, order, createdAt, updatedAt } = rest;
  return {
    id: (uri || '').split('/').pop() || '',
    uri,
    name,
    description,
    onHome,
    avatar,
    banner,
    publishedAs,
    include,
    exclude,
    together,
    order,
    createdAt,
    updatedAt
  };
}

/** The hashtags of what goes into these feeds, each feed in turn, so that no feed is left without when there are many. */
export function tagsOfFeeds(feeds: readonly Pick<FeedRules, 'include'>[]): string[] {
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
