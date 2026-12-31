/**
 * Reads the public posts of an account on another fediverse server (Mastodon, Sharkey, GoToSocial and others) from its
 * outbox, and says how each is stored here.
 *
 * Everything comes from the old account's own server: only addresses on that server are followed, and only posts by
 * that account count. Boosts are not posts, and polls are left out, because their votes can't come along.
 */
import { asArray, extractAliases, extractMovedTo, idOf } from '../utils/fediverse-move.mts';

type JsonRecord = Record<string, unknown>;

export interface OldPost {
  original: string;
  published: string;
  /** What to store, or null for a post that can't be brought along. */
  post: JsonRecord | null;
  /** What the old server says it has now; null where it doesn't say. */
  likes: number | null;
  shares: number | null;
}
export interface OutboxPage {
  items: unknown[];
  next: string | null;
}

const PUBLIC = new Set(['https://www.w3.org/ns/activitystreams#Public', 'as:Public', 'Public']);
const TYPES = new Set(['Note', 'Article']);
const MEDIA_TYPES = new Set(['Document', 'Image', 'Video', 'Audio']);
const MAX_POST_CHARS = 200_000;
const MAX_ATTACHMENTS = 32;
const MAX_TAGS = 100;
const MAX_ITEMS = 200;

const isRecord = (value: unknown): value is JsonRecord =>
  value !== null && typeof value === 'object' && !Array.isArray(value);
/** Without what Postgres can't keep in JSON: NUL, and halves of a character. */
const text = (value: unknown): string | undefined =>
  typeof value === 'string' && value
    ? value.replace(/\0|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '')
    : undefined;
const size = (value: unknown): number | undefined =>
  typeof value === 'number' && Number.isSafeInteger(value) && value > 0 ? value : undefined;

/** An https address that can be stored and queried as it is. */
export function webAddress(value: unknown): string | undefined {
  const address = idOf(value);
  if (!address || address.length > 2048 || /[\s<>"{}|\\^`]/u.test(address)) return undefined;
  try {
    const url = new URL(address);
    return url.protocol === 'https:' && !url.username && !url.password ? address : undefined;
  } catch {
    return undefined;
  }
}

export const onSameServer = (address: string, account: string): boolean =>
  new URL(address).origin === new URL(account).origin;

/** Whether the old account itself says that `webId` is where it moved, or another account of the same person. */
export function namesAccount(oldActor: JsonRecord, webId: string): boolean {
  return extractMovedTo(oldActor) === webId || extractAliases(oldActor).includes(webId);
}

/** One page of the outbox. The outbox itself counts as a page when it lists posts, and else leads to the first. */
export function outboxPage(document: unknown, account: string): OutboxPage {
  if (!isRecord(document)) return { items: [], next: null };
  const items = asArray(document.orderedItems ?? document.items);
  const first = items.length === 0 ? document.first : undefined;
  if (isRecord(first) && (first.orderedItems || first.items)) return outboxPage(first, account);
  const next = webAddress(first ?? document.next);
  return { items: items.slice(0, MAX_ITEMS), next: next && onSameServer(next, account) ? next : null };
}

/**
 * The post an outbox entry is about: the post itself, the address to read next, or null for anything else. Servers list
 * whole Create activities, ones that only name the post (GoToSocial), addresses alone, or posts without an activity.
 */
export function postOf(item: unknown, account: string): JsonRecord | string | null {
  const addressOf = (value: unknown) => {
    const address = webAddress(value);
    return address && onSameServer(address, account) ? address : null;
  };
  if (typeof item === 'string') return addressOf(item);
  if (!isRecord(item)) return null;
  if (item.type !== 'Create') return item.attributedTo ? item : null;
  const actor = idOf(item.actor);
  if (actor && actor !== account) return null;
  return isRecord(item.object) && item.object.type ? item.object : addressOf(item.object);
}

const compact = (value: JsonRecord): JsonRecord =>
  Object.fromEntries(Object.entries(value).filter(([, field]) => field !== undefined));

function attachmentOf(value: unknown): JsonRecord | null {
  if (!isRecord(value)) return null;
  const link = asArray(value.url)[0];
  const url = webAddress(isRecord(link) ? link.href : link);
  if (!url) return null;
  return compact({
    type: MEDIA_TYPES.has(String(value.type)) ? value.type : 'Document',
    mediaType: text(value.mediaType) ?? (isRecord(link) ? text(link.mediaType) : undefined),
    url,
    name: text(value.name),
    blurhash: text(value.blurhash),
    width: size(value.width),
    height: size(value.height)
  });
}

/** Without the tags' own addresses: those are pages of the old server, or would name things that aren't ours. */
function tagOf(value: unknown): JsonRecord | null {
  if (!isRecord(value)) return null;
  const name = text(value.name);
  if (!name) return null;
  if (value.type === 'Hashtag') return { type: 'Hashtag', name };
  if (value.type === 'Mention') {
    const href = webAddress(value.href);
    return href ? { type: 'Mention', href, name } : null;
  }
  if (value.type === 'Emoji' && isRecord(value.icon)) {
    const url = webAddress(value.icon.url);
    return url
      ? { type: 'Emoji', name, icon: compact({ type: 'Image', mediaType: text(value.icon.mediaType), url }) }
      : null;
  }
  return null;
}

function totalOf(collection: unknown): number | null {
  const total = isRecord(collection) ? collection.totalItems : undefined;
  return typeof total === 'number' && Number.isInteger(total) && total >= 0 && total <= 2 ** 31 - 1 ? total : null;
}

const isPublic = (post: JsonRecord): boolean =>
  [...asArray(post.to), ...asArray(post.cc)].some(reader => PUBLIC.has(String(reader)));

const dateOf = (value: unknown): string | undefined => {
  const time = typeof value === 'string' ? Date.parse(value) : Number.NaN;
  return Number.isNaN(time) ? undefined : new Date(Math.min(time, Date.now())).toISOString();
};

/** How a post of the old account is stored here. Null when it isn't one: by someone else, not public, or no post. */
export function oldPost(object: unknown, account: string): OldPost | null {
  if (!isRecord(object)) return null;
  const original = webAddress(object);
  const published = dateOf(object.published);
  const authors = asArray(object.attributedTo).map(idOf);
  if (!original || !published || !onSameServer(original, account) || !authors.includes(account)) return null;
  if (!isPublic(object)) return null;
  if (!TYPES.has(String(object.type))) {
    return { original, published, post: null, likes: null, shares: null };
  }

  const attachment = asArray(object.attachment).slice(0, MAX_ATTACHMENTS).map(attachmentOf).filter(Boolean);
  const tag = asArray(object.tag).slice(0, MAX_TAGS).map(tagOf).filter(Boolean);
  const post = compact({
    type: object.type,
    name: text(object.name),
    content: text(object.content) ?? '',
    summary: text(object.summary),
    sensitive: object.sensitive === true ? true : undefined,
    published,
    updated: dateOf(object.updated),
    inReplyTo: webAddress(object.inReplyTo),
    attachment: attachment.length > 0 ? attachment : undefined,
    tag: tag.length > 0 ? tag : undefined,
    previously: original
  });
  const empty = !post.content && !post.name && attachment.length === 0;
  return {
    original,
    published,
    post: empty || JSON.stringify(post).length > MAX_POST_CHARS ? null : post,
    likes: totalOf(object.likes),
    shares: totalOf(object.shares)
  };
}
