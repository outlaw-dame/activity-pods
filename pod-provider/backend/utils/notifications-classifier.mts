/**
 * Turns an activity that reached a local inbox into the notifications its recipient should get.
 *
 * Pure: no I/O. The notifications service writes what this returns, so every app reads the same
 * list (Memory, Paper, any ActivityPods app), instead of each app guessing from the raw inbox item.
 *
 * Kinds follow Mastodon's names where one exists, plus the ones Paper's Activity screen shows:
 *   favourite, reaction (emoji), reblog, follow, follow_accepted, mention, reply, quote, direct, and status (a
 *   new post from an account the recipient asked for alerts from, as Mastodon names it).
 * Undo and Delete come back as removals, so a withdrawn like or a deleted reply stops showing.
 */

const AS_PUBLIC = new Set(['https://www.w3.org/ns/activitystreams#Public', 'as:Public', 'Public']);

/** Post types a reply, quote or mention can be. */
const POST_TYPES = new Set(['Note', 'Article', 'Page', 'Question', 'Image', 'Video', 'Audio', 'Event']);

export const NOTIFICATION_KINDS = [
  'favourite',
  'reaction',
  'reblog',
  'follow',
  'follow_accepted',
  'mention',
  'reply',
  'quote',
  'direct',
  'status'
] as const;
export type NotificationKind = (typeof NOTIFICATION_KINDS)[number];

/** Kinds that group by post (and by day): many people liking one post is one line. */
const GROUPED_KINDS = new Set<NotificationKind>(['favourite', 'reaction', 'reblog', 'follow']);

export interface NotificationDraft {
  kind: NotificationKind;
  /** Stable per recipient: a redelivery of the same event writes nothing. */
  dedupeKey: string;
  groupKey: string;
  protocol: 'activitypub' | 'atproto';
  actorUri: string | null;
  actorDid?: string | null;
  actorHandle?: string | null;
  /** The recipient's own post the event is about (liked, boosted, replied to, quoted). */
  subjectUri: string | null;
  subjectAtUri?: string | null;
  /** The other person's post (the reply, the quote, the mention). */
  statusUri: string | null;
  activityUri: string | null;
  emoji?: string | null;
  emojiUrl?: string | null;
  /** A short plain-text excerpt of the other person's post, so apps need no second fetch. */
  excerpt?: string | null;
  createdAt: string;
}

export interface NotificationRemoval {
  /** The authenticated sender: only notifications this actor caused are removed. */
  actorUri: string;
  /** Remove the notification an Undo withdrew (matched on its activity id). */
  activityUri?: string;
  /** Remove notifications about a post that was deleted (matched on the post's id). */
  statusUri?: string;
}

export interface Classification {
  add: NotificationDraft[];
  remove: NotificationRemoval[];
}

type Obj = Record<string, unknown>;

const MAX_EXCERPT = 500;
const MAX_URI = 2048;

export function typeNames(value: unknown): string[] {
  const list = Array.isArray(value) ? value : [value];
  const out: string[] = [];
  for (const entry of list) {
    if (typeof entry !== 'string') continue;
    const name = entry.replace(/^as:/, '').replace(/^https:\/\/www\.w3\.org\/ns\/activitystreams#/, '');
    out.push(name);
  }
  return out;
}

function hasType(value: unknown, name: string): boolean {
  return typeNames(value).includes(name);
}

export function idOf(value: unknown): string | null {
  if (typeof value === 'string') return value.length <= MAX_URI ? value : null;
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const id = (value as Obj).id ?? (value as Obj)['@id'];
    if (typeof id === 'string' && id.length <= MAX_URI) return id;
  }
  return null;
}

function asObject(value: unknown): Obj | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Obj) : null;
}

function uriList(value: unknown): string[] {
  const list = Array.isArray(value) ? value : value === undefined || value === null ? [] : [value];
  return list.map(idOf).filter((id): id is string => !!id);
}

/** True when `uri` is the account itself or a resource under its WebID (its posts live there). */
export function isOwnedBy(uri: string | null | undefined, webId: string): boolean {
  if (!uri || !webId) return false;
  const base = webId.replace(/\/+$/, '');
  return uri === base || uri.startsWith(`${base}/`) || uri.startsWith(`${base}#`);
}

function sameUri(a: string | null | undefined, b: string | null | undefined): boolean {
  if (!a || !b) return false;
  return a.replace(/\/+$/, '') === b.replace(/\/+$/, '');
}

/** UTC day number, so a post's likes group within a day, as Mastodon groups within a time window. */
export function dayBucket(iso: string): number {
  const ms = Date.parse(iso);
  return Math.floor((Number.isFinite(ms) ? ms : Date.now()) / 86_400_000);
}

export function groupKeyFor(
  kind: NotificationKind,
  subject: string | null,
  createdAt: string,
  dedupeKey: string,
  emoji?: string | null
) {
  if (!GROUPED_KINDS.has(kind)) return `${kind}:${dedupeKey}`;
  const day = dayBucket(createdAt);
  if (kind === 'follow') return `follow:${day}`;
  if (kind === 'reaction') return `reaction:${emoji ?? ''}:${subject ?? ''}:${day}`;
  return `${kind}:${subject ?? ''}:${day}`;
}

/** Plain text from an HTML post body, shortened; nothing from the markup survives. */
export function excerptOf(content: unknown): string | null {
  let text = typeof content === 'string' ? content : null;
  if (!text) {
    const map = asObject(content);
    if (map) text = Object.values(map).find((v): v is string => typeof v === 'string') ?? null;
  }
  if (!text) return null;
  const plain = text
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/p>\s*<p[^>]*>/gi, '\n\n')
    .replace(/<[^>]*>/g, '')
    .replace(/&nbsp;/g, ' ')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&amp;/g, '&')
    .replace(/[ \t]+/g, ' ')
    .trim();
  if (!plain) return null;
  return plain.length > MAX_EXCERPT ? `${plain.slice(0, MAX_EXCERPT - 1)}…` : plain;
}

/** True when excerptOf cut the text short, so a filter can't be judged from it alone. */
export function excerptIsCut(excerpt: unknown): boolean {
  return typeof excerpt === 'string' && excerpt.length >= MAX_EXCERPT && excerpt.endsWith('…');
}

function publishedOf(activity: Obj, object: Obj | null): string {
  for (const v of [activity.published, object?.published]) {
    if (typeof v === 'string' && Number.isFinite(Date.parse(v))) return new Date(v).toISOString();
  }
  return new Date().toISOString();
}

/** The post a quote points at: FEP-044f `quote`, Mastodon/Fedibird `quoteUri`, `quoteUrl`, Misskey `_misskey_quote`. */
export function quotedUriOf(post: Obj): string | null {
  for (const key of ['quote', 'quoteUri', 'quoteUrl', '_misskey_quote']) {
    const id = idOf(post[key]);
    if (id) return id;
  }
  for (const tag of Array.isArray(post.tag) ? post.tag : []) {
    const t = asObject(tag);
    if (!t) continue;
    const rel = typeof t.rel === 'string' ? t.rel : Array.isArray(t.rel) ? t.rel.join(' ') : '';
    if (hasType(t.type, 'Link') && /_misskey_quote|quote/.test(rel)) {
      const href = idOf(t.href);
      if (href) return href;
    }
  }
  return null;
}

function mentionsOf(post: Obj): string[] {
  const out: string[] = [];
  for (const tag of Array.isArray(post.tag) ? post.tag : post.tag ? [post.tag] : []) {
    const t = asObject(tag);
    if (t && hasType(t.type, 'Mention')) {
      const href = idOf(t.href);
      if (href) out.push(href);
    }
  }
  return out;
}

/** No public address and no followers collection anywhere in the audience: a direct message. */
export function isDirect(activity: Obj, post: Obj): boolean {
  const audience = [
    ...uriList(activity.to),
    ...uriList(activity.cc),
    ...uriList(post.to),
    ...uriList(post.cc),
    ...uriList(post.audience)
  ];
  if (audience.length === 0) return false;
  return !audience.some(uri => AS_PUBLIC.has(uri) || /\/followers\/?$/.test(uri));
}

function emojiOf(activity: Obj): { emoji: string | null; emojiUrl: string | null } {
  const raw =
    typeof activity.content === 'string'
      ? activity.content
      : typeof activity._misskey_reaction === 'string'
        ? activity._misskey_reaction
        : null;
  const emoji = raw ? raw.trim().slice(0, 64) || null : null;
  let emojiUrl: string | null = null;
  for (const tag of Array.isArray(activity.tag) ? activity.tag : activity.tag ? [activity.tag] : []) {
    const t = asObject(tag);
    if (t && hasType(t.type, 'Emoji')) {
      const icon = asObject(t.icon);
      const url = idOf(icon?.url) ?? (typeof icon?.url === 'string' ? icon.url : null);
      if (url && /^https:\/\//.test(url)) emojiUrl = url;
    }
  }
  return { emoji, emojiUrl };
}

/**
 * Classify one received activity for one local recipient.
 *
 * `bridgePrefix`: ids under it are the canonical endpoint's stand-in activities; that endpoint
 * writes their notifications itself (with the sidecar's durable ack), so they are skipped here.
 */
export function classifyReceived(
  activity: unknown,
  recipientWebId: string,
  options: {
    bridgePrefix?: string;
    /** The recipient's alerts for this activity's actor, when it has any: a new post from them is a `status`. */
    alerts?: { posts: boolean; replies: boolean } | null;
  } = {}
): Classification {
  const result: Classification = { add: [], remove: [] };
  const a = asObject(activity);
  if (!a || !recipientWebId) return result;

  const activityId = idOf(a);
  if (options.bridgePrefix && activityId && activityId.startsWith(options.bridgePrefix)) return result;

  const actorUri = idOf(a.actor);
  if (!actorUri || sameUri(actorUri, recipientWebId)) return result;

  const object = asObject(a.object);
  const objectId = idOf(a.object);
  const createdAt = publishedOf(a, object);
  const types = typeNames(a.type ?? a['@type']);

  const draft = (kind: NotificationKind, dedupeKey: string, fields: Partial<NotificationDraft>): NotificationDraft => ({
    kind,
    dedupeKey,
    groupKey: groupKeyFor(kind, fields.subjectUri ?? null, createdAt, dedupeKey, fields.emoji),
    protocol: 'activitypub',
    actorUri,
    subjectUri: null,
    statusUri: null,
    activityUri: activityId,
    createdAt,
    ...fields
  });

  if (types.includes('Undo')) {
    const undone = objectId;
    if (undone) result.remove.push({ actorUri, activityUri: undone });
    return result;
  }

  if (types.includes('Delete')) {
    if (objectId) result.remove.push({ actorUri, statusUri: objectId });
    return result;
  }

  if (types.includes('Like') || types.includes('EmojiReact') || types.includes('EmojiReaction')) {
    if (!objectId || !isOwnedBy(objectId, recipientWebId) || !activityId) return result;
    const { emoji, emojiUrl } = emojiOf(a);
    const explicitReaction = types.includes('EmojiReact') || types.includes('EmojiReaction');
    const isReaction = !!emoji && (explicitReaction || (emoji !== '♥' && emoji !== '❤' && emoji !== '❤️'));
    result.add.push(
      draft(isReaction ? 'reaction' : 'favourite', `act:${activityId}`, {
        subjectUri: objectId,
        ...(isReaction ? { emoji, emojiUrl } : {})
      })
    );
    return result;
  }

  if (types.includes('Announce')) {
    if (!objectId || !isOwnedBy(objectId, recipientWebId) || !activityId) return result;
    result.add.push(draft('reblog', `act:${activityId}`, { subjectUri: objectId }));
    return result;
  }

  if (types.includes('Follow')) {
    if (!sameUri(objectId, recipientWebId) || !activityId) return result;
    result.add.push(draft('follow', `act:${activityId}`, {}));
    return result;
  }

  if (types.includes('Accept')) {
    // A follow the recipient sent was accepted. Servers embed the Follow; a bare id can't be checked.
    if (object && hasType(object.type, 'Follow') && sameUri(idOf(object.actor), recipientWebId) && activityId) {
      result.add.push(draft('follow_accepted', `act:${activityId}`, {}));
    }
    return result;
  }

  if (types.includes('QuoteRequest')) {
    // FEP-044f: object = the recipient's post, instrument = the quoting post.
    const quoting = asObject(a.instrument);
    const quotingId = idOf(a.instrument);
    if (!objectId || !isOwnedBy(objectId, recipientWebId) || !quotingId) return result;
    result.add.push(
      draft('quote', `post:${quotingId}`, {
        subjectUri: objectId,
        statusUri: quotingId,
        excerpt: quoting ? excerptOf(quoting.content ?? quoting.contentMap) : null
      })
    );
    return result;
  }

  if (types.includes('Create') && object && objectId) {
    if (!POST_TYPES.has(typeNames(object.type)[0] ?? '')) return result;
    const excerpt = excerptOf(object.content ?? object.contentMap);
    if (isDirect(a, object)) {
      const audience = [...uriList(object.to), ...uriList(object.cc), ...uriList(a.to), ...uriList(a.cc)];
      if (!audience.some(uri => sameUri(uri, recipientWebId))) return result;
      result.add.push(draft('direct', `post:${objectId}`, { statusUri: objectId, excerpt }));
      return result;
    }
    const parent = idOf(object.inReplyTo);
    if (parent && isOwnedBy(parent, recipientWebId)) {
      result.add.push(draft('reply', `post:${objectId}`, { subjectUri: parent, statusUri: objectId, excerpt }));
      return result;
    }
    const quoted = quotedUriOf(object);
    if (quoted && isOwnedBy(quoted, recipientWebId)) {
      result.add.push(draft('quote', `post:${objectId}`, { subjectUri: quoted, statusUri: objectId, excerpt }));
      return result;
    }
    if (mentionsOf(object).some(href => sameUri(href, recipientWebId))) {
      result.add.push(draft('mention', `post:${objectId}`, { statusUri: objectId, excerpt }));
      return result;
    }
    // A new post from someone the recipient gets alerts from: posts, and replies only when asked for (as Bluesky
    // offers; Mastodon sends posts only). The post is their own, not a boost (an Announce never gets here).
    const alerts = options.alerts;
    if (
      alerts &&
      sameUri(idOf(object.attributedTo) ?? actorUri, actorUri) &&
      (parent ? alerts.replies : alerts.posts)
    ) {
      result.add.push(draft('status', `status:${objectId}`, { statusUri: objectId, excerpt }));
    }
    return result;
  }

  return result;
}
