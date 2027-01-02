/**
 * Keeps the files of a post in the order the poster put them.
 *
 * A Pod stores a post as triples, and those of one property have no order. So the pictures, videos and sounds of a
 * carousel came back in another order on each read: other servers, the Bluesky side and the poster's own app could
 * each show a different one, and "the first video" was any of them. Each file gets a number when the post is written,
 * as the links of a profile do (utils/actor-attachment-order.mts), and reads are sorted by it.
 *
 * A post is also stored and read inside something else: in its Create or Update, on a page of an outbox, in a
 * container. Those are followed. Profiles are left to the code that handles them.
 */
import { numberAttachments, orderAttachments } from './actor-attachment-order.mts';
import { hasActorType } from './actor-metadata.mts';

type JsonRecord = Record<string, unknown>;

const isRecord = (value: unknown): value is JsonRecord =>
  !!value && typeof value === 'object' && !Array.isArray(value) && !Buffer.isBuffer(value);

/** Where a document holds posts: an activity's object, a collection's items, its first page, a container, a graph. */
const HOLDERS = [
  'object',
  'orderedItems',
  'items',
  'first',
  'ldp:contains',
  'http://www.w3.org/ns/ldp#contains',
  '@graph'
];
// A page holds activities that hold posts.
const MAX_DEPTH = 4;
const MENTIONS_POSITION = /schema\.org\/position"|schema:position"/u;

/** The document with `change` applied to each post in it; the same object when nothing changed. Never edits its input. */
function eachPost<T>(value: T, change: (post: JsonRecord) => JsonRecord, depth = 0): T {
  if (depth > MAX_DEPTH) return value;
  if (Array.isArray(value)) {
    let changed = false;
    const items = value.map(item => {
      const next = eachPost(item as unknown, change, depth);
      if (next !== item) changed = true;
      return next;
    });
    return changed ? (items as T) : value;
  }
  if (!isRecord(value)) return value;
  let result: JsonRecord = hasActorType(value) ? value : change(value);
  for (const key of HOLDERS) {
    const held = value[key];
    if (!held || typeof held !== 'object') continue;
    const next = eachPost(held, change, depth + 1);
    if (next !== held) result = { ...result, [key]: next };
  }
  return result as T;
}

/** The document with a number on each file of its posts, for the store. */
export const numberPostFiles = <T,>(document: T): T => eachPost(document, post => numberAttachments(post));

/** The document with the files of its posts in order, still numbered: for the Pod's own code, which may save it again. */
export const sortPostFiles = <T,>(document: T): T =>
  eachPost(document, post => orderAttachments(post, { keepNumbers: true }));

/** The document with the files of its posts in order and without their numbers, for everyone else. */
export function presentPostFiles<T>(document: T): T {
  if (typeof document !== 'string') return eachPost(document, post => orderAttachments(post));
  // Most reads have no numbers to take out; those aren't parsed.
  if (!document.trimStart().startsWith('{') || !MENTIONS_POSITION.test(document)) return document;
  let parsed: unknown;
  try {
    parsed = JSON.parse(document);
  } catch {
    return document;
  }
  const presented = presentPostFiles(parsed);
  return presented === parsed ? document : (JSON.stringify(presented) as T);
}
