/**
 * Fill in `attributedTo` on what an outbox post creates or rewrites, when the poster left it out.
 *
 * SemApps uses an object's `attributedTo` as the actor of the Create it wraps the object in, but never adds
 * one: a client that posts `Create { object: Note }` without it stores and federates a Note with no author.
 * ActivityPub software leans on that property: Mastodon, Misskey, Pleroma/Akkoma and Lemmy attribute (and
 * check the origin of) a post they fetch by its id from `attributedTo`, so such a post can't be resolved by
 * search, a reply's parent fetch or a quote, and pulling a conversation from its origin breaks.
 *
 * The author is the outbox owner: ActorBindingMiddleware already refuses an activity or object that names
 * anyone else. Only content objects (the Activity Streams object types below) are filled, never actors,
 * collections, links or tombstones, and an object that names its author in any form (compact, prefixed,
 * expanded, or an alias in the poster's own context, as JSON-LD reads it) is left as it is.
 *
 * On by default. Off switch: POD_FILL_ATTRIBUTED_TO=false (read on every call).
 */
type JsonRecord = Record<string, unknown>;

export const FILL_ENV = 'POD_FILL_ATTRIBUTED_TO';
const AS = 'https://www.w3.org/ns/activitystreams#';
const AS_CONTEXT = 'https://www.w3.org/ns/activitystreams';
const ATTRIBUTED_TO_KEYS = ['attributedTo', 'as:attributedTo', `${AS}attributedTo`];
const OBJECT_KEYS = ['object', 'as:object', `${AS}object`];
const OBJECT_BEARING_TYPES = new Set(['Create', 'Update']);
// Activity Streams 2.0 object types (Vocabulary, section 3.3) that are content an author writes.
export const CONTENT_TYPES = new Set([
  'Article',
  'Audio',
  'Document',
  'Event',
  'Image',
  'Note',
  'Page',
  'Question',
  'Video'
]);

export function isFillEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env[FILL_ENV] !== 'false';
}

function isObject(value: unknown): value is JsonRecord {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function listOf(value: unknown): unknown[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

function shortType(type: string) {
  return type.startsWith(AS) ? type.slice(AS.length) : type.replace(/^as:/u, '');
}

function typesOf(node: JsonRecord): string[] {
  return listOf(node.type ?? node['@type'])
    .filter((type): type is string => typeof type === 'string')
    .map(shortType);
}

function hasAuthorKey(node: JsonRecord) {
  return ATTRIBUTED_TO_KEYS.some(key => node[key] !== undefined && node[key] !== null);
}

function isContent(node: JsonRecord) {
  return typesOf(node).some(type => CONTENT_TYPES.has(type));
}

/** True when the poster's @context is (or includes) the Activity Streams context, so `attributedTo` is a term. */
function definesAttributedTo(context: unknown) {
  return listOf(context).some(
    entry =>
      (typeof entry === 'string' && entry.replace(/\/$/u, '').replace(/\.jsonld$/u, '') === AS_CONTEXT) ||
      (isObject(entry) && entry.attributedTo !== undefined)
  );
}

/**
 * Whether the poster named an author under a term of their own: as JSON-LD reads the params, the activity (a
 * bare object) or an object a Create / Update carries has as:attributedTo. Nodes nested deeper (an inline
 * parent, a quoted post) name their own authors and don't count.
 */
function expandedNamesAuthor(expanded: unknown): boolean {
  const named = (node: unknown) => isObject(node) && listOf(node[`${AS}attributedTo`]).length > 0;
  return listOf(expanded).some(
    node => isObject(node) && (named(node) || listOf(node[`${AS}object`]).some(named))
  );
}

/**
 * The outbox params with `attributedTo` set to `ownerUri` on each content object that lacks one, or null when
 * nothing needs filling. `expanded` is jsonld.expand's output of the same params (null when not available):
 * when it names an author anywhere, the poster wrote one under a term of their own and nothing is changed.
 */
export function fillAttributedTo(activity: JsonRecord, ownerUri: string, expanded: unknown): JsonRecord | null {
  if (!isObject(activity) || typeof ownerUri !== 'string' || !ownerUri) return null;
  if (expandedNamesAuthor(expanded)) return null;
  // With no @context, SemApps adds the Pod's, which includes Activity Streams.
  const compact = activity['@context'] === undefined || definesAttributedTo(activity['@context']);
  const author = compact ? { attributedTo: ownerUri } : { [`${AS}attributedTo`]: { '@id': ownerUri } };

  // A bare object, which SemApps wraps in a Create.
  if (isContent(activity)) return hasAuthorKey(activity) ? null : { ...activity, ...author };

  if (!typesOf(activity).some(type => OBJECT_BEARING_TYPES.has(type))) return null;
  let changed = false;
  const next: JsonRecord = { ...activity };
  for (const key of OBJECT_KEYS) {
    if (next[key] === undefined) continue;
    const filled = listOf(next[key]).map(object => {
      if (!isObject(object) || !isContent(object) || hasAuthorKey(object)) return object;
      changed = true;
      return { ...object, ...author };
    });
    next[key] = Array.isArray(next[key]) ? filled : filled[0];
  }
  return changed ? next : null;
}
