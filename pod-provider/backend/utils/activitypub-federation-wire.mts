// Shape a Pod's outgoing ActivityPub activity the way Mastodon and the servers built to talk to it expect.
//
// A Pod stores its posts as RDF and reads them back through its own JSON-LD context. That context maps the
// `as:` prefix, so the public address compacts to "as:Public", and it keeps creation times as `dc:created`.
// Both are valid JSON-LD, and Mastodon accepts them. But many servers read ActivityPub as plain JSON:
// PeerTube rejects any activity whose `to` or `cc` holds an entry that is not a URL, and PeerTube and WAFRN
// need a `published` date on the object of a Create. Mastodon itself always sends the full public address
// and a `published` date. So, on the way out:
//   - "as:Public" and "Public" in to, cc and audience become https://www.w3.org/ns/activitystreams#Public;
//   - an embedded object with no `published` gets one from its `dc:created`;
//   - a delivered Create leaves out its `context` when that isn't its post's. FEP-f228 has a new thread's Create name
//     the collection of activities and its post the collection of posts, and Akkoma refuses such a pair, so none of the
//     post reached it. The post still names both collections, and the Create read from the Pod keeps its `context`.
// The same shape is served when another server reads a post, a collection page or an actor from a Pod
// (PeerTube, for one, fetches a reply by its id before storing it as a comment).
// Nothing else changes, and the stored copy is untouched. Kill switch: APDM_FEDERATION_WIRE_NORMALIZE=false.

type JsonObject = Record<string, unknown>;

export const FEDERATION_WIRE_ENV = 'APDM_FEDERATION_WIRE_NORMALIZE';
export const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const PUBLIC_ALIASES = new Set(['as:Public', 'Public']);
const ADDRESSING_KEYS = ['to', 'cc', 'audience'];
const CREATED_KEYS = ['dc:created', 'http://purl.org/dc/terms/created'];
// An activity's object, and an object's object (an Announce of a Create), are the levels servers read.
const MAX_DEPTH = 3;
const ITEM_KEYS = ['orderedItems', 'items'];

function isPlainObject(value: unknown): value is JsonObject {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function isFederationWireNormalizeEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = String(env[FEDERATION_WIRE_ENV] ?? '')
    .trim()
    .toLowerCase();
  return !['0', 'false', 'off', 'no'].includes(raw);
}

function normalizeAddress(value: unknown): unknown {
  if (typeof value === 'string') return PUBLIC_ALIASES.has(value) ? AS_PUBLIC : value;
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (const item of value) {
      const normalized = normalizeAddress(item);
      // "as:Public" next to the full address would otherwise list the public audience twice.
      if (normalized === AS_PUBLIC && out.includes(AS_PUBLIC)) continue;
      out.push(normalized);
    }
    return out;
  }
  return value;
}

function createdDate(value: JsonObject): string | undefined {
  for (const key of CREATED_KEYS) {
    let raw = value[key];
    if (isPlainObject(raw) && typeof raw['@value'] === 'string') raw = raw['@value'];
    if (typeof raw === 'string' && raw.length > 0 && !Number.isNaN(Date.parse(raw))) return raw;
  }
  return undefined;
}

function normalizeNode(value: JsonObject, depth: number, isEmbedded: boolean): JsonObject {
  let output: JsonObject | null = null;
  const set = (key: string, item: unknown) => {
    if (!output) output = { ...value };
    output[key] = item;
  };

  for (const key of ADDRESSING_KEYS) {
    if (!(key in value)) continue;
    const normalized = normalizeAddress(value[key]);
    if (JSON.stringify(normalized) !== JSON.stringify(value[key])) set(key, normalized);
  }

  if (isEmbedded && value.published === undefined && typeof value.id === 'string' && value.type !== undefined) {
    const created = createdDate(value);
    if (created) set('published', created);
  }

  if (depth < MAX_DEPTH && isPlainObject(value.object)) {
    const object = normalizeNode(value.object, depth + 1, true);
    if (object !== value.object) set('object', object);
  }

  // A collection page read by another server (an outbox, a replies page) lists its items inline.
  if (depth === 0) {
    for (const key of ITEM_KEYS) {
      const items = value[key];
      if (!Array.isArray(items)) continue;
      let changed = false;
      const next = items.map(item => {
        if (!isPlainObject(item)) return item;
        const normalized = normalizeNode(item, depth + 1, true);
        if (normalized !== item) changed = true;
        return normalized;
      });
      if (changed) set(key, next);
    }
  }

  return output || value;
}

const refOf = (value: unknown): unknown => (isPlainObject(value) ? (value.id ?? value['@id']) : value);

function withoutForeignContext(activity: JsonObject): JsonObject {
  const { context, ...rest } = activity;
  if (activity.type !== 'Create' || context === undefined || !isPlainObject(activity.object)) return activity;
  // A proof covers every field of what it was made for.
  if (activity.proof !== undefined || activity.signature !== undefined) return activity;
  const ofPost = refOf(activity.object.context);
  return ofPost === undefined || ofPost === refOf(context) ? activity : rest;
}

// Returns the activity to send. It returns the same object when nothing needed to change, and never edits
// its input.
export function toFederationWireActivity<T>(activity: T, env: NodeJS.ProcessEnv = process.env): T {
  if (!isPlainObject(activity) || !isFederationWireNormalizeEnabled(env)) return activity;
  return normalizeNode(withoutForeignContext(activity), 0, false) as T;
}

// The same shaping for a document another server reads from a Pod: the document is itself the object, so it
// gets `published` from its `dc:created` too.
export function toFederationWireDocument<T>(document: T, env: NodeJS.ProcessEnv = process.env): T {
  if (!isPlainObject(document) || !isFederationWireNormalizeEnabled(env)) return document;
  return normalizeNode(document, 0, true) as T;
}
