/**
 * One copy of a received post per Pod: the inbox activity links to the post instead of holding a second copy.
 *
 * When a Pod receives a Create or Update for a post from elsewhere, the synchronizer stores the post as its own
 * resource, and the inbox stored the activity with the whole post folded into it as a blank node (SemApps'
 * objectIdToCurrent), so every post was in the Pod twice. Now the activity keeps only a link to the post
 * (`object: <post>`) and a marker saying so, on every write path of a received activity:
 *  - apdm.local-write.storeAndLinkMany (the merged write of a post and its Create in one update): when the post is
 *    one of the items;
 *  - apdm.local-write.storeAndLink and ldp.remote.store (the combined and the step-by-step writes): when the Pod's
 *    dataset already holds the post, which the synchronizer stored before the inbox stores the activity (one ASK).
 * A post the Pod doesn't hold keeps its folded copy. Nothing else changes in what is written.
 *
 * Reading puts the post back: an ldp.resource.get of a marked activity, as JSON, embeds the post the Pod holds, in
 * the same shape as before (`object: { current: <post>, ... }`), read with the caller's own rights. So collections,
 * activity.get and apps see the same document, now with the post as it stands after any edit (an Update shows the
 * post's current version, not the one it carried). A post the caller
 * can't read, or that is gone, stays a link.
 *
 * Off switch: POD_INBOX_OBJECT_LINK=false (read on every call). Activities already stored keep their copy.
 */
import { MIME_TYPES } from '@semapps/mime-types';

type JsonRecord = Record<string, unknown>;

export const ENV = 'POD_INBOX_OBJECT_LINK';
export const MARKER = 'http://activitypods.org/ns/core#objectStoredSeparately';
/** Set on the read that fetches a post to embed, so that read is never expanded in turn. */
export const NESTED = 'inboxObjectLinkNested';
const MARKER_KEYS = new Set([MARKER, 'apods:objectStoredSeparately', 'objectStoredSeparately']);
const CURRENT_KEYS = ['current', 'as:current', 'https://www.w3.org/ns/activitystreams#current'];
// A Create or Update carries the post it creates or changes; the synchronizer stores that post as its own resource.
const LINKABLE_TYPES = new Set([
  'Create',
  'as:Create',
  'https://www.w3.org/ns/activitystreams#Create',
  'Update',
  'as:Update',
  'https://www.w3.org/ns/activitystreams#Update'
]);
// No character that could end an IRI in SPARQL.
const IRI_BODY = /^https?:\/\/[^\s<>"{}|\\^`]+$/u;

export function isEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env[ENV] !== 'false';
}

const idOf = (value: unknown): string | null => {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object') {
    const record = value as JsonRecord;
    const id = record.id ?? record['@id'];
    return typeof id === 'string' ? id : null;
  }
  return null;
};

const typesOf = (value: JsonRecord): string[] => {
  const raw = value.type ?? value['@type'];
  return (Array.isArray(raw) ? raw : [raw]).filter((t): t is string => typeof t === 'string');
};

/** The `current` of a folded object (objectIdToCurrent's blank node), when it is one. */
export function foldedObjectId(object: unknown): string | null {
  if (!object || typeof object !== 'object' || Array.isArray(object)) return null;
  const record = object as JsonRecord;
  if (record.id !== undefined || record['@id'] !== undefined) return null;
  for (const key of CURRENT_KEYS) {
    const current = idOf(record[key]);
    if (current) return current;
  }
  return null;
}

/** The post a Create or Update folds (objectIdToCurrent), when it can be stored as a link instead. */
export function linkableObjectId(resource: JsonRecord, baseUrl?: string): string | null {
  if (!typesOf(resource).some(t => LINKABLE_TYPES.has(t))) return null;
  const objectId = foldedObjectId(resource.object);
  if (!objectId || objectId === idOf(resource) || !IRI_BODY.test(objectId)) return null;
  // Only a link that a read will put back: otherwise the folded copy stays.
  return mayEmbed(resource, objectId, baseUrl) ? objectId : null;
}

/** The activity with its folded post replaced by a link to it, and the marker. */
export function withObjectLink(resource: JsonRecord, objectId: string): JsonRecord {
  return { ...resource, object: objectId, [MARKER]: true };
}

/**
 * The items of a storeAndLinkMany call, with each Create or Update that folds a post stored in the same call reduced
 * to a link to it plus the marker. Items are not changed in place; anything else is returned as it was.
 */
export function linkObjectsStoredTogether<T extends { resource: JsonRecord }>(items: T[], baseUrl?: string): T[] {
  const storedIds = new Set(items.map(item => idOf(item.resource)).filter((id): id is string => Boolean(id)));
  return items.map(item => {
    const objectId = linkableObjectId(item.resource, baseUrl);
    if (!objectId || !storedIds.has(objectId)) return item;
    return { ...item, resource: withObjectLink(item.resource, objectId) };
  });
}

/** Whether a read document carries the marker, and the key it carries it under. */
function markerKey(doc: JsonRecord): string | null {
  for (const key of Object.keys(doc)) {
    if (!MARKER_KEYS.has(key)) continue;
    const value = doc[key];
    const flag = value && typeof value === 'object' ? (value as JsonRecord)['@value'] : value;
    if (flag === true || flag === 'true') return key;
  }
  return null;
}

/** The post as it was folded into the activity before: its fields, with `current` in place of its id. */
export function foldObject(object: JsonRecord): JsonRecord {
  const rest: JsonRecord = { ...object };
  const current = rest.id ?? rest['@id'];
  delete rest.id;
  delete rest['@id'];
  delete rest['@context'];
  return { ...rest, current };
}

/**
 * Only what this marker can mean: a Create or Update whose post (or, for a profile Update, the actor itself) comes from
 * its sender's own server. A received activity keeps
 * its sender's id, so the Pod holding it can't be told from that id; instead, a post on this provider must be under
 * the sender's own Pod. A sender can't use a marker of its own to make a Pod show the owner's (or anyone's) other data.
 */
export function mayEmbed(activity: JsonRecord, objectId: string, baseUrl?: string): boolean {
  if (!typesOf(activity).some(t => LINKABLE_TYPES.has(t))) return false;
  const actorId = idOf(activity.actor);
  if (!actorId) return false;
  try {
    const object = new URL(objectId);
    if (object.protocol !== 'https:' && object.protocol !== 'http:') return false;
    if (object.origin !== new URL(actorId).origin) return false;
  } catch {
    return false;
  }
  const base = String(baseUrl || '').replace(/\/$/u, '');
  const onThisProvider = Boolean(base) && (objectId === base || objectId.startsWith(`${base}/`));
  const actorBase = actorId.replace(/\/$/u, '');
  return !onThisProvider || objectId === actorBase || objectId.startsWith(`${actorBase}/`);
}

interface MiddlewareContext {
  params: JsonRecord & { resourceUri?: unknown; accept?: unknown; webId?: unknown; resource?: unknown; dataset?: unknown; mirrorGraph?: unknown };
  meta: JsonRecord & { webId?: string; impersonatedUser?: string; dataset?: string };
  call: (action: string, params?: object, opts?: object) => Promise<unknown>;
}
type ActionHandler = (ctx: MiddlewareContext) => Promise<unknown>;

const isJsonAccept = (accept: unknown) =>
  accept === undefined || accept === MIME_TYPES.JSON || (typeof accept === 'string' && accept.includes('json'));

/** Puts the post back into a marked activity, as the caller may read it. */
export async function embedLinkedObject(ctx: MiddlewareContext, doc: unknown, baseUrl?: string): Promise<unknown> {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return doc;
  const record = doc as JsonRecord;
  const key = markerKey(record);
  if (!key) return doc;
  const rest: JsonRecord = { ...record };
  delete rest[key];
  // A link reads back as the bare id, or as a node with nothing but its id.
  const linked = rest.object;
  const objectId =
    typeof linked === 'string'
      ? linked
      : linked && typeof linked === 'object' && !Array.isArray(linked) && Object.keys(linked).every(k => k === 'id' || k === '@id')
        ? idOf(linked)
        : null;
  // One level only: a post read to be embedded is never itself expanded, so a marker pointing at its own activity,
  // or activities pointing at each other, cost one extra read at most.
  if (!objectId || objectId === idOf(rest) || ctx.meta[NESTED] === true || !mayEmbed(rest, objectId, baseUrl)) return rest;
  // Moleculer merges a child call's meta back into the caller's: the flag is put back as it was afterwards, so the
  // next activity read in the same context (a collection page) is still expanded.
  const meta = ctx.meta;
  const hadFlag = Object.prototype.hasOwnProperty.call(meta, NESTED);
  const previousFlag = meta[NESTED];
  try {
    // As the caller reads the activity: the same webId, in the same Pod's dataset.
    const webId = ctx.params.webId ?? meta.webId;
    const childMeta: JsonRecord = { [NESTED]: true };
    for (const key of ['webId', 'impersonatedUser', 'dataset'] as const) {
      if (meta[key] !== undefined) childMeta[key] = meta[key];
    }
    const object = await ctx.call(
      'ldp.resource.get',
      { resourceUri: objectId, accept: MIME_TYPES.JSON, ...(webId !== undefined ? { webId } : {}) },
      { meta: childMeta }
    );
    if (object && typeof object === 'object' && !Array.isArray(object)) {
      return { ...rest, object: foldObject(object as JsonRecord) };
    }
  } catch {
    // Gone, or not readable by the caller: the link stays.
  } finally {
    if (hadFlag) meta[NESTED] = previousFlag;
    else delete meta[NESTED];
  }
  return rest;
}

/** Whether the Pod's dataset already holds the post as a resource of its own (it has a type there). */
export async function isStoredInPod(ctx: MiddlewareContext, objectId: string, dataset: string): Promise<boolean> {
  if (!IRI_BODY.test(objectId)) return false;
  try {
    const answer = await ctx.call('triplestore.query', {
      query: `ASK { <${objectId}> a ?type }`,
      accept: MIME_TYPES.JSON,
      dataset,
      webId: 'system'
    });
    return answer === true || (answer as { boolean?: unknown } | null)?.boolean === true;
  } catch {
    return false;
  }
}

/**
 * The step-by-step writes of a received activity (apdm.local-write.storeAndLink, ldp.remote.store): the synchronizer
 * stored the post before the inbox stores the activity, so when the Pod holds it the activity keeps only a link.
 */
export async function linkWhenStored(ctx: MiddlewareContext, baseUrl?: string): Promise<void> {
  const params = ctx.params;
  const resource = params?.resource;
  if (!resource || typeof resource !== 'object' || Array.isArray(resource) || params.mirrorGraph) return;
  const objectId = linkableObjectId(resource as JsonRecord, baseUrl);
  const dataset = typeof params.dataset === 'string' ? params.dataset : ctx.meta.dataset;
  if (!objectId || typeof dataset !== 'string' || !dataset) return;
  if (await isStoredInPod(ctx, objectId, dataset)) {
    ctx.params = { ...params, resource: withObjectLink(resource as JsonRecord, objectId) };
  }
}

const WRITE_ACTIONS = new Set(['apdm.local-write.storeAndLink', 'ldp.remote.store']);

export function InboxObjectLinkMiddleware({ baseUrl }: { baseUrl?: string } = {}) {
  return {
    name: 'InboxObjectLinkMiddleware',
    localAction(next: ActionHandler, action: { name?: string }) {
      if (action?.name && WRITE_ACTIONS.has(action.name)) {
        return async (ctx: MiddlewareContext) => {
          if (isEnabled()) await linkWhenStored(ctx, baseUrl);
          return next(ctx);
        };
      }
      if (action?.name === 'ldp.resource.get') {
        return async (ctx: MiddlewareContext) => {
          const result = await next(ctx);
          // JSON reads only: other formats show the stored triples as they are.
          if (!isJsonAccept(ctx.params?.accept)) return result;
          return embedLinkedObject(ctx, result, baseUrl);
        };
      }
      return next;
    }
  };
}
