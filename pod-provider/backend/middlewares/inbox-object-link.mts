/**
 * One copy of a received post per Pod: the inbox activity links to the post instead of holding a second copy.
 *
 * When a Pod receives a Create for a post from elsewhere, the synchronizer stores the post as its own resource, and
 * the inbox stored the Create with the whole post folded into it as a blank node (SemApps' objectIdToCurrent), so
 * every post was in the Pod twice. Now, when the post and its Create are written together
 * (apdm.local-write.storeAndLinkMany, the merged inbound write), the Create keeps only a link to the post
 * (`object: <post>`) and a marker saying so. Nothing else changes in what is written.
 *
 * Reading puts the post back: an ldp.resource.get of a marked activity, as JSON, embeds the post the Pod holds, in
 * the same shape as before (`object: { current: <post>, ... }`), read with the caller's own rights. So collections,
 * activity.get and apps see the same document, now with the post as it stands after any edit. A post the caller
 * can't read, or that is gone, stays a link.
 *
 * Off switch: POD_INBOX_OBJECT_LINK=false (read on every call). Activities already stored keep their copy.
 */
import { MIME_TYPES } from '@semapps/mime-types';

type JsonRecord = Record<string, unknown>;

export const ENV = 'POD_INBOX_OBJECT_LINK';
export const MARKER = 'http://activitypods.org/ns/core#objectStoredSeparately';
const MARKER_KEYS = new Set([MARKER, 'apods:objectStoredSeparately', 'objectStoredSeparately']);
const CURRENT_KEYS = ['current', 'as:current', 'https://www.w3.org/ns/activitystreams#current'];
const CREATE_TYPES = new Set(['Create', 'as:Create', 'https://www.w3.org/ns/activitystreams#Create']);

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

/**
 * The items of a storeAndLinkMany call, with each Create that folds a post stored in the same call reduced to a link
 * to it plus the marker. Items are not changed in place; anything else is returned as it was.
 */
export function linkObjectsStoredTogether<T extends { resource: JsonRecord }>(items: T[]): T[] {
  const storedIds = new Set(items.map(item => idOf(item.resource)).filter((id): id is string => Boolean(id)));
  return items.map(item => {
    const resource = item.resource;
    if (!typesOf(resource).some(t => CREATE_TYPES.has(t))) return item;
    const objectId = foldedObjectId(resource.object);
    if (!objectId || objectId === idOf(resource) || !storedIds.has(objectId)) return item;
    return { ...item, resource: { ...resource, object: objectId, [MARKER]: true } };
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
 * Only what this marker can mean: a Create whose post comes from its sender's own server. A received activity keeps
 * its sender's id, so the Pod holding it can't be told from that id; instead, a post on this provider must be under
 * the sender's own Pod. A sender can't use a marker of its own to make a Pod show the owner's (or anyone's) other data.
 */
export function mayEmbed(activity: JsonRecord, objectId: string, baseUrl?: string): boolean {
  if (!typesOf(activity).some(t => CREATE_TYPES.has(t))) return false;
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
  return !onThisProvider || objectId.startsWith(`${actorId.replace(/\/$/u, '')}/`);
}

interface MiddlewareContext {
  params: JsonRecord & { resourceUri?: unknown; accept?: unknown; webId?: unknown };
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
  if (!objectId || !mayEmbed(rest, objectId, baseUrl)) return rest;
  try {
    // As the caller reads the activity: the same webId, in the same Pod's dataset.
    const webId = ctx.params.webId ?? ctx.meta.webId;
    const object = await ctx.call(
      'ldp.resource.get',
      { resourceUri: objectId, accept: MIME_TYPES.JSON, ...(webId !== undefined ? { webId } : {}) },
      { meta: { webId: ctx.meta.webId, impersonatedUser: ctx.meta.impersonatedUser, dataset: ctx.meta.dataset } }
    );
    if (object && typeof object === 'object' && !Array.isArray(object)) {
      return { ...rest, object: foldObject(object as JsonRecord) };
    }
  } catch {
    // Gone, or not readable by the caller: the link stays.
  }
  return rest;
}

export function InboxObjectLinkMiddleware({ baseUrl }: { baseUrl?: string } = {}) {
  return {
    name: 'InboxObjectLinkMiddleware',
    localAction(next: ActionHandler, action: { name?: string }) {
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
