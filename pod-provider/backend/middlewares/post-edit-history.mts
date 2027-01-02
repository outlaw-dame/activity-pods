/**
 * Post edits: the edit time, the original publish time, and the post's earlier versions.
 *
 * Posts on this provider can be edited with no time limit, so every edit has to stay honest and
 * readable on both networks. A post is stored with ldp.resource.put whether it is edited through
 * the outbox (an Update) or written straight to the Pod, so this middleware wraps that put for a
 * post on this provider (Note, Article, Page, Question) that is already stored and:
 *
 * 1. Keeps `published` as stored. An edit never changes when a post was first published, whatever
 *    the client sent.
 * 2. Sets `updated` to the time of the edit when what readers see changed (text, summary, title,
 *    sensitive flag, attachments, tags). Mastodon applies an edit to a post's text only when
 *    `updated` is newer than what it has, and the ATProto side of the bridge reads it as the edit
 *    time. A put that changes nothing readers see keeps the stored `updated`.
 * 3. Keeps the post's earlier versions in the post itself, under apods:editHistory: a JSON list,
 *    newest last, of what readers saw before each edit and when that version was current. The
 *    list is written in the same store write as the edit (no extra writes), is read by whoever
 *    may read the post, moves with the Pod, and is deleted with the post. The stored list always
 *    wins over one a client sends, so a client can't rewrite it. It keeps the last
 *    MAX_VERSIONS versions and at most MAX_HISTORY_BYTES, dropping the oldest first.
 *
 * Off switch: SEMAPPS_POST_EDIT_HISTORY=false stores puts as sent again.
 */

import { numberPostFiles, presentPostFiles } from '../utils/post-attachment-order.mts';
import { isLocalUri, isPostResource, idOf } from './lazy-post-collections.mts';

const AS = 'https://www.w3.org/ns/activitystreams#';
export const EDIT_HISTORY = 'http://activitypods.org/ns/core#editHistory';
const EDIT_HISTORY_KEYS = [EDIT_HISTORY, 'apods:editHistory', 'editHistory'];
export const MAX_VERSIONS = 20;
export const MAX_HISTORY_BYTES = 64 * 1024;

/** What readers see of a post: a change to any of these is an edit. */
export const EDITABLE_FIELDS = [
  'content',
  'contentMap',
  'summary',
  'summaryMap',
  'name',
  'nameMap',
  'sensitive',
  'attachment',
  'tag'
] as const;

type JsonRecord = Record<string, unknown>;
interface CallOptions {
  meta?: Record<string, unknown>;
}
interface MiddlewareContext {
  params?: JsonRecord | null;
  meta?: JsonRecord | null;
  call: (action: string, params?: Record<string, unknown>, opts?: CallOptions) => Promise<unknown>;
}
type ActionHandler = (ctx: MiddlewareContext) => unknown;
interface ActionDefinition {
  name: string;
}
interface Options {
  baseUrl?: string;
  enabled?: boolean;
  now?: () => Date;
  logger?: { warn?: (...args: unknown[]) => void };
}

/** One earlier version of a post: what readers saw, and from when. */
export interface PostVersion {
  /** When this version became current: its `updated`, or `published` for the first version. */
  at: string | null;
  [field: string]: unknown;
}

/** A property under its compact name, `as:` prefix or full IRI. */
function read(resource: JsonRecord | null | undefined, compact: string) {
  if (!resource) return undefined;
  if (resource[compact] !== undefined) return resource[compact];
  if (resource[`as:${compact}`] !== undefined) return resource[`as:${compact}`];
  return resource[`${AS}${compact}`];
}

/** The resource without a property, under any of its names. */
function without(resource: JsonRecord, compact: string): JsonRecord {
  const copy = { ...resource };
  delete copy[compact];
  delete copy[`as:${compact}`];
  delete copy[`${AS}${compact}`];
  return copy;
}

function asTime(value: unknown): string | null {
  const first = Array.isArray(value) ? value[0] : value;
  const raw = first && typeof first === 'object' ? (first as JsonRecord)['@value'] : first;
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const parsed = Date.parse(raw);
  return Number.isNaN(parsed) ? null : new Date(parsed).toISOString();
}

/** A JSON value with object keys sorted, so two equal values compare equal as strings. */
function canonical(value: unknown): string {
  if (value === undefined || value === null) return 'null';
  // JSON-LD writes one value and a list of that one value alike.
  if (Array.isArray(value) && value.length === 1) return canonical(value[0]);
  if (Array.isArray(value) && value.length === 0) return 'null';
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    const record = value as JsonRecord;
    return `{${Object.keys(record)
      .filter(key => record[key] !== undefined)
      .sort()
      .map(key => `${JSON.stringify(key)}:${canonical(record[key])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
}

/** Whether what readers see differs between the stored post and the one being stored. */
export function isVisibleEdit(stored: JsonRecord, next: JsonRecord): boolean {
  // The numbers that keep a post's files in order are the store's own; the order itself is seen. A post read in the
  // Pod and sent back still has its old numbers, but it is stored in the order it is sent in.
  const before = presentPostFiles(stored);
  const after = presentPostFiles(numberPostFiles(next));
  return EDITABLE_FIELDS.some(field => canonical(read(before, field)) !== canonical(read(after, field)));
}

/** The stored post's history list, or an empty list when it has none or it can't be read. */
export function readHistory(resource: JsonRecord | null | undefined): PostVersion[] {
  if (!resource) return [];
  for (const key of EDIT_HISTORY_KEYS) {
    let value = resource[key];
    if (value === undefined) continue;
    if (Array.isArray(value)) value = value[0];
    if (value && typeof value === 'object') value = (value as JsonRecord)['@value'];
    if (typeof value !== 'string') return [];
    try {
      const parsed = JSON.parse(value);
      return Array.isArray(parsed)
        ? parsed.filter((entry): entry is PostVersion => !!entry && typeof entry === 'object' && !Array.isArray(entry))
        : [];
    } catch {
      return [];
    }
  }
  return [];
}

/** What readers saw of a stored post, as one history entry. */
export function versionOf(stored: JsonRecord): PostVersion {
  const version: PostVersion = { at: asTime(read(stored, 'updated')) ?? asTime(read(stored, 'published')) };
  const seen = presentPostFiles(stored);
  for (const field of EDITABLE_FIELDS) {
    const value = read(seen, field);
    if (value !== undefined) version[field] = value;
  }
  return version;
}

/** The history with one more version, kept within MAX_VERSIONS and MAX_HISTORY_BYTES (oldest dropped first). */
export function appendVersion(history: PostVersion[], version: PostVersion): PostVersion[] {
  const list = [...history, version].slice(-MAX_VERSIONS);
  while (list.length > 1 && Buffer.byteLength(JSON.stringify(list), 'utf8') > MAX_HISTORY_BYTES) list.shift();
  // A single version too large to keep is dropped too: the post itself still holds the current text.
  if (list.length === 1 && Buffer.byteLength(JSON.stringify(list), 'utf8') > MAX_HISTORY_BYTES) return [];
  return list;
}

/** The post to store, given the post as stored and the post as sent. */
export function withEditHistory(stored: JsonRecord, next: JsonRecord, now: Date): JsonRecord {
  let resource: JsonRecord = next;
  for (const key of EDIT_HISTORY_KEYS) {
    if (key in resource) {
      resource = { ...resource };
      delete resource[key];
    }
  }

  const published = read(stored, 'published');
  if (published !== undefined) resource = { ...without(resource, 'published'), published };

  const history = readHistory(stored);
  const storedUpdated = read(stored, 'updated');
  if (isVisibleEdit(stored, next)) {
    resource = { ...without(resource, 'updated'), updated: now.toISOString() };
    const kept = appendVersion(history, versionOf(stored));
    if (kept.length > 0) resource[EDIT_HISTORY] = JSON.stringify(kept);
    return resource;
  }

  // Nothing readers see changed: the post keeps its edit time and its history as stored.
  resource = without(resource, 'updated');
  if (storedUpdated !== undefined) resource.updated = storedUpdated;
  if (history.length > 0) resource[EDIT_HISTORY] = JSON.stringify(history);
  return resource;
}

export const PostEditHistoryMiddleware = ({ baseUrl, enabled = true, now = () => new Date(), logger }: Options = {}) => {
  async function readStored(ctx: MiddlewareContext, resourceUri: string): Promise<JsonRecord | null> {
    try {
      const exists = await ctx.call('ldp.resource.exist', { resourceUri, webId: 'system' });
      if (exists === false) return null;
      const stored = (await ctx.call('ldp.resource.get', {
        resourceUri,
        accept: 'application/ld+json',
        webId: 'system'
      })) as JsonRecord | null;
      return stored && typeof stored === 'object' ? stored : null;
    } catch (error) {
      logger?.warn?.('[PostEditHistory] could not read the stored post; storing it as sent', {
        resourceUri,
        error: error instanceof Error ? error.message : String(error)
      });
      return null;
    }
  }

  function wrapPut(next: ActionHandler): ActionHandler {
    return async ctx => {
      const params = ctx.params;
      const resource = params?.resource as JsonRecord | undefined;
      const resourceUri = idOf(resource?.id ?? resource?.['@id']);
      if (!resource || typeof resource !== 'object' || !resourceUri || !isLocalUri(resourceUri, baseUrl)) {
        return next(ctx);
      }
      if (!isPostResource(resource)) return next(ctx);
      if (params?.contentType && !/json/i.test(String(params.contentType))) return next(ctx);

      const stored = await readStored(ctx, resourceUri);
      if (!stored || !isPostResource(stored)) return next(ctx);

      ctx.params = { ...params, resource: withEditHistory(stored, resource, now()) };
      return next(ctx);
    };
  }

  return {
    name: 'PostEditHistoryMiddleware',
    localAction(next: ActionHandler, action: ActionDefinition) {
      if (!enabled || action.name !== 'ldp.resource.put') return next;
      return wrapPut(next);
    }
  };
};
