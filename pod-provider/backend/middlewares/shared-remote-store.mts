/**
 * One copy of a received post per provider (step 2 of "One shared copy of remote posts per provider").
 *
 * A post from elsewhere sent to N of our users used to be stored in full in each of the N Pods. Now its body is
 * stored once, in a provider dataset (SHARED_DATASET), and each recipient Pod keeps a small stub of it: the triples
 * that Pod-local queries and checks read (type, author, dates, thread, audience, interaction collections), plus a
 * marker. Container listings, sorting and filters, conversation context, actor binding and the "already stored"
 * probes keep working on the stub; the bulky part (content, summary, attachments, tags, source, url...) is shared.
 *
 *  - Writing: ldp.remote.store and apdm.local-write.storeAndLink(Many), for a shareable post (a remote Note, Article,
 *    Page, Question, Image, Video, Audio or Event addressed to the public or to followers) written to a Pod's own
 *    default graph. The whole post goes to the shared dataset once (a post written to 1,000 Pods at once is written
 *    there once; an edit rewrites it once), then the Pod gets the stub. Direct messages, MLS objects and anything
 *    else keep their full copy in the Pod. This runs innermost, after the inbound embed check has made the post safe.
 *  - Reading: ldp.remote.getStored of a stub returns the stub's fields over the shared body, so every reader gets the
 *    same document as before. The Pod's stub is what grants the read: a Pod sees a shared post only when it holds a
 *    stub for it, the same rule as when it held a private copy. When the shared copy is missing the read is a 404,
 *    so ldp.remote.get falls back to the origin (signed as the user), as for any post the Pod doesn't hold.
 *  - Deleting: a Delete from the post's own server removes the shared copy at once; each Pod drops its stub as before.
 *  - Exporting: the Pod export fills each stub in with the shared body (management.mts).
 *
 * Off switch: POD_SHARED_REMOTE_STORE=false (read on every call). Pods written before keep their full copies; stubs
 * written while it was on stay readable while it is off.
 */
import { createHash } from 'node:crypto';
import moleculer from 'moleculer';
import { cleanCacheByUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { quotedIrisOf } from '../lib/quote-authorization.mts';

const {
  Errors: { MoleculerError }
} = moleculer;

type JsonRecord = Record<string, unknown>;
type ActionHandler = (ctx: MiddlewareContext) => Promise<unknown>;
export interface MiddlewareContext {
  params: JsonRecord;
  meta: JsonRecord;
  call: (action: string, params?: JsonRecord, opts?: JsonRecord) => Promise<unknown>;
  broker?: { cacher?: unknown };
}

export const ENV = 'POD_SHARED_REMOTE_STORE';
/** Not a valid username (no leading punctuation), so never a Pod's dataset. */
export const SHARED_DATASET = '_shared-remote-posts';
export const MARKER = 'http://activitypods.org/ns/core#bodyInSharedStore';
/** Set while ldp.remote.delete runs, so its own read of the old data returns the stub even without a body. */
export const STUB_ONLY = 'sharedRemoteStoreStubOnly';

const AS = 'https://www.w3.org/ns/activitystreams#';
const MARKER_KEYS = new Set([MARKER, 'apods:bodyInSharedStore', 'bodyInSharedStore']);
const forms = (terms: string[]): Set<string> => new Set(terms.flatMap(t => [t, `as:${t}`, `${AS}${t}`]));
const POST_TYPES = forms(['Note', 'Article', 'Page', 'Question', 'Image', 'Video', 'Audio', 'Event']);
// What stays in each Pod: what Pod-local SPARQL, sorting, checks and access read. Everything else is the shared body.
const STUB_TERMS = forms([
  'attributedTo',
  'published',
  'updated',
  'inReplyTo',
  'context',
  'conversation',
  'to',
  'cc',
  'bto',
  'bcc',
  'audience',
  'likes',
  'shares',
  'replies',
  'quote',
  'quoteUrl',
  'quoteUri'
]);
const STUB_KEYWORDS = new Set(['@context', 'id', '@id', 'type', '@type']);
const AUDIENCE_KEYS = ['to', 'cc', 'audience'];
const PUBLIC = new Set([`${AS}Public`, 'as:Public', 'Public']);
const IRI_BODY = /^https?:\/\/[^\s<>"{}|\\^`]+$/u;
const DEDUPE_TTL_MS = 10 * 60 * 1000;
/** The shared store's own bookkeeping, apart from the bodies: when each post was last opened, and which a local user interacted with. */
export const META_GRAPH = 'http://activitypods.org/ns/core#sharedRemoteMeta';
export const LAST_OPENED = 'http://activitypods.org/ns/core#sharedLastOpened';
export const KEPT = 'http://activitypods.org/ns/core#sharedKept';
const XSD_DATETIME = 'http://www.w3.org/2001/XMLSchema#dateTime';
/** A post read again within this time doesn't rewrite its last-opened date (pruning counts days, not reads). */
const TOUCH_EVERY_MS = 12 * 60 * 60 * 1000;
const TOUCH_MAX = 20000;
const DEDUPE_MAX = 5000;

/**
 * Each shared body is its own named graph, for one post and one audience. So a read, an export, an edit or a delete
 * reaches exactly the triples that post's delivery wrote, embedded nodes and blank nodes included, and never another
 * post's, whatever ids the body links to. And a Pod only ever reads a version addressed to the audience its own stub
 * holds: an edit that narrows a public post to followers is a new graph, and a Pod that only got the public version
 * keeps reading that one, as its own copy did before.
 */
export const BODY_OF = 'http://activitypods.org/ns/core#sharedBodyOf';
const AUDIENCE_TERMS = ['to', 'cc', 'audience', 'bto', 'bcc'];
const normaliseAudience = (id: string): string => (PUBLIC.has(id) ? `${AS}Public` : id);

/** The audience a copy is addressed to, as a stable key: its addressees' ids, sorted. */
export function audienceKeyOf(resource: JsonRecord): string {
  const ids = new Set<string>();
  for (const term of AUDIENCE_TERMS) {
    for (const value of valuesOf(resource, term)) {
      const id = idOf(value);
      if (id) ids.add(normaliseAudience(id));
    }
  }
  return [...ids].sort().join('\n');
}

/**
 * The audience of a post as its RDF says it, so no context, prefix or alias can make two keys for one audience: the
 * IRIs the post's own to/cc/audience/bto/bcc triples point to, in the N-Quads written to the shared store.
 */
export function audienceKeyOfNquads(nquads: string, uri: string): string {
  const ids = new Set<string>();
  const predicates = new Set(AUDIENCE_TERMS.map(term => `<${AS}${term}>`));
  for (const line of nquads.split('\n')) {
    const match = /^<([^>]*)>\s+(<[^>]*>)\s+<([^>]*)>/u.exec(line.trim());
    if (match && match[1] === uri && predicates.has(match[2] as string)) ids.add(normaliseAudience(match[3] as string));
  }
  return [...ids].sort().join('\n');
}

/**
 * The post's version (as:updated, else as:published) read from its expanded RDF, the same predicates the stored copy's
 * version is read with, whatever the post's context calls them.
 */
export function versionOfNquads(nquads: string, uri: string): string | null {
  const found: Record<string, string> = {};
  for (const line of nquads.split('\n')) {
    const match = /^<([^>]*)>\s+<([^>]*)>\s+"((?:[^"\\]|\\.)*)"/u.exec(line.trim());
    if (!match || match[1] !== uri) continue;
    for (const term of ['updated', 'published']) {
      if (match[2] === `${AS}${term}` && found[term] === undefined) {
        const time = Date.parse(match[3] as string);
        if (Number.isFinite(time)) found[term] = new Date(time).toISOString();
      }
    }
  }
  return found.updated ?? found.published ?? null;
}

const STUB_PREDICATES = new Set([...STUB_TERMS].filter(term => term.startsWith(AS)));
const N_TRIPLE = /^<([^>]*)>\s+<([^>]*)>\s+(?:<([^>]*)>|_:\S+|"((?:[^"\\]|\\.)*)"(?:\^\^<([^>]*)>|@([A-Za-z0-9-]+))?)\s*(?:<[^>]*>\s*)?\.\s*$/u;
const unescapeLiteral = (text: string): string =>
  text.replace(/\\(?:u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|(.))/gu, (_m, u4?: string, u8?: string, ch?: string) => {
    if (u4 || u8) return String.fromCodePoint(parseInt((u4 ?? u8) as string, 16));
    return ({ t: '\t', n: '\n', r: '\r', b: '\b', f: '\f' } as Record<string, string>)[ch as string] ?? (ch as string);
  });

/**
 * The fields a stub keeps, read from the post's expanded RDF: whatever the post's context calls them, and literals with
 * their datatype. Keyed by full IRI, so they mean the same in the stub whatever context it is written with; blank nodes
 * stay in the shared body.
 */
export function stubFieldsOfNquads(nquads: string, uri: string): JsonRecord {
  const fields: Record<string, JsonRecord[]> = {};
  for (const line of nquads.split('\n')) {
    const match = N_TRIPLE.exec(line.trim());
    if (!match || match[1] !== uri || !STUB_PREDICATES.has(match[2] as string)) continue;
    let value: JsonRecord | null = null;
    if (match[3] !== undefined) value = { '@id': match[3] };
    else if (match[4] !== undefined) {
      value = { '@value': unescapeLiteral(match[4]) };
      if (match[5]) value['@type'] = match[5];
      else if (match[6]) value['@language'] = match[6];
    }
    if (value) (fields[match[2] as string] ??= []).push(value);
  }
  return fields;
}

const BODY_GRAPH = /^urn:apods:shared-body:[0-9a-f]{40}$/u;

/** The graph a stub names for its body (the marker's value); null for a marker without one. */
export function graphOfStub(stub: JsonRecord): string | null {
  for (const [key, value] of Object.entries(stub)) {
    if (!MARKER_KEYS.has(key)) continue;
    for (const item of arrayOf(value)) {
      const id = idOf(item);
      if (id && BODY_GRAPH.test(id)) return id;
    }
  }
  return null;
}

/** The graph of one post's body for one audience. */
export function bodyGraphOf(uri: string, audienceKey: string): string {
  return `urn:apods:shared-body:${createHash('sha256').update(`${uri}\n${audienceKey}`).digest('hex').slice(0, 40)}`;
}

export function isEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env[ENV] !== 'false';
}

const isRecord = (value: unknown): value is JsonRecord =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value);
const arrayOf = (value: unknown): unknown[] => (value === undefined || value === null ? [] : Array.isArray(value) ? value : [value]);

const idOf = (value: unknown): string | null => {
  if (typeof value === 'string') return value;
  if (isRecord(value)) {
    const id = value.id ?? value['@id'];
    return typeof id === 'string' ? id : null;
  }
  return null;
};

const valuesOf = (resource: JsonRecord, term: string): unknown[] =>
  [term, `as:${term}`, `${AS}${term}`].flatMap(key => arrayOf(resource[key]));

const typesOf = (resource: JsonRecord): string[] =>
  arrayOf(resource.type ?? resource['@type']).filter((t): t is string => typeof t === 'string');

export const hasMarker = (resource: unknown): boolean =>
  isRecord(resource) && Object.keys(resource).some(key => MARKER_KEYS.has(key));

/** A copy without the marker, under any of its names. */
export function withoutMarker(resource: JsonRecord): JsonRecord {
  const rest: JsonRecord = {};
  for (const [key, value] of Object.entries(resource)) if (!MARKER_KEYS.has(key)) rest[key] = value;
  return rest;
}

const originOf = (uri: string): string | null => {
  try {
    return new URL(uri).origin;
  } catch {
    return null;
  }
};

/** Addressed to the public, or to followers (Mastodon's followers-only). Direct messages are not. */
export function isPublicOrFollowers(resource: JsonRecord): boolean {
  const author = valuesOf(resource, 'attributedTo').map(idOf).find(Boolean);
  for (const key of AUDIENCE_KEYS) {
    for (const value of valuesOf(resource, key)) {
      const id = idOf(value);
      if (!id) continue;
      if (PUBLIC.has(id)) return true;
      if ((author && id === `${author}/followers`) || /\/followers$/u.test(id)) return true;
    }
  }
  return false;
}

/** Whether a resource about to be written to a Pod's default graph can keep only a stub there. */
export function isShareable(resource: unknown, baseUrl?: string): resource is JsonRecord {
  if (!isRecord(resource)) return false;
  const id = idOf(resource);
  if (!id || !IRI_BODY.test(id)) return false;
  const origin = originOf(id);
  if (!origin || (baseUrl && origin === originOf(baseUrl))) return false;
  if (!typesOf(resource).some(t => POST_TYPES.has(t))) return false;
  return isPublicOrFollowers(resource);
}

/** A value with an id, or an IRI: never a blank node, so the same triples in the Pod and the shared body are one triple. */
const isNamed = (value: unknown): boolean => typeof value === 'string' || idOf(value) !== null;

/**
 * What the Pod keeps: the stub terms, the JSON-LD keywords, and the marker. A stub term whose value is an embedded
 * blank node (an inline replies collection, say) stays in the shared body only: the Pod and the body would each hold
 * their own blank node for it, and an export or a merge would then show it twice.
 */
export function stubOf(resource: JsonRecord, graph?: string): JsonRecord {
  const stub: JsonRecord = {};
  for (const [key, value] of Object.entries(resource)) {
    if (STUB_KEYWORDS.has(key)) stub[key] = value;
    else if (STUB_TERMS.has(key)) {
      if (Array.isArray(value)) {
        const named = value.filter(isNamed);
        if (named.length > 0) stub[key] = named;
      } else if (isNamed(value) || !isRecord(value)) stub[key] = value;
    }
  }
  // The marker names the graph of the body this Pod was sent, so reads and exports never have to work it out again.
  stub[MARKER] = { '@id': graph ?? bodyGraphOf(idOf(resource) ?? '', audienceKeyOf(resource)) };
  return stub;
}

const stable = (value: unknown): string => {
  if (Array.isArray(value)) return `[${value.map(stable).join(',')}]`;
  if (isRecord(value)) {
    return `{${Object.keys(value)
      .sort()
      .map(key => `${JSON.stringify(key)}:${stable(value[key])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
};

export const hashOf = (resource: JsonRecord): string => createHash('sha256').update(stable(resource)).digest('hex');

const XSD_DATE_TIME = 'http://www.w3.org/2001/XMLSchema#dateTime';

/** A post's version: when it was last updated, else published; null when it has neither as a valid date. */
export function versionOf(resource: JsonRecord): string | null {
  for (const term of ['updated', 'published']) {
    for (const value of valuesOf(resource, term)) {
      const raw = isRecord(value) ? (value['@value'] ?? value.value) : value;
      if (typeof raw !== 'string') continue;
      const time = Date.parse(raw);
      if (Number.isFinite(time)) return new Date(time).toISOString();
    }
  }
  return null;
}

/**
 * One update request (one transaction) that replaces a post's graph, unless the graph already holds a newer version
 * (a later `updated`, else `published`): an older Create or Update delivered late, or to another Pod, never replaces
 * an edit. The new graph is inserted only once the old one is gone, so its blank nodes are written once.
 */
export function replaceUnlessNewerUpdate(uri: string, nquads: string, version: string | null, graphIri: string): string {
  const graph = `<${graphIri}>`;
  const post = `<${uri}>`;
  const stored = `GRAPH ${graph} { OPTIONAL { ${post} <${AS}updated> ?updated } OPTIONAL { ${post} <${AS}published> ?published } FILTER(BOUND(?updated) || BOUND(?published)) }`;
  // Newer stored: its date is after this one's; with no date of its own, any dated copy counts as newer.
  const newer = version
    ? `FILTER EXISTS { ${stored} FILTER(COALESCE(?updated, ?published) > "${version}"^^<${XSD_DATE_TIME}>) }`
    : `FILTER EXISTS { ${stored} }`;
  return [
    `DELETE { GRAPH ${graph} { ?s ?p ?o } } WHERE { GRAPH ${graph} { ?s ?p ?o } FILTER NOT ${newer.slice('FILTER '.length)} }`,
    `INSERT { GRAPH ${graph} { ${nquads} } } WHERE { FILTER NOT EXISTS { GRAPH ${graph} { ?s ?p ?o } } }`,
    // Which post the graph belongs to, for Deletes, pruning and interaction marks.
    `INSERT DATA { GRAPH <${META_GRAPH}> { ${graph} <${BODY_OF}> ${post} } }`
  ].join(' ;\n');
}

/** The shared copies this process wrote recently, by post: skips rewriting the same body for every recipient Pod. */
export class RecentWrites {
  private entries = new Map<string, { hash: string; at: number }>();
  private inFlight = new Map<string, Promise<void>>();
  private readonly ttlMs: number;
  private readonly max: number;

  constructor(ttlMs = DEDUPE_TTL_MS, max = DEDUPE_MAX) {
    this.ttlMs = ttlMs;
    this.max = max;
  }

  isCurrent(uri: string, hash: string, now = Date.now()): boolean {
    const entry = this.entries.get(uri);
    return Boolean(entry && entry.hash === hash && now - entry.at < this.ttlMs);
  }

  remember(uri: string, hash: string, now = Date.now()): void {
    this.entries.delete(uri);
    this.entries.set(uri, { hash, at: now });
    while (this.entries.size > this.max) {
      const oldest = this.entries.keys().next().value;
      if (oldest === undefined) break;
      this.entries.delete(oldest);
    }
  }

  forget(uri: string): void {
    this.entries.delete(uri);
    // Writes are remembered per post and audience graph, as `<post>\n<graph>`.
    for (const key of [...this.entries.keys()]) if (key.startsWith(`${uri}\n`)) this.entries.delete(key);
  }

  /** Runs writes of the same post one after another, so two Pods' copies never interleave a delete and an insert. */
  async serialize(uri: string, work: () => Promise<void>): Promise<void> {
    const previous = this.inFlight.get(uri) ?? Promise.resolve();
    const run = previous.catch(() => undefined).then(work);
    this.inFlight.set(uri, run);
    try {
      await run;
    } finally {
      if (this.inFlight.get(uri) === run) this.inFlight.delete(uri);
    }
  }
}

export interface SharedStoreState {
  recent: RecentWrites;
  /** The graph a body (post and hash) was written to and its stub fields, so a repeat for another Pod skips converting it again. */
  graphs: Map<string, SharedWrite>;
  touched: Map<string, number>;
  ready?: Promise<boolean>;
  logger?: { warn: (...args: unknown[]) => void };
  /** Posts from other servers the provider's moderators took down, as last read from the shared dataset. */
  removed?: { uris: Set<string>; loadedAt: number; loading?: Promise<void> };
}

export interface SharedWrite {
  graph: string;
  fields: JsonRecord;
}

export const newState = (logger?: SharedStoreState['logger']): SharedStoreState => ({
  recent: new RecentWrites(),
  graphs: new Map(),
  touched: new Map(),
  logger
});

/** The process's own state, shared by the middleware and the pruning service (which forgets what it removes). */
export const defaultState: SharedStoreState = newState();

/**
 * A post from another server that the provider's moderators took down: kept for good, as Mastodon keeps a moderator's
 * tombstone, so no Pod here stores, fetches or shows it again.
 */
export const REMOVED_BY_MODERATOR = 'http://activitypods.org/ns/core#removedByModerator';
const REMOVED_REFRESH_MS = 60 * 1000;
const REMOVED_MAX = 100000;

async function loadRemoved(ctx: MiddlewareContext, state: SharedStoreState): Promise<Set<string>> {
  const uris = new Set<string>();
  if (!(await ensureSharedDataset(ctx, state))) return uris;
  const rows = await ctx.call('triplestore.query', {
    query: `SELECT ?u WHERE { GRAPH <${META_GRAPH}> { ?u <${REMOVED_BY_MODERATOR}> ?ref } } LIMIT ${REMOVED_MAX}`,
    accept: MIME_TYPES.JSON,
    webId: 'system',
    dataset: SHARED_DATASET
  });
  for (const row of Array.isArray(rows) ? rows : []) {
    const term = isRecord(row) ? row.u : null;
    const value = isRecord(term) ? term.value : term;
    if (typeof value === 'string') uris.add(value);
  }
  return uris;
}

/**
 * The posts taken down by moderators. Read once per process, then again at most every minute in the background, so a
 * read of a stored post costs a set lookup; a takedown made in this process counts at once.
 */
export async function removedPosts(ctx: MiddlewareContext, state: SharedStoreState, now = Date.now()): Promise<Set<string>> {
  if (!state.removed) {
    const entry: NonNullable<SharedStoreState['removed']> = { uris: new Set(), loadedAt: 0 };
    state.removed = entry;
    entry.loading = loadRemoved(ctx, state)
      .then(uris => {
        for (const uri of uris) entry.uris.add(uri);
      })
      .catch(error => {
        state.logger?.warn(`[SharedRemoteStore] Could not read the posts moderators took down: ${(error as Error).message}`);
      })
      .finally(() => {
        entry.loadedAt = now;
        entry.loading = undefined;
      });
  }
  const entry = state.removed;
  if (entry.loadedAt === 0 && entry.loading) await entry.loading;
  else if (now - entry.loadedAt > REMOVED_REFRESH_MS && !entry.loading) {
    // In the background: another process's takedown counts here within a minute.
    entry.loading = loadRemoved(ctx, state)
      .then(uris => {
        for (const uri of uris) entry.uris.add(uri);
      })
      .catch(error => {
        state.logger?.warn(`[SharedRemoteStore] Could not refresh the posts moderators took down: ${(error as Error).message}`);
      })
      .finally(() => {
        entry.loadedAt = Date.now();
        entry.loading = undefined;
      });
  }
  return entry.uris;
}

/** Reads are cached outside this middleware, so a post that is gone must leave the cache too, or it shows for hours more. */
async function forgetCachedReads(ctx: MiddlewareContext, uri: string): Promise<void> {
  const cacher = ctx.broker?.cacher;
  if (!cacher) return;
  await cleanCacheByUri(cacher, 'ldp.remote.getStored', uri);
  await cleanCacheByUri(cacher, 'ldp.resource.get', uri);
}

/** Takes a post from another server down for every Pod here: its shared bodies go, and it is never stored again. */
export async function removeByModerator(ctx: MiddlewareContext, state: SharedStoreState, uri: string, ref: string): Promise<void> {
  if (!IRI_BODY.test(uri)) throw new MoleculerError('Not a post URI', 400, 'VALIDATION_ERROR');
  if (!(await ensureSharedDataset(ctx, state))) {
    throw new MoleculerError('The shared post store is unavailable', 503, 'SHARED_STORE_UNAVAILABLE');
  }
  const literal = JSON.stringify(ref.slice(0, 200));
  await state.recent.serialize(uri, async () => {
    await ctx.call('triplestore.update', {
      query: `${deleteBodiesUpdate(uri)} ;\nINSERT DATA { GRAPH <${META_GRAPH}> { <${uri}> <${REMOVED_BY_MODERATOR}> ${literal} } }`,
      webId: 'system',
      dataset: SHARED_DATASET
    });
  });
  forgetPruned(state, [uri]);
  (await removedPosts(ctx, state)).add(uri);
  await forgetCachedReads(ctx, uri);
}

const removedError = (uri: string) =>
  new MoleculerError(`${uri} was taken down by this server's moderators`, 410, 'REMOVED_BY_MODERATOR');

/** Records that a post was opened now (at most every TOUCH_EVERY_MS per post and process). */
export async function touch(ctx: MiddlewareContext, state: SharedStoreState, uri: string, now = Date.now()): Promise<void> {
  if (!IRI_BODY.test(uri)) return;
  const last = state.touched.get(uri);
  if (last !== undefined && now - last < TOUCH_EVERY_MS) return;
  state.touched.delete(uri);
  state.touched.set(uri, now);
  while (state.touched.size > TOUCH_MAX) {
    const oldest = state.touched.keys().next().value;
    if (oldest === undefined) break;
    state.touched.delete(oldest);
  }
  const at = new Date(now).toISOString();
  await ctx.call('triplestore.update', {
    query: `DELETE { GRAPH <${META_GRAPH}> { <${uri}> <${LAST_OPENED}> ?d } }
      INSERT { GRAPH <${META_GRAPH}> { <${uri}> <${LAST_OPENED}> "${at}"^^<${XSD_DATETIME}> } }
      WHERE { OPTIONAL { GRAPH <${META_GRAPH}> { <${uri}> <${LAST_OPENED}> ?d } } }`,
    webId: 'system',
    dataset: SHARED_DATASET
  });
}

/** Marks posts a local user interacted with, so pruning keeps their threads. */
export async function keep(ctx: MiddlewareContext, uris: string[]): Promise<void> {
  const valid = [...new Set(uris)].filter(uri => IRI_BODY.test(uri));
  if (valid.length === 0) return;
  await ctx.call('triplestore.update', {
    // Written whether or not the post is in the shared store yet: a post bookmarked before its body arrives (a bookmark
    // stores only the link) keeps its mark when the body comes later. A Delete of the post clears it.
    query: `INSERT DATA { GRAPH <${META_GRAPH}> { ${valid.map(uri => `<${uri}> <${KEPT}> true .`).join(' ')} } }`,
    webId: 'system',
    dataset: SHARED_DATASET
  });
}

/** Forgets what this process remembers about posts the pruning removed, so they are written again when they come back. */
export function forgetPruned(state: SharedStoreState, uris: string[]): void {
  for (const uri of uris) {
    state.recent.forget(uri);
    state.touched.delete(uri);
  }
  for (const key of [...state.graphs.keys()]) if (uris.some(uri => key.startsWith(`${uri}\n`))) state.graphs.delete(key);
}

/** Creates the shared dataset once per process. False when it can't be created: posts then keep their full copies. */
export function ensureSharedDataset(ctx: MiddlewareContext, state: SharedStoreState): Promise<boolean> {
  if (!state.ready) {
    state.ready = ctx
      .call('dataset-provisioning.ensureSecureDataset', { dataset: SHARED_DATASET })
      .then(() => true)
      .catch((error: Error) => {
        state.logger?.warn(`[SharedRemoteStore] Shared dataset unavailable, keeping full copies: ${error.message}`);
        state.ready = undefined; // try again on a later write
        return false;
      });
  }
  return state.ready;
}

/**
 * Writes the whole post to the shared dataset, unless this process just wrote the same body; returns its graph and the
 * stub fields read from its RDF.
 */
export async function writeShared(ctx: MiddlewareContext, state: SharedStoreState, resource: JsonRecord): Promise<SharedWrite> {
  const uri = idOf(resource) as string;
  const hash = hashOf(resource);
  const remembered = state.graphs.get(`${uri}\n${hash}`);
  if (remembered && state.recent.isCurrent(`${uri}\n${remembered.graph}`, hash)) return remembered;
  let written: SharedWrite = { graph: '', fields: {} };
  await state.recent.serialize(uri, async () => {
    // As ldp.remote.store does: a post without a context is read with the default one.
    const body = withoutMarker(resource);
    if (!body['@context']) body['@context'] = await ctx.call('jsonld.context.get');
    // The new body is ready before anything is removed, and the old one is replaced in one update request (one
    // transaction): a failed edit leaves the shared copy that every Pod's stub reads as it was.
    const nquads = await ctx.call('jsonld.parser.toRDF', { input: body, options: { format: 'application/n-quads' } });
    if (typeof nquads !== 'string' || nquads.trim() === '') throw new Error(`no triples for ${uri}`);
    const graph = bodyGraphOf(uri, audienceKeyOfNquads(nquads, uri));
    written = { graph, fields: stubFieldsOfNquads(nquads, uri) };
    const key = `${uri}\n${graph}`;
    if (state.recent.isCurrent(key, hash)) return;
    // A body is triples only (the embed check drops named graphs), so it fits in its own graph; anything else fails
    // the update, and this Pod keeps a full copy.
    await ctx.call('triplestore.update', {
      query: replaceUnlessNewerUpdate(uri, nquads, versionOfNquads(nquads, uri), graph),
      webId: 'system',
      dataset: SHARED_DATASET
    });
    state.recent.remember(key, hash);
    state.graphs.set(`${uri}\n${hash}`, written);
    while (state.graphs.size > 5000) {
      const oldest = state.graphs.keys().next().value;
      if (oldest === undefined) break;
      state.graphs.delete(oldest);
    }
    state.touched.delete(uri); // a new or edited copy starts its 90 days now
    await touch(ctx, state, uri);
  });
  return written;
}

/** The stub to write instead of the post, once its body is in the shared dataset; null to write the post in full. */
export async function shareAndStub(
  ctx: MiddlewareContext,
  state: SharedStoreState,
  resource: unknown,
  baseUrl?: string
): Promise<JsonRecord | null> {
  if (!isShareable(resource, baseUrl)) return null;
  if (!(await ensureSharedDataset(ctx, state))) return null;
  let written: SharedWrite;
  try {
    written = await writeShared(ctx, state, resource);
  } catch (error) {
    state.logger?.warn(`[SharedRemoteStore] Shared write failed for ${idOf(resource)}, keeping a full copy: ${(error as Error).message}`);
    return null;
  }
  // The JSON fields, and the same fields from the RDF under their full IRIs: an aliased date or a typed literal the JSON
  // form misses still reaches the Pod, where sorting and checks read it. A field both give is one triple.
  return { ...stubOf(resource, written.graph), ...written.fields };
}

/** The shared body of a post, framed like ldp.remote.getStored frames a stored copy; null when there is none. */
export async function readShared(
  ctx: MiddlewareContext,
  uri: string,
  jsonContext: unknown,
  graph: string
): Promise<JsonRecord | null> {
  if (!IRI_BODY.test(uri) || !BODY_GRAPH.test(graph)) return null;
  // The graph of the version addressed to this stub's audience: everything its delivery wrote, which the frame embeds
  // in the post as it was received.
  const triples = await ctx.call('triplestore.query', {
    // Only a graph written as this post's body: a marker names a graph, and the record of whose body it is decides.
    query: `CONSTRUCT { ?s ?p ?o } WHERE { GRAPH <${META_GRAPH}> { <${graph}> <${BODY_OF}> <${uri}> } GRAPH <${graph}> { ?s ?p ?o } }`,
    accept: MIME_TYPES.JSON,
    webId: 'system',
    dataset: SHARED_DATASET
  });
  if (!triples || (Array.isArray(triples) && triples.length === 0)) return null;
  const framed = await ctx.call('jsonld.parser.frame', {
    input: triples,
    frame: { '@context': jsonContext || (await ctx.call('jsonld.context.get')), '@id': uri }
  });
  if (!isRecord(framed) || idOf(framed) !== uri) return null;
  const properties = Object.keys(framed).filter(key => !STUB_KEYWORDS.has(key) && key !== '@graph');
  return properties.length > 0 ? framed : null;
}

/** A stub's own fields over the shared body: the document every reader got before. */
export function mergeStub(stub: JsonRecord, body: JsonRecord): JsonRecord {
  return { ...body, ...withoutMarker(stub) };
}

const notFound = (uri: string, dataset: unknown) =>
  new MoleculerError(`Resource Not found ${uri} in dataset ${String(dataset)}`, 404, 'NOT_FOUND');

/** Writes (ldp.remote.store, storeAndLink): swap a shareable post for its stub. A post written in full loses any marker it carried. */
async function prepareWrite(ctx: MiddlewareContext, state: SharedStoreState, baseUrl?: string): Promise<void> {
  const params = ctx.params;
  if (params.mirrorGraph || params.keepInSync) return;
  const dataset = params.dataset ?? ctx.meta.dataset;
  if (dataset === SHARED_DATASET) return;
  let resource = params.resource;
  if (!resource && typeof params.resourceUri === 'string' && isEnabled()) {
    // ldp.remote.store fetches the post itself; fetch it here instead, so its body can be shared.
    resource = await ctx.call('ldp.remote.getNetwork', { resourceUri: params.resourceUri, webId: params.webId });
    if (isRecord(resource)) params.resource = resource;
  }
  if (!isRecord(resource)) return;
  const uri = idOf(resource);
  if (uri && (await removedPosts(ctx, state)).has(uri)) throw removedError(uri);
  const stub = isEnabled() && typeof dataset === 'string' ? await shareAndStub(ctx, state, resource, baseUrl) : null;
  if (stub) params.resource = stub;
  else if (hasMarker(resource)) params.resource = withoutMarker(resource); // only this middleware sets the marker
}

async function prepareWriteMany(ctx: MiddlewareContext, state: SharedStoreState, baseUrl?: string): Promise<void> {
  const items = ctx.params.items;
  if (!Array.isArray(items)) return;
  const dataset = ctx.params.dataset ?? ctx.meta.dataset;
  const removed = await removedPosts(ctx, state);
  const kept = items.filter(item => !(isRecord(item) && isRecord(item.resource) && removed.has(idOf(item.resource) ?? '')));
  ctx.params.items = await Promise.all(
    kept.map(async item => {
      if (!isRecord(item) || !isRecord(item.resource)) return item;
      const stub =
        isEnabled() && typeof dataset === 'string' && dataset !== SHARED_DATASET
          ? await shareAndStub(ctx, state, item.resource, baseUrl)
          : null;
      if (stub) return { ...item, resource: stub };
      return hasMarker(item.resource) ? { ...item, resource: withoutMarker(item.resource) } : item;
    })
  );
}

/** Reads (ldp.remote.getStored): put the shared body back under a stub. */
export async function completeRead(
  ctx: MiddlewareContext,
  result: unknown,
  state: SharedStoreState = defaultState
): Promise<unknown> {
  // Every stored copy of a post the moderators took down, a stub or a Pod's own full copy, reads as gone.
  const resultId = isRecord(result) ? idOf(result) : null;
  if (resultId && (await removedPosts(ctx, state)).has(resultId)) throw notFound(resultId, ctx.meta.dataset);
  if (!hasMarker(result)) return result;
  const stub = result as JsonRecord;
  if (ctx.meta[STUB_ONLY] === true) return withoutMarker(stub);
  const uri = idOf(stub) ?? String(ctx.params.resourceUri);
  const body = await readShared(ctx, uri, ctx.params.jsonContext, graphOfStub(stub) ?? bodyGraphOf(uri, audienceKeyOf(stub)));
  if (body) {
    // Opening a post keeps its thread from being pruned; a failed write never fails the read.
    touch(ctx, state, uri).catch(error =>
      state.logger?.warn(`[SharedRemoteStore] Could not record a read of ${uri}: ${(error as Error).message}`)
    );
    return mergeStub(stub, body);
  }
  // Pruned (or never written): fetched again from its origin, as the Pod's user, and stored again.
  const fetched = await refetch(ctx, state, uri);
  if (!fetched) throw notFound(uri, ctx.meta.dataset);
  return mergeStub(stub, fetched);
}

const TOMBSTONE = forms(['Tombstone']);

/** A post fetched from its origin, stored again through ldp.remote.store (so it gets every check a received copy gets). */
async function refetch(ctx: MiddlewareContext, state: SharedStoreState, uri: string): Promise<JsonRecord | null> {
  if (!isEnabled()) return null;
  const webId = ctx.params.webId ?? ctx.meta.webId;
  let fetched: unknown;
  try {
    fetched = await ctx.call('ldp.remote.getNetwork', { resourceUri: uri, webId });
  } catch {
    return null;
  }
  if (!isRecord(fetched) || idOf(fetched) !== uri || typesOf(fetched).some(t => TOMBSTONE.has(t))) return null;
  if (typeof ctx.meta.dataset === 'string') {
    try {
      await ctx.call('ldp.remote.store', { resource: fetched, webId, dataset: ctx.meta.dataset });
    } catch (error) {
      state.logger?.warn(`[SharedRemoteStore] Could not store ${uri} again: ${(error as Error).message}`);
    }
  }
  return fetched;
}

/**
 * Removes every shared body of a post, each version and audience, the record of which graphs they were, and the post's
 * own dates and marks (when it was last opened, whether a local user kept it). That moderators took it down stays
 * known: otherwise its author could bring it back by deleting it and sending it again.
 */
export function deleteBodiesUpdate(uri: string): string {
  return [
    `DELETE { GRAPH ?g { ?s ?p ?o } } WHERE { GRAPH <${META_GRAPH}> { ?g <${BODY_OF}> <${uri}> } GRAPH ?g { ?s ?p ?o } }`,
    `DELETE WHERE { GRAPH <${META_GRAPH}> { ?g <${BODY_OF}> <${uri}> } }`,
    `DELETE { GRAPH <${META_GRAPH}> { <${uri}> ?p ?o } } WHERE { GRAPH <${META_GRAPH}> { <${uri}> ?p ?o } FILTER(?p != <${REMOVED_BY_MODERATOR}>) }`
  ].join(' ;\n');
}

const DELETE_TYPES = forms(['Delete']);
const DELETED = 'deleted';

/**
 * A Delete from the post's own server: the shared copy goes at once (each Pod drops its stub through the synchronizer).
 * Seen in activitypub.side-effects.processInbox, which every received activity goes through once for all its
 * recipients, whether it came through activitypub.inbox.post or the batched delivery (apdm.inbound-batch.deliver).
 */
export async function deleteSharedOnDelete(
  ctx: MiddlewareContext,
  state: SharedStoreState,
  activity: unknown,
  baseUrl?: string
): Promise<void> {
  if (!isRecord(activity)) return;
  if (!typesOf(activity).some(t => DELETE_TYPES.has(t))) return;
  const actor = idOf(activity.actor);
  if (!actor) return;
  for (const object of arrayOf(activity.object)) {
    const uri = idOf(object);
    if (!uri || !IRI_BODY.test(uri) || uri === actor || originOf(uri) !== originOf(actor)) continue;
    if (baseUrl && originOf(uri) === originOf(baseUrl)) continue; // our own posts are never in the shared store
    // The same Delete reaches every recipient Pod: delete once.
    if (state.recent.isCurrent(uri, DELETED)) continue;
    await state.recent.serialize(uri, async () => {
      if (state.recent.isCurrent(uri, DELETED)) return;
      await ctx.call('triplestore.update', { query: deleteBodiesUpdate(uri), webId: 'system', dataset: SHARED_DATASET });
      state.recent.forget(uri);
      state.recent.remember(uri, DELETED);
      await forgetCachedReads(ctx, uri);
    });
  }
}

export interface SparqlTerm {
  termType: string;
  value: string;
}
export type SparqlRow = Record<string, unknown>;
const termOf = (value: unknown): SparqlTerm | null =>
  isRecord(value) && typeof value.value === 'string' && typeof value.termType === 'string' ? (value as unknown as SparqlTerm) : null;

/**
 * The shared bodies of the given posts, as rows of ?s ?p ?o (everything in each post's own graph), for the Pod export:
 * a moved Pod gets every post in full even if its server has gone.
 */
export async function sharedRowsFor(
  call: (action: string, params: JsonRecord) => Promise<unknown>,
  bodies: { graph: string; post: string }[],
  chunkSize = 100
): Promise<SparqlRow[]> {
  const seen = new Set<string>();
  const pairs: { graph: string; post: string }[] = [];
  for (const pair of bodies) {
    const key = `${pair.graph} ${pair.post}`;
    if (seen.has(key) || !BODY_GRAPH.test(pair.graph) || !IRI_BODY.test(pair.post)) continue;
    seen.add(key);
    pairs.push(pair);
  }
  const rows: SparqlRow[] = [];
  for (let i = 0; i < pairs.length; i += chunkSize) {
    const values = `VALUES (?g ?post) { ${pairs
      .slice(i, i + chunkSize)
      .map(pair => `(<${pair.graph}> <${pair.post}>)`)
      .join(' ')} }`;
    // eslint-disable-next-line no-await-in-loop -- one chunk at a time keeps each query small
    const answer = await call('triplestore.query', {
      // Each body's own graph, and nothing else: the versions addressed to the stubs this Pod holds, and only a graph
      // recorded as that very post's body. A marker a sender wrote (under any alias) can name a graph, but it can't
      // make another post's body part of this Pod's export.
      query: `SELECT ?s ?p ?o WHERE { ${values} GRAPH <${META_GRAPH}> { ?g <${BODY_OF}> ?post } GRAPH ?g { ?s ?p ?o } }`,
      webId: 'system',
      dataset: SHARED_DATASET,
      accept: MIME_TYPES.JSON
    });
    // No spread into push: an answer may be large.
    if (Array.isArray(answer)) for (const row of answer as SparqlRow[]) rows.push(row);
  }
  return rows;
}

/**
 * A Pod dump with each stub filled in: the shared bodies of the marked posts in, and their markers out. A stub whose
 * body is gone (pruned, or deleted for another Pod first) keeps its marker, so a read after the dump is restored
 * fetches the post again from its origin instead of showing the stub as the whole post.
 */
export async function fillSharedBodies<T extends SparqlRow>(
  call: (action: string, params: JsonRecord) => Promise<unknown>,
  rows: T[]
): Promise<T[]> {
  const stubs = new Set(
    rows
      .filter(row => !row.g && termOf(row.p)?.value === MARKER && termOf(row.s)?.termType === 'NamedNode')
      .map(row => (termOf(row.s) as SparqlTerm).value)
  );
  if (stubs.size === 0) return rows.slice();
  // Each stub's audience, from its own rows, names the version it was sent.
  const audiences = new Map<string, Record<string, string[]>>();
  for (const row of rows) {
    const subject = termOf(row.s)?.value;
    const predicate = termOf(row.p)?.value;
    const object = termOf(row.o);
    if (row.g || !subject || !stubs.has(subject) || !predicate?.startsWith(AS) || object?.termType !== 'NamedNode') continue;
    const term = predicate.slice(AS.length);
    if (!AUDIENCE_TERMS.includes(term)) continue;
    const audience = audiences.get(subject) ?? {};
    (audience[term] ??= []).push(object.value);
    audiences.set(subject, audience);
  }
  // The marker names each stub's graph; a marker without one falls back to the stub's audience.
  const named = new Map<string, string>();
  for (const row of rows) {
    const object = termOf(row.o);
    if (!row.g && termOf(row.p)?.value === MARKER && object && BODY_GRAPH.test(object.value)) named.set(termOf(row.s)!.value, object.value);
  }
  const wanted = [...stubs].map(uri => ({
    post: uri,
    graph: named.get(uri) ?? bodyGraphOf(uri, audienceKeyOf((audiences.get(uri) ?? {}) as JsonRecord))
  }));
  // A failed read fails the export: a backup with stubs and no bodies would lose the posts for good.
  const bodies = await sharedRowsFor(call, wanted);
  const filled = new Set<string>();
  for (const row of bodies) {
    const subject = termOf(row.s);
    if (subject?.termType === 'NamedNode') filled.add(subject.value);
  }
  const kept = rows.filter(row => termOf(row.p)?.value !== MARKER || !filled.has(termOf(row.s)?.value ?? ''));
  for (const row of bodies) kept.push(row as T);
  return kept;
}

const INTERACTION_TYPES = new Set([
  ...forms(['Like', 'Announce', 'EmojiReact', 'Dislike', 'Add']),
  // Emoji reactions as LitePub names them (utils/emoji-reactions.mts accepts both)
  'litepub:EmojiReact',
  'http://litepub.social/ns#EmojiReact'
]);
const AUTHORING_TYPES = forms(['Create', 'Update']);

/**
 * The posts a local user's outgoing activity interacts with: what they like, boost, react to or pin (Add), and what
 * they reply to or quote. A thread one of our users took part in is never pruned.
 */
export function interactedWith(activity: JsonRecord): string[] {
  const types = typesOf(activity);
  const uris: string[] = [];
  if (types.some(t => INTERACTION_TYPES.has(t))) {
    for (const object of arrayOf(activity.object)) {
      const id = idOf(object);
      if (id) uris.push(id);
    }
  }
  // A client may post a bare object (the outbox wraps it in a Create), so a post type counts as its own Create.
  const authored = types.some(t => AUTHORING_TYPES.has(t))
    ? arrayOf(activity.object)
    : types.some(t => POST_TYPES.has(t))
      ? [activity]
      : [];
  if (authored.length > 0) {
    for (const object of authored) {
      if (!isRecord(object)) continue;
      for (const term of ['inReplyTo', 'quote', 'quoteUrl', 'quoteUri']) {
        for (const value of valuesOf(object, term)) {
          const id = idOf(value);
          if (id) uris.push(id);
        }
      }
      // And every quote form the quote code accepts (FEP-044f, Fedibird, Misskey).
      for (const id of quotedIrisOf(object)) uris.push(id);
    }
  }
  return [...new Set(uris)];
}

const WRITE_ONE = new Set(['ldp.remote.store', 'apdm.local-write.storeAndLink']);

export function SharedRemoteStoreMiddleware({
  baseUrl,
  logger,
  state = defaultState
}: { baseUrl?: string; logger?: SharedStoreState['logger']; state?: SharedStoreState } = {}) {
  if (logger && !state.logger) state.logger = logger;
  const keepAfter = (uris: (ctx: MiddlewareContext) => string[], next: ActionHandler) => async (ctx: MiddlewareContext) => {
    const result = await next(ctx);
    if (isEnabled()) {
      try {
        const targets = uris(ctx);
        if (targets.length > 0 && (await ensureSharedDataset(ctx, state))) await keep(ctx, targets);
      } catch (error) {
        state.logger?.warn(`[SharedRemoteStore] Could not keep a post a user interacted with: ${(error as Error).message}`);
      }
    }
    return result;
  };
  return {
    name: 'SharedRemoteStoreMiddleware',
    localAction(next: ActionHandler, action: { name?: string }) {
      const name = action?.name;
      if (name && WRITE_ONE.has(name)) {
        return async (ctx: MiddlewareContext) => {
          await prepareWrite(ctx, state, baseUrl);
          return next(ctx);
        };
      }
      if (name === 'apdm.local-write.storeAndLinkMany') {
        return async (ctx: MiddlewareContext) => {
          await prepareWriteMany(ctx, state, baseUrl);
          return next(ctx);
        };
      }
      if (name === 'ldp.remote.getStored') {
        // Stubs stay readable with the switch off: they hold no body of their own.
        return async (ctx: MiddlewareContext) => completeRead(ctx, await next(ctx), state);
      }
      if (name === 'ldp.remote.delete') {
        return async (ctx: MiddlewareContext) => {
          // Moleculer merges a child call's meta back into the caller's: put the flag back as it was afterwards.
          const meta = ctx.meta;
          const had = Object.prototype.hasOwnProperty.call(meta, STUB_ONLY);
          const previous = meta[STUB_ONLY];
          meta[STUB_ONLY] = true;
          try {
            return await next(ctx);
          } finally {
            if (had) meta[STUB_ONLY] = previous;
            else delete meta[STUB_ONLY];
          }
        };
      }
      if (name === 'activitypub.outbox.post') return keepAfter(ctx => interactedWith(ctx.params), next);
      if (name === 'activitypub.bookmarks.add') {
        return keepAfter(ctx => (typeof ctx.params.uri === 'string' ? [ctx.params.uri] : []), next);
      }
      if (name === 'activitypub.side-effects.processInbox') {
        return async (ctx: MiddlewareContext) => {
          const result = await next(ctx);
          try {
            await deleteSharedOnDelete(ctx, state, ctx.params.activity, baseUrl);
          } catch (error) {
            state.logger?.warn(`[SharedRemoteStore] Could not delete a shared copy: ${(error as Error).message}`);
          }
          return result;
        };
      }
      return next;
    }
  };
}
