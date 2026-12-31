/**
 * A post's collections are made the first time something goes in them, not when the post is made.
 *
 * Every new post used to get its FEP-7888 `context` and FEP-f228 `contextHistory` collections
 * up front (14 of a post's 29 store writes on Oxigraph, Dec 17), though most posts never get a
 * reply. ActivityPub consumers still need to find them: FEP-7458 reads a post with no `replies`
 * collection as "replies closed", Mastodon crawls `replies`, and FEP-f228 consumers read
 * `context` and `contextHistory`. So this middleware:
 *
 * 1. Writes the links into the post itself, in the same store write that makes the post
 *    (ldp.resource.create / ldp.resource.put): `replies` always; `context` and
 *    `contextHistory` on a top-level post; on a reply, the parent's `context` (FEP-7888 asks
 *    replies to copy it) when this provider can read it. Links the client sent are kept.
 * 2. Answers a GET for one of those collections that hasn't been made yet with what it would
 *    hold: `replies` empty, `context` the top-level post alone, and `contextHistory` the
 *    original stored root Create when one is readable (FEP-f228). Only for a reader who may
 *    read the post itself, and only for a
 *    post on this provider of a type that has these collections.
 * 3. Treats removing an item from one of those collections before it exists as done: there is
 *    nothing to remove.
 *
 * The collections are made, with the same options as before, by whatever adds the first item:
 * SemApps' ReplyService for `replies`, activitypub.conversation-context for `context` and
 * `contextHistory`. See docs/replies-and-conversations.md.
 *
 * Off switch: SEMAPPS_LAZY_POST_COLLECTIONS=false makes them up front again.
 */

import { podDatasetOf } from './collection-pod-dataset.mts';

const AS = 'https://www.w3.org/ns/activitystreams#';
export const AS_REPLIES = `${AS}replies`;
export const AS_CONTEXT = `${AS}context`;
export const AS_IN_REPLY_TO = `${AS}inReplyTo`;
export const F228_CONTEXT_HISTORY = 'https://w3id.org/fep/f228#contextHistory';
const AS_JSONLD_CONTEXT = 'https://www.w3.org/ns/activitystreams';
const AS_PROFILE_TYPE = 'application/ld+json; profile="https://www.w3.org/ns/activitystreams"';

/** The types whose posts get `replies`, `context` and `contextHistory` (as the registry used to attach them). */
export const POST_TYPES = new Set(['Note', 'Article', 'Page', 'Question']);

export type LazyKind = 'replies' | 'context' | 'history';
const SUFFIXES: [string, LazyKind][] = [
  ['/context/history', 'history'],
  ['/replies', 'replies'],
  ['/context', 'context']
];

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
  service?: { getUriFromSlugParts?: (slugParts: unknown, username: unknown) => string } | null;
}
interface CodedError {
  code?: unknown;
  message?: unknown;
}
interface LazyOptions {
  baseUrl?: string;
  enabled?: boolean;
}

/** `${baseUrl}` with a trailing slash, for prefix checks. */
function withSlash(value: string) {
  return value.endsWith('/') ? value : `${value}/`;
}

/** An absolute http(s) IRI with nothing that could break out of a SPARQL `<...>` term. */
export function isSafeIri(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 2048 || !/^[^\s<>"{}|\\^`]+$/.test(value)) return false;
  try {
    const { protocol } = new URL(value);
    return protocol === 'https:' || protocol === 'http:';
  } catch {
    return false;
  }
}

/** Whether a URI is on this provider (same origin, under the base path). */
export function isLocalUri(uri: unknown, baseUrl: unknown): uri is string {
  if (typeof uri !== 'string' || typeof baseUrl !== 'string' || !baseUrl) return false;
  try {
    const target = new URL(uri);
    const base = new URL(baseUrl);
    return target.origin === base.origin && target.pathname.startsWith(withSlash(base.pathname));
  } catch {
    return false;
  }
}

/**
 * The post and kind of a lazily made collection URI (`${post}/replies`, `${post}/context`,
 * `${post}/context/history`), or null. No query string, fragment or empty post path.
 */
export function parseLazyCollectionUri(uri: unknown): { postUri: string; kind: LazyKind } | null {
  if (typeof uri !== 'string' || uri.includes('?') || uri.includes('#')) return null;
  for (const [suffix, kind] of SUFFIXES) {
    if (uri.endsWith(suffix)) {
      const postUri = uri.slice(0, -suffix.length);
      if (!postUri || postUri.endsWith('/')) return null;
      return { postUri, kind };
    }
  }
  return null;
}

/** The collection URIs a post advertises (the registry's urlJoin(object, path) for each). */
export function lazyCollectionUris(postUri: string) {
  return {
    replies: `${postUri}/replies`,
    context: `${postUri}/context`,
    contextHistory: `${postUri}/context/history`
  };
}

function typesOf(resource: JsonRecord | null | undefined): string[] {
  const raw = resource?.type ?? resource?.['@type'];
  const list = Array.isArray(raw) ? raw : [raw];
  return list
    .filter((value): value is string => typeof value === 'string')
    .map(value => value.replace(/^as:/, '').replace(AS, ''));
}

export function isPostResource(resource: JsonRecord | null | undefined) {
  return typesOf(resource).some(type => POST_TYPES.has(type));
}

/** The URI a property holds, whatever form the JSON-LD gives it in (string, {id}, {@id}, one-item array). */
export function idOf(value: unknown): string | null {
  const first = Array.isArray(value) ? value[0] : value;
  if (typeof first === 'string') return first.trim() || null;
  if (first && typeof first === 'object') {
    const id = (first as JsonRecord).id ?? (first as JsonRecord)['@id'];
    if (typeof id === 'string') return id.trim() || null;
  }
  return null;
}

/** A property's value under its compact name, `as:` prefix or full IRI. */
export function readProperty(resource: JsonRecord | null | undefined, compact: string, fullIri: string) {
  if (!resource) return undefined;
  if (resource[compact] !== undefined) return resource[compact];
  if (resource[`as:${compact}`] !== undefined) return resource[`as:${compact}`];
  return resource[fullIri];
}

/**
 * The links to add to a post being stored. Never overrides a link the resource already has.
 * `parentContext` is the reply's parent's `context`, when it could be read.
 */
export function linksToAdd(resource: JsonRecord, resourceUri: string, parentContext: string | null): JsonRecord {
  const uris = lazyCollectionUris(resourceUri);
  const added: JsonRecord = {};
  if (readProperty(resource, 'replies', AS_REPLIES) === undefined) added[AS_REPLIES] = { '@id': uris.replies };
  const isReply = Boolean(idOf(readProperty(resource, 'inReplyTo', AS_IN_REPLY_TO)));
  const hasContext = readProperty(resource, 'context', AS_CONTEXT) !== undefined;
  if (!isReply) {
    if (!hasContext) added[AS_CONTEXT] = { '@id': uris.context };
    if (resource.contextHistory === undefined && resource[F228_CONTEXT_HISTORY] === undefined) {
      added[F228_CONTEXT_HISTORY] = { '@id': uris.contextHistory };
    }
  } else if (!hasContext && parentContext) {
    added[AS_CONTEXT] = { '@id': parentContext };
  }
  return added;
}

/** The empty (or root-only) collection a not-yet-made lazy collection stands for. */
export function placeholderCollection(
  collectionUri: string,
  kind: LazyKind,
  post: JsonRecord,
  postUri: string,
  rootCreateUri?: string
) {
  const items = kind === 'context' ? [postUri] : kind === 'history' && rootCreateUri ? [rootCreateUri] : [];
  const collection: JsonRecord = {
    '@context': AS_JSONLD_CONTEXT,
    id: collectionUri,
    type: 'OrderedCollection',
    totalItems: items.length,
    orderedItems: items
  };
  if (kind === 'context') {
    const author = idOf(readProperty(post, 'attributedTo', `${AS}attributedTo`));
    if (author) collection.attributedTo = author;
  }
  return collection;
}

/** Authority-bearing references are singular; never select the first of conflicting IDs. */
function singularRef(value: unknown): string | null {
  if (Array.isArray(value) && value.length !== 1) return null;
  const object = Array.isArray(value) ? value[0] : value;
  if (object && typeof object === 'object') {
    const refs = object as JsonRecord;
    if (refs.id !== undefined && refs['@id'] !== undefined && refs.id !== refs['@id']) return null;
  }
  return idOf(value);
}

/** A persisted resource in the exact actor's Pod, not another Pod on this host. */
function isActorPodResource(uri: unknown, actor: unknown, baseUrl: unknown, dataset: string): uri is string {
  if (!isSafeIri(uri) || !isSafeIri(actor) || !isLocalUri(uri, baseUrl) || !isLocalUri(actor, baseUrl)) return false;
  if (podDatasetOf(uri, baseUrl) !== dataset || podDatasetOf(actor, baseUrl) !== dataset) return false;
  const resource = new URL(uri);
  const owner = new URL(actor);
  return (
    !resource.username && !resource.password && !resource.search && !resource.hash &&
    !owner.username && !owner.password && !owner.search && !owner.hash &&
    uri.startsWith(withSlash(actor)) && resource.pathname.startsWith(withSlash(owner.pathname))
  );
}

/**
 * Resolve the real Create already committed to the root owner's own outbox.
 * The lookup names a local, unique outbox activity with exact actor and
 * object edges. Return the candidate and document only after reading it as
 * the supplied viewer and rechecking its identity. No writes or remote fetches.
 * The materializer can skip a candidate already in history, without another
 * activity GET. The bounded query still checks the entire unique candidate
 * set first: filtering present rows out could hide an ambiguous Create.
 */
interface StoredRootCreateContext {
  call: (action: string, params: Record<string, unknown>, opts?: { meta: Record<string, unknown> }) => Promise<unknown>;
}
interface StoredRootCreateOptions {
  rootUri: string;
  ownerUri: string;
  dataset: string;
  webId: string;
  baseUrl: unknown;
  onlyIfMissingFromHistory?: boolean;
  /** Proof qualification reads the same stored document using a fixed context and no cached authority. */
  jsonContext?: string;
  fresh?: boolean;
}

/** The exact persisted Create and its reader-authorized JSON-LD representation. */
export async function readStoredRootCreate(
  ctx: StoredRootCreateContext,
  { rootUri, ownerUri, dataset, webId, baseUrl, onlyIfMissingFromHistory = false, jsonContext, fresh = false }: StoredRootCreateOptions
): Promise<{ activityUri: string; activity: JsonRecord } | null> {
  if (!isActorPodResource(rootUri, ownerUri, baseUrl, dataset)) return null;
  const membership = onlyIfMissingFromHistory
    ? `OPTIONAL { <${lazyCollectionUris(rootUri).contextHistory}> as:items ?activity . BIND("present" AS ?historyMember) } `
    : '';
  const rows = await ctx.call('triplestore.query', {
    query:
      `PREFIX as: <${AS}> SELECT DISTINCT ?outbox ?activity${onlyIfMissingFromHistory ? ' ?historyMember' : ''} WHERE { ` +
      `<${rootUri}> as:attributedTo <${ownerUri}> . ` +
      `<${ownerUri}> as:outbox ?outbox . ?outbox as:items ?activity . ` +
      `?activity a as:Create ; as:actor <${ownerUri}> ; as:object <${rootUri}> . ` +
      membership +
      `FILTER(isIRI(?outbox) && isIRI(?activity)) ` +
      `FILTER NOT EXISTS { <${ownerUri}> as:outbox ?other . FILTER(?other != ?outbox) } } LIMIT 2`,
    accept: 'application/sparql-results+json',
    dataset,
    webId: 'system'
  });
  if (!Array.isArray(rows) || rows.length !== 1) return null;
  const outbox = rows[0]?.outbox?.value;
  if (!isActorPodResource(outbox, ownerUri, baseUrl, dataset)) return null;
  const candidate = rows[0]?.activity?.value;
  if (!isActorPodResource(candidate, ownerUri, baseUrl, dataset)) return null;
  if (onlyIfMissingFromHistory && rows[0]?.historyMember?.value === 'present') return null;
  const activity = await ctx.call('ldp.resource.get', {
    resourceUri: candidate,
    accept: 'application/ld+json',
    webId,
    ...(jsonContext === undefined ? {} : { jsonContext })
  }, { meta: { dataset, webId, ...(fresh ? { $cache: false } : {}) } }) as JsonRecord | null;
  if (!activity || singularRef(activity) !== candidate || !typesOf(activity).includes('Create')) return null;
  if (singularRef(readProperty(activity, 'actor', `${AS}actor`)) !== ownerUri) return null;
  if (singularRef(readProperty(activity, 'object', `${AS}object`)) !== rootUri) return null;
  const historyPointer = readProperty(activity, 'context', AS_CONTEXT);
  if (historyPointer !== undefined && singularRef(historyPointer) !== lazyCollectionUris(rootUri).contextHistory) return null;
  return { activityUri: candidate, activity };
}

export async function resolveStoredRootCreate(ctx: StoredRootCreateContext, options: StoredRootCreateOptions): Promise<string | null> {
  return (await readStoredRootCreate(ctx, options))?.activityUri ?? null;
}

/** Link a new, unsigned, locally owned top-level Create in the existing
 * activity write. Never override explicit contexts or modify signed input. */
function withRootActivityContext(resource: JsonRecord, containerUri: unknown, baseUrl: unknown): JsonRecord {
  if (resource.type !== 'Create' || resource.id !== undefined || resource['@id'] !== undefined ||
      resource.proof !== undefined || resource.signature !== undefined ||
      resource['https://w3id.org/security#proof'] !== undefined ||
      resource['https://w3id.org/security#signature'] !== undefined ||
      resource['sec:proof'] !== undefined || resource['sec:signature'] !== undefined ||
      readProperty(resource, 'context', AS_CONTEXT) !== undefined) return resource;
  const object = readProperty(resource, 'object', `${AS}object`);
  if (!object || typeof object !== 'object' || Array.isArray(object)) return resource;
  const root = object as JsonRecord;
  const rootUri = singularRef(root);
  const actor = singularRef(readProperty(resource, 'actor', `${AS}actor`));
  const author = singularRef(readProperty(root, 'attributedTo', `${AS}attributedTo`));
  const dataset = podDatasetOf(rootUri, baseUrl);
  if (!rootUri || !actor || author !== actor || !dataset || !isPostResource(root) ||
      idOf(readProperty(root, 'inReplyTo', AS_IN_REPLY_TO)) ||
      !isActorPodResource(rootUri, actor, baseUrl, dataset) ||
      !isActorPodResource(containerUri, actor, baseUrl, dataset)) return resource;
  const history = lazyCollectionUris(rootUri).contextHistory;
  if (singularRef(readProperty(root, 'contextHistory', F228_CONTEXT_HISTORY)) !== history) return resource;
  return { ...resource, [AS_CONTEXT]: { '@id': history } };
}

const F228_TERM = { contextHistory: { '@id': F228_CONTEXT_HISTORY, '@type': '@id' } };

/** A JSON-LD @context with the FEP-f228 `contextHistory` term added, when it isn't there yet. */
function withF228Term(context: unknown): unknown {
  const entries = context === undefined ? [] : Array.isArray(context) ? context : [context];
  const defined = entries.some(
    entry => entry && typeof entry === 'object' && 'contextHistory' in (entry as JsonRecord)
  );
  return defined ? context : [...entries, F228_TERM];
}

/**
 * A conversation (`context`) collection as served, with what FEP-7888 and FEP-f228 ask it to
 * show: `attributedTo` (the owner, the top-level post's author) and `contextHistory`. SemApps'
 * collection.get serves only its own fields, so both were stored but never shown.
 */
export function decorateContextCollection(
  collection: JsonRecord,
  { attributedTo, contextHistory }: { attributedTo: string | null; contextHistory: string | null }
): JsonRecord {
  const decorated: JsonRecord = { ...collection };
  if (attributedTo && decorated.attributedTo === undefined) decorated.attributedTo = attributedTo;
  if (contextHistory && decorated.contextHistory === undefined && decorated[F228_CONTEXT_HISTORY] === undefined) {
    decorated.contextHistory = contextHistory;
    decorated['@context'] = withF228Term(decorated['@context']);
  }
  return decorated;
}

function isMissingCollectionError(error: unknown) {
  const message = (error as CodedError | null)?.message;
  return typeof message === 'string' && /non-existing collection/i.test(message);
}

function wantsJson(meta: JsonRecord | null | undefined) {
  const headers = (meta?.originalHeaders || meta?.headers) as JsonRecord | undefined;
  const accept = typeof headers?.accept === 'string' ? headers.accept : '';
  if (!accept) return true;
  return /json|\*\/\*/i.test(accept);
}

export const LazyPostCollectionsMiddleware = ({ baseUrl, enabled = true }: LazyOptions = {}) => {
  /** The parent's `context`, read from the replier's Pod (a cached remote parent) or the parent's own Pod. */
  async function readParentContext(ctx: MiddlewareContext, parentUri: string, replierDataset: unknown) {
    const datasets: string[] = [];
    if (typeof replierDataset === 'string' && replierDataset) datasets.push(replierDataset);
    const parentDataset = podDatasetOf(parentUri, baseUrl);
    if (parentDataset && !datasets.includes(parentDataset)) datasets.push(parentDataset);
    for (const dataset of datasets) {
      try {
        const rows = (await ctx.call('triplestore.query', {
          query: `SELECT ?context WHERE { <${parentUri}> <${AS_CONTEXT}> ?context . FILTER(isIRI(?context)) } LIMIT 1`,
          accept: 'application/ld+json',
          dataset,
          webId: 'system'
        })) as { context?: { value?: unknown } }[] | null;
        const value = rows?.[0]?.context?.value;
        if (typeof value === 'string' && value) return value;
      } catch {
        // A Pod that doesn't exist or can't be read just has no answer.
      }
    }
    return null;
  }

  function wrapStore(next: ActionHandler): ActionHandler {
    return async ctx => {
      const params = ctx.params;
      const resource = params?.resource as JsonRecord | undefined;
      const resourceUri = idOf(resource?.id ?? resource?.['@id']);
      if (
        !resource ||
        typeof resource !== 'object' ||
        !resourceUri ||
        !isLocalUri(resourceUri, baseUrl) ||
        !isPostResource(resource)
      ) {
        return next(ctx);
      }
      if (params?.contentType && !/json/i.test(String(params.contentType))) return next(ctx);
      const parentUri = idOf(readProperty(resource, 'inReplyTo', AS_IN_REPLY_TO));
      const parentContext =
        isSafeIri(parentUri) && readProperty(resource, 'context', AS_CONTEXT) === undefined
          ? await readParentContext(ctx, parentUri, ctx.meta?.dataset)
          : null;
      const added = linksToAdd(resource, resourceUri, parentContext);
      if (Object.keys(added).length > 0) {
        ctx.params = { ...params, resource: { ...resource, ...added } };
      }
      return next(ctx);
    };
  }

  function wrapActivityStore(next: ActionHandler): ActionHandler {
    return async ctx => {
      const resource = ctx.params?.resource;
      if (resource && typeof resource === 'object' && !Array.isArray(resource)) {
        const linked = withRootActivityContext(resource as JsonRecord, ctx.params?.containerUri, baseUrl);
        if (linked !== resource) ctx.params = { ...ctx.params, resource: linked };
      }
      return next(ctx);
    };
  }

  /** The placeholder for a lazy collection that hasn't been made, or null when none applies. */
  async function placeholderFor(ctx: MiddlewareContext, action: ActionDefinition, webId: string) {
    const { username, slugParts } = (ctx.params || {}) as JsonRecord;
    let uri: string | null = null;
    try {
      uri = action.service?.getUriFromSlugParts?.call(action.service, slugParts, username) ?? null;
    } catch {
      uri = null;
    }
    const parsed = parseLazyCollectionUri(uri);
    if (!uri || !parsed || !isLocalUri(parsed.postUri, baseUrl) || !isSafeIri(uri)) return null;

    // A collection that exists answers for itself, whatever it answered (a 403 stays a 403).
    const exists = await ctx.call('ldp.resource.exist', { resourceUri: uri, webId: 'system' }).catch(() => true);
    if (exists !== false) return null;

    // The reader must be able to read the post itself: this is its own ACL check.
    const rootDataset = podDatasetOf(parsed.postUri, baseUrl);
    if (!rootDataset) return null;
    let post: JsonRecord | null = null;
    try {
      post = (await ctx.call('ldp.resource.get', {
        resourceUri: parsed.postUri,
        accept: 'application/ld+json',
        webId
      }, { meta: { dataset: rootDataset, webId } })) as JsonRecord | null;
    } catch {
      return null;
    }
    if (!post || !isPostResource(post)) return null;
    // A reply's context belongs to its root: it has no `${reply}/context` of its own.
    const isReply = Boolean(idOf(readProperty(post, 'inReplyTo', AS_IN_REPLY_TO)));
    if (parsed.kind !== 'replies' && isReply) return null;
    if (parsed.kind === 'history') {
      const ownerUri = singularRef(readProperty(post, 'attributedTo', `${AS}attributedTo`));
      if (singularRef(post) !== parsed.postUri) return null;
      const dataset = rootDataset;
      // Root visibility is already checked; the Create is checked separately.
      // Missing, hidden and ambiguous histories must not be presented as empty.
      if (!ownerUri || !dataset) return null;
      const rootCreateUri = await resolveStoredRootCreate(ctx, {
        rootUri: parsed.postUri, ownerUri, dataset, webId, baseUrl
      });
      if (!rootCreateUri) return null;
      return placeholderCollection(uri, parsed.kind, post, parsed.postUri, rootCreateUri);
    }
    return placeholderCollection(uri, parsed.kind, post, parsed.postUri);
  }

  /** The owner and history of a conversation collection, as stored (or the top-level post's author). */
  async function contextCollectionLinks(ctx: MiddlewareContext, collectionUri: string, postUri: string) {
    const dataset = podDatasetOf(collectionUri, baseUrl);
    if (!dataset) return null;
    const rows = (await ctx.call('triplestore.query', {
      query:
        `SELECT ?owner ?author ?history WHERE { ` +
        `OPTIONAL { <${collectionUri}> <${AS}attributedTo> ?owner . FILTER(isIRI(?owner)) } ` +
        `OPTIONAL { <${postUri}> <${AS}attributedTo> ?author . FILTER(isIRI(?author)) } ` +
        `OPTIONAL { <${collectionUri}> <${F228_CONTEXT_HISTORY}> ?history . FILTER(isIRI(?history)) } ` +
        `} LIMIT 1`,
      accept: 'application/ld+json',
      dataset,
      webId: 'system'
    })) as { owner?: { value?: unknown }; author?: { value?: unknown }; history?: { value?: unknown } }[] | null;
    const row = rows?.[0];
    const text = (value: unknown) => (typeof value === 'string' && isSafeIri(value) ? value : null);
    return {
      attributedTo: text(row?.owner?.value) ?? text(row?.author?.value),
      contextHistory: text(row?.history?.value) ?? lazyCollectionUris(postUri).contextHistory
    };
  }

  /** A served conversation collection with its FEP-7888 owner and FEP-f228 history shown. */
  async function decorateServed(ctx: MiddlewareContext, action: ActionDefinition, result: unknown) {
    if (!result || typeof result !== 'object' || Array.isArray(result)) return result;
    const served = result as JsonRecord;
    const types = typesOf(served);
    if (!types.includes('OrderedCollection') && !types.includes('Collection')) return result;
    const servedId = idOf(served.id ?? served['@id']);
    const parsed = parseLazyCollectionUri(servedId);
    if (!servedId || !parsed || parsed.kind !== 'context' || !isLocalUri(servedId, baseUrl) || !isSafeIri(servedId)) {
      return result;
    }
    // Only the collection the request named, not a page of it.
    let requested: string | null = null;
    try {
      const { username, slugParts } = (ctx.params || {}) as JsonRecord;
      requested = action.service?.getUriFromSlugParts?.call(action.service, slugParts, username) ?? null;
    } catch {
      requested = null;
    }
    if (requested && requested !== servedId) return result;
    const links = await contextCollectionLinks(ctx, servedId, parsed.postUri).catch(() => null);
    return links ? decorateContextCollection(served, links) : result;
  }

  /**
   * Materialized history uses per-item ACLs, but an activity could remain
   * readable after access to its root post was withdrawn. Match the lazy
   * history gate even when a materialized collection/page is returned.
   */
  async function guardServedHistory(ctx: MiddlewareContext, action: ActionDefinition, result: unknown, webId: string) {
    let requested: string | null = null;
    try {
      const { username, slugParts } = (ctx.params || {}) as JsonRecord;
      requested = action.service?.getUriFromSlugParts?.call(action.service, slugParts, username) ?? null;
    } catch {
      requested = null;
    }
    const served = result && typeof result === 'object' && !Array.isArray(result) ? result as JsonRecord : null;
    // Page links are usually query parameters on the same path; also recognize
    // an explicitly returned partOf collection when present.
    const identifiers = [requested, singularRef(served?.partOf), singularRef(served)];
    let parsed: ReturnType<typeof parseLazyCollectionUri> = null;
    for (const identifier of identifiers) {
      if (!isSafeIri(identifier) || !isLocalUri(identifier, baseUrl)) continue;
      const url = new URL(identifier);
      if (url.hash) continue;
      url.search = '';
      const candidate = parseLazyCollectionUri(url.href);
      if (candidate?.kind === 'history' && isSafeIri(candidate.postUri)) {
        parsed = candidate;
        break;
      }
    }
    if (!parsed) return true;
    const dataset = podDatasetOf(parsed.postUri, baseUrl);
    if (!dataset) {
      if (ctx.meta) { ctx.meta.$statusCode = 404; ctx.meta.$statusMessage = 'Not found'; }
      return false;
    }
    let status = 404;
    try {
      const post = await ctx.call('ldp.resource.get', {
        resourceUri: parsed.postUri,
        accept: 'application/ld+json',
        webId
      }, { meta: { dataset, webId } }) as JsonRecord | null;
      if (post && singularRef(post) === parsed.postUri && isPostResource(post) &&
          !idOf(readProperty(post, 'inReplyTo', AS_IN_REPLY_TO))) return true;
    } catch (error) {
      const code = Number((error as CodedError | null)?.code);
      // Do not disclose inaccessible roots; transient store failures remain retryable.
      if (![401, 403, 404].includes(code)) status = 503;
    }
    if (ctx.meta) {
      ctx.meta.$statusCode = status;
      ctx.meta.$statusMessage = status === 404 ? 'Not found' : 'Service unavailable';
    }
    return false;
  }

  function wrapApiGet(next: ActionHandler, action: ActionDefinition): ActionHandler {
    return async ctx => {
      // Moleculer child-call meta may be merged back after a store read.
      // Preserve the authenticated viewer at the HTTP boundary.
      const webId = (typeof ctx.meta?.webId === 'string' && ctx.meta.webId) || 'anon';
      // SemApps' ldp.api.get answers a missing resource by setting the status (404, or 403 when
      // the reader has no rights on a URI with nothing behind it), not by throwing.
      let result: unknown;
      let thrown: unknown = null;
      try {
        result = await next(ctx);
      } catch (error) {
        thrown = error;
      }
      const status = thrown ? (thrown as CodedError).code : ctx.meta?.$statusCode;
      const missing = status === 404 || status === 403 || status === '404' || status === '403';
      if (!missing || !wantsJson(ctx.meta)) {
        if (thrown) throw thrown;
        if (missing) return result;
        if ((status === undefined || status === 200 || status === '200') &&
            !(await guardServedHistory(ctx, action, result, webId))) return undefined;
        return decorateServed(ctx, action, result);
      }
      const placeholder = await placeholderFor(ctx, action, webId).catch(() => null);
      if (!placeholder) {
        if (thrown) throw thrown;
        return result;
      }
      if (ctx.meta) {
        delete ctx.meta.$statusCode;
        delete ctx.meta.$statusMessage;
        ctx.meta.$responseType = AS_PROFILE_TYPE;
      }
      const parsed = parseLazyCollectionUri(idOf(placeholder.id));
      return parsed?.kind === 'context'
        ? decorateContextCollection(placeholder, {
            attributedTo: null,
            contextHistory: lazyCollectionUris(parsed.postUri).contextHistory
          })
        : placeholder;
    };
  }

  function wrapServedOnly(next: ActionHandler, action: ActionDefinition): ActionHandler {
    return async ctx => {
      const webId = (typeof ctx.meta?.webId === 'string' && ctx.meta.webId) || 'anon';
      const result = await next(ctx);
      const status = ctx.meta?.$statusCode;
      if (status !== undefined && status !== 200 && status !== '200') return result;
      if (!(await guardServedHistory(ctx, action, result, webId))) return undefined;
      return decorateServed(ctx, action, result);
    };
  }

  function wrapRemove(next: ActionHandler): ActionHandler {
    return async ctx => {
      try {
        return await next(ctx);
      } catch (error) {
        const collectionUri = ctx.params?.collectionUri;
        if (
          isMissingCollectionError(error) &&
          parseLazyCollectionUri(collectionUri) &&
          isLocalUri(collectionUri, baseUrl)
        ) {
          return null;
        }
        throw error;
      }
    };
  }

  return {
    name: 'LazyPostCollectionsMiddleware',
    localAction(next: ActionHandler, action: ActionDefinition) {
      // Collections made up front are served with their owner and history too.
      if (!enabled) return action.name === 'ldp.api.get' ? wrapServedOnly(next, action) : next;
      switch (action.name) {
        case 'activitypub.activity.post':
          return wrapActivityStore(next);
        case 'ldp.resource.create':
        case 'ldp.resource.put':
          return wrapStore(next);
        case 'ldp.api.get':
          return wrapApiGet(next, action);
        case 'activitypub.collection.remove':
          return wrapRemove(next);
        default:
          return next;
      }
    }
  };
};
