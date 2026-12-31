import urlJoin from 'url-join';
import moleculerWeb from 'moleculer-web';
import moleculer from 'moleculer';
import { arrayOf, getWebIdFromUri, getParentContainerUri } from '@semapps/ldp';
import { FULL_ACTIVITY_TYPES, FULL_ACTOR_TYPES } from '@semapps/activitypub';
import { MIME_TYPES, negotiateTypeMime } from '@semapps/mime-types';
import { executeAppSparqlQuery } from '../services/utils/app-sparql-sandbox.mts';
import { isLegacyWholeRegistrationAuthorization } from '../services/utils/sai-v23-policy.mts';
import { assertSafeTarget as defaultAssertSafeTarget, UnsafeTargetError } from '../utils/oauth-http.mts';
import {
  USE_DESCRIPTION,
  answerUses,
  missingUse,
  outboxUses,
  rightToAskFor,
  undoUses,
  type RightUse
} from '../lib/app-outbox-rights.mts';

type JsonRecord = Record<string, unknown>;

/** The action params the middleware reads, for the actions it wraps. */
interface AppControlParams {
  [key: string]: unknown;
  username: string;
  id?: string;
  method?: string;
  body?: string;
  collectionUri?: string;
  resourceUri?: string;
  webId?: string;
  accept?: string;
  query?: string;
  object?: JsonRecord;
}
/** The parts of a Moleculer Context the middleware reads. */
interface AppControlContext {
  params: AppControlParams;
  meta: { webId?: string; impersonatedUser?: string; headers?: { accept?: string }; $responseType?: unknown };
  call: (action: string, params?: JsonRecord) => Promise<unknown>;
}
type ActionHandler = (ctx: AppControlContext) => unknown;
/** What signature.proxy.api_query answers, as the middleware reads it. */
interface JsonLdResult {
  '@graph'?: JsonRecord[];
  type?: string | string[];
  '@type'?: string | string[];
  '@context'?: unknown;
}

// moleculer-web's declarations require a second argument (data) that its error classes do not need.
const { Errors: E } = moleculerWeb as unknown as {
  Errors: { ForbiddenError: new (type: string, data?: unknown) => Error };
};
const { MoleculerError } = moleculer.Errors;

/** The special right that lets an app read the activities of each of the owner's collections. */
type ActivityBox = 'outbox' | 'inbox';
const ACTIVITY_READ_RIGHTS: [right: string, collection: ActivityBox][] = [
  ['apods:ReadOutbox', 'outbox'],
  ['apods:ReadInbox', 'inbox']
];
/** An IRI that can be written between <> in a SPARQL query as it is. */
const SAFE_IRI = /^https?:\/\/[^\s<>"{}|\\^`]+$/u;

/** Which of the owner's outbox and inbox list the resource, read in the owner's dataset. */
const collectionsHolding = async (ctx: AppControlContext, podOwner: string, resourceUri: string) => {
  const boxes = new Map(ACTIVITY_READ_RIGHTS.map(([, box]) => [urlJoin(podOwner, box), box]));
  const rows = arrayOf(
    await ctx.call('triplestore.query', {
      query: `PREFIX as: <https://www.w3.org/ns/activitystreams#>
SELECT DISTINCT ?collection WHERE {
  VALUES ?collection { ${[...boxes.keys()].map(uri => `<${uri}>`).join(' ')} }
  ?collection as:items <${resourceUri}> .
}`,
      accept: MIME_TYPES.JSON,
      dataset: podOwner.replace(/\/+$/u, '').split('/').pop(),
      webId: 'system'
    })
  ) as { collection?: { value?: unknown } }[];
  const found = new Set<ActivityBox>();
  for (const row of rows) {
    const box = boxes.get(String(row?.collection?.value));
    if (box) found.add(box);
  }
  return found;
};

const DEFAULT_ALLOWED_TYPES: unknown[] = [
  ...Object.values(FULL_ACTOR_TYPES),
  ...Object.values(FULL_ACTIVITY_TYPES),
  'Collection',
  'OrderedCollection',
  'CollectionPage',
  'OrderedCollectionPage',
  'Tombstone',
  'semapps:File',
  'acl:Authorization',
  'notify:WebSocketChannel2023',
  'notify:WebhookChannel2023'
];

/**
 * The URI of an activity's object, which ActivityStreams lets a sender write as the bare URI or as an object
 * with an id. A Delete usually carries the bare URI.
 */
const getObjectUri = (object: unknown): string | undefined => {
  if (typeof object === 'string') return object;
  if (!object || typeof object !== 'object' || Array.isArray(object)) return undefined;
  const { id, '@id': jsonLdId } = object as JsonRecord;
  return [id, jsonLdId].find((uri): uri is string => typeof uri === 'string' && uri.length > 0);
};

/** Checks that a proxy target only reaches public addresses; it resolves the host. */
type SafeTargetCheck = (url: string, allowLocalhostHttp?: boolean) => Promise<unknown>;

/** Path segments ActivityPods serves for each Pod outside the Pod's own path: /_acl/alice, /_groups/alice. */
const PER_POD_PREFIXES = new Set(['_acl', '_groups']);

/**
 * A caller that stands for an application, not a person: refuse callers that carry no usable identity, which
 * would otherwise reach the proxy and the ACL group actions with no registration to check.
 */
const assertAppCaller = (caller: unknown): string => {
  if (typeof caller !== 'string' || caller === 'anon' || caller === 'system') {
    throw new E.ForbiddenError('Only the Pod owner and registered applications may use this endpoint');
  }
  try {
    new URL(caller);
  } catch {
    throw new E.ForbiddenError('Only the Pod owner and registered applications may use this endpoint');
  }
  return caller;
};

/**
 * A Solid-OIDC token names the person the app acts for (impersonatedUser). An app holding one person's
 * token must never act on another person's Pod, even when both registered the same app: the grants the
 * middleware checks are the Pod owner's, and the app identity alone cannot tell the two people apart.
 * Requests an app backend signs with its own key carry no person and are checked against the grants only.
 */
const assertTokenIsForPod = (ctx: AppControlContext, podOwner: string) => {
  const { impersonatedUser } = ctx.meta;
  if (impersonatedUser !== undefined && impersonatedUser !== null && impersonatedUser !== podOwner) {
    throw new E.ForbiddenError("The application's token was issued for another person's Pod");
  }
};

/**
 * Parses a proxy target: an absolute http(s) URL without credentials. WHATWG URL parsing also resolves dot
 * segments (including %2e forms), so the path compared below is the one the target server will see.
 */
const parseProxyTarget = (raw: unknown): URL => {
  let url: URL;
  try {
    url = new URL(String(raw));
  } catch {
    throw new E.ForbiddenError('The proxy only fetches absolute http(s) URLs');
  }
  if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.username || url.password) {
    throw new E.ForbiddenError('The proxy only fetches absolute http(s) URLs without credentials');
  }
  return url;
};

/**
 * The decoded, non-empty path segments of a URL below a base path. Repeated slashes are ignored, as most
 * routers do. Returns null when a segment cannot be decoded or decodes to a slash, a backslash or a dot
 * segment, which a server could route differently from how it reads here.
 */
const pathSegmentsBelow = (url: URL, base: string[]): string[] | null => {
  const segments: string[] = [];
  for (const raw of url.pathname.split('/')) {
    if (!raw) continue;
    let decoded: string;
    try {
      decoded = decodeURIComponent(raw);
    } catch {
      return null;
    }
    if (/[/\\]/.test(decoded) || decoded === '.' || decoded === '..') return null;
    segments.push(decoded);
  }
  for (let i = 0; i < base.length; i++) {
    if (segments[i] !== base[i]) return null;
  }
  return segments.slice(base.length);
};

const allowLocalhostHttp = () => ['development', 'test'].includes(process.env.NODE_ENV || '');

/**
 * Refuses proxy targets on this provider that the proxy would reach signed as the Pod owner but that the
 * app may not reach with its own identity: the owner's own Pod (also by another case of the username, a
 * repeated slash or a dot segment), its /_acl and /_groups twins, and every provider path that is not
 * another person's Pod (APIs, OIDC, dashboards, .well-known). Another person's Pod is allowed: the owner's
 * signature then reaches only what that person shared with the owner, like any remote server.
 */
const assertProviderTarget = async (ctx: AppControlContext, url: URL, provider: URL, ownerUsername: string) => {
  const segments = pathSegmentsBelow(url, provider.pathname.split('/').filter(Boolean));
  if (!segments || segments.length === 0) {
    throw new E.ForbiddenError('The proxy cannot be used to fetch local data');
  }
  const first = segments[0]!;
  const podUsername = PER_POD_PREFIXES.has(first) ? segments[1] : first;
  if (!podUsername || podUsername.toLowerCase() === ownerUsername.toLowerCase() || /^[._]/.test(podUsername)) {
    throw new E.ForbiddenError('The proxy cannot be used to fetch local data');
  }
  let account: unknown;
  try {
    account = await ctx.call('auth.account.findByUsername', { username: podUsername });
  } catch {
    account = null;
  }
  if (!account) {
    throw new E.ForbiddenError('The proxy cannot be used to fetch local data');
  }
};

/** Refuses remote targets that resolve to a private, loopback or link-local address (no SSRF). */
const assertRemoteTarget = async (url: URL, assertSafeTarget: SafeTargetCheck) => {
  try {
    await assertSafeTarget(url.href, allowLocalhostHttp());
  } catch (error) {
    if (error instanceof UnsafeTargetError || /must use https/.test(String((error as Error)?.message))) {
      throw new E.ForbiddenError('The proxy only fetches public https addresses');
    }
    throw new MoleculerError('The proxy could not resolve the target host', 502, 'BAD_GATEWAY');
  }
};

/**
 * ActivityStreams activity and actor types. An app never writes them through the proxy: a signed activity
 * sent there would skip the outbox, its posting permission and its type checks. The outbox checks them on its own.
 */
const ACTIVITY_AND_ACTOR_TYPES = new Set<unknown>([
  ...Object.values(FULL_ACTIVITY_TYPES),
  ...Object.values(FULL_ACTOR_TYPES)
]);
const ACTOR_TYPES = new Set<unknown>(Object.values(FULL_ACTOR_TYPES));
const includesActivityOrActor = (types: unknown[]) => types.some(t => ACTIVITY_AND_ACTOR_TYPES.has(t));
const includesActor = (types: unknown[]) => types.some(t => ACTOR_TYPES.has(t));

const AS_NS = 'https://www.w3.org/ns/activitystreams#';
const COLLECTION_TYPES = ['Collection', 'OrderedCollection', 'CollectionPage', 'OrderedCollectionPage'].map(
  t => AS_NS + t
);
/**
 * Activities and collections frame content without being content: they come back whatever the app was granted,
 * and every object they embed, in any property, is checked as a node of its own.
 */
const WALKED_TYPES = new Set<unknown>([...Object.values(FULL_ACTIVITY_TYPES), ...COLLECTION_TYPES]);
/** Actors come back whatever the app was granted, as before, and as a whole: their icon and keys stay. */
const FRAME_TYPES = new Set<unknown>([...WALKED_TYPES, ...ACTOR_TYPES]);
/** The properties of a node that are never content (its id, type and context). */
const NODE_KEYS = new Set(['@context', 'id', '@id', 'type', '@type']);
/** A read is refused rather than walked past this many nodes. */
const MAX_PROXY_READ_NODES = 2000;
/** Frames nested deeper than this (a boost of a boost of ...) carry only ids. */
const MAX_PROXY_READ_DEPTH = 5;

const nodeTypes = (node: JsonRecord) => arrayOf(node.type ?? node['@type']);
const nodeId = (node: JsonRecord) => [node.id, node['@id']].find((v): v is string => typeof v === 'string' && v !== '');
const isNode = (value: unknown): value is JsonRecord => !!value && typeof value === 'object' && !Array.isArray(value);
/** The ActivityStreams properties whose value is a language map (@container @language in its context). */
const LANGUAGE_MAP_KEYS = new Set(
  ['contentMap', 'nameMap', 'summaryMap'].flatMap(k => [k, 'as:' + k])
);
/** A language map: text by language tag, with no id or type of its own. */
const isLanguageMap = (node: JsonRecord) =>
  nodeId(node) === undefined &&
  nodeTypes(node).length === 0 &&
  Object.keys(node).length > 0 &&
  Object.entries(node).every(
    ([key, text]) =>
      /^[A-Za-z]{2,3}(-[A-Za-z0-9]{1,8})*$|^@none$/u.test(key) &&
      (typeof text === 'string' || (Array.isArray(text) && text.every(item => typeof item === 'string')))
  );
/** A node that only names something ({ id } or { '@id' }), with no content of its own. */
const isBareReference = (node: JsonRecord) =>
  nodeId(node) !== undefined && Object.keys(node).every(key => key === 'id' || key === '@id');

/**
 * Keeps a read through the proxy, which is signed as the Pod owner, to what the app was granted (gap 4).
 * The owner's signature opens what remote servers show only to the owner, such as followers-only posts
 * and direct messages, so every content node in the answer must be of a type the app may read:
 *  - the answer must be a typed JSON-LD node, or a @graph of them: untyped or non-JSON-LD answers are refused;
 *  - a top-level content node of another type refuses the read;
 *  - an activity or a collection comes back, and every object it embeds, in any property (object, target, items,
 *    first, next, last ...), is checked: content of another type is left as its id, which the app can fetch again,
 *    signed and checked, or unsigned for what is public; a node with no id is removed;
 *  - an untyped embedded node is kept only as a bare reference ({ id }), otherwise left as its id;
 *  - frames nested past MAX_PROXY_READ_DEPTH carry only ids;
 *  - a @graph keeps only its granted nodes, and comes back with nothing of the enclosing node but its context and id.
 * Each node's types are read in its effective context (the document's, then each embedded @context).
 * Changes the answer in place and returns it.
 */
const limitProxyRead = async (ctx: AppControlContext, result: unknown, allowedTypes: unknown[]): Promise<unknown> => {
  if (!isNode(result)) {
    throw new E.ForbiddenError('The proxy only returns typed JSON-LD resources to applications');
  }
  const doc = result;
  // Each distinct context gets a number, so the expansion cache tells the same type names apart when they mean
  // different things. A later context overrides an earlier one.
  interface Scope {
    id: number;
    context: unknown;
  }
  let scopes = 0;
  const rootScope: Scope = { id: scopes++, context: doc['@context'] };
  const extend = (parent: Scope, added: unknown[]): Scope =>
    added.length > 0 ? { id: scopes++, context: [...arrayOf(parent.context), ...added] } : parent;
  // A scoped context written inline in a term definition ({ object: { '@id': 'as:object', '@context': {...} } }):
  // the last inline definition of the term wins. Contexts loaded by URL are not inspected; a server that redefines
  // its own types through one could just as well hand its data to the app without the owner's signature.
  const scopedContextOf = (scope: Scope, term: string): unknown[] => {
    for (const context of [...arrayOf(scope.context)].reverse()) {
      if (!isNode(context) || !(term in context)) continue;
      const definition = context[term];
      return isNode(definition) && '@context' in definition ? arrayOf(definition['@context']) : [];
    }
    return [];
  };
  /** The context a node reached through `key` is read in: the property's scoped context, then the node's own. */
  const scopeOf = (node: JsonRecord, parent: Scope, key?: string): Scope => {
    const viaProperty = key ? extend(parent, scopedContextOf(parent, key)) : parent;
    return node !== doc && '@context' in node ? extend(viaProperty, arrayOf(node['@context'])) : viaProperty;
  };
  /** The context a node's own properties are read in: its scope, then the scoped contexts of its type terms. */
  const innerScopeOf = (node: JsonRecord, scope: Scope): Scope =>
    extend(
      scope,
      (nodeTypes(node) as unknown[])
        .filter((t): t is string => typeof t === 'string')
        .flatMap((t: string) => scopedContextOf(scope, t))
    );
  const expanded = new Map<string, unknown[]>();
  const expand = async (types: unknown[], scope: Scope) => {
    const key = scope.id + ' ' + JSON.stringify(types);
    let found = expanded.get(key);
    if (!found) {
      found = (await ctx.call('jsonld.parser.expandTypes', { types, context: scope.context })) as unknown[];
      expanded.set(key, found);
    }
    return found;
  };
  let visited = 0;
  const classify = async (node: JsonRecord, scope: Scope) => {
    visited += 1;
    if (visited > MAX_PROXY_READ_NODES) {
      throw new E.ForbiddenError('The resource fetched through the proxy is too large to check');
    }
    const types = await expand(nodeTypes(node), scope);
    const walk = types.some(t => WALKED_TYPES.has(t));
    if (types.length > 0 && types.every(t => FRAME_TYPES.has(t))) return { allowed: true, walk };
    // A node that is also content ([Create, Image]) needs a granted content type: the activity and actor types every
    // app may read (DEFAULT_ALLOWED_TYPES) never open the content they are mixed with.
    return { allowed: types.some(t => !FRAME_TYPES.has(t) && allowedTypes.includes(t)), walk };
  };
  // A node reduced to a reference keeps its form: an expanded node ({ '@id' }) stays a node reference, since a full-IRI
  // property has no @id coercion; a compacted one becomes its id, which the ActivityStreams context reads as one.
  const toReference = (node: JsonRecord): unknown => {
    const id = nodeId(node);
    if (id === undefined) return undefined;
    return typeof node['@id'] === 'string' && node['@id'] === id ? { '@id': id } : id;
  };
  const asReference = (node: JsonRecord): unknown => (isBareReference(node) ? node : toReference(node));

  /** One embedded node: kept (and walked if it frames content), or reduced to a reference, or undefined. */
  const limitNode = async (node: JsonRecord, scope: Scope, depth: number, key: string): Promise<unknown> => {
    if (depth >= MAX_PROXY_READ_DEPTH || nodeTypes(node).length === 0) return asReference(node);
    const nodeScope = scopeOf(node, scope, key);
    const { allowed, walk } = await classify(node, nodeScope);
    if (!allowed) return toReference(node);
    if (walk) await walkFrame(node, innerScopeOf(node, nodeScope), depth + 1);
    return node;
  };
  const limitValue = async (value: unknown, scope: Scope, depth: number, key: string): Promise<unknown> => {
    if (Array.isArray(value)) {
      const kept: unknown[] = [];
      for (const item of value) {
        const limited = await limitValue(item, scope, depth, key);
        if (limited !== undefined) kept.push(limited);
      }
      return kept;
    }
    if (isNode(value)) {
      // A JSON-LD literal ({ '@value' }) is a value, not a resource: a timestamp, a typed number.
      if ('@value' in value) return value;
      // A JSON-LD list or set holds values: each is checked as the frame's own would be.
      for (const container of ['@list', '@set']) {
        if (container in value) return { ...value, [container]: await limitValue(arrayOf(value[container]), scope, depth, key) };
      }
      // A language map is text, like the frame's plain strings, but only under the ActivityStreams properties that
      // hold one (contentMap, nameMap, summaryMap): elsewhere an object whose keys look like language tags
      // ({ url: ... }) is a node like any other.
      if (LANGUAGE_MAP_KEYS.has(key) && isLanguageMap(value)) return value;
      return limitNode(value, scope, depth, key);
    }
    return value;
  };
  /** Checks every embedded object of an activity or a collection, whatever property holds it. */
  async function walkFrame(frame: JsonRecord, scope: Scope, depth: number): Promise<void> {
    for (const key of Object.keys(frame)) {
      if (NODE_KEYS.has(key)) continue;
      const limited = await limitValue(frame[key], scope, depth, key);
      if (limited === undefined) delete frame[key];
      else frame[key] = limited;
    }
  }

  if (Array.isArray(doc['@graph'])) {
    const kept: unknown[] = [];
    for (const node of doc['@graph'] as unknown[]) {
      if (!isNode(node)) continue;
      if (nodeTypes(node).length === 0) {
        if (isBareReference(node)) kept.push(node);
        continue;
      }
      const nodeScope = scopeOf(node, rootScope);
      const { allowed, walk } = await classify(node, nodeScope);
      if (!allowed) continue;
      if (walk) await walkFrame(node, innerScopeOf(node, nodeScope), 0);
      kept.push(node);
    }
    if (!kept.some(node => isNode(node) && nodeTypes(node).length > 0)) {
      throw new E.ForbiddenError('The resource fetched through the proxy holds nothing of a type the app may read');
    }
    // The enclosing node keeps only its context and id: its own properties are not checked content.
    const graphDoc: JsonRecord = { '@graph': kept };
    if ('@context' in doc) graphDoc['@context'] = doc['@context'];
    const id = nodeId(doc);
    if (id) graphDoc[doc['@id'] === id ? '@id' : 'id'] = id;
    return graphDoc;
  }

  if (nodeTypes(doc).length === 0) {
    throw new E.ForbiddenError('The proxy only returns typed JSON-LD resources to applications');
  }
  const { allowed, walk } = await classify(doc, rootScope);
  if (!allowed) {
    throw new E.ForbiddenError(
      `The type of the resource being fetched (${(await expand(nodeTypes(doc), rootScope)).join(', ')}) is not authorized`
    );
  }
  if (walk) await walkFrame(doc, innerScopeOf(doc, rootScope), 0);
  return doc;
};

/**
 * LDP container types. A PATCH may change a container's membership (ldp:contains), which the app framework's
 * pod-containers attach and detach do on remote containers; the remote server's own rules decide if the owner may.
 */
const LDP_CONTAINER_TYPES = [
  'http://www.w3.org/ns/ldp#Container',
  'http://www.w3.org/ns/ldp#BasicContainer',
  'ldp:Container',
  'ldp:BasicContainer'
];

/** The HTTP methods the proxy sends. node-fetch upper-cases a method itself, so the checks compare upper case. */
const PROXY_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']);
const normalizeProxyMethod = (method: unknown): string => {
  const normalized = method === undefined || method === null || method === '' ? 'GET' : String(method).toUpperCase();
  if (!PROXY_METHODS.has(normalized)) {
    throw new E.ForbiddenError(`The proxy does not send ${String(method)} requests`);
  }
  return normalized;
};

/** The types a JSON-LD document declares, at the top and in its @graph. */
const declaredTypes = (doc: unknown): unknown[] => {
  if (!doc || typeof doc !== 'object') return [];
  const record = doc as JsonRecord;
  const graph = Array.isArray(record['@graph']) ? (record['@graph'] as JsonRecord[]) : [];
  return [record, ...graph].flatMap(node => arrayOf(node?.type ?? node?.['@type']));
};

/** A request body's JSON, or undefined when it is not JSON (Turtle, a file). */
const jsonBody = (body: unknown): unknown => {
  if (typeof body !== 'string') return undefined;
  try {
    return JSON.parse(body);
  } catch {
    return undefined;
  }
};

// TODO use cache to improve performances
/**
 * The types an app's data grants let it use with `accessMode`: the default types, plus the classes each whole-registration
 * grant covers.
 *
 * Those classes are the ones the owner approved, not whatever the app's shape says today: the app hosts its shape trees
 * and shapes, so reading them live would let it widen its own access with no new consent. A grant approved since this
 * change carries them (apods:grantedTypes, data-authorizations.generateFromAccessNeed). An older one falls back to the
 * classes this Pod registered for the grant's data registration when the owner approved it (the type index), and only
 * when the Pod holds none to the live shape, as before.
 */
const getAllowedTypes = async (ctx: AppControlContext, appUri: unknown, podOwner: unknown, accessMode: string) => {
  const dataAuthorizations = (await ctx.call('data-authorizations.getForApp', { appUri, podOwner })) as JsonRecord[];

  const types = [...DEFAULT_ALLOWED_TYPES];
  for (const dataAuthorization of dataAuthorizations) {
    // Selected-instance permissions must never expand into a type-wide grant.
    if (isLegacyWholeRegistrationAuthorization(dataAuthorization) &&
        arrayOf(dataAuthorization['interop:accessMode']).includes(accessMode)) {
      types.push(...(await grantedTypesOf(ctx, dataAuthorization, podOwner)));
    }
  }

  return (await ctx.call('jsonld.parser.expandTypes', { types })) as unknown[];
};

const iriStrings = (value: unknown) =>
  (arrayOf(value) as unknown[])
    .map(v => (v && typeof v === 'object' ? ((v as JsonRecord)['@id'] ?? (v as JsonRecord).id) : v))
    .filter((v): v is string => typeof v === 'string' && SAFE_IRI.test(v));

/** The classes one data grant covers: see getAllowedTypes. */
const grantedTypesOf = async (ctx: AppControlContext, dataAuthorization: JsonRecord, podOwner: unknown) => {
  const pinned = iriStrings(dataAuthorization['apods:grantedTypes']);
  if (pinned.length > 0) return pinned;

  const [registrationUri] = iriStrings(dataAuthorization['interop:hasDataRegistration']);
  if (registrationUri && typeof podOwner === 'string') {
    const rows = arrayOf(
      await ctx.call('triplestore.query', {
        query: `PREFIX solid: <http://www.w3.org/ns/solid/terms#>
SELECT DISTINCT ?class WHERE {
  ?registration solid:instanceContainer <${registrationUri}> ;
    solid:forClass ?class .
}`,
        accept: MIME_TYPES.JSON,
        dataset: podOwner.replace(/\/+$/u, '').split('/').pop(),
        webId: 'system'
      })
    ) as { class?: { value?: unknown } }[];
    const registered = rows.map(row => row?.class?.value).filter((v): v is string => typeof v === 'string');
    if (registered.length > 0) return registered;
  }

  const shapeUri = await ctx.call('shape-trees.getShapeUri', {
    resourceUri: dataAuthorization['interop:registeredShapeTree']
  });
  // Binary resources don't have a shape
  return shapeUri ? ((await ctx.call('shacl.getTypes', { resourceUri: shapeUri })) as unknown[]) : [];
};

/** The types an app may write: its grants' types and the default ones, but never an activity or an actor. */
const AS_CREATE = FULL_ACTIVITY_TYPES.CREATE as string;
const AS_UPDATE = FULL_ACTIVITY_TYPES.UPDATE as string;

const AS_PREFIX = 'https://www.w3.org/ns/activitystreams#';
/**
 * The full IRIs of a JSON-LD node's types, in the context given (an activity's own context for its object), together
 * with the ActivityStreams IRI of each bare or `as:` name. ActivityPub servers read a bare `Follow` as Follow with or
 * without a context, so it must count as one here too, whatever the expansion makes of it.
 */
const expandTypesOf = async (ctx: AppControlContext, node: unknown, context: unknown): Promise<string[]> => {
  if (!node || typeof node !== 'object' || Array.isArray(node)) return [];
  const types = arrayOf((node as JsonRecord).type || (node as JsonRecord)['@type']);
  if (types.length === 0) return [];
  const expanded = (await ctx.call('jsonld.parser.expandTypes', { types, context })) as unknown[];
  const named = types.flatMap((type: unknown) => {
    if (typeof type !== 'string') return [];
    if (type.startsWith('as:')) return [AS_PREFIX + type.slice(3)];
    return /^[A-Za-z][A-Za-z0-9]*$/.test(type) ? [AS_PREFIX + type] : [];
  });
  return [...new Set([...arrayOf(expanded), ...named].filter((t): t is string => typeof t === 'string'))];
};

/** The stored resource at `uri`, read as the system: undefined when it can't be read. */
const storedResource = async (ctx: AppControlContext, uri: string | undefined): Promise<JsonRecord | undefined> => {
  if (!uri) return undefined;
  try {
    return (await ctx.call('ldp.resource.get', { resourceUri: uri, accept: MIME_TYPES.JSON, webId: 'system' })) as JsonRecord;
  } catch {
    return undefined;
  }
};

/**
 * The types of the activity an Undo undoes. An object given with its id is the stored activity, which must be the
 * owner's own: an inline copy's type is not trusted over it. An inline object with no id (an Undo of a Follow
 * written out, as Mastodon and Memory send it) counts by its type. Anything else is refused.
 */
const undoneTypes = async (ctx: AppControlContext, activity: JsonRecord, podOwner: string): Promise<string[]> => {
  const object = activity.object;
  const uri = getObjectUri(object);
  if (uri) {
    const stored = await storedResource(ctx, uri);
    if (!stored || getObjectUri(stored.actor) !== podOwner) {
      throw new E.ForbiddenError('An application may only undo an activity of the owner that exists');
    }
    return expandTypesOf(ctx, stored, stored['@context']);
  }
  const inline = await expandTypesOf(ctx, object, activity['@context']);
  if (inline.length === 0) throw new E.ForbiddenError('An Undo must say what it undoes');
  return inline;
};

/**
 * The types of what an Accept or Reject answers. An object with an id is the stored activity (a follow request in
 * the inbox), whatever an inline copy claims; when it can't be read, nothing, so the answer counts as 'other'. An
 * inline object with no id counts by its type.
 */
const answeredTypes = async (ctx: AppControlContext, activity: JsonRecord): Promise<string[]> => {
  const object = activity.object;
  const uri = getObjectUri(object);
  if (uri) {
    const stored = await storedResource(ctx, uri);
    return stored ? expandTypesOf(ctx, stored, stored['@context']) : [];
  }
  return expandTypesOf(ctx, object, activity['@context']);
};

const getWritableTypes = async (ctx: AppControlContext, appUri: unknown, podOwner: unknown) =>
  (await getAllowedTypes(ctx, appUri, podOwner, 'acl:Write')).filter(t => !ACTIVITY_AND_ACTOR_TYPES.has(t));

export const AppControlMiddleware = ({
  baseUrl,
  assertSafeTarget = defaultAssertSafeTarget,
  proxyReadChecks = process.env.APODS_PROXY_READ_CHECKS !== 'false'
}: {
  baseUrl: string;
  /** Injected in tests; resolves the host and refuses private, loopback and link-local addresses. */
  assertSafeTarget?: SafeTargetCheck;
  /**
   * Checks every content node a proxy read returns (limitProxyRead). On by default;
   * APODS_PROXY_READ_CHECKS=false goes back to checking only the answer's own types (escape hatch only).
   */
  proxyReadChecks?: boolean;
}) => ({
  name: 'AppControlMiddleware',
  async started(broker?: { logger?: { warn: (message: string) => void } }) {
    if (!baseUrl) throw new Error('The baseUrl config is missing for the AppControlMiddleware');
    if (!proxyReadChecks) {
      (broker?.logger || console).warn(
        '[AppControl] APODS_PROXY_READ_CHECKS=false: content in proxy reads is NOT checked against app grants'
      );
    }
  },
  localAction: (next: ActionHandler, action: { name: string }) => {
    if (action.name === 'signature.proxy.api_query') {
      return async (ctx: AppControlContext) => {
        const podOwner = urlJoin(baseUrl, ctx.params.username);
        const url = ctx.params.id;

        // Bypass checks if user is querying his own pod
        if (ctx.meta.webId === podOwner) {
          return next(ctx);
        }

        const appUri = assertAppCaller(ctx.meta.webId);
        assertTokenIsForPod(ctx, podOwner);

        // Ensure the webId is a registered application. Checked first: every branch below signs as the owner.
        if (!(await ctx.call('app-registrations.isRegistered', { appUri, podOwner }))) {
          throw new E.ForbiddenError(`Only registered applications may fetch the proxy endpoint`);
        }

        const method = normalizeProxyMethod(ctx.params.method);
        ctx.params.method = method;

        const provider = new URL(baseUrl);
        const target = parseProxyTarget(url);
        const appOrigin = new URL(appUri).origin;

        // The app's own backend, by exact origin (never a look-alike host that merely starts the same way),
        // may receive requests signed as the owner, when the app needs the user to be authenticated there.
        // Never when the app is served from this provider, whose own paths are checked below.
        if (target.origin === appOrigin && target.origin !== provider.origin) {
          await assertRemoteTarget(target, assertSafeTarget);
          ctx.params.id = target.href;
          ctx.meta.webId = podOwner;
          return next(ctx);
        }

        // Ensure we are fetching remote data, or another person's Pod (otherwise this could be a security issue)
        if (target.origin === provider.origin) {
          await assertProviderTarget(ctx, target, provider, ctx.params.username);
        } else {
          await assertRemoteTarget(target, assertSafeTarget);
        }
        // Fetch exactly the URL that was checked, so no other URL parser can read the raw text differently.
        ctx.params.id = target.href;

        // Ensure the application has the right to modify this resource
        if (method === 'PUT' || method === 'PATCH' || method === 'DELETE') {
          let resourceTypes: string[] = [];
          try {
            // Fetch the resource to have its type
            const resource = (await ctx.call('ldp.remote.get', { resourceUri: target.href, webId: podOwner })) as JsonRecord;
            resourceTypes = (await ctx.call('jsonld.parser.expandTypes', {
              // PATCH also reaches graph documents such as ACLs, whose types are in @graph.
              types: method === 'PATCH' ? declaredTypes(resource) : resource.type || resource['@type'],
              context: resource['@context']
            })) as string[];
          } catch (e) {
            // If we can't GET the resource, we won't authorize the call to the proxy
            throw new E.ForbiddenError(`No ${method} call is allowed on the URL ${target.href}`);
          }

          const allowedTypes = [
            ...(await getWritableTypes(ctx, appUri, podOwner)),
            ...(method === 'PATCH' ? LDP_CONTAINER_TYPES : [])
          ];

          if (includesActivityOrActor(resourceTypes) || !resourceTypes.some(t => allowedTypes.includes(t))) {
            throw new E.ForbiddenError(
              `The type of the resource being modified (${resourceTypes.join(', ')}) doesn't match any authorized types`
            );
          }

          // A replacement body may not turn the resource into an activity or an actor either.
          if (method === 'PUT') {
            const replacementTypes = (await ctx.call('jsonld.parser.expandTypes', {
              types: declaredTypes(jsonBody(ctx.params.body)),
              context: (jsonBody(ctx.params.body) as JsonRecord | undefined)?.['@context']
            })) as string[];
            if (includesActivityOrActor(replacementTypes)) {
              throw new E.ForbiddenError('Activities and actors are never written through the proxy');
            }
          }
        }

        // Ensure the application has the right to create this resource. An activity is never sent this way:
        // it goes through the outbox, which needs apods:PostOutbox and checks what the activity does.
        if (method === 'POST') {
          const resource = jsonBody(ctx.params.body) as JsonRecord | undefined;
          if (!resource || typeof resource !== 'object') {
            throw new E.ForbiddenError('The proxy only posts JSON-LD resources');
          }

          const resourceTypes = (await ctx.call('jsonld.parser.expandTypes', {
            types: declaredTypes(resource),
            context: resource['@context']
          })) as string[];

          const allowedTypes = await getWritableTypes(ctx, appUri, podOwner);

          if (includesActivityOrActor(resourceTypes) || !resourceTypes.some(t => allowedTypes.includes(t))) {
            throw new E.ForbiddenError(
              `Some of the resources' types being posted (${resourceTypes.join(', ')}) are not authorized`
            );
          }
        }

        // Impersonate the user so that signature.proxy.api_query can be called
        ctx.meta.webId = podOwner;

        const result = (await next(ctx)) as JsonLdResult | null | undefined;

        ctx.meta.webId = appUri;

        // Check if the application has the right to read this type of data
        if (result && method === 'GET' && proxyReadChecks) {
          const allowedTypes = await getAllowedTypes(ctx, appUri, podOwner, 'acl:Read');
          return limitProxyRead(ctx, result, allowedTypes);
        }
        if (result && method === 'GET') {
          const allowedTypes = await getAllowedTypes(ctx, appUri, podOwner, 'acl:Read');

          // TODO If the resource is a LDP container, ensure that all contained resources types are allowed
          let resourceTypes = result['@graph']
            ? ([] as unknown[]).concat(result['@graph'].map(r => r.type || r['@type']))
            : result.type || result['@type'];

          resourceTypes = (await ctx.call('jsonld.parser.expandTypes', {
            types: arrayOf(resourceTypes),
            context: result['@context']
          })) as string[];

          if (resourceTypes.length > 0 && !resourceTypes.some(t => allowedTypes.includes(t))) {
            throw new E.ForbiddenError(
              `Some of the resources' types being fetched (${resourceTypes.join(', ')}) are not authorized`
            );
          }
        }

        return result;
      };
    } else if (action.name === 'activitypub.outbox.post') {
      return async (ctx: AppControlContext) => {
        const { collectionUri, ...activity } = ctx.params;
        const podOwner = getParentContainerUri(collectionUri);

        // Bypass checks if user is posting to their outbox
        if (ctx.meta.webId === podOwner) {
          return next(ctx);
        }

        const appUri = assertAppCaller(ctx.meta.webId);
        assertTokenIsForPod(ctx, podOwner);

        // Ensure the webId is a registered application
        if (!(await ctx.call('app-registrations.isRegistered', { appUri, podOwner }))) {
          throw new E.ForbiddenError(`Only registered applications may post to the user outbox`);
        }

        const specialRights = (await ctx.call('access-authorizations.getSpecialRights', {
          appUri,
          podOwner
        })) as string[];

        // What the activity does decides the right it needs (lib/app-outbox-rights.mts). Types are compared after
        // JSON-LD expansion, so `as:Follow` or the full IRI is read as Follow.
        const activityTypes = await expandTypesOf(ctx, activity, activity['@context']);
        const outboxUse = outboxUses(activityTypes);
        // Moving the account to another actor is account management: the owner does it, never an app.
        if (outboxUse.has('move')) {
          throw new E.ForbiddenError('Applications may not move the account (Move)');
        }
        const uses = new Set<RightUse>();
        for (const use of outboxUse) {
          if (use === 'undo') {
            for (const undone of undoUses(await undoneTypes(ctx, activity, podOwner))) uses.add(undone);
          } else if (use === 'answer') {
            for (const answered of answerUses(await answeredTypes(ctx, activity))) uses.add(answered);
          } else {
            uses.add(use);
          }
        }
        const missing = missingUse(uses, specialRights);
        if (missing) {
          // missingRight tells the app which right to ask its owner for (an upgrade of its access needs).
          const missingRight = rightToAskFor(missing);
          throw new E.ForbiddenError(
            `The application has no permission to ${USE_DESCRIPTION[missing]}`,
            missingRight ? { missingRight } : undefined
          );
        }

        if (outboxUse.has('post')) {
          const isCreate = activityTypes.includes(AS_CREATE);
          const allowedTypes = await getWritableTypes(ctx, appUri, podOwner);
          let resourceTypes: string[];
          let resourceUri: string | undefined;

          // An object given inline may not declare itself an activity or an actor (Create, or an Update's new version).
          const inlineTypes =
            activity.object && typeof activity.object === 'object'
              ? ((await ctx.call('jsonld.parser.expandTypes', {
                  types: arrayOf(activity.object.type || activity.object['@type']),
                  context: activity['@context']
                })) as string[])
              : [];

          if (isCreate) {
            resourceTypes = inlineTypes;
          } else {
            resourceUri = getObjectUri(activity.object);
            try {
              const resource = (await ctx.call('ldp.resource.get', {
                resourceUri,
                accept: MIME_TYPES.JSON,
                webId: 'system'
              })) as JsonRecord;

              resourceTypes = (await ctx.call('jsonld.parser.expandTypes', {
                types: resource.type || resource['@type'],
                context: activity['@context']
              })) as string[];
            } catch (e) {
              throw new E.ForbiddenError(`The resource ${resourceUri} doesn't exist`);
            }
          }

          if (includesActor(resourceTypes) || includesActor(inlineTypes)) {
            // The owner's own profile, with apods:UpdateWebId, may be updated; no actor is ever created or deleted.
            const ownProfileUpdate =
              activityTypes.includes(AS_UPDATE) &&
              resourceUri === podOwner &&
              specialRights.includes('apods:UpdateWebId') &&
              !includesActivityOrActor(inlineTypes.filter(t => !ACTOR_TYPES.has(t)));
            if (!ownProfileUpdate) {
              throw new E.ForbiddenError('Applications may not create, delete or change an actor this way');
            }
          } else if (
            includesActivityOrActor(resourceTypes) ||
            includesActivityOrActor(inlineTypes) ||
            !resourceTypes.some(t => allowedTypes.includes(t))
          ) {
            throw new E.ForbiddenError(`The type of the resource doesn't match any authorized types`);
          }
        }

        // Impersonate the user so that signature.proxy.api_query can be called
        ctx.meta.webId = podOwner;

        ctx.params.generator = appUri;

        return await next(ctx);
      };
    } else if (action.name === 'webacl.group.api_create') {
      return async (ctx: AppControlContext) => {
        const { username } = ctx.params;
        const podOwner = urlJoin(baseUrl, username);

        // Bypass checks if user is acting on their own pod
        if (ctx.meta.webId === podOwner) {
          return next(ctx);
        }

        const appUri = assertAppCaller(ctx.meta.webId);
        assertTokenIsForPod(ctx, podOwner);

        // Ensure the webId is a registered application
        if (!(await ctx.call('app-registrations.isRegistered', { appUri, podOwner }))) {
          throw new E.ForbiddenError(`Only registered applications may handle ACL groups`);
        }

        const specialRights = (await ctx.call('access-authorizations.getSpecialRights', {
          appUri,
          podOwner
        })) as string[];
        if (!specialRights.includes('apods:CreateWacGroup')) {
          throw new E.ForbiddenError(`The application has no permission to handle ACL groups (apods:CreateWacGroup)`);
        }

        return await next(ctx);
      };
    } else if (action.name === 'webacl.group.api_addMember') {
      return async (ctx: AppControlContext) => {
        const { username } = ctx.params;
        const podOwner = urlJoin(baseUrl, username);

        // Bypass checks if user is acting on their own Pod
        if (ctx.meta.webId === podOwner) {
          return next(ctx);
        }

        assertTokenIsForPod(ctx, podOwner);

        // A registered application needs apods:CreateWacGroup, and then adds members as itself: SemApps lets it add
        // to a group only where it has write or append, which is the groups it created (webacl.group.create gives
        // their creator read, write and control). It used to run as 'system' here, which let it add anyone, itself
        // included, to any group of the Pod: the owner's contacts group (which sees the owner's profile), another
        // app's groups, and the groups that hold each app's rights on what it added (utils/app-creator-rights.mts).
        if (await ctx.call('app-registrations.isRegistered', { appUri: ctx.meta.webId, podOwner })) {
          const appUri = ctx.meta.webId;

          const specialRights = (await ctx.call('access-authorizations.getSpecialRights', {
            appUri,
            podOwner
          })) as string[];
          if (!specialRights.includes('apods:CreateWacGroup')) {
            throw new E.ForbiddenError(`The application has no permission to handle ACL groups (apods:CreateWacGroup)`);
          }
        }
        return await next(ctx);
      };
    } else if (action.name === 'sparqlEndpoint.query') {
      return async (ctx: AppControlContext) => {
        const { username } = ctx.params;
        const podOwner = urlJoin(baseUrl, username);
        const caller = ctx.meta.webId;

        // The Pod owner queries their own dataset directly
        if (caller === podOwner) {
          return next(ctx);
        }

        // Everyone else is denied unless it is an application this Pod owner registered and granted
        // apods:QuerySparqlEndpoint. That includes Solid-OIDC clients the owner signed in to without
        // registering them: their token carries the owner as impersonatedUser, which the SemApps
        // endpoint would otherwise accept and run unfiltered.
        assertTokenIsForPod(ctx, podOwner);
        if (
          !caller ||
          caller === 'anon' ||
          caller === 'system' ||
          !(await ctx.call('app-registrations.isRegistered', { appUri: caller, podOwner }))
        ) {
          throw new E.ForbiddenError(
            'Only the Pod owner and registered applications granted apods:QuerySparqlEndpoint may query this endpoint'
          );
        }

        const specialRights = (await ctx.call('access-authorizations.getSpecialRights', {
          appUri: caller,
          podOwner
        })) as string[];
        if (!specialRights.includes('apods:QuerySparqlEndpoint')) {
          throw new E.ForbiddenError(
            `The application has no permission to query the SPARQL endpoint (apods:QuerySparqlEndpoint)`
          );
        }

        // Pod datasets are plain TDB2 datasets: Fuseki enforces no WebACL on them. The query is therefore never
        // sent to the Pod dataset. It runs over a copy of what the application may already read over LDP.
        let accept;
        try {
          accept = negotiateTypeMime(ctx.params.accept || ctx.meta.headers?.accept || MIME_TYPES.JSON);
        } catch (e) {
          throw new MoleculerError(`Unsupported accept type for the SPARQL endpoint`, 406, 'NOT_ACCEPTABLE');
        }

        const { body, responseType } = await executeAppSparqlQuery(ctx, {
          appUri: caller,
          podOwner,
          dataset: username,
          query: ctx.params.query || ctx.params.body,
          accept
        });

        if (ctx.meta.$responseType === undefined) ctx.meta.$responseType = responseType;
        return body;
      };
    } else if (action.name === 'ldp.resource.get') {
      /*
       * One of the owner's activities, read by an app. The activities container holds both what the owner sent and
       * what they received, so a right on the whole container would give apods:ReadInbox the owner's sent activities
       * and apods:ReadOutbox the received ones. The app reads an activity as `system` only when it is in the
       * collection its right covers: the outbox for apods:ReadOutbox, the inbox for apods:ReadInbox
       * (services/sai/access-authorizations.mts grants nothing on the container for them). Anything else is read
       * with the app's own WebACL rights, as before: public activities, for example. WebAclMiddleware runs inside
       * this one.
       *
       * Resources are not named after their container on this provider (resourcesWithContainerPath: false), so
       * membership is read from the collections themselves: one query, first, so that a read of anything that is in
       * neither collection costs nothing more.
       */
      return async (ctx: AppControlContext) => {
        const caller = ctx.meta.webId;
        const resourceUri = ctx.params.resourceUri;
        if (
          typeof resourceUri !== 'string' ||
          !caller ||
          caller === 'system' ||
          caller === 'anon' ||
          (ctx.params.webId !== undefined && ctx.params.webId !== caller) ||
          !resourceUri.startsWith(baseUrl) ||
          !SAFE_IRI.test(resourceUri)
        ) {
          return next(ctx);
        }
        const podOwner = getWebIdFromUri(resourceUri);
        if (!podOwner || caller === podOwner || !resourceUri.startsWith(`${podOwner}/`)) return next(ctx);

        const collections = await collectionsHolding(ctx, podOwner, resourceUri);
        if (collections.size === 0) return next(ctx);
        if (!(await ctx.call('app-registrations.isRegistered', { appUri: caller, podOwner }))) return next(ctx);

        const specialRights = arrayOf(
          await ctx.call('access-authorizations.getSpecialRights', { appUri: caller, podOwner })
        ) as string[];
        if (ACTIVITY_READ_RIGHTS.some(([right, collection]) => specialRights.includes(right) && collections.has(collection))) {
          ctx.params.webId = 'system';
        }
        return next(ctx);
      };
    } else if (action.name === 'activitypub.collection.get') {
      return async (ctx: AppControlContext) => {
        const { resourceUri: collectionUri } = ctx.params;
        const podOwner = getWebIdFromUri(collectionUri)!;

        // Bypass checks if user is acting on their own
        if (ctx.meta.webId === podOwner) {
          return next(ctx);
        }

        // If the webId is a registered application
        if (await ctx.call('app-registrations.isRegistered', { appUri: ctx.meta.webId, podOwner })) {
          const appUri = ctx.meta.webId;

          // If the app is trying to get the outbox or inbox, use webId system to improve performances
          if (collectionUri === urlJoin(podOwner, 'outbox')) {
            const specialRights = (await ctx.call('access-authorizations.getSpecialRights', {
              appUri,
              podOwner
            })) as string[];
            if (specialRights.includes('apods:ReadOutbox')) {
              ctx.params.webId = 'system';
            }
          } else if (collectionUri === urlJoin(podOwner, 'inbox')) {
            const specialRights = (await ctx.call('access-authorizations.getSpecialRights', {
              appUri,
              podOwner
            })) as string[];
            if (specialRights.includes('apods:ReadInbox')) {
              ctx.params.webId = 'system';
            }
          }
        }

        return await next(ctx);
      };
    }

    // Do not use the middleware for this action
    return next;
  }
});
