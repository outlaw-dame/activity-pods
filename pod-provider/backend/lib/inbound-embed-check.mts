/**
 * What a remote copy stored in a Pod may say, and about whom.
 *
 * A Pod stores copies of resources that come from elsewhere: an activity received in an inbox (natively, through
 * apdm.inbound-batch.deliver, or delivered locally by another Pod of this server), the object of a Create or Update,
 * a resource fetched by id. Every one of them is written with ldp.remote.store or apdm.local-write.storeAndLink(Many),
 * which convert the whole JSON-LD document to triples and insert them in the Pod's default graph. SemApps renames
 * the id of an activity's top-level object (objectIdToCurrent), but every other node the document embeds keeps the
 * id its sender gave it: an activity's `target`, `instrument`, `result`, an embedded activity, a Note's `inReplyTo`
 * or `quote`, `@reverse` or `@included` nodes... So a sender could write triples about resources it does not own,
 * the recipient's own included: make a local followers-only post public, change its interaction policy, give a
 * local actor another inbox, overwrite the Follow the recipient sent, or plant the cached copy of a third party's
 * object that ldp.remote.get (cacheFirst) returns later.
 *
 * The rule: a stored copy only says something about resources its own source owns. The source is the resource's
 * own id, which the inbox checks bind to the verified sender (actor-binding: an activity id is on its sender's
 * server, on its sender's Pod for a sender on this server; undo-ownership: the object of a Create or Update too).
 * A subject is owned when it is on the same origin as that id and, for an id on this server, on the same Pod
 * (`<base>/<username>`, at that path or under it). Blank nodes are always fine. Every embedded node whose id is not
 * owned is kept as a bare reference to that id (so the copy still links to it) and loses its properties; `@reverse`
 * values with such an id (which make it the subject) and named graphs (`@graph` on a node) are dropped.
 *
 * It works on what JSON-LD makes of the document, not on its keys: the triples are computed with the document's own
 * context (aliases of `@id`, prefixed and expanded keys, scoped contexts, `@nest`, `@reverse`, `@included`, `@list`
 * and `@graph` included), then the expanded form is rewritten and compacted back with the same context, and the
 * result is checked again. A resource that cannot be made safe that way, or that is too deeply nested or too large
 * to walk, or whose own id is not an http(s) IRI, is refused (fail closed).
 *
 * On by default. Off switch: POD_INBOUND_EMBED_CHECK=false (read on every call).
 */
type JsonRecord = Record<string, unknown>;

export const ENV = 'POD_INBOUND_EMBED_CHECK';
/** Deeper than any ActivityPub document; deeper documents are refused rather than walked. */
export const MAX_DEPTH = 64;
/** Values walked in one document; larger documents are refused rather than walked. */
export const MAX_VALUES = 50000;

export function isEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env[ENV] !== 'false';
}

function isObject(value: unknown): value is JsonRecord {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function listOf(value: unknown): unknown[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

export function parseHttpUri(value: unknown): URL | null {
  if (typeof value !== 'string' || value.length === 0) return null;
  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    if (url.username || url.password) return null;
    return url;
  } catch {
    return null;
  }
}

/** Who owns a stored copy: the origin of its own id and, for an id on this server, its Pod. */
export interface OwnerScope {
  /** The resource's own id, without its fragment. */
  self: string;
  /** Scheme, host and port of the resource's id (WHATWG-normalised: lower-case, punycode, default port dropped). */
  origin: string;
  /** True when the resource is on this server: its subjects must then be on its Pod. */
  local: boolean;
  /** `<base>/<username>` for an id on this server; null when the id is not under a Pod. */
  podPath: string | null;
}

function withoutFragment(url: URL): string {
  const copy = new URL(url.href);
  copy.hash = '';
  return copy.href;
}

/**
 * The scope of a resource with this id, or null when its id is not an http(s) IRI (nothing is owned then).
 * `baseUrl` is this server's base URL (SEMAPPS_HOME_URL). When it is not known, every id is scoped to its first
 * path segment, as if on this server (fail closed: stricter than an origin).
 */
export function ownerScope(resourceId: unknown, { baseUrl }: { baseUrl?: unknown } = {}): OwnerScope | null {
  const url = parseHttpUri(resourceId);
  if (!url) return null;
  const base = parseHttpUri(baseUrl);
  const local = !base || base.origin === url.origin;
  let podPath: string | null = null;
  if (local) {
    const basePath = base ? base.pathname.replace(/\/*$/u, '/') : '/';
    if (url.pathname.startsWith(basePath)) {
      const [segment] = url.pathname.slice(basePath.length).split('/');
      if (segment) podPath = `${basePath}${segment}`;
    }
  }
  return { self: withoutFragment(url), origin: url.origin, local, podPath };
}

/** True when the stored copy whose scope this is may say something about `iri`. */
export function isOwned(iri: unknown, scope: OwnerScope | null): boolean {
  if (!scope) return false;
  const url = parseHttpUri(iri);
  if (!url || url.origin !== scope.origin) return false;
  if (!scope.local) return true;
  // Dot segments (percent-encoded ones too) are resolved by URL, so `../` cannot climb out of the Pod.
  if (scope.podPath) return url.pathname === scope.podPath || url.pathname.startsWith(`${scope.podPath}/`);
  return withoutFragment(url) === scope.self;
}

function isBlankNodeId(id: unknown): boolean {
  return typeof id === 'string' && id.startsWith('_:');
}

/** A term of jsonld.toRDF's output (the legacy dataset format). */
interface RdfTerm {
  termType?: string;
  value?: string;
}
interface RdfQuad {
  subject?: RdfTerm;
  graph?: RdfTerm;
}

/**
 * The subjects (and named graphs) of these quads (jsonld.toRDF's output) that the stored copy may not write:
 * a subject IRI not owned by the scope, or any graph but the default one.
 */
export function foreignSubjects(quads: unknown, scope: OwnerScope | null): string[] {
  const found = new Set<string>();
  for (const quad of listOf(quads) as RdfQuad[]) {
    if (!quad || !quad.subject) continue;
    const { subject, graph } = quad;
    if (graph && graph.termType && graph.termType !== 'DefaultGraph') found.add(`graph ${graph.value}`);
    if (subject.termType === 'BlankNode') continue;
    if (!isOwned(subject.value, scope)) found.add(String(subject.value));
  }
  return [...found];
}

export class EmbedLimitError extends Error {}

/**
 * Rewrites an expanded JSON-LD document (jsonld.expand's output) so that it only says something about resources
 * the scope owns. The top-level node whose id is `selfId` (the stored resource) keeps its properties, like
 * every node it owns; any other node with an id the scope does not own becomes a bare reference to that id.
 * `@reverse` values that are not owned (they would be the subject) and `@graph` (named graphs) are dropped.
 * Top-level nodes left without properties (they say nothing) are dropped. Throws EmbedLimitError beyond
 * MAX_DEPTH or MAX_VALUES. Does not modify its input.
 */
export function sanitizeExpanded(
  expanded: unknown,
  scope: OwnerScope,
  selfId: string
): { document: JsonRecord[]; changed: boolean } {
  let changed = false;
  let values = 0;

  const walk = (value: unknown, depth: number, isSelf: boolean): unknown => {
    if (depth > MAX_DEPTH) throw new EmbedLimitError('the document is nested too deeply');
    values += 1;
    if (values > MAX_VALUES) throw new EmbedLimitError('the document is too large');
    if (Array.isArray(value)) return value.map(item => walk(item, depth + 1, false));
    if (!isObject(value)) return value;
    // A literal (also a JSON literal) says nothing about a subject.
    if ('@value' in value) return value;
    if ('@list' in value || '@set' in value) {
      const out: JsonRecord = {};
      for (const [key, item] of Object.entries(value)) {
        out[key] = key === '@list' || key === '@set' ? walk(item, depth + 1, false) : item;
      }
      return out;
    }
    const id = value['@id'];
    if (!isSelf && typeof id === 'string' && !isBlankNodeId(id) && !isOwned(id, scope)) {
      if (Object.keys(value).some(key => key !== '@id')) changed = true;
      return { '@id': id };
    }
    const out: JsonRecord = {};
    for (const [key, item] of Object.entries(value)) {
      if (key === '@graph') {
        // A named graph: a stored copy writes in the default graph only.
        changed = true;
      } else if (key === '@reverse') {
        const reverse: JsonRecord = {};
        if (isObject(item)) {
          for (const [property, nodes] of Object.entries(item)) {
            const kept: unknown[] = [];
            for (const node of listOf(nodes)) {
              const nodeId = isObject(node) ? node['@id'] : undefined;
              if (typeof nodeId === 'string' && !isBlankNodeId(nodeId) && !isOwned(nodeId, scope)) {
                changed = true;
              } else {
                kept.push(walk(node, depth + 1, false));
              }
            }
            if (kept.length > 0) reverse[property] = kept;
          }
        } else if (item !== undefined) {
          changed = true;
        }
        if (Object.keys(reverse).length > 0) out[key] = reverse;
      } else if (key.startsWith('@') && key !== '@included') {
        // @id, @type, @index...: no nested node.
        out[key] = item;
      } else {
        out[key] = walk(item, depth + 1, false);
      }
    }
    return out;
  };

  const document: JsonRecord[] = [];
  for (const node of listOf(expanded)) {
    const result = walk(node, 1, isObject(node) && node['@id'] === selfId);
    // A top-level node without properties (a bare reference) writes no triple.
    if (isObject(result) && Object.keys(result).some(key => key !== '@id')) document.push(result);
  }
  return { document, changed };
}

/** The id a stored resource is written under, as ldp.remote.store and storeAndLink read it. */
export function resourceIdOf(resource: unknown): string | null {
  if (!isObject(resource)) return null;
  if (typeof resource.id === 'string' && resource.id.length > 0) return resource.id;
  if (typeof resource['@id'] === 'string' && resource['@id'].length > 0) return resource['@id'];
  return null;
}
