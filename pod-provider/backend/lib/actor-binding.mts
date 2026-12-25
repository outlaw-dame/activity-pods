/**
 * Who an activity may speak for, on this Pod provider.
 *
 * SemApps takes the actor of an activity from the activity itself, in both directions:
 *  - activitypub.outbox.post fills in `actor` only when it is missing, and object.wrap makes the `attributedTo`
 *    of a bare object the actor of its Create. Whatever the poster wrote is then used as the emitter of the
 *    side effects (activitypub.side-effects.processOutbox runs every handler as `activity.actor`), as the sender
 *    of the local deliveries, and as the key the remote deliveries are signed with
 *    (signature.generateSignatureHeaders natively, signing.signHttpRequestsBatch for the sidecar). So a local
 *    user, or an app allowed to post to their outbox, could act and sign as any other local user.
 *  - activitypub.inbox.post binds `actor` to the verified signer, but stores the activity under whatever id
 *    the sender chose (ldp.remote.store deletes what is stored under that id first). So a sender could
 *    overwrite another actor's activity, or a copy of a local one, in the recipient's Pod.
 *
 * The rules here bind an activity to the actor it comes from:
 *  - outbox: `actor`, and `attributedTo` (on a bare object or on what a Create / Update carries), when given,
 *    are exactly the outbox owner (IRIs compared once normalised, never by prefix);
 *  - inbox: a stored activity (an id without a fragment) has an id on its sender's origin, and on the sender's
 *    own Pod when the sender is on this server; and nothing stored under that id belongs to anyone else;
 *  - signing: a body is only signed for the actor it names, and an activity id minted on this server is only
 *    signed for the owner of the Pod that minted it (outbox.post mints it in the posting outbox owner's Pod).
 *
 * On by default. Off switch, for all of the checks of lib/actor-binding: POD_ACTOR_BINDING_CHECK=false (read on
 * every call).
 */
type JsonRecord = Record<string, unknown>;

export const ENV = 'POD_ACTOR_BINDING_CHECK';
const AS = 'https://www.w3.org/ns/activitystreams#';
const ACTOR_KEYS = ['actor', 'as:actor', `${AS}actor`];
const ATTRIBUTED_TO_KEYS = ['attributedTo', 'as:attributedTo', `${AS}attributedTo`];
const OBJECT_KEYS = ['object', 'as:object', `${AS}object`];
const OBJECT_BEARING_TYPES = ['Create', 'Update'];
// Characters that may not appear in an IRI written between <> in SPARQL (IRIREF excludes #x00-#x20 too).
// eslint-disable-next-line no-control-regex
const UNSAFE_IRI_CHARACTERS = /[\u0000-\u0020\s<>"{}|\\^`]/u;

export function isEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env[ENV] !== 'false';
}

export function isObject(value: unknown): value is JsonRecord {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function listOf(value: unknown): unknown[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

export function idOf(value: unknown): string | null {
  if (typeof value === 'string') return value.length > 0 ? value : null;
  if (isObject(value)) {
    if (typeof value.id === 'string' && value.id.length > 0) return value.id;
    if (typeof value['@id'] === 'string' && value['@id'].length > 0) return value['@id'];
  }
  return null;
}

export function typesOf(value: unknown): string[] {
  if (!isObject(value)) return [];
  return listOf(value.type || value['@type'])
    .filter((type): type is string => typeof type === 'string')
    .map(type => (type.startsWith(AS) ? type.slice(AS.length) : type.replace(/^as:/u, '')));
}

/** Every value given under any of `keys` (compact, prefixed or expanded form of one property). */
function valuesOf(resource: unknown, keys: readonly string[]): unknown[] {
  if (!isObject(resource)) return [];
  return keys.flatMap(key => listOf(resource[key]));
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

/** Same IRI, as given or once WHATWG-normalised (lower-case host, default port dropped...). Never a prefix. */
export function sameIri(a: unknown, b: unknown): boolean {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  if (a === b) return true;
  const ua = parseHttpUri(a);
  const ub = parseHttpUri(b);
  return Boolean(ua && ub) && ua!.href === ub!.href;
}

/** Same scheme, host and port. */
export function sameOrigin(a: unknown, b: unknown): boolean {
  const ua = parseHttpUri(a);
  const ub = parseHttpUri(b);
  return Boolean(ua && ub) && ua!.origin === ub!.origin;
}

/**
 * True when `uri` is the actor itself or a resource of the actor's Pod: on its origin, and at its path or under
 * it (a Pod's resources live under `<base>/<username>/`, its actor being `<base>/<username>`). Dot segments
 * (also percent-encoded ones) are resolved by URL first, so `../` cannot climb out of the Pod.
 */
export function isOnActorPod(uri: unknown, actorUri: unknown): boolean {
  const target = parseHttpUri(uri);
  const actor = parseHttpUri(actorUri);
  if (!target || !actor || target.origin !== actor.origin) return false;
  const root = actor.pathname.replace(/\/+$/u, '');
  if (!root) return true;
  return target.pathname === root || target.pathname.startsWith(`${root}/`);
}

/** True when `value` (an IRI, an object with an id, or a list of them) names `uri` and nothing else. */
export function namesOnly(value: unknown, uri: unknown): boolean {
  const list = listOf(value);
  return list.length > 0 && list.every(item => sameIri(idOf(item), uri));
}

/** True when `value` names `uri`, among others or not. */
export function names(value: unknown, uri: unknown): boolean {
  return listOf(value).some(item => sameIri(idOf(item), uri));
}

function firstWrongParty(values: unknown[], ownerUri: unknown): unknown {
  return values.find(value => !sameIri(idOf(value), ownerUri));
}

/**
 * Why the owner of an outbox may not post `activity` (the params of activitypub.outbox.post, without
 * collectionUri), or null when it may. A missing actor or attributedTo is not a reason: SemApps fills in the
 * actor with the outbox owner, as before.
 */
export function outboxRefusalReason(activity: unknown, ownerUri: unknown): string | null {
  if (!isObject(activity) || !ownerUri) return null;

  if (firstWrongParty(valuesOf(activity, ACTOR_KEYS), ownerUri) !== undefined) {
    return 'the activity actor is not the outbox owner';
  }
  // A bare object (wrapped by SemApps in a Create whose actor is this attributedTo), or an activity with one.
  if (firstWrongParty(valuesOf(activity, ATTRIBUTED_TO_KEYS), ownerUri) !== undefined) {
    return 'attributedTo is not the outbox owner';
  }
  // What a Create or an Update creates or rewrites is the owner's own: an object attributed to someone else
  // would be published as theirs. An object given by id only says nothing about who wrote it.
  if (typesOf(activity).some(type => OBJECT_BEARING_TYPES.includes(type))) {
    for (const object of valuesOf(activity, OBJECT_KEYS)) {
      if (!isObject(object)) continue;
      if (firstWrongParty(valuesOf(object, ATTRIBUTED_TO_KEYS), ownerUri) !== undefined) {
        return 'the object is attributed to someone other than the outbox owner';
      }
      if (firstWrongParty(valuesOf(object, ACTOR_KEYS), ownerUri) !== undefined) {
        return 'the object names an actor other than the outbox owner';
      }
    }
  }
  return null;
}

// The same rules, on the activity as JSON-LD reads it (jsonld.expand's output): its triples do not depend on the
// keys the poster wrote but on what they mean in the poster's own context, where any term (or a @nest) can stand
// for as:actor or as:attributedTo. That is what SemApps stores, reads back with the Pod's context, and acts upon.
const EXPANDED_ACTOR = `${AS}actor`;
const EXPANDED_ATTRIBUTED_TO = `${AS}attributedTo`;
const EXPANDED_OBJECT = `${AS}object`;

/** The top-level nodes of an expanded JSON-LD document. */
function expandedNodes(expanded: unknown): JsonRecord[] {
  return listOf(expanded).filter(isObject);
}

function expandedTypesOf(node: JsonRecord): string[] {
  return listOf(node['@type'])
    .filter((type): type is string => typeof type === 'string')
    .map(type => (type.startsWith(AS) ? type.slice(AS.length) : type));
}

/** The first value (a node reference, a node, or a literal) that is not exactly `ownerUri`, if any. */
function firstWrongExpandedParty(values: unknown[], ownerUri: unknown): unknown {
  return values.find(value => !isObject(value) || !sameIri(value['@id'], ownerUri));
}

/** The values of every property that says who wrote a node: its actor and its attributedTo. */
function expandedPartiesOf(node: JsonRecord): unknown[] {
  return [...listOf(node[EXPANDED_ACTOR]), ...listOf(node[EXPANDED_ATTRIBUTED_TO])];
}

/** The objects a node carries in full (not a bare reference by id). */
function expandedObjectNodesOf(node: JsonRecord): JsonRecord[] {
  return listOf(node[EXPANDED_OBJECT]).filter(
    (object): object is JsonRecord => isObject(object) && Object.keys(object).some(key => key !== '@id')
  );
}

/** outboxRefusalReason, on jsonld.expand's output of the outbox params (with their own @context). */
export function expandedOutboxRefusalReason(expanded: unknown, ownerUri: unknown): string | null {
  if (!ownerUri) return null;
  for (const node of expandedNodes(expanded)) {
    if (firstWrongExpandedParty(listOf(node[EXPANDED_ACTOR]), ownerUri) !== undefined) {
      return 'the activity actor is not the outbox owner';
    }
    if (firstWrongExpandedParty(listOf(node[EXPANDED_ATTRIBUTED_TO]), ownerUri) !== undefined) {
      return 'attributedTo is not the outbox owner';
    }
    if (expandedTypesOf(node).some(type => OBJECT_BEARING_TYPES.includes(type))) {
      for (const object of expandedObjectNodesOf(node)) {
        if (firstWrongExpandedParty(expandedPartiesOf(object), ownerUri) !== undefined) {
          return 'the object is attributed to someone other than the outbox owner';
        }
      }
    }
  }
  return null;
}

/** claimsAuthorship, on jsonld.expand's output. */
export function expandedClaimsAuthorship(expanded: unknown): boolean {
  return expandedNodes(expanded).some(
    node =>
      expandedPartiesOf(node).length > 0 ||
      expandedObjectNodesOf(node).some(object => expandedPartiesOf(object).length > 0)
  );
}

/** True when the outbox params name an actor or an author at all (when not, nothing needs to be looked up). */
export function claimsAuthorship(activity: unknown): boolean {
  if (!isObject(activity)) return false;
  if (valuesOf(activity, ACTOR_KEYS).length > 0 || valuesOf(activity, ATTRIBUTED_TO_KEYS).length > 0) return true;
  return valuesOf(activity, OBJECT_KEYS).some(
    object => valuesOf(object, ATTRIBUTED_TO_KEYS).length > 0 || valuesOf(object, ACTOR_KEYS).length > 0
  );
}

/** True for an id SemApps does not store (inbox.post and local delivery skip ids with a fragment). */
export function isTransientId(activityId: unknown): boolean {
  return typeof activityId === 'string' && activityId.includes('#');
}

/**
 * Why an inbound activity with this id may not be stored for this sender, or null when it may.
 * `localOrigin` is this server's origin (the recipient's inbox): a sender on it is one of this server's Pods,
 * and may only use ids of its own Pod.
 */
export function inboundIdRefusalReason(
  activityId: unknown,
  senderUri: unknown,
  { localOrigin }: { localOrigin?: unknown } = {}
): string | null {
  if (activityId === null || activityId === undefined) return null;
  if (typeof activityId !== 'string' || activityId.length === 0) return 'the activity id is not an IRI';
  if (isTransientId(activityId)) return null;
  if (!parseHttpUri(activityId)) return 'the activity id is not an http(s) IRI';
  if (!sameOrigin(activityId, senderUri)) return "the activity id is not on the sender's server";
  if (localOrigin && sameOrigin(senderUri, localOrigin) && !isOnActorPod(activityId, senderUri)) {
    return "the activity id is not on the sender's Pod";
  }
  return null;
}

/** True when `iri` can be written between <> in a SPARQL query. */
export function isSparqlSafeIri(iri: unknown): boolean {
  return Boolean(parseHttpUri(iri)) && !UNSAFE_IRI_CHARACTERS.test(iri as string);
}

/** SPARQL: the actor or author of whatever is stored under `resourceUri`, one row per triple's subject match. */
export function storedOwnersQuery(resourceUri: unknown): string {
  if (!isSparqlSafeIri(resourceUri)) throw new Error('unsafe IRI');
  return `
    PREFIX as: <${AS}>
    SELECT DISTINCT ?owner
    WHERE {
      <${resourceUri}> ?p ?o .
      OPTIONAL { <${resourceUri}> as:actor|as:attributedTo ?owner . }
    }
    LIMIT 50
  `;
}

/**
 * Why what is already stored under an inbound activity's id must not be replaced by this sender's activity, or
 * null when it may. `rows` are the results of storedOwnersQuery: none when nothing is stored; a redelivery of
 * the sender's own activity names the sender only.
 */
export function storedResourceRefusalReason(rows: unknown, senderUri: unknown): string | null {
  const list = listOf(rows) as ({ owner?: { value?: unknown } | null } | null | undefined)[];
  if (list.length === 0) return null;
  const owners = list
    .map(row => row && row.owner && row.owner.value)
    .filter((value): value is string => typeof value === 'string' && value.length > 0);
  if (owners.length === 0) return 'a resource with no actor is already stored under this id';
  if (owners.every(owner => sameIri(owner, senderUri))) return null;
  return "another actor's resource is already stored under this id";
}

function parseJsonBody(body: unknown): JsonRecord | null {
  if (isObject(body) && !Buffer.isBuffer(body)) return body;
  let text: string | null = null;
  if (typeof body === 'string') text = body;
  else if (Buffer.isBuffer(body)) text = body.toString('utf8');
  if (!text) return null;
  try {
    const parsed: unknown = JSON.parse(text);
    return isObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Why a request body must not be signed with `actorUri`'s key, or null when it may. A body that is not a JSON
 * object (or no body) names no one. An activity is only signed for its own actor, for the author of what it
 * creates, and, when its id was minted on this server, for the owner of the Pod that minted it.
 */
export function signedBodyRefusalReason(body: unknown, actorUri: unknown): string | null {
  const activity = parseJsonBody(body);
  if (!activity) return null;
  if (!parseHttpUri(actorUri)) return 'the signing actor is not an http(s) IRI';

  const reason = outboxRefusalReason(activity, actorUri);
  if (reason) return reason.replace('outbox owner', 'signing actor');

  const activityId = idOf(activity);
  if (activityId && sameOrigin(activityId, actorUri) && !isOnActorPod(activityId, actorUri)) {
    return "the activity was not posted from the signing actor's outbox";
  }
  return null;
}
