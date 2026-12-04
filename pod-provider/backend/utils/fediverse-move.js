'use strict';

/**
 * Pure helpers for FEP-7628 "Move actor" (account migration, compatible with
 * Mastodon and GoToSocial). No broker calls and no network I/O live here so
 * that every rule below can be unit tested in isolation.
 */

const { sanitizeSparqlQuery } = require('@semapps/triplestore');

const AS_NAMESPACE = 'https://www.w3.org/ns/activitystreams#';
const AS_ALSO_KNOWN_AS = `${AS_NAMESPACE}alsoKnownAs`;
const AS_MOVED_TO = `${AS_NAMESPACE}movedTo`;
const AS_MOVE = `${AS_NAMESPACE}Move`;
const FEP_7628_NAMESPACE = 'https://w3id.org/fep/7628#';
const FEP_7628_MOVED_TO = `${FEP_7628_NAMESPACE}movedTo`;
// FEP-c648 blocked collection, as master's activitypub-blocked-collection service reads it.
const BL_BLOCKED = 'https://purl.archive.org/socialweb/blocked#blocked';

// Mastodon refuses a second migration within 30 days of the previous one.
const MOVE_COOLDOWN_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_ALIASES = 10;
const MAX_IRI_LENGTH = 2048;

// How long a Follow with no Undo and no stored Accept or Reject may still be
// waiting for an answer. Only a recent Follow counts as pending, because
// acceptance is not always recorded: Mastodon's Accept ids carry a fragment
// (#accepts/follows/…), and SemApps does not store such activities in the
// inbox, while a follow later dropped by the followers-sync reconciliation
// (internal-followers-sync-api.unfollow) leaves no Undo either. Without a bound
// such a Follow would read as pending for ever and never be sent again.
// 24 hours covers what the pending check is for: confirming a Follow post whose
// answer was lost (seconds), a reimport the same day, and the whole inbound
// Move retry schedule (about 5 hours with the default settings), with margin.
// An older request still unanswered (a locked account) is sent again, which
// servers treat as the same request.
const PENDING_FOLLOW_MAX_AGE_MS = 24 * 60 * 60 * 1000;

const ACTOR_TYPES = new Set(['Person', 'Service', 'Application', 'Group', 'Organization']);

const asArray = value => {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
};

/**
 * Returns the IRI of a JSON-LD node reference (string, {id}, {@id}) or null.
 */
const idOf = value => {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return idOf(value.id) || idOf(value['@id']);
  }
  return null;
};

/**
 * Returns a canonical absolute http(s) IRI, or null when the value is not one.
 * Credentials, fragments-only values and characters that are unsafe inside a
 * SPARQL IRI reference are rejected, because these IRIs come from remote
 * documents and are later used in triplestore queries and outbound requests.
 */
const normalizeHttpIri = (value, { allowHttp = false } = {}) => {
  const raw = idOf(value);
  if (!raw || raw.length > MAX_IRI_LENGTH) return null;
  if (/[\s<>"{}|\\^`]/u.test(raw)) return null;

  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:' && !(allowHttp && parsed.protocol === 'http:')) return null;
  if (parsed.username || parsed.password || !parsed.hostname) return null;
  // ActivityPub ids are compared as exact strings, so keep the IRI as given.
  return raw;
};

const hasType = (doc, types) => {
  const raw = asArray(doc?.type ?? doc?.['@type']);
  return raw.some(type => {
    if (typeof type !== 'string') return false;
    const short = type.startsWith(AS_NAMESPACE) ? type.slice(AS_NAMESPACE.length) : type.replace(/^as:/u, '');
    return types.has(short);
  });
};

const isMoveActivity = activity => hasType(activity, new Set(['Move']));

const isActorDocument = doc =>
  Boolean(doc && typeof doc === 'object' && hasType(doc, ACTOR_TYPES) && idOf(doc.inbox) && idOf(doc.id || doc['@id']));

/**
 * alsoKnownAs may arrive as a compact term, a prefixed term or the full IRI,
 * with a single value or a set of strings / node references.
 */
const extractAliases = actor => {
  if (!actor || typeof actor !== 'object') return [];
  const values = [
    ...asArray(actor.alsoKnownAs),
    ...asArray(actor['as:alsoKnownAs']),
    ...asArray(actor[AS_ALSO_KNOWN_AS])
  ];
  return [...new Set(values.map(idOf).filter(Boolean))];
};

const extractMovedTo = actor => {
  if (!actor || typeof actor !== 'object') return null;
  const candidates = [actor.movedTo, actor['as:movedTo'], actor[AS_MOVED_TO], actor[FEP_7628_MOVED_TO]];
  for (const candidate of candidates) {
    const id = asArray(candidate).map(idOf).find(Boolean);
    if (id) return id;
  }
  return null;
};

/**
 * The FEP-c648 blocked collection of a local actor, read with the same
 * fallbacks as activitypub-blocked-collection.service.js. Null when unknown.
 */
const blockedCollectionOf = actor => {
  if (!actor || typeof actor !== 'object') return null;
  return idOf(actor.blocked) || idOf(actor['bl:blocked']) || idOf(actor[BL_BLOCKED]) || null;
};

const TRANSIENT_ERROR_CODES = new Set([
  'ECONNRESET',
  'ECONNREFUSED',
  'ECONNABORTED',
  'ETIMEDOUT',
  'ESOCKETTIMEDOUT',
  'EAI_AGAIN',
  'EPIPE',
  'EHOSTUNREACH',
  'ENETUNREACH'
]);

/** Moleculer's RequestTimeoutError: the call may still complete after this. */
const isRequestTimeout = error => error?.name === 'RequestTimeoutError' || error?.type === 'REQUEST_TIMEOUT';

/**
 * True for failures worth retrying later: HTTP 429/5xx, connection resets and
 * time-outs, temporary DNS failures. A refused (unsafe) target never is.
 */
const isTransientError = error => {
  if (!error) return false;
  if (error.code === 'UNSAFE_TARGET' || error.publicCode === 'invalid_target') return false;
  if (isRequestTimeout(error)) return true;
  const status = Number(error.status ?? (typeof error.code === 'number' ? error.code : NaN));
  if (Number.isFinite(status) && status > 0) return status === 429 || (status >= 500 && status < 600);
  if (TRANSIENT_ERROR_CODES.has(error.code) || TRANSIENT_ERROR_CODES.has(error.errno)) return true;
  if (error.type === 'request-timeout' || error.name === 'AbortError') return true;
  const message = String(error.message || '').toLowerCase();
  return ['timeout', 'timed out', 'socket hang up', 'econnreset', 'etimedout', 'eai_again'].some(part =>
    message.includes(part)
  );
};

/**
 * True for a failed call to a local service (broker, triplestore) worth
 * retrying later: everything isTransientError accepts, Moleculer's retryable
 * errors (a service not available or not found while a node restarts, a
 * rejected request, a disconnected broker) and a network failure reported as
 * the cause (the triplestore could not be reached). A refused or invalid
 * request, or a missing account, is permanent.
 */
const isTransientLocalError = error => {
  if (!error) return false;
  if (error.code === 'UNSAFE_TARGET' || error.publicCode === 'invalid_target') return false;
  if (isTransientError(error) || error.retryable === true) return true;
  return Boolean(error.cause && error.cause !== error && isTransientError(error.cause));
};

/**
 * Accepts `@user@host`, `user@host` and `acct:user@host`.
 * Returns { username, domain, acct } with a lower-cased domain, or null.
 */
const parseAccountHandle = input => {
  if (typeof input !== 'string') return null;
  let value = input.trim();
  if (!value || value.length > 320) return null;
  if (value.toLowerCase().startsWith('acct:')) value = value.slice(5);
  if (value.startsWith('@')) value = value.slice(1);

  const match = /^([A-Za-z0-9_.~+-]{1,128})@([A-Za-z0-9.-]{1,253}(?::\d{1,5})?)$/u.exec(value);
  if (!match) return null;

  const domain = match[2].toLowerCase();
  const hostname = domain.replace(/:\d+$/u, '');
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(hostname)) {
    return null;
  }

  return { username: match[1], domain, acct: `${match[1]}@${domain}` };
};

/**
 * Picks the ActivityPub actor link from a WebFinger JRD document.
 */
const extractActivityPubHref = jrd => {
  const links = Array.isArray(jrd?.links) ? jrd.links : [];
  const isApType = type =>
    type === 'application/activity+json' ||
    (typeof type === 'string' &&
      type.startsWith('application/ld+json') &&
      type.includes('https://www.w3.org/ns/activitystreams'));
  const link = links.find(l => l?.rel === 'self' && isApType(l?.type) && typeof l?.href === 'string');
  return link ? link.href : null;
};

/**
 * FEP-7628 receiving-side check: the inbound Move is only acted upon when the
 * activity actor is the moved actor (object) and the freshly fetched target
 * actor lists the moved actor in alsoKnownAs.
 */
const validateInboundMove = activity => {
  if (!isMoveActivity(activity)) return { ok: false, reason: 'not_move' };
  const actorUri = idOf(activity.actor);
  const objectUri = idOf(activity.object);
  const targetUri = idOf(activity.target);
  if (!actorUri || !objectUri || !targetUri) return { ok: false, reason: 'missing_fields' };
  if (actorUri !== objectUri) return { ok: false, reason: 'actor_is_not_object' };
  if (targetUri === objectUri) return { ok: false, reason: 'target_is_object' };
  return { ok: true, actorUri, objectUri, targetUri };
};

const verifyTargetAliases = (targetDocument, targetUri, movedActorUri) => {
  if (!isActorDocument(targetDocument)) return { ok: false, reason: 'target_not_actor' };
  if (idOf(targetDocument.id || targetDocument['@id']) !== targetUri)
    return { ok: false, reason: 'target_id_mismatch' };
  if (!extractAliases(targetDocument).includes(movedActorUri)) return { ok: false, reason: 'target_missing_alias' };
  return { ok: true };
};

/**
 * Returns { allowed: true } or { allowed: false, retryAt } for the outbound
 * 30-day cooldown measured from the last Move this actor sent.
 */
const evaluateMoveCooldown = (lastMoveAt, now = Date.now(), cooldownMs = MOVE_COOLDOWN_MS) => {
  const last = lastMoveAt ? Date.parse(lastMoveAt) : NaN;
  if (!Number.isFinite(last)) return { allowed: true, retryAt: null };
  const retryAtMs = last + cooldownMs;
  if (now >= retryAtMs) return { allowed: true, retryAt: null };
  return { allowed: false, retryAt: new Date(retryAtMs).toISOString() };
};

// SPARQL builders. sanitizeSparqlQuery rejects IRIs that could break out of <...>.

const buildLastMoveQuery = (outboxUri, actorUri) => sanitizeSparqlQuery`
  PREFIX as: <https://www.w3.org/ns/activitystreams#>
  SELECT ?published
  WHERE {
    <${outboxUri}> as:items ?move .
    ?move a as:Move ;
          as:actor <${actorUri}> ;
          as:published ?published .
  }
  ORDER BY DESC(?published)
  LIMIT 1
`;

// Moves this actor sent to `targetUri`, newest first (used to undo a failed send).
const buildMoveLookupQuery = (outboxUri, actorUri, targetUri) => sanitizeSparqlQuery`
  PREFIX as: <https://www.w3.org/ns/activitystreams#>
  SELECT ?move ?published
  WHERE {
    <${outboxUri}> as:items ?move .
    ?move a as:Move ;
          as:actor <${actorUri}> ;
          as:target <${targetUri}> .
    OPTIONAL { ?move as:published ?published . }
  }
  ORDER BY DESC(?published)
  LIMIT 10
`;

// A Block of `objectUri` in the outbox (confirms a Block post whose answer was lost).
const buildOutboxBlockLookupQuery = (outboxUri, objectUri) => sanitizeSparqlQuery`
  PREFIX as: <https://www.w3.org/ns/activitystreams#>
  SELECT ?block
  WHERE {
    <${outboxUri}> as:items ?block .
    ?block a as:Block ;
           as:object <${objectUri}> .
  }
  LIMIT 1
`;

const buildBlockLookupQuery = (blockedCollectionUri, targetUri) => sanitizeSparqlQuery`
  PREFIX as: <https://www.w3.org/ns/activitystreams#>
  SELECT ?block
  WHERE {
    <${blockedCollectionUri}> as:items ?block .
    ?block as:object <${targetUri}> .
  }
  LIMIT 1
`;

/**
 * Latest Follow of `objectUri` in the outbox. With `pendingOnly`, a Follow that
 * may still be waiting for an answer: not undone, with no Accept or Reject
 * stored for it, and published within `maxPendingAgeMs` (see
 * PENDING_FOLLOW_MAX_AGE_MS). An accepted Follow whose account is no longer in
 * the following collection is therefore not pending, and the caller, having
 * checked the collection, follows again.
 */
const buildFollowLookupQuery = (
  outboxUri,
  objectUri,
  { pendingOnly = false, now = Date.now(), maxPendingAgeMs = PENDING_FOLLOW_MAX_AGE_MS } = {}
) =>
  pendingOnly
    ? sanitizeSparqlQuery`
  PREFIX as: <https://www.w3.org/ns/activitystreams#>
  PREFIX xsd: <http://www.w3.org/2001/XMLSchema#>
  SELECT ?follow
  WHERE {
    <${outboxUri}> as:items ?follow .
    ?follow a as:Follow ;
            as:object <${objectUri}> ;
            as:published ?published .
    FILTER(?published >= "${new Date(now - maxPendingAgeMs).toISOString()}"^^xsd:dateTime)
    FILTER NOT EXISTS {
      <${outboxUri}> as:items ?undo .
      ?undo a as:Undo ;
            as:object ?follow .
    }
    FILTER NOT EXISTS {
      ?answer a ?answerType ;
              as:object ?follow .
      VALUES ?answerType { as:Accept as:Reject }
    }
  }
  LIMIT 1
`
    : sanitizeSparqlQuery`
  PREFIX as: <https://www.w3.org/ns/activitystreams#>
  SELECT ?follow
  WHERE {
    <${outboxUri}> as:items ?follow .
    ?follow a as:Follow ;
            as:object <${objectUri}> .
    OPTIONAL { ?follow as:published ?published . }
  }
  ORDER BY DESC(?published)
  LIMIT 1
`;

module.exports = {
  AS_ALSO_KNOWN_AS,
  AS_MOVED_TO,
  AS_MOVE,
  FEP_7628_NAMESPACE,
  FEP_7628_MOVED_TO,
  BL_BLOCKED,
  MOVE_COOLDOWN_MS,
  PENDING_FOLLOW_MAX_AGE_MS,
  MAX_ALIASES,
  ACTOR_TYPES,
  asArray,
  idOf,
  normalizeHttpIri,
  isMoveActivity,
  isActorDocument,
  extractAliases,
  extractMovedTo,
  blockedCollectionOf,
  isRequestTimeout,
  isTransientError,
  isTransientLocalError,
  parseAccountHandle,
  extractActivityPubHref,
  validateInboundMove,
  verifyTargetAliases,
  evaluateMoveCooldown,
  buildLastMoveQuery,
  buildMoveLookupQuery,
  buildOutboxBlockLookupQuery,
  buildBlockLookupQuery,
  buildFollowLookupQuery
};
