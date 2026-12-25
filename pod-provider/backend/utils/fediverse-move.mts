/**
 * Pure helpers for FEP-7628 "Move actor" (account migration, compatible with
 * Mastodon and GoToSocial). No broker calls and no network I/O live here so
 * that every rule below can be unit tested in isolation.
 */

import { sanitizeSparqlQuery } from '@semapps/triplestore';

type JsonObject = Record<string, unknown>;
/** The fields of an error that the transient-error checks read. */
interface ErrorLike {
  name?: unknown;
  type?: unknown;
  code?: unknown;
  errno?: unknown;
  status?: unknown;
  publicCode?: unknown;
  message?: unknown;
  retryable?: unknown;
  cause?: unknown;
}
export interface AccountHandle {
  username: string;
  domain: string;
  acct: string;
}
export type InboundMoveCheck =
  | { ok: false; reason: 'not_move' | 'missing_fields' | 'actor_is_not_object' | 'target_is_object' }
  | { ok: true; actorUri: string; objectUri: string; targetUri: string };
export type TargetAliasCheck =
  | { ok: false; reason: 'target_not_actor' | 'target_id_mismatch' | 'target_missing_alias' }
  | { ok: true };
export type MoveCooldown = { allowed: true; retryAt: null } | { allowed: false; retryAt: string };
export interface FollowLookupOptions {
  pendingOnly?: boolean;
  now?: number;
  maxPendingAgeMs?: number;
}

const AS_NAMESPACE = 'https://www.w3.org/ns/activitystreams#';
export const AS_ALSO_KNOWN_AS = `${AS_NAMESPACE}alsoKnownAs`;
export const AS_MOVED_TO = `${AS_NAMESPACE}movedTo`;
export const AS_MOVE = `${AS_NAMESPACE}Move`;
export const FEP_7628_NAMESPACE = 'https://w3id.org/fep/7628#';
export const FEP_7628_MOVED_TO = `${FEP_7628_NAMESPACE}movedTo`;
// FEP-c648 blocked collection, as master's activitypub-blocked-collection service reads it.
export const BL_BLOCKED = 'https://purl.archive.org/socialweb/blocked#blocked';

// Mastodon refuses a second migration within 30 days of the previous one.
export const MOVE_COOLDOWN_MS = 30 * 24 * 60 * 60 * 1000;
export const MAX_ALIASES = 10;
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
export const PENDING_FOLLOW_MAX_AGE_MS = 24 * 60 * 60 * 1000;

export const ACTOR_TYPES = new Set<string>(['Person', 'Service', 'Application', 'Group', 'Organization']);

export const asArray = (value: unknown): unknown[] => {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
};

/**
 * Returns the IRI of a JSON-LD node reference (string, {id}, {@id}) or null.
 */
export const idOf = (value: unknown): string | null => {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return idOf((value as JsonObject).id) || idOf((value as JsonObject)['@id']);
  }
  return null;
};

/**
 * Returns a canonical absolute http(s) IRI, or null when the value is not one.
 * Credentials, fragments-only values and characters that are unsafe inside a
 * SPARQL IRI reference are rejected, because these IRIs come from remote
 * documents and are later used in triplestore queries and outbound requests.
 */
export const normalizeHttpIri = (value: unknown, { allowHttp = false }: { allowHttp?: boolean } = {}): string | null => {
  const raw = idOf(value);
  if (!raw || raw.length > MAX_IRI_LENGTH) return null;
  if (/[\s<>"{}|\\^`]/u.test(raw)) return null;

  let parsed: URL;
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

const hasType = (doc: unknown, types: Set<string>): boolean => {
  const raw = asArray((doc as JsonObject | null | undefined)?.type ?? (doc as JsonObject | null | undefined)?.['@type']);
  return raw.some(type => {
    if (typeof type !== 'string') return false;
    const short = type.startsWith(AS_NAMESPACE) ? type.slice(AS_NAMESPACE.length) : type.replace(/^as:/u, '');
    return types.has(short);
  });
};

export const isMoveActivity = (activity: unknown): boolean => hasType(activity, new Set(['Move']));

export const isActorDocument = (doc: unknown): boolean =>
  Boolean(doc && typeof doc === 'object' && hasType(doc, ACTOR_TYPES) && idOf((doc as JsonObject).inbox) &&
    idOf((doc as JsonObject).id || (doc as JsonObject)['@id']));

/**
 * alsoKnownAs may arrive as a compact term, a prefixed term or the full IRI,
 * with a single value or a set of strings / node references.
 */
export const extractAliases = (actor: unknown): string[] => {
  if (!actor || typeof actor !== 'object') return [];
  const fields = actor as JsonObject;
  const values = [
    ...asArray(fields.alsoKnownAs),
    ...asArray(fields['as:alsoKnownAs']),
    ...asArray(fields[AS_ALSO_KNOWN_AS])
  ];
  return [...new Set(values.map(idOf).filter((id): id is string => Boolean(id)))];
};

export const extractMovedTo = (actor: unknown): string | null => {
  if (!actor || typeof actor !== 'object') return null;
  const fields = actor as JsonObject;
  const candidates = [fields.movedTo, fields['as:movedTo'], fields[AS_MOVED_TO], fields[FEP_7628_MOVED_TO]];
  for (const candidate of candidates) {
    const id = asArray(candidate).map(idOf).find(Boolean);
    if (id) return id;
  }
  return null;
};

/**
 * The FEP-c648 blocked collection of a local actor, read with the same
 * fallbacks as activitypub-blocked-collection.service.mts. Null when unknown.
 */
export const blockedCollectionOf = (actor: unknown): string | null => {
  if (!actor || typeof actor !== 'object') return null;
  const fields = actor as JsonObject;
  return idOf(fields.blocked) || idOf(fields['bl:blocked']) || idOf(fields[BL_BLOCKED]) || null;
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
export const isRequestTimeout = (error: unknown): boolean =>
  (error as ErrorLike | null | undefined)?.name === 'RequestTimeoutError' ||
  (error as ErrorLike | null | undefined)?.type === 'REQUEST_TIMEOUT';

/**
 * True for failures worth retrying later: HTTP 429/5xx, connection resets and
 * time-outs, temporary DNS failures. A refused (unsafe) target never is.
 */
export const isTransientError = (input: unknown): boolean => {
  if (!input) return false;
  const error = input as ErrorLike;
  if (error.code === 'UNSAFE_TARGET' || error.publicCode === 'invalid_target') return false;
  if (isRequestTimeout(error)) return true;
  const status = Number(error.status ?? (typeof error.code === 'number' ? error.code : NaN));
  if (Number.isFinite(status) && status > 0) return status === 429 || (status >= 500 && status < 600);
  if (TRANSIENT_ERROR_CODES.has(error.code as string) || TRANSIENT_ERROR_CODES.has(error.errno as string)) return true;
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
export const isTransientLocalError = (input: unknown): boolean => {
  if (!input) return false;
  const error = input as ErrorLike;
  if (error.code === 'UNSAFE_TARGET' || error.publicCode === 'invalid_target') return false;
  if (isTransientError(error) || error.retryable === true) return true;
  return Boolean(error.cause && error.cause !== error && isTransientError(error.cause));
};

/**
 * Accepts `@user@host`, `user@host` and `acct:user@host`.
 * Returns { username, domain, acct } with a lower-cased domain, or null.
 */
export const parseAccountHandle = (input: unknown): AccountHandle | null => {
  if (typeof input !== 'string') return null;
  let value = input.trim();
  if (!value || value.length > 320) return null;
  if (value.toLowerCase().startsWith('acct:')) value = value.slice(5);
  if (value.startsWith('@')) value = value.slice(1);

  const match = /^([A-Za-z0-9_.~+-]{1,128})@([A-Za-z0-9.-]{1,253}(?::\d{1,5})?)$/u.exec(value);
  if (!match) return null;

  const domain = match[2]!.toLowerCase();
  const hostname = domain.replace(/:\d+$/u, '');
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(hostname)) {
    return null;
  }

  return { username: match[1]!, domain, acct: `${match[1]!}@${domain}` };
};

/**
 * Picks the ActivityPub actor link from a WebFinger JRD document.
 */
export const extractActivityPubHref = (jrd: unknown): string | null => {
  const document = jrd as { links?: unknown } | null | undefined;
  const links: unknown[] = Array.isArray(document?.links) ? document.links : [];
  const isApType = (type: unknown): boolean =>
    type === 'application/activity+json' ||
    (typeof type === 'string' &&
      type.startsWith('application/ld+json') &&
      type.includes('https://www.w3.org/ns/activitystreams'));
  const link = (links as ({ rel?: unknown; type?: unknown; href?: unknown } | null | undefined)[])
    .find(l => l?.rel === 'self' && isApType(l?.type) && typeof l?.href === 'string');
  return link ? link.href as string : null;
};

/**
 * FEP-7628 receiving-side check: the inbound Move is only acted upon when the
 * activity actor is the moved actor (object) and the freshly fetched target
 * actor lists the moved actor in alsoKnownAs.
 */
export const validateInboundMove = (activity: unknown): InboundMoveCheck => {
  if (!isMoveActivity(activity)) return { ok: false, reason: 'not_move' };
  const actorUri = idOf((activity as JsonObject).actor);
  const objectUri = idOf((activity as JsonObject).object);
  const targetUri = idOf((activity as JsonObject).target);
  if (!actorUri || !objectUri || !targetUri) return { ok: false, reason: 'missing_fields' };
  if (actorUri !== objectUri) return { ok: false, reason: 'actor_is_not_object' };
  if (targetUri === objectUri) return { ok: false, reason: 'target_is_object' };
  return { ok: true, actorUri, objectUri, targetUri };
};

export const verifyTargetAliases = (targetDocument: unknown, targetUri: unknown, movedActorUri: unknown): TargetAliasCheck => {
  if (!isActorDocument(targetDocument)) return { ok: false, reason: 'target_not_actor' };
  if (idOf((targetDocument as JsonObject).id || (targetDocument as JsonObject)['@id']) !== targetUri)
    return { ok: false, reason: 'target_id_mismatch' };
  if (!extractAliases(targetDocument).includes(movedActorUri as string)) return { ok: false, reason: 'target_missing_alias' };
  return { ok: true };
};

/**
 * Returns { allowed: true } or { allowed: false, retryAt } for the outbound
 * 30-day cooldown measured from the last Move this actor sent.
 */
export const evaluateMoveCooldown = (lastMoveAt: unknown, now: number = Date.now(), cooldownMs: number = MOVE_COOLDOWN_MS): MoveCooldown => {
  const last = lastMoveAt ? Date.parse(lastMoveAt as string) : NaN;
  if (!Number.isFinite(last)) return { allowed: true, retryAt: null };
  const retryAtMs = last + cooldownMs;
  if (now >= retryAtMs) return { allowed: true, retryAt: null };
  return { allowed: false, retryAt: new Date(retryAtMs).toISOString() };
};

// SPARQL builders. sanitizeSparqlQuery rejects IRIs that could break out of <...>.

export const buildLastMoveQuery = (outboxUri: unknown, actorUri: unknown): string => sanitizeSparqlQuery`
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
export const buildMoveLookupQuery = (outboxUri: unknown, actorUri: unknown, targetUri: unknown): string => sanitizeSparqlQuery`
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
export const buildOutboxBlockLookupQuery = (outboxUri: unknown, objectUri: unknown): string => sanitizeSparqlQuery`
  PREFIX as: <https://www.w3.org/ns/activitystreams#>
  SELECT ?block
  WHERE {
    <${outboxUri}> as:items ?block .
    ?block a as:Block ;
           as:object <${objectUri}> .
  }
  LIMIT 1
`;

export const buildBlockLookupQuery = (blockedCollectionUri: unknown, targetUri: unknown): string => sanitizeSparqlQuery`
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
export const buildFollowLookupQuery = (
  outboxUri: unknown,
  objectUri: unknown,
  { pendingOnly = false, now = Date.now(), maxPendingAgeMs = PENDING_FOLLOW_MAX_AGE_MS }: FollowLookupOptions = {}
): string =>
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
