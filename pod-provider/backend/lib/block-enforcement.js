'use strict';

// Shared helpers for pod-side block enforcement (see services/activitypub-block-enforcement.service.js and
// middlewares/block-enforcement.js).
//
// On by default. POD_BLOCK_ENFORCEMENT=false is an escape hatch that turns every part of it off:
// the follower clean-up when the owner blocks, the inbound drop, the outbound filter, the 404 on signed GETs
// and the Block / Undo sent for blocks made in Settings. The blocked collection itself (activitypub.blocked)
// is recorded either way.
const ENV = 'POD_BLOCK_ENFORCEMENT';
const SERVICE = 'activitypub.block-enforcement';
const INVALIDATE_EVENT = 'activitypub.block-enforcement.invalidate';

const AS_NAMESPACE = 'https://www.w3.org/ns/activitystreams#';
const PUBLIC_ADDRESSES = new Set([`${AS_NAMESPACE}Public`, 'as:Public', 'Public']);
const ACTOR_TYPES = new Set(['Application', 'Group', 'Organization', 'Person', 'Service']);
const ADDRESS_FIELDS = ['to', 'bto', 'cc', 'bcc', 'audience'];
// Activities that carry content as their object: an Announce of one is checked for the content's author too.
const CONTENT_ACTIVITY_TYPES = ['Create', 'Update'];

// Characters that make a URI unusable in a SPARQL IRI (sanitizeSparqlQuery would throw on them).
const UNSAFE_IRI_CHARS = /[\s<>"{}|\\^`]/u;

const WARN_WINDOW_MS = 60 * 1000;
const WARN_KEYS_MAX = 256;
const warnState = new WeakMap();

function isEnabled(env = process.env) {
  return env[ENV] !== 'false';
}

function idOf(value) {
  if (typeof value === 'string' && value.length > 0) return value;
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    if (typeof value.id === 'string' && value.id.length > 0) return value.id;
    if (typeof value['@id'] === 'string' && value['@id'].length > 0) return value['@id'];
  }
  return null;
}

function idsOf(value) {
  return (Array.isArray(value) ? value : [value]).map(idOf).filter(Boolean);
}

function isObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function typesOf(value) {
  if (!isObject(value)) return [];
  const raw = value.type || value['@type'];
  const list = Array.isArray(raw) ? raw : [raw];
  return list
    .filter(type => typeof type === 'string')
    .map(type => type.replace(/^https:\/\/www\.w3\.org\/ns\/activitystreams#/u, '').replace(/^as:/u, ''));
}

function hasType(value, type) {
  return typesOf(value).includes(type);
}

function isHttpUri(value) {
  if (typeof value !== 'string' || value.length === 0 || UNSAFE_IRI_CHARS.test(value)) return false;
  try {
    const parsed = new URL(value);
    return (parsed.protocol === 'https:' || parsed.protocol === 'http:') && !parsed.username && !parsed.password;
  } catch {
    return false;
  }
}

/** The WHATWG-normalised form of an http(s) URI (lower-case host, default port dropped...), or null. */
function normalizeUri(value) {
  if (!isHttpUri(value)) return null;
  try {
    const { href } = new URL(value);
    return isHttpUri(href) ? href : null;
  } catch {
    return null;
  }
}

/** The URI as given and its normalised form (when they differ), both usable in a SPARQL IRI. */
function uriVariants(value) {
  if (!isHttpUri(value)) return [];
  const normalized = normalizeUri(value);
  return normalized && normalized !== value ? [value, normalized] : [value];
}

function sameUri(a, b) {
  if (!a || !b) return false;
  if (a === b) return true;
  const na = normalizeUri(a);
  return Boolean(na) && na === normalizeUri(b);
}

/**
 * A DID in the form two DIDs are compared in, or null when value is not a DID: the "did:" scheme and the method
 * name in lower case (DID Core method names are lower case); a did:plc identifier in lower case (lower-case
 * base32 by spec); the host of a did:web (its first segment, a DNS name) in lower case, its path segments as
 * they are. Any other method keeps its method-specific id as given.
 */
function canonicalDid(value) {
  const match = /^did:([a-z0-9]+):(\S+)$/iu.exec(typeof value === 'string' ? value.trim() : '');
  if (!match) return null;
  const method = match[1].toLowerCase();
  let id = match[2];
  if (method === 'plc') id = id.toLowerCase();
  else if (method === 'web') {
    const [host, ...path] = id.split(':');
    id = [host.toLowerCase(), ...path].join(':');
  }
  return `did:${method}:${id}`;
}

/**
 * The form in which two block (or mute) subjects as typed in Settings are compared. Only what is
 * case-insensitive is folded, so two subjects that name different accounts never meet:
 *  - an http(s) URI: WHATWG-normalised (scheme and host in lower case, default port dropped); its path and
 *    query keep their case, since /users/Alice and /users/alice can be two actors;
 *  - a DID: see canonicalDid;
 *  - a handle (user@host, or an ATProto domain handle), with or without a leading @: in lower case, no @;
 *  - anything else: trimmed, as it is.
 */
function normalizeBlockSubject(value) {
  const subject = typeof value === 'string' ? value.trim() : '';
  if (!subject) return '';
  if (/^https?:\/\//iu.test(subject)) {
    try {
      return new URL(subject).href;
    } catch {
      return subject;
    }
  }
  if (/^did:/iu.test(subject)) return canonicalDid(subject) || subject;
  const handle = subject.startsWith('@') ? subject.slice(1) : subject;
  if (/^[^\s/@:]+(@[^\s/@:]+)?$/u.test(handle) && /[.@]/u.test(handle)) return handle.toLowerCase();
  return subject;
}

function originOf(value) {
  try {
    return new URL(value).origin;
  } catch {
    return null;
  }
}

function sameOrigin(a, b) {
  const oa = originOf(a);
  return Boolean(oa) && oa !== 'null' && oa === originOf(b);
}

/**
 * An Undo the actor may send even when blocked: it takes back something the actor itself did.
 *  - embedded object: the undone activity's actor is the Undo's actor (or, with no actor, its id is on the
 *    actor's server); for Undo{Accept|Reject{Follow}} the answered Follow must also have been addressed to
 *    the Undo's actor (the one who accepted or rejected it);
 *  - object given by id only: the id is on the actor's server.
 */
function isOwnUndo(activity, actorUri) {
  const { object } = activity;
  if (typeof object === 'string') return sameOrigin(object, actorUri);
  if (!isObject(object)) return false;
  const objectActor = idOf(object.actor);
  if (objectActor) {
    if (!sameUri(objectActor, actorUri)) return false;
  } else {
    const objectId = idOf(object);
    if (!objectId || !sameOrigin(objectId, actorUri)) return false;
  }
  if (hasType(object, 'Accept') || hasType(object, 'Reject')) {
    const answered = object.object;
    if (isObject(answered) && hasType(answered, 'Follow')) {
      const followed = idOf(answered.object);
      if (followed && !sameUri(followed, actorUri)) return false;
    }
  }
  return true;
}

/**
 * True for activities a blocked actor may still deliver, so that they can take back what they sent: a
 * Delete, an Undo of their own activity (see isOwnUndo) and an Update of their own actor. Every type of the
 * activity must be one of these: SemApps runs the handlers of every type an activity has, so
 * {"type": ["Follow", "Undo"]} is a Follow too.
 */
function isAlwaysAllowed(activity) {
  if (!isObject(activity)) return false;
  const types = typesOf(activity);
  const actorUri = idOf(activity.actor);
  if (types.length === 0 || !actorUri) return false;
  return types.every(type => {
    if (type === 'Delete') return true;
    if (type === 'Undo') return isOwnUndo(activity, actorUri);
    if (type === 'Update') return sameUri(idOf(activity.object), actorUri);
    return false;
  });
}

/**
 * The authors of an object and, depth levels down, of the objects it embeds: attributedTo, actor (ids or
 * embedded actor objects), and the object's own id when it is itself an actor. Used for what an activity
 * embeds (actorsToCheck) and for what an Announce names by id once it is fetched (the block-enforcement
 * service), so both are checked alike.
 */
function authorsOfObject(object, depth) {
  if (Array.isArray(object)) return object.flatMap(item => authorsOfObject(item, depth));
  if (!isObject(object)) return [];
  const authors = [...idsOf(object.attributedTo), ...idsOf(object.actor)];
  // The object is itself an actor (e.g. an Announce of a profile).
  if (typesOf(object).some(type => ACTOR_TYPES.has(type))) {
    const id = idOf(object);
    if (id) authors.push(id);
  }
  if (depth > 0) authors.push(...authorsOfObject(object.object, depth - 1));
  return authors;
}

/**
 * Every actor whose block keeps this activity out of a recipient's Pod: the actor, and the author of an
 * embedded object (and of the object of an embedded activity: an Announce{Create{Note}} from a relay or a
 * group). Empty for an activity a blocked actor may always send.
 */
function actorsToCheck(activity) {
  if (!isObject(activity) || isAlwaysAllowed(activity)) return [];
  const actors = [idOf(activity.actor), ...authorsOfObject(activity.object, 1)];
  return [...new Set(actors.filter(isHttpUri))];
}

/** The one item of a one-item array, or the value as it is. */
function soleObject(value) {
  return Array.isArray(value) && value.length === 1 ? value[0] : value;
}

/**
 * The id of a node given by reference only: a bare id string, or a node that carries an id but nothing that says
 * who wrote it (no attributedTo or actor, here or one level down, and not itself an actor), possibly with a type.
 * Its author is known once it is fetched, so both forms are dereferenced alike and changing the representation
 * cannot skip the check. null for a node that names its author (checked as it is) or has no usable id.
 */
function unresolvedReference(value) {
  const node = soleObject(value);
  if (typeof node === 'string') return isHttpUri(node) ? node : null;
  if (!isObject(node) || authorsOfObject(node, 1).length > 0) return null;
  const id = idOf(node);
  return isHttpUri(id) ? id : null;
}

/**
 * The id of the object a Create / Update names by reference only (see unresolvedReference), or null: such an
 * activity can carry, by id, a Note attributed to a blocked actor while its own actor is not blocked. Used for an
 * Create / Update embedded in an Announce (objectToDereference) and for one fetched by id (the block-enforcement
 * service), so both are checked alike.
 */
function innerObjectToDereference(activity) {
  if (!isObject(activity) || !CONTENT_ACTIVITY_TYPES.some(type => hasType(activity, type))) return null;
  return unresolvedReference(activity.object);
}

/**
 * What an Announce carries by reference only, to be fetched for its author: its object given by reference
 * (unresolvedReference), or else, when its object is an embedded Create / Update, that activity's own object given
 * by reference (innerObjectToDereference). An embedded Create whose actor is not blocked so cannot carry a
 * blocked author's Note by id past the check.
 */
function objectToDereference(activity) {
  if (!isObject(activity) || !hasType(activity, 'Announce')) return null;
  return unresolvedReference(activity.object) || innerObjectToDereference(soleObject(activity.object));
}

/** Actors the activity names directly in to / bto / cc / bcc / audience (not through a collection). */
function explicitAddressees(activity) {
  if (!isObject(activity)) return [];
  const out = [];
  for (const field of ADDRESS_FIELDS) {
    for (const id of idsOf(activity[field])) {
      if (!PUBLIC_ADDRESSES.has(id)) out.push(id);
    }
  }
  return [...new Set(out)];
}

function errorMessage(error) {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Log a warning at most once per window for this logger and key; the next one says how many were held back.
 * Fail-open paths call this on every failure, so a triplestore outage costs one line a minute, not one per
 * activity.
 */
function warnThrottled(logger, key, message, data, { windowMs = WARN_WINDOW_MS, now = Date.now() } = {}) {
  if (!logger || typeof logger.warn !== 'function') return;
  let byKey = warnState.get(logger);
  if (!byKey) {
    byKey = new Map();
    warnState.set(logger, byKey);
  }
  const entry = byKey.get(key);
  if (entry && now - entry.at < windowMs) {
    entry.suppressed += 1;
    return;
  }
  const suppressed = entry ? entry.suppressed : 0;
  byKey.delete(key);
  byKey.set(key, { at: now, suppressed: 0 });
  if (byKey.size > WARN_KEYS_MAX) byKey.delete(byKey.keys().next().value);
  logger.warn(message, suppressed > 0 ? { ...data, suppressedSinceLastWarning: suppressed } : data);
}

/** Run fn over items with at most `limit` in flight; results keep the order of items. */
async function boundedMap(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(Math.max(1, limit), items.length) }, async () => {
      while (next < items.length) {
        const index = next;
        next += 1;
        // eslint-disable-next-line no-await-in-loop
        results[index] = await fn(items[index], index);
      }
    })
  );
  return results;
}

const SYSTEM_META = { meta: { webId: 'system', dataset: undefined } };

/**
 * Split recipients into those that get the activity and those that blocked its actor (or the author of what
 * it carries). Never throws: when the check cannot run, every recipient gets the activity (fail open, so no
 * mail is lost) and a warning is logged (at most once a minute). `caller` is a broker (or anything with
 * call()); a broker call does not merge meta back into a parent ctx.
 */
async function splitRecipients(caller, logger, { activity, recipients }) {
  const list = Array.isArray(recipients) ? [...new Set(recipients.filter(Boolean))] : [];
  if (!isEnabled() || list.length === 0) return { allowed: list, blocked: [] };
  const actorUris = actorsToCheck(activity);
  if (actorUris.length === 0) return { allowed: list, blocked: [] };
  const objectUri = objectToDereference(activity);
  try {
    const result = await caller.call(
      `${SERVICE}.filterRecipients`,
      { actorUri: actorUris[0], actorUris, recipients: list, ...(objectUri ? { objectUri } : {}) },
      SYSTEM_META
    );
    const blocked = new Set(Array.isArray(result?.blocked) ? result.blocked : []);
    return { allowed: list.filter(uri => !blocked.has(uri)), blocked: list.filter(uri => blocked.has(uri)) };
  } catch (error) {
    warnThrottled(logger, 'split-recipients', '[block-enforcement] blocked-actor check failed, delivering normally', {
      actorUri: actorUris[0],
      error: errorMessage(error)
    });
    return { allowed: list, blocked: [] };
  }
}

/**
 * Drop, from the recipients of an activity by a local actor, the actors that actor blocked, unless the
 * activity names them directly (a Block, an Undo(Follow) or a Reject sent to them; a mention). A blocked
 * follower so never gets a followers-only or public post, even if severing the follow failed. Never throws.
 */
async function filterOutboundRecipients(caller, logger, { activity, recipients }) {
  const list = Array.isArray(recipients) ? recipients : [];
  const ownerUri = isObject(activity) ? idOf(activity.actor) : null;
  if (!isEnabled() || list.length === 0 || !isHttpUri(ownerUri)) return list;
  const explicit = new Set(explicitAddressees(activity));
  const candidates = [...new Set(list.filter(uri => typeof uri === 'string' && !explicit.has(uri)))];
  if (candidates.length === 0) return list;
  try {
    const result = await caller.call(`${SERVICE}.blockedByOwner`, { ownerUri, actorUris: candidates }, SYSTEM_META);
    const blocked = new Set(Array.isArray(result?.blocked) ? result.blocked : []);
    if (blocked.size === 0) return list;
    if (logger && typeof logger.info === 'function') {
      logger.info('[block-enforcement] outbound delivery skipped for actors the sender blocked', {
        activityId: idOf(activity),
        actorUri: ownerUri,
        skipped: blocked.size
      });
    }
    return list.filter(uri => !blocked.has(uri));
  } catch (error) {
    warnThrottled(logger, 'outbound-recipients', '[block-enforcement] outbound blocked-actor filter failed', {
      actorUri: ownerUri,
      error: errorMessage(error)
    });
    return list;
  }
}

/**
 * Answer a Follow of one of the owners from an actor that owner blocked with a Reject (Mastodon does the
 * same). Only a Follow whose object is that owner. Never throws.
 */
async function rejectFollows(caller, logger, { activity, ownerUris }) {
  if (!hasType(activity, 'Follow')) return;
  const followed = idOf(activity.object);
  for (const ownerUri of ownerUris) {
    if (!sameUri(followed, ownerUri)) continue;
    try {
      // eslint-disable-next-line no-await-in-loop
      await caller.call(`${SERVICE}.rejectFollow`, { ownerUri, activity }, SYSTEM_META);
    } catch (error) {
      warnThrottled(logger, 'reject-follow', '[block-enforcement] could not reject a Follow from a blocked actor', {
        ownerUri,
        followerUri: idOf(activity.actor),
        error: errorMessage(error)
      });
    }
  }
}

module.exports = {
  ACTOR_TYPES,
  ENV,
  SERVICE,
  INVALIDATE_EVENT,
  actorsToCheck,
  authorsOfObject,
  boundedMap,
  canonicalDid,
  errorMessage,
  explicitAddressees,
  filterOutboundRecipients,
  hasType,
  idOf,
  idsOf,
  innerObjectToDereference,
  isAlwaysAllowed,
  isEnabled,
  isHttpUri,
  isObject,
  isOwnUndo,
  normalizeBlockSubject,
  normalizeUri,
  objectToDereference,
  rejectFollows,
  sameOrigin,
  sameUri,
  splitRecipients,
  typesOf,
  unresolvedReference,
  uriVariants,
  warnThrottled
};
