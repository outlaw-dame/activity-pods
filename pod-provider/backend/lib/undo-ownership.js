'use strict';

/**
 * Who may undo what, for an Undo received in a Pod inbox.
 *
 * SemApps' inbox handlers take the parties of an Undo from the activity it undoes, not from its sender:
 * activitypub.follow's undoFollow removes `object.actor` from the followers of `object.object`, its
 * undoAcceptFollow removes `object.object.object` from the following of `object.object.actor`, and
 * activitypub.share's unshareObject removes the Announce it is given. The sender (`actor`, which inbox.post
 * binds to the verified HTTP signature) is only used when the undone activity names no actor. So any actor
 * could undo someone else's Follow, Accept or Announce.
 *
 * An incoming Undo is honoured only when the activity it undoes belongs to its sender:
 *  - the undone activity's actor is the sender (an embedded object, or one the matcher resolved from its
 *    id, e.g. a stored copy). With no actor, its id must be on the sender's server;
 *  - Undo{Accept{Follow}} (or Reject): the Follow must have been addressed to the sender, who is the one that
 *    accepted it, and the Accept's actor, when it has one, must be the sender;
 *  - an undone activity given by id that could not be resolved: the id must be on the sender's server.
 *
 * On by default. Off switch: POD_UNDO_OWNERSHIP_CHECK=false (read on every call).
 */
const ENV = 'POD_UNDO_OWNERSHIP_CHECK';
const AS_NAMESPACE = 'https://www.w3.org/ns/activitystreams#';

function isEnabled(env = process.env) {
  return env[ENV] !== 'false';
}

function isObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function idOf(value) {
  if (typeof value === 'string' && value.length > 0) return value;
  if (isObject(value)) {
    if (typeof value.id === 'string' && value.id.length > 0) return value.id;
    if (typeof value['@id'] === 'string' && value['@id'].length > 0) return value['@id'];
  }
  return null;
}

function typesOf(value) {
  if (!isObject(value)) return [];
  const raw = value.type || value['@type'];
  return (Array.isArray(raw) ? raw : [raw])
    .filter(type => typeof type === 'string')
    .map(type => (type.startsWith(AS_NAMESPACE) ? type.slice(AS_NAMESPACE.length) : type.replace(/^as:/u, '')));
}

function hasType(value, type) {
  return typesOf(value).includes(type);
}

function parseHttpUri(value) {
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

/** Same URI, as given or once WHATWG-normalised (lower-case host, default port dropped...). */
function sameUri(a, b) {
  if (!a || !b) return false;
  if (a === b) return true;
  const ua = parseHttpUri(a);
  const ub = parseHttpUri(b);
  return Boolean(ua && ub) && ua.href === ub.href;
}

function sameOrigin(a, b) {
  const ua = parseHttpUri(a);
  const ub = parseHttpUri(b);
  return Boolean(ua && ub) && ua.origin === ub.origin;
}

/**
 * True when `value` (a URI, an object with an id, or a list of them) names `actorUri` and nobody else.
 * An absent value is not a match.
 */
function namesOnly(value, actorUri) {
  const list = Array.isArray(value) ? value : [value];
  if (list.length === 0) return false;
  return list.every(item => sameUri(idOf(item), actorUri));
}

function isPresent(value) {
  return value !== undefined && value !== null && !(Array.isArray(value) && value.length === 0);
}

/** Why the sender may not undo this one activity, or null when it may. */
function undoneRefusalReason(undone, senderUri) {
  if (typeof undone === 'string') {
    // Given by id and not resolved: only the sender's own server can have issued it.
    return sameOrigin(undone, senderUri) ? null : 'undone activity given by an id that is not on the sender server';
  }
  if (!isObject(undone)) return 'undone activity is neither an object nor an id';

  if ((hasType(undone, 'Accept') || hasType(undone, 'Reject')) && isObject(undone.object)) {
    const answered = undone.object;
    if (hasType(answered, 'Follow')) {
      // The account that was followed takes back its answer: the Follow must have been addressed to it, and
      // the Accept, when it says who sent it, must be by it.
      if (!namesOnly(answered.object, senderUri)) return 'undone Accept answers a Follow of another actor';
      if (isPresent(undone.actor) && !namesOnly(undone.actor, senderUri)) {
        return 'undone Accept is by another actor';
      }
      return null;
    }
  }

  if (isPresent(undone.actor)) {
    return namesOnly(undone.actor, senderUri) ? null : 'undone activity is by another actor';
  }
  const undoneId = idOf(undone);
  if (undoneId && sameOrigin(undoneId, senderUri)) return null;
  return 'undone activity has no actor and its id is not on the sender server';
}

/**
 * Why an incoming Undo must be ignored, or null when it may be honoured (or is not an Undo).
 * `activity` is the activity as the inbox handler sees it: its object may have been resolved from its id.
 */
function undoRefusalReason(activity) {
  if (!hasType(activity, 'Undo')) return null;
  const senderUri = idOf(activity.actor);
  if (!senderUri) return 'Undo has no actor';
  if (!isPresent(activity.object)) return 'Undo has no object';
  const undoneList = Array.isArray(activity.object) ? activity.object : [activity.object];
  for (const undone of undoneList) {
    const reason = undoneRefusalReason(undone, senderUri);
    if (reason) return reason;
  }
  return null;
}

module.exports = {
  ENV,
  isEnabled,
  idOf,
  sameUri,
  sameOrigin,
  undoRefusalReason
};
