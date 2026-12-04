'use strict';

// Shared helpers for pod-side block enforcement (see services/activitypub-block-enforcement.service.js and
// middlewares/block-enforcement.js).
//
// On by default. POD_BLOCK_ENFORCEMENT=false is an escape hatch that turns every part of it off:
// the follower clean-up when the owner blocks, the inbound drop, the 404 on signed GETs and the Block /
// Undo sent for blocks made in Settings. The blocked collection itself (activitypub.blocked) is recorded
// either way.
const ENV = 'POD_BLOCK_ENFORCEMENT';
const SERVICE = 'activitypub.block-enforcement';
const INVALIDATE_EVENT = 'activitypub.block-enforcement.invalidate';

// Activities a blocked actor may still deliver, so that they can take back what they sent.
const ALWAYS_ALLOWED_TYPES = new Set(['Delete', 'Undo']);

// Paths that server-wide ("instance") actors use to sign fetches. A signed GET from one of them is never
// answered with a 404, even when its URI is in a blocked collection: a block is about one person, and these
// actors sign on behalf of a whole server.
const INSTANCE_ACTOR_PATHS = new Set(['/', '/actor', '/internal/fetch', '/instance/actor']);

// Characters that make a URI unusable in a SPARQL IRI (sanitizeSparqlQuery would throw on them).
const UNSAFE_IRI_CHARS = /[\s<>"{}|\\^`]/u;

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

function typesOf(value) {
  if (!value || typeof value !== 'object') return [];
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

/**
 * True for activities a blocked actor may still deliver: Delete and Undo (to retract what they sent) and an
 * Update of their own actor (profile changes are stored like any other inbound activity today).
 */
function isAlwaysAllowed(activity) {
  if (!activity || typeof activity !== 'object') return false;
  if (typesOf(activity).some(type => ALWAYS_ALLOWED_TYPES.has(type))) return true;
  if (hasType(activity, 'Update')) {
    const actorUri = idOf(activity.actor);
    return Boolean(actorUri) && idOf(activity.object) === actorUri;
  }
  return false;
}

function isInstanceActorUri(uri) {
  try {
    const parsed = new URL(uri);
    const path = parsed.pathname.replace(/\/+$/u, '') || '/';
    if (INSTANCE_ACTOR_PATHS.has(path)) return true;
    // GoToSocial-style instance actor: /users/<the server's own host name>
    return path.toLowerCase() === `/users/${parsed.hostname.toLowerCase()}`;
  } catch {
    return false;
  }
}

function errorMessage(error) {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Split recipients into those that get the activity and those that blocked its actor. Never throws: when the
 * check cannot run, every recipient gets the activity (fail open, so no mail is lost) and a warning is logged.
 * `caller` is a broker (or anything with call()); a broker call does not merge meta back into a parent ctx.
 */
async function splitRecipients(caller, logger, { actorUri, activity, recipients }) {
  const list = Array.isArray(recipients) ? recipients.filter(Boolean) : [];
  if (!isEnabled() || list.length === 0 || !actorUri || isAlwaysAllowed(activity)) {
    return { allowed: list, blocked: [] };
  }
  try {
    const result = await caller.call(
      `${SERVICE}.filterRecipients`,
      { actorUri, recipients: list },
      { meta: { webId: 'system', dataset: undefined } }
    );
    const blocked = new Set(Array.isArray(result?.blocked) ? result.blocked : []);
    return { allowed: list.filter(uri => !blocked.has(uri)), blocked: list.filter(uri => blocked.has(uri)) };
  } catch (error) {
    if (logger) {
      logger.warn('[block-enforcement] blocked-actor check failed, delivering normally', {
        actorUri,
        error: errorMessage(error)
      });
    }
    return { allowed: list, blocked: [] };
  }
}

/**
 * Answer a Follow from an actor the owner blocked with a Reject (Mastodon does the same). Never throws.
 */
async function rejectFollows(caller, logger, { activity, ownerUris }) {
  if (!hasType(activity, 'Follow')) return;
  for (const ownerUri of ownerUris) {
    try {
      await caller.call(
        `${SERVICE}.rejectFollow`,
        { ownerUri, activity },
        { meta: { webId: 'system', dataset: undefined } }
      );
    } catch (error) {
      if (logger) {
        logger.warn('[block-enforcement] could not reject a Follow from a blocked actor', {
          ownerUri,
          followerUri: idOf(activity.actor),
          error: errorMessage(error)
        });
      }
    }
  }
}

module.exports = {
  ENV,
  SERVICE,
  INVALIDATE_EVENT,
  errorMessage,
  hasType,
  idOf,
  isAlwaysAllowed,
  isEnabled,
  isHttpUri,
  isInstanceActorUri,
  rejectFollows,
  splitRecipients,
  typesOf
};
