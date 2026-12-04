'use strict';

/**
 * The permissions that let an app block and mute for the Pod owner, with the same effect as Settings.
 *
 *  - write:blocks: a block an app adds is a real block on every protocol (an ActivityPub Block, an ATProto block or
 *    listblock record, follows cut, enforced inbound), and the app may remove any block, with its Undo and record
 *    delete. Without it, write:moderation keeps recording an app's block in Settings only.
 *  - write:mutes: the app may add and remove any mute. A mute is private and the Settings mute itself on both
 *    protocols, whoever adds it.
 *
 * The owner grants them in one of two ways:
 *  - an app consent (Settings > App permissions) for that app, which lists the scope;
 *  - the SAI authorisation screen, for an app that asks for the special right in its access needs
 *    (apods:WriteBlocks, apods:WriteMutes): the authorisation keeps only the rights the app asked for and the owner
 *    accepted.
 * A scope in an access token is only what the app asked for, so it never grants these on its own.
 */
const WRITE_BLOCKS = 'write:blocks';
const WRITE_MUTES = 'write:mutes';

const OWNER_GRANTED_SCOPES = Object.freeze(new Set([WRITE_BLOCKS, WRITE_MUTES]));

// Application requests use compact CURIEs; persisted JSON-LD reads may return the expanded IRI. Exact forms only.
const NS = 'http://activitypods.org/ns/core#';
const SCOPE_BY_SPECIAL_RIGHT = Object.freeze({
  'apods:WriteBlocks': WRITE_BLOCKS,
  [`${NS}WriteBlocks`]: WRITE_BLOCKS,
  'apods:WriteMutes': WRITE_MUTES,
  [`${NS}WriteMutes`]: WRITE_MUTES
});

function isOwnerGrantedScope(scope) {
  return OWNER_GRANTED_SCOPES.has(scope);
}

/** The block and mute scopes that a list of SAI special rights grants. */
function scopesFromSpecialRights(rights) {
  if (!Array.isArray(rights)) return [];
  const scopes = new Set();
  for (const right of rights) {
    if (typeof right === 'string' && Object.prototype.hasOwnProperty.call(SCOPE_BY_SPECIAL_RIGHT, right)) {
      scopes.add(SCOPE_BY_SPECIAL_RIGHT[right]);
    }
  }
  return [...scopes];
}

module.exports = Object.freeze({
  WRITE_BLOCKS,
  WRITE_MUTES,
  OWNER_GRANTED_SCOPES,
  isOwnerGrantedScope,
  scopesFromSpecialRights
});
