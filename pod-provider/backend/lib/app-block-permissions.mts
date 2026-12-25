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
export const WRITE_BLOCKS = 'write:blocks';
export const WRITE_MUTES = 'write:mutes';

export const OWNER_GRANTED_SCOPES: ReadonlySet<string> = Object.freeze(new Set([WRITE_BLOCKS, WRITE_MUTES]));

/**
 * The moderation scopes (read:moderation: the owner's filters, mutes, blocks, preferences and trust sources;
 * write:moderation: changing them, which includes reading them) can also come from the SAI authorisation screen,
 * for an app that asks for apods:ReadModeration or apods:WriteModeration in its access needs. This is how an
 * ActivityPods app gets them without the owner typing its address in Settings > App permissions. A scope in an
 * access token still counts for these as before.
 */
export const READ_MODERATION = 'read:moderation';
export const WRITE_MODERATION = 'write:moderation';

// Application requests use compact CURIEs; persisted JSON-LD reads may return the expanded IRI. Exact forms only.
const NS = 'http://activitypods.org/ns/core#';
const SCOPE_BY_SPECIAL_RIGHT: Readonly<Record<string, string>> = Object.freeze({
  'apods:WriteBlocks': WRITE_BLOCKS,
  [`${NS}WriteBlocks`]: WRITE_BLOCKS,
  'apods:WriteMutes': WRITE_MUTES,
  [`${NS}WriteMutes`]: WRITE_MUTES,
  'apods:ReadModeration': READ_MODERATION,
  [`${NS}ReadModeration`]: READ_MODERATION,
  'apods:WriteModeration': WRITE_MODERATION,
  [`${NS}WriteModeration`]: WRITE_MODERATION
});

const SPECIAL_RIGHT_SCOPES: ReadonlySet<string> = Object.freeze(new Set(Object.values(SCOPE_BY_SPECIAL_RIGHT)));

/** Can a special right the owner granted on the SAI screen carry this scope? */
export function isSpecialRightScope(scope: unknown): boolean {
  return SPECIAL_RIGHT_SCOPES.has(scope as string);
}

export function isOwnerGrantedScope(scope: unknown): boolean {
  return OWNER_GRANTED_SCOPES.has(scope as string);
}

/** The block, mute and moderation scopes that a list of SAI special rights grants. */
export function scopesFromSpecialRights(rights: unknown): string[] {
  if (!Array.isArray(rights)) return [];
  const scopes = new Set<string>();
  for (const right of rights) {
    if (typeof right === 'string' && Object.prototype.hasOwnProperty.call(SCOPE_BY_SPECIAL_RIGHT, right)) {
      scopes.add(SCOPE_BY_SPECIAL_RIGHT[right]!);
    }
  }
  return [...scopes];
}
