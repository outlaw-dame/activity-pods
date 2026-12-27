/**
 * Which special right an app needs to send each kind of activity through the owner's outbox.
 *
 * Before, apods:PostOutbox alone let an app send any activity as the owner: posts, but also follows, likes, boosts,
 * blocks and reports, and the Undo of any of them. Bluesky's OAuth permissions keep these apart (a post, a follow,
 * a like, a block are each their own repo: collection), and so does the app permission set this Pod follows:
 *
 *  - Create, Update, Delete of the app's own kinds of objects ("Post, reply and quote as you"): apods:PostOutbox, with
 *    the type checks the outbox already makes.
 *  - Follow, and Accept or Reject of a follow request ("Follow and unfollow people"): apods:Follow.
 *  - Like, Dislike, Announce, EmojiReact ("Like and boost"): apods:Interact.
 *  - Block ("Block and mute"): apods:WriteBlocks, the same right as a block through Settings.
 *  - Flag, a report ("Report accounts and posts"): apods:WriteModeration.
 *  - Move: never; moving the account is the owner's.
 *  - An Undo needs the right of what it undoes.
 *  - Any other activity (Add, Remove, Offer, Join, Leave, …): apods:PostOutbox, as before.
 *
 * Types are compared as full IRIs, after JSON-LD expansion, so writing `as:Follow` or the full IRI instead of
 * `Follow` changes nothing.
 */

const AS = 'https://www.w3.org/ns/activitystreams#';
const NS = 'http://activitypods.org/ns/core#';
/** Pleroma's and Misskey's emoji reaction, in the LitePub context. */
const LITEPUB_EMOJI_REACT = 'http://litepub.social/ns#EmojiReact';

export const POST_OUTBOX = 'apods:PostOutbox';
export const FOLLOW = 'apods:Follow';
export const INTERACT = 'apods:Interact';
export const WRITE_BLOCKS = 'apods:WriteBlocks';
export const WRITE_MODERATION = 'apods:WriteModeration';

/**
 * Apps approved before apods:Follow and apods:Interact existed held only apods:PostOutbox for these, which covered
 * them until the apps in use asked for the new rights (Memory does since its access needs of Dec 27). Posting
 * permission no longer covers follows, likes and boosts. An app approved before then gets a 403 naming the right it
 * lacks (missingRight), and its owner is asked again when the app next opens the Pod's approval page, since its access
 * needs changed. Kept as an escape hatch: true restores the old coverage.
 */
export const POST_OUTBOX_COVERS_FOLLOWS_AND_INTERACTIONS = false;

export type OutboxUse = 'post' | 'follow' | 'interact' | 'block' | 'report' | 'move' | 'undo' | 'answer' | 'other';

const USE_BY_TYPE: Readonly<Record<string, OutboxUse>> = Object.freeze({
  [AS + 'Create']: 'post',
  [AS + 'Update']: 'post',
  [AS + 'Delete']: 'post',
  [AS + 'Follow']: 'follow',
  [AS + 'Like']: 'interact',
  [AS + 'Dislike']: 'interact',
  [AS + 'Announce']: 'interact',
  [LITEPUB_EMOJI_REACT]: 'interact',
  // Written bare, with no LitePub context, it reads as an ActivityStreams name.
  [AS + 'EmojiReact']: 'interact',
  [AS + 'Block']: 'block',
  [AS + 'Flag']: 'report',
  [AS + 'Move']: 'move',
  [AS + 'Undo']: 'undo',
  [AS + 'Accept']: 'answer',
  [AS + 'Reject']: 'answer',
  [AS + 'TentativeAccept']: 'answer',
  [AS + 'TentativeReject']: 'answer'
});

/** What each expanded type of an activity does; an activity with none of them is 'other'. */
export function outboxUses(expandedTypes: readonly unknown[]): Set<OutboxUse> {
  const uses = new Set<OutboxUse>();
  for (const type of expandedTypes) {
    if (typeof type !== 'string') continue;
    uses.add(Object.prototype.hasOwnProperty.call(USE_BY_TYPE, type) ? USE_BY_TYPE[type]! : 'other');
  }
  if (uses.size === 0) uses.add('other');
  return uses;
}

/** A use that a special right decides: what an Undo or an Accept resolves to, never 'undo' or 'answer' itself. */
export type RightUse = Exclude<OutboxUse, 'undo' | 'answer'>;

/**
 * The use an Undo counts as, from the types of the activity it undoes: the same right. An Undo of an Undo, an
 * answer or a Move is refused ('move'), since nothing an app does needs one.
 */
export function undoUses(undoneTypes: readonly unknown[]): Set<RightUse> {
  const uses = new Set<RightUse>();
  for (const use of outboxUses(undoneTypes)) {
    uses.add(use === 'undo' || use === 'answer' || use === 'move' ? 'move' : use);
  }
  return uses;
}

/** An Accept or Reject of a follow request is a follow; of anything else (a contact offer, an invitation) it is 'other'. */
export function answerUses(answeredTypes: readonly unknown[]): Set<RightUse> {
  return new Set<RightUse>([answeredTypes.includes(AS + 'Follow') ? 'follow' : 'other']);
}

const compact = (right: unknown) =>
  typeof right === 'string' && right.startsWith(NS) ? 'apods:' + right.slice(NS.length) : right;

/**
 * apods:Follow and apods:Interact only let the app send those activities: like the block and mute rights, they open
 * none of the owner's data (files, collections, activities) on their own.
 */
export function isOutboxCapabilityRight(right: unknown): boolean {
  const name = compact(right);
  return name === FOLLOW || name === INTERACT;
}

/** The rights, any one of which lets an app make this use of the outbox. None: never. */
export function rightsForUse(use: RightUse): readonly string[] {
  switch (use) {
    case 'post':
    case 'other':
      return [POST_OUTBOX];
    case 'follow':
      return POST_OUTBOX_COVERS_FOLLOWS_AND_INTERACTIONS ? [FOLLOW, POST_OUTBOX] : [FOLLOW];
    case 'interact':
      return POST_OUTBOX_COVERS_FOLLOWS_AND_INTERACTIONS ? [INTERACT, POST_OUTBOX] : [INTERACT];
    case 'block':
      return [WRITE_BLOCKS];
    case 'report':
      return [WRITE_MODERATION];
    case 'move':
      return [];
  }
}

/** The right an app should ask for to make this use, for a refusal to name; undefined when no right allows it. */
export function rightToAskFor(use: RightUse): string | undefined {
  switch (use) {
    case 'follow':
      return FOLLOW;
    case 'interact':
      return INTERACT;
    default:
      return rightsForUse(use)[0];
  }
}

/** The first use the app's special rights do not cover, or undefined when they cover every one. */
export function missingUse(uses: Iterable<RightUse>, specialRights: readonly unknown[]): RightUse | undefined {
  const held = new Set(specialRights.map(compact));
  for (const use of uses) {
    if (!rightsForUse(use).some(right => held.has(right))) return use;
  }
  return undefined;
}

/** What the refusal says the app lacks, in the owner's words on the consent screen. */
export const USE_DESCRIPTION: Readonly<Record<RightUse, string>> = Object.freeze({
  post: 'post as the owner (apods:PostOutbox)',
  other: 'post to the outbox (apods:PostOutbox)',
  follow: 'follow and unfollow people (apods:Follow)',
  interact: 'like and boost (apods:Interact)',
  block: 'block (apods:WriteBlocks)',
  report: 'report accounts and posts (apods:WriteModeration)',
  move: 'do this; only the owner can'
});
