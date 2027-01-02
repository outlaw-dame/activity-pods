/**
 * Who may reply to a post, as the post itself says it: GoToSocial's `interactionPolicy.canReply`
 * (docs.gotosocial.org, federation, interaction controls). The older `canReply` at the top of a post (FEP-5624) is
 * read by utils/reply-policies.mts and wins where a post has both.
 *
 *   automaticApproval   the actors and collections whose replies are let in at once
 *   manualApproval      those whose replies the author decides on
 *
 * A missing, null or empty `canReply` means anyone: so "nobody" is written with the author in the list, never as an
 * empty one. Whatever the policy says, its author and the people the post mentions may reply, as on GoToSocial:
 * someone who is talked about can always answer.
 */
import { authorsOf, iriOf, isPublicAddress, valueOf, valuesOf, GTS } from '../lib/quote-authorization.mts';
import { listOf } from '../lib/actor-binding.mts';
import { CAN_REPLY_IRI, extractCanReplyState, extractMentionedActors } from './reply-policies.mts';
import { quotablePostOf } from './quote-policy.mts';

type JsonRecord = Record<string, unknown>;

export interface ReplyInteractionPolicy {
  automatic: string[];
  manual: string[];
}
/** How one actor stands to a policy. `collections` are those left to look in before saying no. */
export type ReplyStanding =
  | { kind: 'allowed'; reason: 'no_policy' | 'author' | 'public_replies' | 'mentioned_actor' | 'direct_actor_allowed' }
  | { kind: 'ask'; collections: string[]; manual: string[] };

const POLICY_KEYS = ['interactionPolicy', 'gts:interactionPolicy', `${GTS}interactionPolicy`];
// toot:canReply inside a policy: how a Pod stored it before `canReply` was GoToSocial's term.
const CAN_REPLY_KEYS = ['canReply', 'gts:canReply', `${GTS}canReply`, 'toot:canReply', CAN_REPLY_IRI];
const approvals = (policy: unknown, key: string): string[] => [
  ...new Set(
    valuesOf(policy, [key, `gts:${key}`, `${GTS}${key}`])
      .map(iriOf)
      .filter((iri): iri is string => Boolean(iri))
  )
];

const isObject = (value: unknown): value is JsonRecord =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value);

/** What the post states as its `interactionPolicy.canReply`, as it stands in the post; undefined when nothing. */
export function statedCanReply(post: unknown): JsonRecord | undefined {
  const policy = listOf(valueOf(post, POLICY_KEYS))[0];
  const canReply = listOf(valueOf(policy, CAN_REPLY_KEYS))[0];
  return isObject(canReply) ? canReply : undefined;
}

/** The post's reply policy when it limits who may reply; null when anyone may, or the post says it the older way. */
export function replyInteractionPolicyOf(post: unknown): ReplyInteractionPolicy | null {
  if (extractCanReplyState(post).isSet) return null;
  const canReply = statedCanReply(post);
  if (!canReply) return null;
  const automatic = approvals(canReply, 'automaticApproval');
  const manual = approvals(canReply, 'manualApproval');
  if (automatic.length === 0 && manual.length === 0) return null;
  return automatic.some(isPublicAddress) ? null : { automatic, manual };
}

/** Where an actor stands before any collection is read. */
export function replyStandingOf(post: unknown, policy: ReplyInteractionPolicy | null, actorUri: string): ReplyStanding {
  if (!policy) return { kind: 'allowed', reason: 'no_policy' };
  const authors = authorsOf(post);
  if (authors.includes(actorUri)) return { kind: 'allowed', reason: 'author' };
  if (extractMentionedActors(post).includes(actorUri)) return { kind: 'allowed', reason: 'mentioned_actor' };
  if (policy.automatic.includes(actorUri)) return { kind: 'allowed', reason: 'direct_actor_allowed' };
  return {
    kind: 'ask',
    collections: policy.automatic.filter(uri => !authors.includes(uri)),
    manual: policy.manual
  };
}

/** The reply policy of a post made here, with its author and the people it mentions in it, as GoToSocial sends its own. */
export function completedCanReply(post: JsonRecord, activity: JsonRecord): JsonRecord | null {
  const stated = statedCanReply(post);
  if (!stated) return null;
  const automatic = approvals(stated, 'automaticApproval');
  const manual = approvals(stated, 'manualApproval');
  if (automatic.some(isPublicAddress)) return null;
  const author = authorsOf(post)[0] ?? iriOf(activity.actor);
  const complete = [...new Set([...(author ? [author] : []), ...automatic, ...extractMentionedActors(post)])];
  return {
    automaticApproval: complete,
    ...(manual.length > 0 ? { manualApproval: manual } : {})
  };
}

const REPLY_TERM_CONTEXT = Object.freeze({ canReply: Object.freeze({ '@id': `${GTS}canReply`, '@type': '@id' }) });

/** A context the client gave, with the term a reply policy needs; without one, the provider's own defines it. */
function withReplyTerm(holder: JsonRecord): JsonRecord {
  const context = holder['@context'];
  if (context === undefined || context === null) return holder;
  const list = Array.isArray(context) ? context : [context];
  return list.includes(REPLY_TERM_CONTEXT) ? holder : { ...holder, '@context': [...list, REPLY_TERM_CONTEXT] };
}

/**
 * A Create or Update of a post (or a bare post) with its reply policy completed. An edit that leaves the policy out
 * keeps the one the stored post has: editing the words must not open a post to everyone's replies. The same activity
 * when nothing changes.
 */
export function withReplyPolicyOnActivity(activity: unknown, stored: unknown = null): unknown {
  const found = quotablePostOf(activity);
  if (!found || extractCanReplyState(found.object).isSet) return activity;
  const record = activity as JsonRecord;
  const kept = found.kind === 'Update' && !statedCanReply(found.object) ? statedCanReply(stored) : undefined;
  const source = kept ? { ...found.object, interactionPolicy: { canReply: kept } } : found.object;
  const canReply = completedCanReply(source, record);
  if (!canReply) return activity;
  const policyKey = POLICY_KEYS.find(key => key in found.object);
  const { ...policy } = policyKey ? (listOf(found.object[policyKey])[0] as JsonRecord) : {};
  for (const key of CAN_REPLY_KEYS) delete policy[key];
  const post = { ...found.object };
  for (const key of POLICY_KEYS) delete post[key];
  const object = withReplyTerm({ ...post, interactionPolicy: { ...policy, canReply } });
  return found.bare ? object : { ...withReplyTerm(record), object };
}
