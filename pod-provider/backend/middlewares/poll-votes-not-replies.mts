import { podDatasetOf } from './collection-pod-dataset.mts';
import { isSafeIri } from './lazy-post-collections.mts';
import { isVoteNote } from '../utils/polls.mts';

const TARGET_ACTION = 'activitypub.reply.processActivity';
const REPLY_HANDLER_KEY = 'postReply';
const AS_QUESTION = 'https://www.w3.org/ns/activitystreams#Question';

type JsonRecord = Record<string, unknown>;
interface ProcessContext {
  params?: { key?: unknown; dereferencedActivity?: unknown } | null;
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
type ActionHandler = (ctx: ProcessContext) => unknown;
interface VoteOptions {
  baseUrl?: string;
  enabled?: boolean;
}

function idOf(value: unknown): string | null {
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value.length === 1 ? idOf(value[0]) : null;
  if (value && typeof value === 'object') {
    const record = value as JsonRecord;
    if (typeof record.id === 'string') return record.id;
    if (typeof record['@id'] === 'string') return record['@id'] as string;
  }
  return null;
}

function hasText(value: unknown): boolean {
  if (typeof value === 'string') return value.trim().length > 0;
  if (Array.isArray(value)) return value.some(hasText);
  if (value && typeof value === 'object') return Object.values(value as JsonRecord).some(hasText);
  return false;
}

/** A poll vote as Mastodon and others send it: a Note naming an option, replying to the poll, with no text. */
export function isBareVote(object: unknown): object is JsonRecord {
  if (!isVoteNote(object)) return false;
  const record = object as JsonRecord;
  return !hasText(record.content) && !hasText(record.contentMap) && !hasText(record.source);
}

/**
 * Poll votes kept out of the poll's replies.
 *
 * A vote is a Note that names an option and has the poll in inReplyTo. SemApps' ReplyService takes any Note
 * with inReplyTo for a reply, so each vote on a poll held on this provider was added to the poll's replies
 * collection, which listed who voted (votes are private to the poll's author) and cost the poll's first voter
 * the writes that make that collection. Votes are counted by the polls service, not through replies.
 *
 * This skips ReplyService for a vote with no text of its own when the post it answers is a poll (a Question)
 * held on this provider; a vote that also carries text stays a reply. One ASK on the poll's own Pod, made
 * only for such votes. A failed check keeps SemApps' handling.
 *
 * On by default. Off switch: SEMAPPS_POLL_VOTES_NOT_REPLIES=false.
 */
export const PollVotesNotRepliesMiddleware = ({ baseUrl, enabled = true }: VoteOptions = {}) => ({
  name: 'PollVotesNotRepliesMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (!enabled || action.name !== TARGET_ACTION) return next;
    return async (ctx: ProcessContext) => {
      if (ctx.params?.key !== REPLY_HANDLER_KEY) return next(ctx);
      const activity = ctx.params?.dereferencedActivity as JsonRecord | undefined;
      const object = activity && typeof activity === 'object' ? activity.object : undefined;
      if (!isBareVote(object)) return next(ctx);
      const pollUri = idOf(object.inReplyTo);
      const dataset = podDatasetOf(pollUri, baseUrl);
      if (!dataset || !isSafeIri(pollUri)) return next(ctx);
      try {
        const isPoll = await ctx.call('triplestore.query', {
          query: `ASK { <${pollUri}> a <${AS_QUESTION}> }`,
          accept: 'application/json',
          dataset,
          webId: 'system'
        });
        if (isPoll === true) return activity;
      } catch {
        // Keep SemApps' handling when the poll can't be checked.
      }
      return next(ctx);
    };
  }
});
