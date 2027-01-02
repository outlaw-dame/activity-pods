/**
 * Gives a post made in a Pod the quote policy Mastodon gives its own posts when the post states none
 * (utils/quote-policy.mts): anyone may quote a public or unlisted post, only its author any other.
 *
 * Mastodon 4.5 lets its users quote a post only when the post says who may: without this, nobody on Mastodon could
 * quote a Pod's post. A reply policy the post states is completed, and kept by an edit that leaves it out
 * (utils/reply-interaction-policy.mts). Only the outbox (posts the Pod's own people make or edit) is changed; posts other servers
 * send keep what they say. Off switch: POD_DEFAULT_QUOTE_POLICY=false.
 */
import {
  isDefaultQuotePolicyEnabled,
  quotablePostOf,
  statedQuotePolicy,
  withDefaultQuotePolicyOnActivity
} from '../utils/quote-policy.mts';
import { statedCanReply, withReplyPolicyOnActivity } from '../utils/reply-interaction-policy.mts';

type JsonRecord = Record<string, unknown>;
interface QuotePolicyContext {
  params: unknown;
  call: (action: string, params: JsonRecord) => Promise<unknown>;
}
type ActionHandler = (ctx: QuotePolicyContext) => unknown;

const idOf = (value: unknown): string | null => {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const id = (value as JsonRecord).id ?? (value as JsonRecord)['@id'];
  return typeof id === 'string' ? id : null;
};

export const QuotePolicyMiddleware = ({ enabled = isDefaultQuotePolicyEnabled() }: { enabled?: boolean } = {}) => ({
  name: 'QuotePolicyMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (!enabled || action.name !== 'activitypub.outbox.post') return next;
    return async (ctx: QuotePolicyContext) => {
      if (ctx.params && typeof ctx.params === 'object' && !Array.isArray(ctx.params)) {
        const { collectionUri, ...activity } = ctx.params as JsonRecord;
        const post = quotablePostOf(activity);
        const asksQuote = post !== null && statedQuotePolicy(post.object) === null;
        if (post && (asksQuote || statedCanReply(post.object) || post.kind === 'Update')) {
          // An edit that leaves a policy out keeps the one the post has.
          let before: JsonRecord | null = null;
          const incomplete = asksQuote || !statedCanReply(post.object);
          const postUri = post.kind === 'Update' && incomplete ? idOf(post.object) : null;
          if (postUri && typeof ctx.call === 'function') {
            try {
              const stored = await ctx.call('ldp.resource.get', { resourceUri: postUri, webId: 'system', accept: 'application/ld+json' });
              if (stored && typeof stored === 'object' && !Array.isArray(stored)) before = stored as JsonRecord;
            } catch (error) {
              // Not stored: the default applies. Any other failure stops the edit, since it could open the post to
              // replies its author closed.
              if (Number((error as { code?: unknown } | null)?.code) !== 404) throw error;
            }
          }
          const quotable = asksQuote
            ? withDefaultQuotePolicyOnActivity(activity, before ? statedQuotePolicy(before) : null)
            : activity;
          const updated = withReplyPolicyOnActivity(quotable, before);
          if (updated !== activity) ctx.params = { ...(updated as JsonRecord), ...(collectionUri ? { collectionUri } : {}) };
        }
      }
      return next(ctx);
    };
  }
});

export default QuotePolicyMiddleware;
