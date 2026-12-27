/**
 * Gives a post made in a Pod the quote policy Mastodon gives its own posts when the post states none
 * (utils/quote-policy.mts): anyone may quote a public or unlisted post, only its author any other.
 *
 * Mastodon 4.5 lets its users quote a post only when the post says who may: without this, nobody on Mastodon could
 * quote a Pod's post. Only the outbox (posts the Pod's own people make or edit) is changed; posts other servers
 * send keep what they say. Off switch: POD_DEFAULT_QUOTE_POLICY=false.
 */
import {
  isDefaultQuotePolicyEnabled,
  quotablePostOf,
  statedQuotePolicy,
  withDefaultQuotePolicyOnActivity
} from '../utils/quote-policy.mts';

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
        if (post && statedQuotePolicy(post.object) === null) {
          // An edit that leaves the policy out keeps the one the post has.
          let kept: unknown = null;
          const postUri = post.kind === 'Update' ? idOf(post.object) : null;
          if (postUri && typeof ctx.call === 'function') {
            try {
              const stored = await ctx.call('ldp.resource.get', { resourceUri: postUri, webId: 'system', accept: 'application/ld+json' });
              if (stored && typeof stored === 'object' && !Array.isArray(stored)) kept = statedQuotePolicy(stored as JsonRecord);
            } catch {
              // Not stored (or unreadable): the default applies.
            }
          }
          const updated = withDefaultQuotePolicyOnActivity(activity, kept);
          if (updated !== activity) ctx.params = { ...(updated as JsonRecord), ...(collectionUri ? { collectionUri } : {}) };
        }
      }
      return next(ctx);
    };
  }
});

export default QuotePolicyMiddleware;
