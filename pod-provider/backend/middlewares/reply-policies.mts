import { isReplyActivity, normalizeReplyPolicyActivity } from '../utils/reply-policies.mts';

type JsonRecord = Record<string, unknown>;

/** What reply-policies.precheckInboundReply answers. */
interface ReplyVerdict {
  accepted?: boolean;
  authorityLocal?: boolean;
  authorityUri?: string;
  parentObjectUri?: string;
  replyActorUri?: string;
  requiresApproval?: boolean;
}

/** The parts of a Moleculer Context the middleware reads. */
interface ReplyPoliciesContext {
  params: unknown;
  meta?: { webId?: unknown };
  call: (action: string, params: JsonRecord) => Promise<unknown>;
}
type ActionHandler = (ctx: ReplyPoliciesContext) => unknown;

export const ReplyPoliciesMiddleware = () => ({
  name: 'ReplyPoliciesMiddleware',
  localAction: (next: ActionHandler, action: { name: string }) => {
    if (action.name !== 'activitypub.outbox.post' && action.name !== 'activitypub.inbox.post') {
      return next;
    }

    return async (ctx: ReplyPoliciesContext) => {
      if (!ctx.params || typeof ctx.params !== 'object') {
        return next(ctx);
      }

      const { collectionUri, ...activity } = ctx.params as JsonRecord;
      const normalized = normalizeReplyPolicyActivity(activity);
      if (normalized !== activity) {
        ctx.params = collectionUri ? { collectionUri, ...normalized } : normalized;
      }

      const canCallServices = typeof ctx.call === 'function';
      let replyVerdict: ReplyVerdict | null = null;

      if (canCallServices && action.name === 'activitypub.inbox.post' && isReplyActivity(normalized)) {
        replyVerdict = (await ctx.call('reply-policies.precheckInboundReply', {
          activity: normalized,
          replyActorUri: typeof ctx.meta?.webId === 'string' ? ctx.meta.webId : undefined
        })) as ReplyVerdict;

        if (!replyVerdict.accepted) {
          if (replyVerdict.authorityLocal && replyVerdict.authorityUri) {
            await ctx.call('reply-policies.rejectReply', {
              activity: normalized,
              authorityUri: replyVerdict.authorityUri,
              parentObjectUri: replyVerdict.parentObjectUri,
              replyActorUri: replyVerdict.replyActorUri
            });
          }
          return null;
        }
      }

      const result = await next(ctx);

      if (
        canCallServices &&
        action.name === 'activitypub.inbox.post' &&
        replyVerdict &&
        replyVerdict.requiresApproval
      ) {
        await ctx.call('reply-policies.approveReply', {
          activity: normalized,
          authorityUri: replyVerdict.authorityUri,
          parentObjectUri: replyVerdict.parentObjectUri,
          replyActorUri: replyVerdict.replyActorUri
        });
      }

      return result;
    };
  }
});
