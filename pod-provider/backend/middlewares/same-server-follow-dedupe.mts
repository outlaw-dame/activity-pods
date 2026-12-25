import { podDatasetOf } from './collection-pod-dataset.mts';

const ADD_ACTION = 'activitypub.follow.addFollower';
const REMOVE_ACTION = 'activitypub.follow.removeFollower';

interface FollowerContext {
  params?: { follower?: unknown; following?: unknown; [key: string]: unknown } | null;
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
type ActionHandler = (ctx: FollowerContext) => unknown;
interface DedupeOptions {
  baseUrl?: string;
  enabled?: boolean;
}

function idOf(value: unknown): string | null {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    if (typeof record.id === 'string') return record.id;
    if (typeof record['@id'] === 'string') return record['@id'] as string;
  }
  return null;
}

/**
 * Whether one side of a follow is already as the action would leave it: the item in (adding) or out of
 * (removing) the actor's collection. An actor with no such collection gets no write from SemApps, so that
 * side counts as done.
 */
async function sideDone(
  ctx: FollowerContext,
  actorUri: string,
  key: 'followers' | 'following',
  itemUri: string,
  adding: boolean
) {
  const actor = (await ctx.call('activitypub.actor.get', { actorUri })) as Record<string, unknown> | null;
  const collectionUri = idOf(actor?.[key]);
  if (!collectionUri) return true;
  const included = await ctx.call('activitypub.collection.includes', { collectionUri, itemUri });
  return adding ? included === true : included === false;
}

/**
 * Follows and unfollows between two Pods on this provider, written once.
 *
 * SemApps updates both sides of a follow (the followed Pod's Followers and the follower's Following) each time
 * addFollower or removeFollower runs. Between two Pods on one provider each runs twice for one follow or
 * unfollow, because the same activity is handled both as sent and as received (a Follow's Accept, an Undo of a
 * Follow), and the second run repeats every write, plus the follow.added/removed event and the local follow
 * index write it sets off.
 *
 * When both actors are on this provider, this reads both collections first and skips the action when both
 * sides already match, so the second run writes nothing. Reads only; a failed read lets SemApps run as before.
 * A follow with a remote actor is left alone.
 *
 * On by default. Off switch: SEMAPPS_SAME_SERVER_FOLLOW_DEDUPE=false.
 */
export const SameServerFollowDedupeMiddleware = ({ baseUrl, enabled = true }: DedupeOptions = {}) => ({
  name: 'SameServerFollowDedupeMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (!enabled || (action.name !== ADD_ACTION && action.name !== REMOVE_ACTION)) return next;
    const adding = action.name === ADD_ACTION;
    return async (ctx: FollowerContext) => {
      const follower = ctx.params?.follower;
      const following = ctx.params?.following;
      if (
        typeof follower !== 'string' ||
        typeof following !== 'string' ||
        !podDatasetOf(follower, baseUrl) ||
        !podDatasetOf(following, baseUrl)
      ) {
        return next(ctx);
      }
      try {
        const followedSide = await sideDone(ctx, following, 'followers', follower, adding);
        if (followedSide && (await sideDone(ctx, follower, 'following', following, adding))) return null;
      } catch {
        // A failed check leaves SemApps to do the writes, as before.
      }
      return next(ctx);
    };
  }
});
