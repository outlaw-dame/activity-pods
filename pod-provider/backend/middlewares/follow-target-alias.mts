import { MIME_TYPES } from '@semapps/mime-types';
import { podDatasetOf } from './collection-pod-dataset.mts';

const TARGET_ACTION = 'activitypub.follow.removeFollower';
const ALIAS_PARAM = 'canonicalOf';

interface RemoveFollowerContext {
  params?: { follower?: unknown; following?: unknown; [ALIAS_PARAM]?: unknown } | null;
  meta?: Record<string, unknown> | null;
  call: (action: string, params: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<unknown>;
}
type ActionHandler = (ctx: RemoveFollowerContext) => unknown;
interface Logger {
  warn?: (...args: unknown[]) => void;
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

/** The actor id a remote server publishes for `actorUri`, when it is another https URL on the same origin. */
export function canonicalIdFrom(actorUri: string, actor: unknown): string | null {
  const id = idOf(actor);
  if (!id || id === actorUri) return null;
  let requested: URL;
  let published: URL;
  try {
    requested = new URL(actorUri);
    published = new URL(id);
  } catch {
    return null;
  }
  if (published.protocol !== 'https:' || published.origin !== requested.origin) return null;
  if (published.username || published.password || published.hash) return null;
  return published.href;
}

/**
 * Unfollowing a remote account that was followed by another of its URLs.
 *
 * A Pod's Following list gets the id the remote server puts in its Accept (SemApps adds the Accept's
 * Follow.object). An unfollow removes the object of the Pod's own Follow. When the Pod followed an account
 * by a URL that isn't its ActivityPub id, the two differ and the account stays in Following after the
 * unfollow. Mastodon 4.4 and later do this: https://host/users/name serves an actor whose id is
 * https://host/ap/users/<number>, and their Accept carries the numeric id.
 *
 * After SemApps removes the URL it was given, this reads the account from its own server (signed as the
 * follower, never from a cached copy) and, when it publishes another id on the same origin, removes that one
 * too, through the same action, so the follow.removed event and the local follow index follow along. Remote
 * accounts followed by local Pods only; a fetch error leaves SemApps' result as it is.
 *
 * On by default. Off switch: SEMAPPS_UNFOLLOW_BY_ACTOR_ID=false.
 */
export const FollowTargetAliasMiddleware = ({
  baseUrl,
  enabled = true,
  logger
}: { baseUrl?: unknown; enabled?: unknown; logger?: Logger } = {}) => ({
  name: 'FollowTargetAliasMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (!enabled || action.name !== TARGET_ACTION) return next;

    return async (ctx: RemoveFollowerContext) => {
      const result = await next(ctx);
      const params = ctx.params || {};
      const { follower, following } = params;
      if (params[ALIAS_PARAM] !== undefined) return result;
      if (typeof follower !== 'string' || typeof following !== 'string') return result;
      const followerDataset = podDatasetOf(follower, baseUrl);
      if (!followerDataset || podDatasetOf(following, baseUrl)) return result;
      if (!following.startsWith('https://')) return result;

      // Moleculer merges a child call's meta back into the caller's: put the caller's Pod and webId back.
      const meta = ctx.meta && typeof ctx.meta === 'object' ? ctx.meta : null;
      const saved = meta ? { dataset: meta.dataset, webId: meta.webId } : null;
      try {
        const actor = await ctx.call(
          'ldp.remote.get',
          { resourceUri: following, accept: MIME_TYPES.JSON, webId: follower, strategy: 'networkOnly' },
          { meta: { webId: follower, dataset: followerDataset } }
        );
        if (meta && saved) Object.assign(meta, saved);
        const canonical = canonicalIdFrom(following, actor);
        if (canonical) {
          await ctx.call(TARGET_ACTION, { follower, following: canonical, [ALIAS_PARAM]: following });
        }
      } catch (error) {
        if (meta && saved) Object.assign(meta, saved);
        logger?.warn?.('[FollowTargetAlias] could not read the unfollowed account', {
          following,
          error: error instanceof Error ? error.message : String(error)
        });
      }
      return result;
    };
  }
});
