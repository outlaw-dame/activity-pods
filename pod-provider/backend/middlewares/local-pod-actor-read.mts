import { podDatasetOf } from './collection-pod-dataset.mts';

const TARGET_ACTION = 'activitypub.actor.get';
// Only reads made for a follow or unfollow. Elsewhere (signature checks above all) callers want the public
// document that HTTP serves, so those keep SemApps' path.
const FOLLOW_SERVICE = 'activitypub.follow';
const JSON_LD = 'application/ld+json';

interface ActorGetContext {
  params?: { actorUri?: unknown; webId?: unknown; [key: string]: unknown } | null;
  meta?: { dataset?: unknown; [key: string]: unknown } | null;
  caller?: unknown;
  call: (action: string, params: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<unknown>;
}
type ActionHandler = (ctx: ActorGetContext) => unknown;
interface LocalPodActorReadOptions {
  baseUrl?: string;
  enabled?: boolean;
}

/**
 * Reads the actor of another Pod on this provider from the store instead of over HTTP.
 *
 * SemApps' activitypub.actor.get reads an actor locally only when it is in the caller's own Pod
 * (ctx.meta.dataset). Any other actor counts as remote, so an actor in a different Pod on this same
 * provider is fetched with a signed HTTP request back to this server. A follow between two Pods here does
 * that several times while the receiving Pod's inbox job runs, and when the server is busy that request to
 * itself can wait about 30 seconds.
 *
 * For reads made by the follow service, this reads such an actor from its own Pod, with the same read
 * permissions (the caller's webId), and falls back to SemApps' path when that read fails or finds nothing.
 * Other callers, signature checks among them, keep the public document SemApps fetches. The Pod is set for the read only and put back
 * before returning, because Moleculer merges a child call's meta back into its caller.
 *
 * On by default. Off switch: SEMAPPS_LOCAL_POD_ACTOR_READ=false.
 */
export const LocalPodActorReadMiddleware = ({ baseUrl, enabled = true }: LocalPodActorReadOptions = {}) => ({
  name: 'LocalPodActorReadMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (!enabled || action.name !== TARGET_ACTION) return next;
    return async (ctx: ActorGetContext) => {
      const actorUri = ctx.params?.actorUri;
      const dataset = podDatasetOf(actorUri, baseUrl);
      const meta = ctx.meta;
      // Same Pod (SemApps already reads it locally), not on this provider, or no meta to restore.
      if (ctx.caller !== FOLLOW_SERVICE || !dataset || !meta || meta.dataset === dataset) return next(ctx);
      const hadDataset = Object.prototype.hasOwnProperty.call(meta, 'dataset');
      const callerDataset = meta.dataset;
      try {
        const params: Record<string, unknown> = { resourceUri: actorUri, accept: JSON_LD };
        if (typeof ctx.params?.webId === 'string') params.webId = ctx.params.webId;
        const actor = await ctx.call('ldp.resource.get', params, { meta: { dataset } });
        if (actor && typeof actor === 'object') return actor;
      } catch {
        // Not readable from the store: SemApps' own path below decides.
      } finally {
        if (hadDataset) meta.dataset = callerDataset;
        else delete meta.dataset;
      }
      return next(ctx);
    };
  }
});
