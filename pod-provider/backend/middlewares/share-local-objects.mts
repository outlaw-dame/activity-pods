/**
 * Keeps a `shares` collection only on the Pod's own posts.
 *
 * SemApps' shareObject side effect adds every public Announce it receives to the announced object's
 * `shares` collection, making the collection first. Two kinds of Announce broke that:
 *
 * - A group (Lemmy, PieFed, Mbin, a FEP-1b12 community) announces the activities posted in it: the
 *   Announce's object is a whole Create, Like, Update or Delete, embedded, not a post's address. The
 *   collection was looked up under an undefined address and the side effect failed on every such
 *   Announce ("Url must be a string").
 * - A boost of a post on another server: its shares live on that server, which counts them, and the
 *   Pod pulls them from there. Making a collection for it here only writes to a copy.
 *
 * So addShare and removeShare run only for an object given by its address on this provider; anything
 * else is skipped. The Announce itself is still received and stored as before.
 *
 * Off switch: POD_SHARES_LOCAL_ONLY=false.
 */

type JsonRecord = Record<string, unknown>;
interface ShareContext {
  params: unknown;
}
type ActionHandler = (ctx: ShareContext) => unknown;

const SHARE_ACTIONS = new Set(['activitypub.share.addShare', 'activitypub.share.removeShare']);

export function isSharesLocalOnlyEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.POD_SHARES_LOCAL_ONLY !== 'false';
}

/** True when objectUri is an address (not an embedded object) on the provider at baseUrl. */
export function isLocalShareTarget(objectUri: unknown, baseUrl: string | undefined): boolean {
  if (typeof objectUri !== 'string' || !baseUrl) return false;
  let object: URL;
  let base: URL;
  try {
    object = new URL(objectUri);
    base = new URL(baseUrl);
  } catch {
    return false;
  }
  return object.origin === base.origin;
}

export const ShareLocalObjectsMiddleware = ({
  baseUrl,
  enabled = isSharesLocalOnlyEnabled()
}: {
  baseUrl?: string;
  enabled?: boolean;
} = {}) => ({
  name: 'ShareLocalObjectsMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (!enabled || !SHARE_ACTIONS.has(action.name)) return next;
    return (ctx: ShareContext) => {
      const params = ctx.params && typeof ctx.params === 'object' ? (ctx.params as JsonRecord) : {};
      if (!isLocalShareTarget(params.objectUri, baseUrl)) return null;
      return next(ctx);
    };
  }
});
