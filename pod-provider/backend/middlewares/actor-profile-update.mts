const AS_CONTEXT = 'https://www.w3.org/ns/activitystreams';
const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const TARGET_ACTIONS = new Set(['ldp.resource.put', 'ldp.resource.patch']);

type JsonRecord = Record<string, unknown>;
interface ProfileWriteContext {
  params?: JsonRecord | null;
  meta?: JsonRecord | null;
  call: (action: string, params: JsonRecord, opts?: JsonRecord) => Promise<unknown>;
}
type ActionHandler = (ctx: ProfileWriteContext) => unknown;
interface ActorProfileUpdateOptions {
  baseUrl?: string;
  enabled?: boolean;
  logger?: { warn: (message: string, details?: JsonRecord) => void };
}

const idOf = (value: unknown): string | null => {
  if (typeof value === 'string' && value) return value;
  if (value && typeof value === 'object') {
    const record = value as JsonRecord;
    const id = record.id ?? record['@id'];
    if (typeof id === 'string' && id) return id;
  }
  return null;
};

const resourceUriOf = (actionName: string, params: JsonRecord | null | undefined): string | null => {
  if (!params) return null;
  if (actionName === 'ldp.resource.put') return idOf(params.resource);
  return typeof params.resourceUri === 'string' ? params.resourceUri : null;
};

/**
 * Announces a Pod owner's profile edit to other servers and to the ATProto bridge.
 *
 * When a person saves their own profile (a PUT or PATCH of their actor document), SemApps'
 * ObjectsWatcherMiddleware posts an Update whose only recipients are blind (bto). The delivery planner
 * finds no targets in that, and the activity is not public, so followers' servers never hear of the
 * change and the ATProto bridge, which reads public activities, never updates the Bluesky profile.
 *
 * This middleware takes over for that one case: it lets the write run without the watcher's Update and
 * then posts Update(actor) to Public with the followers in cc, as Mastodon sends a profile change.
 * The object stays the actor's URI here, so SemApps does not rewrite the actor; the outbox emitter embeds
 * the public actor when it hands the activity on. Writes by the system or to anything else are left to
 * the watcher. Register it after ObjectsWatcherMiddleware, so that it wraps the watcher.
 * Off switch: SEMAPPS_ACTOR_PROFILE_UPDATE=false.
 */
export function ActorProfileUpdateMiddleware({ baseUrl, enabled = true, logger = console }: ActorProfileUpdateOptions = {}) {
  const origin = (() => {
    try {
      return baseUrl ? new URL(baseUrl).origin : null;
    } catch {
      return null;
    }
  })();

  const isLocalActorUri = (uri: string) => {
    try {
      const url = new URL(uri);
      return url.origin === origin && !url.search && !url.hash && /^\/[^/]+$/.test(url.pathname);
    } catch {
      return false;
    }
  };

  const announce = async (ctx: ProfileWriteContext, actorUri: string) => {
    const actor = (await ctx.call('activitypub.actor.get', { actorUri, webId: 'system' })) as JsonRecord | null;
    const outbox = idOf(actor?.outbox);
    if (!outbox) return;
    const followers = idOf(actor?.followers);
    await ctx.call(
      'activitypub.outbox.post',
      {
        collectionUri: outbox,
        '@context': AS_CONTEXT,
        type: 'Update',
        actor: actorUri,
        object: actorUri,
        to: [AS_PUBLIC],
        ...(followers ? { cc: [followers] } : {})
      },
      { meta: { webId: actorUri, doNotProcessObject: true, skipObjectsWatcher: true } }
    );
  };

  return {
    name: 'ActorProfileUpdateMiddleware',
    localAction(next: ActionHandler, action: { name?: string }) {
      if (!enabled || !origin || !TARGET_ACTIONS.has(action?.name ?? '')) return next;
      return async (ctx: ProfileWriteContext) => {
        const resourceUri = resourceUriOf(action.name as string, ctx.params);
        const editor = ctx.params?.webId ?? ctx.meta?.webId;
        if (
          !resourceUri ||
          editor !== resourceUri ||
          ctx.meta?.skipObjectsWatcher === true ||
          !isLocalActorUri(resourceUri)
        ) {
          return next(ctx);
        }

        if (!ctx.meta) ctx.meta = {};
        const meta = ctx.meta;
        meta.skipObjectsWatcher = true;
        let result: unknown;
        try {
          result = await next(ctx);
        } finally {
          delete meta.skipObjectsWatcher;
        }

        // Saving the profile should not wait on federation.
        announce(ctx, resourceUri).catch((error: Error) => {
          logger.warn('[actor-profile-update] could not announce the profile change', {
            actorUri: resourceUri,
            error: error?.message
          });
        });
        return result;
      };
    }
  };
}
