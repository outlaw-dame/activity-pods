/**
 * UndoOwnershipMiddleware
 *
 * Ignores an activity received in a Pod inbox when what it changes does not belong to its sender: an Undo of
 * someone else's activity, an Accept or Reject of a Follow the recipient did not send to the sender (and an
 * Undo of one), or a Create, Update or Delete of an object on another server. So no actor can remove or add
 * someone else's follower or following, take back someone else's share, or rewrite or delete someone else's
 * objects in a Pod (see lib/undo-ownership.mts for the rules).
 *
 * It wraps the inbox side of every ActivitiesHandlerMixin handler: activitypub.side-effects runs a handler
 * by calling `<service>.processActivity` with { key, boxType, dereferencedActivity, actorUri }, after the
 * handler's matcher has resolved the objects it needs, with the recipient's webId and dataset in meta. That
 * covers SemApps' activitypub.follow (acceptFollow, undoFollow, undoAcceptFollow), activitypub.share
 * (unshareObject), activitypub.reply (postReply, deleteNote) and the synchronizer (create, update, delete),
 * and this Pod's handlers (activitypub.blocked, activitypub.muted, contacts...), on every path that runs
 * inbox side effects (inbox.post, apdm.inbound-batch.deliver, local delivery). A refused activity is logged
 * and that handler is not run; the storage of the activity in the inbox is unchanged. Outgoing activities
 * (boxType 'outbox') are never affected.
 *
 * It lives in our code and does not depend on a postinstall patch of SemApps having run.
 * On by default. Off switch: POD_UNDO_OWNERSHIP_CHECK=false (read on every call).
 */
import { isEnabled, idOf, refusalReason } from '../lib/undo-ownership.mts';

interface WarnLogger {
  warn(message: string, data?: unknown): void;
}
/** What activitypub.side-effects passes to `<service>.processActivity`. */
interface ProcessActivityParams {
  key?: unknown;
  boxType?: unknown;
  dereferencedActivity?: { actor?: unknown } | null;
  actorUri?: unknown;
}
/** The parts of a Moleculer Context the middleware reads. */
interface ProcessActivityContext {
  params?: ProcessActivityParams | null;
  call(action: string, params: Record<string, unknown>, opts?: { meta?: Record<string, unknown> }): unknown;
}
type ActionHandler = (ctx: ProcessActivityContext) => unknown;

const ACTION_SUFFIX = '.processActivity';

export const UndoOwnershipMiddleware = ({ logger: injectedLogger }: { logger?: WarnLogger } = {}) => {
  let logger = injectedLogger;

  return {
    name: 'UndoOwnershipMiddleware',

    created(broker: { getLogger(name: string): WarnLogger }) {
      if (!logger) logger = broker.getLogger('undo-ownership');
    },

    localAction(next: ActionHandler, action: { name: string }) {
      if (typeof action.name !== 'string' || !action.name.endsWith(ACTION_SUFFIX)) {
        return next;
      }

      return async (ctx: ProcessActivityContext) => {
        const { params } = ctx;
        if (!params || params.boxType !== 'inbox' || !isEnabled()) {
          return next(ctx);
        }

        const activity = params.dereferencedActivity;
        const reason = await refusalReason(activity, {
          recipientUri: params.actorUri,
          // Runs with the recipient's webId and dataset (ctx.meta), so it reads the recipient's Pod.
          getStoredActivity: resourceUri => ctx.call('activitypub.activity.get', { resourceUri, webId: 'system' }),
          // Fetched from its server (no dataset), signed as the recipient for servers with authorized fetch.
          resolveActorId: async actorUri => {
            const signer = typeof params.actorUri === 'string' ? params.actorUri : 'system';
            const actor = (await ctx.call(
              'activitypub.actor.get',
              { actorUri, webId: signer },
              { meta: { dataset: undefined, webId: signer } }
            )) as { id?: unknown; '@id'?: unknown } | null | false;
            return actor ? (actor.id ?? actor['@id']) : null;
          }
        });
        if (!reason) {
          return next(ctx);
        }

        if (logger) {
          logger.warn(`[undo-ownership] ignored an activity that changes what is not the sender's: ${reason}`, {
            handler: `${action.name.slice(0, -ACTION_SUFFIX.length)}.${params.key}`,
            activity: idOf(activity),
            sender: idOf(activity && activity.actor),
            recipient: params.actorUri
          });
        }
        return undefined;
      };
    }
  };
};
