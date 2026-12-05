'use strict';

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
const { isEnabled, idOf, refusalReason } = require('../lib/undo-ownership.mts');

const ACTION_SUFFIX = '.processActivity';

const UndoOwnershipMiddleware = ({ logger: injectedLogger } = {}) => {
  let logger = injectedLogger;

  return {
    name: 'UndoOwnershipMiddleware',

    created(broker) {
      if (!logger) logger = broker.getLogger('undo-ownership');
    },

    localAction(next, action) {
      if (typeof action.name !== 'string' || !action.name.endsWith(ACTION_SUFFIX)) {
        return next;
      }

      return async ctx => {
        const { params } = ctx;
        if (!params || params.boxType !== 'inbox' || !isEnabled()) {
          return next(ctx);
        }

        const activity = params.dereferencedActivity;
        const reason = await refusalReason(activity, {
          recipientUri: params.actorUri,
          // Runs with the recipient's webId and dataset (ctx.meta), so it reads the recipient's Pod.
          getStoredActivity: resourceUri => ctx.call('activitypub.activity.get', { resourceUri, webId: 'system' })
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

module.exports = UndoOwnershipMiddleware;
