'use strict';

/**
 * UndoOwnershipMiddleware
 *
 * Ignores an Undo received in a Pod inbox when the activity it undoes does not belong to its sender, so that
 * no actor can remove someone else's follower, following or share (see lib/undo-ownership.js for the rule).
 *
 * It wraps the inbox side of every ActivitiesHandlerMixin handler: activitypub.side-effects runs a handler
 * by calling `<service>.processActivity` with { key, boxType, dereferencedActivity, actorUri }, after the
 * handler's matcher has resolved the objects it needs. That covers SemApps' activitypub.follow (undoFollow,
 * undoAcceptFollow) and activitypub.share (unshareObject), and this Pod's activitypub.blocked and
 * activitypub.muted (undoFollow of their collections), on every path that runs inbox side effects
 * (inbox.post, apdm.inbound-batch.deliver, local delivery). A refused Undo is logged and its handler is not
 * run; the other handlers, and the storage of the activity in the inbox, are unchanged. Outgoing activities
 * (boxType 'outbox') are never affected.
 *
 * It lives in our code and does not depend on a postinstall patch of SemApps having run.
 * On by default. Off switch: POD_UNDO_OWNERSHIP_CHECK=false (read on every call).
 */
const { isEnabled, idOf, undoRefusalReason } = require('../lib/undo-ownership');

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
        const reason = undoRefusalReason(activity);
        if (!reason) {
          return next(ctx);
        }

        if (logger) {
          logger.warn(`[undo-ownership] ignored an Undo whose undone activity is not the sender's: ${reason}`, {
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
