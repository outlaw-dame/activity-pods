'use strict';

/**
 * BlockEnforcementMiddleware
 *
 * Applies the pod owner's blocks (their FEP-c648 blocked collection) where activities and fetches reach a Pod.
 * The check itself lives in activitypub.block-enforcement (one cached ASK per owner and actor); this
 * middleware only decides where it runs:
 *
 *   inbound activities, before any side effect or storage, on every path that stores an activity for a
 *   recipient:
 *     - activitypub.inbox.post                    remote deliveries (HTTP, sidecar single handover, bridge)
 *     - apdm.inbound-batch.deliver                the sidecar's once-per-post handover to several inboxes
 *     - activitypub.outbox localPost and          local fan-out from one Pod to the others
 *       localPostToRecipient (methods)
 *   An activity whose actor the recipient blocked is dropped for that recipient and acknowledged as
 *   delivered (202), so the sender learns nothing. Delete, Undo and an Update of the sender's own actor
 *   still go through. A Follow is answered with a Reject and never adds a follower.
 *
 *   signed fetches: ldp.api.get / ldp.api.head answer a GET or HEAD signed (HTTP Signatures) by an actor
 *   the resource owner blocked exactly like a missing resource (404, "Resource not found <uri>").
 *   Unsigned requests and server-wide (instance) actors are never affected.
 *
 * Fails open: when the check cannot run, the activity or the fetch goes through and a warning is logged.
 * Off switch: POD_BLOCK_ENFORCEMENT=false (read on every call).
 */
const { getWebIdFromUri } = require('@semapps/ldp');
const {
  errorMessage,
  idOf,
  isAlwaysAllowed,
  isEnabled,
  isHttpUri,
  isInstanceActorUri,
  rejectFollows,
  splitRecipients,
  SERVICE
} = require('../lib/block-enforcement');

const INBOX_POST = 'activitypub.inbox.post';
const INBOUND_BATCH = 'apdm.inbound-batch.deliver';
const LDP_GET = 'ldp.api.get';
const LDP_HEAD = 'ldp.api.head';
const OUTBOX_SERVICE = 'activitypub.outbox';

function ownerOf(uri) {
  try {
    const owner = getWebIdFromUri(uri);
    return isHttpUri(owner) ? owner : null;
  } catch {
    return null;
  }
}

function loggerOf(target) {
  return (target && target.logger) || (target && target.broker && target.broker.logger) || null;
}

function wrapInboxPost(next) {
  return async ctx => {
    const params = ctx.params || {};
    const { collectionUri, ...activity } = params;
    const actorUri = idOf(activity.actor);
    // inbox.post itself refuses an activity whose actor is not the (verified) poster: leave that to it, so
    // nothing here acts on an unverified sender.
    if (!isEnabled() || !actorUri || actorUri !== ctx.meta?.webId || isAlwaysAllowed(activity)) return next(ctx);
    const ownerUri = ownerOf(collectionUri);
    if (!ownerUri) return next(ctx);

    const logger = loggerOf(ctx.broker);
    const { blocked } = await splitRecipients(ctx.broker, logger, { actorUri, activity, recipients: [ownerUri] });
    if (blocked.length === 0) return next(ctx);

    if (logger) {
      logger.info('[block-enforcement] dropped an inbound activity from a blocked actor', {
        activityId: idOf(activity),
        type: activity.type,
        actorUri,
        ownerUri
      });
    }
    await rejectFollows(ctx.broker, logger, { activity, ownerUris: blocked });
    return undefined;
  };
}

function wrapInboundBatch(next) {
  return async ctx => {
    const params = ctx.params || {};
    const activity = params.activity || {};
    const actorUri = idOf(activity.actor);
    const collectionUris = Array.isArray(params.collectionUris) ? [...new Set(params.collectionUris)] : [];
    if (
      !isEnabled() ||
      !actorUri ||
      actorUri !== ctx.meta?.webId ||
      isAlwaysAllowed(activity) ||
      collectionUris.length === 0
    ) {
      return next(ctx);
    }

    const ownerByInbox = new Map();
    for (const collectionUri of collectionUris) {
      const ownerUri = ownerOf(collectionUri);
      if (ownerUri) ownerByInbox.set(collectionUri, ownerUri);
    }
    const logger = loggerOf(ctx.broker);
    const { blocked } = await splitRecipients(ctx.broker, logger, {
      actorUri,
      activity,
      recipients: [...new Set(ownerByInbox.values())]
    });
    if (blocked.length === 0) return next(ctx);

    const blockedOwners = new Set(blocked);
    const droppedInboxes = collectionUris.filter(uri => blockedOwners.has(ownerByInbox.get(uri)));
    const keptInboxes = collectionUris.filter(uri => !blockedOwners.has(ownerByInbox.get(uri)));
    if (logger) {
      logger.info('[block-enforcement] dropped an inbound activity from a blocked actor for some inboxes', {
        activityId: idOf(activity),
        type: activity.type,
        actorUri,
        dropped: droppedInboxes.length,
        kept: keptInboxes.length
      });
    }
    await rejectFollows(ctx.broker, logger, { activity, ownerUris: blocked });

    const droppedResults = droppedInboxes.map(targetInbox => ({ targetInbox, status: 202 }));
    if (keptInboxes.length === 0) return { batched: true, results: droppedResults };
    ctx.params = { ...params, collectionUris: keptInboxes };
    const delivered = await next(ctx);
    return {
      ...(delivered || {}),
      results: [...((delivered && delivered.results) || []), ...droppedResults]
    };
  };
}

function signedFetchActor(ctx) {
  const signer = ctx.meta && ctx.meta.httpSignatureActor;
  // Only a request whose identity came from its HTTP signature, and only that same identity.
  return isHttpUri(signer) && signer === ctx.meta.webId ? signer : null;
}

function wrapLdpRead(next, action) {
  return async ctx => {
    if (!isEnabled()) return next(ctx);
    const signer = signedFetchActor(ctx);
    if (!signer || isInstanceActorUri(signer)) return next(ctx);

    const { service } = action;
    let uri;
    try {
      uri = service.getUriFromSlugParts(ctx.params.slugParts, ctx.params.username);
    } catch {
      return next(ctx);
    }
    const ownerUri = ownerOf(uri);
    if (!ownerUri || ownerUri === signer) return next(ctx);

    let blocked = false;
    try {
      blocked = await ctx.broker.call(
        `${SERVICE}.isBlocked`,
        { ownerUri, actorUri: signer },
        { meta: { webId: 'system', dataset: undefined } }
      );
    } catch (error) {
      const logger = loggerOf(ctx.broker);
      if (logger) {
        logger.warn('[block-enforcement] blocked-actor check failed, serving the request normally', {
          ownerUri,
          actorUri: signer,
          error: errorMessage(error)
        });
      }
      return next(ctx);
    }
    if (blocked !== true) return next(ctx);

    // Exactly what ldp.api.get / ldp.api.head do for a resource that does not exist.
    ctx.meta.$statusCode = 404;
    ctx.meta.$statusMessage = `Resource not found ${uri}`;
    return undefined;
  };
}

function wrapLocalPost(next, method) {
  return async (recipients, activity, ...rest) => {
    if (!isEnabled() || !Array.isArray(recipients)) return next(recipients, activity, ...rest);
    const logger = loggerOf(method.service);
    const { allowed, blocked } = await splitRecipients(method.service.broker, logger, {
      actorUri: idOf(activity && activity.actor),
      activity,
      recipients
    });
    if (blocked.length === 0) return next(recipients, activity, ...rest);
    if (logger) {
      logger.info('[block-enforcement] local delivery skipped for recipients who blocked the actor', {
        activityId: idOf(activity),
        actorUri: idOf(activity && activity.actor),
        skipped: blocked.length
      });
    }
    await rejectFollows(method.service.broker, logger, { activity, ownerUris: blocked });
    if (allowed.length === 0) return { success: [], failures: [] };
    return next(allowed, activity, ...rest);
  };
}

function wrapLocalPostToRecipient(next, method) {
  return async (recipientUri, activity, ...rest) => {
    if (!isEnabled() || typeof recipientUri !== 'string') return next(recipientUri, activity, ...rest);
    const logger = loggerOf(method.service);
    const { blocked } = await splitRecipients(method.service.broker, logger, {
      actorUri: idOf(activity && activity.actor),
      activity,
      recipients: [recipientUri]
    });
    if (blocked.length === 0) return next(recipientUri, activity, ...rest);
    if (logger) {
      logger.info('[block-enforcement] local delivery skipped: the recipient blocked the actor', {
        activityId: idOf(activity),
        actorUri: idOf(activity && activity.actor),
        recipientUri
      });
    }
    // Not an error: the job is done, there is nothing to retry.
    await rejectFollows(method.service.broker, logger, { activity, ownerUris: blocked });
    return undefined;
  };
}

const BlockEnforcementMiddleware = () => ({
  name: 'BlockEnforcementMiddleware',

  localAction(next, action) {
    switch (action.name) {
      case INBOX_POST:
        return wrapInboxPost(next);
      case INBOUND_BATCH:
        return wrapInboundBatch(next);
      case LDP_GET:
      case LDP_HEAD:
        return wrapLdpRead(next, action);
      default:
        return next;
    }
  },

  localMethod(next, method) {
    if (!method || !method.service || method.service.name !== OUTBOX_SERVICE) return next;
    if (method.name === 'localPost') return wrapLocalPost(next, method);
    if (method.name === 'localPostToRecipient') return wrapLocalPostToRecipient(next, method);
    return next;
  }
});

module.exports = BlockEnforcementMiddleware;
