/**
 * BlockEnforcementMiddleware
 *
 * Applies the pod owner's blocks (their FEP-c648 blocked collection) where activities and fetches reach a Pod,
 * and where the owner's own activities leave it. The check itself lives in activitypub.block-enforcement (a
 * cached set of blocked actors per owner); this middleware only decides where it runs:
 *
 *   inbound activities, before any side effect or storage, on every path that stores an activity for a
 *   recipient:
 *     - activitypub.inbox.post                    remote deliveries (HTTP, sidecar single handover, bridge)
 *     - apdm.inbound-batch.deliver                the sidecar's once-per-post handover to several inboxes
 *     - activitypub.outbox localPost and          local fan-out from one Pod to the others
 *       localPostToRecipient (methods)
 *   An activity is dropped for a recipient who blocked its actor, or the author of the object it carries (an
 *   embedded object, or the object of an Announce given by id, fetched for recipients who block someone),
 *   and acknowledged as delivered (202), so the sender learns nothing. A Delete, an Undo of the sender's own
 *   activity and an Update of the sender's own actor still go through (every type of the activity must be one
 *   of these). A Follow of the owner is answered with a Reject and never adds a follower. Over HTTP the
 *   body's digest is checked before anything is done for a blocked sender.
 *
 *   outbound recipients: activitypub.activity.getRecipients leaves out, for an activity by a local actor, the
 *   actors that actor blocked, unless the activity names them directly (followers-only and public posts never
 *   reach a blocked follower, even if severing the follow failed).
 *
 *   signed fetches: ldp.api.get / ldp.api.head answer a GET or HEAD signed (HTTP Signatures) by an actor
 *   the resource owner blocked exactly like a missing resource (404, "Resource not found <uri>").
 *   Unsigned requests are never affected; paths that are no Pod cost one cached account lookup.
 *
 * When the check cannot run, even after a moment, nothing goes through unchecked and nothing is lost: an inbound
 * activity is answered 503 for that recipient, so the sender (or the sidecar, or the local delivery job) sends it
 * again later, and a signed fetch is answered 503. Outbound, see filterOutboundRecipients. A warning is logged (at
 * most once a minute; at debug level for signed fetches).
 * Off switch: POD_BLOCK_ENFORCEMENT=false (read on every call).
 */
import { getWebIdFromUri } from '@semapps/ldp';
import moleculer from 'moleculer';
import {
  errorMessage,
  filterOutboundRecipients,
  idOf,
  isEnabled,
  isHttpUri,
  rejectFollows,
  sameUri,
  splitRecipients,
  SERVICE
} from '../lib/block-enforcement.mts';
import type { Caller, WarnLogger } from '../lib/block-enforcement.mts';

const { MoleculerError } = moleculer.Errors;

type JsonRecord = Record<string, unknown>;

/** The parts of a Moleculer logger the middleware uses. */
interface MiddlewareLogger extends WarnLogger {
  info: (message: string, data?: unknown) => void;
  debug?: (message: string, data?: unknown) => void;
}
/** The parts of a Moleculer broker the middleware uses. */
interface BlockBroker extends Caller {
  logger?: MiddlewareLogger;
}
/** The parts of a Moleculer Context the middleware reads. */
interface BlockContext {
  params: JsonRecord;
  meta: {
    webId?: unknown;
    skipSignatureValidation?: unknown;
    rawBody?: unknown;
    originalHeaders?: unknown;
    httpSignatureActor?: unknown;
    $statusCode?: number;
    $statusMessage?: string;
  };
  broker: BlockBroker;
}
type ActionHandler = (ctx: BlockContext) => unknown;
type MethodHandler = (...args: unknown[]) => unknown;
/** The parts of a Moleculer action (an action of the SemApps ldp.api service) the middleware reads. */
interface LdpApiAction {
  name: string;
  service: { getUriFromSlugParts(slugParts: unknown, username: unknown): string };
}
/** The parts of a Moleculer service method the middleware reads. */
interface ServiceMethod {
  name: string;
  service: { name: string; broker: BlockBroker; logger?: MiddlewareLogger };
}

const INBOX_POST = 'activitypub.inbox.post';
const INBOUND_BATCH = 'apdm.inbound-batch.deliver';
const GET_RECIPIENTS = 'activitypub.activity.getRecipients';
const LDP_GET = 'ldp.api.get';
const LDP_HEAD = 'ldp.api.head';
const OUTBOX_SERVICE = 'activitypub.outbox';

/** The answer for a recipient whose blocks can't be read now: the sender tries again later. */
const heldError = () =>
  new MoleculerError('Service temporarily unavailable, try again later', 503, 'BLOCKS_UNREADABLE');

function ownerOf(uri: unknown) {
  try {
    const owner = getWebIdFromUri(uri);
    return isHttpUri(owner) ? owner : null;
  } catch {
    return null;
  }
}

function loggerOf(target: { logger?: MiddlewareLogger; broker?: { logger?: MiddlewareLogger } } | null | undefined) {
  return (target && target.logger) || (target && target.broker && target.broker.logger) || null;
}

/**
 * A blocked sender's activity is acted on (dropped, a Follow rejected) only once its body is known to be the
 * one that was signed. inbox.post checks the digest itself, after this middleware: here it is checked first,
 * and only on the blocked path. A request whose digest does not verify goes on to inbox.post, which refuses it.
 */
async function bodyVerified(ctx: BlockContext) {
  const meta = ctx.meta || {};
  if (meta.skipSignatureValidation) return true;
  if (!meta.rawBody || !meta.originalHeaders) return false;
  try {
    return Boolean(
      await ctx.broker.call('signature.verifyDigest', { body: meta.rawBody, headers: meta.originalHeaders })
    );
  } catch {
    return false;
  }
}

function wrapInboxPost(next: ActionHandler) {
  return async (ctx: BlockContext) => {
    const params = ctx.params || {};
    const { collectionUri, ...activity } = params;
    const actorUri = idOf(activity.actor);
    // inbox.post itself refuses an activity whose actor is not the (verified) poster: leave that to it, so
    // nothing here acts on an unverified sender.
    if (!isEnabled() || !actorUri || actorUri !== ctx.meta?.webId) return next(ctx);
    const ownerUri = ownerOf(collectionUri);
    if (!ownerUri) return next(ctx);

    const logger = loggerOf(ctx.broker);
    const { blocked, unknown } = await splitRecipients(ctx.broker, logger, { activity, recipients: [ownerUri] });
    if (unknown.length > 0) throw heldError();
    if (blocked.length === 0) return next(ctx);
    if (!(await bodyVerified(ctx))) return next(ctx);

    if (logger) {
      logger.info('[block-enforcement] dropped an inbound activity from (or carrying) a blocked actor', {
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

function wrapInboundBatch(next: ActionHandler) {
  return async (ctx: BlockContext) => {
    const params = ctx.params || {};
    const activity = (params.activity || {}) as JsonRecord;
    const actorUri = idOf(activity.actor);
    const collectionUris: unknown[] = Array.isArray(params.collectionUris) ? [...new Set(params.collectionUris)] : [];
    if (!isEnabled() || !actorUri || actorUri !== ctx.meta?.webId || collectionUris.length === 0) {
      return next(ctx);
    }

    const ownerByInbox = new Map<unknown, string>();
    for (const collectionUri of collectionUris) {
      const ownerUri = ownerOf(collectionUri);
      if (ownerUri) ownerByInbox.set(collectionUri, ownerUri);
    }
    const logger = loggerOf(ctx.broker);
    const { blocked, unknown } = await splitRecipients(ctx.broker, logger, {
      activity,
      recipients: [...new Set(ownerByInbox.values())]
    });
    if (blocked.length === 0 && unknown.length === 0) return next(ctx);
    // A batch only comes from the verifying sidecar; anything else is refused by the batch action itself.
    if (!(await bodyVerified(ctx))) return next(ctx);

    const blockedOwners = new Set<unknown>(blocked);
    const heldOwners = new Set<unknown>(unknown);
    const droppedInboxes = collectionUris.filter(uri => blockedOwners.has(ownerByInbox.get(uri)));
    const heldInboxes = collectionUris.filter(uri => heldOwners.has(ownerByInbox.get(uri)));
    const keptInboxes = collectionUris.filter(uri => !droppedInboxes.includes(uri) && !heldInboxes.includes(uri));
    if (logger && droppedInboxes.length > 0) {
      logger.info(
        '[block-enforcement] dropped an inbound activity from (or carrying) a blocked actor for some inboxes',
        {
          activityId: idOf(activity),
          type: activity.type,
          actorUri,
          dropped: droppedInboxes.length,
          kept: keptInboxes.length
        }
      );
    }
    await rejectFollows(ctx.broker, logger, { activity, ownerUris: blocked });

    const ownResults = [
      ...droppedInboxes.map(targetInbox => ({ targetInbox, status: 202 })),
      ...heldInboxes.map(targetInbox => ({ targetInbox, status: 503, error: heldError().message }))
    ];
    if (keptInboxes.length === 0) return { batched: true, results: ownResults };
    ctx.params = { ...params, collectionUris: keptInboxes };
    const delivered = (await next(ctx)) as { results?: unknown[] } | null | undefined;
    return {
      ...(delivered || {}),
      results: [...((delivered && delivered.results) || []), ...ownResults]
    };
  };
}

function wrapGetRecipients(next: ActionHandler) {
  return async (ctx: BlockContext) => {
    const recipients = await next(ctx);
    if (!isEnabled() || !Array.isArray(recipients) || recipients.length === 0) return recipients;
    const activity = ctx.params && ctx.params.activity;
    return filterOutboundRecipients(ctx.broker, loggerOf(ctx.broker), { activity, recipients });
  };
}

function signedFetchActor(ctx: BlockContext) {
  const signer = ctx.meta && ctx.meta.httpSignatureActor;
  // Only a request whose identity came from its HTTP signature, and only that same identity.
  return isHttpUri(signer) && signer === ctx.meta.webId ? signer : null;
}

function wrapLdpRead(next: ActionHandler, action: LdpApiAction) {
  return async (ctx: BlockContext) => {
    if (!isEnabled()) return next(ctx);
    const signer = signedFetchActor(ctx);
    if (!signer) return next(ctx);

    const { service } = action;
    let uri: string;
    try {
      uri = service.getUriFromSlugParts(ctx.params.slugParts, ctx.params.username);
    } catch {
      return next(ctx);
    }
    const ownerUri = ownerOf(uri);
    if (!ownerUri || sameUri(ownerUri, signer)) return next(ctx);

    let blocked: unknown = false;
    try {
      // A path that is no Pod (no such account) is answered "not blocked" from the cache.
      blocked = await ctx.broker.call(
        `${SERVICE}.isBlocked`,
        { ownerUri, actorUri: signer },
        { meta: { webId: 'system', dataset: undefined } }
      );
    } catch (error) {
      const logger = loggerOf(ctx.broker);
      if (logger && typeof logger.debug === 'function') {
        logger.debug('[block-enforcement] blocked-actor check failed, answering 503', {
          ownerUri,
          actorUri: signer,
          error: errorMessage(error)
        });
      }
      throw heldError();
    }
    if (blocked !== true) return next(ctx);

    // Exactly what ldp.api.get / ldp.api.head do for a resource that does not exist.
    ctx.meta.$statusCode = 404;
    ctx.meta.$statusMessage = `Resource not found ${uri}`;
    return undefined;
  };
}

function wrapLocalPost(next: MethodHandler, method: ServiceMethod) {
  return async (recipients: unknown, activity: JsonRecord, ...rest: unknown[]) => {
    if (!isEnabled() || !Array.isArray(recipients)) return next(recipients, activity, ...rest);
    const logger = loggerOf(method.service);
    const { allowed, blocked, unknown } = await splitRecipients(method.service.broker, logger, {
      activity,
      recipients
    });
    if (blocked.length === 0 && unknown.length === 0) return next(recipients, activity, ...rest);
    if (logger && blocked.length > 0) {
      logger.info('[block-enforcement] local delivery skipped for recipients who blocked the actor', {
        activityId: idOf(activity),
        actorUri: idOf(activity && activity.actor),
        skipped: blocked.length
      });
    }
    await rejectFollows(method.service.broker, logger, { activity, ownerUris: blocked });
    if (allowed.length === 0) return { success: [], failures: unknown };
    const delivered = await next(allowed, activity, ...rest);
    if (unknown.length === 0) return delivered;
    const { success = [], failures = [] } = (delivered || {}) as { success?: unknown[]; failures?: unknown[] };
    return { success, failures: [...failures, ...unknown] };
  };
}

function wrapLocalPostToRecipient(next: MethodHandler, method: ServiceMethod) {
  return async (recipientUri: unknown, activity: JsonRecord, ...rest: unknown[]) => {
    if (!isEnabled() || typeof recipientUri !== 'string') return next(recipientUri, activity, ...rest);
    const logger = loggerOf(method.service);
    const { blocked, unknown } = await splitRecipients(method.service.broker, logger, {
      activity,
      recipients: [recipientUri]
    });
    // The delivery job fails, and runs again later.
    if (unknown.length > 0) throw heldError();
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

export const BlockEnforcementMiddleware = () => ({
  name: 'BlockEnforcementMiddleware',

  localAction(next: ActionHandler, action: LdpApiAction) {
    switch (action.name) {
      case INBOX_POST:
        return wrapInboxPost(next);
      case INBOUND_BATCH:
        return wrapInboundBatch(next);
      case GET_RECIPIENTS:
        return wrapGetRecipients(next);
      case LDP_GET:
      case LDP_HEAD:
        return wrapLdpRead(next, action);
      default:
        return next;
    }
  },

  localMethod(next: MethodHandler, method: ServiceMethod | null | undefined) {
    if (!method || !method.service || method.service.name !== OUTBOX_SERVICE) return next;
    if (method.name === 'localPost') return wrapLocalPost(next, method);
    if (method.name === 'localPostToRecipient') return wrapLocalPostToRecipient(next, method);
    return next;
  }
});
