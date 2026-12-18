/**
 * ActorBindingMiddleware
 *
 * Binds what an activity says about who sent it to who actually sent it (see lib/actor-binding.mts):
 *
 *  - activitypub.outbox.post: an activity whose `actor`, or an object whose `attributedTo`, is anyone but the
 *    owner of the outbox it is posted to is refused with 403, before SemApps stores it, runs its side effects as
 *    that actor, delivers it to local inboxes or signs it for remote ones. A missing actor is still filled in
 *    by SemApps with the outbox owner. This covers HTTP posts by a user or by an app they allowed to post to
 *    their outbox (apods:PostOutbox), and every internal caller.
 *  - activitypub.inbox.post: a stored activity (an id without a fragment) whose id is not on its sender's server
 *    (on the sender's own Pod for a sender on this server), or whose id is already used by something another
 *    actor sent or by a local resource, is refused with 403, before its side effects run or anything is
 *    overwritten. A lookup that fails refuses it too (503, so that the sender tries again later). The same
 *    applies, inbox by inbox, to apdm.inbound-batch.deliver, which stores without going through inbox.post.
 *  - signature.generateSignatureHeaders (native delivery): a body is not signed for an actor it does not name,
 *    nor for an activity minted in another Pod of this server (defence in depth; the sidecar path, the signing
 *    service's signHttpRequestsBatch, applies the same rule).
 *  - activitypub.follow.processActivity (inbox side): a Follow, or an Undo of one, is only acted upon by the
 *    inbox it is addressed to: its object must be the inbox owner or one of their own resources. Otherwise a
 *    Follow of A delivered to B's inbox made the sender A's follower, past A's blocks. The activity is still
 *    stored in B's inbox like any other. On the outbox side, an Undo of a Follow (undoFollow) only undoes a Follow
 *    of the outbox owner: SemApps removes the undone Follow's own actor from the followers of its object.
 *
 *  - activitypub.outbox.post, too: a content object (Note, Article, ...) posted without `attributedTo` gets the
 *    outbox owner as its author, which SemApps never adds (lib/author-fill.mts; off switch
 *    POD_FILL_ATTRIBUTED_TO=false).
 *
 * It lives in our code and does not depend on a postinstall patch of SemApps having run.
 * On by default. Off switch: POD_ACTOR_BINDING_CHECK=false (read on every call).
 */
import moleculerWeb from 'moleculer-web';
import moleculer from 'moleculer';
import { MIME_TYPES } from '@semapps/mime-types';
import {
  isEnabled,
  idOf,
  listOf,
  typesOf,
  isObject,
  parseHttpUri,
  sameIri,
  isOnActorPod,
  isTransientId,
  outboxRefusalReason,
  claimsAuthorship,
  expandedOutboxRefusalReason,
  expandedClaimsAuthorship,
  inboundIdRefusalReason,
  isSparqlSafeIri,
  storedOwnersQuery,
  storedResourceRefusalReason,
  signedBodyRefusalReason
} from '../lib/actor-binding.mts';
import { fillAttributedTo, isFillEnabled } from '../lib/author-fill.mts';

// Stands in for the owner while checking whether anything needs filling, before the owner is looked up.
const PLACEHOLDER_AUTHOR = 'urn:x-pod:outbox-owner';

const { Errors: WebErrors } = moleculerWeb;
const { MoleculerError } = moleculer.Errors;

type JsonRecord = Record<string, unknown>;

interface WarnLogger {
  warn(message: string, data?: unknown): void;
}
/** What activitypub.side-effects passes to `<service>.processActivity`. */
interface ProcessActivityParams {
  key?: unknown;
  boxType?: unknown;
  dereferencedActivity?: JsonRecord | null;
  actorUri?: unknown;
}
/** The parts of a Moleculer Context the middleware reads. */
interface BindingContext {
  params: JsonRecord;
  meta?: { webId?: unknown } | null;
  call: (action: string, params?: JsonRecord, opts?: object) => Promise<unknown>;
}
type ActionHandler = (ctx: BindingContext) => unknown;

const OUTBOX_POST = 'activitypub.outbox.post';
const INBOX_POST = 'activitypub.inbox.post';
const INBOUND_BATCH = 'apdm.inbound-batch.deliver';
const BATCH_LOOKUP_CONCURRENCY = 8;
const SIGN_NATIVE = 'signature.generateSignatureHeaders';
const FOLLOW_PROCESS = 'activitypub.follow.processActivity';
// activitypub.follow handlers whose effect is on the Follow's object: follow (addFollower + Accept on its
// behalf) and undoFollow (removeFollower). acceptFollow and undoAcceptFollow act on the Follow's actor, which
// UndoOwnershipMiddleware (PR #352) binds to the recipient by reading the stored Follow.
const FOLLOW_OBJECT_KEYS = new Set<unknown>(['follow', 'undoFollow']);

function forbidden(type: string, reason: string, data: JsonRecord = {}) {
  return new WebErrors.ForbiddenError(type, { reason, ...data });
}

function lookupFailed(type: string, error: unknown) {
  return new MoleculerError(
    `Could not check who the activity belongs to: ${(error && (error as Error).message) || error}`,
    503,
    type,
    { retryable: true }
  );
}

/** The Follow an activitypub.follow handler acts on: the activity, or the object of an Undo. */
function followOf(activity: JsonRecord | null | undefined, key: unknown) {
  if (key === 'follow') return activity;
  const objects = listOf(activity && activity.object);
  return (
    (objects.find(object => isObject(object) && typesOf(object).includes('Follow')) as JsonRecord | undefined) || null
  );
}

export const ActorBindingMiddleware = ({ logger: injectedLogger }: { logger?: WarnLogger } = {}) => {
  let logger = injectedLogger;
  const warn = (message: string, data: unknown) => {
    if (logger) logger.warn(`[actor-binding] ${message}`, data);
  };

  /**
   * The outbox params as JSON-LD reads them, with their own @context or, when they have none, the Pod's (which
   * SemApps adds). Any term of the poster's context can mean as:actor or as:attributedTo: SemApps stores those
   * triples, reads the activity back with the Pod's context and acts as the actor it finds there. The capability,
   * which SemApps does not store, is left out.
   */
  const expandOutboxParams = async (ctx: BindingContext, activity: JsonRecord) => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the capability is left out of what is expanded
    const { capability, ...stored } = activity;
    const input = stored['@context'] ? stored : { ...stored, '@context': await ctx.call('jsonld.context.get') };
    try {
      return await ctx.call('jsonld.parser.expand', { input });
    } catch (error) {
      warn('refused an outbox post that cannot be read as JSON-LD', { error: error && (error as Error).message });
      throw new WebErrors.BadRequestError('INVALID_ACTIVITY', {
        reason: `the activity cannot be read as JSON-LD (${(error && (error as Error).message) || error})`
      });
    }
  };

  /** The owner of the outbox an activity is posted to: the same lookup SemApps makes (it throws on failure). */
  const outboxOwner = async (ctx: BindingContext, collectionUri: unknown) =>
    ctx.call('activitypub.collection.getOwner', { collectionUri, collectionKey: 'outbox' });

  const wrapOutboxPost = (next: ActionHandler) => async (ctx: BindingContext) => {
    const binding = isEnabled();
    const fill = isFillEnabled();
    if (!binding && !fill) return next(ctx);
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- username and transient are not part of the activity
    const { collectionUri, username, transient, ...activity } = ctx.params || {};
    // With the check off, params that can't be read as JSON-LD are left to SemApps, unfilled.
    const expanded = binding
      ? await expandOutboxParams(ctx, activity)
      : await expandOutboxParams(ctx, activity).catch(() => undefined);

    let ownerUri: unknown = null;
    if (binding && (claimsAuthorship(activity) || expandedClaimsAuthorship(expanded))) {
      ownerUri = await outboxOwner(ctx, collectionUri);
      // SemApps refuses an outbox without an owner itself.
      if (!ownerUri) return next(ctx);

      const reason = outboxRefusalReason(activity, ownerUri) || expandedOutboxRefusalReason(expanded, ownerUri);
      if (reason) {
        warn(`refused an outbox post that speaks for someone else: ${reason}`, {
          outbox: collectionUri,
          owner: ownerUri,
          actor: idOf(activity.actor) || null,
          webId: ctx.meta && ctx.meta.webId
        });
        throw forbidden('ACTOR_NOT_OUTBOX_OWNER', reason, { outbox: collectionUri });
      }
    }

    // A content object posted without an author is the outbox owner's (lib/author-fill.mts).
    if (fill && expanded !== undefined && fillAttributedTo(activity, PLACEHOLDER_AUTHOR, expanded)) {
      ownerUri = ownerUri || (await outboxOwner(ctx, collectionUri));
      const filled = typeof ownerUri === 'string' ? fillAttributedTo(activity, ownerUri, expanded) : null;
      if (filled) ctx.params = { ...ctx.params, ...filled };
    }
    return next(ctx);
  };

  /**
   * Throws (403, or 503 when a lookup fails) when `activity`, from `senderUri`, must not be stored in the inbox
   * `collectionUri`: its id is not on the sender's server (its Pod, for a local sender), or something another
   * actor sent, or a local resource, is already stored under it in the recipient's dataset.
   */
  const checkInboundId = async (
    ctx: BindingContext,
    collectionUri: unknown,
    activity: JsonRecord,
    senderUri: string,
    callOptions?: object
  ) => {
    const activityId = activity.id !== undefined ? activity.id : activity['@id'];
    const inbox = parseHttpUri(collectionUri);
    const idReason = inboundIdRefusalReason(activityId, senderUri, { localOrigin: inbox && inbox.origin });
    if (idReason) {
      warn(`refused an inbound activity: ${idReason}`, {
        activity: activityId,
        sender: senderUri,
        inbox: collectionUri
      });
      throw forbidden('ACTIVITY_ID_NOT_SENDERS', idReason);
    }
    // Ids SemApps does not store (no id, or a transient one) overwrite nothing.
    if (activityId === undefined || activityId === null || isTransientId(activityId)) return;
    if (!isSparqlSafeIri(activityId)) throw forbidden('ACTIVITY_ID_NOT_SENDERS', 'the activity id is not a valid IRI');

    let rows: unknown;
    try {
      // The same lookups SemApps makes next, to find the recipient's dataset.
      const ownerUri = await ctx.call(
        'activitypub.collection.getOwner',
        { collectionUri, collectionKey: 'inbox' },
        callOptions
      );
      const account = (
        ownerUri ? await ctx.call('auth.account.findByWebId', { webId: ownerUri }, callOptions) : null
      ) as { deletedAt?: unknown; username?: unknown } | null;
      // SemApps answers 404 / 410 itself for an inbox without a live account.
      if (!account || account.deletedAt) return;
      rows = await ctx.call(
        'triplestore.query',
        {
          query: storedOwnersQuery(activityId),
          accept: MIME_TYPES.JSON,
          webId: 'system',
          dataset: account.username
        },
        callOptions
      );
    } catch (error) {
      warn('could not check what is stored under an inbound activity id; refused it', {
        activity: activityId,
        inbox: collectionUri,
        error: error && (error as Error).message
      });
      throw lookupFailed('ACTIVITY_ID_LOOKUP_FAILED', error);
    }

    const storedReason = storedResourceRefusalReason(rows, senderUri);
    if (storedReason) {
      warn(`refused an inbound activity: ${storedReason}`, { activity: activityId, sender: senderUri });
      throw forbidden('ACTIVITY_ID_TAKEN', storedReason);
    }
  };

  const wrapInboxPost = (next: ActionHandler) => async (ctx: BindingContext) => {
    if (!isEnabled()) return next(ctx);
    const { collectionUri, ...activity } = ctx.params || {};
    const senderUri = activity.actor;
    // SemApps refuses an activity whose actor is not the authenticated sender itself: nothing to check then.
    if (typeof senderUri !== 'string' || !ctx.meta || senderUri !== ctx.meta.webId) return next(ctx);
    await checkInboundId(ctx, collectionUri, activity, senderUri);
    return next(ctx);
  };

  // apdm.inbound-batch.deliver (on by default: the sidecar hands one activity over for several inboxes) stores
  // the activity in each recipient's Pod without going through activitypub.inbox.post. The same checks apply, per
  // inbox: a refused inbox gets its own result (403, or 503), the others are delivered.
  const wrapInboundBatch = (next: ActionHandler) => async (ctx: BindingContext) => {
    if (!isEnabled()) return next(ctx);
    const { activity, collectionUris } = ctx.params || {};
    const senderUri = isObject(activity) ? activity.actor : undefined;
    // deliver refuses these itself.
    if (!Array.isArray(collectionUris) || typeof senderUri !== 'string' || !ctx.meta || senderUri !== ctx.meta.webId) {
      return next(ctx);
    }

    // Its own meta, so that what the lookups resolve (the dataset) does not leak into the batch's calls.
    const callOptions = { meta: { dataset: undefined } };
    const inboxes: unknown[] = [...new Set(collectionUris)];
    const outcomes: (JsonRecord | null)[] = new Array(inboxes.length);
    let nextIndex = 0;
    // A few inboxes at a time (a batch may name up to 2,000); a transient activity costs no lookup.
    const worker = async () => {
      while (nextIndex < inboxes.length) {
        const index = nextIndex;
        nextIndex += 1;
        const collectionUri = inboxes[index];
        try {
          // deliver answers an inbox that is not an http(s) URL itself.
          // eslint-disable-next-line no-await-in-loop
          if (parseHttpUri(collectionUri))
            await checkInboundId(ctx, collectionUri, activity as JsonRecord, senderUri, callOptions);
          outcomes[index] = null;
        } catch (error) {
          outcomes[index] = {
            targetInbox: collectionUri,
            status: Number(error && (error as { code?: unknown }).code) || 500,
            error: (error as Error).message
          };
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(BATCH_LOOKUP_CONCURRENCY, inboxes.length) }, worker));
    const refused = outcomes.filter(Boolean);
    const allowed = inboxes.filter((_, index) => !outcomes[index]);
    if (refused.length === 0) return next(ctx);
    if (allowed.length === 0) return { batched: true, results: refused };
    ctx.params = { ...ctx.params, collectionUris: allowed };
    const result = (await next(ctx)) as { results?: unknown[] } | null | undefined;
    return { ...result, results: [...((result && result.results) || []), ...refused] };
  };

  const wrapNativeSigning = (next: ActionHandler) => async (ctx: BindingContext) => {
    if (!isEnabled()) return next(ctx);
    const { actorUri, body } = ctx.params || {};
    const reason = signedBodyRefusalReason(body, actorUri);
    if (reason) {
      warn(`refused to sign: ${reason}`, { actor: actorUri, url: ctx.params && ctx.params.url });
      throw new MoleculerError(`Refusing to sign for ${actorUri}: ${reason}`, 403, 'SIGNING_ACTOR_MISMATCH');
    }
    return next(ctx);
  };

  // Outbox side: undoFollow removes the undone Follow's actor (`object.actor`, the emitter only when the Follow names
  // none) from the followers of its object. The Follow, embedded or read by id from the emitter's Pod, must be the
  // emitter's own: an Undo posted to one's own outbox cannot unfollow for someone else.
  const checkOutboxUndoFollow = (ctx: BindingContext & { params: ProcessActivityParams }, next: ActionHandler) => {
    const { params } = ctx;
    const follow = followOf(params.dereferencedActivity, params.key);
    const followers = follow ? listOf(follow.actor) : [];
    if (followers.every(follower => sameIri(idOf(follower), params.actorUri))) return next(ctx);
    warn("refused an Undo of someone else's Follow", {
      activity: idOf(params.dereferencedActivity),
      follower: followers.map(idOf),
      emitter: params.actorUri
    });
    throw forbidden('ACTOR_NOT_OUTBOX_OWNER', "the undone Follow is not the outbox owner's");
  };

  const wrapFollowProcess =
    (next: ActionHandler) => async (ctx: BindingContext & { params: ProcessActivityParams }) => {
      const { params } = ctx;
      if (!isEnabled() || !params) return next(ctx);
      if (params.boxType === 'outbox' && params.key === 'undoFollow') return checkOutboxUndoFollow(ctx, next);
      if (params.boxType !== 'inbox' || !FOLLOW_OBJECT_KEYS.has(params.key)) return next(ctx);
      const recipientUri = params.actorUri;
      const follow = followOf(params.dereferencedActivity, params.key);
      const followed = follow ? listOf(follow.object).map(idOf) : [];
      if (
        recipientUri &&
        followed.length > 0 &&
        followed.every(objectUri => objectUri && isOnActorPod(objectUri, recipientUri))
      ) {
        return next(ctx);
      }
      warn('ignored a Follow (or its Undo) whose object is not the inbox owner', {
        handler: `activitypub.follow.${params.key}`,
        activity: idOf(params.dereferencedActivity),
        followed,
        recipient: recipientUri
      });
      return undefined;
    };

  return {
    name: 'ActorBindingMiddleware',

    created(broker: { getLogger(name: string): WarnLogger }) {
      if (!logger) logger = broker.getLogger('actor-binding');
    },

    localAction(next: ActionHandler, action: { name: string }) {
      switch (action.name) {
        case OUTBOX_POST:
          return wrapOutboxPost(next);
        case INBOX_POST:
          return wrapInboxPost(next);
        case INBOUND_BATCH:
          return wrapInboundBatch(next);
        case SIGN_NATIVE:
          return wrapNativeSigning(next);
        case FOLLOW_PROCESS:
          return wrapFollowProcess(next);
        default:
          return next;
      }
    }
  };
};
