import { createRequire } from 'node:module';
import { MIME_TYPES } from '@semapps/mime-types';
import {
  AS_PUBLIC,
  getActivityObject,
  getAuthorityActorUri,
  getInReplyToUri,
  getReplyObjectUri,
  getReplyApprovalUri,
  extractCanReplyState,
  buildReplyDecisionRecipients,
  ensureReplyPolicyContext,
  describeReplyPolicy,
  isReplyObject,
  isMentionedActor,
  isValidApproveReply
} from '../utils/reply-policies.mts';
import {
  replyInteractionPolicyOf,
  replyStandingOf,
  type ReplyInteractionPolicy
} from '../utils/reply-interaction-policy.mts';
import { isPublicAddress, namesOfPost } from '../lib/quote-authorization.mts';
import { sameOrigin } from '../lib/actor-binding.mts';
import { isInPodOf } from '../middlewares/local-reply-policy-gate.mts';
import { isReplyAuthorizationFor, replyAuthorizationUriOf } from '../lib/reply-authorization.mts';

/** An activity, an object or an actor, as the handlers read it. */
type ApObject = Record<string, unknown>;
/** An Error carrying the status code and type the API answers with. */
interface ReplyPolicyError extends Error {
  code?: number;
  type?: string;
}
/** A decision on whether a reply is allowed. */
interface ReplyVerdict {
  accepted: boolean;
  reason: string;
}
/** The reply a permission check looks at. */
interface PermissionInput {
  parentObject: ApObject;
  replyObject: ApObject | null;
  replyActorUri: string;
  authorityUri: string | null;
}
/** A reply checked against a post's `interactionPolicy.canReply`. */
interface InteractionInput {
  parentObject: ApObject;
  policy: ReplyInteractionPolicy;
  replyActorUri: string;
  authorityUri: string | null;
}
/** What approveReply and rejectReply take. */
interface ReplyDecisionInput {
  activity: unknown;
  authorityUri?: string;
  parentObjectUri?: string | null;
  replyActorUri?: string;
}
/** The answer of resolveOutboundReplyPolicy. */
interface OutboundReplyPolicy {
  mayReply: boolean;
  requiresApproval: boolean;
  policyLabel: string;
  authorityUri: string | null;
}
/** The parameters of the actions. */
interface ReplyPoliciesParams extends ReplyDecisionInput {
  replyActorUri?: string;
  objectUri: string;
  replierActorUri: string;
  webId?: string;
  content: string;
  isPublic?: boolean;
}
/** The parts of a Moleculer Context the actions and the methods use. */
interface ReplyPoliciesContext {
  params: ReplyPoliciesParams;
  call: <T = unknown>(action: string, params: object) => Promise<T>;
}
/** The parts of the service the actions and the methods use. */
interface ReplyPoliciesServiceThis {
  settings: { replyCollectionOptions: Record<string, unknown> };
  logger: { debug: (message: string, detail: Record<string, unknown>) => void };
  isAuthorityLocal: (authorityUri: string) => boolean;
  loadObject: (ctx: ReplyPoliciesContext, resourceUri: unknown, webId?: string) => Promise<ApObject | null>;
  evaluateLocalAuthorityPermission: (ctx: ReplyPoliciesContext, input: PermissionInput) => Promise<ReplyVerdict>;
  validateThirdPartyReply: (ctx: ReplyPoliciesContext, input: PermissionInput) => Promise<ReplyVerdict>;
  interactionVerdict: (ctx: ReplyPoliciesContext, input: InteractionInput) => Promise<ReplyVerdict>;
  validateAuthorizedReply: (
    ctx: ReplyPoliciesContext,
    input: InteractionInput & { replyObject: ApObject | null }
  ) => Promise<ReplyVerdict>;
  mayReplyElsewhere: (ctx: ReplyPoliciesContext, input: InteractionInput) => Promise<ReplyVerdict>;
  ensureRepliesCollection: (
    ctx: ReplyPoliciesContext,
    parentObject: ApObject,
    parentObjectUri: string | null | undefined
  ) => Promise<string | null>;
  emitApproveReply: (ctx: ReplyPoliciesContext, input: ReplyDecisionInput) => Promise<unknown>;
  emitRejectReply: (ctx: ReplyPoliciesContext, input: ReplyDecisionInput) => Promise<unknown>;
  getRepliesCollectionUri: (object: ApObject | null | undefined) => string | null;
}

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as { BASE_URL?: string };

const REPLIES_PREDICATE = 'https://www.w3.org/ns/activitystreams#replies';
const PUBLISHED_PREDICATE = 'https://www.w3.org/ns/activitystreams#published';
const DESC_ORDER = 'http://semapps.org/ns/core#DescOrder';

const normalizeIri = (value: unknown) => {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
};

export const ReplyPoliciesService = {
  name: 'reply-policies',

  settings: {
    replyCollectionOptions: {
      path: '/replies',
      attachToTypes: ['Note', 'Article', 'Page'],
      attachPredicate: REPLIES_PREDICATE,
      ordered: true,
      dereferenceItems: true,
      sortPredicate: PUBLISHED_PREDICATE,
      sortOrder: DESC_ORDER,
      // As SemApps' own replies collections: anyone may read it, and each reply is checked with the reader's rights.
      permissions: { anon: { read: true } }
    }
  },

  actions: {
    precheckInboundReply: {
      params: {
        activity: { type: 'object' },
        replyActorUri: { type: 'string', optional: true }
      },
      async handler(this: ReplyPoliciesServiceThis, ctx: ReplyPoliciesContext) {
        const activity = ctx.params.activity as ApObject;
        const replyObject = getActivityObject(activity);
        if (!isReplyObject(replyObject)) {
          return { accepted: true, isReply: false, requiresApproval: false, reason: 'not_reply' };
        }

        const replyActorUri =
          normalizeIri(ctx.params.replyActorUri) ||
          normalizeIri(activity.actor) ||
          normalizeIri(replyObject!.attributedTo);
        if (!replyActorUri) {
          return { accepted: false, isReply: true, requiresApproval: false, reason: 'missing_reply_actor' };
        }

        const parentObjectUri = getInReplyToUri(replyObject);
        if (!parentObjectUri) {
          return { accepted: true, isReply: false, requiresApproval: false, reason: 'not_reply' };
        }

        const parentObject = await this.loadObject(ctx, parentObjectUri, 'system');
        if (!parentObject) {
          return {
            accepted: true,
            isReply: true,
            requiresApproval: false,
            reason: 'parent_not_found',
            replyActorUri,
            parentObjectUri
          };
        }

        const interactionPolicy = replyInteractionPolicyOf(parentObject);
        if (interactionPolicy) {
          const authority = getAuthorityActorUri(parentObject);
          const local = authority ? this.isAuthorityLocal(authority) : false;
          const input = { parentObject, policy: interactionPolicy, replyActorUri, authorityUri: authority };
          const verdict = local
            ? await this.interactionVerdict(ctx, input)
            : await this.validateAuthorizedReply(ctx, { ...input, replyObject });
          return {
            ...verdict,
            isReply: true,
            hasPolicy: true,
            authorityLocal: local,
            authorityUri: authority,
            parentObjectUri,
            replyActorUri,
            // The stamp is given when a server asks for it (services/reply-authorization.service.mts).
            requiresApproval: false
          };
        }

        const canReplyState = extractCanReplyState(parentObject);
        if (!canReplyState.isSet) {
          return {
            accepted: true,
            isReply: true,
            requiresApproval: false,
            reason: 'no_policy',
            replyActorUri,
            parentObjectUri
          };
        }

        const authorityUri = getAuthorityActorUri(parentObject);
        const authorityLocal = authorityUri ? this.isAuthorityLocal(authorityUri) : false;

        const verdict = authorityLocal
          ? await this.evaluateLocalAuthorityPermission(ctx, {
              parentObject,
              replyObject,
              replyActorUri,
              authorityUri
            })
          : await this.validateThirdPartyReply(ctx, {
              parentObject,
              replyObject,
              replyActorUri,
              authorityUri
            });

        return {
          ...verdict,
          isReply: true,
          hasPolicy: true,
          authorityLocal,
          authorityUri,
          parentObjectUri,
          replyActorUri,
          requiresApproval: Boolean(verdict.accepted && authorityLocal)
        };
      }
    },

    resolveOutboundReplyPolicy: {
      params: {
        objectUri: { type: 'string' },
        replierActorUri: { type: 'string' },
        webId: { type: 'string', optional: true }
      },
      async handler(this: ReplyPoliciesServiceThis, ctx: ReplyPoliciesContext) {
        const parentObject = await this.loadObject(
          ctx,
          ctx.params.objectUri,
          ctx.params.webId || ctx.params.replierActorUri
        );
        if (!parentObject) {
          const error: ReplyPolicyError = new Error('Reply target could not be resolved');
          error.code = 404;
          error.type = 'REPLY_TARGET_NOT_FOUND';
          throw error;
        }

        const authorityUri = getAuthorityActorUri(parentObject);
        const interactionPolicy = replyInteractionPolicyOf(parentObject);
        if (interactionPolicy) {
          const input = {
            parentObject,
            policy: interactionPolicy,
            replyActorUri: ctx.params.replierActorUri,
            authorityUri
          };
          const verdict =
            authorityUri && this.isAuthorityLocal(authorityUri)
              ? await this.interactionVerdict(ctx, input)
              : await this.mayReplyElsewhere(ctx, input);
          return {
            objectUri: ctx.params.objectUri,
            authorityUri,
            policyLabel: verdict.accepted ? 'You can reply' : 'The author chose who can reply',
            canReplyIsSet: true,
            mayReply: verdict.accepted,
            // A reply goes out at once: a server that keeps such replies for its author's approval does so itself.
            requiresApproval: false,
            reason: verdict.reason
          };
        }

        const base = describeReplyPolicy(parentObject, ctx.params.replierActorUri);
        let mayReply = base.mayReply;
        let requiresApproval = base.requiresApproval;
        let reason: string = base.reason;

        if (base.canReplyIsSet && requiresApproval) {
          const verdict = await this.evaluateLocalAuthorityPermission(ctx, {
            parentObject,
            replyObject: null,
            replyActorUri: ctx.params.replierActorUri,
            authorityUri
          });
          mayReply = verdict.accepted || reason === 'permission_unknown';
          requiresApproval = verdict.accepted;
          reason = verdict.reason || reason;
        }

        return {
          objectUri: ctx.params.objectUri,
          authorityUri,
          policyLabel: base.policyLabel,
          canReplyIsSet: base.canReplyIsSet,
          mayReply,
          requiresApproval,
          reason
        };
      }
    },

    submitReply: {
      params: {
        objectUri: { type: 'string' },
        content: { type: 'string' },
        isPublic: { type: 'boolean', optional: true },
        replierActorUri: { type: 'string' },
        webId: { type: 'string', optional: true }
      },
      async handler(this: ReplyPoliciesServiceThis, ctx: ReplyPoliciesContext) {
        const { objectUri, content, isPublic = true, replierActorUri } = ctx.params;
        const policy = await ctx.call<OutboundReplyPolicy>('reply-policies.resolveOutboundReplyPolicy', {
          objectUri,
          replierActorUri,
          webId: ctx.params.webId || replierActorUri
        });

        if (!policy.mayReply) {
          const error: ReplyPolicyError = new Error(policy.policyLabel || 'Reply not allowed');
          error.code = 403;
          error.type = 'REPLY_NOT_ALLOWED';
          throw error;
        }

        const actor = await ctx.call<ApObject | null>('activitypub.actor.get', { actorUri: replierActorUri });
        if (!actor || !normalizeIri(actor.outbox)) {
          const error: ReplyPolicyError = new Error(`Replier actor outbox is not available for ${replierActorUri}`);
          error.code = 404;
          error.type = 'REPLIER_OUTBOX_NOT_FOUND';
          throw error;
        }

        const recipients = policy.requiresApproval
          ? [policy.authorityUri]
          : [
              `${replierActorUri}/followers`,
              ...(isPublic ? [AS_PUBLIC] : []),
              ...(policy.authorityUri ? [policy.authorityUri] : [])
            ];

        const replyObject = {
          '@context': ensureReplyPolicyContext('https://www.w3.org/ns/activitystreams'),
          type: 'Note',
          attributedTo: replierActorUri,
          content: content.trim(),
          inReplyTo: objectUri,
          to: recipients.length === 1 ? recipients[0] : recipients,
          ...(policy.authorityUri
            ? {
                tag: {
                  type: 'Mention',
                  href: policy.authorityUri,
                  name: policy.authorityUri.split('/').filter(Boolean).pop()
                }
              }
            : {})
        };

        const posted = await ctx.call('activitypub.outbox.post', {
          collectionUri: actor.outbox,
          ...replyObject
        });

        return {
          success: true,
          pendingApproval: policy.requiresApproval,
          policyLabel: policy.policyLabel,
          objectUri,
          posted
        };
      }
    },

    approveReply: {
      params: {
        activity: { type: 'object' },
        authorityUri: { type: 'string' },
        parentObjectUri: { type: 'string' },
        replyActorUri: { type: 'string' }
      },
      async handler(this: ReplyPoliciesServiceThis, ctx: ReplyPoliciesContext) {
        return this.emitApproveReply(ctx, ctx.params);
      }
    },

    rejectReply: {
      params: {
        activity: { type: 'object' },
        authorityUri: { type: 'string', optional: true },
        parentObjectUri: { type: 'string', optional: true },
        replyActorUri: { type: 'string', optional: true }
      },
      async handler(this: ReplyPoliciesServiceThis, ctx: ReplyPoliciesContext) {
        return this.emitRejectReply(ctx, ctx.params);
      }
    }
  },

  methods: {
    isAuthorityLocal(authorityUri: string) {
      if (!authorityUri || !CONFIG.BASE_URL) return false;
      return authorityUri.startsWith(CONFIG.BASE_URL);
    },

    async loadObject(this: ReplyPoliciesServiceThis, ctx: ReplyPoliciesContext, resourceUri: unknown, webId?: string) {
      const uri = normalizeIri(resourceUri);
      if (!uri) return null;

      // ldp.remote.store refuses a URI on this provider, so a local object is read directly.
      const isLocal = !!CONFIG.BASE_URL && uri.startsWith(CONFIG.BASE_URL);
      if (!isLocal) {
        try {
          const storedResource = await ctx.call<ApObject | null>('ldp.remote.store', {
            resourceUri: uri,
            webId: webId || 'system'
          });
          if (storedResource && typeof storedResource === 'object') return storedResource;
        } catch (error) {
          this.logger.debug('[reply-policies] remote store skipped', {
            resourceUri: uri,
            error: (error as Error).message
          });
        }
      }

      try {
        const resource = await ctx.call<ApObject | null>('ldp.resource.get', {
          resourceUri: uri,
          accept: MIME_TYPES.JSON,
          webId: webId || 'system'
        });
        if (resource && typeof resource === 'object') return resource;
      } catch (error) {
        this.logger.debug('[reply-policies] ldp.resource.get failed', {
          resourceUri: uri,
          error: (error as Error).message
        });
      }

      try {
        const actor = await ctx.call<ApObject | null>('activitypub.actor.get', { actorUri: uri });
        if (actor && typeof actor === 'object') return actor;
      } catch (error) {
        this.logger.debug('[reply-policies] activitypub.actor.get failed', {
          resourceUri: uri,
          error: (error as Error).message
        });
      }

      return null;
    },

    async evaluateLocalAuthorityPermission(
      this: ReplyPoliciesServiceThis,
      ctx: ReplyPoliciesContext,
      // eslint-disable-next-line @typescript-eslint/no-unused-vars -- replyObject is passed though unused here
      { parentObject, replyObject, replyActorUri, authorityUri }: PermissionInput
    ) {
      if (isMentionedActor(parentObject, replyActorUri)) {
        return { accepted: true, reason: 'mentioned_actor' };
      }

      const canReplyState = extractCanReplyState(parentObject);
      if (!canReplyState.isSet) {
        return { accepted: true, reason: 'no_policy' };
      }

      if (canReplyState.values.includes(AS_PUBLIC)) {
        return { accepted: true, reason: 'public_replies' };
      }

      if (canReplyState.values.includes(replyActorUri)) {
        return { accepted: true, reason: 'direct_actor_allowed' };
      }

      for (const collectionUri of canReplyState.values) {
        if (!collectionUri || collectionUri === AS_PUBLIC || collectionUri === replyActorUri) continue;
        try {
          const isIncluded = await ctx.call('activitypub.collection.includes', {
            collectionUri,
            itemUri: replyActorUri
          });
          if (isIncluded) {
            return { accepted: true, reason: 'collection_member' };
          }
        } catch (error) {
          this.logger.debug('[reply-policies] collection.includes failed', {
            collectionUri,
            itemUri: replyActorUri,
            error: (error as Error).message
          });
        }
      }

      if (!authorityUri && canReplyState.isSet) {
        return { accepted: false, reason: 'missing_authority' };
      }

      return { accepted: false, reason: canReplyState.values.length === 0 ? 'replies_disabled' : 'permission_denied' };
    },

    /**
     * Whether a reply to a post of this provider is let in by the post's own reply policy. Its collections are on the
     * author's Pod; one that can't be read throws, so that nobody is turned away, or let in, by a failed lookup.
     */
    async interactionVerdict(
      this: ReplyPoliciesServiceThis,
      ctx: ReplyPoliciesContext,
      { parentObject, policy, replyActorUri, authorityUri }: InteractionInput
    ) {
      const standing = replyStandingOf(parentObject, policy, replyActorUri);
      if (standing.kind === 'allowed') return { accepted: true, reason: standing.reason };
      for (const collectionUri of standing.collections) {
        if (!authorityUri || !isInPodOf(collectionUri, authorityUri)) continue;
        // eslint-disable-next-line no-await-in-loop
        if (await ctx.call('activitypub.collection.includes', { collectionUri, itemUri: replyActorUri })) {
          return { accepted: true, reason: 'collection_member' };
        }
      }
      return { accepted: false, reason: 'permission_denied' };
    },

    /**
     * A reply, received here, to a post of another server whose author limits who may reply: let in when the policy
     * names its author, or when it carries the post's author's approval (GoToSocial's ReplyAuthorization), fetched
     * from that author's server.
     */
    async validateAuthorizedReply(
      this: ReplyPoliciesServiceThis,
      ctx: ReplyPoliciesContext,
      {
        parentObject,
        policy,
        replyObject,
        replyActorUri,
        authorityUri
      }: InteractionInput & { replyObject: ApObject | null }
    ) {
      const standing = replyStandingOf(parentObject, policy, replyActorUri);
      if (standing.kind === 'allowed') return { accepted: true, reason: standing.reason };
      const authorizationUri = replyAuthorizationUriOf(replyObject);
      if (!authorizationUri || !authorityUri || !sameOrigin(authorizationUri, authorityUri)) {
        return { accepted: false, reason: 'missing_reply_approval' };
      }
      // From its server, never from a copy kept here: an activity that embeds a document under this id could have
      // put one there.
      const authorization = await ctx
        .call<unknown>('ldp.remote.get', {
          resourceUri: authorizationUri,
          accept: MIME_TYPES.JSON,
          webId: 'system',
          strategy: 'networkOnly'
        })
        .catch(() => null);
      const replyObjectUri = getReplyObjectUri(replyObject);
      const valid =
        replyObjectUri !== null &&
        isReplyAuthorizationFor(authorization, {
          authorizationUri,
          authorUri: authorityUri,
          replyUri: replyObjectUri,
          postNames: namesOfPost(parentObject, getInReplyToUri(replyObject))
        });
      return valid
        ? { accepted: true, reason: 'valid_reply_approval' }
        : { accepted: false, reason: 'invalid_reply_approval' };
    },

    /**
     * Whether an account of this provider may reply to another server's post. Its followers and following lists are not
     * read there: the account's own lists say the same. What can't be told is let through, for that server to decide.
     */
    async mayReplyElsewhere(
      this: ReplyPoliciesServiceThis,
      ctx: ReplyPoliciesContext,
      { parentObject, policy, replyActorUri, authorityUri }: InteractionInput
    ) {
      const standing = replyStandingOf(parentObject, policy, replyActorUri);
      if (standing.kind === 'allowed') return { accepted: true, reason: standing.reason };
      if (standing.manual.some(uri => isPublicAddress(uri) || uri === replyActorUri)) {
        return { accepted: true, reason: 'author_decides' };
      }
      const own = replyActorUri.replace(/\/+$/, '');
      for (const uri of [...standing.collections, ...standing.manual]) {
        // The account follows the author when it is in their followers; the author follows it when it has them as follower.
        const mirror = /\/followers\/?$/.test(uri) ? 'following' : /\/following\/?$/.test(uri) ? 'followers' : null;
        if (!mirror) {
          // Someone else the post mentions; or a list whose members only that server knows.
          if (isMentionedActor(parentObject, uri)) continue;
          return { accepted: true, reason: 'permission_unknown' };
        }
        if (!authorityUri) return { accepted: true, reason: 'permission_unknown' };
        // eslint-disable-next-line no-await-in-loop
        if (
          await ctx.call('activitypub.collection.includes', {
            collectionUri: `${own}/${mirror}`,
            itemUri: authorityUri
          })
        ) {
          return { accepted: true, reason: 'collection_member' };
        }
      }
      return { accepted: false, reason: 'permission_denied' };
    },

    async validateThirdPartyReply(
      this: ReplyPoliciesServiceThis,
      ctx: ReplyPoliciesContext,
      { parentObject, replyObject, replyActorUri, authorityUri }: PermissionInput
    ) {
      const canReplyState = extractCanReplyState(parentObject);
      if (!canReplyState.isSet) {
        return { accepted: true, reason: 'no_policy' };
      }

      if (canReplyState.values.includes(AS_PUBLIC)) {
        return { accepted: true, reason: 'public_replies' };
      }

      if (isMentionedActor(parentObject, replyActorUri)) {
        return { accepted: true, reason: 'mentioned_actor' };
      }

      const replyApprovalUri = getReplyApprovalUri(replyObject);
      if (!replyApprovalUri) {
        return { accepted: false, reason: 'missing_reply_approval' };
      }

      const approval = await this.loadObject(ctx, replyApprovalUri, 'system');
      if (!approval) {
        return { accepted: false, reason: 'missing_reply_approval' };
      }

      const replyObjectUri = getReplyObjectUri(replyObject);
      const inReplyTo = getInReplyToUri(replyObject);
      if (!isValidApproveReply(approval, { authorityUri, replyObjectUri, inReplyTo })) {
        return { accepted: false, reason: 'invalid_reply_approval' };
      }

      return { accepted: true, reason: 'valid_reply_approval' };
    },

    async ensureRepliesCollection(
      this: ReplyPoliciesServiceThis,
      ctx: ReplyPoliciesContext,
      parentObject: ApObject,
      parentObjectUri: string | null | undefined
    ) {
      const existingCollectionUri = this.getRepliesCollectionUri(parentObject);
      const isLocalParent = !!parentObjectUri && !!CONFIG.BASE_URL && parentObjectUri.startsWith(CONFIG.BASE_URL);
      // A local post advertises `${post}/replies` from creation (FEP-7458), but the collection is made
      // on the first reply. Only that URI may still be missing, so only it goes through
      // createAndAttachCollection, which returns it as is when it already exists.
      const lazyCollectionUri = isLocalParent ? `${parentObjectUri!.replace(/\/+$/, '')}/replies` : null;
      if (existingCollectionUri && existingCollectionUri !== lazyCollectionUri) {
        return existingCollectionUri;
      }

      if (!isLocalParent) {
        return existingCollectionUri;
      }

      try {
        return await ctx.call<string | null>('activitypub.collections-registry.createAndAttachCollection', {
          objectUri: parentObjectUri,
          collection: this.settings.replyCollectionOptions
        });
      } catch (error) {
        this.logger.debug('[reply-policies] createAndAttachCollection failed', {
          parentObjectUri,
          error: (error as Error).message
        });
        return null;
      }
    },

    async emitApproveReply(
      this: ReplyPoliciesServiceThis,
      ctx: ReplyPoliciesContext,
      { activity, authorityUri, parentObjectUri, replyActorUri }: ReplyDecisionInput
    ) {
      const replyObject = getActivityObject(activity);
      const replyObjectUri = getReplyObjectUri(replyObject);
      if (!authorityUri || !replyActorUri || !replyObjectUri || !parentObjectUri) return null;

      const authority = await ctx.call<ApObject | null>('activitypub.actor.get', { actorUri: authorityUri });
      if (!authority || !normalizeIri(authority.outbox)) return null;

      const parentObject: ApObject = (await this.loadObject(ctx, parentObjectUri, 'system')) || {};
      const repliesCollectionUri = await this.ensureRepliesCollection(ctx, parentObject, parentObjectUri);
      if (!repliesCollectionUri) return null;

      await ctx.call('activitypub.collection.add', {
        collectionUri: repliesCollectionUri,
        itemUri: replyObjectUri
      });

      const recipients = buildReplyDecisionRecipients(parentObject, replyActorUri);
      const activityToSend = {
        '@context': ensureReplyPolicyContext(parentObject['@context']),
        type: 'Add',
        actor: authorityUri,
        object: replyObjectUri,
        target: repliesCollectionUri,
        ...recipients
      };

      return ctx.call('activitypub.outbox.post', {
        collectionUri: authority.outbox,
        ...activityToSend
      });
    },

    async emitRejectReply(
      this: ReplyPoliciesServiceThis,
      ctx: ReplyPoliciesContext,
      { activity, authorityUri, replyActorUri }: ReplyDecisionInput
    ) {
      const replyObject = getActivityObject(activity);
      const replyObjectUri = getReplyObjectUri(replyObject);
      const parentObjectUri = getInReplyToUri(replyObject);
      if (!authorityUri || !replyObjectUri) return null;

      const authority = await ctx
        .call<ApObject | null>('activitypub.actor.get', { actorUri: authorityUri })
        .catch(() => null);
      if (!authority || !normalizeIri(authority.outbox)) return null;

      const parentObject: ApObject = parentObjectUri
        ? (await this.loadObject(ctx, parentObjectUri, 'system')) || {}
        : {};
      const repliesCollectionUri = await this.ensureRepliesCollection(ctx, parentObject, parentObjectUri);
      if (repliesCollectionUri) {
        await ctx
          .call('activitypub.collection.remove', {
            collectionUri: repliesCollectionUri,
            itemUri: replyObjectUri
          })
          .catch(() => null);
      }

      const activityToSend = {
        '@context': ensureReplyPolicyContext(parentObject['@context']),
        type: 'Remove',
        actor: authorityUri,
        object: replyObjectUri,
        ...(repliesCollectionUri ? { target: repliesCollectionUri } : {}),
        ...(replyActorUri ? { to: replyActorUri } : {})
      };

      return ctx.call('activitypub.outbox.post', {
        collectionUri: authority.outbox,
        ...activityToSend
      });
    },

    getRepliesCollectionUri(object: ApObject | null | undefined) {
      return normalizeIri(object?.replies || object?.['as:replies'] || object?.[REPLIES_PREDICATE]);
    }
  }
};

// Moleculer's service loader reads the default export.
export default ReplyPoliciesService;
