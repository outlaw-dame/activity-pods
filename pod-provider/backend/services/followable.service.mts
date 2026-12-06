import { MIME_TYPES } from '@semapps/mime-types';
import {
  FOLLOWABLE_ERRORS,
  firstIri,
  getObjectType,
  isActorType,
  normalizeRecursionLimit,
  resolveFollowDeliveryTarget,
  type FollowDeliveryTarget
} from '../utils/followable.mts';

/** An ActivityPub object or actor, as the handlers read it. */
type ApObject = Record<string, unknown>;
/** An Error carrying a followable error code. */
interface CodedError extends Error {
  code?: string;
}
/** The parameters of the actions. */
interface FollowableParams {
  objectUri?: string;
  object?: ApObject;
  recursionLimit?: number;
  requireFollowersCollection?: boolean;
  webId?: string;
  followerActorUri: string;
  activity: ApObject;
}
/** The parts of a Moleculer Context the actions and the methods use. */
interface FollowableContext {
  params: FollowableParams;
  call: <T = unknown>(action: string, params: object) => Promise<T>;
}
/** What the resolveTarget method takes. */
interface ResolveTargetInput {
  objectUri?: string | null;
  object?: ApObject | null;
  recursionLimit?: number;
  requireFollowersCollection?: boolean;
  webId?: string;
}
/** The parts of the service the actions and the methods use. */
interface FollowableServiceThis {
  logger: { debug: (message: string, detail: Record<string, unknown>) => void };
  resolveTarget: (ctx: FollowableContext, input: ResolveTargetInput) => Promise<FollowDeliveryTarget>;
  loadObject: (ctx: FollowableContext, resourceUri: unknown, webId?: string) => Promise<ApObject | null>;
  buildFollowObjectPayload: (
    targetObject: ApObject | null,
    resolved: FollowDeliveryTarget,
    fallbackObjectId: unknown
  ) => string | Record<string, string>;
  extractFollowObjectReference: (activity: unknown) => { objectUri: string | null; object: ApObject | null };
  toActivityPubDeliveryTarget: (resolved: FollowDeliveryTarget) => {
    actor: string;
    targetDomain: string;
    recipients: string[];
  };
}

const normalizeIri = (value: unknown) => {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
};

export const FollowableService = {
  name: 'followable',

  actions: {
    resolveTarget: {
      params: {
        objectUri: { type: 'string', optional: true },
        object: { type: 'object', optional: true },
        recursionLimit: { type: 'number', integer: true, optional: true, convert: true, min: 0 },
        requireFollowersCollection: { type: 'boolean', optional: true },
        webId: { type: 'string', optional: true }
      },
      async handler(this: FollowableServiceThis, ctx: FollowableContext) {
        const { objectUri, object, recursionLimit, requireFollowersCollection, webId } = ctx.params;
        const resolved = await this.resolveTarget(ctx, {
          objectUri,
          object,
          recursionLimit,
          requireFollowersCollection,
          webId
        });

        return {
          success: true,
          ...resolved
        };
      }
    },

    followObject: {
      params: {
        followerActorUri: { type: 'string' },
        objectUri: { type: 'string', optional: true },
        object: { type: 'object', optional: true },
        recursionLimit: { type: 'number', integer: true, optional: true, convert: true, min: 0 },
        requireFollowersCollection: { type: 'boolean', optional: true },
        webId: { type: 'string', optional: true }
      },
      async handler(this: FollowableServiceThis, ctx: FollowableContext) {
        const { followerActorUri, objectUri, object, recursionLimit, requireFollowersCollection, webId } = ctx.params;
        const targetObject = object || (await this.loadObject(ctx, objectUri, webId));
        const resolved = await this.resolveTarget(ctx, {
          objectUri,
          object: targetObject,
          recursionLimit,
          requireFollowersCollection,
          webId
        });

        const follower = await ctx.call<ApObject | null>('activitypub.actor.get', { actorUri: followerActorUri });
        if (!follower || !normalizeIri(follower.outbox)) {
          const error: CodedError = new Error(`Follower actor outbox is not available for ${followerActorUri}`);
          error.code = FOLLOWABLE_ERRORS.TARGET_NOT_RESOLVABLE;
          throw error;
        }

        const objectId = resolved.objectId || normalizeIri(objectUri) || resolved.recipientUri;
        const followObject = this.buildFollowObjectPayload(targetObject, resolved, objectId);

        const result = await ctx.call('activitypub.outbox.post', {
          collectionUri: follower.outbox,
          type: 'Follow',
          actor: followerActorUri,
          object: followObject,
          to: resolved.recipientUri
        });

        return {
          success: true,
          followActivity: result,
          resolved
        };
      }
    },

    resolveFollowActivityDelivery: {
      params: {
        activity: { type: 'object' },
        recursionLimit: { type: 'number', integer: true, optional: true, convert: true, min: 0 },
        requireFollowersCollection: { type: 'boolean', optional: true },
        webId: { type: 'string', optional: true }
      },
      async handler(this: FollowableServiceThis, ctx: FollowableContext) {
        const { activity, recursionLimit, requireFollowersCollection, webId } = ctx.params;
        const activityType = activity && typeof activity === 'object' ? activity.type || activity['@type'] : null;
        if (activityType !== 'Follow') {
          const error: CodedError = new Error('Activity must be a Follow to resolve followable delivery');
          error.code = FOLLOWABLE_ERRORS.TARGET_NOT_RESOLVABLE;
          throw error;
        }

        const { objectUri, object } = this.extractFollowObjectReference(activity);
        const resolved = await this.resolveTarget(ctx, {
          objectUri,
          object,
          recursionLimit,
          requireFollowersCollection,
          webId
        });

        return {
          success: true,
          resolved,
          delivery: this.toActivityPubDeliveryTarget(resolved)
        };
      }
    }
  },

  methods: {
    async resolveTarget(
      this: FollowableServiceThis,
      ctx: FollowableContext,
      { objectUri, object, recursionLimit, requireFollowersCollection, webId }: ResolveTargetInput
    ) {
      const targetObject = object || (await this.loadObject(ctx, objectUri, webId));

      return resolveFollowDeliveryTarget(targetObject, async (uri: string) => this.loadObject(ctx, uri, webId), {
        recursionLimit: normalizeRecursionLimit(recursionLimit),
        requireFollowersCollection
      });
    },

    extractFollowObjectReference(activity: unknown) {
      const followObject = activity && typeof activity === 'object' ? (activity as ApObject).object : null;
      if (followObject && typeof followObject === 'object' && !Array.isArray(followObject)) {
        return {
          objectUri: firstIri((followObject as ApObject).id) || firstIri((followObject as ApObject)['@id']) || null,
          object: followObject as ApObject
        };
      }

      return {
        objectUri: normalizeIri(followObject),
        object: null
      };
    },

    buildFollowObjectPayload(targetObject: ApObject | null, resolved: FollowDeliveryTarget, fallbackObjectId: unknown) {
      const objectId = resolved.objectId || normalizeIri(fallbackObjectId) || null;
      if (!targetObject || !objectId) {
        return objectId || resolved.recipientUri;
      }

      const objectType = getObjectType(targetObject);
      if (isActorType(objectType)) {
        return objectId;
      }

      const payload: Record<string, string> = { id: objectId };
      if (objectType) payload.type = objectType;
      if (resolved.followersUri) payload.followers = resolved.followersUri;

      const inboxUri = firstIri(targetObject.inbox);
      if (inboxUri) payload.inbox = inboxUri;

      const attributedTo = firstIri(targetObject.attributedTo);
      if (attributedTo) payload.attributedTo = attributedTo;

      if (Object.keys(payload).length === 1) {
        return objectId;
      }

      return payload;
    },

    toActivityPubDeliveryTarget(resolved: FollowDeliveryTarget) {
      const inboxUrl = normalizeIri(resolved.inboxUri);
      if (!inboxUrl) {
        const error: CodedError = new Error('Follow target inbox is not resolvable');
        error.code = FOLLOWABLE_ERRORS.TARGET_NOT_RESOLVABLE;
        throw error;
      }

      return {
        actor: resolved.recipientUri,
        targetDomain: new URL(inboxUrl).hostname,
        recipients: [inboxUrl]
      };
    },

    async loadObject(this: FollowableServiceThis, ctx: FollowableContext, resourceUri: unknown, webId?: string) {
      const uri = normalizeIri(resourceUri);
      if (!uri) return null;

      // Keep remote cache fresh before reading JSON representation.
      try {
        await ctx.call('ldp.remote.store', {
          resourceUri: uri,
          webId: webId || 'system'
        });
      } catch (error) {
        this.logger.debug('[followable] remote store skipped', { resourceUri: uri, error: (error as Error).message });
      }

      try {
        const resource = await ctx.call<ApObject | null>('ldp.resource.get', {
          resourceUri: uri,
          accept: MIME_TYPES.JSON,
          webId: webId || 'system'
        });
        if (resource && typeof resource === 'object') {
          return resource;
        }
      } catch (error) {
        this.logger.debug('[followable] ldp.resource.get failed', {
          resourceUri: uri,
          error: (error as Error).message
        });
      }

      try {
        const actor = await ctx.call<ApObject | null>('activitypub.actor.get', { actorUri: uri });
        if (actor && typeof actor === 'object') {
          return actor;
        }
      } catch (error) {
        this.logger.debug('[followable] activitypub.actor.get failed', {
          resourceUri: uri,
          error: (error as Error).message
        });
      }

      return null;
    }
  }
};

// Moleculer's service loader reads the default export.
export default FollowableService;
