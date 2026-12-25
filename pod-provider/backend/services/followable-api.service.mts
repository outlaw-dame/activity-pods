import moleculer from 'moleculer';
import { FOLLOWABLE_ERRORS } from '../utils/followable.mts';
import { resolveActingAccount, type ActingAccountContext } from '../utils/app-acting-account.mts';

const { MoleculerError } = moleculer.Errors;

/** The fields of an error from the followable service that toApiError reads. */
interface FollowableError {
  code?: unknown;
  type?: unknown;
  message?: string;
}
/** The parameters both actions take. */
interface FollowableApiParams {
  objectUri?: string;
  object?: Record<string, unknown>;
  recursionLimit?: number;
  requireFollowersCollection?: boolean;
}
/** The parts of a Moleculer Context the actions use. */
interface FollowableApiContext {
  params: FollowableApiParams;
  meta: { webId?: string; impersonatedUser?: string; $statusCode?: number };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
/** The parts of the service the actions and started() use. */
interface FollowableApiServiceThis {
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: { info: (message: string) => void };
  toApiError: (error: unknown) => InstanceType<typeof MoleculerError>;
}

/** The local account a followable request acts for (see utils/app-acting-account.mts). */
function actingAccount(ctx: FollowableApiContext): Promise<string> {
  return resolveActingAccount(ctx as unknown as ActingAccountContext, String(process.env.SEMAPPS_HOME_URL || ''));
}

export const FollowableApiService = {
  name: 'followable-api',
  dependencies: ['api', 'followable'],

  async started(this: FollowableApiServiceThis) {
    await this.broker.call('api.addRoute', {
      route: {
        path: '/api/followable',
        authorization: true,
        authentication: true,
        bodyParsers: { json: { strict: false } },
        aliases: {
          'POST /follow': 'followable-api.follow',
          'POST /resolve': 'followable-api.resolve'
        }
      },
      toBottom: false
    });

    this.logger.info('[FollowableApi] Routes POST /api/followable/follow and /api/followable/resolve registered');
  },

  actions: {
    resolve: {
      params: {
        objectUri: { type: 'string', optional: true },
        object: { type: 'object', optional: true },
        recursionLimit: { type: 'number', integer: true, optional: true, convert: true, min: 0 },
        requireFollowersCollection: { type: 'boolean', optional: true }
      },
      async handler(this: FollowableApiServiceThis, ctx: FollowableApiContext) {
        try {
          return await ctx.call('followable.resolveTarget', {
            objectUri: ctx.params.objectUri,
            object: ctx.params.object,
            recursionLimit: ctx.params.recursionLimit,
            requireFollowersCollection: ctx.params.requireFollowersCollection,
            // An app's lookup is made as the user behind its token; anyone else's as themselves.
            webId: ctx.meta.impersonatedUser ? await actingAccount(ctx) : ctx.meta.webId
          });
        } catch (error) {
          throw this.toApiError(error);
        }
      }
    },

    follow: {
      params: {
        objectUri: { type: 'string', optional: true },
        object: { type: 'object', optional: true },
        recursionLimit: { type: 'number', integer: true, optional: true, convert: true, min: 0 },
        requireFollowersCollection: { type: 'boolean', optional: true }
      },
      async handler(this: FollowableApiServiceThis, ctx: FollowableApiContext) {
        // The account that follows: the caller, or the user behind an app's token (never the app itself).
        let followerActorUri: string;
        try {
          followerActorUri = await actingAccount(ctx);
        } catch (error) {
          const code = (error as { code?: unknown }).code;
          if (code === 401) throw new MoleculerError('Authentication required to follow objects', 401, 'UNAUTHORIZED');
          throw error;
        }

        try {
          const result = await ctx.call('followable.followObject', {
            followerActorUri,
            objectUri: ctx.params.objectUri,
            object: ctx.params.object,
            recursionLimit: ctx.params.recursionLimit,
            requireFollowersCollection: ctx.params.requireFollowersCollection,
            webId: followerActorUri
          });

          ctx.meta.$statusCode = 202;
          return result;
        } catch (error) {
          throw this.toApiError(error);
        }
      }
    }
  },

  methods: {
    toApiError(error: FollowableError | null | undefined) {
      const code = error?.code;
      if (code === FOLLOWABLE_ERRORS.OBJECT_HAS_UNKNOWN_FOLLOWERS_COLLECTION) {
        return new MoleculerError(error!.message as string, 409, code);
      }
      if (code === FOLLOWABLE_ERRORS.MAX_RECURSION_LIMIT) {
        return new MoleculerError(error!.message as string, 422, code);
      }
      if (code === FOLLOWABLE_ERRORS.TARGET_NOT_RESOLVABLE) {
        return new MoleculerError(error!.message as string, 404, code);
      }

      const statusCode = Number.isFinite(Number(error?.code)) ? Number(error!.code) : 500;
      const type = typeof error?.type === 'string' ? error.type : 'FOLLOWABLE_API_ERROR';
      return new MoleculerError(error?.message || 'Unable to process follow request', statusCode, type);
    }
  }
};

// Moleculer's service loader reads the default export.
export default FollowableApiService;
