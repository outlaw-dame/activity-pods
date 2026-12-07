import crypto from 'crypto';
import moleculer from 'moleculer';
import moleculerWeb from 'moleculer-web';

/**
 * moleculer-web's errors, as the route hook uses them. Its declarations give UnAuthorizedError two parameters;
 * the hook passes a third, which the constructor ignores.
 */
interface WebErrorsUsed {
  UnAuthorizedError: new (type: string, data: unknown, message: string) => Error;
  ERR_INVALID_TOKEN: string;
}
/** The parts of a Moleculer Context the route hook, the actions and the methods use. */
interface IdentityProjectionApiContext {
  params?: Record<string, unknown>;
  meta: { $statusCode?: number; $responseHeaders?: Record<string, string> };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the HTTP request the route hook reads. */
interface IdentityProjectionApiRequest {
  headers: { authorization?: string; Authorization?: string };
}
/** The parts of the service the lifecycle handler, the actions and the methods use. */
interface IdentityProjectionApiServiceThis {
  settings: { auth: { bearerToken: string }; routePath: string };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: { info: (message: string) => void; warn: (message: string) => void };
  parseBearerToken: (authHeader: unknown) => string | null;
  safeTokenEquals: (expected: unknown, provided: unknown) => boolean;
  setNoStoreHeaders: (ctx: IdentityProjectionApiContext) => void;
  getOptionalQueryValue: (ctx: IdentityProjectionApiContext, key: string, maxLength: number) => string;
  getQueryValue: (ctx: IdentityProjectionApiContext, key: string, maxLength: number) => string;
  respondWithProjectionOr404: (ctx: IdentityProjectionApiContext, projection: unknown) => unknown;
}

const { MoleculerError } = moleculer.Errors;
const { Errors: WebErrors } = moleculerWeb as unknown as { Errors: WebErrorsUsed };

export const InternalIdentityProjectionApiService = {
  name: 'internal-identity-projection-api',
  dependencies: ['api', 'internal-identity-projection', 'internal-identity-changes'],

  settings: {
    auth: {
      bearerToken: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || ''
    },
    routePath: '/api/internal/identity'
  },

  async started(this: IdentityProjectionApiServiceThis) {
    const bearerToken = this.settings.auth.bearerToken;

    if (!bearerToken) {
      this.logger.warn('[IdentityProjectionApi] No internal bearer token configured; all requests will be rejected');
    }

    await this.broker.call('api.addRoute', {
      route: {
        name: 'identity-internal',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: false },
        onBeforeCall: (ctx: IdentityProjectionApiContext, route: unknown, req: IdentityProjectionApiRequest) => {
          const authHeader = req.headers.authorization || req.headers.Authorization || '';
          const token = this.parseBearerToken(authHeader);
          if (!this.safeTokenEquals(bearerToken, token)) {
            throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
          }
        },
        aliases: {
          'GET /by-canonical-account-id': 'internal-identity-projection-api.getByCanonicalAccountId',
          'GET /by-did': 'internal-identity-projection-api.getByDid',
          'GET /by-handle': 'internal-identity-projection-api.getByHandle',
          'GET /changes': 'internal-identity-projection-api.getChanges'
        }
      },
      toBottom: false
    });

    this.logger.info('[IdentityProjectionApi] Internal identity routes registered under /api/internal/identity');
  },

  actions: {
    getByCanonicalAccountId: {
      async handler(this: IdentityProjectionApiServiceThis, ctx: IdentityProjectionApiContext) {
        this.setNoStoreHeaders(ctx);

        const canonicalAccountId = this.getQueryValue(ctx, 'canonicalAccountId', 4096);
        if (!canonicalAccountId) {
          throw new MoleculerError('Missing canonicalAccountId', 400, 'INVALID_INPUT');
        }

        const projection = await ctx.call('internal-identity-projection.getByCanonicalAccountId', {
          canonicalAccountId
        });

        return this.respondWithProjectionOr404(ctx, projection);
      }
    },

    getByDid: {
      async handler(this: IdentityProjectionApiServiceThis, ctx: IdentityProjectionApiContext) {
        this.setNoStoreHeaders(ctx);

        const atprotoDid = this.getQueryValue(ctx, 'did', 512);
        if (!atprotoDid) {
          throw new MoleculerError('Missing did', 400, 'INVALID_INPUT');
        }

        const projection = await ctx.call('internal-identity-projection.getByDid', {
          atprotoDid
        });

        return this.respondWithProjectionOr404(ctx, projection);
      }
    },

    getByHandle: {
      async handler(this: IdentityProjectionApiServiceThis, ctx: IdentityProjectionApiContext) {
        this.setNoStoreHeaders(ctx);

        const atprotoHandle = this.getQueryValue(ctx, 'handle', 253);
        if (!atprotoHandle) {
          throw new MoleculerError('Missing handle', 400, 'INVALID_INPUT');
        }

        const projection = await ctx.call('internal-identity-projection.getByHandle', {
          atprotoHandle: atprotoHandle.toLowerCase()
        });

        return this.respondWithProjectionOr404(ctx, projection);
      }
    },

    getChanges: {
      async handler(this: IdentityProjectionApiServiceThis, ctx: IdentityProjectionApiContext) {
        this.setNoStoreHeaders(ctx);

        const since = this.getOptionalQueryValue(ctx, 'since', 2048);
        const limitRaw = this.getOptionalQueryValue(ctx, 'limit', 16);
        const limit = limitRaw ? Number(limitRaw) : 100;

        if (!Number.isInteger(limit) || limit <= 0 || limit > 500) {
          throw new MoleculerError('Invalid limit', 400, 'INVALID_INPUT');
        }

        return ctx.call('internal-identity-changes.listChanges', {
          since,
          limit
        });
      }
    }
  },

  methods: {
    parseBearerToken(authHeader: unknown) {
      if (!authHeader || typeof authHeader !== 'string') return null;
      const [scheme, token] = authHeader.split(' ');
      if (scheme !== 'Bearer' || !token) return null;
      return token.trim();
    },

    safeTokenEquals(expected: unknown, provided: unknown) {
      if (!expected || !provided) return false;
      const expectedBuffer = Buffer.from(String(expected), 'utf8');
      const providedBuffer = Buffer.from(String(provided), 'utf8');
      if (expectedBuffer.length !== providedBuffer.length) return false;
      return crypto.timingSafeEqual(expectedBuffer, providedBuffer);
    },

    setNoStoreHeaders(ctx: IdentityProjectionApiContext) {
      ctx.meta.$responseHeaders = {
        ...(ctx.meta.$responseHeaders || {}),
        'Cache-Control': 'no-store',
        Pragma: 'no-cache',
        'X-Content-Type-Options': 'nosniff'
      };
    },

    getOptionalQueryValue(ctx: IdentityProjectionApiContext, key: string, maxLength: number) {
      const value = ctx.params?.[key];
      const normalized = Array.isArray(value)
        ? String(value[0] || '').trim()
        : value === null || value === undefined
          ? ''
          : String(value).trim();

      if (!normalized) return '';
      if (normalized.length > maxLength) {
        throw new MoleculerError(`Query parameter "${key}" is too long`, 400, 'INVALID_INPUT');
      }

      return normalized;
    },

    getQueryValue(
      this: IdentityProjectionApiServiceThis,
      ctx: IdentityProjectionApiContext,
      key: string,
      maxLength: number
    ) {
      return this.getOptionalQueryValue(ctx, key, maxLength);
    },

    respondWithProjectionOr404(ctx: IdentityProjectionApiContext, projection: unknown) {
      if (projection) {
        return projection;
      }

      ctx.meta.$statusCode = 404;
      return {
        error: 'not_found',
        message: 'Identity projection not found'
      };
    }
  }
};

// Moleculer's service loader reads the default export.
export default InternalIdentityProjectionApiService;
