import crypto from 'crypto';
import moleculerWeb from 'moleculer-web';

/**
 * moleculer-web's errors, as the route hook uses them. Its declarations give UnAuthorizedError two parameters;
 * the hook passes a third, which the constructor ignores.
 */
interface WebErrorsUsed {
  UnAuthorizedError: new (type: string, data: unknown, message: string) => Error;
  ERR_INVALID_TOKEN: string;
}
/** An ActivityPub actor, as activitypub.actor.get answers. */
interface ActorDocument {
  statusHistory?: unknown;
  [key: string]: unknown;
}
/** The parts of a Moleculer Context the route hook, the actions and the methods use. */
interface InternalActorsApiContext {
  params?: { identifier?: unknown };
  meta: { $statusCode?: number; $responseHeaders?: Record<string, string> };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the HTTP request the route hook reads. */
interface InternalActorsApiRequest {
  headers: { authorization?: string; Authorization?: string };
}
/** The parts of the service the lifecycle handler, the actions and the methods use. */
interface InternalActorsApiServiceThis {
  settings: { auth: { bearerToken: string }; routePath: string };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: {
    info: (message: string) => void;
    warn: (message: string) => void;
    error: (message: string, detail: Record<string, unknown>) => void;
  };
  getIdentifier: (ctx: InternalActorsApiContext) => string;
  findActorByIdentifier: (ctx: InternalActorsApiContext, identifier: string) => Promise<ActorDocument | null>;
  parseBearerToken: (authHeader: unknown) => string | null | undefined;
  safeTokenEquals: (expected: unknown, provided: unknown) => boolean;
}

const { Errors: WebErrors } = moleculerWeb as unknown as { Errors: WebErrorsUsed };

export const InternalActorsApiService = {
  name: 'internal-actors-api',

  dependencies: ['api', 'activitypub.actor', 'activitypub.collection', 'auth.account'],

  settings: {
    auth: {
      bearerToken: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || ''
    },
    routePath: '/api/internal/actors'
  },

  async started(this: InternalActorsApiServiceThis) {
    const bearerToken = this.settings.auth.bearerToken;

    if (!bearerToken) {
      this.logger.warn('[InternalActorsApi] No internal bearer token configured; all requests will be rejected');
    }

    await this.broker.call('api.addRoute', {
      route: {
        name: 'actors-internal',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: false },
        onBeforeCall: (ctx: InternalActorsApiContext, route: unknown, req: InternalActorsApiRequest) => {
          const authHeader = (req.headers.authorization || req.headers.Authorization || '').trim();
          const token = this.parseBearerToken(authHeader);
          if (!this.safeTokenEquals(bearerToken, token)) {
            throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
          }

          ctx.meta.$responseHeaders = {
            ...(ctx.meta.$responseHeaders || {}),
            'Cache-Control': 'no-store',
            Pragma: 'no-cache',
            'X-Content-Type-Options': 'nosniff'
          };
        },
        aliases: {
          'GET /:identifier': 'internal-actors-api.getActorByIdentifier',
          'GET /:identifier/status-history': 'internal-actors-api.getActorStatusHistory'
        }
      },
      toBottom: false
    });

    this.logger.info('[InternalActorsApi] Internal actor routes registered under /api/internal/actors');
  },

  actions: {
    getActorByIdentifier: {
      async handler(this: InternalActorsApiServiceThis, ctx: InternalActorsApiContext) {
        const identifier = this.getIdentifier(ctx);
        if (!identifier) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'identifier is required' };
        }

        const actor = await this.findActorByIdentifier(ctx, identifier);
        if (!actor) {
          ctx.meta.$statusCode = 404;
          return { error: 'not_found', message: `Actor not found: ${identifier}` };
        }

        ctx.meta.$statusCode = 200;
        return actor;
      }
    },

    getActorStatusHistory: {
      async handler(this: InternalActorsApiServiceThis, ctx: InternalActorsApiContext) {
        const identifier = this.getIdentifier(ctx);
        if (!identifier) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'identifier is required' };
        }

        const actor = await this.findActorByIdentifier(ctx, identifier);
        if (!actor) {
          ctx.meta.$statusCode = 404;
          return { error: 'not_found', message: `Actor not found: ${identifier}` };
        }

        const history = actor.statusHistory;
        if (!history) {
          ctx.meta.$statusCode = 404;
          return { error: 'not_found', message: 'Status history not found' };
        }

        if (Array.isArray(history)) {
          ctx.meta.$statusCode = 200;
          return { orderedItems: history };
        }

        if (history && typeof history === 'object') {
          ctx.meta.$statusCode = 200;
          return history;
        }

        if (typeof history !== 'string' || !history.startsWith('http')) {
          ctx.meta.$statusCode = 404;
          return { error: 'not_found', message: 'Status history not found' };
        }

        try {
          const collection = await ctx.call('activitypub.collection.get', {
            resourceUri: history,
            webId: 'system'
          });

          ctx.meta.$statusCode = 200;
          return collection || { orderedItems: [] };
        } catch (error) {
          this.logger.error('[InternalActorsApi] Failed to resolve actor status history', {
            identifier,
            statusHistory: history,
            error: (error as Error).message
          });
          ctx.meta.$statusCode = 500;
          return { error: 'internal_error', message: 'Failed to fetch status history' };
        }
      }
    }
  },

  methods: {
    getIdentifier(ctx: InternalActorsApiContext) {
      const value = ctx.params?.identifier;
      const normalized = Array.isArray(value)
        ? String(value[0] || '').trim()
        : value == null
          ? ''
          : String(value).trim();

      if (!normalized) return '';
      if (!/^[a-zA-Z0-9._-]{1,128}$/.test(normalized)) {
        return '';
      }

      return normalized;
    },

    async findActorByIdentifier(ctx: InternalActorsApiContext, identifier: string) {
      try {
        const account = (await ctx.call('auth.account.findByUsername', { username: identifier })) as
          | { webId?: string }
          | null
          | undefined;
        if (!account?.webId) return null;

        const actor = (await ctx.call('activitypub.actor.get', {
          actorUri: account.webId,
          webId: 'system'
        })) as ActorDocument | null | undefined;
        return actor || null;
      } catch {
        return null;
      }
    },

    parseBearerToken(authHeader: unknown) {
      if (!authHeader || typeof authHeader !== 'string') return null;
      const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
      if (!match) return null;
      return match[1];
    },

    safeTokenEquals(expected: unknown, provided: unknown) {
      if (!expected || !provided) return false;
      const exp = Buffer.from(String(expected), 'utf8');
      const got = Buffer.from(String(provided), 'utf8');
      const maxLen = Math.max(exp.length, got.length);
      const expPadded = Buffer.alloc(maxLen, 0);
      const gotPadded = Buffer.alloc(maxLen, 0);
      exp.copy(expPadded);
      got.copy(gotPadded);
      const lengthMatch = exp.length === got.length;
      const contentMatch = crypto.timingSafeEqual(expPadded, gotPadded);
      return lengthMatch && contentMatch;
    }
  }
};

// Moleculer's service loader reads the default export.
export default InternalActorsApiService;
