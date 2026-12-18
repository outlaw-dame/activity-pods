/**
 * Internal MLS API: what the federation sidecar reads to serve an actor's end-to-end encrypted DM collections
 * (MLS in ActivityPub) at their public URIs, from the Pod that keeps them (services/activitypub-mls.service.mts).
 *
 *   GET /api/internal/mls-keys/key-packages?actorIdentifier={username}[&limit][&cursor]
 *     → { actorUri, items: [KeyPackage...], next }   (sidecar: GET /users/:id/keyPackages, public)
 *   GET /api/internal/mls-messages/messages?actorIdentifier={username}[&limit][&cursor]
 *     → { actorUri, items: [Create{PrivateMessage}...], next }   (sidecar: GET /users/:id/messages, owner only)
 *
 * Items are newest first; `next` is the cursor of the following page, or null. There is no write route: a device
 * publishes a KeyPackage or sends a message by posting to its outbox, and a message from another server arrives
 * by delivery to the inbox, like any other activity, so every write goes through the same checks.
 *
 * The bearer token must match ACTIVITYPODS_TOKEN (the secret every internal sidecar → backend API uses).
 */
import crypto from 'crypto';
import moleculerWeb from 'moleculer-web';

interface WebErrorsUsed {
  UnAuthorizedError: new (type: string, data: unknown, message: string) => Error;
  ERR_INVALID_TOKEN: string;
}
interface MlsApiContext {
  params?: Record<string, unknown>;
  meta: {
    queryString?: Record<string, unknown>;
    $statusCode?: number;
    $responseHeaders?: Record<string, string>;
  };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
interface MlsApiRequest {
  headers: { authorization?: string; Authorization?: string };
}
interface MlsApiServiceThis {
  settings: { auth: { bearerToken: string } };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: {
    info: (message: string) => void;
    warn: (message: string) => void;
    error: (message: string, detail: Record<string, unknown>) => void;
  };
  routeHook: (bearerToken: string) => (ctx: MlsApiContext, route: unknown, req: MlsApiRequest) => void;
  listFor: (ctx: MlsApiContext, action: string) => Promise<unknown>;
}

const { Errors: WebErrors } = moleculerWeb as unknown as { Errors: WebErrorsUsed };

export function parseBearerToken(authHeader: unknown): string {
  if (!authHeader || typeof authHeader !== 'string') return '';
  if (!authHeader.toLowerCase().startsWith('bearer ')) return '';
  return authHeader.slice(7).trim();
}

export function safeTokenEquals(expected: unknown, provided: unknown): boolean {
  if (typeof expected !== 'string' || typeof provided !== 'string' || !expected || !provided) return false;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(provided, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function param(ctx: MlsApiContext, name: string): string {
  const value = ctx.params?.[name] ?? ctx.meta.queryString?.[name];
  return value === undefined || value === null ? '' : String(value).trim();
}

export const InternalMlsApiService = {
  name: 'internal-mls-api',
  dependencies: ['api', 'activitypub.mls', 'auth.account'],
  settings: {
    auth: {
      bearerToken: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || ''
    }
  },

  async started(this: MlsApiServiceThis) {
    const bearerToken = this.settings.auth.bearerToken;
    if (!bearerToken) this.logger.warn('[MlsApi] No internal bearer token configured; all requests will be rejected');
    const common = {
      authorization: false,
      authentication: false,
      bodyParsers: { json: false, urlencoded: false },
      onBeforeCall: this.routeHook(bearerToken)
    };
    await this.broker.call('api.addRoute', {
      route: {
        ...common,
        name: 'mls-keys-internal',
        path: '/api/internal/mls-keys',
        aliases: { 'GET /key-packages': 'internal-mls-api.getKeyPackages' }
      },
      toBottom: false
    });
    await this.broker.call('api.addRoute', {
      route: {
        ...common,
        name: 'mls-messages-internal',
        path: '/api/internal/mls-messages',
        aliases: { 'GET /messages': 'internal-mls-api.getMessages' }
      },
      toBottom: false
    });
    this.logger.info(
      '[MlsApi] Internal routes: /api/internal/mls-keys/key-packages, /api/internal/mls-messages/messages'
    );
  },

  actions: {
    getKeyPackages: {
      handler(this: MlsApiServiceThis, ctx: MlsApiContext) {
        return this.listFor(ctx, 'activitypub.mls.listKeyPackages');
      }
    },
    getMessages: {
      handler(this: MlsApiServiceThis, ctx: MlsApiContext) {
        return this.listFor(ctx, 'activitypub.mls.listMessages');
      }
    }
  },

  methods: {
    routeHook(bearerToken: string) {
      return (ctx: MlsApiContext, _route: unknown, req: MlsApiRequest) => {
        const token = parseBearerToken((req.headers.authorization || req.headers.Authorization || '').trim());
        if (!safeTokenEquals(bearerToken, token)) {
          throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
        }
        ctx.meta.$responseHeaders = {
          ...(ctx.meta.$responseHeaders || {}),
          'Cache-Control': 'no-store',
          Pragma: 'no-cache',
          'X-Content-Type-Options': 'nosniff'
        };
      };
    },

    async listFor(this: MlsApiServiceThis, ctx: MlsApiContext, action: string) {
      const actorIdentifier = param(ctx, 'actorIdentifier');
      if (!actorIdentifier) {
        ctx.meta.$statusCode = 400;
        return { error: 'invalid_request', message: 'actorIdentifier is required' };
      }
      const limitRaw = param(ctx, 'limit');
      const limit = limitRaw ? Number(limitRaw) : undefined;
      if (limit !== undefined && (!Number.isInteger(limit) || limit < 1)) {
        ctx.meta.$statusCode = 400;
        return { error: 'invalid_request', message: 'limit must be a positive integer' };
      }
      const cursor = param(ctx, 'cursor') || undefined;

      let account: { webId?: string } | null | undefined;
      try {
        account = await ctx.call('auth.account.findByUsername', { username: actorIdentifier });
      } catch {
        account = null;
      }
      if (!account?.webId) {
        ctx.meta.$statusCode = 404;
        return { error: 'not_found', message: 'Actor not found' };
      }

      try {
        const page = await ctx.call<{ items: unknown[]; next: string | null }>(action, {
          actorUri: account.webId,
          ...(limit !== undefined ? { limit } : {}),
          ...(cursor ? { cursor } : {})
        });
        ctx.meta.$statusCode = 200;
        return { actorUri: account.webId, items: page.items, next: page.next };
      } catch (err) {
        if ((err as { code?: number }).code === 400) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'Invalid cursor' };
        }
        this.logger.error('[MlsApi] listing failed', {
          action,
          actorIdentifier,
          error: err instanceof Error ? err.message : String(err)
        });
        ctx.meta.$statusCode = 500;
        return { error: 'internal_error', message: 'Failed to list the collection' };
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default InternalMlsApiService;
