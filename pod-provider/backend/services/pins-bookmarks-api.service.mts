/**
 * Routes for pinned posts and bookmarks.
 *
 *  - /api/pins and /api/bookmarks, for the signed-in account's own apps.
 *  - /api/internal/atproto-bookmarks, for the federation sidecar, which answers Bluesky's app.bsky.bookmark.* calls
 *    from the same bookmarks. Guarded by the internal bearer token, like the sidecar's other Pod routes.
 */
import crypto from 'crypto';
import moleculer from 'moleculer';
import moleculerWeb from 'moleculer-web';

const { MoleculerError } = moleculer.Errors;

interface WebErrorsUsed {
  UnAuthorizedError: new (type: string, data: unknown, message?: string) => Error;
  ERR_INVALID_TOKEN: string;
}
const { Errors: WebErrors } = moleculerWeb as unknown as { Errors: WebErrorsUsed };

interface RouteRequest {
  headers: Record<string, string | undefined>;
}
interface ApiContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown> & { $statusCode?: number; $responseHeaders?: Record<string, string> };
  call: <T = unknown>(action: string, params?: object, opts?: object) => Promise<T>;
}
interface ApiServiceThis {
  settings: { token: string; appPinsPath: string; appBookmarksPath: string; internalBookmarksPath: string };
  broker: { call: (action: string, params?: object) => Promise<unknown> };
  logger: { warn: (...args: unknown[]) => void };
  requireWebId: (ctx: ApiContext) => string;
  requireLocalAccount: (ctx: ApiContext) => Promise<string | null>;
}

export function parseBearerToken(authHeader: unknown): string | null {
  const match = /^Bearer\s+(\S+)$/iu.exec(String(authHeader || '').trim());
  return match?.[1] ?? null;
}

export function safeTokenEquals(expected: unknown, provided: unknown): boolean {
  if (!expected || !provided) return false;
  const a = Buffer.from(String(expected), 'utf8');
  const b = Buffer.from(String(provided), 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function isHttpUri(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 2048) return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' || url.protocol === 'http:';
  } catch {
    return false;
  }
}

/** An error the sidecar can map to an XRPC error: 400 InvalidRequest for bad input, the rest as they are. */
function internalError(ctx: ApiContext, error: unknown) {
  const code = Number((error as { code?: number })?.code) || 500;
  ctx.meta.$statusCode = code >= 400 && code < 600 ? code : 500;
  return {
    error: code === 400 ? 'InvalidRequest' : code === 404 ? 'NotFound' : 'InternalServerError',
    message: code < 500 ? (error as Error).message : 'Bookmarks are not available right now'
  };
}

const noStore = (ctx: ApiContext) => {
  ctx.meta.$responseHeaders = {
    ...(ctx.meta.$responseHeaders || {}),
    'Cache-Control': 'no-store',
    Pragma: 'no-cache',
    'X-Content-Type-Options': 'nosniff'
  };
};

const PinsBookmarksApiService = {
  name: 'pins-bookmarks-api',
  dependencies: ['api', 'activitypub.featured', 'activitypub.bookmarks'],
  settings: {
    token: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || '',
    appPinsPath: '/api/pins',
    appBookmarksPath: '/api/bookmarks',
    internalBookmarksPath: '/api/internal/atproto-bookmarks'
  },
  async started(this: ApiServiceThis) {
    for (const [name, path, aliases] of [
      [
        'pins-api',
        this.settings.appPinsPath,
        {
          'GET /': 'pins-bookmarks-api.listPins',
          'POST /': 'pins-bookmarks-api.pin',
          'POST /remove': 'pins-bookmarks-api.unpin'
        }
      ],
      [
        'bookmarks-api',
        this.settings.appBookmarksPath,
        {
          'GET /': 'pins-bookmarks-api.listBookmarks',
          'POST /': 'pins-bookmarks-api.addBookmark',
          'POST /remove': 'pins-bookmarks-api.removeBookmark'
        }
      ]
    ] as const) {
      await this.broker.call('api.addRoute', {
        route: {
          name,
          path,
          authorization: true,
          authentication: true,
          bodyParsers: { json: { strict: true, limit: '8kb' } },
          onBeforeCall: (ctx: ApiContext) => noStore(ctx),
          aliases
        },
        toBottom: false
      });
    }

    const bearerToken = this.settings.token;
    if (!bearerToken)
      this.logger.warn('[pins-bookmarks-api] No internal bearer token: Bluesky bookmark calls are refused');
    await this.broker.call('api.addRoute', {
      route: {
        name: 'atproto-bookmarks-internal',
        path: this.settings.internalBookmarksPath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: true, limit: '8kb' } },
        onBeforeCall: (ctx: ApiContext, route: unknown, req: RouteRequest) => {
          const authHeader = req.headers.authorization || req.headers.Authorization || '';
          if (!safeTokenEquals(bearerToken, parseBearerToken(authHeader))) {
            throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
          }
          noStore(ctx);
        },
        aliases: {
          'POST /list': 'pins-bookmarks-api.internalList',
          'POST /add': 'pins-bookmarks-api.internalAdd',
          'POST /remove': 'pins-bookmarks-api.internalRemove'
        }
      },
      toBottom: false
    });
  },
  actions: {
    listPins: {
      async handler(this: ApiServiceThis, ctx: ApiContext) {
        return ctx.call('activitypub.featured.list', { actorUri: this.requireWebId(ctx) });
      }
    },
    pin: {
      async handler(this: ApiServiceThis, ctx: ApiContext) {
        return ctx.call('activitypub.featured.pin', { actorUri: this.requireWebId(ctx), object: ctx.params.object });
      }
    },
    unpin: {
      async handler(this: ApiServiceThis, ctx: ApiContext) {
        return ctx.call('activitypub.featured.unpin', { actorUri: this.requireWebId(ctx), object: ctx.params.object });
      }
    },
    listBookmarks: {
      async handler(this: ApiServiceThis, ctx: ApiContext) {
        const { limit, cursor } = ctx.params;
        return ctx.call('activitypub.bookmarks.list', {
          actorUri: this.requireWebId(ctx),
          ...(limit !== undefined ? { limit: Number(limit) } : {}),
          ...(typeof cursor === 'string' && cursor ? { cursor } : {})
        });
      }
    },
    addBookmark: {
      async handler(this: ApiServiceThis, ctx: ApiContext) {
        const { uri, cid } = ctx.params;
        return ctx.call('activitypub.bookmarks.add', {
          actorUri: this.requireWebId(ctx),
          uri,
          ...(typeof cid === 'string' && cid ? { cid } : {})
        });
      }
    },
    removeBookmark: {
      async handler(this: ApiServiceThis, ctx: ApiContext) {
        return ctx.call('activitypub.bookmarks.remove', { actorUri: this.requireWebId(ctx), uri: ctx.params.uri });
      }
    },
    internalList: {
      async handler(this: ApiServiceThis, ctx: ApiContext) {
        const actorUri = await this.requireLocalAccount(ctx);
        if (!actorUri) return { error: 'InvalidRequest', message: 'canonicalAccountId is required' };
        const { limit, cursor } = ctx.params;
        try {
          return await ctx.call('activitypub.bookmarks.list', {
            actorUri,
            ...(limit !== undefined ? { limit: Number(limit) } : {}),
            ...(typeof cursor === 'string' && cursor ? { cursor } : {})
          });
        } catch (error) {
          return internalError(ctx, error);
        }
      }
    },
    internalAdd: {
      async handler(this: ApiServiceThis, ctx: ApiContext) {
        const actorUri = await this.requireLocalAccount(ctx);
        if (!actorUri) return { error: 'InvalidRequest', message: 'canonicalAccountId is required' };
        const { uri, cid } = ctx.params;
        try {
          return await ctx.call('activitypub.bookmarks.add', {
            actorUri,
            uri,
            ...(typeof cid === 'string' ? { cid } : {})
          });
        } catch (error) {
          return internalError(ctx, error);
        }
      }
    },
    internalRemove: {
      async handler(this: ApiServiceThis, ctx: ApiContext) {
        const actorUri = await this.requireLocalAccount(ctx);
        if (!actorUri) return { error: 'InvalidRequest', message: 'canonicalAccountId is required' };
        try {
          return await ctx.call('activitypub.bookmarks.remove', { actorUri, uri: ctx.params.uri });
        } catch (error) {
          return internalError(ctx, error);
        }
      }
    }
  },
  methods: {
    requireWebId(ctx: ApiContext) {
      const webId = String(ctx.meta?.webId || '').trim();
      if (!webId || webId === 'anon' || webId === 'system') {
        throw new MoleculerError('Authentication required', 401, 'LOGIN_REQUIRED');
      }
      return webId;
    },
    /** The account the sidecar names, only when it is an account of this provider. */
    async requireLocalAccount(ctx: ApiContext) {
      const webId = ctx.params?.canonicalAccountId;
      if (!isHttpUri(webId)) {
        ctx.meta.$statusCode = 400;
        return null;
      }
      const dataset = await ctx.call<string | null>('auth.account.findDatasetByWebId', { webId }).catch(() => null);
      if (!dataset) {
        ctx.meta.$statusCode = 400;
        return null;
      }
      return webId;
    }
  }
};

export default PinsBookmarksApiService;
export { PinsBookmarksApiService };
