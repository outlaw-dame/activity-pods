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
/** The parts of a Moleculer Context the route hook, the action and the methods use. */
interface FollowersSyncV2Context {
  params?: { actorIdentifier?: unknown; baseUri?: unknown };
  meta: {
    queryString?: { actorIdentifier?: unknown; baseUri?: unknown };
    $statusCode?: number;
    $responseHeaders?: Record<string, string>;
  };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the HTTP request the route hook reads. */
interface FollowersSyncV2Request {
  headers: { authorization?: string; Authorization?: string };
}
/** The parts of the service the lifecycle handler, the action and the methods use. */
interface FollowersSyncV2ServiceThis {
  settings: { auth: { bearerToken: string }; routePath: string };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: {
    info: (message: string) => void;
    warn: (message: string) => void;
    error: (message: string, detail: Record<string, unknown>) => void;
    debug: (message: string, detail: Record<string, unknown>) => void;
  };
  parseBearerToken: (header: unknown) => string;
  safeTokenEquals: (expected: string, actual: string) => boolean;
  normalizeServerBaseUri: (value: unknown) => string | null;
  serverBaseUriForActor: (actorUri: unknown) => string | null;
  findActorByIdentifier: (
    ctx: FollowersSyncV2Context,
    identifier: string
  ) => Promise<{ followers?: string; [key: string]: unknown } | null>;
}

const { Errors: WebErrors } = moleculerWeb as unknown as { Errors: WebErrorsUsed };

const MAX_PARTIAL_FOLLOWERS = 10_000;
const MAX_PARTIAL_RESPONSE_BYTES = 2 * 1024 * 1024;
const MAX_HTTP_URI_LENGTH = 4096;
const EMPTY_RESPONSE_BYTES = Buffer.byteLength(JSON.stringify({ followers: [] }), 'utf8');

export const InternalFollowersSyncV2ApiService = {
  name: 'internal-followers-sync-v2-api',

  dependencies: ['api', 'activitypub.actor', 'activitypub.follower-server-base-index', 'auth.account'],

  settings: {
    auth: {
      bearerToken: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || ''
    },
    routePath: '/api/internal/followers-sync-v2'
  },

  async started(this: FollowersSyncV2ServiceThis) {
    const bearerToken = this.settings.auth.bearerToken;
    if (!bearerToken) {
      this.logger.warn('[FollowersSyncV2Api] No internal bearer token configured; all requests will be rejected');
    }

    await this.broker.call('api.addRoute', {
      route: {
        name: 'followers-sync-v2-internal',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        onBeforeCall: (ctx: FollowersSyncV2Context, route: unknown, req: FollowersSyncV2Request) => {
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
          'GET /partial-collection': 'internal-followers-sync-v2-api.getPartialCollection'
        }
      },
      toBottom: false
    });

    this.logger.info(
      '[FollowersSyncV2Api] Internal route registered: /api/internal/followers-sync-v2/partial-collection'
    );
  },

  actions: {
    getPartialCollection: {
      async handler(this: FollowersSyncV2ServiceThis, ctx: FollowersSyncV2Context) {
        const actorIdentifier = String(
          ctx.params?.actorIdentifier ?? ctx.meta.queryString?.actorIdentifier ?? ''
        ).trim();
        const requestedBaseUri = String(ctx.params?.baseUri ?? ctx.meta.queryString?.baseUri ?? '').trim();

        if (!actorIdentifier) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'actorIdentifier is required' };
        }

        const baseUri = this.normalizeServerBaseUri(requestedBaseUri);
        if (!baseUri) {
          ctx.meta.$statusCode = 400;
          return {
            error: 'invalid_request',
            message: 'baseUri must be a credential-free HTTP(S) server base URI with root path'
          };
        }

        const actor = await this.findActorByIdentifier(ctx, actorIdentifier);
        if (!actor) {
          ctx.meta.$statusCode = 404;
          return { error: 'not_found', message: `Actor not found: ${actorIdentifier}` };
        }

        if (!actor.followers) {
          ctx.meta.$statusCode = 200;
          return { followers: [] };
        }

        let serverBaseCandidates: unknown;
        try {
          serverBaseCandidates = await ctx.call('activitypub.follower-server-base-index.getForServerBaseUri', {
            collectionUri: actor.followers,
            serverBaseUri: baseUri
          });
        } catch (err) {
          this.logger.error('[FollowersSyncV2Api] partial collection projection failed', {
            actorIdentifier,
            baseUri,
            error: (err as Error).message
          });
          ctx.meta.$statusCode = 500;
          return { error: 'internal_error', message: 'Failed to query follower projection' };
        }

        if (!Array.isArray(serverBaseCandidates)) {
          ctx.meta.$statusCode = 500;
          return { error: 'internal_error', message: 'Follower projection returned invalid data' };
        }

        const followers: unknown[] = [];
        const seen = new Set<unknown>();
        let responseBytes = EMPTY_RESPONSE_BYTES;
        for (const candidate of serverBaseCandidates) {
          const candidateBaseUri = this.serverBaseUriForActor(candidate);
          if (candidateBaseUri === null || candidateBaseUri !== baseUri) {
            ctx.meta.$statusCode = 500;
            return {
              error: 'internal_error',
              message: 'Follower projection returned an invalid server-base candidate'
            };
          }
          if (seen.has(candidate)) continue;

          const encodedCandidateBytes = Buffer.byteLength(JSON.stringify(candidate), 'utf8');
          const nextResponseBytes = responseBytes + encodedCandidateBytes + (followers.length > 0 ? 1 : 0);
          if (nextResponseBytes > MAX_PARTIAL_RESPONSE_BYTES) {
            ctx.meta.$statusCode = 503;
            return {
              error: 'collection_too_large',
              message: `Partial followers response exceeds ${MAX_PARTIAL_RESPONSE_BYTES} bytes`
            };
          }

          seen.add(candidate);
          followers.push(candidate);
          responseBytes = nextResponseBytes;
          if (followers.length > MAX_PARTIAL_FOLLOWERS) {
            ctx.meta.$statusCode = 503;
            return {
              error: 'collection_too_large',
              message: `Partial followers collection exceeds ${MAX_PARTIAL_FOLLOWERS} entries`
            };
          }
        }

        this.logger.debug('[FollowersSyncV2Api] getPartialCollection', {
          actorIdentifier,
          baseUri,
          serverBaseCandidateCount: serverBaseCandidates.length,
          partialCount: followers.length,
          responseBytes
        });

        ctx.meta.$statusCode = 200;
        return { followers };
      }
    }
  },

  methods: {
    parseBearerToken(header: unknown) {
      if (typeof header !== 'string') return '';
      const match = header.match(/^Bearer\s+(.+)$/i);
      return match ? (match[1] as string).trim() : '';
    },

    safeTokenEquals(expected: string, actual: string) {
      if (!expected || !actual) return false;
      const expectedBytes = Buffer.from(expected);
      const actualBytes = Buffer.from(actual);
      if (expectedBytes.length !== actualBytes.length) return false;
      return crypto.timingSafeEqual(expectedBytes, actualBytes);
    },

    normalizeServerBaseUri(value: unknown) {
      if (typeof value !== 'string' || !value || value.length > MAX_HTTP_URI_LENGTH) return null;
      try {
        const parsed = new URL(value);
        if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) return null;
        if (parsed.search || parsed.hash || parsed.pathname !== '/') return null;
        return `${parsed.origin}/`;
      } catch {
        return null;
      }
    },

    serverBaseUriForActor(actorUri: unknown) {
      if (typeof actorUri !== 'string' || !actorUri || actorUri.length > MAX_HTTP_URI_LENGTH) return null;
      try {
        const parsed = new URL(actorUri);
        if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) return null;
        return `${parsed.origin}/`;
      } catch {
        return null;
      }
    },

    async findActorByIdentifier(ctx: FollowersSyncV2Context, identifier: string) {
      try {
        const account = (await ctx.call('auth.account.findByUsername', { username: identifier })) as
          | { webId?: string }
          | null
          | undefined;
        if (!account?.webId) return null;
        const actor = await ctx.call('activitypub.actor.get', { actorUri: account.webId });
        return actor || null;
      } catch {
        return null;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default InternalFollowersSyncV2ApiService;
