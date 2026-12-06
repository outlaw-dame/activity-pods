import crypto from 'crypto';
import moleculerWeb from 'moleculer-web';
import moleculer from 'moleculer';
import { resolveOauthSessionSecret } from '../lib/oauth-session-secret.mts';

/**
 * moleculer-web's errors, as the route hook uses them. Its declarations give UnAuthorizedError two parameters;
 * the hook passes a third, which the constructor ignores.
 */
interface WebErrorsUsed {
  UnAuthorizedError: new (type: string, data: unknown, message: string) => Error;
  ERR_INVALID_TOKEN: string;
}
/** The fields of a decoded token or a resolver answer that can name the principal. */
interface PrincipalCandidate {
  principal?: unknown;
  webId?: unknown;
  webid?: unknown;
  id?: unknown;
}
/** The parts of a Moleculer Context the action and the methods use. */
interface StreamingPrincipalContext {
  params?: {
    authorization?: unknown;
    cookie?: unknown;
    origin?: unknown;
    userAgent?: unknown;
    xForwardedFor?: unknown;
  };
  meta: { $responseHeaders?: Record<string, string> };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
/** The parts of the HTTP request the route hook reads. */
interface StreamingPrincipalRequest {
  headers: { authorization?: string; Authorization?: string };
}
/** The parts of the service the lifecycle handlers, the action and the methods use. */
interface StreamingPrincipalServiceThis {
  settings: {
    auth: {
      bearerToken: string;
      oauthSessionCookieName: string;
      oauthSessionSecret: string;
      cookieResolverAction: string;
      tokenCookieNames: string[];
    };
    routePath: string;
  };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: {
    info: (message: string) => void;
    warn: (message: string, detail?: Record<string, unknown>) => void;
  };
  applyResponseHeaders: (ctx: StreamingPrincipalContext) => void;
  resolvePrincipalFromBearerToken: (
    ctx: StreamingPrincipalContext,
    forwardedAuthorization: string
  ) => Promise<string | null>;
  resolvePrincipalFromCookieAction: (ctx: StreamingPrincipalContext, forwardedCookie: string) => Promise<string | null>;
  resolvePrincipalFromTokenCookie: (ctx: StreamingPrincipalContext, forwardedCookie: string) => Promise<string | null>;
  resolvePrincipalFromOauthSessionCookie: (forwardedCookie: string) => string | null;
}

const { Errors: WebErrors } = moleculerWeb as unknown as { Errors: WebErrorsUsed };
const { MoleculerError } = moleculer.Errors;

function parseBearerToken(value: unknown) {
  if (!value || typeof value !== 'string') return null;
  const match = /^Bearer\s+(\S+)$/i.exec(value.trim());
  return match ? match[1] : null;
}

function safeTokenEquals(expected: unknown, provided: unknown) {
  if (!expected || !provided) return false;
  const left = Buffer.from(String(expected), 'utf8');
  const right = Buffer.from(String(provided), 'utf8');
  const max = Math.max(left.length, right.length);
  const leftPadded = Buffer.alloc(max, 0);
  const rightPadded = Buffer.alloc(max, 0);
  left.copy(leftPadded);
  right.copy(rightPadded);
  return left.length === right.length && crypto.timingSafeEqual(leftPadded, rightPadded);
}

function normalizePrincipal(value: unknown) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 4096) return null;

  try {
    const parsed = new URL(trimmed);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

function parseCookieHeader(value: unknown) {
  if (!value || typeof value !== 'string' || value.length > 16384) {
    return {};
  }

  const cookies: Record<string, string> = {};
  for (const segment of value.split(';')) {
    const index = segment.indexOf('=');
    if (index <= 0) continue;
    const name = segment.slice(0, index).trim();
    const rawValue = segment.slice(index + 1).trim();
    if (!name || !rawValue) continue;
    cookies[name] = rawValue;
  }
  return cookies;
}

function normalizeResolvedPrincipal(candidate: PrincipalCandidate | null | undefined) {
  if (!candidate || typeof candidate !== 'object') {
    return null;
  }

  return normalizePrincipal(String(candidate.principal || candidate.webId || candidate.webid || candidate.id || ''));
}

export const InternalStreamingPrincipalApiService = {
  name: 'internal-streaming-principal-api',

  dependencies: ['api', 'auth.jwt'],

  settings: {
    // Never published to other nodes through the service registry.
    $secureSettings: ['auth.bearerToken', 'auth.oauthSessionSecret'],
    auth: {
      bearerToken: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || '',
      oauthSessionCookieName: process.env.OAUTH_SESSION_COOKIE_NAME || 'oauth_session',
      // Resolved and checked in created(); see lib/oauth-session-secret.mts.
      oauthSessionSecret: process.env.OAUTH_SESSION_SECRET || '',
      cookieResolverAction: process.env.STREAMING_PRINCIPAL_COOKIE_RESOLVER_ACTION || '',
      tokenCookieNames: String(process.env.STREAMING_PRINCIPAL_TOKEN_COOKIE_NAMES || 'access_token,token,jwt,id_token')
        .split(',')
        .map(value => value.trim())
        .filter(Boolean)
    },
    routePath: '/api/internal/streaming'
  },

  created(this: StreamingPrincipalServiceThis) {
    // Must match the key oauth-api signs session cookies with.
    const { secret, warnings } = resolveOauthSessionSecret({ secret: this.settings.auth.oauthSessionSecret });
    this.settings.auth.oauthSessionSecret = secret;
    for (const warning of warnings) this.logger?.warn(`[InternalStreamingPrincipalApi] ${warning}`);
  },

  async started(this: StreamingPrincipalServiceThis) {
    const bearerToken = this.settings.auth.bearerToken;

    if (!bearerToken) {
      this.logger.warn(
        '[InternalStreamingPrincipalApi] No internal bearer token configured; all requests will be rejected'
      );
    }

    await this.broker.call('api.addRoute', {
      route: {
        name: 'streaming-principal-internal',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false, limit: '64kb' } },
        onBeforeCall: (_ctx: unknown, _route: unknown, req: StreamingPrincipalRequest) => {
          const token = parseBearerToken(req.headers.authorization || req.headers.Authorization);
          if (!safeTokenEquals(bearerToken, token)) {
            throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
          }
        },
        aliases: {
          'POST /resolve-principal': 'internal-streaming-principal-api.resolvePrincipal'
        }
      },
      toBottom: false
    });

    this.logger.info(
      '[InternalStreamingPrincipalApi] Internal route registered under /api/internal/streaming/resolve-principal'
    );
  },

  actions: {
    async resolvePrincipal(this: StreamingPrincipalServiceThis, ctx: StreamingPrincipalContext) {
      this.applyResponseHeaders(ctx);

      const forwardedAuthorization =
        typeof ctx.params?.authorization === 'string' ? ctx.params.authorization.trim() : '';
      const forwardedCookie = typeof ctx.params?.cookie === 'string' ? ctx.params.cookie.trim() : '';

      const principal =
        (await this.resolvePrincipalFromBearerToken(ctx, forwardedAuthorization)) ||
        this.resolvePrincipalFromOauthSessionCookie(forwardedCookie) ||
        (await this.resolvePrincipalFromCookieAction(ctx, forwardedCookie)) ||
        (await this.resolvePrincipalFromTokenCookie(ctx, forwardedCookie));

      if (!principal || principal === 'anon') {
        throw new MoleculerError(
          'The forwarded auth context does not identify an authenticated principal',
          401,
          'LOGIN_REQUIRED'
        );
      }

      return {
        principal,
        auth_type: forwardedAuthorization ? 'bearer' : 'cookie'
      };
    }
  },

  methods: {
    applyResponseHeaders(ctx: StreamingPrincipalContext) {
      ctx.meta.$responseHeaders = {
        ...(ctx.meta.$responseHeaders || {}),
        'Cache-Control': 'no-store',
        Pragma: 'no-cache',
        'X-Content-Type-Options': 'nosniff'
      };
    },

    async resolvePrincipalFromBearerToken(ctx: StreamingPrincipalContext, forwardedAuthorization: string) {
      const userToken = parseBearerToken(forwardedAuthorization);
      if (!userToken) {
        return null;
      }

      try {
        const payload = await ctx.call<PrincipalCandidate>('auth.jwt.decodeToken', { token: userToken });
        return normalizeResolvedPrincipal(payload);
      } catch {
        throw new MoleculerError('Unable to decode forwarded bearer token', 401, 'LOGIN_REQUIRED');
      }
    },

    async resolvePrincipalFromCookieAction(
      this: StreamingPrincipalServiceThis,
      ctx: StreamingPrincipalContext,
      forwardedCookie: string
    ) {
      if (!forwardedCookie || !this.settings.auth.cookieResolverAction) {
        return null;
      }

      try {
        const resolved = await ctx.call<PrincipalCandidate>(this.settings.auth.cookieResolverAction, {
          cookie: forwardedCookie,
          origin: typeof ctx.params?.origin === 'string' ? ctx.params.origin.trim() : undefined,
          userAgent: typeof ctx.params?.userAgent === 'string' ? ctx.params.userAgent.trim() : undefined,
          xForwardedFor: typeof ctx.params?.xForwardedFor === 'string' ? ctx.params.xForwardedFor.trim() : undefined
        });
        return normalizeResolvedPrincipal(resolved);
      } catch (error) {
        this.logger.warn('[InternalStreamingPrincipalApi] Cookie resolver action failed', {
          action: this.settings.auth.cookieResolverAction,
          error: error instanceof Error ? error.message : String(error)
        });
        return null;
      }
    },

    async resolvePrincipalFromTokenCookie(
      this: StreamingPrincipalServiceThis,
      ctx: StreamingPrincipalContext,
      forwardedCookie: string
    ) {
      if (!forwardedCookie) {
        return null;
      }

      const cookies = parseCookieHeader(forwardedCookie);
      for (const cookieName of this.settings.auth.tokenCookieNames) {
        const tokenValue = cookies[cookieName];
        if (!tokenValue) {
          continue;
        }

        const candidateToken = parseBearerToken(tokenValue) || tokenValue;
        try {
          const payload = await ctx.call<PrincipalCandidate>('auth.jwt.decodeToken', { token: candidateToken });
          const principal = normalizeResolvedPrincipal(payload);
          if (principal) {
            return principal;
          }
        } catch {
          continue;
        }
      }

      return null;
    },

    resolvePrincipalFromOauthSessionCookie(this: StreamingPrincipalServiceThis, forwardedCookie: string) {
      if (!forwardedCookie) {
        return null;
      }

      const sessionCookieName = this.settings.auth.oauthSessionCookieName;
      const sessionSecret = String(this.settings.auth.oauthSessionSecret || '').trim();
      if (!sessionCookieName || !sessionSecret) {
        return null;
      }

      const cookies = parseCookieHeader(forwardedCookie);
      const raw =
        typeof cookies[sessionCookieName] === 'string' ? decodeURIComponent(cookies[sessionCookieName] as string) : '';
      if (!raw) {
        return null;
      }

      const [payload, sig] = raw.split('.');
      if (!payload || !sig) {
        return null;
      }

      const expected = crypto.createHmac('sha256', sessionSecret).update(payload, 'utf8').digest('base64url');
      if (!safeTokenEquals(expected, sig)) {
        return null;
      }

      let decoded: { exp?: unknown; webId?: unknown } | null | undefined;
      try {
        decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
      } catch {
        return null;
      }

      const exp = Number(decoded?.exp || 0);
      if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) {
        return null;
      }

      return normalizePrincipal(String(decoded?.webId || ''));
    }
  }
};

// Moleculer's service loader reads the default export.
export default InternalStreamingPrincipalApiService;
