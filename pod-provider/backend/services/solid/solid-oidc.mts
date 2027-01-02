import path from 'path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import type { IncomingMessage, ServerResponse } from 'node:http';
import Redis from 'ioredis';
import { waitForOtherServices } from '../../utils/wait-for-other-services.mts';
import moleculerWeb from 'moleculer-web';
import fetch from 'node-fetch';
import type { Interaction } from 'oidc-provider';
import { verifySolidDpop } from '../../utils/solid-dpop-verifier.mts';
import { solidDpopMode, solidDpopRequired, streamProofOrigins } from '../../utils/solid-dpop-policy.mts';
import { isSolidIdTokenPayload } from '../../utils/solid-id-token.mts';
import { predatesFence, signInFenceAt } from '../../utils/credential-fence.mts';
import { amrForPasskey, installOidcCredentialFence } from '../../utils/oidc-credential-fence.mts';
import {
  APP_SIGNIN_FENCE_SECONDS,
  appSignInFenceKey,
  installOidcAppApproval,
  predatesRemoval,
  redirectHost
} from '../../utils/oidc-app-approval.mts';

/** moleculer-web's errors, as the actions and the methods use them. Its declarations give the constructor a second parameter. */
interface WebErrorsUsed {
  UnAuthorizedError: new (type: string) => Error;
  ServiceUnavailableError: new (type: string) => Error;
  ERR_INVALID_TOKEN: string;
  ERR_NO_TOKEN: string;
}
/** An OIDC provider configuration, as config/oidc.js builds it and the service completes it. */
type OidcConfiguration = Record<string, unknown> & {
  adapter?: (name: string) => unknown;
  clientBasedCORS?: (ctx: unknown, origin: string, client: unknown) => boolean;
};
/** A verified Solid-OIDC ID token, as jwk.verifyToken answers it. */
interface TokenPayload {
  webid?: string;
  azp?: string;
  iat?: number;
  cnf?: { jkt?: string };
}
/** The account a login is completed for, as the gateway's authentication sets it. */
interface LoginUser {
  webId?: string;
  azp?: unknown;
  iat?: number;
  cid?: string;
}
/** An HTTP request, as the actions and the methods read it. */
type OidcRequest = IncomingMessage & {
  headers: { authorization?: string; dpop?: string; signature?: string };
  originalUrl?: string;
  $params: Record<string, string | undefined>;
  $ctx: { meta: { user?: LoginUser; webId?: string } };
};
/** The parameters of authenticate and authorize, as the gateway passes them. */
interface AuthParams {
  route: unknown;
  req: OidcRequest;
  res: ServerResponse;
}
/** The parts of a Moleculer Context the actions use. */
interface OidcContext {
  params: AuthParams;
  meta: { webId?: string; dpopVerified?: boolean; tokenPayload?: TokenPayload; impersonatedUser?: string };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
/** The parts of the OIDC provider the service uses. */
interface OidcProvider {
  proxy: boolean;
  callback: () => unknown;
  // oidc-provider is an EventEmitter (Koa application); only its server_error event is used.
  on: (event: 'server_error', listener: (ctx: unknown, err: unknown) => void) => unknown;
  interactionDetails: (req: OidcRequest, res: ServerResponse) => Promise<Interaction>;
  interactionResult: (
    req: OidcRequest,
    res: ServerResponse,
    result: Record<string, unknown>,
    options?: { mergeWithLastSubmission?: boolean }
  ) => Promise<string>;
}
/** The parts of the service the actions, the methods and the lifecycle handlers use. */
interface ServerErrorContext {
  oidc?: { route?: unknown; params?: { grant_type?: unknown }; client?: { clientId?: unknown } };
}

type DpopHook = 'authenticate' | 'authorize';

interface SolidOidcServiceThis {
  settings: { baseUrl: string; frontendUrl: string; redisUrl: string; cookieSecret: string };
  broker: {
    call: <T = unknown>(action: string, params?: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<T>;
  };
  dpopRedis: Redis | null;
  oidc: OidcProvider | null;
  verifyDpopRequest: (req: OidcRequest, token: string, payload: TokenPayload) => Promise<void>;
  observeDpop: (req: OidcRequest, token: string, payload: TokenPayload, hook: DpopHook) => Promise<void>;
  logDpopRefusal: (req: OidcRequest, payload: TokenPayload, hook: DpopHook) => Promise<void>;
  logger?: {
    info: (...args: unknown[]) => void;
    warn?: (...args: unknown[]) => void;
    error?: (...args: unknown[]) => void;
  };
  logServerError: (ctx: unknown, err: unknown) => void;
  appSignInFencedAt: (podOwner: string, appUri: string) => Promise<number | undefined>;
  idTokenPredatesRemoval: (payload: TokenPayload) => Promise<boolean>;
  browserInteraction: (req: OidcRequest, res: ServerResponse, submit: boolean) => Promise<void>;
}

const { Errors: E } = moleculerWeb as unknown as { Errors: WebErrorsUsed };
// The OIDC configuration, its Redis adapter, config/config.js and the local Paper candidates are still CommonJS.
const require = createRequire(import.meta.url);
const RedisAdapter = require('../../config/oidc-adapter.js') as new (name: string, client: Redis) => unknown;
const baseConfig = require('../../config/oidc.js') as (
  settings: SolidOidcServiceThis['settings'],
  privateJwk: unknown
) => OidcConfiguration;
const CONFIG = require('../../config/config.js') as {
  BASE_URL: string;
  FRONTEND_URL: string;
  REDIS_OIDC_PROVIDER_URL: string;
  COOKIE_SECRET: string;
};
const { allowedOrigin } = require('../../config/oidc-cors-policy.js') as {
  allowedOrigin: (origin: string, client: unknown, options?: { allowLocalhost?: boolean }) => boolean;
};

const { paperAppAccess, installPaperOidcAdmission } = require('../../candidates/local-paper-app-access.js') as {
  paperAppAccess: (
    broker: SolidOidcServiceThis['broker'],
    owner: string | undefined,
    clientId: string | undefined,
    issuer: string
  ) => Promise<boolean>;
  installPaperOidcAdmission: (
    config: OidcConfiguration,
    options: { broker: SolidOidcServiceThis['broker']; issuer: string; AccessDenied: unknown }
  ) => void;
};

const localSignupApp = (
  require('../../candidates/local-signup-app.js') as { createLocalSignupApp: () => { appUri: string } }
).createLocalSignupApp();
const validatedRequests = new WeakMap<OidcRequest, string>();

export const SolidOidcService = {
  name: 'solid-oidc',
  settings: {
    baseUrl: CONFIG.BASE_URL,
    frontendUrl: CONFIG.FRONTEND_URL,
    redisUrl: CONFIG.REDIS_OIDC_PROVIDER_URL,
    cookieSecret: CONFIG.COOKIE_SECRET
  },
  dependencies: ['jwk', 'api'],
  stopped(this: SolidOidcServiceThis) {
    // The OIDC adapter and the replay check share this connection. Close it
    // when Moleculer stops the service; otherwise restarts leak Redis sockets.
    const client = this.dpopRedis;
    this.dpopRedis = null;
    if (client) client.disconnect();
  },
  async started(this: SolidOidcServiceThis) {
    // Dynamically import Provider since it's an ESM module
    const { default: Provider, errors, interactionPolicy } = await import('oidc-provider');

    const { privateJwk } = await this.broker.call<{ privateJwk: unknown }>('jwk.get');

    const config = baseConfig(this.settings, privateJwk);

    // A remembered owner session can bypass the interactive login prompt.
    // Check both account-claims issuance and the existing-grant path against
    // the current native SAI registration, never against a cached grant.
    installPaperOidcAdmission(config, {
      broker: this.broker,
      issuer: this.settings.baseUrl,
      AccessDenied: errors.AccessDenied
    });

    // A password reset or change, or removing the passkey used, ends the owner's OIDC sign-ins too.
    installOidcCredentialFence(config, {
      interactionPolicy,
      call: (action, params) => this.broker.call(action, params)
    });

    // A remembered sign-in reaches an app silently only once the person approved that app on their Pod. Any other
    // app gets the login page, which names it, and needs the person's click.
    installOidcAppApproval(config, {
      Check: interactionPolicy.Check,
      isApproved: (podOwner, appUri) =>
        this.broker.call('app-registrations.isRegistered', { appUri, podOwner }, { timeout: 5000, retries: 0 }),
      // When the app was last removed from the account (fenceAppSignIns); an older sign-in renews no more.
      fencedAt: (podOwner, appUri) => this.appSignInFencedAt(podOwner, appUri)
    });

    const redisClient = new Redis(this.settings.redisUrl, { keyPrefix: 'oidc:' });
    config.adapter = name => new RedisAdapter(name, redisClient);
    this.dpopRedis = redisClient;

    try {
      // Permit a browser origin only if that resolved OAuth client's
      // registered redirect URIs contain the exact origin. Never let one
      // client authorize another site's origin.
      config.clientBasedCORS = (_ctx: unknown, origin: string, client: unknown) =>
        allowedOrigin(origin, client, {
          allowLocalhost: process.env.NODE_ENV !== 'production'
        });

      this.oidc = new Provider(this.settings.baseUrl, config);
      // oidc-provider answers an unexpected error with a bare server_error (500) and logs nothing, so a failed sign-in
      // or renewal left no trace. Log what failed and where, never a token, code or request body.
      this.oidc.on('server_error', (ctx: unknown, err: unknown) => this.logServerError(ctx, err));

      // Allow provider to interpret reverse proxy headers.
      this.oidc.proxy = true;

      await this.broker.call('api.addRoute', {
        route: {
          name: 'oidc-config',
          path: '/.well-known/openid-configuration',
          aliases: {
            'GET /': 'solid-oidc.proxyConfig'
          }
        }
      });

      const { pathname: basePath } = new URL(this.settings.baseUrl);

      await this.broker.call('api.addRoute', {
        route: {
          name: 'oidc-login-completed',
          path: path.join(basePath, '/.oidc/login-completed'),
          authentication: true,
          bodyParsers: {
            json: true
          },
          aliases: {
            'GET /': (req: OidcRequest, res: ServerResponse, next: (error: unknown) => void) =>
              this.browserInteraction(req, res, false).catch(next),
            'POST /': (req: OidcRequest, res: ServerResponse, next: (error: unknown) => void) =>
              this.browserInteraction(req, res, true).catch(next)
          }
        }
      });

      // The OIDC provider route must be added after all other routes, otherwise it gets overwritten
      // TODO find out why ! Probably due to the fact it is only a middleware (adding dummy aliases doesn't help)
      // Other services add theirs as they start, so wait for those services and not for a fixed time: the Pod answers
      // nobody until this service has started too.
      const late = await waitForOtherServices(this.broker, 'solid-oidc');
      if (late.length > 0) {
        this.logger?.warn?.(`[SolidOidc] Adding the sign-in route before these services started: ${late.join(', ')}`);
      }

      await this.broker.call('api.addRoute', {
        route: {
          name: 'solid-oidc',
          path: path.join(basePath, '/.oidc/auth'),
          // moleculer-web rewrites req.url to be relative to this route.
          // The underlying OIDC callback already expects that relative path.
          use: [this.oidc.callback()]
        }
      });
    } catch (error) {
      // A failed OIDC route registration must not leave an orphan Redis
      // socket or provider reference across service restart attempts.
      this.oidc = null;
      if (this.dpopRedis === redisClient) this.dpopRedis = null;
      redisClient.disconnect();
      throw error;
    }
  },
  actions: {
    // See https://moleculer.services/docs/0.13/moleculer-web.html#Authentication
    async authenticate(this: SolidOidcServiceThis, ctx: OidcContext) {
      // eslint-disable-next-line @typescript-eslint/no-unused-vars -- route and res are passed though unused here
      const { route, req, res } = ctx.params;
      // Extract token from authorization header (do not take the Bearer part)
      const token = req.headers.authorization && req.headers.authorization.split(' ')[1];
      if (token) {
        const verified = await ctx.call<TokenPayload | null | undefined>('jwk.verifyToken', { token });
        // Only an ID token the Pod's provider issued to an app (utils/solid-id-token.mts).
        const payload = isSolidIdTokenPayload(verified) ? verified : null;
        if (payload) {
          // A token bound to the app's key needs a valid proof from that key (utils/solid-dpop-policy.mts).
          if (solidDpopRequired(payload)) {
            try {
              await this.verifyDpopRequest(req, token, payload);
              // Downstream high-value actions must distinguish a merely
              // DPoP-shaped claim from proof verified for this HTTP request.
              ctx.meta.dpopVerified = true;
            } catch (_error) {
              await this.logDpopRefusal(req, payload, 'authenticate');
              ctx.meta.webId = 'anon';
              return Promise.reject(new E.UnAuthorizedError(E.ERR_INVALID_TOKEN));
            }
          } else {
            // An unbound token: note whether the app sent a valid proof anyway.
            await this.observeDpop(req, token, payload, 'authenticate');
          }
          let removedSince: boolean;
          try {
            removedSince = await this.idTokenPredatesRemoval(payload);
          } catch {
            ctx.meta.webId = 'anon';
            throw new E.ServiceUnavailableError('SIGN_IN_CHECK_UNAVAILABLE');
          }
          if (!(await paperAppAccess(this.broker, payload.webid, payload.azp, this.settings.baseUrl)) || removedSince) {
            ctx.meta.webId = 'anon';
            throw new E.UnAuthorizedError(E.ERR_INVALID_TOKEN);
          }
          ctx.meta.tokenPayload = payload;
          ctx.meta.webId = payload.azp; // Use the WebID of the application requesting access
          ctx.meta.impersonatedUser = payload.webid; // Used by some services which need to know the real user (Attention: webid with a i)
          return Promise.resolve(payload);
        }
        // Invalid token
        ctx.meta.webId = 'anon';
        return Promise.reject(new E.UnAuthorizedError(E.ERR_INVALID_TOKEN));
      }
      // No token
      ctx.meta.webId = 'anon';
      return Promise.resolve(null);
    },
    // See https://moleculer.services/docs/0.13/moleculer-web.html#Authorization
    async authorize(this: SolidOidcServiceThis, ctx: OidcContext) {
      // eslint-disable-next-line @typescript-eslint/no-unused-vars -- route and res are passed though unused here
      const { route, req, res } = ctx.params;
      // Extract token from authorization header (do not take the Bearer part)
      const token = req.headers.authorization && req.headers.authorization.split(' ')[1];
      if (token) {
        const verified = await ctx.call<TokenPayload | null | undefined>('jwk.verifyToken', { token });
        // Only an ID token the Pod's provider issued to an app (utils/solid-id-token.mts).
        const payload = isSolidIdTokenPayload(verified) ? verified : null;
        if (payload) {
          if (solidDpopRequired(payload)) {
            try {
              await this.verifyDpopRequest(req, token, payload);
              ctx.meta.dpopVerified = true;
            } catch (_error) {
              await this.logDpopRefusal(req, payload, 'authorize');
              ctx.meta.webId = 'anon';
              return Promise.reject(new E.UnAuthorizedError(E.ERR_INVALID_TOKEN));
            }
          } else {
            // Authorization-only routes (app registration, resource authorizations) never pass through authenticate.
            await this.observeDpop(req, token, payload, 'authorize');
          }
          let removedSince: boolean;
          try {
            removedSince = await this.idTokenPredatesRemoval(payload);
          } catch {
            ctx.meta.webId = 'anon';
            throw new E.ServiceUnavailableError('SIGN_IN_CHECK_UNAVAILABLE');
          }
          if (!(await paperAppAccess(this.broker, payload.webid, payload.azp, this.settings.baseUrl)) || removedSince) {
            ctx.meta.webId = 'anon';
            throw new E.UnAuthorizedError(E.ERR_INVALID_TOKEN);
          }
          ctx.meta.tokenPayload = payload;
          ctx.meta.webId = payload.azp; // Use the WebID of the application requesting access
          ctx.meta.impersonatedUser = payload.webid; // Used by some services which need to know the real user (Attention: webid with a i)
          return Promise.resolve(payload);
        }
        ctx.meta.webId = 'anon';
        return Promise.reject(new E.UnAuthorizedError(E.ERR_INVALID_TOKEN));
      }
      ctx.meta.webId = 'anon';
      return Promise.reject(new E.UnAuthorizedError(E.ERR_NO_TOKEN));
    },
    /**
     * Records that an app was removed from an account: the refresh tokens of its sign-ins until now renew no more,
     * even if the app is registered again (utils/oidc-app-approval.mts). Called before the registration is deleted,
     * so a failure here stops the removal. Not published on the API gateway.
     */
    /**
     * Checks a DPoP proof that the sidecar forwards from a stream request (internal-streaming-principal-api): the proof
     * must be signed by the key the app token is bound to, for the stream request's method and address, and not seen
     * before. The address must be https on the Pod's own origin or one of APODS_STREAMING_PUBLIC_ORIGINS, without query
     * or fragment, as a proof's htu is. True only for a valid proof; never throws. Not published on the API gateway.
     */
    verifyForwardedDpop: {
      visibility: 'public',
      params: {
        token: { type: 'string', min: 1, max: 16384 },
        proof: { type: 'string', min: 1, max: 8192 },
        method: { type: 'string', min: 1, max: 16 },
        url: { type: 'string', min: 1, max: 4096 }
      },
      async handler(
        this: SolidOidcServiceThis,
        ctx: {
          params: { token: string; proof: string; method: string; url: string };
          call: OidcContext['call'];
        }
      ) {
        try {
          const { token, proof, method, url } = ctx.params;
          if (!this.dpopRedis) return false;
          const target = new URL(url);
          if (
            target.search ||
            target.hash ||
            target.username ||
            target.password ||
            !streamProofOrigins(this.settings.baseUrl).has(target.origin)
          )
            return false;
          const payload = await ctx.call<TokenPayload | null | undefined>('jwk.verifyToken', { token });
          if (!payload || !isSolidIdTokenPayload(payload)) return false;
          await verifySolidDpop({
            proof,
            idToken: token,
            verifiedToken: payload,
            method: method.toUpperCase(),
            targetUrl: target.toString(),
            expectedIssuer: this.settings.baseUrl,
            reserveReplay: async (key: string, ttl: number) =>
              (await (this.dpopRedis as Redis).set('atproto:dpop:replay:' + key, '1', 'EX', ttl, 'NX')) === 'OK'
          });
          return true;
        } catch {
          return false;
        }
      }
    },
    fenceAppSignIns: {
      visibility: 'public',
      params: { podOwner: { type: 'string', max: 2048 }, appUri: { type: 'string', max: 2048 } },
      async handler(this: SolidOidcServiceThis, ctx: { params: { podOwner: string; appUri: string } }) {
        if (!this.dpopRedis) throw new Error('OIDC store unavailable');
        const { podOwner, appUri } = ctx.params;
        await this.dpopRedis.set(
          appSignInFenceKey(podOwner, appUri),
          String(Date.now()),
          'EX',
          APP_SIGNIN_FENCE_SECONDS
        );
        return true;
      }
    },
    async proxyConfig(this: SolidOidcServiceThis) {
      const res = await fetch(`${this.settings.baseUrl}.oidc/auth/.well-known/openid-configuration`);
      if (res.ok) {
        return await res.json();
      } else {
        throw new Error('OIDC server not loaded');
      }
    }
  },
  methods: {
    /** When the app was last removed from the account (fenceAppSignIns), in milliseconds; undefined if never. */
    async appSignInFencedAt(this: SolidOidcServiceThis, podOwner: string, appUri: string) {
      if (!this.dpopRedis) throw new Error('OIDC store unavailable');
      const stored = await this.dpopRedis.get(appSignInFenceKey(podOwner, appUri));
      if (stored === null) return undefined;
      const removedAt = Number(stored);
      if (!Number.isSafeInteger(removedAt) || removedAt <= 0) throw new Error('Invalid app sign-in fence');
      return removedAt;
    },
    /**
     * An ID token an app got before it was last removed from the account works no more, even once the app is
     * registered again: it is the app's bearer credential and lives a year. Throws when the removal time can't be
     * read, and the request is refused with a 503 for the app to retry, not a 401 that would end its sign-in.
     */
    async idTokenPredatesRemoval(this: SolidOidcServiceThis, payload: TokenPayload) {
      const { webid, azp, iat } = payload;
      if (typeof webid !== 'string' || typeof azp !== 'string' || webid === azp) return false;
      return predatesRemoval(iat, await this.appSignInFencedAt(webid, azp));
    },
    /**
     * For a token that needs no proof (an unbound token; see utils/solid-dpop-policy.mts), logs whether an app's
     * request carried a valid proof anyway: "[solid-oidc] DPoP proof (not enforced) app=<client id> hook=authenticate|authorize
     * outcome=valid|missing|invalid". Both hooks enforcement runs in are observed, since some routes (app registration,
     * resource authorizations) only pass through authorize. It checks at most one request a minute for each app and hook,
     * and logs each outcome once an hour, so enforcing can wait until every app that signs in sends one everywhere. It
     * never refuses a request, and never logs a token or a proof.
     */
    /**
     * Logs an unexpected error that oidc-provider answered with server_error: its route, grant type and app, and the
     * error's name, message and first stack frames. Nothing from the request body, tokens or codes.
     */
    logServerError(this: SolidOidcServiceThis, ctx: unknown, err: unknown) {
      try {
        const oidc = (ctx as ServerErrorContext | undefined)?.oidc;
        const text = (value: unknown, max: number) => (typeof value === 'string' ? value.slice(0, max) : undefined);
        const error = err instanceof Error ? err : new Error(String(err));
        this.logger?.error?.('[solid-oidc] server_error', {
          route: text(oidc?.route, 64),
          grantType: text(oidc?.params?.grant_type, 64),
          app: text(oidc?.client?.clientId, 512),
          name: text(error.name, 128),
          message: text(error.message, 500),
          stack: (error.stack ?? '').split('\n').slice(1, 8).join('\n')
        });
      } catch {
        // Logging must never change the answer.
      }
    },
    /**
     * Logs a request refused for a missing or invalid DPoP proof: "[solid-oidc] DPoP proof refused app=<client id>
     * hook=authenticate|authorize reason=missing|invalid path=<path without query>", at most once a minute for each
     * app, hook, reason and path, so an app path that sends no proof shows at once. Never logs a token or a proof, and
     * never fails the request further.
     */
    async logDpopRefusal(this: SolidOidcServiceThis, req: OidcRequest, payload: TokenPayload, hook: DpopHook) {
      try {
        const app = typeof payload.azp === 'string' ? payload.azp.slice(0, 512) : 'unknown';
        const reason = typeof req?.headers?.dpop === 'string' ? 'invalid' : 'missing';
        const rawPath =
          typeof req?.originalUrl === 'string' ? req.originalUrl : typeof req?.url === 'string' ? req.url : '';
        const path = (rawPath.split(/[?#]/u)[0] ?? '').slice(0, 256);
        const key = crypto.createHash('sha256').update(`${app}\0${hook}\0${reason}\0${path}`).digest('hex');
        if ((await this.dpopRedis?.set(`solid-oidc:dpop-refused:${key}`, '1', 'EX', 60, 'NX')) !== 'OK') return;
        this.logger?.warn?.(
          `[solid-oidc] DPoP proof refused app=${JSON.stringify(app)} hook=${hook} reason=${reason} path=${JSON.stringify(path)} mode=${solidDpopMode()}`
        );
      } catch {
        // Logging must never change the answer.
      }
    },
    async observeDpop(
      this: SolidOidcServiceThis,
      req: OidcRequest,
      token: string,
      payload: TokenPayload,
      hook: DpopHook
    ) {
      try {
        const app = typeof payload.azp === 'string' ? payload.azp.slice(0, 512) : 'unknown';
        const appKey = crypto.createHash('sha256').update(app).digest('hex');
        const sampleKey = `solid-oidc:dpop-sample:${appKey}:${hook}`;
        if ((await this.dpopRedis?.set(sampleKey, '1', 'EX', 60, 'NX')) !== 'OK') return;
        let outcome = 'valid';
        if (typeof req?.headers?.dpop !== 'string') outcome = 'missing';
        else {
          try {
            await this.verifyDpopRequest(req, token, payload);
          } catch {
            outcome = 'invalid';
          }
        }
        const key = `solid-oidc:dpop-observed:${appKey}:${hook}:${outcome}`;
        if ((await this.dpopRedis?.set(key, '1', 'EX', 3600, 'NX')) !== 'OK') return;
        this.logger?.info(
          `[solid-oidc] DPoP proof (not enforced) app=${JSON.stringify(app)} hook=${hook} outcome=${outcome}`
        );
      } catch {
        // Observing must never fail the request.
      }
    },
    async verifyDpopRequest(this: SolidOidcServiceThis, req: OidcRequest, token: string, payload: TokenPayload) {
      if (
        !req ||
        typeof req !== 'object' ||
        typeof req.method !== 'string' ||
        !req.headers ||
        typeof req.headers.dpop !== 'string' ||
        !this.dpopRedis
      )
        throw new Error('DPoP request proof is required');

      // A proxy must supply a relative request target. Never let an
      // attacker-supplied absolute or scheme-relative URL choose the DPoP
      // audience through req.originalUrl.
      const requestPath = req.originalUrl || req.url;
      if (
        typeof requestPath !== 'string' ||
        requestPath.length > 4096 ||
        !requestPath.startsWith('/') ||
        requestPath.startsWith('//') ||
        requestPath.includes('\\')
      ) {
        throw new Error('Invalid DPoP request target');
      }
      const base = new URL(this.settings.baseUrl);
      const targetUrl = new URL(requestPath, base);
      if (base.protocol !== 'https:' || targetUrl.origin !== base.origin) {
        throw new Error('Invalid external DPoP origin');
      }
      const target = targetUrl.toString();
      // The same request may go through both middleware functions.
      // Don't treat its second authorization check as a replay.
      const fingerprint = crypto
        .createHash('sha256')
        .update(token)
        .update('\0')
        .update(req.headers.dpop)
        .update('\0')
        .update(req.method)
        .update('\0')
        .update(target)
        .digest('hex');
      if (validatedRequests.get(req) === fingerprint) return;

      await verifySolidDpop({
        proof: req.headers.dpop,
        idToken: token,
        verifiedToken: payload,
        method: req.method,
        targetUrl: target,
        expectedIssuer: this.settings.baseUrl,
        reserveReplay: async (key: string, ttl: number) => {
          // Share the OIDC provider's Redis connection and use an atomic
          // SET NX so every Moleculer replica sees the same replay ledger.
          const result = await (this.dpopRedis as Redis).set('atproto:dpop:replay:' + key, '1', 'EX', ttl, 'NX');
          return result === 'OK';
        }
      });
      // Keep only a fixed-size fingerprint on the short-lived request.
      // Raw bearer tokens and signed proofs must not remain in a cache.
      validatedRequests.set(req, fingerprint);
    },
    async browserInteraction(this: SolidOidcServiceThis, req: OidcRequest, res: ServerResponse, submit: boolean) {
      const interaction = await (this.oidc as OidcProvider).interactionDetails(req, res);
      // The login page also answers prompt=consent: the person's own "Continue" there is the consent.
      const promptName = interaction.prompt?.name;
      if ((promptName !== 'login' && promptName !== 'consent') || interaction.result) {
        throw new E.UnAuthorizedError(E.ERR_INVALID_TOKEN);
      }
      res.setHeader('Cache-Control', 'no-store');
      if (!submit) {
        const login = new URL('login', this.settings.frontendUrl);
        login.searchParams.set('interaction_id', interaction.uid);
        login.searchParams.set('client_id', interaction.params.client_id as string);
        // The site the sign-in goes to, for the login page to name.
        const appHost = redirectHost(interaction.params.redirect_uri) ?? redirectHost(interaction.params.client_id);
        if (appHost) login.searchParams.set('app_host', appHost);
        login.searchParams.set('redirect', interaction.returnTo);
        if (interaction.params.is_signup === 'true' && req.$params.enrolled !== '1') {
          login.searchParams.set('signup', 'true');
          if (
            process.env.NODE_ENV === 'test' &&
            process.env.PAPER_BROWSER_ENROLLMENT_DISPOSABLE === 'confirmed' &&
            interaction.params.client_id === localSignupApp.appUri
          )
            login.searchParams.set('verified_signup', '1');
        }
        res.writeHead(303, { Location: login.href });
      } else {
        const { user, webId } = req.$ctx.meta;
        if (
          !user?.webId ||
          user.webId !== webId ||
          user.azp ||
          req.headers.signature ||
          req.$params.interactionId !== interaction.uid ||
          !(await paperAppAccess(this.broker, webId, interaction.params.client_id, this.settings.baseUrl))
        ) {
          throw new E.UnAuthorizedError(E.ERR_INVALID_TOKEN);
        }
        // A session from before a password reset or change starts no OIDC sign-in, even while a reset is running.
        const signedInAt = user.iat;
        const fencedAt = await signInFenceAt((action, params) => this.broker.call(action, params), user.webId);
        if (signedInAt === undefined || !Number.isSafeInteger(signedInAt) || predatesFence(signedInAt, fencedAt)) {
          throw new E.UnAuthorizedError(E.ERR_INVALID_TOKEN);
        }
        // Serialize concurrent submissions across replicas. If the write has
        // an unknown outcome, the browser can start a new authorization.
        const ttl = interaction.exp - Math.floor(Date.now() / 1000);
        if (
          !Number.isSafeInteger(ttl) ||
          ttl < 1 ||
          ttl > 10800 ||
          (await (this.dpopRedis as Redis).set('login-completion:' + interaction.uid, '1', 'EX', ttl, 'NX')) !== 'OK'
        ) {
          throw new E.UnAuthorizedError(E.ERR_INVALID_TOKEN);
        }
        const returnTo = await (this.oidc as OidcProvider).interactionResult(
          req,
          res,
          {
            // ts: when the person really signed in. Without it the provider uses the time returnTo is opened, so one
            // kept back until after a reset would count as a new sign-in. amr: the passkey used, if one was.
            login: { accountId: webId, remember: true, ts: signedInAt, amr: amrForPasskey(user.cid) },
            // The same click consents to what the app asked for, offline_access (a refresh token) included, when it
            // sent prompt=consent; loadExistingGrant grants only what the request kept.
            consent: {}
          },
          { mergeWithLastSubmission: false }
        );
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ returnTo }));
        return;
      }
      res.end();
    }
  }
};

// Moleculer's service loader reads the default export.
export default SolidOidcService;
