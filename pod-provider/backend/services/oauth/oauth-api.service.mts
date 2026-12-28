import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { internalTokenMatches } from '../../lib/internal-bearer-token.mts';
import { resolveOauthSessionSecret } from '../../lib/oauth-session-secret.mts';
import { sanitizeErrorMessage, parseBoolean } from '../../utils/oauth-security.mts';
import { describePermissions } from '../../utils/oauth-permissions.mts';
import { renderApprovalPage } from '../../utils/approval-page.mts';
import { DEFAULT_COLOR_PRIMARY } from '../frontend-config.mts';
import crypto from 'crypto';

/** The request details the route hooks copy into ctx.meta, and the response details the actions set there. */
interface OauthApiMeta {
  $headers?: Record<string, unknown>;
  $query?: Record<string, unknown>;
  $remoteIp?: unknown;
  $statusCode?: number;
  $location?: string;
  $responseHeaders?: Record<string, string | string[]>;
}
/** The parts of a Moleculer Context the route hooks, the actions and the methods use. */
interface OauthApiContext {
  params: Record<string, unknown>;
  meta: OauthApiMeta;
  call: <T = unknown>(action: string, params?: object) => Promise<T>;
}
/** The parts of the HTTP request the route hooks read. */
interface OauthApiRequest {
  headers: Record<string, unknown>;
  query?: Record<string, unknown>;
  socket?: { remoteAddress?: string };
  connection?: { remoteAddress?: string };
}
/** The parts of an account record the owner checks read. */
interface OwnerAccount {
  webId?: unknown;
  hashedPassword?: unknown;
  deletedAt?: unknown;
}
/** A verified browser session, as getSession returns it. */
interface BrowserSession {
  webId: string;
  exp: number;
  sessionId: string;
  credentialSeal: string;
}
/** A consent challenge, as oauth-consent-challenge returns it. */
interface ConsentChallenge {
  challengeId: string;
  requestUri: string;
  fingerprint: string;
  csrfHash: string;
  expiresAt: number;
}
/** An owner consent grant, as oauth-consent.get returns it. */
interface ConsentGrant {
  grantId: string;
  scope: string;
  revoked: boolean;
}
/** A server-signed user token's payload, as auth.jwt.verifyServerSignedToken returns it. */
interface ServerSignedTokenPayload {
  webId?: unknown;
  iat: number;
}
/** The properties normalizeError reads from an error that is not a MoleculerError. */
interface ErrorLike {
  code?: unknown;
  type?: unknown;
  message?: unknown;
}
/** What the authorize page shows besides the authorization context. */
interface AuthorizePageState {
  csrfCookieName?: string;
  hasSession: boolean;
  webId: string;
  /** The app's name and logo from its client metadata, when they could be read. */
  app?: { name?: string; logoUri?: string };
}
/** The parts of the service the lifecycle handlers, the actions and the methods use. */
interface OauthApiServiceThis {
  settings: {
    auth: { internalBearerToken: string };
    issuer: string;
    csrfCookieName: string;
    sessionCookieName: string;
    sessionTtlSec: number;
    sessionSecret: string;
    allowInternalAuthorizeFallback: boolean;
  };
  broker: { call: (action: string, params: object) => Promise<unknown> };
  logger: { info: (message: string) => void; warn: (message: string) => void };
  noStore: (ctx: OauthApiContext) => void;
  oauthEndpoint: (pathname: unknown) => string;
  body: (ctx: OauthApiContext) => Record<string, unknown>;
  runSafely: <T>(fn: () => Promise<T>) => Promise<T>;
  normalizeError: (error: ErrorLike | null | undefined) => Error;
  requireInternalAuth: (ctx: OauthApiContext) => void;
  ownerAccountUnsafe: (account: OwnerAccount | null | undefined, webId: unknown) => boolean;
  credentialSealForAccount: (account: OwnerAccount | null | undefined) => string | null;
  sessionCredentialMatches: (session: BrowserSession | null | undefined, account: OwnerAccount | null | undefined) => boolean;
  isCurrentBrowserSessionAccount: (ctx: OauthApiContext, signedSession: BrowserSession) => Promise<boolean>;
  isActiveBrowserSession: (ctx: OauthApiContext, signedSession: BrowserSession | null) => Promise<boolean>;
  requireBrowserOwnerSession: (ctx: OauthApiContext) => Promise<BrowserSession>;
  requireOwnerGrantClientId: (value: unknown) => string;
  ownerGrantRevokeLabel: (session: BrowserSession, clientId: string, grantId: string) => string;
  requireBrowserPostOrigin: (ctx: OauthApiContext, options?: { allowForm?: boolean; allowEmptyBody?: boolean }) => void;
  requireUserWebId: (ctx: OauthApiContext) => Promise<string>;
  tryUserBearerWebId: (ctx: OauthApiContext) => Promise<string | null>;
  prefersHtml: (ctx: OauthApiContext) => boolean;
  setHtmlResponse: (ctx: OauthApiContext) => void;
  renderAuthorizePage: (context: Record<string, unknown>, state: AuthorizePageState) => string;
  clientDisplay: (ctx: OauthApiContext, clientId: string) => Promise<{ name?: string; logoUri?: string }>;
  accountUsernameFor: (ctx: OauthApiContext, typed: string) => Promise<string>;
  escapeHtml: (value: unknown) => string;
  describeSpaceGrants: (scope: string) => string[];
  signSessionPayload: (payload: string) => string;
  buildSessionToken: (webId: unknown, sessionId: unknown, credentialSeal: unknown) => string;
  getSession: (ctx: OauthApiContext) => BrowserSession | null;
  setSessionCookie: (ctx: OauthApiContext, token: string) => void;
  clearSessionCookie: (ctx: OauthApiContext) => void;
  appendSetCookie: (ctx: OauthApiContext, cookie: string) => void;
  parseCanonicalAccountId: (value: unknown) => string;
  authorizeDecision: (
    ctx: OauthApiContext,
    body: Record<string, unknown>,
    csrfToken: string,
    canonicalAccountId: string
  ) => Promise<{ redirect_uri: string }>;
  getDpopHeader: (ctx: OauthApiContext) => string;
  getDpopNonceHeader: (ctx: OauthApiContext) => string | undefined;
  parseCookies: (ctx: OauthApiContext) => Record<string, string>;
  getCookie: (ctx: OauthApiContext, name: string) => string | undefined;
  setCookie: (ctx: OauthApiContext, name: string, value: unknown) => void;
  requestFingerprint: (ctx: OauthApiContext) => string;
  randomToken: () => string;
}

const { MoleculerError } = moleculer.Errors;
// config/config.js is still CommonJS. The modules imported above read no environment variable when they load.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { BASE_URL?: string; COLOR_PRIMARY?: string; PROVIDER_APPS?: string };

const baseUrl = process.env.SEMAPPS_HOME_URL || CONFIG.BASE_URL || '';

/** The Pod's primary colour, as its frontend uses it (services/frontend-config.mts). */
function primaryColor(): string {
  const configured = typeof CONFIG.COLOR_PRIMARY === 'string' ? CONFIG.COLOR_PRIMARY.trim() : '';
  return /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/u.test(configured)
    ? configured
    : DEFAULT_COLOR_PRIMARY;
}

/** An app the provider lists as its own (PROVIDER_APPS), which the frontend marks as verified too. */
function verifiedApp(clientId: string): boolean {
  if (!clientId || typeof CONFIG.PROVIDER_APPS !== 'string') return false;
  return CONFIG.PROVIDER_APPS.split(',').map(uri => uri.trim()).includes(clientId);
}

export const OauthApiService = {
  name: 'oauth-api',
  dependencies: [
    'api',
    'auth.jwt',
    'oauth-authorization-server-metadata',
    'oauth-protected-resource-metadata',
    'oauth-client-metadata',
    'oauth-dpop-nonce',
    'oauth-par',
    'oauth-authorization',
    'oauth-consent',
    'oauth-consent-challenge',
    'oauth-token',
    'oauth-refresh-session',
    'oauth-session-registry'
  ],

  settings: {
    // Never published to other nodes through the service registry.
    $secureSettings: ['auth.internalBearerToken', 'sessionSecret'],
    auth: {
      internalBearerToken: process.env.ACTIVITYPODS_TOKEN || ''
    },
    issuer: process.env.OAUTH_ISSUER || baseUrl,
    csrfCookieName: process.env.OAUTH_CSRF_COOKIE_NAME || 'oauth_csrf',
    sessionCookieName: process.env.OAUTH_SESSION_COOKIE_NAME || 'oauth_session',
    sessionTtlSec: Math.max(300, Math.min(Number(process.env.OAUTH_SESSION_TTL_SECONDS) || 3600, 86400)),
    // Resolved and checked in created(); see lib/oauth-session-secret.mts.
    sessionSecret: process.env.OAUTH_SESSION_SECRET || '',
    allowInternalAuthorizeFallback: parseBoolean(
      process.env.OAUTH_ALLOW_INTERNAL_AUTHORIZE_FALLBACK,
      process.env.NODE_ENV !== 'production'
    )
  },

  created(this: OauthApiServiceThis) {
    // A predictable or shared key would let an attacker forge an OAuth
    // browser session for any WebID, so production needs its own secret
    // and there is no fallback to ACTIVITYPODS_TOKEN or a built-in value.
    const { secret, warnings } = resolveOauthSessionSecret({ secret: this.settings.sessionSecret });
    this.settings.sessionSecret = secret;
    for (const warning of warnings) this.logger?.warn(`[oauth-api] ${warning}`);
  },

  async started(this: OauthApiServiceThis) {
    await this.broker.call('api.addRoute', {
      route: {
        name: 'oauth-well-known',
        path: '/.well-known',
        authorization: false,
        authentication: false,
        onBeforeCall: (ctx: OauthApiContext, route: unknown, req: OauthApiRequest) => {
          ctx.meta.$headers = req.headers;
          ctx.meta.$query = req.query;
          ctx.meta.$remoteIp = req.headers['x-forwarded-for'] || req.socket?.remoteAddress || req.connection?.remoteAddress || '';
        },
        aliases: {
          'GET /oauth-authorization-server': 'oauth-api.getAuthorizationServerMetadata',
          'GET /oauth-protected-resource': 'oauth-api.getProtectedResourceMetadata'
        }
      },
      toBottom: false
    });

    await this.broker.call('api.addRoute', {
      route: {
        name: 'oauth-public',
        path: '/oauth',
        authorization: false,
        authentication: false,
        bodyParsers: {
          json: { strict: false },
          urlencoded: { extended: false }
        },
        onBeforeCall: (ctx: OauthApiContext, route: unknown, req: OauthApiRequest) => {
          ctx.meta.$headers = req.headers;
          ctx.meta.$query = req.query;
          ctx.meta.$remoteIp = req.headers['x-forwarded-for'] || req.socket?.remoteAddress || req.connection?.remoteAddress || '';
        },
        aliases: {
          'POST /par': 'oauth-api.createPar',
          'GET /authorize': 'oauth-api.getAuthorize',
          'POST /authorize': 'oauth-api.postAuthorizeUser',
          'POST /session/login': 'oauth-api.loginSession',
          'POST /session/logout': 'oauth-api.logoutSession',
          'POST /token': 'oauth-api.exchangeToken',
          'POST /revoke': 'oauth-api.revoke',
          'GET /owner/grant': 'oauth-api.getOwnerGrant',
          'POST /owner/grant/revoke': 'oauth-api.revokeOwnerGrant',
          'GET /client-metadata/:id': 'oauth-api.getClientMetadata',
          'GET /dpop-nonce': 'oauth-api.getDpopNonce'
        }
      },
      toBottom: false
    });

    await this.broker.call('api.addRoute', {
      route: {
        name: 'oauth-internal',
        path: '/api/internal/oauth',
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false } },
        onBeforeCall: (ctx: OauthApiContext, route: unknown, req: OauthApiRequest) => {
          ctx.meta.$headers = req.headers;
          ctx.meta.$remoteIp = req.headers['x-forwarded-for'] || req.socket?.remoteAddress || req.connection?.remoteAddress || '';
        },
        aliases: {
          'POST /authorize': 'oauth-api.postAuthorizeInternal',
          'POST /introspect': 'oauth-api.introspect',
          'POST /revoke-family': 'oauth-api.revokeFamily',
          'GET /health': 'oauth-api.health'
        }
      },
      toBottom: false
    });

    this.logger.info('[OAuthApi] OAuth routes registered');
  },

  actions: {
    async getAuthorizationServerMetadata(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.noStore(ctx);
      return this.runSafely(() => ctx.call('oauth-authorization-server-metadata.getMetadata'));
    },

    async getProtectedResourceMetadata(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.noStore(ctx);
      return this.runSafely(() => ctx.call('oauth-protected-resource-metadata.getMetadata'));
    },

    async createPar(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.noStore(ctx);
      const body = this.body(ctx);
      const proof = this.getDpopHeader(ctx);
      const nonce = this.getDpopNonceHeader(ctx);

      const verified = await this.runSafely(() =>
        ctx.call<{ jkt: string }>('oauth-dpop-nonce.verifyProof', {
          proofJwt: proof,
          htm: 'POST',
          htu: this.oauthEndpoint('/oauth/par'),
          audience: this.settings.issuer,
          nonce
        })
      );

      ctx.meta.$statusCode = 201;
      return this.runSafely(() =>
        ctx.call('oauth-par.create', {
          ...body,
          dpop_jkt: verified.jkt
        })
      );
    },

    async getAuthorize(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.noStore(ctx);
      const query = ctx.meta.$query || {};
      const context = await this.runSafely(() =>
        ctx.call<Record<string, unknown>>('oauth-authorization.getAuthorizationContext', {
          request_uri: query.request_uri
        })
      );

      const csrfToken = this.randomToken();
      const challenge = await this.runSafely(() =>
        ctx.call<ConsentChallenge>('oauth-consent-challenge.mint', {
          requestUri: context.request_uri,
          fingerprint: this.requestFingerprint(ctx),
          csrfToken,
          expiresAt: context.expires_at
        })
      );

      this.setCookie(ctx, this.settings.csrfCookieName, csrfToken);
      const payload = {
        ...context,
        consent_required: true,
        consent_challenge: challenge.challengeId,
        authorize_endpoint: '/oauth/authorize'
      };

      if (this.prefersHtml(ctx)) {
        const candidateSession = this.getSession(ctx);
        const existingSession = candidateSession &&
          await this.isActiveBrowserSession(ctx, candidateSession) &&
          await this.isCurrentBrowserSessionAccount(ctx, candidateSession) ? candidateSession : null;
        this.setHtmlResponse(ctx);
        return this.renderAuthorizePage(payload, {
          csrfCookieName: this.settings.csrfCookieName,
          hasSession: !!existingSession,
          webId: existingSession?.webId || '',
          app: await this.clientDisplay(ctx, String(context.client_id || ''))
        });
      }

      return payload;
    },

    async postAuthorizeUser(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.noStore(ctx);
      this.requireBrowserPostOrigin(ctx, {allowForm:true});
      const body = this.body(ctx);
      const csrfToken = this.getCookie(ctx, this.settings.csrfCookieName);
      if (!csrfToken) {
        throw new MoleculerError('CSRF cookie is required', 403, 'LOGIN_REQUIRED');
      }

      // OAuth consent is a fresh owner action. SemApps RS256 user tokens
      // carry no credential epoch, so a token minted before a password
      // change could otherwise approve a new grant for up to one hour.
      // Only the live, credential-verifier-bound browser session may
      // approve. The grant writer still checks that session atomically.
      const ownerSession = await this.requireBrowserOwnerSession(ctx);
      const result = await this.authorizeDecision(ctx, body, csrfToken, ownerSession.webId);
      ctx.meta.$statusCode = 302;
      ctx.meta.$location = result.redirect_uri;
      return { redirect: result.redirect_uri };
    },

    async loginSession(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.noStore(ctx);
      this.requireBrowserPostOrigin(ctx, {allowForm:true});
      const body = this.body(ctx);
      const username = String(body.username || '').trim();
      const password = String(body.password || '');
      if (!username || !password) {
        throw new MoleculerError('username and password are required', 400, 'INVALID_REQUEST');
      }

      // ATProto apps (Germ, Bluesky's) send people here knowing them by handle or DID, as Bluesky's sign-in page
      // accepts them; map those to the account's username first. Emails and usernames pass through unchanged.
      const loginName = await this.accountUsernameFor(ctx, username);

      let account;
      try {
        // auth.account.verify returns the authenticated record, including
        // email-login aliases. A separate findByUsername lookup can select
        // a different account or a tombstone after a concurrent mutation.
        account = await this.runSafely(() =>
          ctx.call<OwnerAccount | null | undefined>('auth.account.verify', { username: loginName, password })
        );
      } catch {
        throw new MoleculerError('Invalid credentials', 401, 'LOGIN_REQUIRED');
      }
      const webId = account?.webId;
      if (this.ownerAccountUnsafe(account, webId)) {
        throw new MoleculerError('Invalid credentials', 401, 'LOGIN_REQUIRED');
      }

      // A signed cookie is never usable unless its random id was first
      // durably acknowledged by the shared session authority. Ambiguous
      // Redis writes do not emit a cookie, even if they may leave a TTL key.
      const credentialSeal = this.credentialSealForAccount(account);
      if (!credentialSeal) {
        throw new MoleculerError('Invalid account credentials', 401, 'LOGIN_REQUIRED');
      }
      const sessionId = crypto.randomBytes(32).toString('base64url');
      const token = this.buildSessionToken(webId, sessionId, credentialSeal);
      let registered;
      try {
        registered = await ctx.call('oauth-session-registry.create', {
          webId, sessionId, ttlSec: this.settings.sessionTtlSec
        });
      } catch {
        throw new MoleculerError('Browser session authority unavailable', 503, 'SESSION_AUTHORITY_UNAVAILABLE');
      }
      if (registered !== true) {
        throw new MoleculerError('Browser session authority unavailable', 503, 'SESSION_AUTHORITY_UNAVAILABLE');
      }
      this.setSessionCookie(ctx, token);
      if (this.prefersHtml(ctx)) {
        const requestUri = encodeURIComponent(String(body.request_uri || ''));
        ctx.meta.$statusCode = 303;
        ctx.meta.$location = `/oauth/authorize?request_uri=${requestUri}&format=html`;
        return { redirect: ctx.meta.$location };
      }

      return {
        ok: true,
        webId,
        expires_in: this.settings.sessionTtlSec
      };
    },

    async logoutSession(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.noStore(ctx);
      this.requireBrowserPostOrigin(ctx, {allowForm:true,allowEmptyBody:true});
      const signed = this.getSession(ctx);
      if (signed) {
        let result;
        try {
          result = await ctx.call<{ revoked?: unknown } | null>('oauth-session-registry.revoke', {
            webId: signed.webId, sessionId: signed.sessionId
          });
        } catch {
          throw new MoleculerError('Browser session revocation unavailable', 503, 'SESSION_AUTHORITY_UNAVAILABLE');
        }
        if (!result || typeof result.revoked !== 'boolean') {
          throw new MoleculerError('Browser session revocation unavailable', 503, 'SESSION_AUTHORITY_UNAVAILABLE');
        }
      }
      // Missing, expired or already revoked cookies are harmless; do not
      // claim any active grant was revoked without the Redis acknowledgement.
      this.clearSessionCookie(ctx);
      return { ok: true };
    },

    async postAuthorizeInternal(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.noStore(ctx);
      if (!this.settings.allowInternalAuthorizeFallback) {
        throw new MoleculerError('Internal authorize fallback is disabled', 403, 'LOGIN_REQUIRED');
      }
      this.requireInternalAuth(ctx);
      const body = this.body(ctx);
      const csrfToken = this.getCookie(ctx, this.settings.csrfCookieName);
      if (!csrfToken) {
        throw new MoleculerError('CSRF cookie is required', 403, 'LOGIN_REQUIRED');
      }

      const canonicalAccountId = this.parseCanonicalAccountId(body.canonicalAccountId);
      const result = await this.authorizeDecision(ctx, body, csrfToken, canonicalAccountId);
      ctx.meta.$statusCode = 302;
      ctx.meta.$location = result.redirect_uri;
      return { redirect: result.redirect_uri };
    },

    async exchangeToken(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.noStore(ctx);
      const body = this.body(ctx);
      const proof = this.getDpopHeader(ctx);
      const nonce = this.getDpopNonceHeader(ctx);

      return this.runSafely(() =>
        ctx.call('oauth-token.exchange', {
          ...body,
          dpop_proof: proof,
          dpop_nonce: nonce,
          htm: 'POST',
          htu: this.oauthEndpoint('/oauth/token')
        })
      );
    },

    // RFC 7009: an app signs itself out by sending its refresh token as `token` (`refresh_token` is still taken).
    // The answer is the same whether or not anything was revoked (section 2.2). A client_id that is sent must be
    // the token's own, so one app cannot sign another out with a token it saw.
    async revoke(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.noStore(ctx);
      const body = this.body(ctx);
      const token = typeof body.token === 'string' && body.token ? body.token : body.refresh_token;
      if (typeof token !== 'string' || !token) {
        throw new MoleculerError('token is required', 400, 'INVALID_REQUEST');
      }
      if (token.length < 10 || token.length > 4096) return { revoked: true };

      const info = await this.runSafely(() =>
        ctx.call<{ familyId?: string; clientId?: string } | null>('oauth-refresh-session.introspectRefreshToken', {
          refreshToken: token
        })
      );
      const clientId = typeof body.client_id === 'string' ? body.client_id : undefined;
      if (info && info.familyId && (clientId === undefined || info.clientId === clientId)) {
        await this.runSafely(() =>
          ctx.call('oauth-refresh-session.revokeFamily', {
            familyId: info.familyId
          })
        );
      }
      return { revoked: true };
    },

    // Post-enrollment owner consent management. This route is deliberately
    // browser-session-only: historic SemApps RS256 bearer credentials are
    // not yet bound to password-verifier or independent restore epochs.
    async getOwnerGrant(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.noStore(ctx);
      const session = await this.requireBrowserOwnerSession(ctx);
      const clientId = this.requireOwnerGrantClientId(ctx.meta?.$query?.client_id);
      const grant = await this.runSafely(() => ctx.call<ConsentGrant | null>('oauth-consent.get', {
        canonicalAccountId:session.webId,clientId
      }));
      if (!grant || grant.revoked!==false) {
        return { client_id:clientId, consented:false };
      }
      const csrfToken=this.randomToken();
      const fingerprint=this.requestFingerprint(ctx);
      const challenge=await this.runSafely(() => ctx.call<ConsentChallenge>('oauth-consent-challenge.mint',{
        requestUri:this.ownerGrantRevokeLabel(session,clientId,grant.grantId),
        fingerprint,csrfToken
      }));
      return {
        client_id:clientId,consented:true,scope:grant.scope,
        grant_id:grant.grantId,challenge_id:challenge.challengeId,
        csrf_token:csrfToken,expires_at:challenge.expiresAt
      };
    },

    async revokeOwnerGrant(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.noStore(ctx);
      this.requireBrowserPostOrigin(ctx);
      const session=await this.requireBrowserOwnerSession(ctx);
      const body=this.body(ctx);
      const clientId=this.requireOwnerGrantClientId(body.client_id);
      const expectedGrantId=body.grant_id;
      if (typeof expectedGrantId!=='string' ||
          !/^[A-Za-z0-9_-]{32}$/u.test(expectedGrantId) ||
          typeof body.challenge_id!=='string' ||
          !/^[A-Za-z0-9_-]{32}$/u.test(body.challenge_id) ||
          typeof body.csrf_token!=='string' ||
          !/^[A-Za-z0-9_-]{32}$/u.test(body.csrf_token)) {
        throw new MoleculerError('Invalid owner revocation request',400,'INVALID_REQUEST');
      }
      // Always consume a challenge exactly once, across every API replica.
      // Do not retry GETDEL when acknowledgement is uncertain.
      const challenge=await this.runSafely(() =>
        ctx.call<ConsentChallenge | null>('oauth-consent-challenge.consume',{
          challengeId:body.challenge_id
        }));
      const now=Math.floor(Date.now()/1000);
      if (!challenge ||
          challenge.requestUri!==this.ownerGrantRevokeLabel(
            session,clientId,expectedGrantId) ||
          challenge.fingerprint!==this.requestFingerprint(ctx) ||
          !Number.isSafeInteger(challenge.expiresAt) ||
          challenge.expiresAt<=now) {
        throw new MoleculerError('Owner challenge expired or mismatched',403,'LOGIN_REQUIRED');
      }
      const validCsrf=await this.runSafely(() =>
        ctx.call('oauth-consent-challenge.verifyCsrf',{
          expectedHash:challenge.csrfHash,csrfToken:body.csrf_token
        }));
      if (validCsrf!==true) {
        throw new MoleculerError('Owner challenge invalid',403,'LOGIN_REQUIRED');
      }
      const outcome=await this.runSafely(() => ctx.call<{ revoked?: boolean } | null>(
        'oauth-consent.revokeOwnerGeneration',{
          canonicalAccountId:session.webId,clientId,
          expectedGrantId,ownerSessionId:session.sessionId
        }));
      if (outcome?.revoked!==true) {
        // A concurrent reapproval wins. Never revoke or report success on
        // a different, newly minted consent generation.
        ctx.meta.$statusCode=409;
        return {revoked:false,error:'consent_changed',client_id:clientId};
      }
      return {revoked:true,client_id:clientId};
    },

    async getClientMetadata(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.noStore(ctx);
      const id = decodeURIComponent(String(ctx.params.id || '').trim());
      if (!id) {
        throw new MoleculerError('client metadata id is required', 400, 'INVALID_REQUEST');
      }

      if (id.startsWith('http://') || id.startsWith('https://')) {
        return this.runSafely(() =>
          ctx.call('oauth-client-metadata.resolveClientMetadata', { clientId: id })
        );
      }

      const cached = await this.runSafely(() =>
        ctx.call('oauth-client-metadata.getCachedByHash', { hash: id })
      );
      if (!cached) {
        ctx.meta.$statusCode = 404;
        return { error: 'not_found' };
      }
      return cached;
    },

    async getDpopNonce(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.noStore(ctx);
      return this.runSafely(() =>
        ctx.call('oauth-dpop-nonce.mintNonce', {
          audience: this.settings.issuer
        })
      );
    },

    async introspect(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.requireInternalAuth(ctx);
      const body = this.body(ctx);
      return this.runSafely(() =>
        ctx.call('oauth-token.introspectAccessToken', {
          token: String(body.token || '')
        })
      );
    },

    async revokeFamily(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.requireInternalAuth(ctx);
      const body = this.body(ctx);
      return this.runSafely(() =>
        ctx.call('oauth-refresh-session.revokeFamily', {
          familyId: String(body.familyId || '')
        })
      );
    },

    async health(this: OauthApiServiceThis, ctx: OauthApiContext) {
      this.requireInternalAuth(ctx);
      return {
        ok: true,
        service: 'oauth-api',
        issuer: this.settings.issuer,
        now: new Date().toISOString()
      };
    }
  },

  methods: {
    noStore(this: OauthApiServiceThis, ctx: OauthApiContext) {
      ctx.meta.$responseHeaders = {
        ...(ctx.meta.$responseHeaders || {}),
        'Cache-Control': 'no-store',
        Pragma: 'no-cache',
        'X-Content-Type-Options': 'nosniff'
      };
    },

    oauthEndpoint(this: OauthApiServiceThis, pathname: unknown) {
      const base = String(this.settings.issuer || '').replace(/\/+$/, '');
      const path = String(pathname || '').startsWith('/') ? String(pathname) : `/${String(pathname || '')}`;
      return `${base}${path}`;
    },

    body(this: OauthApiServiceThis, ctx: OauthApiContext) {
      return (ctx.params && typeof ctx.params === 'object') ? ctx.params : {};
    },

    async runSafely<T>(this: OauthApiServiceThis, fn: () => Promise<T>): Promise<T> {
      try {
        return await fn();
      } catch (error) {
        throw this.normalizeError(error as ErrorLike | null | undefined);
      }
    },

    normalizeError(error: ErrorLike | null | undefined) {
      if (error instanceof MoleculerError) {
        return new MoleculerError(
          sanitizeErrorMessage(error.message),
          error.code,
          error.type,
          error.data
        );
      }
      // A rejection with no error at all (null, undefined) is an unknown error too.
      if (!error) {
        return new MoleculerError(sanitizeErrorMessage(undefined), 500, 'OAUTH_REQUEST_FAILED');
      }
      const status = Number.isFinite(Number(error.code)) ? Number(error.code) : 500;
      const type = typeof error.type === 'string' ? error.type : 'OAUTH_REQUEST_FAILED';
      return new MoleculerError(sanitizeErrorMessage(error.message), status, type);
    },

    requireInternalAuth(this: OauthApiServiceThis, ctx: OauthApiContext) {
      const header = ctx.meta?.$headers?.authorization || ctx.meta?.$headers?.Authorization;
      if (!header || !String(header).startsWith('Bearer ')) {
        throw new MoleculerError('Missing bearer token', 401, 'AUTH_FAILED');
      }
      const token = String(header).slice(7);
      if (!internalTokenMatches(token, this.settings.auth.internalBearerToken)) {
        throw new MoleculerError('Invalid bearer token', 403, 'AUTH_FAILED');
      }
    },

    ownerAccountUnsafe(account: OwnerAccount | null | undefined, webId: unknown) {
      if (!account || typeof account !== 'object' || Array.isArray(account) ||
          typeof webId !== 'string' || account.webId !== webId ||
          webId.length < 8 || webId.length > 2048 ||
          (account.deletedAt !== undefined && account.deletedAt !== null)) {
        return true;
      }
      try {
        const uri = new URL(webId);
        return uri.protocol !== 'https:' || !uri.hostname ||
          !!uri.username || !!uri.password || !!uri.search || uri.href !== webId;
      } catch {
        return true;
      }
    },

    credentialSealForAccount(this: OauthApiServiceThis, account: OwnerAccount | null | undefined) {
      const hash = account?.hashedPassword;
      if (typeof account?.webId !== 'string' ||
          typeof hash !== 'string' || hash.length < 40 || hash.length > 512) {
        return null;
      }
      // HMAC domain separation prevents password-verifier disclosure and
      // excludes raw bcrypt strings from browser storage or logs.
      return crypto.createHmac('sha256', this.settings.sessionSecret)
        .update('paper-oauth-credential-session-v1:')
        .update(JSON.stringify([account.webId, hash]), 'utf8')
        .digest('base64url');
    },

    sessionCredentialMatches(this: OauthApiServiceThis, session: BrowserSession | null | undefined, account: OwnerAccount | null | undefined) {
      const expected = this.credentialSealForAccount(account);
      return !!expected && typeof session?.credentialSeal === 'string' &&
        /^[A-Za-z0-9_-]{43}$/u.test(session.credentialSeal) &&
        crypto.timingSafeEqual(Buffer.from(expected, 'ascii'),
          Buffer.from(session.credentialSeal, 'ascii'));
    },

    async isCurrentBrowserSessionAccount(this: OauthApiServiceThis, ctx: OauthApiContext, signedSession: BrowserSession) {
      try {
        const account = await ctx.call<OwnerAccount | null | undefined>('auth.account.findByWebId', {
          webId: signedSession.webId
        });
        return !this.ownerAccountUnsafe(account, signedSession.webId) &&
          this.sessionCredentialMatches(signedSession, account);
      } catch {
        return false;
      }
    },

    async isActiveBrowserSession(ctx: OauthApiContext, signedSession: BrowserSession | null) {
      if (!signedSession) return false;
      try {
        return await ctx.call('oauth-session-registry.verify', {
          webId: signedSession.webId, sessionId: signedSession.sessionId
        }) === true;
      } catch {
        // Missing Redis or a stale replica is DENY, never a positive cache.
        return false;
      }
    },

    async requireBrowserOwnerSession(this: OauthApiServiceThis, ctx: OauthApiContext) {
      const headers=ctx.meta?.$headers || {};
      if (headers.authorization!==undefined || headers.Authorization!==undefined) {
        throw new MoleculerError('Owner browser login required',401,'LOGIN_REQUIRED');
      }
      const session=this.getSession(ctx);
      if (!session || await this.requireUserWebId(ctx)!==session.webId) {
        throw new MoleculerError('Owner browser login required',401,'LOGIN_REQUIRED');
      }
      return session;
    },

    requireOwnerGrantClientId(value: unknown) {
      if (typeof value!=='string' || value.length<8 || value.length>2048) {
        throw new MoleculerError('Client id invalid',400,'INVALID_REQUEST');
      }
      try {
        const parsed=new URL(value);
        if (parsed.protocol!=='https:' || !parsed.hostname || parsed.username ||
            parsed.password || parsed.hash || parsed.href!==value) {
          throw Error('Not a canonical HTTPS client id');
        }
      } catch {
        throw new MoleculerError('Client id invalid',400,'INVALID_REQUEST');
      }
      return value;
    },

    ownerGrantRevokeLabel(this: OauthApiServiceThis, session: BrowserSession,clientId: string,grantId: string) {
      return 'paper:owner-consent-revoke:v1:'+
        crypto.createHmac('sha256',this.settings.sessionSecret)
          .update(JSON.stringify([session.webId,session.sessionId,clientId,grantId]))
          .digest('hex');
    },

    requireBrowserPostOrigin(this: OauthApiServiceThis, ctx: OauthApiContext, {allowForm=false,allowEmptyBody=false}: { allowForm?: boolean; allowEmptyBody?: boolean }={}) {
      // The authorization/login forms are hosted at this provider origin,
      // never at an attacker-controlled OAuth client redirect origin.
      // No Referer fallback or absent Origin bypass for legacy browsers.
      const headers=ctx.meta?.$headers || {};
      let expected;
      try {
        const parsed=new URL(this.settings.issuer);
        if (parsed.protocol!=='https:' || parsed.username ||
            parsed.password || parsed.hash || parsed.search) throw Error('Bad issuer');
        expected=parsed.origin;
      } catch {
        throw new MoleculerError('Browser session origin unavailable',
          503,'SESSION_AUTHORITY_UNAVAILABLE');
      }
      const both=(lower: string,upper: string)=>{
        if (headers[lower]!==undefined && headers[upper]!==undefined &&
            headers[lower]!==headers[upper]) return null;
        return headers[lower]===undefined ? headers[upper] : headers[lower];
      };
      const origin=both('origin','Origin');
      const contentType=both('content-type','Content-Type');
      const site=both('sec-fetch-site','Sec-Fetch-Site');
      const format=allowForm ?
        /^application\/(?:json|x-www-form-urlencoded)(?:\s*;|\s*$)/iu :
        /^application\/json(?:\s*;|\s*$)/iu;
      if (typeof origin!=='string' || origin!==expected ||
          (!(allowEmptyBody && contentType===undefined) &&
            (typeof contentType!=='string' || !format.test(contentType))) ||
          (site!==undefined && site!=='same-origin')) {
        throw new MoleculerError('Same-origin browser request required',
          403,'LOGIN_REQUIRED');
      }
    },

    async requireUserWebId(this: OauthApiServiceThis, ctx: OauthApiContext) {
      const fromBearer = await this.tryUserBearerWebId(ctx);
      const session = fromBearer ? null : this.getSession(ctx);
      const webId = fromBearer || session?.webId;
      if (!webId || (session && !await this.isActiveBrowserSession(ctx, session))) {
        throw new MoleculerError('Login is required to approve authorization', 401, 'LOGIN_REQUIRED');
      }
      // A previously authenticated HMAC cookie or verified JWT is not
      // evidence that an account still exists. SemApps auth.account's
      // findByWebId can return a tombstoned record. Never authorize it.
      let account;
      try {
        account = await ctx.call<OwnerAccount | null | undefined>('auth.account.findByWebId', { webId });
      } catch {
        throw new MoleculerError('Owner account is unavailable', 401, 'LOGIN_REQUIRED');
      }
      if (this.ownerAccountUnsafe(account, webId) ||
          (session && !this.sessionCredentialMatches(session, account))) {
        throw new MoleculerError('Owner account is unavailable', 401, 'LOGIN_REQUIRED');
      }
      return webId;
    },

    async tryUserBearerWebId(this: OauthApiServiceThis, ctx: OauthApiContext) {
      const lower = ctx.meta?.$headers?.authorization;
      const upper = ctx.meta?.$headers?.Authorization;
      if (lower === undefined && upper === undefined) {
        return null;
      }
      // A supplied but invalid Authorization header must never fall back
      // to a valid cookie. Reject conflicting duplicate header values.
      const invalid = () => {
        throw new MoleculerError('A valid server-signed user token is required', 401, 'LOGIN_REQUIRED');
      };
      if (lower !== undefined && upper !== undefined && lower !== upper) {
        return invalid();
      }
      const header = lower === undefined ? upper : lower;
      if (typeof header !== 'string' || header.length > 8192) {
        return invalid();
      }
      const match = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/iu.exec(header);
      if (!match) {
        return invalid();
      }
      let payload;
      try {
        // SemApps auth.jwt.decodeToken is deliberately UNVERIFIED.
        // Only verifyServerSignedToken checks RS256 and expiry.
        payload = await ctx.call<ServerSignedTokenPayload | null>('auth.jwt.verifyServerSignedToken', { token: match[1] });
      } catch {
        return invalid();
      }
      // Upstream SemApps generateServerSignedToken currently adds iat
      // but does NOT set exp. Never let an indefinitely valid historical
      // signed JWT authorize a fresh Paper app consent years later.
      const now = Math.floor(Date.now() / 1000);
      if (!payload || typeof payload !== 'object' || Array.isArray(payload) ||
          typeof payload.webId !== 'string' ||
          payload.webId.length < 8 || payload.webId.length > 2048 ||
          !Number.isSafeInteger(payload.iat) ||
          payload.iat > now + 60 || payload.iat <= now - 3600) {
        return invalid();
      }
      let uri;
      try {
        uri = new URL(payload.webId);
      } catch {
        return invalid();
      }
      if (uri.protocol !== 'https:' || !uri.hostname || uri.username ||
          uri.password || uri.search || uri.href !== payload.webId) {
        return invalid();
      }
      return payload.webId;
    },

    prefersHtml(this: OauthApiServiceThis, ctx: OauthApiContext) {
      const queryFormat = String(ctx.meta?.$query?.format || '').toLowerCase();
      if (queryFormat === 'html') return true;
      const accept = String(ctx.meta?.$headers?.accept || ctx.meta?.$headers?.Accept || '').toLowerCase();
      return accept.includes('text/html');
    },

    setHtmlResponse(this: OauthApiServiceThis, ctx: OauthApiContext) {
      ctx.meta.$responseHeaders = {
        ...(ctx.meta.$responseHeaders || {}),
        'Content-Type': 'text/html; charset=utf-8',
        // The approval page runs no script, loads only the app's https logo, and is never shown inside another site.
        // No form-action: browsers apply it to the redirect to the app after the decision.
        'Content-Security-Policy':
          "default-src 'none'; style-src 'unsafe-inline'; img-src https:; frame-ancestors 'none'; base-uri 'none'",
        'X-Frame-Options': 'DENY'
      };
    },

    /**
     * The approval page, drawn and worded like the Pod's approval screen for Solid-OIDC apps (utils/approval-page.mts)
     * so every app asks the same way. Its forms post to this address only.
     */
    renderAuthorizePage(this: OauthApiServiceThis, context: Record<string, unknown>, state: AuthorizePageState) {
      const scope = String(context.scope || '');
      const clientId = String(context.client_id || '');
      return renderApprovalPage({
        requestUri: String(context.request_uri || ''),
        consentChallenge: String(context.consent_challenge || ''),
        clientId,
        scope,
        permissions: describePermissions(scope),
        spaces: this.describeSpaceGrants(scope),
        loginHint: String(context.login_hint || ''),
        app: { ...state.app, verified: verifiedApp(clientId) },
        session: { signedIn: state.hasSession, webId: state.webId },
        primaryColor: primaryColor()
      });
    },

    /**
     * The app's name and logo from its client metadata, which the request already fetched. Display only: when it
     * cannot be read, the page names the app by its address.
     */
    async clientDisplay(this: OauthApiServiceThis, ctx: OauthApiContext, clientId: string) {
      if (!clientId) return {};
      try {
        const metadata = await ctx.call<Record<string, unknown> | null>('oauth-client-metadata.resolveClientMetadata', {
          clientId
        });
        const name = typeof metadata?.client_name === 'string' ? metadata.client_name.slice(0, 200) : undefined;
        const logoUri = typeof metadata?.logo_uri === 'string' ? metadata.logo_uri : undefined;
        return { name, logoUri };
      } catch {
        return {};
      }
    },

    /**
     * What each `space:` grant in a requested scope lets the app do, in plain words, so the owner sees what they
     * approve: which spaces (by type and whose), which actions, which collections, and whether it can manage them.
     * The sidecar enforces the grants (spaces/SpaceGrants); this only describes them.
     */
    describeSpaceGrants(this: OauthApiServiceThis, scope: string): string[] {
      const lines: string[] = [];
      for (const item of scope.split(/\s+/u).slice(0, 64)) {
        if (!item.startsWith('space:')) continue;
        const [rawType = '', query = ''] = item.slice('space:'.length).split('?', 2);
        let type = '';
        try {
          type = decodeURIComponent(rawType);
        } catch {
          continue;
        }
        if (!type) continue;
        const params = new URLSearchParams(query);
        const authority = params.get('authority') || 'self';
        const whose =
          authority === 'self' ? 'my own' : authority === '*' ? "anyone's" : `${authority}'s`;
        const kind = type === '*' ? 'any type' : type;
        const actions = params.getAll('action');
        const effective = actions.length ? actions : ['read', 'create', 'update', 'delete'];
        const collections = params.getAll('collection');
        const writes = effective.filter(a => a === 'create' || a === 'update' || a === 'delete');
        const parts: string[] = [];
        if (effective.includes('read')) parts.push('read everything in them');
        else if (effective.includes('read_self')) parts.push('read my own records in them');
        if (writes.length) {
          parts.push(
            collections.length === 0
              ? 'write nothing (no collections named)'
              : `${writes.join(', ')} records in ${collections.includes('*') ? 'any collection' : collections.join(', ')}`
          );
        }
        // `manage=update` also adds and removes members (sidecar spaces/AtSpaceXrpc), so it is said in those words.
        const manageWords: Record<string, string> = {
          create: 'create new spaces',
          update: 'change their settings and who is in them',
          delete: 'delete them'
        };
        const manage = params.getAll('manage').filter(op => Object.hasOwn(manageWords, op));
        if (manage.length) parts.push(manage.map(op => manageWords[op]).join(', '));
        lines.push(`Spaces of ${kind}, ${whose}: ${parts.length ? parts.join('; ') : 'nothing'}`);
      }
      return lines;
    },

    /**
     * The local username to check a password against: a handle (`alice.example.com`, `@alice.example.com`) or an
     * ATProto DID is looked up in the account's identity binding; anything else (a username, an email) is used as
     * typed. A name that matches no account is also used as typed, so the answer stays "Invalid credentials".
     */
    async accountUsernameFor(this: OauthApiServiceThis, ctx: OauthApiContext, typed: string): Promise<string> {
      const name = typed.startsWith('@') && typed.indexOf('@', 1) === -1 ? typed.slice(1) : typed;
      const isDid = /^did:(plc:[a-z2-7]{24}|web:[a-zA-Z0-9.-]+)$/u.test(name);
      const isHandle = !isDid && !name.includes('@') && /^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/u.test(name);
      if (!isDid && !isHandle) return typed;
      try {
        const binding = await ctx.call<{ webId?: string | null } | null>(
          isDid ? 'identitybindings.getByDid' : 'identitybindings.getByHandle',
          isDid ? { atprotoDid: name } : { atprotoHandle: name.toLowerCase() }
        );
        if (!binding?.webId) return typed;
        const owner = await ctx.call<{ username?: string } | null>('auth.account.findByWebId', { webId: binding.webId });
        return typeof owner?.username === 'string' && owner.username ? owner.username : typed;
      } catch {
        return typed;
      }
    },

    escapeHtml(value: unknown) {
      return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    },

    signSessionPayload(this: OauthApiServiceThis, payload: string) {
      return crypto
        .createHmac('sha256', this.settings.sessionSecret)
        .update(payload, 'utf8')
        .digest('base64url');
    },

    buildSessionToken(this: OauthApiServiceThis, webId: unknown, sessionId: unknown, credentialSeal: unknown) {
      // Deliberately do not mint a legacy stateless cookie. Every new token
      // contains a CSPRNG nonce registered before the cookie is returned.
      if (typeof sessionId !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(sessionId)) {
        throw new Error('Browser session id missing or malformed');
      }
      if (typeof credentialSeal !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(credentialSeal)) {
        throw new Error('Credential version proof is required');
      }
      const iat = Math.floor(Date.now() / 1000);
      const exp = iat + this.settings.sessionTtlSec;
      const payload = Buffer.from(JSON.stringify({ webId, iat, exp, sessionId, credentialSeal }), 'utf8').toString('base64url');
      const sig = this.signSessionPayload(payload);
      return `${payload}.${sig}`;
    },

    getSession(this: OauthApiServiceThis, ctx: OauthApiContext) {
      const raw = this.getCookie(ctx, this.settings.sessionCookieName);
      // Only the exact two-segment HMAC token format is valid. The SHA-256
      // base64url MAC has exactly 43 ASCII characters. A malformed or
      // wrong-length signature must be denied before timingSafeEqual (which
      // otherwise throws for unequal buffer lengths).
      if (typeof raw !== 'string' || raw.length > 4096) return null;
      const segments = raw.split('.');
      if (segments.length !== 2) return null;
      const [payload, sig] = segments;
      if (!payload || !/^[A-Za-z0-9_-]{43}$/u.test(sig!)) return null;
      const expected = this.signSessionPayload(payload);
      if (!crypto.timingSafeEqual(
        Buffer.from(sig!, 'ascii'), Buffer.from(expected, 'ascii')
      )) return null;
      let decoded;
      try {
        decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
      } catch {
        return null;
      }
      const exp = decoded?.exp, iat = decoded?.iat;
      const webId = decoded?.webId, sessionId = decoded?.sessionId;
      const credentialSeal = decoded?.credentialSeal;
      const now = Math.floor(Date.now() / 1000);
      if (!Number.isSafeInteger(exp) || !Number.isSafeInteger(iat) ||
          iat > now + 60 || iat < now - 86400 ||
          exp <= now || exp <= iat || exp > iat + this.settings.sessionTtlSec ||
          typeof webId !== 'string' || webId.length < 8 || webId.length > 2048 ||
          typeof sessionId !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(sessionId) ||
          typeof credentialSeal !== 'string' ||
          !/^[A-Za-z0-9_-]{43}$/u.test(credentialSeal)) {
        return null;
      }
      return { webId, exp, sessionId, credentialSeal };
    },

    setSessionCookie(this: OauthApiServiceThis, ctx: OauthApiContext, token: string) {
      const secure = this.settings.issuer.startsWith('https://');
      const parts = [
        `${this.settings.sessionCookieName}=${encodeURIComponent(token)}`,
        'Path=/oauth',
        'HttpOnly',
        'SameSite=Lax',
        `Max-Age=${this.settings.sessionTtlSec}`
      ];
      if (secure) parts.push('Secure');
      this.appendSetCookie(ctx, parts.join('; '));
    },

    clearSessionCookie(this: OauthApiServiceThis, ctx: OauthApiContext) {
      const secure = this.settings.issuer.startsWith('https://');
      const parts = [
        `${this.settings.sessionCookieName}=`,
        'Path=/oauth',
        'HttpOnly',
        'SameSite=Lax',
        'Max-Age=0'
      ];
      if (secure) parts.push('Secure');
      this.appendSetCookie(ctx, parts.join('; '));
    },

    appendSetCookie(ctx: OauthApiContext, cookie: string) {
      const existing = ctx.meta?.$responseHeaders?.['Set-Cookie'];
      if (!existing) {
        ctx.meta.$responseHeaders = {
          ...(ctx.meta.$responseHeaders || {}),
          'Set-Cookie': cookie
        };
        return;
      }

      const values = Array.isArray(existing) ? existing.slice() : [existing];
      values.push(cookie);
      ctx.meta.$responseHeaders = {
        ...(ctx.meta.$responseHeaders || {}),
        'Set-Cookie': values
      };
    },

    parseCanonicalAccountId(value: unknown) {
      const canonicalAccountId = String(value || '').trim();
      if (!canonicalAccountId) {
        throw new MoleculerError('canonicalAccountId is required for internal authorization', 400, 'INVALID_REQUEST');
      }
      if (!canonicalAccountId.startsWith('http://') && !canonicalAccountId.startsWith('https://')) {
        throw new MoleculerError('canonicalAccountId must be an absolute URL', 400, 'INVALID_REQUEST');
      }
      return canonicalAccountId;
    },

    async authorizeDecision(this: OauthApiServiceThis, ctx: OauthApiContext, body: Record<string, unknown>, csrfToken: string, canonicalAccountId: string) {
      const headers = ctx.meta?.$headers || {};
      // A browser approval carries its exact live nonce to the atomic
      // consent grant write, serializing logout against owner approval.
      // Explicitly verified provider bearers have no browser session.
      const ownerSessionId = headers.authorization === undefined &&
        headers.Authorization === undefined ? this.getSession(ctx)?.sessionId : undefined;
      return this.runSafely(() =>
        ctx.call<{ redirect_uri: string }>('oauth-authorization.authorize', {
          request_uri: body.request_uri,
          decision: body.decision,
          consentChallenge: body.consent_challenge,
          requestFingerprint: this.requestFingerprint(ctx),
          csrfToken,
          canonicalAccountId,
          ownerSessionId
        })
      );
    },

    getDpopHeader(this: OauthApiServiceThis, ctx: OauthApiContext) {
      const header = ctx.meta?.$headers?.dpop || ctx.meta?.$headers?.DPoP;
      if (!header || typeof header !== 'string') {
        throw new MoleculerError('DPoP proof header is required', 401, 'DPOP_PROOF_REQUIRED');
      }
      return String(header).trim();
    },

    getDpopNonceHeader(this: OauthApiServiceThis, ctx: OauthApiContext) {
      const header = ctx.meta?.$headers?.['dpop-nonce'] || ctx.meta?.$headers?.['DPoP-Nonce'];
      return header ? String(header).trim() : undefined;
    },

    parseCookies(this: OauthApiServiceThis, ctx: OauthApiContext) {
      const cookieHeader = ctx.meta?.$headers?.cookie || ctx.meta?.$headers?.Cookie;
      const cookies = Object.create(null);
      if (!cookieHeader || typeof cookieHeader !== 'string') return cookies;
      for (const part of cookieHeader.split(';')) {
        const [rawKey, ...rest] = part.split('=');
        const key = String(rawKey || '').trim();
        if (!key || key.length > 128) continue;
        const encoded = rest.join('=').trim();
        if (encoded.length > 4096) continue;
        try {
          cookies[key] = decodeURIComponent(encoded);
        } catch {
          // An untrusted malformed percent escape must not turn every OAuth
          // route into HTTP 500 or invalidate other well-formed cookies.
        }
      }
      return cookies;
    },

    getCookie(this: OauthApiServiceThis, ctx: OauthApiContext, name: string) {
      return this.parseCookies(ctx)[name];
    },

    setCookie(this: OauthApiServiceThis, ctx: OauthApiContext, name: string, value: unknown) {
      const secure = this.settings.issuer.startsWith('https://');
      const parts = [
        `${name}=${encodeURIComponent(String(value))}`,
        'Path=/oauth/authorize',
        'HttpOnly',
        'SameSite=Lax'
      ];
      if (secure) {
        parts.push('Secure');
      }
      this.appendSetCookie(ctx, parts.join('; '));
    },

    requestFingerprint(this: OauthApiServiceThis, ctx: OauthApiContext) {
      const ip = String(ctx.meta?.$remoteIp || '').split(',')[0]!.trim();
      const userAgent = String(ctx.meta?.$headers?.['user-agent'] || ctx.meta?.$headers?.['User-Agent'] || '');
      return crypto.createHash('sha256').update(`${ip}|${userAgent}`, 'utf8').digest('hex');
    },

    randomToken() {
      return crypto.randomBytes(24).toString('base64url');
    }
  }
};

// Moleculer's service loader reads the default export.
export default OauthApiService;
