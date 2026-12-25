import { createRequire } from 'node:module';
import crypto from 'crypto';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import moleculer from 'moleculer';
import { retryWithBackoff } from '../utils/backoff.mts';
import {
  challengeBinding,
  consumeChallenge,
  rememberChallenge,
  type ChallengeRedis
} from '../utils/passkey-challenges.mts';
import { providerInvitationRedis } from '../utils/provider-invitations.mts';
import { credentialFenceAt, credentialsResetError, predatesFence } from '../utils/credential-fence.mts';
import { requireRecentSignIn, verifyOwnerSession } from '../utils/owner-session.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';

/**
 * Passkey sign-in (WebAuthn) for provider accounts.
 *
 * Hardened on Dec 12 after the passkey review (design: "Passkey sign-in for ActivityPods"):
 * - The signed-in routes read the session through auth.jwt.verifyServerSignedToken, so the signature,
 *   the expiry and the password fingerprint (middlewares/session-lifetime.mts) are all checked. They used
 *   auth.jwt.decodeToken, which does not verify the signature, so an unsigned token naming any WebID could
 *   list, add or remove that account's passkeys.
 * - Adding or removing a passkey needs a sign-in from the last 10 minutes (the session token's iat), is
 *   rate limited per account, and mails the owner, so a stolen session cannot quietly add a passkey of its
 *   own. An emailed password reset removes every passkey (services/core/auth.mts).
 * - Each challenge works once (utils/passkey-challenges.mts) and lapses after 2 minutes.
 * - A session started with a passkey carries cid, the passkey's digest; removing that passkey ends the
 *   sessions it started (middlewares/session-lifetime.mts checks cid through isCredentialActive) and the
 *   Solid-OIDC app sign-ins made from them (utils/oidc-credential-fence.mts).
 * - Sign-in is rate limited per passkey and per client address; an account holds at most 20 passkeys; a
 *   credential ID already registered (to any account) is refused; a deleted account cannot sign in.
 */

/** A stored passkey credential, as the methods read and write it. */
interface PasskeyRecord {
  id?: string | boolean | null;
  credentialId: string;
  webId: string;
  userHandle: string;
  publicKey: string;
  counter: number;
  transports: string[];
  deviceType: string | null;
  backedUp: boolean | null;
  createdAt?: string;
  updatedAt?: string;
  lastUsedAt: string | null;
}
/** A verified session token's payload. */
interface SessionPayload {
  webId: string;
  iat?: unknown;
  cid?: unknown;
}
/** A signed ticket's payload. */
interface TicketPayload {
  kind: string;
  challenge: string;
  webId?: string | null;
  exp?: number;
  rpId?: string;
  origin?: string;
}
/** A WebAuthn response, as the client sends it. */
interface WebauthnResponse {
  id?: unknown;
  rawId?: unknown;
  response?: { userHandle?: unknown };
}
/** A row of a SPARQL SELECT answer. */
type SparqlRow = Record<string, unknown> | null | undefined;
/** The parts of @simplewebauthn/server the actions use. */
interface SimpleWebAuthnServer {
  generateAuthenticationOptions: (options: Record<string, unknown>) => Promise<{ challenge: string }>;
  generateRegistrationOptions: (options: Record<string, unknown>) => Promise<{ challenge: string }>;
  verifyAuthenticationResponse: (options: Record<string, unknown>) => Promise<{
    verified: boolean;
    authenticationInfo?: { newCounter: number };
  }>;
  verifyRegistrationResponse: (options: Record<string, unknown>) => Promise<{
    verified: boolean;
    registrationInfo?: {
      credential: { id: string; publicKey: Uint8Array; counter?: number; transports?: string[] };
      credentialBackedUp?: unknown;
      credentialDeviceType?: string;
    };
  }>;
}
/** The parts of a Moleculer Context the actions, the route hook and the methods use. */
interface PasskeysApiContext {
  params: { ticket?: unknown; response?: WebauthnResponse; credentialId?: unknown; webId?: unknown; cid?: unknown };
  meta: { webId?: string; $headers?: Record<string, unknown>; $statusCode?: number };
  call: <T = unknown>(action: string, params: object) => Promise<T>;
}
/** The parts of the service the lifecycle handler, the actions and the methods use. */
interface PasskeysApiServiceThis {
  settings: {
    routePath: string;
    rpName: string;
    ticketTtlSec: number;
    challengeTimeoutMs: number;
    userVerification: string;
    reauthMaxAgeSec: number;
    maxPasskeysPerAccount: number;
  };
  challengeRedis?: () => Promise<ChallengeRedis>;
  now?: () => number;
  broker: { call: (action: string, params: object) => Promise<unknown> };
  logger: { info: (message: string) => void; warn: (message: string) => void; error: (message: string) => void };
  passkeysDisabledReason?: string;
  registerUnavailableRoute: (origin: string, reason: string | undefined) => Promise<void>;
  getExpectedOrigin: () => string;
  validateSecurityConfiguration: (origin: string) => { ok: boolean; reason?: string };
  buildUnavailableResponse: (ctx: PasskeysApiContext) => { ok: boolean; code: string; message: string };
  getRpId: () => string;
  resolveSession: (ctx: PasskeysApiContext) => Promise<SessionPayload>;
  requireRecentSignIn: (session: SessionPayload) => void;
  challengeStore: () => () => Promise<ChallengeRedis>;
  clientAddress: (ctx: PasskeysApiContext) => string | null;
  credentialDigest: (credentialId: unknown) => string;
  notifyOwner: (ctx: PasskeysApiContext, webId: string, change: 'added' | 'removed') => void;
  currentTime: () => number;
  userHandleForWebId: (webId: unknown) => Buffer;
  ticketSecret: () => string | undefined;
  signTicket: (payload: TicketPayload) => string;
  readTicket: (ticket: unknown, expectedKind: string) => TicketPayload;
  credentialUri: (credentialId: unknown) => string;
  credentialUriForDigest: (digest: string) => string;
  sparqlLiteral: (value: unknown) => string | null;
  normalizeCredentialId: (response: WebauthnResponse) => string;
  requireWebauthnResponse: (response: unknown) => WebauthnResponse;
  upsertCredential: (ctx: PasskeysApiContext, credential: PasskeyRecord) => Promise<PasskeyRecord>;
  touchCredential: (
    ctx: PasskeysApiContext,
    credentialId: string,
    updates: { counter?: unknown; lastUsedAt?: string | null }
  ) => Promise<PasskeyRecord | null>;
  getCredentialByCredentialId: (ctx: PasskeysApiContext, credentialId: unknown) => Promise<PasskeyRecord | null>;
  listCredentialsByWebId: (ctx: PasskeysApiContext, webId: string) => Promise<PasskeyRecord[]>;
  queryCredentials: (ctx: PasskeysApiContext, whereClause: string) => Promise<PasskeyRecord[]>;
  readQueryBinding: (row: SparqlRow, key: string) => string | boolean | null;
  readJsonBinding: (row: SparqlRow, key: string) => string[];
  readBooleanBinding: (row: SparqlRow, key: string) => boolean | null;
  triplestoreRetryPolicy: (error: unknown) => boolean;
  triplestoreQueryWithBackoff: (ctx: PasskeysApiContext, payload: Record<string, unknown>) => Promise<unknown>;
  triplestoreUpdateWithBackoff: (ctx: PasskeysApiContext, payload: Record<string, unknown>) => Promise<unknown>;
}
/** An error, as the retry policy reads it. */
interface RetryableError {
  code?: unknown;
  name?: string;
  message?: string;
}

// @simplewebauthn/server is read with require(), as before, so the same (CommonJS) build is loaded.
// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse
} = require('@simplewebauthn/server') as SimpleWebAuthnServer;
const CONFIG = require('../config/config.js') as Record<string, string | undefined>;

const { MoleculerError } = moleculer.Errors;

const APODS = 'http://activitypods.org/ns/core#';
const PASSKEY_TYPE = 'apods:PasskeyCredential';

export const PasskeysApiService = {
  name: 'passkeys-api',
  dependencies: ['api', 'auth.account', 'auth.jwt'],

  settings: {
    routePath: '/auth/passkeys',
    rpName: CONFIG.INSTANCE_NAME || 'ActivityPods',
    // A challenge is remembered for 2 minutes: the browser prompt times out after 1.
    ticketTtlSec: 2 * 60,
    challengeTimeoutMs: 60 * 1000,
    userVerification: 'required',
    // Adding or removing a passkey needs a sign-in this recent.
    reauthMaxAgeSec: 10 * 60,
    maxPasskeysPerAccount: 20
  },

  async started(this: PasskeysApiServiceThis) {
    const origin = this.getExpectedOrigin();
    const securityValidation = this.validateSecurityConfiguration(origin);

    if (!securityValidation.ok) {
      this.logger.error(`[Passkeys] Disabled: ${securityValidation.reason}`);
      await this.registerUnavailableRoute(origin, securityValidation.reason);
      return;
    }

    await this.broker.call('api.addRoute', {
      route: {
        name: 'passkeys-api',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false } },
        onBeforeCall(
          ctx: PasskeysApiContext,
          route: unknown,
          req: { headers: Record<string, unknown> },
          res: { setHeader: (name: string, value: string) => void }
        ) {
          ctx.meta.$headers = req.headers;
          res.setHeader('Cache-Control', 'no-store');
        },
        aliases: {
          'POST /registration/options': 'passkeys-api.registrationOptions',
          'POST /registration/verify': 'passkeys-api.registrationVerify',
          'POST /authentication/options': 'passkeys-api.authenticationOptions',
          'POST /authentication/verify': 'passkeys-api.authenticationVerify',
          'GET /credentials': 'passkeys-api.listCredentials',
          'DELETE /credentials/:credentialId': 'passkeys-api.deleteCredential'
        },
        cors: {
          origin: [origin],
          methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
          credentials: false
        }
      },
      toBottom: false
    });

    this.logger.info(`[Passkeys] Routes registered under ${this.settings.routePath}`);
  },

  actions: {
    async registrationOptions(this: PasskeysApiServiceThis, ctx: PasskeysApiContext) {
      const session = await this.resolveSession(ctx);
      this.requireRecentSignIn(session);
      const { webId } = session;
      await enforceUserRateLimit(ctx, 'passkey_change', webId, this.logger);
      const account = await ctx.call<{ username?: string } | null>('auth.account.findByWebId', { webId });
      const credentials = await this.listCredentialsByWebId(ctx, webId);
      if (credentials.length >= this.settings.maxPasskeysPerAccount) {
        throw new MoleculerError(
          `An account can hold at most ${this.settings.maxPasskeysPerAccount} passkeys; remove one first`,
          409,
          'PASSKEY_LIMIT_REACHED'
        );
      }
      const options = await generateRegistrationOptions({
        rpName: this.settings.rpName,
        rpID: this.getRpId(),
        userID: this.userHandleForWebId(webId),
        userName: account?.username || webId,
        userDisplayName: account?.username || webId,
        timeout: this.settings.challengeTimeoutMs,
        attestationType: 'none',
        authenticatorSelection: {
          residentKey: 'required',
          userVerification: this.settings.userVerification
        },
        // @simplewebauthn/server 13 takes the stored base64url ID as is; a Buffer here throws, which made adding
        // a second passkey to any account fail.
        excludeCredentials: credentials.map(credential => ({
          id: credential.credentialId,
          transports: credential.transports
        })),
        supportedAlgorithmIDs: [-8, -7, -257]
      });

      await rememberChallenge(this.challengeStore(), options.challenge,
        challengeBinding('registration', webId), this.settings.ticketTtlSec);

      return {
        options,
        ticket: this.signTicket({
          kind: 'registration',
          challenge: options.challenge,
          webId
        })
      };
    },

    async registrationVerify(this: PasskeysApiServiceThis, ctx: PasskeysApiContext) {
      // The ticket's challenge was issued, single-use and for 2 minutes, only after a recent sign-in.
      const session = await this.resolveSession(ctx);
      const { webId } = session;
      const ticket = this.readTicket(ctx.params.ticket, 'registration');

      if (ticket.webId !== webId) {
        throw new MoleculerError(
          'Passkey ticket does not match the authenticated user',
          400,
          'PASSKEY_TICKET_MISMATCH'
        );
      }
      await consumeChallenge(this.challengeStore(), ticket.challenge, challengeBinding('registration', webId));

      let verification;
      try {
        verification = await verifyRegistrationResponse({
          response: this.requireWebauthnResponse(ctx.params.response),
          expectedChallenge: ticket.challenge,
          expectedOrigin: this.getExpectedOrigin(),
          expectedRPID: this.getRpId(),
          requireUserVerification: true
        });
      } catch (_error) {
        throw new MoleculerError('Passkey registration could not be verified', 400, 'PASSKEY_REGISTRATION_FAILED');
      }

      if (!verification.verified || !verification.registrationInfo) {
        throw new MoleculerError('Passkey registration could not be verified', 400, 'PASSKEY_REGISTRATION_FAILED');
      }

      const { credential, credentialBackedUp, credentialDeviceType } = verification.registrationInfo;
      // With attestation 'none' a client chooses the credential ID it reports, so an ID that is already
      // stored, for this account or another, is refused rather than overwritten.
      if (await this.getCredentialByCredentialId(ctx, credential.id)) {
        throw new MoleculerError('This passkey is already registered', 409, 'PASSKEY_ALREADY_REGISTERED');
      }
      // A session from before an emailed reset adds nothing (utils/credential-fence.mts).
      if (predatesFence(session.iat, await credentialFenceAt((a, p) => ctx.call(a, p), webId))) {
        throw credentialsResetError();
      }
      const existing = await this.listCredentialsByWebId(ctx, webId);
      if (existing.length >= this.settings.maxPasskeysPerAccount) {
        throw new MoleculerError(
          `An account can hold at most ${this.settings.maxPasskeysPerAccount} passkeys; remove one first`,
          409,
          'PASSKEY_LIMIT_REACHED'
        );
      }

      const record = await this.upsertCredential(ctx, {
        credentialId: credential.id,
        webId,
        userHandle: this.userHandleForWebId(webId).toString('base64url'),
        publicKey: Buffer.from(credential.publicKey).toString('base64url'),
        counter: credential.counter || 0,
        transports: Array.isArray(credential.transports) ? credential.transports : [],
        deviceType: credentialDeviceType || null,
        backedUp: typeof credentialBackedUp === 'boolean' ? credentialBackedUp : null,
        lastUsedAt: null
      });
      // A reset that began while this was written: take the passkey back out.
      if (predatesFence(session.iat, await credentialFenceAt((a, p) => ctx.call(a, p), webId))) {
        await this.triplestoreUpdateWithBackoff(ctx, {
          query: sanitizeSparqlQuery`
            DELETE { <${this.credentialUri(record.credentialId)}> ?p ?o . }
            WHERE { OPTIONAL { <${this.credentialUri(record.credentialId)}> ?p ?o . } }
          `,
          dataset: 'settings',
          webId: 'system'
        });
        throw credentialsResetError();
      }
      this.notifyOwner(ctx, webId, 'added');

      ctx.meta.$statusCode = 201;
      return {
        ok: true,
        credentialId: record.credentialId,
        createdAt: record.createdAt
      };
    },

    async authenticationOptions(this: PasskeysApiServiceThis, ctx: PasskeysApiContext) {
      const address = this.clientAddress(ctx);
      if (address) await enforceUserRateLimit(ctx, 'passkey_signin_address', address, this.logger);
      const options = await generateAuthenticationOptions({
        rpID: this.getRpId(),
        timeout: this.settings.challengeTimeoutMs,
        userVerification: this.settings.userVerification
      });

      await rememberChallenge(this.challengeStore(), options.challenge,
        challengeBinding('authentication'), this.settings.ticketTtlSec);

      return {
        options,
        ticket: this.signTicket({
          kind: 'authentication',
          challenge: options.challenge
        })
      };
    },

    async authenticationVerify(this: PasskeysApiServiceThis, ctx: PasskeysApiContext) {
      const ticket = this.readTicket(ctx.params.ticket, 'authentication');
      const credentialId = this.normalizeCredentialId(this.requireWebauthnResponse(ctx.params.response));
      const address = this.clientAddress(ctx);
      if (address) await enforceUserRateLimit(ctx, 'passkey_signin_address', address, this.logger);
      await enforceUserRateLimit(ctx, 'passkey_signin_credential', credentialId, this.logger);
      // Used up by this attempt whatever its outcome: one challenge, one try.
      await consumeChallenge(this.challengeStore(), ticket.challenge, challengeBinding('authentication'));

      const storedCredential = await this.getCredentialByCredentialId(ctx, credentialId);

      if (!storedCredential) {
        throw new MoleculerError('Passkey authentication failed', 401, 'PASSKEY_AUTHENTICATION_FAILED');
      }

      const responseUserHandle = ctx.params.response?.response?.userHandle;
      if (responseUserHandle && responseUserHandle !== storedCredential.userHandle) {
        throw new MoleculerError('Passkey authentication failed', 401, 'PASSKEY_AUTHENTICATION_FAILED');
      }

      let verification;
      try {
        verification = await verifyAuthenticationResponse({
          response: this.requireWebauthnResponse(ctx.params.response),
          expectedChallenge: ticket.challenge,
          expectedOrigin: this.getExpectedOrigin(),
          expectedRPID: this.getRpId(),
          credential: {
            id: storedCredential.credentialId,
            publicKey: Buffer.from(storedCredential.publicKey, 'base64url'),
            counter: storedCredential.counter,
            transports: storedCredential.transports
          },
          requireUserVerification: true
        });
      } catch (_error) {
        throw new MoleculerError('Passkey authentication failed', 401, 'PASSKEY_AUTHENTICATION_FAILED');
      }

      if (!verification.verified || !verification.authenticationInfo) {
        throw new MoleculerError('Passkey authentication failed', 401, 'PASSKEY_AUTHENTICATION_FAILED');
      }

      // A deleted (tombstoned) account keeps no way in, even if a record outlived its deletion.
      const account = await ctx.call<{ webId?: unknown; deletedAt?: unknown } | null>('auth.account.findByWebId', {
        webId: storedCredential.webId
      });
      if (!account || account.webId !== storedCredential.webId ||
          (account.deletedAt !== undefined && account.deletedAt !== null)) {
        throw new MoleculerError('Passkey authentication failed', 401, 'PASSKEY_AUTHENTICATION_FAILED');
      }

      const touched = await this.touchCredential(ctx, storedCredential.credentialId, {
        counter: verification.authenticationInfo.newCounter,
        lastUsedAt: new Date().toISOString()
      });
      // Removed meanwhile (a reset, a removal): no session. One removed after this check is still ended by the
      // session's cid (middlewares/session-lifetime.mts).
      if (!touched || touched.webId !== storedCredential.webId) {
        throw new MoleculerError('Passkey authentication failed', 401, 'PASSKEY_AUTHENTICATION_FAILED');
      }

      const token = await ctx.call('auth.jwt.generateServerSignedToken', {
        payload: { webId: storedCredential.webId, cid: this.credentialDigest(storedCredential.credentialId) }
      });

      return {
        ok: true,
        token,
        webId: storedCredential.webId
      };
    },

    async listCredentials(this: PasskeysApiServiceThis, ctx: PasskeysApiContext) {
      const { webId } = await this.resolveSession(ctx);
      const credentials = await this.listCredentialsByWebId(ctx, webId);
      return credentials.map(credential => ({
        credentialId: credential.credentialId,
        createdAt: credential.createdAt,
        updatedAt: credential.updatedAt,
        lastUsedAt: credential.lastUsedAt,
        transports: credential.transports,
        deviceType: credential.deviceType,
        backedUp: credential.backedUp
      }));
    },

    async deleteCredential(this: PasskeysApiServiceThis, ctx: PasskeysApiContext) {
      const session = await this.resolveSession(ctx);
      this.requireRecentSignIn(session);
      const { webId } = session;
      await enforceUserRateLimit(ctx, 'passkey_change', webId, this.logger);
      const credentialId = String(ctx.params.credentialId || '').trim();
      const credential = await this.getCredentialByCredentialId(ctx, credentialId);

      if (!credential || credential.webId !== webId) {
        throw new MoleculerError('Passkey not found', 404, 'PASSKEY_NOT_FOUND');
      }

      await this.triplestoreUpdateWithBackoff(ctx, {
        query: sanitizeSparqlQuery`
          DELETE {
            <${this.credentialUri(credentialId)}> ?p ?o .
          }
          WHERE {
            OPTIONAL { <${this.credentialUri(credentialId)}> ?p ?o . }
          }
        `,
        dataset: 'settings',
        webId: 'system'
      });
      this.notifyOwner(ctx, webId, 'removed');

      return { ok: true };
    },

    /**
     * Whether the passkey a session was started with (its cid) is still stored for that account. Called by
     * middlewares/session-lifetime.mts and utils/oidc-credential-fence.mts; not reachable over HTTP.
     */
    isCredentialActive: {
      visibility: 'public',
      params: {
        webId: { type: 'string', min: 1, max: 2048 },
        cid: { type: 'string', pattern: /^[0-9a-f]{64}$/ }
      },
      async handler(this: PasskeysApiServiceThis, ctx: PasskeysApiContext) {
        const uri = this.credentialUriForDigest(String(ctx.params.cid));
        const records = await this.queryCredentials(ctx, `
          VALUES ?credential { <${uri}> }
          ?credential a apods:PasskeyCredential .
        `);
        return records.some(record => record.webId === ctx.params.webId);
      }
    },

    /**
     * Removes every passkey of an account: after an emailed password reset (services/core/auth.mts) and when the
     * account is deleted (services/management.mts). Not reachable over HTTP.
     */
    removeAllForWebId: {
      visibility: 'public',
      params: {
        webId: { type: 'string', min: 1, max: 2048 }
      },
      async handler(this: PasskeysApiServiceThis, ctx: PasskeysApiContext) {
        const webId = String(ctx.params.webId);
        const credentials = await this.listCredentialsByWebId(ctx, webId);
        for (const credential of credentials) {
          await this.triplestoreUpdateWithBackoff(ctx, {
            query: sanitizeSparqlQuery`
              DELETE {
                <${this.credentialUri(credential.credentialId)}> ?p ?o .
              }
              WHERE {
                OPTIONAL { <${this.credentialUri(credential.credentialId)}> ?p ?o . }
              }
            `,
            dataset: 'settings',
            webId: 'system'
          });
        }
        return { removed: credentials.length };
      }
    },

    unavailable(this: PasskeysApiServiceThis, ctx: PasskeysApiContext) {
      return this.buildUnavailableResponse(ctx);
    }
  },

  methods: {
    async registerUnavailableRoute(this: PasskeysApiServiceThis, origin: string, reason: string | undefined) {
      await this.broker.call('api.addRoute', {
        route: {
          name: 'passkeys-api-unavailable',
          path: this.settings.routePath,
          authorization: false,
          authentication: false,
          bodyParsers: { json: { strict: false } },
          aliases: {
            'POST /registration/options': 'passkeys-api.unavailable',
            'POST /registration/verify': 'passkeys-api.unavailable',
            'POST /authentication/options': 'passkeys-api.unavailable',
            'POST /authentication/verify': 'passkeys-api.unavailable',
            'GET /credentials': 'passkeys-api.unavailable',
            'DELETE /credentials/:credentialId': 'passkeys-api.unavailable'
          },
          cors: {
            origin: [origin],
            methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
            credentials: false
          }
        },
        toBottom: false
      });

      this.logger.warn(`[Passkeys] Unavailable route registered under ${this.settings.routePath}`);
      this.passkeysDisabledReason = reason;
    },

    getExpectedOrigin() {
      const configuredOrigin = process.env.WEBAUTHN_ORIGIN || CONFIG.FRONTEND_URL || CONFIG.BASE_URL;
      return String(configuredOrigin).replace(/\/$/, '');
    },

    validateSecurityConfiguration(this: PasskeysApiServiceThis, origin: string) {
      let parsedOrigin;
      try {
        parsedOrigin = new URL(origin);
      } catch (_error) {
        return { ok: false, reason: 'invalid WEBAUTHN_ORIGIN/SEMAPPS_FRONTEND_URL configuration' };
      }

      const isLocalhost = ['localhost', '127.0.0.1', '[::1]'].includes(parsedOrigin.hostname);

      if (parsedOrigin.protocol !== 'https:' && !isLocalhost) {
        return { ok: false, reason: 'WEBAUTHN_ORIGIN must use https in non-local environments' };
      }

      const secret = this.ticketSecret();
      if (!secret || secret.length < 32) {
        return { ok: false, reason: 'WEBAUTHN_TICKET_SECRET/SEMAPPS_COOKIE_SECRET must be set and >= 32 characters' };
      }

      return { ok: true };
    },

    buildUnavailableResponse(this: PasskeysApiServiceThis, ctx: PasskeysApiContext) {
      ctx.meta.$statusCode = 503;
      return {
        ok: false,
        code: 'PASSKEYS_DISABLED',
        message: this.passkeysDisabledReason || 'Passkeys are not configured for this server'
      };
    },

    getRpId(this: PasskeysApiServiceThis) {
      if (process.env.WEBAUTHN_RP_ID) return String(process.env.WEBAUTHN_RP_ID).trim();
      return new URL(this.getExpectedOrigin()).hostname;
    },

    /**
     * The verified session behind the request's bearer token. auth.jwt.verifyServerSignedToken checks the
     * signature and, through middlewares/session-lifetime.mts, the expiry, the password fingerprint and the
     * passkey the session was started with. Never decodeToken: it does not check the signature.
     */
    async resolveSession(this: PasskeysApiServiceThis, ctx: PasskeysApiContext) {
      return verifyOwnerSession(ctx) as Promise<SessionPayload>;
    },

    requireRecentSignIn(this: PasskeysApiServiceThis, session: SessionPayload) {
      requireRecentSignIn(session, this.currentTime(), this.settings.reauthMaxAgeSec, 'PASSKEY_REAUTH_REQUIRED',
        'Sign in again to change your passkeys');
    },

    currentTime(this: PasskeysApiServiceThis) {
      return this.now ? this.now() : Date.now();
    },

    challengeStore(this: PasskeysApiServiceThis) {
      return this.challengeRedis || providerInvitationRedis;
    },

    /** The client's address as the edge proxy reports it, for the sign-in rate limit; null when unknown. */
    clientAddress(ctx: PasskeysApiContext) {
      const headers = ctx.meta?.$headers || {};
      const forwarded = headers['x-forwarded-for'];
      const first = typeof forwarded === 'string' ? forwarded.split(',')[0]?.trim() : '';
      const real = typeof headers['x-real-ip'] === 'string' ? (headers['x-real-ip'] as string).trim() : '';
      const address = first || real;
      return address && address.length <= 64 && /^[0-9A-Fa-f:.]+$/.test(address) ? address : null;
    },

    credentialDigest(credentialId: unknown) {
      return crypto.createHash('sha256').update(String(credentialId)).digest('hex');
    },

    /** Mails the owner that a passkey was added or removed. A mail that fails is logged; the change stands. */
    notifyOwner(this: PasskeysApiServiceThis, ctx: PasskeysApiContext, webId: string, change: 'added' | 'removed') {
      const when = new Date(this.currentTime()).toUTCString();
      const title = change === 'added' ? 'A passkey was added to your account' : 'A passkey was removed from your account';
      const content = change === 'added'
        ? `A new passkey was added to your account on ${when}. If you did not add it, reset your password from ` +
          'the sign-in page: a reset signs out every session and removes every passkey.'
        : `A passkey was removed from your account on ${when}. Sessions started with it have been signed out. ` +
          'If you did not remove it, reset your password from the sign-in page.';
      ctx.call('mail-notifications.notify', {
        template: { title, content },
        recipientUri: webId,
        activity: { actor: webId, type: 'apods:PasskeyChange', id: `urn:activitypods:passkey-change:${crypto.randomUUID()}` }
      }).catch((error: unknown) => {
        this.logger.warn(`[Passkeys] could not mail the owner about a passkey change: ${(error as Error)?.message}`);
      });
    },

    userHandleForWebId(this: PasskeysApiServiceThis, webId: unknown) {
      return crypto.createHmac('sha256', this.ticketSecret()!).update(String(webId)).digest().subarray(0, 32);
    },

    ticketSecret() {
      return process.env.WEBAUTHN_TICKET_SECRET || process.env.SEMAPPS_COOKIE_SECRET || CONFIG.COOKIE_SECRET;
    },

    signTicket(this: PasskeysApiServiceThis, payload: TicketPayload) {
      const body = Buffer.from(
        JSON.stringify({
          ...payload,
          exp: Date.now() + this.settings.ticketTtlSec * 1000,
          rpId: this.getRpId(),
          origin: this.getExpectedOrigin()
        }),
        'utf8'
      ).toString('base64url');
      const signature = crypto.createHmac('sha256', this.ticketSecret()!).update(body).digest('base64url');
      return `${body}.${signature}`;
    },

    readTicket(this: PasskeysApiServiceThis, ticket: unknown, expectedKind: string) {
      if (typeof ticket !== 'string' || !ticket.includes('.')) {
        throw new MoleculerError('Missing passkey ticket', 400, 'PASSKEY_TICKET_MISSING');
      }

      const [body, providedSignature] = ticket.split('.') as [string, string];
      const expectedSignature = crypto.createHmac('sha256', this.ticketSecret()!).update(body).digest('base64url');
      const provided = Buffer.from(providedSignature, 'utf8');
      const expected = Buffer.from(expectedSignature, 'utf8');

      if (provided.length !== expected.length || !crypto.timingSafeEqual(provided, expected)) {
        throw new MoleculerError('Invalid passkey ticket', 400, 'PASSKEY_TICKET_INVALID');
      }

      const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as TicketPayload;
      if (payload.kind !== expectedKind || payload.exp! < Date.now()) {
        throw new MoleculerError('Expired passkey ticket', 400, 'PASSKEY_TICKET_EXPIRED');
      }
      if (payload.origin !== this.getExpectedOrigin() || payload.rpId !== this.getRpId()) {
        throw new MoleculerError('Passkey ticket origin mismatch', 400, 'PASSKEY_TICKET_ORIGIN_MISMATCH');
      }
      return payload;
    },

    credentialUri(this: PasskeysApiServiceThis, credentialId: unknown) {
      return this.credentialUriForDigest(this.credentialDigest(credentialId));
    },

    /** The record's URI from the SHA-256 of its credential ID (a session's cid). */
    credentialUriForDigest(this: PasskeysApiServiceThis, digest: string) {
      return `${String(CONFIG.BASE_URL || this.getExpectedOrigin()).replace(/\/$/, '')}/_passkeys/${digest}`;
    },

    sparqlLiteral(value: unknown) {
      if (value === null || value === undefined) return null;
      return JSON.stringify(String(value));
    },

    normalizeCredentialId(response: WebauthnResponse) {
      const credentialId = response?.id || response?.rawId;
      if (
        !credentialId ||
        typeof credentialId !== 'string' ||
        credentialId.length > 2048 ||
        !/^[A-Za-z0-9_-]+$/.test(credentialId)
      ) {
        throw new MoleculerError('Missing credential ID', 400, 'PASSKEY_CREDENTIAL_ID_MISSING');
      }
      return credentialId;
    },

    requireWebauthnResponse(response: unknown) {
      if (!response || typeof response !== 'object' || Array.isArray(response)) {
        throw new MoleculerError('Invalid passkey response payload', 400, 'PASSKEY_INVALID_RESPONSE');
      }
      return response as WebauthnResponse;
    },

    async upsertCredential(this: PasskeysApiServiceThis, ctx: PasskeysApiContext, credential: PasskeyRecord) {
      const now = new Date().toISOString();
      const existing = await this.getCredentialByCredentialId(ctx, credential.credentialId);
      const createdAt = existing?.createdAt || now;
      const record: PasskeyRecord = {
        credentialId: credential.credentialId,
        webId: credential.webId,
        userHandle: credential.userHandle,
        publicKey: credential.publicKey,
        counter: Number(credential.counter || 0),
        transports: Array.isArray(credential.transports) ? credential.transports : [],
        deviceType: credential.deviceType || null,
        backedUp: typeof credential.backedUp === 'boolean' ? credential.backedUp : null,
        createdAt,
        updatedAt: now,
        lastUsedAt: credential.lastUsedAt || existing?.lastUsedAt || null
      };
      const triples = [
        `<${this.credentialUri(record.credentialId)}> a ${PASSKEY_TYPE} ;`,
        `  apods:credentialId ${this.sparqlLiteral(record.credentialId)} ;`,
        `  apods:webId ${this.sparqlLiteral(record.webId)} ;`,
        `  apods:userHandle ${this.sparqlLiteral(record.userHandle)} ;`,
        `  apods:publicKey ${this.sparqlLiteral(record.publicKey)} ;`,
        `  apods:counter ${this.sparqlLiteral(record.counter)} ;`,
        `  apods:transportsJson ${this.sparqlLiteral(JSON.stringify(record.transports))} ;`,
        `  apods:updatedAt ${this.sparqlLiteral(record.updatedAt)} ;`,
        `  apods:createdAt ${this.sparqlLiteral(record.createdAt)}`
      ];

      if (record.deviceType)
        triples.splice(triples.length - 1, 0, `  apods:deviceType ${this.sparqlLiteral(record.deviceType)} ;`);
      if (record.backedUp !== null) {
        triples.splice(triples.length - 1, 0, `  apods:backedUp ${this.sparqlLiteral(record.backedUp)} ;`);
      }
      if (record.lastUsedAt) {
        triples.splice(triples.length - 1, 0, `  apods:lastUsedAt ${this.sparqlLiteral(record.lastUsedAt)} ;`);
      }

      await this.triplestoreUpdateWithBackoff(ctx, {
        query: `
          PREFIX apods: <${APODS}>
          DELETE {
            <${this.credentialUri(record.credentialId)}> ?p ?o .
          }
          INSERT {
${triples.join('\n')}
.
          }
          WHERE {
            OPTIONAL { <${this.credentialUri(record.credentialId)}> ?p ?o . }
          }
        `,
        dataset: 'settings',
        webId: 'system'
      });

      return record;
    },

    async touchCredential(
      this: PasskeysApiServiceThis,
      ctx: PasskeysApiContext,
      credentialId: string,
      updates: { counter?: unknown; lastUsedAt?: string | null }
    ) {
      // One conditional update: it changes only a passkey that is still stored, so a sign-in racing a reset or a
      // removal can never write a deleted passkey back. Returns the passkey as stored afterwards, or null.
      const uri = this.credentialUri(credentialId);
      const values: Record<string, string> = { updatedAt: new Date().toISOString() };
      if (Number.isFinite(Number(updates.counter))) values.counter = String(Number(updates.counter));
      if (updates.lastUsedAt) values.lastUsedAt = String(updates.lastUsedAt);
      const keys = Object.keys(values);
      await this.triplestoreUpdateWithBackoff(ctx, {
        query: `
          PREFIX apods: <${APODS}>
          DELETE { ${keys.map(key => `<${uri}> apods:${key} ?old_${key} .`).join(' ')} }
          INSERT { ${keys.map(key => `<${uri}> apods:${key} ${this.sparqlLiteral(values[key])} .`).join(' ')} }
          WHERE {
            <${uri}> a ${PASSKEY_TYPE} .
            ${keys.map(key => `OPTIONAL { <${uri}> apods:${key} ?old_${key} . }`).join('\n            ')}
          }
        `,
        dataset: 'settings',
        webId: 'system'
      });
      return this.getCredentialByCredentialId(ctx, credentialId);
    },

    async getCredentialByCredentialId(this: PasskeysApiServiceThis, ctx: PasskeysApiContext, credentialId: unknown) {
      const records = await this.queryCredentials(
        ctx,
        sanitizeSparqlQuery`
        ?credential a apods:PasskeyCredential .
        ?credential apods:credentialId ${this.sparqlLiteral(credentialId)} .
      `
      );
      return records[0] || null;
    },

    async listCredentialsByWebId(this: PasskeysApiServiceThis, ctx: PasskeysApiContext, webId: string) {
      return this.queryCredentials(
        ctx,
        sanitizeSparqlQuery`
        ?credential a apods:PasskeyCredential .
        ?credential apods:webId ${this.sparqlLiteral(webId)} .
      `
      );
    },

    async queryCredentials(this: PasskeysApiServiceThis, ctx: PasskeysApiContext, whereClause: string) {
      const rows = (await this.triplestoreQueryWithBackoff(ctx, {
        query: `
          PREFIX apods: <${APODS}>
          SELECT ?credential ?credentialId ?webId ?userHandle ?publicKey ?counter ?transportsJson ?deviceType ?backedUp ?createdAt ?updatedAt ?lastUsedAt
          WHERE {
            ${whereClause}
            OPTIONAL { ?credential apods:credentialId ?credentialId . }
            OPTIONAL { ?credential apods:webId ?webId . }
            OPTIONAL { ?credential apods:userHandle ?userHandle . }
            OPTIONAL { ?credential apods:publicKey ?publicKey . }
            OPTIONAL { ?credential apods:counter ?counter . }
            OPTIONAL { ?credential apods:transportsJson ?transportsJson . }
            OPTIONAL { ?credential apods:deviceType ?deviceType . }
            OPTIONAL { ?credential apods:backedUp ?backedUp . }
            OPTIONAL { ?credential apods:createdAt ?createdAt . }
            OPTIONAL { ?credential apods:updatedAt ?updatedAt . }
            OPTIONAL { ?credential apods:lastUsedAt ?lastUsedAt . }
          }
          ORDER BY DESC(?updatedAt)
        `,
        dataset: 'settings',
        webId: 'system'
      })) as SparqlRow[] | null;

      return (rows || []).map(row => ({
        id: this.readQueryBinding(row, 'credential'),
        credentialId: this.readQueryBinding(row, 'credentialId'),
        webId: this.readQueryBinding(row, 'webId'),
        userHandle: this.readQueryBinding(row, 'userHandle'),
        publicKey: this.readQueryBinding(row, 'publicKey'),
        counter: Number(this.readQueryBinding(row, 'counter') || 0),
        transports: this.readJsonBinding(row, 'transportsJson'),
        deviceType: this.readQueryBinding(row, 'deviceType'),
        backedUp: this.readBooleanBinding(row, 'backedUp'),
        createdAt: this.readQueryBinding(row, 'createdAt'),
        updatedAt: this.readQueryBinding(row, 'updatedAt'),
        lastUsedAt: this.readQueryBinding(row, 'lastUsedAt')
      }));
    },

    readQueryBinding(row: SparqlRow, key: string) {
      const value = row?.[key];
      if (typeof value === 'string' || typeof value === 'boolean') return value;
      if (value && typeof value === 'object' && typeof (value as { value?: unknown }).value === 'string') {
        return (value as { value: string }).value;
      }
      return null;
    },

    readJsonBinding(this: PasskeysApiServiceThis, row: SparqlRow, key: string) {
      const value = this.readQueryBinding(row, key);
      if (!value) return [];
      try {
        const parsed = JSON.parse(value as string);
        return Array.isArray(parsed) ? parsed : [];
      } catch (_error) {
        return [];
      }
    },

    readBooleanBinding(this: PasskeysApiServiceThis, row: SparqlRow, key: string) {
      const value = this.readQueryBinding(row, key);
      if (value === null || value === undefined) return null;
      if (typeof value === 'boolean') return value;
      return String(value).toLowerCase() === 'true';
    },

    triplestoreRetryPolicy(error: unknown) {
      const code = Number((error as RetryableError)?.code);
      if ((error as RetryableError)?.name === 'TimeoutError') return true;
      if (Number.isFinite(code) && (code === 408 || code === 425 || code === 429 || code >= 500)) return true;
      return /timeout|temporar|unavailable|econn|socket/i.test(String((error as RetryableError)?.message || ''));
    },

    async triplestoreQueryWithBackoff(
      this: PasskeysApiServiceThis,
      ctx: PasskeysApiContext,
      payload: Record<string, unknown>
    ) {
      return retryWithBackoff(() => ctx.call('triplestore.query', payload), {
        maxRetries: 3,
        baseDelayMs: 60,
        maxDelayMs: 1200,
        retryIf: (err: unknown) => this.triplestoreRetryPolicy(err)
      });
    },

    async triplestoreUpdateWithBackoff(
      this: PasskeysApiServiceThis,
      ctx: PasskeysApiContext,
      payload: Record<string, unknown>
    ) {
      return retryWithBackoff(() => ctx.call('triplestore.update', payload), {
        maxRetries: 3,
        baseDelayMs: 60,
        maxDelayMs: 1200,
        retryIf: (err: unknown) => this.triplestoreRetryPolicy(err)
      });
    }
  }
};

// Moleculer's service loader reads the default export.
export default PasskeysApiService;
