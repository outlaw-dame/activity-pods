import crypto from 'node:crypto';
import { calculateJwkThumbprint, importJWK, SignJWT } from 'jose';
import type { JWK } from 'jose';
import moleculer from 'moleculer';
import { solidDpopMode } from '../utils/solid-dpop-policy.mts';

/** The access token claims the issue action checks. */
interface OwnerSessionClaims {
  webid?: unknown;
  sub?: unknown;
  azp?: unknown;
  iss?: unknown;
  aud?: unknown;
  iat: number;
  exp: number;
  cnf?: { jkt?: unknown };
}
/** The parts of a Moleculer Context the issue action uses. */
interface OwnerSessionContext {
  params: { accountId: string; username: string; webId: string; appClientId: string };
  meta?: { dpopVerified?: boolean; tokenPayload?: OwnerSessionClaims };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the service the lifecycle handlers and the actions use. */
interface OwnerSessionServiceThis {
  settings: { enabled: boolean; issuer: string; audience: string; ttlSeconds: number };
  broker: { call: (action: string, params?: Record<string, unknown>) => Promise<unknown> };
  signingKey: Awaited<ReturnType<typeof importJWK>> | null;
  keyId: string | null;
  publicJwks: { keys: readonly JWK[] } | null;
}

const { MoleculerError } = moleculer.Errors;

const PURPOSE = 'paper.entryway.owner-session.v1';
const AUDIENCE = 'urn:paper:entryway:owner-session:v1';
const MAX_TOKEN_AGE_SECONDS = 300;

function deny(type: string, code = 401): never {
  throw new MoleculerError('A fresh Solid-OIDC owner session is required', code, type, { retryable: false });
}

function canonicalHttps(value: unknown, { fragment = false } = {}) {
  if (typeof value !== 'string' || value.length > 2048) return null;
  try {
    const url = new URL(value);
    if (
      url.protocol !== 'https:' ||
      !url.hostname ||
      url.username ||
      url.password ||
      url.search ||
      (!fragment && url.hash) ||
      url.href !== value
    )
      return null;
    return value;
  } catch {
    return null;
  }
}

function canonicalHttpsOrigin(value: unknown) {
  if (typeof value !== 'string' || value.length > 2048) return null;
  try {
    const url = new URL(value);
    const canonical = value === url.origin || value === `${url.origin}/`;
    return url.protocol === 'https:' &&
      url.hostname &&
      !url.username &&
      !url.password &&
      url.pathname === '/' &&
      !url.search &&
      !url.hash &&
      canonical
      ? value
      : null;
  } catch {
    return null;
  }
}

function exactAudience(value: unknown, appClientId: string) {
  return (
    Array.isArray(value) &&
    value.length >= 2 &&
    value.length <= 8 &&
    value.every(item => typeof item === 'string' && item.length > 0) &&
    new Set(value).size === value.length &&
    value.includes('solid') &&
    value.includes(appClientId)
  );
}

export const EntrywayOwnerSessionApiService = {
  name: 'entryway-owner-session-api',
  dependencies: ['api', 'jwk', 'auth.account'],

  settings: {
    enabled: process.env.ENTRYWAY_OWNER_SESSION_PROOF_ENABLED === 'true',
    issuer: process.env.SEMAPPS_HOME_URL || '',
    audience: AUDIENCE,
    ttlSeconds: 120
  },

  created(this: OwnerSessionServiceThis) {
    this.signingKey = null;
    this.keyId = null;
    this.publicJwks = null;
  },

  async started(this: OwnerSessionServiceThis) {
    if (!this.settings.enabled) return;
    const issuer = canonicalHttpsOrigin(this.settings.issuer);
    if (!issuer) {
      throw new MoleculerError(
        'Entryway owner-session issuer must be a canonical HTTPS origin',
        503,
        'ENTRYWAY_OWNER_SESSION_CONFIGURATION_INVALID',
        { retryable: false }
      );
    }
    const { privateJwk, publicJwk } = (await this.broker.call('jwk.get')) as { privateJwk?: JWK; publicJwk?: JWK };
    if (
      !privateJwk ||
      privateJwk.alg !== 'ES256' ||
      privateJwk.kty !== 'EC' ||
      privateJwk.crv !== 'P-256' ||
      typeof privateJwk.d !== 'string' ||
      !publicJwk ||
      publicJwk.kty !== 'EC' ||
      publicJwk.crv !== 'P-256' ||
      typeof publicJwk.x !== 'string' ||
      typeof publicJwk.y !== 'string' ||
      publicJwk.d
    ) {
      throw new MoleculerError(
        'Entryway owner-session signing key is unavailable',
        503,
        'ENTRYWAY_OWNER_SESSION_CONFIGURATION_INVALID',
        { retryable: false }
      );
    }
    const [privateKeyId, publicKeyId] = await Promise.all([
      calculateJwkThumbprint(privateJwk as JWK),
      calculateJwkThumbprint(publicJwk as JWK)
    ]);
    if (privateKeyId !== publicKeyId) {
      throw new MoleculerError(
        'Entryway owner-session signing keys do not match',
        503,
        'ENTRYWAY_OWNER_SESSION_CONFIGURATION_INVALID',
        { retryable: false }
      );
    }
    this.signingKey = await importJWK(privateJwk as JWK, 'ES256');
    this.keyId = publicKeyId;
    this.publicJwks = Object.freeze({
      keys: Object.freeze([Object.freeze({ ...publicJwk, alg: 'ES256', use: 'sig', kid: this.keyId })])
    });

    await this.broker.call('api.addRoute', {
      route: {
        name: 'entryway-owner-session-jwks',
        path: '/api/entryway-owner-session/jwks',
        authentication: false,
        authorization: false,
        aliases: {
          'GET /': 'entryway-owner-session-api.jwks'
        }
      },
      toBottom: false
    });

    await this.broker.call('api.addRoute', {
      route: {
        name: 'entryway-owner-session-api',
        path: '/api/entryway-owner-session',
        authentication: true,
        authorization: false,
        bodyParsers: { json: { strict: true } },
        aliases: {
          'POST /proof': 'entryway-owner-session-api.issue'
        }
      },
      toBottom: false
    });
  },

  stopped(this: OwnerSessionServiceThis) {
    this.signingKey = null;
    this.keyId = null;
    this.publicJwks = null;
  },

  actions: {
    jwks: {
      handler(this: OwnerSessionServiceThis) {
        if (!this.settings.enabled || !this.publicJwks) {
          deny('ENTRYWAY_OWNER_SESSION_CONFIGURATION_INVALID', 503);
        }
        return this.publicJwks;
      }
    },
    issue: {
      params: {
        accountId: {
          type: 'string',
          pattern: /^acct_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
        },
        username: { type: 'string', min: 2, max: 64, pattern: /^[a-z0-9][a-z0-9_-]+$/ },
        webId: { type: 'string', min: 8, max: 2048 },
        appClientId: { type: 'string', min: 8, max: 2048 }
      },
      async handler(this: OwnerSessionServiceThis, ctx: OwnerSessionContext) {
        if (
          !this.settings.enabled ||
          !this.signingKey ||
          solidDpopMode() === 'off' ||
          ctx.meta?.dpopVerified !== true
        ) {
          deny('ENTRYWAY_OWNER_SESSION_CONFIGURATION_INVALID', 503);
        }
        const webId = canonicalHttps(ctx.params.webId, { fragment: true });
        const appClientId = canonicalHttps(ctx.params.appClientId);
        const claims = ctx.meta?.tokenPayload;
        const now = Math.floor(Date.now() / 1000);
        if (
          !webId ||
          !appClientId ||
          !claims ||
          claims.webid !== webId ||
          claims.sub !== webId ||
          claims.azp !== appClientId ||
          claims.iss !== this.settings.issuer ||
          !exactAudience(claims.aud, appClientId) ||
          !Number.isSafeInteger(claims.iat) ||
          !Number.isSafeInteger(claims.exp) ||
          claims.iat < now - MAX_TOKEN_AGE_SECONDS ||
          claims.iat > now + 5 ||
          claims.exp <= now ||
          typeof claims.cnf?.jkt !== 'string' ||
          !/^[A-Za-z0-9_-]{43}$/u.test(claims.cnf.jkt)
        ) {
          deny('ENTRYWAY_OWNER_SESSION_AUTH_INVALID');
        }
        const account = (await ctx.call('auth.account.findByWebId', { webId })) as
          | { disabled?: unknown; username?: unknown }
          | null
          | undefined;
        if (!account || account.disabled === true || account.username !== ctx.params.username) {
          deny('ENTRYWAY_OWNER_SESSION_ACCOUNT_INVALID', 403);
        }

        const ttl = Math.min(180, Math.max(30, Number(this.settings.ttlSeconds) || 120));
        const token = await new SignJWT({
          purpose: PURPOSE,
          account_id: ctx.params.accountId,
          username: ctx.params.username,
          webid: webId,
          app_client_id: appClientId
        })
          .setProtectedHeader({ alg: 'ES256', typ: 'JWT', kid: this.keyId as string })
          .setIssuer(this.settings.issuer)
          .setAudience(this.settings.audience)
          .setSubject(webId)
          .setJti(crypto.randomUUID())
          .setIssuedAt(now)
          .setExpirationTime(now + ttl)
          .sign(this.signingKey as Exclude<OwnerSessionServiceThis['signingKey'], null>);
        return Object.freeze({ proof: token, expiresIn: ttl, tokenType: 'JWT' });
      }
    }
  },

  _test: { AUDIENCE, PURPOSE, canonicalHttps, canonicalHttpsOrigin }
};

// Moleculer's service loader reads the default export.
export default EntrywayOwnerSessionApiService;
