import Redis from 'ioredis';
import crypto from 'node:crypto';
import moleculer from 'moleculer';
import { importJWK, jwtVerify, calculateJwkThumbprint, decodeProtectedHeader } from 'jose';
import {
  randomToken,
  nowEpochSec,
  parseIntWithBounds,
  parseBoolean
} from '../../utils/oauth-security.mts';

/** The parameters of the actions. */
interface DpopNonceParams {
  audience: string;
  proofJwt: string;
  htm: string;
  htu: string;
  nonce?: string;
  expectedJkt?: string;
  accessToken?: string;
  requireNonce?: boolean;
}
/** The parts of a Moleculer Context the actions use. */
interface DpopNonceContext {
  params: DpopNonceParams;
}
/** The parts of the service the actions, the method and the lifecycle handlers use. */
interface DpopNonceServiceThis {
  settings: {
    redisUrl: string;
    noncePrefix: string;
    replayPrefix: string;
    nonceTtlSec: number;
    replayTtlSec: number;
    allowLocalhostHttp: boolean;
  };
  redis: Redis;
  consumeNonce: (nonce: { audience: string; nonce: string }) => Promise<void>;
}

const { MoleculerError } = moleculer.Errors;

export const OauthDpopNonceService = {
  name: 'oauth-dpop-nonce',

  settings: {
    redisUrl: process.env.SEMAPPS_REDIS_CACHE_URL || 'redis://localhost:6379',
    noncePrefix: 'oauth:dpop:nonce',
    replayPrefix: 'oauth:replay:dpop-jti',
    nonceTtlSec: parseIntWithBounds(process.env.OAUTH_DPOP_NONCE_TTL_SECONDS, 120, 30, 600, 'OAUTH_DPOP_NONCE_TTL_SECONDS'),
    // Proof iat is accepted in a ±300s window; reserve the jti long
    // enough that a future-dated proof cannot be replayed after TTL expiry
    // while still inside the accepted clock-skew window.
    replayTtlSec: Math.max(660, parseIntWithBounds(
      process.env.OAUTH_DPOP_REPLAY_TTL_SECONDS, 660, 60, 3600,
      'OAUTH_DPOP_REPLAY_TTL_SECONDS'
    )),
    allowLocalhostHttp: parseBoolean(process.env.OAUTH_ENABLE_LOCALHOST_DEV, false)
  },

  created(this: DpopNonceServiceThis) {
    // Never queue or automatically replay a one-use Redis operation after
    // disconnect or an ambiguously acknowledged write.
    this.redis = new Redis(this.settings.redisUrl, {
      lazyConnect: true, enableOfflineQueue: false,
      autoResendUnfulfilledCommands: false,
      connectTimeout: 2500, maxRetriesPerRequest: 1
    });
  },

  async started(this: DpopNonceServiceThis) {
    await this.redis.connect();
    if (await this.redis.ping() !== 'PONG') {
      throw new Error('DPoP nonce Redis unavailable');
    }
  },

  async stopped(this: DpopNonceServiceThis) {
    if (!this.redis) return;
    if (this.redis.status !== 'ready') {
      this.redis.disconnect();
      return;
    }
    await this.redis.quit().catch(() => this.redis.disconnect());
  },

  actions: {
    mintNonce: {
      params: {
        audience: { type: 'string', min: 1 }
      },
      async handler(this: DpopNonceServiceThis, ctx: DpopNonceContext) {
        const audience = String(ctx.params.audience).trim();
        const nonce = randomToken(24);
        const now = nowEpochSec();
        const record = {
          issuedAt: now,
          expiresAt: now + this.settings.nonceTtlSec,
          consumed: false
        };

        const key = `${this.settings.noncePrefix}:${audience}:${nonce}`;
        const persisted = await this.redis.set(
          key, JSON.stringify(record), 'EX', this.settings.nonceTtlSec
        );
        if (persisted !== 'OK') throw new Error('DPoP nonce persistence unavailable');

        return {
          nonce,
          expires_in: this.settings.nonceTtlSec
        };
      }
    },

    verifyProof: {
      params: {
        proofJwt: { type: 'string', min: 10 },
        htm: { type: 'string', min: 1 },
        htu: { type: 'string', min: 1 },
        audience: { type: 'string', min: 1 },
        nonce: { type: 'string', optional: true },
        expectedJkt: { type: 'string', optional: true },
        accessToken: { type: 'string', min: 20, max: 8192, optional: true },
        requireNonce: { type: 'boolean', optional: true }
      },
      async handler(this: DpopNonceServiceThis, ctx: DpopNonceContext) {
        const { proofJwt, htm, htu, audience, nonce, expectedJkt, accessToken, requireNonce } = ctx.params;

        const protectedHeader = decodeProtectedHeader(proofJwt);
        if (!protectedHeader || protectedHeader.typ !== 'dpop+jwt') {
          throw new MoleculerError('DPoP proof typ must be dpop+jwt', 401, 'INVALID_DPOP_PROOF');
        }
        if (protectedHeader.alg !== 'ES256') {
          throw new MoleculerError('DPoP proof alg must be ES256', 401, 'INVALID_DPOP_PROOF');
        }
        if (!protectedHeader.jwk || typeof protectedHeader.jwk !== 'object' ||
            Array.isArray(protectedHeader.jwk) ||
            protectedHeader.jwk.kty !== 'EC' || protectedHeader.jwk.crv !== 'P-256' ||
            !protectedHeader.jwk.x || !protectedHeader.jwk.y ||
            ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k'].some(field =>
              Object.prototype.hasOwnProperty.call(protectedHeader.jwk, field))) {
          throw new MoleculerError('DPoP proof missing jwk', 401, 'INVALID_DPOP_PROOF');
        }

        const key = await importJWK(protectedHeader.jwk, 'ES256');
        const { payload } = await jwtVerify(proofJwt, key, {
          typ: 'dpop+jwt',
          clockTolerance: 60
        });

        if (String(payload.htm || '').toUpperCase() !== String(htm).toUpperCase()) {
          throw new MoleculerError('DPoP htm mismatch', 401, 'INVALID_DPOP_PROOF');
        }

        const expectedUrl = new URL(String(htu));
        const proofUrl = new URL(String(payload.htu || ''));
        if (expectedUrl.origin !== proofUrl.origin || expectedUrl.pathname !== proofUrl.pathname) {
          throw new MoleculerError('DPoP htu mismatch', 401, 'INVALID_DPOP_PROOF');
        }

        const proofJti = String(payload.jti || '').trim();
        if (!proofJti || proofJti.length > 128) {
          throw new MoleculerError('DPoP jti missing', 401, 'INVALID_DPOP_PROOF');
        }

        const issuedAt = Number(payload.iat || 0);
        const now = nowEpochSec();
        if (!Number.isFinite(issuedAt) || Math.abs(now - issuedAt) > 300) {
          throw new MoleculerError('DPoP iat outside allowed skew', 401, 'INVALID_DPOP_PROOF');
        }

        // RFC 9449 §7: a protected resource MUST bind its DPoP proof to
        // the exact access token value. This is absent at token issuance
        // (the token does not exist yet), and mandatory for a PDS write.
        if (accessToken !== undefined) {
          const expectedAth = crypto.createHash('sha256')
            .update(accessToken, 'ascii').digest('base64url');
          const providedAth = payload.ath;
          if (typeof providedAth !== 'string' || providedAth.length !== expectedAth.length ||
              !crypto.timingSafeEqual(Buffer.from(providedAth), Buffer.from(expectedAth))) {
            throw new MoleculerError('DPoP access token hash mismatch', 401, 'INVALID_DPOP_ATH');
          }
        }
        if (requireNonce === true || nonce) {
          const proofNonce = payload.nonce;
          if (typeof proofNonce !== 'string' ||
              !/^[A-Za-z0-9_-]{16,128}$/.test(proofNonce) ||
              (nonce && proofNonce !== nonce)) {
            throw new MoleculerError('DPoP nonce is required or invalid', 401, 'INVALID_DPOP_NONCE');
          }
          await this.consumeNonce({ audience, nonce: proofNonce });
        }

        const jkt = await calculateJwkThumbprint(protectedHeader.jwk, 'sha256');
        if (expectedJkt && String(expectedJkt).trim() !== jkt) {
          throw new MoleculerError('DPoP JKT mismatch', 401, 'INVALID_DPOP_PROOF');
        }

        const replayKey = `${this.settings.replayPrefix}:${jkt}:${proofJti}`;
        const replaySet = await this.redis.set(replayKey, '1', 'EX', this.settings.replayTtlSec, 'NX');
        if (replaySet !== 'OK') {
          throw new MoleculerError('DPoP replay detected', 401, 'DPOP_REPLAY_DETECTED');
        }

        return {
          jkt,
          jti: proofJti,
          iat: issuedAt
        };
      }
    }
  },

  methods: {
    async consumeNonce(this: DpopNonceServiceThis, { audience, nonce }: { audience: string; nonce: string }) {
      const key = `${this.settings.noncePrefix}:${audience}:${nonce}`;
      // GET + DEL is vulnerable to a second replica observing the same
      // nonce before the deletion. Redis 8.2 GETDEL is one atomic operation.
      const payload = await this.redis.getdel(key);
      if (!payload) {
        throw new MoleculerError('DPoP nonce is invalid, expired, or already used', 401, 'INVALID_DPOP_NONCE');
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default OauthDpopNonceService;
