import Redis from 'ioredis';
import crypto from 'node:crypto';
import moleculer from 'moleculer';

// A valid browser HMAC without a live registry record grants no authority.
import {
  KEY_PREFIX, REVOKE_IF_OWNER, digest, sessionKey, inputValid
} from '../../utils/oauth-browser-session-policy.mts';

/** The parts of a Moleculer Context the actions use. */
interface SessionRegistryContext {
  params: { webId: string; sessionId: string; ttlSec: number };
}
/** The parts of the service the actions and the lifecycle handlers use. */
interface SessionRegistryServiceThis {
  settings: { redisUrl: string; keyPrefix: string };
  redis: Redis;
}

const { MoleculerError } = moleculer.Errors;

function refuse(): never {
  throw new MoleculerError('Browser session cannot be established', 503, 'SESSION_AUTHORITY_UNAVAILABLE');
}
export const OauthSessionRegistryService = {
  name: 'oauth-session-registry',
  settings: {
    redisUrl: process.env.SEMAPPS_REDIS_CACHE_URL || 'redis://localhost:6379',
    keyPrefix: KEY_PREFIX
  },
  created(this: SessionRegistryServiceThis) {
    this.redis = new Redis(this.settings.redisUrl, {
      lazyConnect: true, enableOfflineQueue: false,
      autoResendUnfulfilledCommands: false, maxRetriesPerRequest: 1,
      connectTimeout: 2500
    });
  },
  async started(this: SessionRegistryServiceThis) {
    await this.redis.connect();
    if (await this.redis.ping() !== 'PONG') {
      throw new Error('OAuth browser session Redis unavailable');
    }
  },
  async stopped(this: SessionRegistryServiceThis) {
    if (!this.redis) return;
    if (this.redis.status !== 'ready') { this.redis.disconnect(); return; }
    await this.redis.quit().catch(() => this.redis.disconnect());
  },
  actions: {
    create: {
      params: {
        webId: { type: 'string', min: 8, max: 2048 },
        sessionId: { type: 'string', pattern: '^[A-Za-z0-9_-]{43}$' },
        ttlSec: { type: 'number', integer: true, min: 300, max: 86400 }
      },
      async handler(this: SessionRegistryServiceThis, ctx: SessionRegistryContext) {
        const { sessionId, webId, ttlSec } = ctx.params;
        if (!inputValid(sessionId, webId)) refuse();
        // NX prevents accidental reuse, including a conflicting owner. No
        // automatic replay after unknown Redis write acknowledgements.
        const acknowledged = await this.redis.set(
          sessionKey(this.settings.keyPrefix, sessionId),
          digest(webId), 'EX', ttlSec, 'NX'
        );
        if (acknowledged !== 'OK') refuse();
        return true;
      }
    },
    verify: {
      params: {
        webId: { type: 'string', min: 8, max: 2048 },
        sessionId: { type: 'string', pattern: '^[A-Za-z0-9_-]{43}$' }
      },
      async handler(this: SessionRegistryServiceThis, ctx: SessionRegistryContext) {
        const { sessionId, webId } = ctx.params;
        if (!inputValid(sessionId, webId)) return false;
        // No positive cache. Cross-replica sign-out and expiry must become
        // visible at the Redis authority before a new owner approval.
        const raw = await this.redis.get(sessionKey(this.settings.keyPrefix, sessionId));
        const expected = digest(webId);
        return typeof raw === 'string' && raw.length === expected.length &&
          crypto.timingSafeEqual(Buffer.from(raw, 'ascii'), Buffer.from(expected, 'ascii'));
      }
    },
    revoke: {
      params: {
        webId: { type: 'string', min: 8, max: 2048 },
        sessionId: { type: 'string', pattern: '^[A-Za-z0-9_-]{43}$' }
      },
      async handler(this: SessionRegistryServiceThis, ctx: SessionRegistryContext) {
        const { sessionId, webId } = ctx.params;
        if (!inputValid(sessionId, webId)) refuse();
        // Compare and delete in one Redis transaction so an unrelated
        // owner cannot delete another account's session.
        const removed = await this.redis.eval(
          REVOKE_IF_OWNER, 1, sessionKey(this.settings.keyPrefix, sessionId),
          digest(webId)
        );
        if (removed !== 0 && removed !== 1) refuse();
        return { revoked: removed === 1 };
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default OauthSessionRegistryService;
