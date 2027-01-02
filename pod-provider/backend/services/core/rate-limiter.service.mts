/**
 * Redis-backed sliding-window rate limiter.
 *
 * Algorithm: sliding window log using a Redis sorted set.
 *   ZADD  key epochMs randomMember
 *   ZREMRANGEBYSCORE key 0 (now - windowMs)
 *   ZCARD key                              → current count
 *   PEXPIRE key windowMs
 *
 * Properties:
 *   - Accurate to millisecond granularity (no fixed-window boundary bursts)
 *   - Atomic via MULTI/EXEC pipeline
 *   - Keys self-expire; no background cleanup needed
 *   - Fails open on Redis unavailability to avoid blocking signups during outages
 *
 * Buckets and limits:
 *   signup_ip     10 / IP  / hour
 *   signup_email   3 / email hash / day
 *   check_ip      30 / IP  / minute
 *   check_session 20 / session-id / minute
 *   fediverse_move_alias 20 / user / hour   (add or remove an account alias)
 *   fediverse_move        5 / user / hour   (move this account to another one)
 *   mastodon_export     300 / user / hour   (one page of up to 100 accounts per request)
 *   mastodon_import     120 / user / hour   (one CSV chunk of up to 100 rows per request)
 *   atproto_plc_token     5 / user / hour   (mail a code to sign a did:plc operation)
 *   atproto_plc_sign     10 / user / hour   (sign a did:plc operation with that code)
 *   atproto_plc_submit   10 / user / hour   (submit a signed did:plc operation)
 *   atproto_account_state 20 / user / hour  (turn the ATProto account off or on)
 *   atproto_identity_status 120 / user / hour (read the did:plc state from the PLC directory)
 *   passkey_signin_credential 20 / passkey / 15 minutes
 *   passkey_signin_address  60 / IP  / minute
 *   passkey_change          10 / user / hour   (add or remove a passkey)
 *   app_password_change     10 / user / hour   (add or remove an app password)
 *   starter_pack_write     300 / user / hour   (create, change or delete a starter pack, answer a feature request)
 *   starter_pack_inbound    20 / account and server / hour (feature requests one server sends one account)
 *   starter_pack_view      600 / user / hour   (read a starter pack elsewhere from its origin)
 *   moderation_list_write  600 / user / hour   (create, change or delete a moderation list, add or remove members)
 *   moderation_list_read   300 / user / hour   (read a moderation list elsewhere, when not cached)
 *   translation            600 / user / hour   (translate texts; characters have their own daily limits)
 *   captions_make           40 / user / hour   (have captions made for a video or sound)
 *   alt_text_write         120 / user / hour   (have the alt text of a picture or video written)
 *   stories_post            60 / user / hour   (post a story)
 *   report_create           30 / user / hour   (report a post or an account)
 *
 * Retry: exponential backoff with full jitter, max 2 retries, max delay 200ms.
 * Circuit breaker: opens after 5 consecutive Redis failures; probes after 30s.
 */

import Redis from 'ioredis';
import { retryWithBackoff, CircuitBreaker, CircuitOpenError } from '../../utils/backoff.mts';

/** The result of a rate-limit check. */
interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  resetAt: number;
  failOpen?: boolean;
}
/** A bucket and the identifier counted in it. */
interface BucketItem {
  bucket: string;
  identifier: string;
}
/** The parts of a Moleculer Context the actions use. */
interface RateLimiterContext {
  params: BucketItem & { items: BucketItem[] };
}
/** The parts of the service the lifecycle handlers, the actions and the methods use. */
interface RateLimiterServiceThis {
  settings: { redisUrl: string; keyPrefix: string };
  logger: {
    warn: (message: string, detail?: unknown) => void;
    error: (message: string, detail: Record<string, unknown>) => void;
  };
  redis: Redis;
  breaker: CircuitBreaker;
  redisKey: (bucket: string, identifier: string) => string;
  slidingWindowCheck: (bucket: string, identifier: string) => Promise<RateLimitResult>;
  failOpen: (nowMs: number, windowMs: number) => RateLimitResult;
}

// ─── Bucket definitions ───────────────────────────────────────────────────────
// windowSec: rolling window length in seconds
// max: maximum allowed requests in that window (inclusive)
const BUCKETS: Record<string, { windowSec: number; max: number }> = {
  signup_ip: { windowSec: 3_600, max: 10 }, // 10 signups  / IP    / hour
  signup_email: { windowSec: 86_400, max: 3 }, // 3 signups   / email / day
  check_ip: { windowSec: 60, max: 30 }, // 30 checks   / IP    / minute
  check_session: { windowSec: 60, max: 20 }, // 20 checks   / session / minute
  login_identifier: { windowSec: 900, max: 10 }, // 10 password logins / username or email / 15 minutes
  // Passkeys (services/passkeys-api.service.mts): sign-in has no username, so it is counted per passkey and per
  // client address; adding or removing a passkey is counted per account.
  passkey_signin_credential: { windowSec: 900, max: 20 }, // 20 passkey sign-ins / passkey / 15 minutes
  passkey_signin_address: { windowSec: 60, max: 60 }, // 60 passkey sign-in requests / address / minute
  passkey_change: { windowSec: 3_600, max: 10 }, // 10 passkey additions or removals / user / hour
  app_password_change: { windowSec: 3_600, max: 10 }, // 10 app password additions or removals / user / hour
  // User-triggered remote lookups (WebFinger + actor fetch) and federated Updates.
  fediverse_move_alias: { windowSec: 3_600, max: 20 }, // 20 alias changes / user / hour
  fediverse_move: { windowSec: 3_600, max: 5 }, // 5 move attempts / user / hour
  mastodon_export: { windowSec: 3_600, max: 300 }, // 300 pages of 100 accounts / user / hour
  mastodon_import: { windowSec: 3_600, max: 120 }, // 120 CSV chunks / user / hour
  // com.atproto.identity PLC methods: a mailed code, a signature with the provider key, a submission to the
  // directory (public and permanent in its log). The sign limit also bounds guesses of the code.
  atproto_plc_token: { windowSec: 3_600, max: 5 }, // 5 codes mailed / user / hour
  atproto_plc_sign: { windowSec: 3_600, max: 10 }, // 10 signing requests / user / hour
  atproto_plc_submit: { windowSec: 3_600, max: 10 }, // 10 submissions / user / hour
  atproto_account_state: { windowSec: 3_600, max: 20 }, // 20 times off or on / user / hour
  // Each one reads the DID's audit log from the PLC directory, which rate-limits this provider as a whole.
  atproto_identity_status: { windowSec: 3_600, max: 120 }, // 120 identity status reads / user / hour
  // Handles on a domain of one's own (services/core/atproto-handle.service.mts). The page looks again by itself.
  atproto_handle_check: { windowSec: 3_600, max: 400 }, // 400 looks at a domain / user / hour
  atproto_handle_change: { windowSec: 3_600, max: 10 }, // 10 handle changes / user / hour
  // The same for the fediverse address (services/fediverse-address.service.mts). A change writes to every follower.
  fediverse_address_check: { windowSec: 3_600, max: 400 }, // 400 looks at a domain / user / hour
  fediverse_address_change: { windowSec: 86_400, max: 10 }, // 10 address changes / user / day
  // Adding an identity makes a whole Pod (services/login-identities.service.mts).
  login_identity_add: { windowSec: 86_400, max: 10 }, // 10 tries / sign-in / day
  // Starter packs (services/starter-packs.service.mts): each write rewrites a pack and may write in members' Pods.
  starter_pack_write: { windowSec: 3_600, max: 300 }, // 300 starter pack changes / user / hour
  // Feature requests from one server to one account: a server cannot fill an account's requests or its fetches.
  starter_pack_inbound: { windowSec: 3_600, max: 20 }, // 20 / account and sending server / hour
  starter_pack_view: { windowSec: 3_600, max: 600 }, // 600 packs elsewhere read / user / hour
  // Moderation lists (services/moderation-lists.service.mts): each write changes a list and re-publishes its
  // Bluesky form (several changes within a few seconds are one publish); reads fetch lists elsewhere (cache misses).
  moderation_list_write: { windowSec: 3_600, max: 600 }, // 600 list changes / user / hour
  moderation_list_read: { windowSec: 3_600, max: 300 }, // 300 lists elsewhere read / user / hour
  // Translation (services/translation-api.service.mts); how much is translated is limited in characters a day.
  translation: { windowSec: 3_600, max: 600 }, // 600 translation requests / user / hour
  // Captions (services/app-captions-api.service.mts): each request runs a speech model.
  captions_make: { windowSec: 3_600, max: 40 }, // 40 files / user / hour
  // Alt text (services/app-alt-text-api.service.mts): each request runs a model that sees pictures.
  alt_text_write: { windowSec: 3_600, max: 120 }, // 120 pictures or videos / user / hour
  // Stories (services/stories.service.mts): each goes to two networks, and a video is converted first.
  stories_post: { windowSec: 3_600, max: 60 }, // 60 stories / user / hour
  // Reports (lib/moderation-reports.mts): each is a case for the moderators, and may go to another server.
  report_create: { windowSec: 3_600, max: 30 }, // 30 reports / user / hour
  // Private feeds (services/custom-feeds.service.mts): each change writes one feed.
  custom_feed_write: { windowSec: 3_600, max: 300 }, // 300 feed changes / user / hour
  // Old fediverse posts (services/old-posts.service.mts): each start reads the old account's whole outbox again.
  old_posts_start: { windowSec: 86_400, max: 20 }, // 20 starts / user / day
  // Accounts that move here (services/core/atproto-move-in.service.mts): a start asks servers of someone's choosing.
  move_in_start: { windowSec: 3_600, max: 30 }, // 30 sign-ins at old servers started / address / hour
  move_in_step: { windowSec: 3_600, max: 60 } // 60 steps of a move / user / hour
};

// Backoff configuration for Redis pipeline retries
const REDIS_RETRY_OPTS = {
  maxRetries: 2,
  baseDelayMs: 25,
  maxDelayMs: 200,
  // Do not retry MOVED/CLUSTERDOWN — those need operator intervention
  retryIf: (err: unknown) =>
    !(err as Error).message?.includes('MOVED') && !(err as Error).message?.includes('CLUSTERDOWN')
};

export const RateLimiterService = {
  name: 'rate-limiter',

  settings: {
    redisUrl: process.env.SEMAPPS_REDIS_CACHE_URL || 'redis://localhost:6379',
    keyPrefix: 'ratelimit'
  },

  created(this: RateLimiterServiceThis) {
    this.redis = new Redis(this.settings.redisUrl, {
      // Prevent ioredis from retrying indefinitely on startup — let the circuit handle it
      maxRetriesPerRequest: 0,
      enableReadyCheck: false,
      lazyConnect: true
    });
    this.redis.on('error', err => {
      this.logger.warn('[rate-limiter] Redis error:', err.message);
    });

    this.breaker = new CircuitBreaker({
      name: 'rate-limiter-redis',
      failureThreshold: 5,
      resetTimeoutMs: 30_000
    });
  },

  async started(this: RateLimiterServiceThis) {
    try {
      await this.redis.connect();
    } catch (err) {
      this.logger.warn(
        '[rate-limiter] Redis connect failed on startup (will retry on first use):',
        (err as Error).message
      );
    }
  },

  async stopped(this: RateLimiterServiceThis) {
    if (this.redis) {
      await this.redis.quit().catch(() => this.redis.disconnect());
    }
  },

  actions: {
    /**
     * Single-bucket sliding-window check + increment.
     *
     * @param {string} bucket     - One of the BUCKETS keys
     * @param {string} identifier - Already-hashed identifier (IP hash, email hash, etc.)
     * @returns {{ allowed: boolean, remaining: number, resetAt: number, failOpen?: boolean }}
     */
    check: {
      params: {
        bucket: { type: 'string', enum: Object.keys(BUCKETS) },
        identifier: { type: 'string', min: 1, max: 256 }
      },
      handler(this: RateLimiterServiceThis, ctx: RateLimiterContext) {
        return this.slidingWindowCheck(ctx.params.bucket, ctx.params.identifier);
      }
    },

    /**
     * Check multiple buckets in parallel and return the most restrictive result.
     *
     * @param {{ bucket: string, identifier: string }[]} items
     */
    checkMulti: {
      params: {
        items: {
          type: 'array',
          min: 1,
          max: 5,
          items: {
            type: 'object',
            props: {
              bucket: { type: 'string', enum: Object.keys(BUCKETS) },
              identifier: { type: 'string', min: 1, max: 256 }
            }
          }
        }
      },
      async handler(this: RateLimiterServiceThis, ctx: RateLimiterContext) {
        const results = await Promise.all(
          ctx.params.items.map(({ bucket, identifier }) => this.slidingWindowCheck(bucket, identifier))
        );
        // Return the first blocked result; if all allowed, return the tightest remaining count
        const blocked = results.find(r => !r.allowed);
        if (blocked) return blocked;
        return results.reduce((tightest, r) => (r.remaining < tightest.remaining ? r : tightest));
      }
    },

    /**
     * Delete all rate-limit records for a given bucket+identifier pair.
     * Use for testing or post-moderation resets only.
     */
    reset: {
      params: {
        bucket: { type: 'string', enum: Object.keys(BUCKETS) },
        identifier: { type: 'string', min: 1, max: 256 }
      },
      async handler(this: RateLimiterServiceThis, ctx: RateLimiterContext) {
        const key = this.redisKey(ctx.params.bucket, ctx.params.identifier);
        await this.redis.del(key);
        return { reset: true, key };
      }
    }
  },

  methods: {
    redisKey(this: RateLimiterServiceThis, bucket: string, identifier: string) {
      // Identifier is already a hash (never contains raw PII)
      return `${this.settings.keyPrefix}:${bucket}:${identifier}`;
    },

    async slidingWindowCheck(this: RateLimiterServiceThis, bucket: string, identifier: string) {
      const window = BUCKETS[bucket];
      if (!window) throw new Error(`Unknown rate-limit bucket: ${bucket}`);

      const key = this.redisKey(bucket, identifier);
      const nowMs = Date.now();
      const windowMs = window.windowSec * 1_000;
      const cutoffMs = nowMs - windowMs;
      // Unique member: timestamp + random suffix to handle concurrent requests from the same ms
      const member = `${nowMs}:${Math.random().toString(36).slice(2, 8)}`;

      // Fail open when circuit is OPEN — do not block the user flow
      if (this.breaker.isOpen()) {
        this.logger.warn('[rate-limiter] circuit OPEN — failing open', { bucket });
        return this.failOpen(nowMs, windowMs);
      }

      try {
        const results = await retryWithBackoff(async () => {
          const pipe = this.redis.multi();
          pipe.zadd(key, nowMs, member); // add current request
          pipe.zremrangebyscore(key, 0, cutoffMs); // evict expired entries
          pipe.zcard(key); // count active entries
          pipe.pexpire(key, windowMs); // auto-expire the key
          return pipe.exec();
        }, REDIS_RETRY_OPTS);

        this.breaker._onSuccess();

        // results[i] = [err, value]; we want the ZCARD (index 2)
        const pipelineErr = results.find(([err]) => err != null);
        if (pipelineErr) throw pipelineErr[0];

        const count = results[2]![1] as number; // ZCARD result
        const allowed = count <= window.max;
        const remaining = Math.max(0, window.max - count);
        const resetAt = nowMs + windowMs;

        return { allowed, remaining, resetAt };
      } catch (err) {
        if (err instanceof CircuitOpenError) {
          return this.failOpen(nowMs, windowMs);
        }
        // Record the failure in the circuit breaker and fail open
        this.breaker._onFailure();
        this.logger.error('[rate-limiter] Redis error, failing open:', { bucket, message: (err as Error).message });
        return this.failOpen(nowMs, windowMs);
      }
    },

    /** Build a "fail open" result — allows the request through when Redis is unavailable. */
    failOpen(nowMs: number, windowMs: number) {
      return { allowed: true, remaining: 1, resetAt: nowMs + windowMs, failOpen: true };
    }
  }
};

// Moleculer's service loader reads the default export.
export default RateLimiterService;
