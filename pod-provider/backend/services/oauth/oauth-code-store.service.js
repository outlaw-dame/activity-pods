const Redis = require('ioredis');
const { MoleculerError } = require('moleculer').Errors;
const { randomToken, nowEpochSec, parseIntWithBounds } = require('../../utils/oauth-security.mts');
const pgEpoch = require('../../utils/oauth-pg-epoch-policy.mts');

module.exports = {
  name: 'oauth-code-store',

  settings: {
    redisUrl: process.env.SEMAPPS_REDIS_CACHE_URL || 'redis://localhost:6379',
    keyPrefix: 'oauth:code',
    usedPrefix: 'oauth:code-used',
    codeTtlSec: parseIntWithBounds(process.env.OAUTH_CODE_TTL_SECONDS, 90, 30, 300, 'OAUTH_CODE_TTL_SECONDS')
  },

  created() {
    this.redis = new Redis(this.settings.redisUrl, {
      lazyConnect: true, enableOfflineQueue: false,
      autoResendUnfulfilledCommands: false,
      connectTimeout: 2500, maxRetriesPerRequest: 1
    });
  },

  async started() {
    await this.redis.connect();
    if (await this.redis.ping() !== 'PONG') {
      throw new Error('OAuth Redis authority unavailable');
    }
  },
  async stopped() {
    if (!this.redis) return;
    if (this.redis.status !== 'ready') { this.redis.disconnect(); return; }
    await this.redis.quit().catch(() => this.redis.disconnect());
  },

  actions: {
    issueCode: {
      params: {
        clientId: { type: 'string', min: 1 },
        redirectUri: { type: 'string', min: 1 },
        canonicalAccountId: { type: 'string', min: 1 },
        did: { type: 'string', min: 1 },
        scope: { type: 'string', min: 1 },
        consentGrantId: { type: 'string', pattern: '^[A-Za-z0-9_-]{32}$' },
        dpopJkt: { type: 'string', min: 8 },
        codeChallenge: { type: 'string', min: 43, max: 128 },
        codeChallengeMethod: { type: 'string', min: 1 },
        state: { type: 'string', optional: true }
      },
      async handler(ctx) {
        // The actual coordinator must first have admitted the owner-approved
        // PG generation. A pre-fence code cannot be promoted on redemption.
        const oauthPgRevision=await pgEpoch.current(ctx,ctx.params);
        const code = randomToken(24);
        const now = nowEpochSec();
        const record = {
          clientId: ctx.params.clientId,
          redirectUri: ctx.params.redirectUri,
          canonicalAccountId: ctx.params.canonicalAccountId,
          did: ctx.params.did,
          scope: ctx.params.scope,
          consentGrantId: ctx.params.consentGrantId,
          ...(oauthPgRevision!==null?{oauthPgRevision}:{}),
          dpopJkt: ctx.params.dpopJkt,
          codeChallenge: ctx.params.codeChallenge,
          codeChallengeMethod: ctx.params.codeChallengeMethod,
          state: ctx.params.state || undefined,
          createdAt: now,
          expiresAt: now + this.settings.codeTtlSec
        };

        const saved=await this.redis.set(`${this.settings.keyPrefix}:${code}`, JSON.stringify(record), 'EX', this.settings.codeTtlSec);
        if(saved!=='OK')throw new MoleculerError('Authorization code persistence unavailable',503,'OAUTH_CODE_UNAVAILABLE');
        return { code, expiresIn: this.settings.codeTtlSec };
      }
    },

    consumeCode: {
      params: {
        code: { type: 'string', min: 1 }
      },
      async handler(ctx) {
        const code = String(ctx.params.code).trim();
        const codeKey = `${this.settings.keyPrefix}:${code}`;
        const usedKey = `${this.settings.usedPrefix}:${code}`;

        // GETDEL, not GET then DEL inside a MULTI, is the single-use
        // linearization point for all provider replicas. Lost ACKs burn the
        // code: never mint two refresh-token families from one approval.
        const payload = await this.redis.getdel(codeKey);
        if (!payload) {
          const used=await this.redis.exists(usedKey);
          throw new MoleculerError(
            used===1?'Authorization code already used':'Invalid authorization code',
            400,used===1?'AUTHORIZATION_CODE_ALREADY_USED':'INVALID_AUTHORIZATION_CODE'
          );
        }
        const marker=await this.redis.set(usedKey,'1','EX',this.settings.codeTtlSec);
        if(marker!=='OK')throw new MoleculerError('Code consumption confirmation unavailable',503,'OAUTH_CODE_UNAVAILABLE');
        let record;
        try{record=JSON.parse(payload);}catch{
          throw new MoleculerError('Invalid authorization code',400,'INVALID_AUTHORIZATION_CODE');
        }
        if(!/^[A-Za-z0-9_-]{32}$/u.test(record?.consentGrantId||'')){
          throw new MoleculerError('Unbound authorization code',400,'INVALID_AUTHORIZATION_CODE');
        }
        return record;
      }
    }
  }
};
