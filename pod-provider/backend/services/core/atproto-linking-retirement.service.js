const crypto = require('crypto');
const { MoleculerError } = require('moleculer').Errors;
const { Errors: WebErrors } = require('moleculer-web');

/**
 * Account linking (attaching an existing Bluesky account that stays on its
 * own server) is retired: accounts are either created here or moved in.
 *
 * This service finds identity bindings still marked as linked and, only when
 * explicitly confirmed, detaches them. GET counts (dry run, changes nothing);
 * POST with {"confirm": true} detaches. Internal route, bearer token only.
 *
 * Stored Bluesky sessions for linked accounts live in the sidecar's Redis and
 * are removed by the sidecar's own retirement script.
 */
const PAGE_SIZE = 200;
const MAX_PAGES = 5000; // hard stop: 1,000,000 bindings

module.exports = {
  name: 'atproto-linking-retirement',

  dependencies: ['api', 'identitybindings'],

  settings: {
    bearerToken: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || '',
    routePath: '/api/internal/atproto/linking-retirement'
  },

  async started() {
    if (!this.settings.bearerToken) {
      this.logger.warn('[AtprotoLinkingRetirement] No internal bearer token configured; all requests will be rejected');
    }
    await this.broker.call('api.addRoute', {
      route: {
        name: 'atproto-linking-retirement-internal',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: true },
        onBeforeCall: (ctx, route, req) => {
          const token = this.parseBearerToken(req.headers.authorization || '');
          if (!this.safeTokenEquals(this.settings.bearerToken, token)) {
            throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
          }
          ctx.meta.$responseHeaders = {
            ...(ctx.meta.$responseHeaders || {}),
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff'
          };
        },
        aliases: {
          'GET /': 'atproto-linking-retirement.countHttp',
          'POST /': 'atproto-linking-retirement.detachHttp'
        }
      },
      toBottom: false
    });
  },

  actions: {
    /** Dry run: count linked bindings. Changes nothing. */
    count: {
      async handler(ctx) {
        const linked = await this.findLinkedBindings(ctx);
        return {
          dryRun: true,
          linkedCount: linked.length,
          canonicalAccountIds: linked.map(b => b.canonicalAccountId)
        };
      }
    },

    /** Detach every linked binding. Requires confirm: true. Idempotent. */
    detachAll: {
      params: {
        confirm: { type: 'equal', value: true, strict: true }
      },
      async handler(ctx) {
        const linked = await this.findLinkedBindings(ctx);
        const results = [];
        for (const binding of linked) {
          try {
            const result = await ctx.call('identitybindings.detachExternalAtproto', {
              canonicalAccountId: binding.canonicalAccountId
            });
            results.push({ canonicalAccountId: binding.canonicalAccountId, detached: Boolean(result?.detached), reason: result?.reason || null });
          } catch (error) {
            results.push({
              canonicalAccountId: binding.canonicalAccountId,
              detached: false,
              reason: error?.type || error?.code || 'error'
            });
          }
        }
        const detachedCount = results.filter(r => r.detached).length;
        this.logger.info('[AtprotoLinkingRetirement] detach run finished', {
          linkedCount: linked.length,
          detachedCount
        });
        return { dryRun: false, linkedCount: linked.length, detachedCount, results };
      }
    },

    countHttp: {
      async handler(ctx) {
        return this.actions.count({}, { parentCtx: ctx });
      }
    },

    detachHttp: {
      async handler(ctx) {
        if (ctx.params?.confirm !== true) {
          throw new MoleculerError('Send {"confirm": true} to detach linked accounts; GET counts them first', 400, 'CONFIRM_REQUIRED');
        }
        return this.actions.detachAll({ confirm: true }, { parentCtx: ctx });
      }
    }
  },

  methods: {
    isLinked(binding) {
      return Boolean(binding) && (binding.atprotoSource === 'external' || binding.atprotoManaged === false);
    },

    async findLinkedBindings(ctx) {
      const linked = [];
      let since;
      for (let page = 0; page < MAX_PAGES; page += 1) {
        const result = await ctx.call('identitybindings.list', {
          limit: PAGE_SIZE,
          ...(since ? { since } : {})
        });
        for (const binding of result?.items || []) {
          if (this.isLinked(binding)) linked.push(binding);
        }
        if (!result?.nextCursor) return linked;
        since = result.nextCursor;
      }
      throw new MoleculerError('Identity binding scan exceeded its page limit', 503, 'IDENTITY_BINDING_SCAN_LIMIT');
    },

    parseBearerToken(authHeader) {
      if (!authHeader || typeof authHeader !== 'string') return null;
      const [scheme, token] = authHeader.split(' ');
      if (scheme !== 'Bearer' || !token) return null;
      return token.trim();
    },

    safeTokenEquals(expected, provided) {
      if (!expected || !provided) return false;
      const a = Buffer.from(String(expected), 'utf8');
      const b = Buffer.from(String(provided), 'utf8');
      if (a.length !== b.length) return false;
      return crypto.timingSafeEqual(a, b);
    }
  }
};
