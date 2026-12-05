const fs = require('fs');
const path = require('path');
const ApiGatewayService = require('moleculer-web');
const { optimizeApiRouteOrder, prioritizeExplicitAliases } = require('../utils/api-route-ordering.mts');
const { Errors: E } = require('moleculer-web');
const WebSocketMixin = require('../mixins/websocket');
const CONFIG = require('../config/config');

module.exports = {
  mixins: [ApiGatewayService, WebSocketMixin],
  settings: {
    // Preserve the production default while allowing isolated benchmark runs
    // that intentionally wait for full signup bootstrap to extend the gateway
    // deadline beyond the benchmark client's non-replayable request timeout.
    httpServerTimeout: Number(process.env.APODS_HTTP_SERVER_TIMEOUT_MS || 300000),
    baseUrl: CONFIG.BASE_URL,
    port: CONFIG.PORT,
    cors: {
      origin: '*',
      methods: ['GET', 'PUT', 'PATCH', 'POST', 'DELETE', 'HEAD', 'OPTIONS'],
      exposedHeaders: '*'
    },
    routes: [
      {
        name: 'favicon',
        path: '/favicon.ico',
        aliases: {
          'GET /': 'api.favicon'
        }
      },
      {
        name: 'redirectToFront',
        path: '/',
        aliases: {
          'GET /': 'api.redirectToFront'
        }
      }
    ]
  },
  actions: {
    favicon(ctx) {
      ctx.meta.$responseType = 'image/x-icon';
      return fs.readFileSync(path.resolve(__dirname, '../static/favicon.ico'));
    },
    redirectToFront(ctx) {
      ctx.meta.$statusCode = 302;
      ctx.meta.$location = CONFIG.FRONTEND_URL;
    }
  },
  methods: {
    async authenticate(ctx, route, req, res) {
      if (req.headers.signature) {
        const result = await ctx.call('signature.authenticate', { route, req, res });
        this.markSignedRequest(ctx);
        return result;
      }
      const token = req.headers.authorization?.split(' ')[1];
      if (token) {
        const payload = await ctx.call('auth.jwt.decodeToken', { token });
        if (payload?.azp) {
          // This is a OIDC provider-generated ID token
          return ctx.call('solid-oidc.authenticate', { route, req, res });
        }
        // Otherwise it is a custom JWT token (used by ActivityPods frontend)
        return ctx.call('auth.authenticate', { route, req, res });
      }

      ctx.meta.webId = 'anon';
      return null;
    },
    async authorize(ctx, route, req, res) {
      if (req.headers.signature) {
        const result = await ctx.call('signature.authorize', { route, req, res });
        this.markSignedRequest(ctx);
        return result;
      }
      const token = req.headers.authorization?.split(' ')[1];
      if (token) {
        const payload = await ctx.call('auth.jwt.decodeToken', { token });
        if (payload?.azp) {
          // This is a OIDC provider-generated ID token
          return ctx.call('solid-oidc.authorize', { route, req, res });
        }
        // Otherwise it is a custom JWT token (used by ActivityPods frontend) or a VC capability
        return ctx.call('auth.authorize', { route, req, res });
      }
      ctx.meta.webId = 'anon';
      throw new E.UnAuthorizedError(E.ERR_NO_TOKEN);
    },
    // Remember which identity came from a verified HTTP signature (signed fetch), so that
    // middlewares/block-enforcement.mts can answer the pod owner's blocked actors with a 404.
    markSignedRequest(ctx) {
      const { webId } = ctx.meta;
      if (typeof webId === 'string' && /^https?:\/\//u.test(webId)) {
        ctx.meta.httpSignatureActor = webId;
      }
    },
    // Overwrite optimization method to put catchAll routes at the end
    // See https://github.com/moleculerjs/moleculer-web/issues/335
    optimizeAliasesOrder() {
      ApiGatewayService.methods.optimizeAliasesOrder.call(this);
      // Auto-alias regeneration and route replacement can sort aliases
      // without invoking optimizeRouteOrder a second time.
      prioritizeExplicitAliases(this);
    },
    optimizeRouteOrder() {
      optimizeApiRouteOrder(this);
    }
  }
};
