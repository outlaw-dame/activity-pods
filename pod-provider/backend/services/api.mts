import { createRequire } from 'node:module';
import fs from 'fs';
import path from 'path';
import ApiGatewayService from 'moleculer-web';
import { optimizeApiRouteOrder, prioritizeExplicitAliases } from '../utils/api-route-ordering.mts';
import type { ApiGateway } from '../utils/api-route-ordering.mts';
import { applyContentIsolationHeaders, createAppShellProxy } from '../utils/app-shell.mts';
import type { AppShellProxy } from '../utils/app-shell.mts';
import { createProfilePage, profilePageUsername } from '../utils/profile-page.mts';
import type { ProfilePage } from '../utils/profile-page.mts';
import { createTrafficMeter } from '../utils/pod-traffic.mts';
import type { TrafficMeter } from '../utils/pod-traffic.mts';
import { WebSocketMixin } from '../mixins/websocket.mts';
import type { IncomingMessage, ServerResponse } from 'node:http';

/**
 * moleculer-web's errors and the gateway method the service overrides, as the service uses them. Its declarations
 * give UnAuthorizedError a data parameter, which the service leaves out.
 */
interface ApiGatewayUsed {
  Errors: {
    UnAuthorizedError: new (type: string) => Error;
    ERR_NO_TOKEN: string;
  };
  methods: {
    optimizeAliasesOrder: (this: ApiServiceThis) => void;
    httpHandler: (this: ApiServiceThis, req: IncomingMessage, res: ServerResponse, next?: unknown) => unknown;
  };
}
const { Errors: E } = ApiGatewayService as unknown as ApiGatewayUsed;
// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as { BASE_URL: string; PORT: unknown; FRONTEND_URL: string };

/** The parts of a Moleculer Context the actions and the methods use. */
interface ApiContext {
  meta: {
    $responseType?: string;
    $statusCode?: number;
    $location?: string;
    webId?: unknown;
    httpSignatureActor?: string;
  };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
/** The parts of the HTTP request the methods read. */
interface ApiRequest {
  headers: { signature?: string; authorization?: string };
  method?: string;
  originalUrl?: string;
}
const isSafeMethod = (method: unknown): boolean => method === 'GET' || method === 'HEAD';
/** The parts of the service the methods use. */
interface ApiServiceThis extends ApiGateway {
  logger?: { info: (message: string) => void; warn: (message: string) => void };
  appShellProxy?: AppShellProxy | null;
  profilePage?: ProfilePage | null;
  broker: { call: (action: string, params: Record<string, unknown>, opts?: object) => Promise<unknown> };
  trafficMeter?: TrafficMeter | null;
  markSignedRequest: (ctx: ApiContext) => void;
}

export const ApiService = {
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
      exposedHeaders: '*',
      // Every authenticated read from the web app is a CORS request with a preflight. Letting the browser keep the
      // preflight answer for 10 minutes (Safari's ceiling) saves one round trip per request after the first.
      maxAge: 600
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
  created(this: ApiServiceThis) {
    // Serve the web app from this address when SEMAPPS_APP_SHELL_URL names the frontend service (utils/app-shell.mts).
    this.appShellProxy = createAppShellProxy({
      baseUrl: CONFIG.BASE_URL,
      upstreamUrl: process.env.SEMAPPS_APP_SHELL_URL || '',
      logger: this.logger
    });
    if (this.appShellProxy) this.logger?.info('[AppShell] Serving the web app from this address');
    // The web page at a profile's address, with rel="me" on its links (utils/profile-page.mts).
    this.profilePage = createProfilePage({
      baseUrl: CONFIG.BASE_URL,
      logger: this.logger,
      read: async (username, actorUri) => {
        const account = (await this.broker.call('auth.account.findByUsername', { username })) as {
          username?: string;
          webId?: string;
          deletedAt?: string;
        } | null;
        if (!account?.username || account.deletedAt || account.webId !== actorUri) return null;
        return this.broker.call(
          'ldp.resource.get',
          { resourceUri: actorUri, accept: 'application/ld+json', webId: 'anon' },
          { meta: { dataset: account.username, webId: 'anon' } }
        );
      }
    });
    // How much data goes in and out, for the provider's Bandwidth card. PROVIDER_TRAFFIC_USAGE=false turns it off.
    this.trafficMeter =
      process.env.PROVIDER_TRAFFIC_USAGE === 'false' ? null : createTrafficMeter({ baseUrl: CONFIG.BASE_URL });
  },
  async stopped(this: ApiServiceThis) {
    // Limited in time: the broker's own last steps wait until every service has stopped.
    if ((await this.trafficMeter?.stop()) === false) {
      this.logger?.warn('[Traffic] Redis did not answer in time, so the last counts were not saved');
    }
  },
  actions: {
    favicon(ctx: ApiContext) {
      ctx.meta.$responseType = 'image/x-icon';
      return fs.readFileSync(path.resolve(import.meta.dirname, '../static/favicon.ico'));
    },
    redirectToFront(ctx: ApiContext) {
      ctx.meta.$statusCode = 302;
      ctx.meta.$location = CONFIG.FRONTEND_URL;
    }
  },
  methods: {
    async authenticate(this: ApiServiceThis, ctx: ApiContext, route: unknown, req: ApiRequest, res: unknown) {
      if (req.headers.signature) {
        let result;
        try {
          result = await ctx.call('signature.authenticate', { route, req, res });
        } catch (error) {
          // A read whose signature can't be verified is answered as anonymous, as Mastodon does: it can only
          // see what is public, as with no signature at all. A write still needs a valid signature.
          if (!isSafeMethod(req.method) || (error as { code?: unknown } | null)?.code !== 401) throw error;
          this.logger?.info(`Answering an unverified signed ${req.method} ${req.originalUrl ?? ''} as anonymous`);
          ctx.meta.webId = 'anon';
          return null;
        }
        this.markSignedRequest(ctx);
        return result;
      }
      const token = req.headers.authorization?.split(' ')[1];
      if (token) {
        const payload = await ctx.call<{ azp?: unknown } | null | undefined>('auth.jwt.decodeToken', { token });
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
    async authorize(this: ApiServiceThis, ctx: ApiContext, route: unknown, req: ApiRequest, res: unknown) {
      if (req.headers.signature) {
        const result = await ctx.call('signature.authorize', { route, req, res });
        this.markSignedRequest(ctx);
        return result;
      }
      const token = req.headers.authorization?.split(' ')[1];
      if (token) {
        const payload = await ctx.call<{ azp?: unknown } | null | undefined>('auth.jwt.decodeToken', { token });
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
    markSignedRequest(ctx: ApiContext) {
      const { webId } = ctx.meta;
      if (typeof webId === 'string' && /^https?:\/\//u.test(webId)) {
        ctx.meta.httpSignatureActor = webId;
      }
    },
    // Every request reaches the gateway through this method (moleculer-web creates its server with it).
    httpHandler(this: ApiServiceThis, req: IncomingMessage, res: ServerResponse, next?: unknown) {
      // A WebSocket upgrade (mixins/websocket.mts) also comes through here; it is never a page or a file.
      if (!req.headers.upgrade) {
        this.trafficMeter?.track(req, res);
        if (this.appShellProxy?.(req, res)) return undefined;
        applyContentIsolationHeaders(req, res);
      }
      const gateway = () =>
        (ApiGatewayService as unknown as ApiGatewayUsed).methods.httpHandler.call(this, req, res, next);
      if (req.headers.upgrade || !this.profilePage || !profilePageUsername(req, CONFIG.BASE_URL)) return gateway();
      return this.profilePage(req, res).then(answered => (answered ? undefined : gateway()));
    },
    // Overwrite optimization method to put catchAll routes at the end
    // See https://github.com/moleculerjs/moleculer-web/issues/335
    optimizeAliasesOrder(this: ApiServiceThis) {
      (ApiGatewayService as unknown as ApiGatewayUsed).methods.optimizeAliasesOrder.call(this);
      // Auto-alias regeneration and route replacement can sort aliases
      // without invoking optimizeRouteOrder a second time.
      prioritizeExplicitAliases(this);
    },
    optimizeRouteOrder(this: ApiServiceThis) {
      optimizeApiRouteOrder(this);
    }
  }
};

// Moleculer's service loader reads the default export.
export default ApiService;
