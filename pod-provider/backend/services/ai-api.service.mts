/**
 * AI for the signed-in account's apps, through a service the account brings itself (utils/ai-own.mts). The provider
 * has none of its own here, so nothing is sent anywhere until a person sets one:
 *
 *  - GET    /api/ai        the account's own service, without its key, and the services it can set
 *  - PUT    /api/ai/own    { service: "openai", key } or { service: "server", url, key?, model? }: tried, then kept
 *  - DELETE /api/ai/own    removes it
 *  - POST   /api/ai/check  { text } -> { kinds }: what a post may come across as, before it goes out; none for most
 *
 * An app should ask for a check only of what is about to be public: a post for fewer people is not to leave the Pod.
 * The service gets the words alone (no links, names or addresses) and never who asked. Neither the text nor the answer
 * is kept or logged. A check is advice to the author: nothing here holds a post back.
 */
import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { resolveAtprotoSyncKeys } from '../lib/atproto-sync-secret.mts';
import {
  AI_SERVICES,
  MAX_READ,
  OwnAiStore,
  createAiClient,
  openOwnAi,
  ownAiKey,
  readOwnAi,
  sealOwnAi,
  wordsAlone
} from '../utils/ai-own.mts';
import type { AiServiceId, OwnAiRow } from '../utils/ai-own.mts';
import type { PoolLike } from '../utils/notifications-store.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';

const { MoleculerError } = moleculer.Errors;

/** What a service is tried with before it is kept: an everyday post, which every fit model lets through. */
const TRIAL = 'We planted tomatoes and basil on the balcony this weekend';

interface ApiContext {
  params: Record<string, unknown>;
  meta: { webId?: unknown; impersonatedUser?: unknown; $responseHeaders?: Record<string, string> };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
interface AiApiThis {
  settings: { routePath: string; baseUrl: string; pgUrl: string; ownKeys: boolean };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: { info: (message: string) => void; warn: (message: string) => void; error: (message: string) => void };
  /** Null when accounts can't set their own. */
  own: { store: Pick<OwnAiStore, 'get' | 'set' | 'remove'>; key: Buffer } | null;
  /** Also there while own keys are turned off, so that a deleted account leaves none behind. */
  store: Pick<OwnAiStore, 'remove'> | null;
  closeStore: (() => Promise<void>) | null;
  /** Tests replace it. */
  createClient: typeof createAiClient;
  requireAccount: (ctx: ApiContext) => Promise<string>;
  requireOwn: () => NonNullable<AiApiThis['own']>;
  rowOf: (account: string) => Promise<OwnAiRow | null>;
  statusFor: (account: string) => Promise<Record<string, unknown>>;
}

const serviceInfo = (service: AiServiceId) => ({ id: service, name: AI_SERVICES[service] });
const unavailable = (message: string) => new MoleculerError(message, 503, 'AI_UNAVAILABLE');

export const AiApiService = {
  name: 'ai-api',
  dependencies: ['api'],
  settings: {
    routePath: '/api/ai',
    baseUrl: (process.env.SEMAPPS_HOME_URL || '').replace(/\/+$/u, ''),
    pgUrl: process.env.NOTIFICATIONS_PG_URL || process.env.DATABASE_URL || '',
    ownKeys: (process.env.AI_OWN_KEYS || '').trim().toLowerCase() !== 'false'
  },
  created(this: AiApiThis) {
    this.own = null;
    this.store = null;
    this.closeStore = null;
    this.createClient = createAiClient;
  },
  async started(this: AiApiThis) {
    if (this.settings.pgUrl) {
      const { Pool } = createRequire(import.meta.url)('pg') as {
        Pool: new (config: object) => PoolLike & { on: (event: string, listener: (error: Error) => void) => void };
      };
      const pool = new Pool({
        connectionString: this.settings.pgUrl,
        max: 2,
        connectionTimeoutMillis: 5000,
        idleTimeoutMillis: 30_000,
        query_timeout: 10_000,
        allowExitOnIdle: true
      });
      pool.on('error', error => this.logger.error(`[AI] Postgres: ${error.message}`));
      const store = new OwnAiStore(pool);
      this.store = store;
      this.closeStore = async () => pool.end?.();
      if (this.settings.ownKeys) this.own = { store, key: ownAiKey(resolveAtprotoSyncKeys().current) };
    }
    if (!this.own) this.logger.info('[AI] Accounts cannot add their own key (AI_OWN_KEYS, NOTIFICATIONS_PG_URL)');
    await this.broker.call('api.addRoute', {
      route: {
        name: 'ai-api',
        path: this.settings.routePath,
        authorization: true,
        authentication: true,
        bodyParsers: { json: { strict: true, limit: '64kb' } },
        onBeforeCall(ctx: ApiContext) {
          ctx.meta.$responseHeaders = {
            ...(ctx.meta.$responseHeaders || {}),
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff'
          };
        },
        aliases: {
          'GET /': 'ai-api.status',
          'PUT /own': 'ai-api.setOwn',
          'DELETE /own': 'ai-api.removeOwn',
          'POST /check': 'ai-api.check'
        }
      },
      toBottom: false
    });
  },
  async stopped(this: AiApiThis) {
    await this.closeStore?.().catch(() => undefined);
  },
  actions: {
    async status(this: AiApiThis, ctx: ApiContext) {
      return this.statusFor(await this.requireAccount(ctx));
    },

    /** Tried before it is kept, so a mistyped key or an unfit model is told at once. */
    async setOwn(this: AiApiThis, ctx: ApiContext) {
      const account = await this.requireAccount(ctx);
      const { store, key } = this.requireOwn();
      const details = readOwnAi(ctx.params);
      await enforceUserRateLimit(ctx, 'ai_own_key', account, this.logger);

      if (details.service === 'server' && !details.model) {
        const models = await this.createClient(details).models();
        if (models.length !== 1) {
          throw new MoleculerError('Choose one of the models of your server', 422, 'AI_MODEL_NEEDED', { models });
        }
        details.model = models[0]!;
      }
      await this.createClient(details).read(TRIAL);
      try {
        await store.set(account, { service: details.service, sealed: sealOwnAi(key, account, details) });
      } catch (error) {
        this.logger.error(`[AI] An account's own service was not saved: ${(error as Error)?.message}`);
        throw unavailable('Your key could not be saved, please try again');
      }
      return this.statusFor(account);
    },

    async removeOwn(this: AiApiThis, ctx: ApiContext) {
      const account = await this.requireAccount(ctx);
      const { store } = this.requireOwn();
      try {
        await store.remove(account);
      } catch (error) {
        this.logger.error(`[AI] An account's own service was not removed: ${(error as Error)?.message}`);
        throw unavailable('Your key could not be removed, please try again');
      }
      return this.statusFor(account);
    },

    async check(this: AiApiThis, ctx: ApiContext) {
      const account = await this.requireAccount(ctx);
      const { text } = ctx.params;
      if (typeof text !== 'string') throw new MoleculerError('text must be a string', 400, 'INVALID_INPUT');
      const row = await this.rowOf(account);
      if (!row) throw new MoleculerError('No AI service is set', 409, 'AI_OFF');
      const details = openOwnAi(this.requireOwn().key, account, row.sealed);
      if (!details) throw new MoleculerError('Your AI key can no longer be read, please enter it again', 422, 'AI_KEY_LOST');
      const service = serviceInfo(details.service);
      const words = wordsAlone(text);
      if (!/\p{L}/u.test(words)) return { service, kinds: [] };
      await enforceUserRateLimit(ctx, 'ai_check', account, this.logger);
      return { service, kinds: await this.createClient(details).read(words) };
    },

    /** Called when an account is deleted (services/management.mts); not on the API. */
    forgetAccount: {
      visibility: 'public',
      async handler(this: AiApiThis, ctx: { params: { webId: string } }) {
        await this.store?.remove(ctx.params.webId);
      }
    }
  },
  methods: {
    /** The signed-in account, or the one behind an app it registered. */
    async requireAccount(this: AiApiThis, ctx: ApiContext) {
      const caller = typeof ctx.meta.webId === 'string' ? ctx.meta.webId.trim() : '';
      if (!caller || caller === 'anon' || caller === 'system') {
        throw new MoleculerError('Authentication required', 401, 'LOGIN_REQUIRED');
      }
      const impersonated = typeof ctx.meta.impersonatedUser === 'string' ? ctx.meta.impersonatedUser.trim() : '';
      const account = impersonated || caller;
      const base = this.settings.baseUrl;
      if (!base || !account.startsWith(`${base}/`)) {
        throw new MoleculerError('Only accounts of this provider can use this', 403, 'FORBIDDEN');
      }
      if (account !== caller) {
        const registered = await ctx.call<boolean>('app-registrations.isRegistered', { appUri: caller, podOwner: account });
        if (!registered) throw new MoleculerError('Only registered applications can use this', 403, 'FORBIDDEN');
      }
      return account;
    },
    requireOwn(this: AiApiThis) {
      if (!this.own) throw new MoleculerError('This provider does not take personal AI keys', 409, 'AI_OWN_OFF');
      return this.own;
    },
    async rowOf(this: AiApiThis, account: string) {
      if (!this.own) return null;
      try {
        return await this.own.store.get(account);
      } catch (error) {
        this.logger.error(`[AI] Personal keys can't be read: ${(error as Error)?.message}`);
        throw unavailable('AI is not available right now');
      }
    },
    async statusFor(this: AiApiThis, account: string) {
      const row = await this.rowOf(account);
      const details = row && openOwnAi(this.requireOwn().key, account, row.sealed);
      return {
        // `readable` is false when the key has to be entered again; the key itself is never answered.
        own: row && {
          service: serviceInfo(row.service),
          url: details?.url ?? null,
          model: details?.model ?? null,
          readable: Boolean(details)
        },
        services: this.own ? (Object.keys(AI_SERVICES) as AiServiceId[]).map(serviceInfo) : [],
        limits: { characters: MAX_READ }
      };
    }
  }
};

export default AiApiService;
