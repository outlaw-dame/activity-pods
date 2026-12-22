/**
 * Notifications: the one list every app reads, for both protocols.
 *
 *  - Fediverse: every activity that reaches a local inbox (remote or same-server) is classified on
 *    the server (utils/notifications-classifier.mts) and written as at most one row per recipient.
 *    Undo and Delete remove what they withdraw.
 *  - ATProto: the canonical endpoint (internal-bridge-canonical-notification-api) writes its rows
 *    through `notifications.recordIntent`, inside the transaction that gives the sidecar its
 *    durable receipt.
 *  - Apps: /api/notifications for the signed-in account (Mastodon-shaped: list, grouped,
 *    unread_count, a read marker, dismiss), so Memory and Paper stop rebuilding the list each.
 *
 * Needs Postgres: NOTIFICATIONS_PG_URL, or DATABASE_URL. Without one the service says so in the
 * log, the routes answer 503 and nothing else changes. POD_NOTIFICATIONS=false turns it off.
 * Rows older than NOTIFICATIONS_RETENTION_DAYS (90) are deleted hourly.
 */
import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { classifyReceived, NOTIFICATION_KINDS } from '../utils/notifications-classifier.mts';
import type { NotificationDraft, NotificationKind } from '../utils/notifications-classifier.mts';
import { NotificationsStore, parseId } from '../utils/notifications-store.mts';
import type { Exclusions, PoolLike } from '../utils/notifications-store.mts';

const require = createRequire(import.meta.url);
const { MoleculerError } = moleculer.Errors;
// config/config.js is still CommonJS.
const CONFIG = require('../config/config.js') as { BASE_URL?: string };

const KIND_SET = new Set<string>(NOTIFICATION_KINDS);
const HOUR_MS = 60 * 60 * 1000;
/** How long an account's mutes and blocks are reused between reads; a new mute shows within this. */
const EXCLUSIONS_TTL_MS = 30_000;
/** How long a muted or blocked list's members are reused (they are read from their owner, maybe elsewhere). */
const LIST_MEMBERS_TTL_MS = 5 * 60_000;
/** The most lists read per account, and the wait for them, as Memory applies them in feeds. */
const MAX_LISTS = 50;
const LISTS_WAIT_MS = 2500;
const CACHE_MAX = 5000;

interface ExclusionsAnswer {
  actorUris?: unknown;
  dids?: unknown;
  lists?: { protocol?: unknown; uri?: unknown }[];
}
interface ListMembers {
  members?: { subjectCanonicalId?: unknown; subjectProtocol?: unknown }[];
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string' && v.length > 0) : [];
}

function remember<T>(cache: Map<string, { at: number; value: T }>, key: string, value: T): T {
  if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value as string);
  cache.set(key, { at: Date.now(), value });
  return value;
}

interface ApiContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown> & {
    webId?: string;
    impersonatedUser?: string;
    $statusCode?: number;
    $responseHeaders?: Record<string, string>;
  };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
interface InboxReceivedContext {
  params?: { activity?: unknown; recipients?: unknown };
}
interface NotificationsServiceThis {
  settings: {
    enabled: boolean;
    pgUrl: string;
    poolMax: number;
    retentionDays: number;
    routePath: string;
    bridgePrefix: string;
    baseUrl: string;
  };
  store: NotificationsStore | null;
  pruneTimer: NodeJS.Timeout | null;
  exclusionsCache: Map<string, { at: number; value: Exclusions }>;
  listMembersCache: Map<string, { at: number; value: string[] }>;
  exclusionsFor: (ctx: ApiContext, account: string) => Promise<Exclusions>;
  listMembers: (ctx: ApiContext, account: string, protocol: string, uri: string) => Promise<string[]>;
  broker: { call: (action: string, params?: object) => Promise<unknown> };
  logger: { info: (...a: unknown[]) => void; warn: (...a: unknown[]) => void; error: (...a: unknown[]) => void };
  requireWebId: (ctx: ApiContext) => Promise<string>;
  requireStore: (ctx: ApiContext) => NotificationsStore;
  kindsParam: (value: unknown) => NotificationKind[] | undefined;
  noStore: (ctx: ApiContext) => void;
}

/** `types[]=a&types[]=b`, `types=a,b` or an array: the known kinds only. */
export function parseKinds(value: unknown): NotificationKind[] | undefined {
  const raw = Array.isArray(value) ? value : typeof value === 'string' ? value.split(',') : [];
  const kinds = raw.map(v => String(v).trim()).filter(v => KIND_SET.has(v)) as NotificationKind[];
  return kinds.length > 0 ? [...new Set(kinds)] : undefined;
}

const NotificationsService = {
  name: 'notifications',
  dependencies: ['api'],
  settings: {
    enabled: process.env.POD_NOTIFICATIONS !== 'false',
    pgUrl: process.env.NOTIFICATIONS_PG_URL || process.env.DATABASE_URL || '',
    poolMax: Math.max(1, Math.min(20, Number(process.env.NOTIFICATIONS_PG_POOL_MAX) || 5)),
    retentionDays: Math.max(1, Number(process.env.NOTIFICATIONS_RETENTION_DAYS) || 90),
    routePath: '/api/notifications',
    baseUrl: (CONFIG.BASE_URL || process.env.SEMAPPS_HOME_URL || '').replace(/\/$/, ''),
    bridgePrefix: `${(CONFIG.BASE_URL || process.env.SEMAPPS_HOME_URL || '').replace(/\/$/, '')}/_bridge/canonical/`
  },

  created(this: NotificationsServiceThis) {
    this.store = null;
    this.pruneTimer = null;
    this.exclusionsCache = new Map();
    this.listMembersCache = new Map();
  },

  async started(this: NotificationsServiceThis) {
    if (!this.settings.enabled) {
      this.logger.info('[notifications] Off (POD_NOTIFICATIONS=false)');
    } else if (!this.settings.pgUrl) {
      this.logger.warn('[notifications] No NOTIFICATIONS_PG_URL or DATABASE_URL: notifications are not recorded');
    } else {
      const { Pool } = require('pg') as {
        Pool: new (config: object) => PoolLike & { on: (e: string, f: (err: Error) => void) => void };
      };
      const pool = new Pool({
        connectionString: this.settings.pgUrl,
        max: this.settings.poolMax,
        connectionTimeoutMillis: 5000,
        idleTimeoutMillis: 30000,
        query_timeout: 10000,
        allowExitOnIdle: true
      });
      pool.on('error', (err: Error) => this.logger.error('[notifications] Postgres pool error', err.message));
      const store = new NotificationsStore(pool);
      try {
        await store.ensureSchema();
        this.store = store;
        this.logger.info('[notifications] Recording to Postgres');
      } catch (error) {
        // Start anyway: the Pod must not go down with its notification database.
        this.logger.error(
          '[notifications] Postgres unavailable, notifications are not recorded',
          (error as Error).message
        );
        await pool.end?.().catch(() => undefined);
      }
      if (this.store) {
        const prune = () =>
          this.store!.prune(this.settings.retentionDays).catch(error =>
            this.logger.warn('[notifications] Retention cleanup failed', (error as Error).message)
          );
        this.pruneTimer = setInterval(prune, HOUR_MS);
        this.pruneTimer.unref?.();
      }
    }

    await this.broker.call('api.addRoute', {
      route: {
        name: 'notifications-api',
        path: this.settings.routePath,
        authorization: true,
        authentication: true,
        bodyParsers: { json: { strict: true, limit: '4kb' } },
        onBeforeCall: (ctx: ApiContext) => this.noStore(ctx),
        aliases: {
          'GET /': 'notifications.list',
          'GET /grouped': 'notifications.grouped',
          'GET /unread_count': 'notifications.unreadCount',
          'GET /marker': 'notifications.getMarker',
          'POST /marker': 'notifications.setMarker',
          'POST /clear': 'notifications.clear',
          'POST /groups/dismiss': 'notifications.dismissGroup',
          'POST /:id/dismiss': 'notifications.dismiss'
        }
      },
      toBottom: false
    });
  },

  async stopped(this: NotificationsServiceThis) {
    if (this.pruneTimer) clearInterval(this.pruneTimer);
    await this.store?.pool.end?.().catch(() => undefined);
    this.store = null;
  },

  actions: {
    list: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const store = this.requireStore(ctx);
        const account = await this.requireWebId(ctx);
        const { items } = await store.list(account, {
          exclude: await this.exclusionsFor(ctx, account),
          limit: ctx.params.limit as number | undefined,
          maxId: ctx.params.max_id as string | undefined,
          sinceId: ctx.params.since_id as string | undefined,
          minId: ctx.params.min_id as string | undefined,
          types: this.kindsParam(ctx.params.types ?? ctx.params['types[]']),
          excludeTypes: this.kindsParam(ctx.params.exclude_types ?? ctx.params['exclude_types[]'])
        });
        return items;
      }
    },
    grouped: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const store = this.requireStore(ctx);
        const account = await this.requireWebId(ctx);
        const { groups, nextMaxId } = await store.grouped(account, {
          exclude: await this.exclusionsFor(ctx, account),
          limit: ctx.params.limit as number | undefined,
          maxId: ctx.params.max_id as string | undefined,
          sinceId: ctx.params.since_id as string | undefined,
          types: this.kindsParam(ctx.params.types ?? ctx.params['types[]']),
          excludeTypes: this.kindsParam(ctx.params.exclude_types ?? ctx.params['exclude_types[]'])
        });
        return { notification_groups: groups, next_max_id: nextMaxId };
      }
    },
    unreadCount: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const store = this.requireStore(ctx);
        const account = await this.requireWebId(ctx);
        return { count: await store.unreadCount(account, await this.exclusionsFor(ctx, account)) };
      }
    },
    getMarker: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        return { last_read_id: await this.requireStore(ctx).getMarker(await this.requireWebId(ctx)) };
      }
    },
    setMarker: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const store = this.requireStore(ctx);
        const id = parseId(ctx.params.last_read_id);
        if (!id) throw new MoleculerError('last_read_id must be a notification id', 400, 'INVALID_INPUT');
        return { last_read_id: await store.setMarker(await this.requireWebId(ctx), id) };
      }
    },
    dismiss: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const store = this.requireStore(ctx);
        const id = parseId(ctx.params.id);
        if (!id) throw new MoleculerError('Unknown notification', 404, 'NOT_FOUND');
        if (!(await store.dismiss(await this.requireWebId(ctx), id))) {
          throw new MoleculerError('Unknown notification', 404, 'NOT_FOUND');
        }
        return {};
      }
    },
    dismissGroup: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const store = this.requireStore(ctx);
        const key = typeof ctx.params.group_key === 'string' ? ctx.params.group_key : '';
        if (!key || key.length > 2600) throw new MoleculerError('group_key is required', 400, 'INVALID_INPUT');
        return { dismissed: await store.dismissGroup(await this.requireWebId(ctx), key) };
      }
    },
    clear: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        return { dismissed: await this.requireStore(ctx).clear(await this.requireWebId(ctx)) };
      }
    },
    /** For the canonical endpoint: true when rows can be recorded durably. */
    isDurable: {
      visibility: 'protected',
      handler(this: NotificationsServiceThis) {
        return !!this.store;
      }
    },
    /** For the canonical endpoint: one transaction for the intent and its rows. */
    recordIntent: {
      visibility: 'protected',
      async handler(
        this: NotificationsServiceThis,
        ctx: { params: { intentId: string; perAccount: { account: string; drafts: NotificationDraft[] }[] } }
      ) {
        if (!this.store)
          throw new MoleculerError('Notifications are not recorded on this provider', 503, 'UNAVAILABLE');
        return this.store.recordIntent(ctx.params.intentId, ctx.params.perAccount);
      }
    }
  },

  events: {
    'activitypub.inbox.received': {
      async handler(this: NotificationsServiceThis, ctx: InboxReceivedContext) {
        const store = this.store;
        if (!store) return;
        const activity = ctx.params?.activity;
        const recipients = ctx.params?.recipients;
        if (!activity || !Array.isArray(recipients)) return;
        for (const recipient of recipients) {
          if (typeof recipient !== 'string') continue;
          try {
            const { add, remove } = classifyReceived(activity, recipient, { bridgePrefix: this.settings.bridgePrefix });
            if (add.length > 0) await store.insert(recipient, add);
            if (remove.length > 0) await store.remove(recipient, remove);
          } catch (error) {
            this.logger.warn('[notifications] Could not record a notification', {
              recipient,
              error: (error as Error | null | undefined)?.message
            });
          }
        }
      }
    }
  },

  methods: {
    /**
     * The accounts whose notifications `account` doesn't see: its mutes and blocks on both protocols, and the
     * members of the moderation lists it mutes or blocks. Kept 30 s per account; lists 5 min each. A read that
     * fails shows the notifications (as feeds do), and is not kept, so the next read tries again.
     */
    async exclusionsFor(this: NotificationsServiceThis, ctx: ApiContext, account: string): Promise<Exclusions> {
      const cached = this.exclusionsCache.get(account);
      if (cached && Date.now() - cached.at < EXCLUSIONS_TTL_MS) return cached.value;
      let answer: ExclusionsAnswer;
      try {
        answer = await ctx.call<ExclusionsAnswer>('user-settings-api.notificationExclusions', { webId: account });
      } catch (error) {
        this.logger.warn('[notifications] Mutes and blocks unavailable, nothing left out', (error as Error).message);
        return { actorUris: [], dids: [] };
      }
      const actorUris = new Set(strings(answer?.actorUris));
      const dids = new Set(strings(answer?.dids));
      const lists = (Array.isArray(answer?.lists) ? answer.lists : [])
        .filter(list => typeof list?.protocol === 'string' && typeof list?.uri === 'string')
        .slice(0, MAX_LISTS) as { protocol: string; uri: string }[];
      let complete = true;
      if (lists.length > 0) {
        // Each list counts as soon as it answers; one slow list doesn't drop the others.
        const answered: string[][] = [];
        const reads = lists.map(list =>
          this.listMembers(ctx, account, list.protocol, list.uri).then(ids => {
            answered.push(ids);
          })
        );
        let timer: NodeJS.Timeout | undefined;
        const late = Symbol('late');
        const wait = new Promise<typeof late>(resolve => {
          timer = setTimeout(() => resolve(late), LISTS_WAIT_MS);
        });
        complete = (await Promise.race([Promise.all(reads), wait])) !== late;
        clearTimeout(timer);
        for (const id of answered.flat()) {
          if (/^https?:\/\//i.test(id)) actorUris.add(id);
          else if (id.startsWith('did:')) dids.add(id);
        }
      }
      const value = { actorUris: [...actorUris], dids: [...dids] };
      // With a list still unanswered the answer isn't kept: the next read has its members (kept by listMembers).
      return complete ? remember(this.exclusionsCache, account, value) : value;
    },

    async listMembers(this: NotificationsServiceThis, ctx: ApiContext, account: string, protocol: string, uri: string) {
      const key = `${account} ${protocol} ${uri}`;
      const cached = this.listMembersCache.get(key);
      if (cached && Date.now() - cached.at < LIST_MEMBERS_TTL_MS) return cached.value;
      try {
        const answer = await ctx.call<ListMembers>('moderation-lists.membersOf', {
          ownerWebId: account,
          protocol,
          uri
        });
        const ids = (Array.isArray(answer?.members) ? answer.members : [])
          .map(member => (typeof member?.subjectCanonicalId === 'string' ? member.subjectCanonicalId : ''))
          .filter(Boolean);
        return remember(this.listMembersCache, key, ids);
      } catch (error) {
        this.logger.warn('[notifications] A muted or blocked list could not be read', (error as Error).message);
        return [];
      }
    },

    /**
     * The account whose notifications these are: the signed-in user, or the user behind an app's
     * token (Solid-OIDC carries the app as webId and the user as impersonatedUser). An app must be
     * registered by that user and hold apods:ReadInbox, since notifications are read from the inbox.
     */
    async requireWebId(this: NotificationsServiceThis, ctx: ApiContext) {
      const caller = String(ctx.meta?.webId || '').trim();
      if (!caller || caller === 'anon' || caller === 'system') {
        throw new MoleculerError('Authentication required', 401, 'LOGIN_REQUIRED');
      }
      const impersonated = typeof ctx.meta.impersonatedUser === 'string' ? ctx.meta.impersonatedUser.trim() : '';
      const account = impersonated || caller;
      const base = this.settings.baseUrl;
      if (!base || !account.startsWith(`${base}/`)) {
        throw new MoleculerError('Only accounts of this provider have notifications here', 403, 'FORBIDDEN');
      }
      if (impersonated && impersonated !== caller) {
        const registered = await ctx
          .call<boolean>('app-registrations.isRegistered', { appUri: caller, podOwner: account })
          .catch(() => false);
        const rights = registered
          ? await ctx
              .call<string[]>('access-authorizations.getSpecialRights', { appUri: caller, podOwner: account })
              .catch(() => [] as string[])
          : [];
        if (!registered || !Array.isArray(rights) || !rights.includes('apods:ReadInbox')) {
          throw new MoleculerError('The application may not read notifications (apods:ReadInbox)', 403, 'FORBIDDEN');
        }
      }
      return account;
    },
    requireStore(this: NotificationsServiceThis, ctx: ApiContext) {
      if (!this.store) {
        ctx.meta.$statusCode = 503;
        throw new MoleculerError('Notifications are not available on this provider', 503, 'UNAVAILABLE');
      }
      return this.store;
    },
    kindsParam(value: unknown) {
      return parseKinds(value);
    },
    noStore(ctx: ApiContext) {
      ctx.meta.$responseHeaders = {
        ...(ctx.meta.$responseHeaders || {}),
        'Cache-Control': 'no-store',
        Pragma: 'no-cache',
        'X-Content-Type-Options': 'nosniff'
      };
    }
  }
};

export default NotificationsService;
export { NotificationsService };
