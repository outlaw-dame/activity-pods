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
 *  - Push: each new notification is sent by Web Push (RFC 8030, 8291, 8292) to the devices an app
 *    subscribed at /api/notifications/push, for the kinds each device asked for, leaving out muted and
 *    blocked accounts, and hiding text a notifications keyword filter covers. One sender reaches every
 *    browser's push service, Apple's included (Safari, and Home Screen web apps on iPhone and iPad).
 *    The Pod's VAPID keys are made once and kept in Postgres (POD_PUSH_VAPID_PUBLIC_KEY and
 *    POD_PUSH_VAPID_PRIVATE_KEY take their place). POD_PUSH=false turns push off.
 *
 * Needs Postgres: NOTIFICATIONS_PG_URL, or DATABASE_URL. Without one the service says so in the
 * log, the routes answer 503 and nothing else changes. POD_NOTIFICATIONS=false turns it off.
 * Rows older than NOTIFICATIONS_RETENTION_DAYS (90) are deleted hourly.
 */
import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { classifyReceived, excerptIsCut, NOTIFICATION_KINDS } from '../utils/notifications-classifier.mts';
import type { NotificationDraft, NotificationKind } from '../utils/notifications-classifier.mts';
import { NotificationsStore, parseId } from '../utils/notifications-store.mts';
import type { CreatedNotification, Exclusions, PoolLike } from '../utils/notifications-store.mts';
import { normalizeAlerts, PUSH_POLICIES, PushStore } from '../utils/push-store.mts';
import type { PushPolicy, PushSubscriptionRow } from '../utils/push-store.mts';
import {
  assertPushEndpoint,
  filterHides,
  pushFilterMatch,
  pushPayload,
  sendPush,
  topicOf,
  urgencyOf
} from '../utils/push-sender.mts';
import type { PushFilter } from '../utils/push-sender.mts';
import { generateVapidKeys, parseAuthSecret, parseUaPublic, vapidKeysMatch } from '../utils/web-push.mts';
import type { VapidKeys } from '../utils/web-push.mts';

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
/** Pushes in flight at once, and the most waiting; past that a push is dropped (the list still has it). */
const PUSH_CONCURRENCY = 8;
const PUSH_QUEUE_MAX = 2000;
/** How long an account's notification keyword filters are reused for push. */
const PUSH_FILTERS_TTL_MS = 60_000;

interface ExclusionsAnswer {
  actorUris?: unknown;
  dids?: unknown;
  complete?: unknown;
  lists?: { protocol?: unknown; uri?: unknown }[];
}
interface ListMembers {
  members?: { subjectCanonicalId?: unknown; subjectProtocol?: unknown }[];
  complete?: unknown;
}

/** A list's member IDs, and whether every page was read (a stale copy or a cut-short read is partial). */
interface ListMemberIds {
  ids: string[];
  complete: boolean;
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
    pushEnabled: boolean;
    liveEnabled: boolean;
    vapidPublicKey: string;
    vapidPrivateKey: string;
    vapidSubject: string;
  };
  store: NotificationsStore | null;
  pushStore: PushStore | null;
  vapidKeys: VapidKeys | null;
  pushActive: number;
  pushQueue: (() => Promise<void>)[];
  pushFiltersCache: Map<string, { at: number; value: PushFilter[] }>;
  pushSender: typeof sendPush;
  pushCreated: (rows: CreatedNotification[]) => Promise<void>;
  announceCreated: (rows: CreatedNotification[]) => Promise<void>;
  announce: (account: string, payload: Record<string, unknown>, id: string) => Promise<void>;
  pushFiltersFor: (account: string) => Promise<PushFilter[] | null>;
  appMayRead: (client: string, account: string) => Promise<boolean | null>;
  appReadCache: Map<string, { at: number; value: boolean }>;
  enqueuePush: (job: () => Promise<void>) => void;
  requirePush: (ctx: ApiContext) => { store: PushStore; keys: VapidKeys };
  subscriptionView: (row: PushSubscriptionRow) => Record<string, unknown>;
  backgroundCtx: () => ApiContext;
  pruneTimer: NodeJS.Timeout | null;
  exclusionsCache: Map<string, { at: number; value: Exclusions }>;
  listMembersCache: Map<string, { at: number; value: ListMemberIds }>;
  exclusionsFor: (ctx: ApiContext, account: string, report?: { complete: boolean }) => Promise<Exclusions>;
  listMembers: (ctx: ApiContext, account: string, protocol: string, uri: string) => Promise<ListMemberIds | null>;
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
    bridgePrefix: `${(CONFIG.BASE_URL || process.env.SEMAPPS_HOME_URL || '').replace(/\/$/, '')}/_bridge/canonical/`,
    pushEnabled: process.env.POD_PUSH !== 'false',
    // Live word to open screens through the sidecar's private stream; POD_NOTIFICATIONS_LIVE=false turns it off.
    liveEnabled: process.env.POD_NOTIFICATIONS_LIVE !== 'false',
    vapidPublicKey: (process.env.POD_PUSH_VAPID_PUBLIC_KEY || '').trim(),
    vapidPrivateKey: (process.env.POD_PUSH_VAPID_PRIVATE_KEY || '').trim(),
    // RFC 8292: a contact for the push services, a mailto: or an https URL; the Pod's own address by default.
    vapidSubject: (process.env.POD_PUSH_VAPID_SUBJECT || CONFIG.BASE_URL || process.env.SEMAPPS_HOME_URL || '')
      .trim()
      .replace(/\/$/, '')
  },

  created(this: NotificationsServiceThis) {
    this.store = null;
    this.pushStore = null;
    this.vapidKeys = null;
    this.pushActive = 0;
    this.pushQueue = [];
    this.pushFiltersCache = new Map();
    this.pushSender = sendPush;
    this.appReadCache = new Map();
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
      if (this.store && !this.settings.pushEnabled) this.logger.info('[notifications] Push off (POD_PUSH=false)');
      if (this.store && this.settings.pushEnabled) {
        const pushStore = new PushStore(pool);
        try {
          await pushStore.ensureSchema();
          const fromEnv = { publicKey: this.settings.vapidPublicKey, privateKey: this.settings.vapidPrivateKey };
          if (fromEnv.publicKey || fromEnv.privateKey) {
            if (!vapidKeysMatch(fromEnv)) throw new Error('POD_PUSH_VAPID_PUBLIC_KEY does not match the private key');
            this.vapidKeys = fromEnv;
          } else {
            this.vapidKeys = await pushStore.vapidKeys(generateVapidKeys);
          }
          if (!/^(mailto:|https:\/\/)/.test(this.settings.vapidSubject)) {
            throw new Error('POD_PUSH_VAPID_SUBJECT must be a mailto: or https: address');
          }
          this.pushStore = pushStore;
          this.logger.info('[notifications] Web Push on');
        } catch (error) {
          this.vapidKeys = null;
          this.logger.error('[notifications] Web Push unavailable', (error as Error).message);
        }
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
          'GET /push/key': 'notifications.pushKey',
          'GET /push': 'notifications.pushGet',
          'POST /push': 'notifications.pushSubscribe',
          'PUT /push': 'notifications.pushUpdate',
          'DELETE /push': 'notifications.pushUnsubscribe',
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
        const account = await this.requireWebId(ctx);
        const lastReadId = await store.setMarker(account, id);
        // Other screens and devices of the account clear their badge.
        void this.announce(account, { type: 'marker', last_read_id: lastReadId }, `marker:${lastReadId}`);
        return { last_read_id: lastReadId };
      }
    },
    dismiss: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const store = this.requireStore(ctx);
        const id = parseId(ctx.params.id);
        if (!id) throw new MoleculerError('Unknown notification', 404, 'NOT_FOUND');
        const account = await this.requireWebId(ctx);
        if (!(await store.dismiss(account, id))) {
          throw new MoleculerError('Unknown notification', 404, 'NOT_FOUND');
        }
        void this.announce(account, { type: 'dismissed' }, `dismissed:${id}`);
        return {};
      }
    },
    dismissGroup: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const store = this.requireStore(ctx);
        const key = typeof ctx.params.group_key === 'string' ? ctx.params.group_key : '';
        if (!key || key.length > 2600) throw new MoleculerError('group_key is required', 400, 'INVALID_INPUT');
        const account = await this.requireWebId(ctx);
        const dismissed = await store.dismissGroup(account, key);
        if (dismissed > 0) void this.announce(account, { type: 'dismissed' }, `dismissed:${Date.now()}`);
        return { dismissed };
      }
    },
    clear: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const account = await this.requireWebId(ctx);
        const dismissed = await this.requireStore(ctx).clear(account);
        if (dismissed > 0) void this.announce(account, { type: 'dismissed' }, `cleared:${Date.now()}`);
        return { dismissed };
      }
    },
    /** For the canonical endpoint: true when rows can be recorded durably. */
    /** The key a browser subscribes with (PushManager.subscribe's applicationServerKey). */
    pushKey: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const { keys } = this.requirePush(ctx);
        await this.requireWebId(ctx);
        return { public_key: keys.publicKey };
      }
    },
    /** This device's subscription (?endpoint=), or 404. */
    pushGet: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const { store } = this.requirePush(ctx);
        const account = await this.requireWebId(ctx);
        const endpoint = typeof ctx.params.endpoint === 'string' ? ctx.params.endpoint : '';
        const row = endpoint ? await store.get(account, endpoint) : null;
        if (!row) throw new MoleculerError('No push subscription for this device', 404, 'NOT_FOUND');
        return this.subscriptionView(row);
      }
    },
    /**
     * Subscribes this device: { subscription: { endpoint, keys: { p256dh, auth } }, alerts: { reply: true, … },
     * policy: 'all' | 'none' } (PushSubscription.toJSON() as browsers give it; Mastodon's shape). Subscribing
     * the same endpoint again replaces it, also for another account (the browser now belongs to that one).
     */
    pushSubscribe: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const { store } = this.requirePush(ctx);
        const account = await this.requireWebId(ctx);
        const sub = (ctx.params.subscription ?? ctx.params) as Record<string, unknown>;
        const keys = (sub?.keys ?? {}) as Record<string, unknown>;
        let endpoint: string;
        try {
          endpoint = await assertPushEndpoint(sub?.endpoint);
        } catch {
          throw new MoleculerError(
            'endpoint must be the https address of a public push service',
            400,
            'INVALID_ENDPOINT'
          );
        }
        const p256dh = parseUaPublic(keys.p256dh);
        const auth = parseAuthSecret(keys.auth);
        if (!p256dh || !auth) {
          throw new MoleculerError('keys.p256dh and keys.auth must be the subscription keys', 400, 'INVALID_KEYS');
        }
        const policy = ctx.params.policy ?? 'all';
        if (!(PUSH_POLICIES as readonly unknown[]).includes(policy)) {
          throw new MoleculerError(`policy must be one of: ${PUSH_POLICIES.join(', ')}`, 400, 'INVALID_POLICY');
        }
        const caller = String(ctx.meta?.webId || '');
        const row = await store.upsert({
          account,
          endpoint,
          p256dh: p256dh.toString('base64url'),
          auth: auth.toString('base64url'),
          client: caller && caller !== account ? caller.slice(0, 2048) : '',
          alerts: normalizeAlerts(ctx.params.alerts),
          policy: policy as PushPolicy
        });
        return this.subscriptionView(row);
      }
    },
    /** Changes which kinds reach this device ({ endpoint, alerts?, policy? }). */
    pushUpdate: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const { store } = this.requirePush(ctx);
        const account = await this.requireWebId(ctx);
        const endpoint = typeof ctx.params.endpoint === 'string' ? ctx.params.endpoint : '';
        const policy = ctx.params.policy;
        if (policy !== undefined && !(PUSH_POLICIES as readonly unknown[]).includes(policy)) {
          throw new MoleculerError(`policy must be one of: ${PUSH_POLICIES.join(', ')}`, 400, 'INVALID_POLICY');
        }
        const row = endpoint
          ? await store.update(account, endpoint, {
              alerts: ctx.params.alerts === undefined ? undefined : normalizeAlerts(ctx.params.alerts),
              policy: policy as PushPolicy | undefined
            })
          : null;
        if (!row) throw new MoleculerError('No push subscription for this device', 404, 'NOT_FOUND');
        return this.subscriptionView(row);
      }
    },
    /** Unsubscribes this device ({ endpoint }). Answers {} whether or not it was subscribed. */
    pushUnsubscribe: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const { store } = this.requirePush(ctx);
        const account = await this.requireWebId(ctx);
        const endpoint = typeof ctx.params.endpoint === 'string' ? ctx.params.endpoint : '';
        if (endpoint) await store.remove(account, endpoint);
        return {};
      }
    },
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
        const created: CreatedNotification[] = [];
        const result = await this.store.recordIntent(ctx.params.intentId, ctx.params.perAccount, created);
        // After the receipt is safe, and without holding it up.
        if (created.length > 0) {
          void this.pushCreated(created);
          void this.announceCreated(created);
        }
        return result;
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
        const created: CreatedNotification[] = [];
        for (const recipient of recipients) {
          if (typeof recipient !== 'string') continue;
          try {
            const { add, remove } = classifyReceived(activity, recipient, { bridgePrefix: this.settings.bridgePrefix });
            if (add.length > 0) await store.insert(recipient, add, store.pool, created);
            if (remove.length > 0) await store.remove(recipient, remove);
          } catch (error) {
            this.logger.warn('[notifications] Could not record a notification', {
              recipient,
              error: (error as Error | null | undefined)?.message
            });
          }
        }
        if (created.length > 0) {
          void this.pushCreated(created);
          void this.announceCreated(created);
        }
      }
    }
  },

  methods: {
    /**
     * Sends what was just written to each recipient's devices: only kinds a device asked for, nothing from a
     * muted or blocked account, nothing a notifications keyword filter hides, and no text one covers. Runs
     * after the write, never holding up an inbox or a receipt; a failure only loses the push.
     */
    /**
     * Tells the account's open screens that its list changed, through the private realtime stream the sidecar
     * serves (FEP-3ab2, topic notifications): one event per account per write, naming only the newest id and the
     * kinds, never text or who. A screen then reads the list, where mutes, blocks and filters apply; a write whose
     * every row comes from a muted or blocked account says nothing. A failure only loses the word: screens still
     * read on a timer.
     */
    async announceCreated(this: NotificationsServiceThis, rows: CreatedNotification[]) {
      const byAccount = new Map<string, CreatedNotification[]>();
      for (const row of rows) byAccount.set(row.account, [...(byAccount.get(row.account) ?? []), row]);
      for (const [account, own] of byAccount) {
        try {
          const exclusions = await this.exclusionsFor(this.backgroundCtx(), account);
          const actorUris = new Set(exclusions.actorUris);
          const dids = new Set(exclusions.dids);
          const shown = own.filter(
            row => !(row.actorUri && actorUris.has(row.actorUri)) && !(row.actorDid && dids.has(row.actorDid))
          );
          if (shown.length === 0) continue;
          const newest = shown.reduce((a, b) => (BigInt(b.id) > BigInt(a.id) ? b : a));
          await this.announce(
            account,
            { type: 'notification', id: newest.id, kinds: [...new Set(shown.map(row => row.kind))] },
            `notification:${newest.id}`
          );
        } catch (error) {
          this.logger.warn('[notifications] Live word not sent', { account, error: (error as Error)?.message });
        }
      }
    },

    async announce(this: NotificationsServiceThis, account: string, payload: Record<string, unknown>, id: string) {
      if (!this.settings.liveEnabled) return;
      try {
        await this.broker.call('realtime-private-emitter.publish', {
          topic: 'notifications',
          event: 'notification',
          principal: account,
          id,
          payload
        });
      } catch (error) {
        this.logger.warn('[notifications] Live word not sent', { account, error: (error as Error)?.message });
      }
    },

    async pushCreated(this: NotificationsServiceThis, rows: CreatedNotification[]) {
      const pushStore = this.pushStore;
      const keys = this.vapidKeys;
      const store = this.store;
      if (!pushStore || !keys || !store) return;
      const byAccount = new Map<string, CreatedNotification[]>();
      for (const row of rows) byAccount.set(row.account, [...(byAccount.get(row.account) ?? []), row]);
      for (const [account, own] of byAccount) {
        try {
          const subs = await pushStore.forAccount(account);
          if (subs.length === 0) continue;
          const ctx = this.backgroundCtx();
          // A push can't be taken back, so it waits for mutes and blocks that were read in full: a list that
          // failed or didn't answer in time stops these pushes (the list still has them).
          const report = { complete: true };
          const exclusions = await this.exclusionsFor(ctx, account, report);
          if (!report.complete) {
            this.logger.warn('[notifications] Mutes and blocks not read in full, no push', { account });
            continue;
          }
          const actorUris = new Set(exclusions.actorUris);
          const dids = new Set(exclusions.dids);
          const filters = await this.pushFiltersFor(account);
          const unread = await store.unreadCount(account, exclusions).catch(() => null);
          for (const row of own) {
            if ((row.actorUri && actorUris.has(row.actorUri)) || (row.actorDid && dids.has(row.actorDid))) continue;
            const match = filters ? pushFilterMatch(row.excerpt, filters) : null;
            if (match === 'hide') continue;
            // A long post is kept only in part, so a filter could match the rest: with a hide filter it isn't
            // pushed, and with any other filter it's pushed without its text.
            const cut = excerptIsCut(row.excerpt);
            if (cut && filters?.some(filterHides)) continue;
            const hideText = filters === null || match === 'warn' || (cut && filters.length > 0);
            const payload = pushPayload(row, { hideText, unread });
            for (const sub of subs) {
              if (!sub.alerts[row.kind]) continue;
              if (sub.client) {
                // An app's device gets pushes only while the app may still read the account's notifications.
                const allowed = await this.appMayRead(sub.client, account);
                if (allowed === false) {
                  await pushStore.failed(sub.id, true);
                  continue;
                }
                if (allowed === null) continue;
              }
              this.enqueuePush(async () => {
                // The wait for a slot can be long: the device must still be this account's, with the same keys,
                // still wanting this kind (turned off, unsubscribed or taken by another account since: not sent).
                const now = await pushStore.get(account, sub.endpoint);
                if (
                  !now ||
                  now.id !== sub.id ||
                  now.p256dh !== sub.p256dh ||
                  now.auth !== sub.auth ||
                  now.client !== sub.client ||
                  now.policy === 'none' ||
                  !now.alerts[row.kind]
                )
                  return;
                const outcome = await this.pushSender(
                  {
                    endpoint: sub.endpoint,
                    p256dh: sub.p256dh,
                    auth: sub.auth,
                    payload,
                    urgency: urgencyOf(row.kind),
                    topic: topicOf(row)
                  },
                  keys,
                  this.settings.vapidSubject
                );
                if (outcome === 'sent') await pushStore.delivered(sub.id);
                else await pushStore.failed(sub.id, outcome === 'gone');
              });
            }
          }
        } catch (error) {
          this.logger.warn('[notifications] Push not sent', { account, error: (error as Error)?.message });
        }
      }
    },

    /**
     * Whether an app that subscribed a device may still read the account's notifications (registered by the
     * account and holding apods:ReadInbox, as the routes require): kept a minute; null when it couldn't be told.
     */
    async appMayRead(this: NotificationsServiceThis, client: string, account: string): Promise<boolean | null> {
      const key = `${client} ${account}`;
      const cached = this.appReadCache.get(key);
      if (cached && Date.now() - cached.at < PUSH_FILTERS_TTL_MS) return cached.value;
      try {
        const registered = (await this.broker.call('app-registrations.isRegistered', {
          appUri: client,
          podOwner: account
        })) as boolean;
        const rights = registered
          ? ((await this.broker.call('access-authorizations.getSpecialRights', {
              appUri: client,
              podOwner: account
            })) as string[])
          : [];
        return remember(
          this.appReadCache,
          key,
          !!registered && Array.isArray(rights) && rights.includes('apods:ReadInbox')
        );
      } catch (error) {
        this.logger.warn('[notifications] App rights unavailable, no push to its devices', (error as Error).message);
        return null;
      }
    },

    /** The account's notifications keyword filters, kept a minute; null when they couldn't be read. */
    async pushFiltersFor(this: NotificationsServiceThis, account: string): Promise<PushFilter[] | null> {
      const cached = this.pushFiltersCache.get(account);
      if (cached && Date.now() - cached.at < PUSH_FILTERS_TTL_MS) return cached.value;
      try {
        const answer = (await this.broker.call('user-settings-api.notificationFilters', { webId: account })) as {
          filters?: PushFilter[];
        };
        const filters = Array.isArray(answer?.filters) ? answer.filters : [];
        return remember(this.pushFiltersCache, account, filters);
      } catch (error) {
        // Unread filters show no text: a push must not show what Activity would hide.
        this.logger.warn('[notifications] Keyword filters unavailable for push', (error as Error).message);
        return null;
      }
    },

    enqueuePush(this: NotificationsServiceThis, job: () => Promise<void>) {
      const run = (task: () => Promise<void>) => {
        this.pushActive += 1;
        task()
          .catch(error => this.logger.warn('[notifications] Push failed', (error as Error)?.message))
          .finally(() => {
            this.pushActive -= 1;
            const next = this.pushQueue.shift();
            if (next) run(next);
          });
      };
      if (this.pushActive < PUSH_CONCURRENCY) run(job);
      else if (this.pushQueue.length < PUSH_QUEUE_MAX) this.pushQueue.push(job);
      else this.logger.warn('[notifications] Push queue full, a push was dropped');
    },

    requirePush(this: NotificationsServiceThis, ctx: ApiContext) {
      if (!this.pushStore || !this.vapidKeys) {
        ctx.meta.$statusCode = 503;
        throw new MoleculerError('Push is not available on this provider', 503, 'UNAVAILABLE');
      }
      return { store: this.pushStore, keys: this.vapidKeys };
    },

    subscriptionView(this: NotificationsServiceThis, row: PushSubscriptionRow) {
      return {
        id: row.id,
        endpoint: row.endpoint,
        alerts: row.alerts,
        policy: row.policy,
        server_key: this.vapidKeys?.publicKey ?? null
      };
    },

    /** A context for work after a request or event: the broker's calls, no caller's identity. */
    backgroundCtx(this: NotificationsServiceThis): ApiContext {
      return {
        params: {},
        meta: {},
        call: <T = unknown,>(action: string, params: Record<string, unknown>) =>
          this.broker.call(action, params) as Promise<T>
      };
    },

    /**
     * The accounts whose notifications `account` doesn't see: its mutes and blocks on both protocols, and the
     * members of the moderation lists it mutes or blocks. Kept 30 s per account; lists 5 min each. A read that
     * fails shows the notifications (as feeds do), and is not kept, so the next read tries again.
     */
    async exclusionsFor(
      this: NotificationsServiceThis,
      ctx: ApiContext,
      account: string,
      report?: { complete: boolean }
    ): Promise<Exclusions> {
      const cached = this.exclusionsCache.get(account);
      if (cached && Date.now() - cached.at < EXCLUSIONS_TTL_MS) return cached.value;
      let answer: ExclusionsAnswer;
      try {
        answer = await ctx.call<ExclusionsAnswer>('user-settings-api.notificationExclusions', { webId: account });
      } catch (error) {
        this.logger.warn('[notifications] Mutes and blocks unavailable, nothing left out', (error as Error).message);
        if (report) report.complete = false;
        return { actorUris: [], dids: [] };
      }
      // An entry Settings couldn't read: the list shows notifications anyway; push waits.
      if (report && answer?.complete === false) report.complete = false;
      const actorUris = new Set(strings(answer?.actorUris));
      const dids = new Set(strings(answer?.dids));
      const subscribed = (Array.isArray(answer?.lists) ? answer.lists : []).filter(
        list => typeof list?.protocol === 'string' && typeof list?.uri === 'string'
      ) as { protocol: string; uri: string }[];
      const lists = subscribed.slice(0, MAX_LISTS);
      // Lists past the first MAX_LISTS aren't read: the list leaves out what it read, push waits.
      if (report && subscribed.length > MAX_LISTS) report.complete = false;
      let complete = true;
      let failed = false;
      if (lists.length > 0) {
        // Each list counts as soon as it answers; one slow list doesn't drop the others.
        const answered: string[][] = [];
        const reads = lists.map(list =>
          this.listMembers(ctx, account, list.protocol, list.uri).then(read => {
            // A partial list still leaves out who it names; push waits until every page was read.
            if (read) answered.push(read.ids);
            if (!read || !read.complete) failed = true;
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
      // A list that failed is left out (as feeds do), and the next read tries it again.
      if (report && (!complete || failed)) report.complete = false;
      // With a list still unanswered the answer isn't kept: the next read has its members (kept by listMembers).
      // A failed or partly read list isn't kept either, so every read until it answers knows it is partial.
      return complete && !failed && subscribed.length <= MAX_LISTS && answer?.complete !== false
        ? remember(this.exclusionsCache, account, value)
        : value;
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
        const read = { ids, complete: answer?.complete !== false };
        // Only a whole list is kept; a partial one is read again next time.
        return read.complete ? remember(this.listMembersCache, key, read) : read;
      } catch (error) {
        this.logger.warn('[notifications] A muted or blocked list could not be read', (error as Error).message);
        return null;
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
