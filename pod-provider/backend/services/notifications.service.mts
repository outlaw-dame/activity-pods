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
 *  - Bluesky apps: the sidecar reads this same list for app.bsky.notification.listNotifications, getUnreadCount
 *    and updateSeen, at /api/internal/notifications with the internal token (ACTIVITYPODS_TOKEN): the rows a Bluesky
 *    app can show, with the same mutes, blocks and hidden kinds, and the same read marker as every other app.
 *
 *  - Account alerts: the people an account asked to hear about when they post (Mastodon's bell, Bluesky's
 *    activity subscriptions), at /api/notifications/alerts. A new post from one of them is a `status`
 *    notification, from either network, only while the account follows them and the poster allows it
 *    (utils/alert-permission.mts). Posts go to the list and push, or only to Paper's Stories when the
 *    account chose Stories. POD_ALERTS=false turns alerts off.
 *
 * Needs Postgres: NOTIFICATIONS_PG_URL, or DATABASE_URL. Without one the service says so in the
 * log, the routes answer 503 and nothing else changes. POD_NOTIFICATIONS=false turns it off.
 * Rows older than NOTIFICATIONS_RETENTION_DAYS (90) are deleted hourly.
 */
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { getDatasetFromUri } from '@semapps/ldp';
import {
  classifyReceived,
  excerptIsCut,
  idOf,
  NOTIFICATION_KINDS,
  typeNames as typeList
} from '../utils/notifications-classifier.mts';
import type { NotificationDraft, NotificationKind } from '../utils/notifications-classifier.mts';
import { ATPROTO_KINDS, isExcluded, NotificationsStore, parseId } from '../utils/notifications-store.mts';
import { serverBlocks } from '../utils/server-blocks.mts';
import { isLocalAccount } from '../lib/local-account.mts';
import type { CreatedNotification, Exclusions, PoolLike } from '../utils/notifications-store.mts';
import { normalizeAlerts, PUSH_POLICIES, PushStore } from '../utils/push-store.mts';
import { alertDid, alertUri, ALERT_DELIVERIES, AlertsStore } from '../utils/alerts-store.mts';
import { FollowRequestsStore, requestUri } from '../utils/follow-requests-store.mts';
import type { AlertDelivery, AlertRow } from '../utils/alerts-store.mts';
import { TiesStore } from '../utils/ties-store.mts';
import { DECLARATION_COLLECTION, mayAlert, parseAllow, remoteAllow } from '../utils/alert-permission.mts';
import type { AlertAllow } from '../utils/alert-permission.mts';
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
/** How long an account's alert settings, and a poster's choice and follows, are reused. */
const ALERT_SETTINGS_TTL_MS = 60_000;
const ALERT_PERMISSION_TTL_MS = 10 * 60_000;
const ALERT_UNKNOWN_TTL_MS = 2 * 60_000;
/** Accounts one post alerts at most (a person very many follow with the bell on); the rest get no alert. */
const MAX_ALERT_FANOUT = 5000;
/** Follow records read to learn whom an account follows on Bluesky (100 a page). */
const MAX_FOLLOW_PAGES = 50;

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
    internalRoutePath: string;
    internalToken: string;
    bridgePrefix: string;
    baseUrl: string;
    pushEnabled: boolean;
    liveEnabled: boolean;
    alertsEnabled: boolean;
    vapidPublicKey: string;
    vapidPrivateKey: string;
    vapidSubject: string;
  };
  store: NotificationsStore | null;
  pushStore: PushStore | null;
  alertsStore: AlertsStore | null;
  tiesStore: TiesStore | null;
  followRequestsStore: FollowRequestsStore | null;
  isLocalActor: (uri: unknown) => boolean;
  followRequestAnswered: (activity: Record<string, unknown>, recipients: unknown[]) => Promise<void>;
  alertSettingsCache: Map<string, { at: number; value: { delivery: AlertDelivery; allow: AlertAllow } }>;
  alertCache: Map<string, { at: number; value: unknown }>;
  requireAlerts: (ctx: ApiContext) => AlertsStore;
  alertSettings: (account: string) => Promise<{ delivery: AlertDelivery; allow: AlertAllow }>;
  hiddenKinds: (account: string, asked?: NotificationKind[]) => Promise<NotificationKind[] | undefined>;
  cached: <T>(key: string, read: () => Promise<T>, ttl?: (value: T) => number) => Promise<T>;
  localAccountFor: (ctx: ApiContext, uri: string | null, did: string | null) => Promise<string | null>;
  didOf: (ctx: ApiContext, account: string) => Promise<string | null>;
  followsOnAp: (ctx: ApiContext, follower: string, following: string) => Promise<boolean>;
  followedDids: (ctx: ApiContext, did: string) => Promise<Set<string> | null>;
  posterAllow: (ctx: ApiContext, subject: { uri: string | null; did: string | null }) => Promise<AlertAllow | null>;
  alertAllowed: (
    ctx: ApiContext,
    account: string,
    subject: { uri: string | null; did: string | null },
    network: 'activitypub' | 'atproto'
  ) => Promise<boolean>;
  alertsForActivity: (activity: unknown, recipients: string[]) => Promise<Map<string, AlertRow>>;
  publishDeclaration: (ctx: ApiContext, account: string, allow: AlertAllow) => Promise<void>;
  alertView: (row: AlertRow) => Record<string, unknown>;
  vapidKeys: VapidKeys | null;
  pushActive: number;
  pushQueue: (() => Promise<void>)[];
  pushFiltersCache: Map<string, { at: number; value: PushFilter[] }>;
  pushSender: typeof sendPush;
  pushCreated: (rows: CreatedNotification[]) => Promise<void>;
  announceCreated: (rows: CreatedNotification[]) => Promise<void>;
  addTies: (rows: CreatedNotification[]) => Promise<void>;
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
  broker: { call: (action: string, params?: object, opts?: object) => Promise<unknown> };
  logger: { info: (...a: unknown[]) => void; warn: (...a: unknown[]) => void; error: (...a: unknown[]) => void };
  requireWebId: (ctx: ApiContext) => Promise<string>;
  requireStore: (ctx: ApiContext) => NotificationsStore;
  kindsParam: (value: unknown) => NotificationKind[] | undefined;
  noStore: (ctx: ApiContext) => void;
  internalAccount: (ctx: ApiContext) => string;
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
    // The sidecar's reads for Bluesky apps, behind the internal token.
    internalRoutePath: '/api/internal/notifications',
    internalToken: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || '',
    baseUrl: (CONFIG.BASE_URL || process.env.SEMAPPS_HOME_URL || '').replace(/\/$/, ''),
    bridgePrefix: `${(CONFIG.BASE_URL || process.env.SEMAPPS_HOME_URL || '').replace(/\/$/, '')}/_bridge/canonical/`,
    pushEnabled: process.env.POD_PUSH !== 'false',
    // Live word to open screens through the sidecar's private stream; POD_NOTIFICATIONS_LIVE=false turns it off.
    liveEnabled: process.env.POD_NOTIFICATIONS_LIVE !== 'false',
    // Account alerts (the bell); POD_ALERTS=false turns them off.
    alertsEnabled: process.env.POD_ALERTS !== 'false',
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
    this.alertsStore = null;
    this.tiesStore = null;
    this.followRequestsStore = null;
    this.alertSettingsCache = new Map();
    this.alertCache = new Map();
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
      if (this.store && !this.settings.alertsEnabled)
        this.logger.info('[notifications] Account alerts off (POD_ALERTS=false)');
      if (this.store && this.settings.alertsEnabled) {
        const alertsStore = new AlertsStore(pool);
        try {
          await alertsStore.ensureSchema();
          this.alertsStore = alertsStore;
        } catch (error) {
          this.logger.error('[notifications] Account alerts unavailable', (error as Error).message);
        }
      }
      if (this.store) {
        // Sent follow requests not answered yet, so an app can show Requested after it is reopened.
        const followRequestsStore = new FollowRequestsStore(pool);
        try {
          await followRequestsStore.ensureSchema();
          this.followRequestsStore = followRequestsStore;
        } catch (error) {
          this.logger.error('[notifications] Sent follow requests unavailable', (error as Error).message);
        }
      }
      if (this.store) {
        // Whom each account interacts with most, for its Stories.
        const tiesStore = new TiesStore(pool);
        try {
          await tiesStore.ensureSchema();
          this.tiesStore = tiesStore;
        } catch (error) {
          this.logger.error('[notifications] Close people for Stories unavailable', (error as Error).message);
        }
      }
      if (this.store) {
        const prune = () =>
          Promise.all([this.store!.prune(this.settings.retentionDays), this.tiesStore?.prune()]).catch(error =>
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
          'GET /follow-requests/sent': 'notifications.sentFollowRequest',
          'GET /alerts': 'notifications.alertsList',
          'GET /alerts/subject': 'notifications.alertsGet',
          'PUT /alerts': 'notifications.alertsPut',
          'POST /alerts': 'notifications.alertsPut',
          'GET /alerts/settings': 'notifications.alertsSettings',
          'PUT /alerts/settings': 'notifications.alertsSetSettings',
          'GET /alerts/stories': 'notifications.alertsStories',
          'POST /alerts/stories/seen': 'notifications.alertsSeen',
          'POST /groups/dismiss': 'notifications.dismissGroup',
          'POST /:id/dismiss': 'notifications.dismiss'
        }
      },
      toBottom: false
    });

    const internalToken = this.settings.internalToken;
    if (!internalToken) {
      this.logger.warn('[notifications] No internal token: Bluesky apps get no notification list from this Pod');
    } else {
      await this.broker.call('api.addRoute', {
        route: {
          name: 'notifications-internal',
          path: this.settings.internalRoutePath,
          mappingPolicy: 'restrict',
          authorization: false,
          authentication: false,
          bodyParsers: { json: { strict: true, limit: '4kb' } },
          onBeforeCall: (ctx: ApiContext, _route: unknown, req: { headers: Record<string, string | undefined> }) => {
            const match = /^Bearer\s+(\S+)$/iu.exec(String(req.headers.authorization || '').trim());
            const given = Buffer.from(match?.[1] ?? '', 'utf8');
            const expected = Buffer.from(internalToken, 'utf8');
            if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
              throw new MoleculerError('Unauthorized', 401, 'UNAUTHORIZED');
            }
            // Only this route sets it: the account is named in the request, so no other route may reach these.
            ctx.meta.internalNotificationsCaller = true;
            this.noStore(ctx);
          },
          aliases: {
            'POST /atproto/list': 'notifications.atprotoList',
            'POST /atproto/unread-count': 'notifications.atprotoUnreadCount',
            'POST /atproto/seen': 'notifications.atprotoSeen'
          }
        },
        toBottom: false
      });
    }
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
        const types = this.kindsParam(ctx.params.types ?? ctx.params['types[]']);
        const hidden = await this.hiddenKinds(account, types);
        const { items } = await store.list(account, {
          exclude: await this.exclusionsFor(ctx, account),
          limit: ctx.params.limit as number | undefined,
          maxId: ctx.params.max_id as string | undefined,
          sinceId: ctx.params.since_id as string | undefined,
          minId: ctx.params.min_id as string | undefined,
          types,
          excludeTypes: [
            ...(this.kindsParam(ctx.params.exclude_types ?? ctx.params['exclude_types[]']) ?? []),
            ...(hidden ?? [])
          ]
        });
        return items;
      }
    },
    grouped: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const store = this.requireStore(ctx);
        const account = await this.requireWebId(ctx);
        const types = this.kindsParam(ctx.params.types ?? ctx.params['types[]']);
        const hidden = await this.hiddenKinds(account, types);
        const { groups, nextMaxId } = await store.grouped(account, {
          exclude: await this.exclusionsFor(ctx, account),
          limit: ctx.params.limit as number | undefined,
          maxId: ctx.params.max_id as string | undefined,
          sinceId: ctx.params.since_id as string | undefined,
          types,
          excludeTypes: [
            ...(this.kindsParam(ctx.params.exclude_types ?? ctx.params['exclude_types[]']) ?? []),
            ...(hidden ?? [])
          ]
        });
        return { notification_groups: groups, next_max_id: nextMaxId };
      }
    },
    unreadCount: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const store = this.requireStore(ctx);
        const account = await this.requireWebId(ctx);
        return {
          count: await store.unreadCount(
            account,
            await this.exclusionsFor(ctx, account),
            await this.hiddenKinds(account)
          )
        };
      }
    },
    /** The sidecar, for a Bluesky app: the rows it can show, newest first, and when the account last looked. */
    atprotoList: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const store = this.requireStore(ctx);
        const account = this.internalAccount(ctx);
        const asked = parseKinds(ctx.params.types)?.filter(kind => ATPROTO_KINDS.includes(kind));
        if (ctx.params.types !== undefined && (!asked || asked.length === 0))
          return { notifications: [], seenAt: null };
        const hidden = await this.hiddenKinds(account, asked);
        const { rows } = await store.atprotoPage(account, {
          limit: ctx.params.limit as number | undefined,
          maxId: parseId(ctx.params.cursor) ?? undefined,
          types: asked,
          excludeTypes: hidden,
          exclude: await this.exclusionsFor(ctx, account)
        });
        return { notifications: rows, seenAt: await store.seenAt(account) };
      }
    },
    atprotoUnreadCount: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const store = this.requireStore(ctx);
        const account = this.internalAccount(ctx);
        return {
          count: await store.atprotoUnreadCount(
            account,
            await this.exclusionsFor(ctx, account),
            await this.hiddenKinds(account)
          )
        };
      }
    },
    atprotoSeen: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const store = this.requireStore(ctx);
        const account = this.internalAccount(ctx);
        const seenAt = new Date(String(ctx.params.seenAt ?? ''));
        if (typeof ctx.params.seenAt !== 'string' || Number.isNaN(seenAt.getTime())) {
          throw new MoleculerError('seenAt must be a date and time', 400, 'INVALID_INPUT');
        }
        // A clock ahead of ours marks nothing that hasn't arrived yet.
        const until = new Date(Math.min(seenAt.getTime(), Date.now()));
        const lastReadId = await store.markSeenUntil(account, until);
        void this.announce(account, { type: 'marker', last_read_id: lastReadId }, `marker:${lastReadId}`);
        return { last_read_id: lastReadId };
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
    /** The people the account gets alerts from, newest first: { items: [{ uri, did, posts, replies }], next }. */
    alertsList: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const alerts = this.requireAlerts(ctx);
        const account = await this.requireWebId(ctx);
        const cursor = typeof ctx.params.cursor === 'string' ? ctx.params.cursor : null;
        const { items, cursor: next } = await alerts.list(account, Number(ctx.params.limit) || 50, cursor);
        return { items: items.map(row => this.alertView(row)), next };
      }
    },
    /** The account's alerts for one person (?uri= and/or ?did=): { posts, replies }, both false when none. */
    /** The account's unanswered follow request to one actor: { pending, since }. */
    sentFollowRequest: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const account = await this.requireWebId(ctx);
        const target = requestUri(ctx.params.target);
        if (!target) throw new MoleculerError('target (https) is required', 400, 'INVALID_INPUT');
        const row = this.followRequestsStore ? await this.followRequestsStore.get(account, target) : null;
        return { target, pending: !!row, since: row?.createdAt ?? null };
      }
    },
    alertsGet: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const alerts = this.requireAlerts(ctx);
        const account = await this.requireWebId(ctx);
        const uri = alertUri(ctx.params.uri);
        const did = alertDid(ctx.params.did);
        if (!uri && !did) throw new MoleculerError('uri or did is required', 400, 'INVALID_INPUT');
        const row = await alerts.get(account, uri, did);
        return row ? this.alertView(row) : { uri, did, posts: false, replies: false };
      }
    },
    /**
     * Sets the account's alerts for one person: { uri?, did?, posts, replies }. Both false removes them. Turning
     * them on needs the account to follow the person, and the person to allow it (403 ALERTS_NOT_ALLOWED).
     */
    alertsPut: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const alerts = this.requireAlerts(ctx);
        const account = await this.requireWebId(ctx);
        const uri = ctx.params.uri === undefined || ctx.params.uri === null ? null : alertUri(ctx.params.uri);
        const did = ctx.params.did === undefined || ctx.params.did === null ? null : alertDid(ctx.params.did);
        if ((ctx.params.uri && !uri) || (ctx.params.did && !did) || (!uri && !did)) {
          throw new MoleculerError('uri (https) or did (did:plc, did:web) is required', 400, 'INVALID_INPUT');
        }
        if (uri && uri.replace(/\/$/, '') === account.replace(/\/$/, '')) {
          throw new MoleculerError('Alerts about your own posts are not needed', 400, 'INVALID_INPUT');
        }
        const flag = (value: unknown, fallback: boolean) =>
          value === undefined ? fallback : value === true || value === 'true' || value === '1' || value === 1;
        const posts = flag(ctx.params.posts, true);
        const replies = flag(ctx.params.replies, false);
        if (posts || replies) {
          const subject = { uri, did };
          const allowed =
            (uri ? await this.alertAllowed(ctx, account, subject, 'activitypub') : false) ||
            (did ? await this.alertAllowed(ctx, account, subject, 'atproto') : false);
          if (!allowed) {
            throw new MoleculerError(
              'Follow this account first, or this account does not allow alerts',
              403,
              'ALERTS_NOT_ALLOWED'
            );
          }
        }
        const row = await alerts.put(account, { uri, did }, { posts, replies });
        if (row === 'removed') return { uri, did, posts: false, replies: false };
        if (!row) throw new MoleculerError('Too many accounts with alerts on', 422, 'TOO_MANY_ALERTS');
        return this.alertView(row);
      }
    },
    /** { delivery: notifications | stories, allow: followers | mutuals | none } */
    alertsSettings: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        this.requireAlerts(ctx);
        return this.alertSettings(await this.requireWebId(ctx));
      }
    },
    /**
     * Changes where the account's alerts go (delivery) and who may get alerts about its own posts (allow). The
     * choice is also published as the account's Bluesky declaration, so Bluesky apps and other servers honour it.
     */
    alertsSetSettings: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const alerts = this.requireAlerts(ctx);
        const account = await this.requireWebId(ctx);
        const delivery =
          ctx.params.delivery === undefined
            ? undefined
            : (ALERT_DELIVERIES as readonly string[]).includes(String(ctx.params.delivery))
              ? (ctx.params.delivery as AlertDelivery)
              : null;
        const allow = ctx.params.allow === undefined ? undefined : parseAllow(ctx.params.allow);
        if (delivery === null || allow === null || (delivery === undefined && allow === undefined)) {
          throw new MoleculerError(
            'delivery (notifications, stories) or allow (followers, mutuals, none)',
            400,
            'INVALID_INPUT'
          );
        }
        const before = await this.alertSettings(account);
        const settings = await alerts.setSettings(account, { delivery, allow });
        this.alertSettingsCache.delete(account);
        // Others' Pods read this account's choice through the cache; a change shows within its lifetime.
        for (const key of [...this.alertCache.keys()]) if (key.includes(account)) this.alertCache.delete(key);
        if (allow && allow !== before.allow) await this.publishDeclaration(ctx, account, allow);
        return settings;
      }
    },
    /**
     * Stories: new posts from the people the account gets alerts from, from the last day, newest person first:
     * { people: [{ account: { uri, did, handle }, unseen, items: [{ id, status, created_at }] }] }.
     */
    alertsStories: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const store = this.requireStore(ctx);
        const alerts = this.requireAlerts(ctx);
        const account = await this.requireWebId(ctx);
        const rows = await store.recentStatuses(account, {
          sinceHours: 24,
          people: Math.min(50, Math.max(1, Number(ctx.params.limit) || 20)),
          perSubject: 10,
          exclude: await this.exclusionsFor(ctx, account)
        });
        const order: string[] = [];
        const byPerson = new Map<string, typeof rows>();
        for (const row of rows) {
          const who = row.actor_uri ?? row.actor_did ?? '';
          if (!byPerson.has(who)) {
            order.push(who);
            byPerson.set(who, []);
          }
          byPerson.get(who)!.push(row);
        }
        const seen = await alerts.seen(account, order);
        return {
          people: order.map(who => {
            const own = byPerson.get(who)!;
            const newest = own[0]!;
            const lastSeen = BigInt(seen.get(who) ?? '0');
            return {
              subject: who,
              account: { uri: newest.actor_uri, did: newest.actor_did, handle: newest.actor_handle },
              unseen: own.some(row => BigInt(row.id) > lastSeen),
              items: own.map(row => ({
                id: row.id,
                protocol: row.protocol,
                status: { uri: row.status_uri, excerpt: row.excerpt },
                created_at: row.created_at instanceof Date ? row.created_at.toISOString() : String(row.created_at),
                unseen: BigInt(row.id) > lastSeen
              }))
            };
          })
        };
      }
    },
    /** Marks a person's Stories opened up to a post: { subject, id }. */
    alertsSeen: {
      async handler(this: NotificationsServiceThis, ctx: ApiContext) {
        const alerts = this.requireAlerts(ctx);
        const account = await this.requireWebId(ctx);
        const subject = alertUri(ctx.params.subject) ?? alertDid(ctx.params.subject);
        const id = parseId(ctx.params.id);
        if (!subject || !id) throw new MoleculerError('subject and id are required', 400, 'INVALID_INPUT');
        await alerts.markSeen(account, subject, id);
        return {};
      }
    },
    /**
     * For the canonical endpoint: the local accounts a Bluesky post alerts, those that get alerts from its author,
     * follow them on Bluesky and are allowed by them. Accounts that follow the author on the fediverse too get the
     * post from there, so a person on both networks alerts once.
     */
    alertRecipients: {
      visibility: 'protected',
      async handler(
        this: NotificationsServiceThis,
        ctx: { params: { did?: unknown; actorUri?: unknown; isReply?: unknown } } & ApiContext
      ) {
        const alerts = this.alertsStore;
        const did = alertDid(ctx.params.did);
        if (!alerts || !did) return [];
        const actorUri = alertUri(ctx.params.actorUri);
        const rows = await alerts.subscribersOf(actorUri ? [actorUri] : [], [did]);
        const out: string[] = [];
        for (const row of rows.slice(0, MAX_ALERT_FANOUT)) {
          if (!(ctx.params.isReply === true ? row.replies : row.posts)) continue;
          if (row.subjectUri && (await this.followsOnAp(ctx, row.account, row.subjectUri))) continue;
          if (await this.alertAllowed(ctx, row.account, { uri: row.subjectUri, did }, 'atproto')) out.push(row.account);
        }
        return out;
      }
    },
    /**
     * For Stories: `bells`, everyone whose posts the account asked to hear about, [{ uri, did }]; `close`, the people
     * it interacts with most, each by their address or ATProto identity; and `followedDids`, whom it follows on ATProto. A bell stays when its person is
     * unfollowed, so the caller checks the follow.
     */
    storyPeople: {
      visibility: 'protected',
      async handler(this: NotificationsServiceThis, ctx: { params: { account: string } } & ApiContext) {
        const { account } = ctx.params;
        const [bells, close, did] = await Promise.all([
          this.alertsStore?.subjects(account) ?? [],
          this.tiesStore?.close(account) ?? [],
          this.didOf(ctx, account)
        ]);
        const followed = did ? await this.followedDids(ctx, did) : null;
        return { bells, close, followedDids: [...(followed ?? [])] };
      }
    },
    /**
     * For Stories: the account did this to people who aren't here, each known by their address or ATProto identity.
     * An intent that comes again counts once.
     */
    countTies: {
      visibility: 'protected',
      async handler(
        this: NotificationsServiceThis,
        ctx: { params: { intentId: string; account: string; ties: { person: string; kind: NotificationKind }[] } }
      ) {
        const { intentId, account } = ctx.params;
        const ties = ctx.params.ties.filter(({ person }) => !this.isLocalActor(person));
        if (!this.store || !this.tiesStore || !this.isLocalActor(account) || ties.length === 0) return;
        const { duplicate } = await this.store.recordIntent(`${intentId}:ties`, []);
        if (duplicate) return;
        for (const { person, kind } of ties) await this.tiesStore.add(account, person, kind);
      }
    },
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
          void this.addTies(created);
        }
        return result;
      }
    }
  },

  events: {
    // A Follow the account sent: kept until it is accepted, rejected or undone. An Undo of a Follow forgets it.
    'activitypub.outbox.posted': {
      async handler(this: NotificationsServiceThis, ctx: { params: { activity?: Record<string, unknown> } }) {
        const requests = this.followRequestsStore;
        const activity = ctx.params?.activity;
        if (!requests || !activity) return;
        const actor = idOf(activity.actor);
        if (!actor || !this.isLocalActor(actor)) return;
        const types = typeList(activity.type);
        const object = activity.object;
        try {
          if (types.includes('Follow')) {
            const target = requestUri(idOf(object));
            if (target && target !== actor) await requests.put(actor, target, requestUri(idOf(activity.id)));
          } else if (types.includes('Undo')) {
            const undone = object && typeof object === 'object' ? (object as Record<string, unknown>) : null;
            const target = undone && typeList(undone.type).includes('Follow') ? requestUri(idOf(undone.object)) : null;
            if (target) await requests.remove(actor, target);
            else if (typeof object === 'string' && requestUri(object)) await requests.removeByFollowId(actor, object);
          }
        } catch (error) {
          this.logger.warn('[notifications] Sent follow request not recorded', (error as Error).message);
        }
      }
    },
    // The follow is recorded (an Accept came, or the target needs no approval): the request is answered.
    'activitypub.follow.added': {
      async handler(this: NotificationsServiceThis, ctx: { params: { follower?: string; following?: string } }) {
        const requests = this.followRequestsStore;
        const { follower, following } = ctx.params || {};
        if (!requests || !follower || !following || !this.isLocalActor(follower)) return;
        await requests
          .remove(follower, following)
          .catch(error =>
            this.logger.warn('[notifications] Answered follow request not cleared', (error as Error).message)
          );
      }
    },
    'activitypub.inbox.received': {
      async handler(this: NotificationsServiceThis, ctx: InboxReceivedContext) {
        const store = this.store;
        if (!store) return;
        const activity = ctx.params?.activity;
        const recipients = ctx.params?.recipients;
        if (!activity || !Array.isArray(recipients)) return;
        void this.followRequestAnswered(activity as Record<string, unknown>, recipients);
        const created: CreatedNotification[] = [];
        // A new post from someone a recipient gets alerts from: one read for every recipient of the activity.
        const alerts = await this.alertsForActivity(
          activity,
          recipients.filter((r): r is string => typeof r === 'string')
        ).catch(error => {
          this.logger.warn('[notifications] Account alerts not read', (error as Error | null | undefined)?.message);
          return new Map<string, AlertRow>();
        });
        for (const recipient of recipients) {
          if (typeof recipient !== 'string') continue;
          try {
            const { add, remove } = classifyReceived(activity, recipient, {
              bridgePrefix: this.settings.bridgePrefix,
              alerts: alerts.get(recipient) ?? null
            });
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
          void this.addTies(created);
        }
      }
    }
  },

  methods: {
    isLocalActor(this: NotificationsServiceThis, uri: unknown) {
      const base = this.settings.baseUrl;
      return typeof uri === 'string' && !!base && uri.startsWith(`${base}/`);
    },
    /** A Reject of a Follow, from the actor that was followed, answers that request for its recipients. */
    async followRequestAnswered(
      this: NotificationsServiceThis,
      activity: Record<string, unknown>,
      recipients: unknown[]
    ) {
      const requests = this.followRequestsStore;
      if (!requests || !typeList(activity.type).includes('Reject')) return;
      const from = requestUri(idOf(activity.actor));
      const object = activity.object;
      const follow = object && typeof object === 'object' ? (object as Record<string, unknown>) : null;
      if (follow && !typeList(follow.type).includes('Follow')) return;
      if (follow && idOf(follow.object) !== from) return;
      const followId = requestUri(idOf(object));
      for (const recipient of recipients) {
        if (typeof recipient !== 'string' || !from || !this.isLocalActor(recipient)) continue;
        if (follow && idOf(follow.actor) && idOf(follow.actor) !== recipient) continue;
        await requests
          .removeAnswered(recipient, from, followId)
          .catch(error =>
            this.logger.warn('[notifications] Rejected follow request not cleared', (error as Error).message)
          );
      }
    },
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
          const shown = own.filter(row => !isExcluded(exclusions, row.actorUri, row.actorDid));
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

    /** Each notification that someone here caused counts for how close they are to its receiver. */
    async addTies(this: NotificationsServiceThis, rows: CreatedNotification[]) {
      for (const { actorUri, account, kind } of rows) {
        if (!this.tiesStore || !actorUri || !this.isLocalActor(actorUri)) continue;
        await this.tiesStore
          .add(actorUri, account, kind)
          .catch(error => this.logger.warn('[notifications] Interaction not counted', (error as Error).message));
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
          const filters = await this.pushFiltersFor(account);
          // Posts the account wants in Stories only are not pushed (and not counted).
          const hidden = new Set(await this.hiddenKinds(account).catch(() => ['status' as NotificationKind]));
          const unread = await store.unreadCount(account, exclusions, [...hidden]).catch(() => null);
          for (const row of own) {
            if (hidden.has(row.kind)) continue;
            if (isExcluded(exclusions, row.actorUri, row.actorDid)) continue;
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
                  this.logger.warn('[notifications] Device dropped: its app may no longer read notifications', {
                    account,
                    client: sub.client
                  });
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
                  this.settings.vapidSubject,
                  undefined,
                  failure =>
                    this.logger.warn('[notifications] Push refused', {
                      account,
                      kind: row.kind,
                      host: failure.host,
                      status: failure.status,
                      reason: failure.reason,
                      error: failure.error,
                      dropped: failure.outcome === 'gone'
                    })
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
    requireAlerts(this: NotificationsServiceThis, ctx: ApiContext) {
      if (!this.alertsStore) {
        ctx.meta.$statusCode = 503;
        throw new MoleculerError('Account alerts are not available on this provider', 503, 'UNAVAILABLE');
      }
      return this.alertsStore;
    },

    alertView(row: AlertRow) {
      return {
        uri: row.subjectUri,
        did: row.subjectDid,
        posts: row.posts,
        replies: row.replies,
        created_at: row.createdAt
      };
    },

    async alertSettings(this: NotificationsServiceThis, account: string) {
      const cached = this.alertSettingsCache.get(account);
      if (cached && Date.now() - cached.at < ALERT_SETTINGS_TTL_MS) return cached.value;
      if (!this.alertsStore) return { delivery: 'notifications' as AlertDelivery, allow: 'followers' as AlertAllow };
      return remember(this.alertSettingsCache, account, await this.alertsStore.settings(account));
    },

    /** Kinds left out of the list, the count and push: `status` while the account keeps those for Stories. */
    async hiddenKinds(this: NotificationsServiceThis, account: string, asked?: NotificationKind[]) {
      if (asked?.includes('status')) return undefined;
      const { delivery } = await this.alertSettings(account);
      return delivery === 'stories' ? (['status'] as NotificationKind[]) : undefined;
    },

    /** A read kept for a while: ten minutes, or two when it couldn't be told (null). */
    async cached<T>(this: NotificationsServiceThis, key: string, read: () => Promise<T>, ttl?: (value: T) => number) {
      const hit = this.alertCache.get(key);
      const value = hit?.value as T | undefined;
      if (hit && Date.now() - hit.at < (ttl ? ttl(value as T) : ALERT_PERMISSION_TTL_MS)) return value as T;
      const fresh = await read();
      if (this.alertCache.size >= CACHE_MAX) this.alertCache.delete(this.alertCache.keys().next().value as string);
      this.alertCache.set(key, { at: Date.now(), value: fresh });
      return fresh;
    },

    /** The local account a person is, by fediverse address or Bluesky identity; null when not on this provider. */
    async localAccountFor(this: NotificationsServiceThis, ctx: ApiContext, uri: string | null, did: string | null) {
      const base = this.settings.baseUrl;
      if (uri && base && uri.startsWith(`${base}/`)) {
        const isLocal = await this.cached(`islocal ${uri}`, () => isLocalAccount(ctx, uri, base));
        if (isLocal) return uri;
      }
      if (did) {
        const webId = await this.cached(`local ${did}`, async () => {
          const projection = await ctx
            .call<{ webId?: string } | null>('internal-identity-projection.getByDid', { atprotoDid: did })
            .catch(() => null);
          return projection?.webId && base && projection.webId.startsWith(`${base}/`) ? projection.webId : null;
        });
        if (webId) return webId;
      }
      return null;
    },

    async didOf(this: NotificationsServiceThis, ctx: ApiContext, account: string) {
      return this.cached(`did ${account}`, async () => {
        const binding = await ctx
          .call<{ atprotoDid?: string } | null>('identitybindings.getByCanonicalAccountId', {
            canonicalAccountId: account
          })
          .catch(() => null);
        return alertDid(binding?.atprotoDid);
      });
    },

    /** Whether a local account's following collection has `following` (or, for a remote follower, the local one's followers). */
    async followsOnAp(this: NotificationsServiceThis, ctx: ApiContext, follower: string, following: string) {
      const base = this.settings.baseUrl;
      const owner = follower.startsWith(`${base}/`) ? follower : following;
      const collection = owner === follower ? `${follower}/following` : `${following}/followers`;
      const item = owner === follower ? following : follower;
      return this.cached(`apfollow ${follower} ${following}`, async () =>
        Boolean(
          await this.broker
            .call(
              'activitypub.collection.includes',
              { collectionUri: collection, itemUri: item },
              { meta: { webId: 'system', dataset: getDatasetFromUri(owner) } }
            )
            .catch(() => false)
        )
      );
    },

    /** The DIDs a local Bluesky account follows, from its own repository; null when it can't be read now. */
    async followedDids(this: NotificationsServiceThis, ctx: ApiContext, did: string) {
      return this.cached(
        `atfollows ${did}`,
        async () => {
          const out = new Set<string>();
          let cursor: string | undefined;
          try {
            for (let page = 0; page < MAX_FOLLOW_PAGES; page += 1) {
              const answer = await ctx.call<{ records?: { value?: { subject?: unknown } }[]; cursor?: string }>(
                'atproto-repo.listRecords',
                { did, collection: 'app.bsky.graph.follow', limit: 100, ...(cursor ? { cursor } : {}) }
              );
              for (const record of answer?.records ?? []) {
                const subject = alertDid(record?.value?.subject);
                if (subject) out.add(subject);
              }
              if (!answer?.cursor || (answer.records?.length ?? 0) < 100) break;
              cursor = answer.cursor;
            }
          } catch {
            return null;
          }
          return out;
        },
        value => (value === null ? ALERT_UNKNOWN_TTL_MS : ALERT_PERMISSION_TTL_MS)
      );
    },

    /** The person's own choice: from this provider for its accounts, else their Bluesky record (null: unread). */
    async posterAllow(
      this: NotificationsServiceThis,
      ctx: ApiContext,
      subject: { uri: string | null; did: string | null }
    ) {
      const local = await this.localAccountFor(ctx, subject.uri, subject.did);
      if (local) return (await this.alertSettings(local)).allow;
      if (!subject.did) return 'followers' as AlertAllow;
      const did = subject.did;
      return this.cached(
        `allow ${did}`,
        () => remoteAllow(did),
        value => (value === null ? ALERT_UNKNOWN_TTL_MS : ALERT_PERMISSION_TTL_MS)
      );
    },

    /**
     * Whether `account` may get alerts about `subject`'s posts on one network: it follows them there, and they
     * allow it (their followers, or only those they follow back, or nobody). A fediverse account elsewhere has no
     * setting unless it is also on Bluesky, as with Mastodon. What can't be read now gives no alert.
     */
    async alertAllowed(
      this: NotificationsServiceThis,
      ctx: ApiContext,
      account: string,
      subject: { uri: string | null; did: string | null },
      network: 'activitypub' | 'atproto'
    ) {
      try {
        if (network === 'activitypub' && !subject.uri) return false;
        if (network === 'atproto' && !subject.did) return false;
        const accountDid = network === 'atproto' ? await this.didOf(ctx, account) : null;
        if (network === 'atproto' && !accountDid) return false;
        const follows =
          network === 'activitypub'
            ? await this.followsOnAp(ctx, account, subject.uri!)
            : !!(await this.followedDids(ctx, accountDid!))?.has(subject.did!);
        if (!follows) return false;
        const allow = await this.posterAllow(ctx, subject);
        let followedBack: boolean | null = null;
        if (allow === 'mutuals') {
          const local = await this.localAccountFor(ctx, subject.uri, subject.did);
          if (network === 'activitypub') {
            followedBack = await this.followsOnAp(ctx, local ?? subject.uri!, account);
          } else if (local) {
            const theirs = await this.followedDids(ctx, subject.did!);
            followedBack = theirs ? theirs.has(accountDid!) : null;
          }
        }
        return mayAlert({ allow, follows, followedBack });
      } catch (error) {
        this.logger.warn('[notifications] Alert permission not read', (error as Error | null | undefined)?.message);
        return false;
      }
    },

    /** Recipients of a new fediverse post who get alerts from its author and may (checked per recipient). */
    async alertsForActivity(this: NotificationsServiceThis, activity: unknown, recipients: string[]) {
      const out = new Map<string, AlertRow>();
      const alerts = this.alertsStore;
      const a = activity && typeof activity === 'object' ? (activity as Record<string, unknown>) : null;
      if (!alerts || !a || recipients.length === 0) return out;
      const types = Array.isArray(a.type) ? a.type : [a.type];
      if (!types.some(t => t === 'Create' || t === 'as:Create')) return out;
      const actor = alertUri(typeof a.actor === 'string' ? a.actor : (a.actor as Record<string, unknown> | null)?.id);
      if (!actor) return out;
      const rows = await alerts.subscribersOf([actor], []);
      if (rows.length === 0) return out;
      const wanted = new Set(recipients);
      const ctx = this.backgroundCtx();
      for (const row of rows) {
        if (!wanted.has(row.account)) continue;
        if (await this.alertAllowed(ctx, row.account, { uri: actor, did: row.subjectDid }, 'activitypub')) {
          out.set(row.account, row);
        }
      }
      return out;
    },

    /** Writes the account's choice as its Bluesky declaration record (rkey self), where it has a repository. */
    async publishDeclaration(this: NotificationsServiceThis, ctx: ApiContext, account: string, allow: AlertAllow) {
      const did = await this.didOf(ctx, account);
      if (!did) return;
      const write = (action: 'create' | 'update') =>
        ctx.call('atproto-repo.applyWrites', {
          did,
          writes: [
            {
              action,
              collection: DECLARATION_COLLECTION,
              rkey: 'self',
              value: { $type: DECLARATION_COLLECTION, allowSubscriptions: allow }
            }
          ]
        });
      try {
        await write('update').catch(async (error: { type?: string; data?: { type?: string } } | null) => {
          // No record yet: the first choice makes it.
          if (
            /RecordNotFound/.test(JSON.stringify(error ?? {})) ||
            /not found/i.test(String((error as Error)?.message))
          ) {
            return write('create');
          }
          throw error;
        });
      } catch (error) {
        this.logger.warn('[notifications] Bluesky alert choice not published', {
          account,
          error: (error as Error | null | undefined)?.message
        });
      }
    },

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
      // Left out for everyone: accounts on servers blocked since they wrote.
      const servers = await serverBlocks().suspendedServers();
      const blockedServers = servers ? { servers, hosts: (await this.store?.blockedHosts(account, servers)) ?? [] } : {};
      let answer: ExclusionsAnswer;
      try {
        answer = await ctx.call<ExclusionsAnswer>('user-settings-api.notificationExclusions', { webId: account });
      } catch (error) {
        this.logger.warn('[notifications] Mutes and blocks unavailable, nothing left out', (error as Error).message);
        if (report) report.complete = false;
        return { actorUris: [], dids: [], ...blockedServers };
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
      const value = { actorUris: [...actorUris], dids: [...dids], ...blockedServers };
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
    /** The account the sidecar asks for: one of this provider's. */
    internalAccount(this: NotificationsServiceThis, ctx: ApiContext) {
      if (ctx.meta.internalNotificationsCaller !== true) {
        throw new MoleculerError('Not available here', 404, 'NOT_FOUND');
      }
      const account = typeof ctx.params.canonicalAccountId === 'string' ? ctx.params.canonicalAccountId.trim() : '';
      const base = this.settings.baseUrl;
      if (!base || !account.startsWith(`${base}/`) || account.length > 2048) {
        throw new MoleculerError('canonicalAccountId must be an account of this provider', 400, 'INVALID_INPUT');
      }
      return account;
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
