import { createRequire } from 'node:module';
import crypto from 'node:crypto';
import Redis from 'ioredis';
import { MIME_TYPES } from '@semapps/mime-types';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import { isProviderOwnedUri, partitionProviderUris } from '../utils/activitypub-provider-uri.mts';
import {
  buildDeliveryPlanV1,
  mapWithConcurrency,
  resolveLocalFollowersUri,
  resolveLocalOutboxUri
} from '../utils/activitypub-delivery-planner.mts';

/** The configuration the service reads. */
interface ReconcilerConfig {
  ACTIVITYPUB_REMOTE_DELIVERY_MODE?: unknown;
  BASE_URL: string;
  QUEUE_SERVICE_URL: string;
  ACTIVITYPUB_DELIVERY_RECONCILIATION_INTERVAL_MS: unknown;
  ACTIVITYPUB_DELIVERY_RECONCILIATION_INITIAL_DELAY_MS: unknown;
  ACTIVITYPUB_DELIVERY_RECONCILIATION_LOOKBACK_MS: unknown;
  ACTIVITYPUB_DELIVERY_RECONCILIATION_ACCOUNT_BATCH_SIZE: unknown;
  ACTIVITYPUB_DELIVERY_RECONCILIATION_MAX_ACTIVITIES_PER_ACCOUNT: unknown;
  ACTIVITYPUB_DELIVERY_RECONCILIATION_CONCURRENCY: unknown;
  AUTH_ACCOUNTS_DATASET: string;
}
/** A reference to an ActivityStreams object: its URI, or the object with its id. */
interface EntityRef {
  id?: string;
  '@id'?: string;
}
/** An ActivityPub activity, as the service reads it. */
interface Activity {
  actor?: string | EntityRef;
  type?: unknown;
  '@type'?: unknown;
  published?: unknown;
  object?: unknown;
  to?: unknown;
  cc?: unknown;
  audience?: unknown;
  [key: string]: unknown;
}
/** A row of a SPARQL SELECT answer read as JSON. */
type SparqlRow = Record<string, { value?: unknown } | undefined> | null | undefined;
/** A local account, as the account queries return it. */
interface LocalAccount {
  '@id': string;
  webId: string;
  username: string;
}
/** A blind recipient snapshot. */
interface BlindSnapshot {
  bto?: string[];
  bcc?: string[];
}
/** An outbox page cursor. */
interface ActivityCursor {
  published: string;
  activityUri: string;
}
/** The sender's followers, resolved once per account scan. */
interface SenderFollowersSnapshot {
  actorUri: string;
  items: readonly string[] | null;
  followersUri?: string;
}
/** What reconcileAccount answers. */
interface AccountResult {
  activitiesScanned: number;
  handoffsRequeued: number;
  failures: number;
}
/** The parts of a Moleculer Context the actions and methods use. */
interface ReconcilerContext<P = unknown> {
  params: P;
  call: <T = unknown>(action: string, params?: object, opts?: object) => Promise<T>;
}
type ReconciliationRunResult =
  | (AccountResult & { accountsScanned: number; nextAccountOffset: number; nextAccountCursor: string | null })
  | { skipped: true; reason: string };

/** The reconciliation counters getStats answers. */
interface ReconciliationStats {
  runs: number;
  accountsScanned: number;
  activitiesScanned: number;
  handoffsRequeued: number;
  failures: number;
  accountOffset: number;
  accountCursor: string | null;
  distributedLockSkips: number;
  leaseRenewals: number;
  leaseLosses: number;
  interruptedRuns: number;
  lastRunStartedAt: string | null;
  lastRunCompletedAt: string | null;
  lastError: string | null;
}
/** A logger method, as the service calls it. */
type LogMethod = (message: string, detail?: Record<string, unknown>) => void;
/** The parts of the service the lifecycle handlers, actions and methods use. */
interface ActivityPubDeliveryReconcilerServiceThis {
  settings: {
    enabled: boolean;
    baseUri: string;
    queueServiceUrl: string;
    intervalMs: unknown;
    initialDelayMs: unknown;
    lookbackMs: unknown;
    accountBatchSize: unknown;
    maxActivitiesPerAccount: unknown;
    concurrency: unknown;
    accountsDataset: string;
    accountCursorKey: string;
    reconciliationLockKey: string;
    blindSnapshotPrefix: string;
    blindSnapshotTtlSeconds: number;
  };
  logger: { error: LogMethod; info: LogMethod; warn: LogMethod; debug?: LogMethod };
  broker: { call: (action: string, params: object, opts: object) => Promise<unknown> };
  reconciliationTimer: ReturnType<typeof setInterval> | null;
  reconciliationStartTimer: ReturnType<typeof setTimeout> | null;
  reconciliationRedis: Redis | null;
  reconciliationRunning: boolean;
  reconciliationStopping: boolean;
  reconciliationTask: Promise<ReconciliationRunResult> | null;
  reconciliationStopTask: Promise<void> | null;
  reconciliationStats: ReconciliationStats;
  loadBlindRecipientSnapshot: (activity: Activity) => Promise<BlindSnapshot | null>;
  acquireDistributedLease: () => Promise<string | null>;
  renewDistributedLease: (token: string) => Promise<boolean>;
  runReconciliation: (ctx: ReconcilerContext) => Promise<ReconciliationRunResult>;
  releaseDistributedLease: (token: string | null) => Promise<boolean>;
  getAccountCursor: () => Promise<string | null>;
  setAccountCursor: (cursor: string | null, token: string) => Promise<boolean>;
  listAccountPage: (
    ctx: ReconcilerContext,
    options: { cursor: string | null; limit: unknown }
  ) => Promise<{ accounts: LocalAccount[]; nextCursor: string | null }>;
  findLocalAccountsByWebIds: (
    ctx: ReconcilerContext,
    webIds: unknown[] | null | undefined
  ) => Promise<Map<string, LocalAccount>>;
  resolveLocalOutboxUri: (ctx: ReconcilerContext, actorUri: unknown, dataset: unknown) => Promise<string>;
  listOutboxActivityPage: (
    ctx: ReconcilerContext,
    options: {
      outboxUri: string;
      dataset: string;
      cursor: ActivityCursor | null;
      limit: unknown;
      cutoffPublished: string;
    }
  ) => Promise<{ rows: SparqlRow[]; nextCursor: ActivityCursor | null }>;
  listSenderFollowerUris: (
    ctx: ReconcilerContext,
    actorUri: string,
    dataset: string,
    collectionUri?: string | null
  ) => Promise<string[]>;
  resolveReconciliationRecipients: (
    ctx: ReconcilerContext,
    activity: Activity,
    dataset: string,
    senderFollowersSnapshot?: SenderFollowersSnapshot | null
  ) => Promise<unknown[]>;
  expandConcreteRecipients: (
    ctx: ReconcilerContext,
    activity: Activity,
    recipients: unknown[] | null | undefined,
    dataset: string,
    senderFollowersSnapshot?: SenderFollowersSnapshot | null
  ) => Promise<string[]>;
  reconcileActivity: (
    ctx: ReconcilerContext,
    activity: Activity,
    dataset: string,
    senderFollowersSnapshot?: SenderFollowersSnapshot | null,
    remoteDeliveryTargetSnapshot?: Map<unknown, unknown> | null,
    localDeliveryTargetSnapshot?: Map<unknown, unknown> | null
  ) => Promise<unknown>;
  reconcileAccount: (ctx: ReconcilerContext, account: LocalAccount, canContinue?: () => boolean) => Promise<AccountResult>;
}

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as ReconcilerConfig;

const ACCOUNT_CURSOR_KEY = 'apdm:delivery-reconciliation:account-keyset:v2';
const RECONCILIATION_LOCK_KEY = 'apdm:delivery-reconciliation:lock:v1';
const BLIND_SNAPSHOT_PREFIX = 'apdm:delivery-reconciliation:blind:v1:';
const BLIND_SNAPSHOT_TTL_SECONDS = 259200;
const LOCAL_ACCOUNT_BATCH_MAX_COUNT = 250;
const LOCAL_ACCOUNT_BATCH_MAX_IRI_BYTES = 65536;
const LOCAL_ACCOUNT_MAX_WEBID_LENGTH = 4096;
const PUBLIC_RECIPIENT_URIS = new Set(['https://www.w3.org/ns/activitystreams#Public', 'as:Public', 'Public']);

function isExternalMode() {
  return (
    String(CONFIG.ACTIVITYPUB_REMOTE_DELIVERY_MODE || 'native')
      .trim()
      .toLowerCase() === 'external'
  );
}

function actorUriOf(activity: Activity): string | null {
  return typeof activity?.actor === 'string' ? activity.actor : activity?.actor?.id || activity?.actor?.['@id'] || null;
}

function entityId(value: unknown): string | null {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object' && !Array.isArray(value))
    return (value as EntityRef).id || (value as EntityRef)['@id'] || null;
  return null;
}

function normalizedStrings(value: unknown): string[] {
  const values = Array.isArray(value) ? value : [value];
  return values
    .map(entityId)
    .filter((item): item is string => typeof item === 'string' && item.length > 0)
    .sort();
}

function recipientValues(value: unknown): unknown[] {
  if (value === null || value === undefined) return [];
  return Array.isArray(value) ? value : [value];
}

function activityTypeValues(activity: Activity) {
  const raw = activity?.type ?? activity?.['@type'];
  return normalizedStrings(raw);
}

function blindSnapshotIdentity(activity: Activity) {
  if (!activity || typeof activity !== 'object' || Array.isArray(activity)) {
    throw new TypeError('Blind recipient snapshot requires an Activity object');
  }
  const actor = actorUriOf(activity);
  const published = typeof activity.published === 'string' ? activity.published : null;
  const object = entityId(activity.object);
  const types = activityTypeValues(activity);
  if (!actor || !published || types.length === 0) {
    throw new Error('Blind recipient snapshot requires actor, published, and type');
  }
  const material = JSON.stringify({
    actor,
    published,
    object,
    types,
    to: normalizedStrings(activity.to),
    cc: normalizedStrings(activity.cc),
    audience: normalizedStrings(activity.audience)
  });
  return crypto.createHash('sha256').update(material).digest('hex');
}

function sanitizeBlindSnapshot({ bto, bcc }: { bto?: unknown; bcc?: unknown }) {
  const snapshot: BlindSnapshot = {};
  const normalizedBto = normalizedStrings(bto);
  const normalizedBcc = normalizedStrings(bcc);
  if (normalizedBto.length > 0) snapshot.bto = normalizedBto;
  if (normalizedBcc.length > 0) snapshot.bcc = normalizedBcc;
  return snapshot;
}

function collectionItemUris(collection: { items?: unknown; orderedItems?: unknown } | null | undefined): string[] {
  const items = collection?.items || collection?.orderedItems || [];
  return (Array.isArray(items) ? items : [items])
    .map(item =>
      typeof item === 'string' ? item : (item as EntityRef | null)?.id || (item as EntityRef | null)?.['@id']
    )
    .filter((uri: unknown): uri is string => typeof uri === 'string' && uri.length > 0);
}

function normalizeTrailingSlash(value: unknown) {
  return typeof value === 'string' ? value.replace(/\/+$/u, '') : '';
}

function isSenderFollowersCollection(recipientUri: unknown, actorUri: unknown) {
  const normalizedRecipient = normalizeTrailingSlash(recipientUri);
  const normalizedActor = normalizeTrailingSlash(actorUri);
  return (
    normalizedRecipient.length > 0 &&
    normalizedActor.length > 0 &&
    normalizedRecipient === `${normalizedActor}/followers`
  );
}

/** Keep the existing lease TTL policy, using a finite integral millisecond value. */
const reconciliationLeaseTtl = (intervalMs: unknown): number => {
  const interval = Number(intervalMs);
  return Math.min(
    Number.MAX_SAFE_INTEGER,
    Math.max(120000, Number.isFinite(interval) && interval > 0 ? Math.ceil(interval * 2) : 120000)
  );
};

/**
 * One non-overlapping heartbeat per successful run, not a second queue or
 * delivery authority. A failed/late renewal closes local admission. Cursor
 * persistence separately checks the actual Valkey token atomically.
 */
function createLeaseGuard(service: ActivityPubDeliveryReconcilerServiceThis, token: string, acquiredStartedAt: number) {
  const ttl = reconciliationLeaseTtl(service.settings.intervalMs);
  const renewAfter = Math.min(Math.floor(ttl / 3), 2147483647);
  let deadline = acquiredStartedAt + ttl;
  let lost = false;
  let closed = false;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let pending: Promise<void> | null = null;

  const lose = (reason: string) => {
    if (lost) return;
    lost = true;
    service.reconciliationStats.leaseLosses += 1;
    service.logger.warn('ActivityPub reconciliation lease lost', { reason });
  };

  const ownsLease = () => {
    if (!lost && performance.now() >= deadline) lose('local lease deadline elapsed');
    return !lost;
  };

  const schedule = () => {
    if (closed || lost) return;
    timer = setTimeout(() => {
      timer = null;
      // Do not revive a locally expired guard after a long event-loop stall.
      const started = performance.now();
      if (!ownsLease()) return;
      pending = (async () => {
        try {
          const renewed = await service.renewDistributedLease(token);
          if (!renewed) {
            lose('renewal ownership mismatch');
            return;
          }
          // The remote TTL starts before the response arrives. Use the
          // earlier local request time as a conservative monotonic deadline.
          deadline = started + ttl;
          service.reconciliationStats.leaseRenewals += 1;
          ownsLease();
        } catch {
          // Redis unavailability is not permission to continue checkpointing.
          lose('renewal failed');
        } finally {
          pending = null;
          schedule();
        }
      })();
    }, renewAfter);
    timer.unref?.();
  };
  schedule();

  return {
    ownsLease,
    lose,
    canContinue: () => !service.reconciliationStopping && ownsLease(),
    async close() {
      closed = true;
      if (timer) clearTimeout(timer);
      timer = null;
      if (pending) await pending;
    }
  };
}

export const ActivityPubDeliveryReconcilerService = {
  name: 'activitypub-delivery-reconciler',

  dependencies: [
    'auth.account',
    'activitypub.actor',
    'activitypub.activity',
    'activitypub.collection',
    'activitypub.outbox',
    'triplestore'
  ],

  settings: {
    enabled: isExternalMode(),
    baseUri: CONFIG.BASE_URL,
    queueServiceUrl: CONFIG.QUEUE_SERVICE_URL,
    intervalMs: CONFIG.ACTIVITYPUB_DELIVERY_RECONCILIATION_INTERVAL_MS,
    initialDelayMs: CONFIG.ACTIVITYPUB_DELIVERY_RECONCILIATION_INITIAL_DELAY_MS,
    lookbackMs: CONFIG.ACTIVITYPUB_DELIVERY_RECONCILIATION_LOOKBACK_MS,
    accountBatchSize: CONFIG.ACTIVITYPUB_DELIVERY_RECONCILIATION_ACCOUNT_BATCH_SIZE,
    maxActivitiesPerAccount: CONFIG.ACTIVITYPUB_DELIVERY_RECONCILIATION_MAX_ACTIVITIES_PER_ACCOUNT,
    concurrency: CONFIG.ACTIVITYPUB_DELIVERY_RECONCILIATION_CONCURRENCY,
    accountsDataset: CONFIG.AUTH_ACCOUNTS_DATASET,
    accountCursorKey: ACCOUNT_CURSOR_KEY,
    reconciliationLockKey: RECONCILIATION_LOCK_KEY,
    blindSnapshotPrefix: BLIND_SNAPSHOT_PREFIX,
    blindSnapshotTtlSeconds: BLIND_SNAPSHOT_TTL_SECONDS
  },

  created(this: ActivityPubDeliveryReconcilerServiceThis) {
    this.reconciliationTimer = null;
    this.reconciliationStartTimer = null;
    this.reconciliationRedis = null;
    this.reconciliationRunning = false;
    this.reconciliationStopping = false;
    this.reconciliationTask = null;
    this.reconciliationStopTask = null;
    this.reconciliationStats = {
      runs: 0,
      accountsScanned: 0,
      activitiesScanned: 0,
      handoffsRequeued: 0,
      failures: 0,
      accountOffset: 0,
      accountCursor: null,
      distributedLockSkips: 0,
      leaseRenewals: 0,
      leaseLosses: 0,
      interruptedRuns: 0,
      lastRunStartedAt: null,
      lastRunCompletedAt: null,
      lastError: null
    };
  },

  async started(this: ActivityPubDeliveryReconcilerServiceThis) {
    if (!this.settings.enabled) return;
    this.reconciliationStopping = false;
    this.reconciliationStopTask = null;
    if (typeof this.settings.baseUri !== 'string' || this.settings.baseUri.length === 0) {
      throw new Error('ActivityPub delivery reconciliation requires a configured provider base URI');
    }
    if (typeof this.settings.queueServiceUrl !== 'string' || this.settings.queueServiceUrl.length === 0) {
      throw new Error('ActivityPub delivery reconciliation requires SEMAPPS_QUEUE_SERVICE_URL');
    }
    if (typeof this.settings.accountsDataset !== 'string' || this.settings.accountsDataset.length === 0) {
      throw new Error('ActivityPub delivery reconciliation requires SEMAPPS_AUTH_ACCOUNTS_DATASET');
    }

    this.reconciliationRedis = new Redis(this.settings.queueServiceUrl, {
      lazyConnect: true,
      maxRetriesPerRequest: 2,
      enableReadyCheck: true
    });
    this.reconciliationRedis.on('error', (error: Error) => {
      this.logger.error('ActivityPub reconciliation Redis error', { error: error.message });
    });
    await this.reconciliationRedis.connect();
    await this.reconciliationRedis.ping();

    const intervalMs = Math.max(10000, Number(this.settings.intervalMs) || 60000);
    const initialDelayMs = Math.max(1000, Number(this.settings.initialDelayMs) || 15000);
    const run = () => {
      this.broker
        .call('activitypub-delivery-reconciler.run', {}, { meta: { webId: 'system' } })
        .catch((error: Error) => {
          this.logger.error('ActivityPub delivery reconciliation run failed', { error: error.message });
        });
    };

    this.reconciliationStartTimer = setTimeout(run, initialDelayMs);
    this.reconciliationTimer = setInterval(run, intervalMs);
  },

  stopped(this: ActivityPubDeliveryReconcilerServiceThis) {
    // PM2's process-tree signal and launcher forwarding may both reach the
    // broker. All stop invocations must share one drain and connection close.
    if (this.reconciliationStopTask) return this.reconciliationStopTask;
    // Close new run/work admission before clearing timers. Keep the existing
    // Redis client and token until every admitted account worker has settled.
    this.reconciliationStopping = true;
    if (this.reconciliationStartTimer) clearTimeout(this.reconciliationStartTimer);
    if (this.reconciliationTimer) clearInterval(this.reconciliationTimer);
    this.reconciliationStartTimer = null;
    this.reconciliationTimer = null;
    const stopping = (async () => {
      if (this.reconciliationTask) await this.reconciliationTask.catch(() => undefined);
      const redis = this.reconciliationRedis;
      this.reconciliationRedis = null;
      if (redis) await redis.quit().catch(() => redis.disconnect());
    })();
    this.reconciliationStopTask = stopping;
    return stopping;
  },

  actions: {
    storeBlindRecipientSnapshot: {
      params: {
        activity: { type: 'object' },
        bto: { type: 'any', optional: true },
        bcc: { type: 'any', optional: true }
      },
      async handler(
        this: ActivityPubDeliveryReconcilerServiceThis,
        ctx: ReconcilerContext<{ activity: Activity; bto?: unknown; bcc?: unknown }>
      ) {
        if (!this.settings.enabled) throw new Error('Blind recipient snapshots require external delivery mode');
        if (!this.reconciliationRedis) throw new Error('ActivityPub reconciliation Redis is not initialized');
        const snapshot = sanitizeBlindSnapshot(ctx.params);
        if (Object.keys(snapshot).length === 0) return { stored: false };
        const identity = blindSnapshotIdentity(ctx.params.activity);
        const key = `${this.settings.blindSnapshotPrefix}${identity}`;
        await this.reconciliationRedis.set(
          key,
          JSON.stringify(snapshot),
          'EX',
          Math.max(60, Number(this.settings.blindSnapshotTtlSeconds) || BLIND_SNAPSHOT_TTL_SECONDS)
        );
        return { stored: true, identity };
      }
    },

    run: {
      async handler(this: ActivityPubDeliveryReconcilerServiceThis, ctx: ReconcilerContext) {
        if (!this.settings.enabled) return { skipped: true, reason: 'external delivery disabled' };
        if (this.reconciliationStopping) return { skipped: true, reason: 'reconciliation stopping' };
        if (this.reconciliationRunning) return { skipped: true, reason: 'reconciliation already running' };

        // Serialize even the asynchronous lease-acquisition phase locally.
        this.reconciliationRunning = true;
        const task = this.runReconciliation(ctx);
        this.reconciliationTask = task;
        try {
          return await task;
        } finally {
          this.reconciliationTask = null;
          this.reconciliationRunning = false;
        }
      }
    },

    getStats: {
      handler(this: ActivityPubDeliveryReconcilerServiceThis) {
        return { ...this.reconciliationStats, running: this.reconciliationRunning, stopping: this.reconciliationStopping };
      }
    }
  },

  methods: {
    blindSnapshotIdentity,

    async runReconciliation(
      this: ActivityPubDeliveryReconcilerServiceThis,
      ctx: ReconcilerContext
    ): Promise<ReconciliationRunResult> {
      let leaseToken: string | null = null;
      let guard: ReturnType<typeof createLeaseGuard> | null = null;
      const acquisitionStarted = performance.now();
      try {
        leaseToken = await this.acquireDistributedLease();
        if (!leaseToken) {
          this.reconciliationStats.distributedLockSkips += 1;
          return { skipped: true, reason: 'reconciliation active on another provider process' };
        }

        const activeGuard = createLeaseGuard(this, leaseToken, acquisitionStarted);
        guard = activeGuard;
        this.reconciliationStats.runs += 1;
        this.reconciliationStats.lastRunStartedAt = new Date().toISOString();
        this.reconciliationStats.lastError = null;

        const interrupt = (): ReconciliationRunResult => {
          if (!activeGuard.ownsLease()) throw new Error('ActivityPub reconciliation lease lost before cursor checkpoint');
          this.reconciliationStats.interruptedRuns += 1;
          return { skipped: true, reason: 'reconciliation stopping before cursor checkpoint' };
        };
        if (!activeGuard.canContinue()) return interrupt();

        const batchSize = Math.max(1, Math.min(5000, Math.floor(Number(this.settings.accountBatchSize) || 500)));
        let cursor = await this.getAccountCursor();
        if (!activeGuard.canContinue()) return interrupt();
        let page = await this.listAccountPage(ctx, { cursor, limit: batchSize });

        if (!activeGuard.canContinue()) return interrupt();
        if (page.accounts.length === 0 && cursor) {
          cursor = null;
          page = await this.listAccountPage(ctx, { cursor: null, limit: batchSize });
        }

        // Don't let a rejected mapper release the lease while other admitted
        // workers are still running. Stop admitting new work, settle every
        // worker, then propagate the unexpected failure.
        let workAborted = false;
        let workError: unknown;
        const canContinue = () => !workAborted && activeGuard.canContinue();
        const activeAccounts = page.accounts;
        const results = await mapWithConcurrency(
          activeAccounts,
          Math.max(1, Math.floor(Number(this.settings.concurrency) || 4)),
          async account => {
            if (!canContinue()) return null;
            try {
              return await this.reconcileAccount(ctx, account, canContinue);
            } catch (error) {
              if (!workAborted) workError = error;
              workAborted = true;
              return null;
            }
          }
        );
        if (workAborted) throw workError instanceof Error ? workError : new Error('Unexpected reconciliation worker failure');
        if (!activeGuard.canContinue()) return interrupt();

        const summary = results.reduce<AccountResult & { accountsScanned: number }>(
          (acc, result) =>
            result
              ? {
                  accountsScanned: acc.accountsScanned + 1,
                  activitiesScanned: acc.activitiesScanned + result.activitiesScanned,
                  handoffsRequeued: acc.handoffsRequeued + result.handoffsRequeued,
                  failures: acc.failures + result.failures
                }
              : acc,
          { accountsScanned: 0, activitiesScanned: 0, handoffsRequeued: 0, failures: 0 }
        );

        const nextCursor = activeAccounts.length < batchSize ? null : page.nextCursor;
        // No stale owner can advance or delete the successor's checkpoint,
        // even if its local heartbeat has not observed lease loss yet.
        if (!(await this.setAccountCursor(nextCursor, leaseToken))) {
          activeGuard.lose('cursor ownership mismatch');
          throw new Error('ActivityPub reconciliation lease lost before cursor checkpoint');
        }

        this.reconciliationStats.accountsScanned += summary.accountsScanned;
        this.reconciliationStats.activitiesScanned += summary.activitiesScanned;
        this.reconciliationStats.handoffsRequeued += summary.handoffsRequeued;
        this.reconciliationStats.failures += summary.failures;
        this.reconciliationStats.accountOffset = 0;
        this.reconciliationStats.accountCursor = nextCursor;
        this.reconciliationStats.lastRunCompletedAt = new Date().toISOString();

        this.logger.info('ActivityPub delivery reconciliation completed', {
          ...summary,
          nextAccountCursor: nextCursor
        });
        return { ...summary, nextAccountOffset: 0, nextAccountCursor: nextCursor };
      } catch (error) {
        this.reconciliationStats.failures += 1;
        this.reconciliationStats.lastError = (error as Error).message;
        throw error;
      } finally {
        if (guard) await guard.close();
        if (leaseToken) {
          await this.releaseDistributedLease(leaseToken).catch((error: Error) => {
            this.logger.error('Failed to release ActivityPub reconciliation lease', { error: error.message });
          });
        }
      }
    },


    async loadBlindRecipientSnapshot(this: ActivityPubDeliveryReconcilerServiceThis, activity: Activity) {
      if (!this.reconciliationRedis) return null;
      let identity;
      try {
        identity = blindSnapshotIdentity(activity);
      } catch {
        return null;
      }
      const raw = await this.reconciliationRedis.get(`${this.settings.blindSnapshotPrefix}${identity}`);
      if (!raw) return null;
      try {
        const parsed = JSON.parse(raw);
        return sanitizeBlindSnapshot(parsed);
      } catch {
        return null;
      }
    },

    async acquireDistributedLease(this: ActivityPubDeliveryReconcilerServiceThis) {
      if (!this.reconciliationRedis) throw new Error('ActivityPub reconciliation Redis is not initialized');
      const token = crypto.randomUUID();
      const ttlMs = reconciliationLeaseTtl(this.settings.intervalMs);
      const result = await this.reconciliationRedis.set(this.settings.reconciliationLockKey, token, 'PX', ttlMs, 'NX');
      return result === 'OK' ? token : null;
    },

    async renewDistributedLease(this: ActivityPubDeliveryReconcilerServiceThis, token: string) {
      if (!this.reconciliationRedis) throw new Error('ActivityPub reconciliation Redis is not initialized');
      const result = await this.reconciliationRedis.eval(
        "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) else return 0 end",
        1,
        this.settings.reconciliationLockKey,
        token,
        reconciliationLeaseTtl(this.settings.intervalMs)
      );
      return result === 1;
    },

    async releaseDistributedLease(this: ActivityPubDeliveryReconcilerServiceThis, token: string | null) {
      if (!this.reconciliationRedis || !token) return false;
      const result = await this.reconciliationRedis.eval(
        "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end",
        1,
        this.settings.reconciliationLockKey,
        token
      );
      return result === 1;
    },

    async getAccountCursor(this: ActivityPubDeliveryReconcilerServiceThis) {
      if (!this.reconciliationRedis) throw new Error('ActivityPub reconciliation Redis is not initialized');
      const raw = await this.reconciliationRedis.get(this.settings.accountCursorKey);
      return typeof raw === 'string' && raw.length > 0 ? raw : null;
    },

    async setAccountCursor(this: ActivityPubDeliveryReconcilerServiceThis, cursor: string | null, token: string) {
      if (!this.reconciliationRedis) throw new Error('ActivityPub reconciliation Redis is not initialized');
      const result = await this.reconciliationRedis.eval(
        "if redis.call('get', KEYS[1]) ~= ARGV[1] then return 0 end; if ARGV[2] == '1' then redis.call('del', KEYS[2]) else redis.call('set', KEYS[2], ARGV[3]) end; return 1",
        2,
        this.settings.reconciliationLockKey,
        this.settings.accountCursorKey,
        token,
        cursor ? '0' : '1',
        cursor || ''
      );
      return result === 1;
    },

    async listAccountPage(
      this: ActivityPubDeliveryReconcilerServiceThis,
      ctx: ReconcilerContext,
      { cursor, limit }: { cursor: string | null; limit: unknown }
    ) {
      const boundedLimit = Math.max(1, Math.min(5000, Math.floor(Number(limit) || 500)));
      const cursorFilter = cursor ? sanitizeSparqlQuery`FILTER(STR(?accountUri) > "${cursor}")` : '';
      const queryBody = `
        PREFIX semapps: <http://semapps.org/ns/core#>
        SELECT ?accountUri ?webId ?username
        WHERE {
          ?accountUri a semapps:AuthAccount ;
            semapps:webId ?webId ;
            semapps:username ?username .
          FILTER NOT EXISTS { ?accountUri semapps:deletedAt ?deletedAt . }
          ${cursorFilter}
        }
        ORDER BY STR(?accountUri)
      `;
      const rows = await ctx.call<unknown>('triplestore.query', {
        query: `${queryBody}\nLIMIT ${boundedLimit}`,
        accept: MIME_TYPES.JSON,
        dataset: this.settings.accountsDataset,
        webId: 'system'
      });
      const rawRows: SparqlRow[] = Array.isArray(rows) ? rows : [];
      const accounts = rawRows
        .map(row => ({
          '@id': row?.accountUri?.value,
          webId: row?.webId?.value,
          username: row?.username?.value
        }))
        .filter(
          (account): account is LocalAccount =>
            typeof account['@id'] === 'string' &&
            typeof account.webId === 'string' &&
            typeof account.username === 'string'
        );
      const lastAccountUri = rawRows[rawRows.length - 1]?.accountUri?.value;
      return {
        accounts,
        nextCursor: typeof lastAccountUri === 'string' && lastAccountUri.length > 0 ? lastAccountUri : cursor || null
      };
    },

    async findLocalAccountsByWebIds(
      this: ActivityPubDeliveryReconcilerServiceThis,
      ctx: ReconcilerContext,
      webIds: unknown[] | null | undefined
    ) {
      const requestedWebIds = new Set(
        (webIds || []).filter((value): value is string => typeof value === 'string' && value.length > 0)
      );
      if (requestedWebIds.size === 0) return new Map();

      const renderedIris = [...requestedWebIds].map(webId => {
        if (webId.length > LOCAL_ACCOUNT_MAX_WEBID_LENGTH) {
          throw new Error(`Local ActivityPub recipient WebID exceeds ${LOCAL_ACCOUNT_MAX_WEBID_LENGTH} characters`);
        }
        return { webId, iri: sanitizeSparqlQuery`<${webId}>` };
      });
      const batches: { webId: string; iri: string }[][] = [];
      let batch: { webId: string; iri: string }[] = [];
      let batchBytes = 0;
      for (const entry of renderedIris) {
        const iriBytes = Buffer.byteLength(entry.iri, 'utf8');
        if (iriBytes > LOCAL_ACCOUNT_BATCH_MAX_IRI_BYTES) {
          throw new Error('Local ActivityPub recipient WebID exceeds bounded SPARQL payload size');
        }
        const separatorBytes = batch.length > 0 ? 1 : 0;
        if (
          batch.length > 0 &&
          (batch.length >= LOCAL_ACCOUNT_BATCH_MAX_COUNT ||
            batchBytes + separatorBytes + iriBytes > LOCAL_ACCOUNT_BATCH_MAX_IRI_BYTES)
        ) {
          batches.push(batch);
          batch = [];
          batchBytes = 0;
        }
        batchBytes += (batch.length > 0 ? 1 : 0) + iriBytes;
        batch.push(entry);
      }
      if (batch.length > 0) batches.push(batch);

      const accountsByWebId = new Map<string, LocalAccount>();
      for (const entries of batches) {
        const values = entries.map(entry => entry.iri).join(' ');
        const query = `
          PREFIX semapps: <http://semapps.org/ns/core#>
          SELECT ?accountUri ?webId ?username
          WHERE {
            VALUES ?webId { ${values} }
            ?accountUri a semapps:AuthAccount ;
              semapps:webId ?webId ;
              semapps:username ?username .
            FILTER NOT EXISTS { ?accountUri semapps:deletedAt ?deletedAt . }
          }
        `;
        const rows = await ctx.call<unknown>('triplestore.query', {
          query,
          accept: MIME_TYPES.JSON,
          dataset: this.settings.accountsDataset,
          webId: 'system'
        });
        for (const row of (Array.isArray(rows) ? rows : []) as SparqlRow[]) {
          const account = {
            '@id': row?.accountUri?.value,
            webId: row?.webId?.value,
            username: row?.username?.value
          };
          if (
            typeof account['@id'] !== 'string' ||
            typeof account.webId !== 'string' ||
            typeof account.username !== 'string' ||
            !requestedWebIds.has(account.webId)
          ) {
            continue;
          }
          const existing = accountsByWebId.get(account.webId);
          if (existing && (existing['@id'] !== account['@id'] || existing.username !== account.username)) {
            throw new Error(`Ambiguous local ActivityPub account records for ${account.webId}`);
          }
          accountsByWebId.set(account.webId, account as LocalAccount);
        }
      }
      return accountsByWebId;
    },

    async resolveLocalOutboxUri(ctx: ReconcilerContext, actorUri: unknown, dataset: unknown) {
      return resolveLocalOutboxUri(ctx, actorUri, dataset);
    },

    async listOutboxActivityPage(
      this: ActivityPubDeliveryReconcilerServiceThis,
      ctx: ReconcilerContext,
      {
        outboxUri,
        dataset,
        cursor,
        limit,
        cutoffPublished
      }: { outboxUri: string; dataset: string; cursor: ActivityCursor | null; limit: unknown; cutoffPublished: string }
    ) {
      const boundedLimit = Math.max(1, Math.min(1000, Math.floor(Number(limit) || 50)));
      if (typeof cutoffPublished !== 'string' || cutoffPublished.length === 0) {
        throw new Error('Outbox reconciliation requires a cutoff published timestamp');
      }
      const cutoffFilter = sanitizeSparqlQuery`FILTER(STR(?published) >= "${cutoffPublished}")`;
      let cursorFilter = '';
      if (cursor) {
        const published = cursor.published;
        const activityUri = cursor.activityUri;
        if (typeof published !== 'string' || published.length === 0)
          throw new Error('Invalid outbox activity cursor published value');
        if (typeof activityUri !== 'string' || activityUri.length === 0)
          throw new Error('Invalid outbox activity cursor URI');
        cursorFilter = sanitizeSparqlQuery`
          FILTER(
            STR(?published) < "${published}" ||
            (STR(?published) = "${published}" && STR(?activityUri) > "${activityUri}")
          )
        `;
      }
      const queryBody = sanitizeSparqlQuery`
        PREFIX as: <https://www.w3.org/ns/activitystreams#>
        SELECT ?activityUri ?published
        WHERE {
          <${outboxUri}> as:items ?activityUri .
          ?activityUri as:published ?published .
          ${cutoffFilter}
          ${cursorFilter}
        }
        ORDER BY DESC(STR(?published)) ASC(STR(?activityUri))
      `;
      const rows = await ctx.call<unknown>('triplestore.query', {
        query: `${queryBody}\nLIMIT ${boundedLimit}`,
        accept: MIME_TYPES.JSON,
        dataset,
        webId: 'system'
      });
      const page: SparqlRow[] = Array.isArray(rows) ? rows : [];
      const lastRow = page[page.length - 1];
      const lastPublished = lastRow?.published?.value;
      const lastActivityUri = lastRow?.activityUri?.value;
      return {
        rows: page,
        nextCursor:
          typeof lastPublished === 'string' &&
          lastPublished.length > 0 &&
          typeof lastActivityUri === 'string' &&
          lastActivityUri.length > 0
            ? { published: lastPublished, activityUri: lastActivityUri }
            : cursor || null
      };
    },

    async listSenderFollowerUris(
      this: ActivityPubDeliveryReconcilerServiceThis,
      ctx: ReconcilerContext,
      actorUri: string,
      dataset: string,
      collectionUri: string | null = null
    ) {
      const normalizedActorUri = normalizeTrailingSlash(actorUri);
      if (!normalizedActorUri) throw new Error('Sender follower reconciliation requires an actor URI');
      if (typeof dataset !== 'string' || dataset.length === 0) {
        throw new Error(`Sender follower reconciliation requires a dataset for ${actorUri}`);
      }
      const resolvedCollectionUri = collectionUri || `${normalizedActorUri}/followers`;
      const query = sanitizeSparqlQuery`
        PREFIX as: <https://www.w3.org/ns/activitystreams#>
        SELECT DISTINCT ?itemUri
        WHERE {
          <${resolvedCollectionUri}> a as:Collection .
          OPTIONAL { <${resolvedCollectionUri}> as:items ?itemUri . }
        }
      `;
      const rows = await ctx.call<unknown>('triplestore.query', {
        query,
        accept: MIME_TYPES.SPARQL_JSON,
        dataset,
        webId: actorUri
      });
      if (!Array.isArray(rows) || rows.length === 0) {
        throw new Error(`Unable to resolve sender followers collection ${resolvedCollectionUri}`);
      }

      const itemUris: string[] = [];
      for (const row of rows as SparqlRow[]) {
        if (!row || typeof row !== 'object') {
          throw new Error(`Malformed sender followers query result for ${resolvedCollectionUri}`);
        }
        if (row.itemUri === undefined) continue;
        const value = row.itemUri?.value;
        if (typeof value !== 'string' || value.length === 0) {
          throw new Error(`Malformed sender follower URI for ${resolvedCollectionUri}`);
        }
        itemUris.push(value);
      }
      return [...new Set(itemUris)];
    },

    async resolveReconciliationRecipients(
      this: ActivityPubDeliveryReconcilerServiceThis,
      ctx: ReconcilerContext,
      activity: Activity,
      dataset: string,
      senderFollowersSnapshot: SenderFollowersSnapshot | null = null
    ) {
      const actorUri = actorUriOf(activity);
      const snapshotActorUri = senderFollowersSnapshot?.actorUri;
      const canUseSelectiveSenderSnapshot =
        senderFollowersSnapshot &&
        typeof senderFollowersSnapshot === 'object' &&
        normalizeTrailingSlash(actorUri) === normalizeTrailingSlash(snapshotActorUri);

      if (!actorUri || !canUseSelectiveSenderSnapshot) {
        return ctx.call('activitypub.activity.getRecipients', { activity });
      }

      let followersUri = senderFollowersSnapshot!.followersUri;
      if (typeof followersUri !== 'string' || followersUri.length === 0) {
        try {
          followersUri = await resolveLocalFollowersUri(ctx, actorUri, dataset);
          senderFollowersSnapshot!.followersUri = followersUri;
        } catch (error) {
          this.logger.debug?.('ActivityPub reconciliation falling back to SemApps recipient resolution', {
            actorUri,
            error: (error as Error).message
          });
          return ctx.call('activitypub.activity.getRecipients', { activity });
        }
      }

      const output: unknown[] = [];
      for (const predicate of ['to', 'bto', 'cc', 'bcc']) {
        for (const recipient of recipientValues(activity[predicate])) {
          if (PUBLIC_RECIPIENT_URIS.has(recipient as string)) continue;
          if (recipient === followersUri) {
            if (!isProviderOwnedUri(followersUri, this.settings.baseUri)) continue;
            try {
              let expanded = senderFollowersSnapshot!.items;
              if (!Array.isArray(expanded)) {
                expanded = await this.listSenderFollowerUris(ctx, actorUri, dataset, followersUri);
                senderFollowersSnapshot!.items = Object.freeze([...expanded]);
              }
              output.push(...expanded);
            } catch (error) {
              this.logger.debug?.('ActivityPub reconciliation falling back after selective follower expansion failed', {
                actorUri,
                followersUri,
                error: (error as Error).message
              });
              return ctx.call('activitypub.activity.getRecipients', { activity });
            }
            continue;
          }
          output.push(recipient);
        }
      }
      return [...new Set(output)];
    },

    async expandConcreteRecipients(
      this: ActivityPubDeliveryReconcilerServiceThis,
      ctx: ReconcilerContext,
      activity: Activity,
      recipients: unknown[] | null | undefined,
      dataset: string,
      senderFollowersSnapshot: SenderFollowersSnapshot | null = null
    ) {
      const actorUri = actorUriOf(activity);
      const output: string[] = [];
      for (const recipientUri of recipients || []) {
        if (typeof recipientUri !== 'string' || recipientUri.length === 0) continue;
        if (!/\/followers\/?$/u.test(recipientUri)) {
          output.push(recipientUri);
          continue;
        }

        if (!isProviderOwnedUri(recipientUri, this.settings.baseUri)) {
          throw new Error(`Cannot safely reconcile unresolved remote followers collection ${recipientUri}`);
        }

        const snapshotActorUri = senderFollowersSnapshot?.actorUri;
        const canReuseSnapshot =
          senderFollowersSnapshot &&
          typeof senderFollowersSnapshot === 'object' &&
          normalizeTrailingSlash(actorUri) === normalizeTrailingSlash(snapshotActorUri) &&
          isSenderFollowersCollection(recipientUri, snapshotActorUri);
        let expanded: readonly string[];
        if (canReuseSnapshot && Array.isArray(senderFollowersSnapshot!.items)) {
          expanded = senderFollowersSnapshot!.items;
        } else if (canReuseSnapshot) {
          expanded = await this.listSenderFollowerUris(ctx, snapshotActorUri as string, dataset);
          senderFollowersSnapshot!.items = Object.freeze([...expanded]);
          if (expanded.length === 0) {
            this.logger.debug?.('ActivityPub reconciliation expanded an empty followers collection', { recipientUri });
          }
        } else {
          const collection = await ctx.call<{ items?: unknown; orderedItems?: unknown } | null | undefined>(
            'activitypub.collection.get',
            { resourceUri: recipientUri, webId: actorUri || 'system' },
            { meta: { dataset } }
          );
          expanded = collectionItemUris(collection);
          if (expanded.length === 0) {
            this.logger.debug?.('ActivityPub reconciliation expanded an empty followers collection', { recipientUri });
          }
        }
        output.push(...expanded);
      }
      return [...new Set(output)];
    },

    async reconcileActivity(
      this: ActivityPubDeliveryReconcilerServiceThis,
      ctx: ReconcilerContext,
      activity: Activity,
      dataset: string,
      senderFollowersSnapshot: SenderFollowersSnapshot | null = null,
      remoteDeliveryTargetSnapshot: Map<unknown, unknown> | null = null,
      localDeliveryTargetSnapshot: Map<unknown, unknown> | null = null
    ) {
      const blindSnapshot =
        typeof this.loadBlindRecipientSnapshot === 'function' ? await this.loadBlindRecipientSnapshot(activity) : null;
      const routingActivity = blindSnapshot ? { ...activity, ...blindSnapshot } : activity;
      const recipients =
        typeof this.resolveReconciliationRecipients === 'function'
          ? await this.resolveReconciliationRecipients(ctx, routingActivity, dataset, senderFollowersSnapshot)
          : await ctx.call<unknown[]>('activitypub.activity.getRecipients', { activity: routingActivity });
      const concreteRecipients = await this.expandConcreteRecipients(
        ctx,
        routingActivity,
        recipients,
        dataset,
        senderFollowersSnapshot
      );
      const { localUris: localCandidateUris, remoteUris: remoteRecipientUris } = partitionProviderUris(
        concreteRecipients,
        this.settings.baseUri
      );
      const localRecipientAccounts = await this.findLocalAccountsByWebIds(ctx, localCandidateUris);
      const localRecipientUris = localCandidateUris.filter(recipientUri => localRecipientAccounts.has(recipientUri));

      if (remoteRecipientUris.length === 0) return null;

      return buildDeliveryPlanV1(ctx, {
        activity,
        localRecipientUris,
        remoteRecipientUris,
        localRecipientAccounts,
        localDeliveryTargets: localDeliveryTargetSnapshot,
        remoteDeliveryTargets: remoteDeliveryTargetSnapshot,
        podProvider: true
      });
    },

    async reconcileAccount(
      this: ActivityPubDeliveryReconcilerServiceThis,
      ctx: ReconcilerContext,
      account: LocalAccount,
      canContinue: () => boolean = () => true
    ) {
      const dataset = account.username;
      let activitiesScanned = 0;
      let handoffsRequeued = 0;
      let failures = 0;

      try {
        if (!canContinue()) return { activitiesScanned, handoffsRequeued, failures };
        const outboxUri = await this.resolveLocalOutboxUri(ctx, account.webId, dataset);

        const cutoffMs = Date.now() - Math.max(60000, Number(this.settings.lookbackMs) || 900000);
        const cutoffPublished = new Date(cutoffMs).toISOString();
        const pageSize = Math.max(1, Math.min(1000, Math.floor(Number(this.settings.maxActivitiesPerAccount) || 50)));
        const senderFollowersSnapshot: SenderFollowersSnapshot = { actorUri: account.webId, items: null };
        const remoteDeliveryTargetSnapshot = new Map<unknown, unknown>();
        const localDeliveryTargetSnapshot = new Map<unknown, unknown>();
        let activityCursor: ActivityCursor | null = null;
        let reachedCutoff = false;

        while (!reachedCutoff && canContinue()) {
          const { rows: page, nextCursor } = await this.listOutboxActivityPage(ctx, {
            outboxUri,
            dataset,
            cursor: activityCursor,
            limit: pageSize,
            cutoffPublished
          });
          if (page.length === 0) break;

          for (const row of page) {
            if (!canContinue()) break;
            const activityUri = row?.activityUri?.value;
            if (typeof activityUri !== 'string' || activityUri.length === 0) continue;
            activitiesScanned += 1;

            try {
              const activity = await ctx.call<Activity>(
                'activitypub.activity.get',
                { resourceUri: activityUri, webId: 'system' },
                { meta: { dataset } }
              );
              if (!canContinue()) break;
              const publishedMs = Date.parse((activity?.published || row?.published?.value || '') as string);
              if (!Number.isFinite(publishedMs) || publishedMs < cutoffMs) {
                reachedCutoff = true;
                break;
              }

              const deliveryPlan = await this.reconcileActivity(
                ctx,
                activity,
                dataset,
                senderFollowersSnapshot,
                remoteDeliveryTargetSnapshot,
                localDeliveryTargetSnapshot
              );
              if (!canContinue()) break;
              if (!deliveryPlan) continue;

              await ctx.call('activitypub.outbox.enqueueDeliveryHandoff', { deliveryPlan });
              handoffsRequeued += 1;
            } catch (error) {
              failures += 1;
              this.logger.warn('Failed to reconcile persisted ActivityPub delivery', {
                activityUri,
                actorUri: account.webId,
                error: (error as Error).message
              });
            }
          }

          if (!canContinue() || reachedCutoff || page.length < pageSize) break;
          if (
            !nextCursor ||
            (activityCursor &&
              nextCursor.published === activityCursor.published &&
              nextCursor.activityUri === activityCursor.activityUri)
          ) {
            failures += 1;
            this.logger.warn('ActivityPub delivery reconciliation outbox cursor failed to advance', {
              actorUri: account.webId,
              dataset
            });
            break;
          }
          activityCursor = nextCursor;
        }
      } catch (error) {
        failures += 1;
        this.logger.warn('Failed to scan ActivityPub outbox during delivery reconciliation', {
          actorUri: account.webId,
          dataset,
          error: (error as Error).message
        });
      }

      return { activitiesScanned, handoffsRequeued, failures };
    }
  }
};

// Moleculer's service loader reads the default export.
export default ActivityPubDeliveryReconcilerService;
