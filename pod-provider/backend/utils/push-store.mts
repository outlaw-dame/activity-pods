/**
 * Push subscriptions and the Pod's VAPID keys, beside the notification list in Postgres.
 *
 * One row per browser or device (its push endpoint is unique: the account last subscribed on it owns it).
 * `alerts` says which notification kinds reach that device, as Mastodon's push API does.
 */
import { NOTIFICATION_KINDS } from './notifications-classifier.mts';
import type { NotificationKind } from './notifications-classifier.mts';
import type { PoolLike } from './notifications-store.mts';
import type { VapidKeys } from './web-push.mts';

/** The most devices one account keeps; a new one past this replaces the one least recently used. */
export const MAX_SUBSCRIPTIONS = 20;
/** Failed deliveries in a row after which a device is dropped (a 404 or 410 drops it at once). */
export const MAX_FAILURES = 10;
export const PUSH_POLICIES = ['all', 'none'] as const;
export type PushPolicy = (typeof PUSH_POLICIES)[number];
export type PushAlerts = Partial<Record<NotificationKind, boolean>>;

export interface PushSubscriptionRow {
  id: string;
  account: string;
  endpoint: string;
  p256dh: string;
  auth: string;
  client: string;
  alerts: PushAlerts;
  policy: PushPolicy;
  failures: number;
}

const SCHEMA_LOCK = 734_221_903;

export const PUSH_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS pod_push_subscriptions (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  account TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  p256dh TEXT NOT NULL,
  auth TEXT NOT NULL,
  client TEXT NOT NULL DEFAULT '',
  alerts JSONB NOT NULL DEFAULT '{}'::jsonb,
  policy TEXT NOT NULL DEFAULT 'all',
  failures INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_sent_at TIMESTAMPTZ,
  CONSTRAINT pod_push_subscriptions_endpoint UNIQUE (endpoint)
);
CREATE INDEX IF NOT EXISTS pod_push_subscriptions_account ON pod_push_subscriptions (account);
CREATE TABLE IF NOT EXISTS pod_push_keys (
  id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  public_key TEXT NOT NULL,
  private_key TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`;

const COLUMNS = 'id::text AS id, account, endpoint, p256dh, auth, client, alerts, policy, failures';

/** Known kinds only, as booleans; anything not named is off, as in Mastodon. */
export function normalizeAlerts(value: unknown): PushAlerts {
  const alerts: PushAlerts = {};
  const source = value && typeof value === 'object' ? (value as Record<string, unknown>) : {};
  for (const kind of NOTIFICATION_KINDS) {
    const v = source[kind];
    alerts[kind] = v === true || v === 'true' || v === '1' || v === 1;
  }
  return alerts;
}

function rowOf(r: Record<string, unknown>): PushSubscriptionRow {
  return {
    id: String(r.id),
    account: String(r.account),
    endpoint: String(r.endpoint),
    p256dh: String(r.p256dh),
    auth: String(r.auth),
    client: String(r.client ?? ''),
    alerts: normalizeAlerts(r.alerts),
    policy: (PUSH_POLICIES as readonly string[]).includes(String(r.policy)) ? (r.policy as PushPolicy) : 'all',
    failures: Number(r.failures ?? 0)
  };
}

export class PushStore {
  pool: PoolLike;
  ready: Promise<void> | null = null;

  constructor(pool: PoolLike) {
    this.pool = pool;
  }

  ensureSchema(): Promise<void> {
    if (!this.ready) {
      this.ready = (async () => {
        const client = await this.pool.connect();
        try {
          await client.query('SELECT pg_advisory_lock($1)', [SCHEMA_LOCK]);
          try {
            await client.query(PUSH_SCHEMA_SQL);
          } finally {
            await client.query('SELECT pg_advisory_unlock($1)', [SCHEMA_LOCK]);
          }
        } finally {
          client.release();
        }
      })().catch(error => {
        this.ready = null;
        throw error;
      });
    }
    return this.ready;
  }

  /** The Pod's keys: made once and kept, since every subscription is bound to the public key it was made with. */
  async vapidKeys(generate: () => VapidKeys): Promise<VapidKeys> {
    const fresh = generate();
    await this.pool.query(
      'INSERT INTO pod_push_keys (id, public_key, private_key) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING',
      [fresh.publicKey, fresh.privateKey]
    );
    const res = await this.pool.query<{ public_key: string; private_key: string }>(
      'SELECT public_key, private_key FROM pod_push_keys WHERE id = 1'
    );
    const row = res.rows[0];
    if (!row) throw new Error('push keys were not kept');
    return { publicKey: row.public_key, privateKey: row.private_key };
  }

  /** Adds or replaces the device at `endpoint` for `account`, keeping at most MAX_SUBSCRIPTIONS per account. */
  async upsert(sub: {
    account: string;
    endpoint: string;
    p256dh: string;
    auth: string;
    client: string;
    alerts: PushAlerts;
    policy: PushPolicy;
  }): Promise<PushSubscriptionRow> {
    const res = await this.pool.query<Record<string, unknown>>(
      `INSERT INTO pod_push_subscriptions (account, endpoint, p256dh, auth, client, alerts, policy)
       VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)
       ON CONFLICT ON CONSTRAINT pod_push_subscriptions_endpoint DO UPDATE SET
         account = EXCLUDED.account, p256dh = EXCLUDED.p256dh, auth = EXCLUDED.auth, client = EXCLUDED.client,
         alerts = EXCLUDED.alerts, policy = EXCLUDED.policy, failures = 0, updated_at = now()
       RETURNING ${COLUMNS}`,
      [sub.account, sub.endpoint, sub.p256dh, sub.auth, sub.client, JSON.stringify(sub.alerts), sub.policy]
    );
    const saved = res.rows[0];
    if (!saved) throw new Error('push subscription was not saved');
    await this.pool.query(
      `DELETE FROM pod_push_subscriptions WHERE id IN (
         SELECT id FROM pod_push_subscriptions WHERE account = $1
         ORDER BY GREATEST(updated_at, COALESCE(last_sent_at, updated_at)) DESC, id DESC OFFSET $2
       )`,
      [sub.account, MAX_SUBSCRIPTIONS]
    );
    return rowOf(saved);
  }

  async get(account: string, endpoint: string): Promise<PushSubscriptionRow | null> {
    const res = await this.pool.query<Record<string, unknown>>(
      `SELECT ${COLUMNS} FROM pod_push_subscriptions WHERE account = $1 AND endpoint = $2`,
      [account, endpoint]
    );
    return res.rows[0] ? rowOf(res.rows[0]) : null;
  }

  async update(
    account: string,
    endpoint: string,
    change: { alerts?: PushAlerts; policy?: PushPolicy }
  ): Promise<PushSubscriptionRow | null> {
    const res = await this.pool.query<Record<string, unknown>>(
      `UPDATE pod_push_subscriptions SET alerts = COALESCE($3::jsonb, alerts), policy = COALESCE($4, policy),
         updated_at = now()
       WHERE account = $1 AND endpoint = $2 RETURNING ${COLUMNS}`,
      [account, endpoint, change.alerts ? JSON.stringify(change.alerts) : null, change.policy ?? null]
    );
    return res.rows[0] ? rowOf(res.rows[0]) : null;
  }

  async remove(account: string, endpoint: string): Promise<boolean> {
    const res = await this.pool.query('DELETE FROM pod_push_subscriptions WHERE account = $1 AND endpoint = $2', [
      account,
      endpoint
    ]);
    return (res.rowCount ?? 0) > 0;
  }

  async forAccount(account: string): Promise<PushSubscriptionRow[]> {
    const res = await this.pool.query<Record<string, unknown>>(
      `SELECT ${COLUMNS} FROM pod_push_subscriptions WHERE account = $1 AND policy <> 'none'`,
      [account]
    );
    return res.rows.map(rowOf);
  }

  async delivered(id: string): Promise<void> {
    await this.pool.query('UPDATE pod_push_subscriptions SET failures = 0, last_sent_at = now() WHERE id = $1', [id]);
  }

  /** Counts a failed delivery; `gone` (404 or 410: the browser unsubscribed) drops the device at once. */
  async failed(id: string, gone: boolean): Promise<void> {
    if (gone) {
      await this.pool.query('DELETE FROM pod_push_subscriptions WHERE id = $1', [id]);
      return;
    }
    // Two statements: one statement can't both change a row and delete it.
    const res = await this.pool.query<{ failures: number }>(
      'UPDATE pod_push_subscriptions SET failures = failures + 1 WHERE id = $1 RETURNING failures',
      [id]
    );
    if (Number(res.rows[0]?.failures ?? 0) >= MAX_FAILURES) {
      await this.pool.query('DELETE FROM pod_push_subscriptions WHERE id = $1 AND failures >= $2', [id, MAX_FAILURES]);
    }
  }
}
