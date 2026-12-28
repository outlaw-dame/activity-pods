/**
 * Account alerts: the accounts someone asked to hear about when they post (Mastodon's "notify" on a follow,
 * Bluesky's activity subscriptions), beside the notification list in Postgres.
 *
 * One row per account and subject. A subject is one person, whichever networks they are on: its fediverse
 * address (an actor URI), its Bluesky identity (a DID), or both for an account on a Pod with both. A post from
 * either address matches the same row, so a person on both networks is one bell.
 *
 * Each account also keeps who may get alerts about its own posts (`allow`, Bluesky's three choices) and where
 * the posts it gets alerts for go: `notifications` (the list and push, as Mastodon and Bluesky
 * do) or `stories` (Paper's Stories row only, so they stay out of the list, the unread count and push).
 * `pod_alert_seen` remembers the newest of a subject's posts each account has opened in Stories.
 */
import type { PoolLike } from './notifications-store.mts';
import type { AlertAllow } from './alert-permission.mts';

/** The most accounts one account can get alerts from (Bluesky lists them 100 at a time; this bounds a match). */
export const MAX_ALERTS = 1000;
export const ALERT_DELIVERIES = ['notifications', 'stories'] as const;
export type AlertDelivery = (typeof ALERT_DELIVERIES)[number];

export interface AlertRow {
  id: string;
  account: string;
  subjectUri: string | null;
  subjectDid: string | null;
  posts: boolean;
  replies: boolean;
  createdAt: string;
}

const SCHEMA_LOCK = 734_221_904;
const MAX_URI = 2048;
const MAX_DID = 512;

export const ALERTS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS pod_alert_subscriptions (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  account TEXT NOT NULL,
  subject_uri TEXT,
  subject_did TEXT,
  posts BOOLEAN NOT NULL DEFAULT true,
  replies BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT pod_alert_subscriptions_subject CHECK (subject_uri IS NOT NULL OR subject_did IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS pod_alert_subscriptions_account_uri ON pod_alert_subscriptions (account, subject_uri) WHERE subject_uri IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS pod_alert_subscriptions_account_did ON pod_alert_subscriptions (account, subject_did) WHERE subject_did IS NOT NULL;
CREATE INDEX IF NOT EXISTS pod_alert_subscriptions_uri ON pod_alert_subscriptions (subject_uri) WHERE subject_uri IS NOT NULL;
CREATE INDEX IF NOT EXISTS pod_alert_subscriptions_did ON pod_alert_subscriptions (subject_did) WHERE subject_did IS NOT NULL;
CREATE INDEX IF NOT EXISTS pod_alert_subscriptions_account ON pod_alert_subscriptions (account, id DESC);
CREATE TABLE IF NOT EXISTS pod_alert_settings (
  account TEXT PRIMARY KEY,
  delivery TEXT NOT NULL DEFAULT 'notifications',
  allow TEXT NOT NULL DEFAULT 'followers',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS pod_alert_seen (
  account TEXT NOT NULL,
  subject TEXT NOT NULL,
  last_seen_id BIGINT NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (account, subject)
);
`;

const COLUMNS = 'id::text AS id, account, subject_uri, subject_did, posts, replies, created_at';

function rowOf(r: Record<string, unknown>): AlertRow {
  return {
    id: String(r.id),
    account: String(r.account),
    subjectUri: typeof r.subject_uri === 'string' ? r.subject_uri : null,
    subjectDid: typeof r.subject_did === 'string' ? r.subject_did : null,
    posts: r.posts === true,
    replies: r.replies === true,
    createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at)
  };
}

/** An https actor URI, or null. */
export function alertUri(value: unknown): string | null {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_URI) return null;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password ? url.href : null;
  } catch {
    return null;
  }
}

/** A did:plc or did:web, or null. */
export function alertDid(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > MAX_DID) return null;
  return /^did:(plc:[a-z2-7]{24}|web:[a-zA-Z0-9.%:-]{1,253})$/.test(value) ? value : null;
}

export class AlertsStore {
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
            await client.query(ALERTS_SCHEMA_SQL);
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

  /** The account's row for a person, found by either address. */
  async get(account: string, subjectUri: string | null, subjectDid: string | null): Promise<AlertRow | null> {
    if (!subjectUri && !subjectDid) return null;
    const res = await this.pool.query(
      `SELECT ${COLUMNS} FROM pod_alert_subscriptions
        WHERE account = $1 AND (($2::text IS NOT NULL AND subject_uri = $2) OR ($3::text IS NOT NULL AND subject_did = $3))
        ORDER BY id LIMIT 1`,
      [account, subjectUri, subjectDid]
    );
    return res.rows[0] ? rowOf(res.rows[0]) : null;
  }

  /**
   * Sets the account's alerts for a person: both off removes the row. Either address finds an existing row,
   * which then learns the other address, so a person on both networks stays one row.
   * Answers null when the account already has MAX_ALERTS rows and this would be a new one.
   */
  async put(
    account: string,
    subject: { uri: string | null; did: string | null },
    alerts: { posts: boolean; replies: boolean }
  ): Promise<AlertRow | null | 'removed'> {
    const existing = await this.get(account, subject.uri, subject.did);
    if (!alerts.posts && !alerts.replies) {
      if (existing) {
        await this.pool.query(
          `DELETE FROM pod_alert_subscriptions
            WHERE account = $1 AND (($2::text IS NOT NULL AND subject_uri = $2) OR ($3::text IS NOT NULL AND subject_did = $3))`,
          [account, subject.uri, subject.did]
        );
      }
      return 'removed';
    }
    if (existing) {
      // Two rows for one person (one made by each address before both were known) become the one kept here.
      if (subject.uri && subject.did) {
        await this.pool.query(
          `DELETE FROM pod_alert_subscriptions
            WHERE account = $1 AND id <> $4::bigint AND (subject_uri = $2 OR subject_did = $3)`,
          [account, subject.uri, subject.did, existing.id]
        );
      }
      const res = await this.pool.query(
        `UPDATE pod_alert_subscriptions
            SET posts = $3, replies = $4, updated_at = now(),
                subject_uri = COALESCE(subject_uri, $5), subject_did = COALESCE(subject_did, $6)
          WHERE id = $2::bigint AND account = $1
          RETURNING ${COLUMNS}`,
        [account, existing.id, alerts.posts, alerts.replies, subject.uri, subject.did]
      );
      return res.rows[0] ? rowOf(res.rows[0]) : null;
    }
    const res = await this.pool.query(
      `INSERT INTO pod_alert_subscriptions (account, subject_uri, subject_did, posts, replies)
       SELECT $1, $2, $3, $4, $5
        WHERE (SELECT count(*) FROM pod_alert_subscriptions WHERE account = $1) < ${MAX_ALERTS}
       ON CONFLICT DO NOTHING
       RETURNING ${COLUMNS}`,
      [account, subject.uri, subject.did, alerts.posts, alerts.replies]
    );
    if (res.rows[0]) return rowOf(res.rows[0]);
    // A row made at the same moment by another device, or the account is at its limit.
    return this.get(account, subject.uri, subject.did);
  }

  /** Newest first, `limit` at a time; `cursor` is the last row's position from the previous page. */
  async list(
    account: string,
    limit: number,
    cursor?: string | null
  ): Promise<{ items: AlertRow[]; cursor: string | null }> {
    const size = Math.min(100, Math.max(1, Math.floor(limit) || 50));
    const before = cursor && /^[1-9][0-9]{0,18}$/.test(cursor) ? cursor : null;
    const res = await this.pool.query(
      `SELECT ${COLUMNS} FROM pod_alert_subscriptions
        WHERE account = $1${before ? ' AND id < $2::bigint' : ''}
        ORDER BY id DESC LIMIT ${size}`,
      before ? [account, before] : [account]
    );
    const items = res.rows.map(rowOf);
    const last = items[items.length - 1];
    return { items, cursor: items.length === size && last ? last.id : null };
  }

  /** Everyone whose posts the account asked to hear about, by each address they are known by. */
  async subjects(account: string): Promise<{ uri: string | null; did: string | null }[]> {
    const res = await this.pool.query<{ subject_uri: string | null; subject_did: string | null }>(
      `SELECT subject_uri, subject_did FROM pod_alert_subscriptions WHERE account = $1 AND posts LIMIT ${MAX_ALERTS}`,
      [account]
    );
    return res.rows.map(row => ({ uri: row.subject_uri, did: row.subject_did }));
  }

  /** Every account with alerts for a person known by these addresses. */
  async subscribersOf(subjectUris: string[], subjectDids: string[]): Promise<AlertRow[]> {
    const uris = subjectUris.filter(Boolean);
    const dids = subjectDids.filter(Boolean);
    if (uris.length === 0 && dids.length === 0) return [];
    const res = await this.pool.query(
      `SELECT ${COLUMNS} FROM pod_alert_subscriptions
        WHERE subject_uri = ANY($1::text[]) OR subject_did = ANY($2::text[])`,
      [uris, dids]
    );
    return res.rows.map(rowOf);
  }

  /** Removes the account's row for a person (on unfollow, or when the person no longer allows alerts). */
  async remove(account: string, subjectUri: string | null, subjectDid: string | null): Promise<boolean> {
    if (!subjectUri && !subjectDid) return false;
    const res = await this.pool.query(
      `DELETE FROM pod_alert_subscriptions
        WHERE account = $1 AND (($2::text IS NOT NULL AND subject_uri = $2) OR ($3::text IS NOT NULL AND subject_did = $3))`,
      [account, subjectUri, subjectDid]
    );
    return (res.rowCount ?? 0) > 0;
  }

  /** Where the account's alerts go, and who may get alerts about the account's own posts. */
  async settings(account: string): Promise<{ delivery: AlertDelivery; allow: AlertAllow }> {
    const res = await this.pool.query<{ delivery: string; allow: string }>(
      'SELECT delivery, allow FROM pod_alert_settings WHERE account = $1',
      [account]
    );
    const row = res.rows[0];
    return {
      delivery: row?.delivery === 'stories' ? 'stories' : 'notifications',
      allow: row?.allow === 'mutuals' || row?.allow === 'none' ? row.allow : 'followers'
    };
  }

  async setSettings(
    account: string,
    change: { delivery?: AlertDelivery; allow?: AlertAllow }
  ): Promise<{ delivery: AlertDelivery; allow: AlertAllow }> {
    await this.pool.query(
      `INSERT INTO pod_alert_settings (account, delivery, allow)
       VALUES ($1, COALESCE($2, 'notifications'), COALESCE($3, 'followers'))
       ON CONFLICT (account) DO UPDATE
         SET delivery = COALESCE($2, pod_alert_settings.delivery), allow = COALESCE($3, pod_alert_settings.allow),
             updated_at = now()`,
      [account, change.delivery ?? null, change.allow ?? null]
    );
    return this.settings(account);
  }

  /** The newest post of each person the account opened in Stories. */
  async seen(account: string, subjects: string[]): Promise<Map<string, string>> {
    const out = new Map<string, string>();
    if (subjects.length === 0) return out;
    const res = await this.pool.query<{ subject: string; last_seen_id: string }>(
      'SELECT subject, last_seen_id::text AS last_seen_id FROM pod_alert_seen WHERE account = $1 AND subject = ANY($2::text[])',
      [account, subjects]
    );
    for (const row of res.rows) out.set(row.subject, row.last_seen_id);
    return out;
  }

  /** Records that the account opened a person's Stories up to `id` (never moves back). */
  async markSeen(account: string, subject: string, id: string): Promise<void> {
    await this.pool.query(
      `INSERT INTO pod_alert_seen (account, subject, last_seen_id) VALUES ($1, $2, $3::bigint)
       ON CONFLICT (account, subject) DO UPDATE
         SET last_seen_id = GREATEST(pod_alert_seen.last_seen_id, EXCLUDED.last_seen_id), updated_at = now()`,
      [account, subject.slice(0, MAX_URI), id]
    );
  }
}
