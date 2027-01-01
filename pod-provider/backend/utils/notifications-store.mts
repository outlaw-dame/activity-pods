/**
 * The Pod provider's notification record: one Postgres table for every account, written from both
 * protocols, read by every app.
 *
 * Why Postgres and not the triplestore: a notification is a small, short-lived, per-account row
 * written on every like; each would cost several RDF writes in Oxigraph. Here it is one INSERT.
 *
 *  - pod_notifications: one row per account and event. (account, dedupe_key) is unique, so a
 *    redelivered activity or a replayed Redpanda record writes nothing.
 *  - pod_notification_markers: one read marker per account (Mastodon's markers, Bluesky's seenAt).
 *  - pod_notification_intents: the ledger of canonical intents from the sidecar, so its Redpanda
 *    consumer gets a durable 202 or 409 (the receipt its release gate asks for).
 *
 * Every query is keyed by account and served by an index; nothing scans another account's rows.
 */
import { hostOf } from './domain-blocks.mts';
import { standingOf, type SuspendedServers } from './server-blocks.mts';
import type { NotificationDraft, NotificationKind, NotificationRemoval } from './notifications-classifier.mts';

/** The parts of a pg Pool / PoolClient this store uses (so tests can pass a real or a fake one). */
export interface Queryable {
  query: <R = Record<string, unknown>>(
    text: string,
    values?: unknown[]
  ) => Promise<{ rows: R[]; rowCount: number | null }>;
}
export interface PoolLike extends Queryable {
  connect: () => Promise<Queryable & { release: (err?: Error | boolean) => void }>;
  end?: () => Promise<void>;
}

/** A notification just written, as push needs it. */
export interface CreatedNotification {
  id: string;
  account: string;
  kind: NotificationKind;
  protocol: string;
  actorUri: string | null;
  actorDid: string | null;
  actorHandle: string | null;
  statusUri: string | null;
  subjectUri: string | null;
  emoji: string | null;
  excerpt: string | null;
  groupKey: string;
}

export interface NotificationRow {
  id: string;
  account: string;
  kind: NotificationKind;
  protocol: string;
  actor_uri: string | null;
  actor_did: string | null;
  actor_handle: string | null;
  subject_uri: string | null;
  subject_at_uri: string | null;
  status_uri: string | null;
  activity_uri: string | null;
  emoji: string | null;
  emoji_url: string | null;
  excerpt: string | null;
  group_key: string;
  created_at: Date;
}

export interface NotificationView {
  id: string;
  type: NotificationKind;
  protocol: string;
  created_at: string;
  unread: boolean;
  account: { uri: string | null; did: string | null; handle: string | null };
  subject: { uri: string | null; at_uri: string | null } | null;
  status: { uri: string | null; excerpt: string | null } | null;
  emoji: { name: string; url: string | null } | null;
  group_key: string;
}

export interface NotificationGroupView {
  group_key: string;
  type: NotificationKind;
  notifications_count: number;
  unread_count: number;
  most_recent_notification_id: string;
  page_min_id: string;
  page_max_id: string;
  latest_page_notification_at: string;
  sample_accounts: { uri: string | null; did: string | null; handle: string | null }[];
  subject: { uri: string | null; at_uri: string | null } | null;
  status: { uri: string | null; excerpt: string | null } | null;
  emoji: { name: string; url: string | null } | null;
}

export interface ListOptions {
  limit?: number;
  maxId?: string;
  sinceId?: string;
  minId?: string;
  types?: NotificationKind[];
  excludeTypes?: NotificationKind[];
  /** The account's muted and blocked accounts: their notifications are left out everywhere, counts included. */
  exclude?: Exclusions;
}

/** Accounts whose notifications an account doesn't see: actor URIs and DIDs, as its mutes and blocks name them. */
export interface Exclusions {
  actorUris: string[];
  dids: string[];
  /** The servers this provider blocks, for a notification on its way in. */
  servers?: SuspendedServers;
  /** Which of those the account has notifications from, as its rows name them (blockedHosts). */
  hosts?: string[];
}

/** Whether a notification's actor is one left out. */
export function isExcluded(exclude: Exclusions, actorUri: string | null | undefined, did: string | null | undefined): boolean {
  if (did && exclude.dids.includes(did)) return true;
  if (!actorUri) return false;
  if (exclude.actorUris.includes(actorUri)) return true;
  const host = exclude.servers ? hostOf(actorUri) : null;
  return host !== null && standingOf(host, exclude.servers!) === 'suspended';
}

/** The server in an actor's address, as written there. */
const ACTOR_HOST_SQL = `split_part(actor_uri, '/', 3)`;

/** SQL that leaves out the excluded actors, its parameters pushed onto `values`; '' when there are none. */
function exclusionSql(exclude: Exclusions | undefined, values: unknown[]): string {
  const clauses: string[] = [];
  if (exclude && exclude.actorUris.length > 0) {
    values.push(exclude.actorUris);
    clauses.push(`(actor_uri IS NULL OR NOT (actor_uri = ANY($${values.length}::text[])))`);
  }
  if (exclude && exclude.dids.length > 0) {
    values.push(exclude.dids);
    clauses.push(`(actor_did IS NULL OR NOT (actor_did = ANY($${values.length}::text[])))`);
  }
  if (exclude?.hosts && exclude.hosts.length > 0) {
    values.push(exclude.hosts);
    clauses.push(`(actor_uri IS NULL OR NOT (${ACTOR_HOST_SQL} = ANY($${values.length}::text[])))`);
  }
  return clauses.join(' AND ');
}

const MAX_LIMIT = 80;
const DEFAULT_LIMIT = 40;
const UNREAD_CAP = 1000;
const SAMPLE_ACCOUNTS = 8;
/** Raw rows scanned to build one page of groups: enough for a full page of busy groups, still bounded. */
const GROUP_SCAN_FACTOR = 5;
const SCHEMA_LOCK = 734_221_901;
const RETENTION_LOCK = 734_221_902;

/** The kinds a Bluesky app shows (as like, repost, follow, mention, reply, quote and subscribed-post). */
export const ATPROTO_KINDS: readonly NotificationKind[] = [
  'favourite',
  'reblog',
  'follow',
  'mention',
  'reply',
  'quote',
  'status'
];
const ATPROTO_DEFAULT_LIMIT = 50;
const ATPROTO_MAX_LIMIT = 100;
/** Someone with a Bluesky identity, and an at:// record to point at. */
const ATPROTO_SHOWABLE_SQL = `actor_did IS NOT NULL AND (activity_uri LIKE 'at://%' OR (kind IN ('mention','reply','quote','status') AND status_uri LIKE 'at://%'))`;

/** A notification as a Bluesky app is given it, before the sidecar adds profiles and records. */
export interface AtprotoNotificationRow {
  id: string;
  kind: NotificationKind;
  actorDid: string;
  /** The record behind it: the like, repost or follow, or the post. */
  uri: string;
  /** The post it is about (liked, reposted, replied to, quoted), when there is one. */
  reasonSubject: string | null;
  createdAt: string;
  isRead: boolean;
}

export const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS pod_notifications (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  account TEXT NOT NULL,
  kind TEXT NOT NULL,
  protocol TEXT NOT NULL,
  actor_uri TEXT,
  actor_did TEXT,
  actor_handle TEXT,
  subject_uri TEXT,
  subject_at_uri TEXT,
  status_uri TEXT,
  activity_uri TEXT,
  emoji TEXT,
  emoji_url TEXT,
  excerpt TEXT,
  group_key TEXT NOT NULL,
  dedupe_key TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT pod_notifications_account_dedupe UNIQUE (account, dedupe_key)
);
CREATE INDEX IF NOT EXISTS pod_notifications_account_id ON pod_notifications (account, id DESC);
CREATE INDEX IF NOT EXISTS pod_notifications_account_group ON pod_notifications (account, group_key, id DESC);
CREATE INDEX IF NOT EXISTS pod_notifications_account_activity ON pod_notifications (account, activity_uri) WHERE activity_uri IS NOT NULL;
CREATE INDEX IF NOT EXISTS pod_notifications_status ON pod_notifications (status_uri) WHERE status_uri IS NOT NULL;
CREATE INDEX IF NOT EXISTS pod_notifications_created ON pod_notifications (created_at);
CREATE TABLE IF NOT EXISTS pod_notification_markers (
  account TEXT PRIMARY KEY,
  last_read_id BIGINT NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS pod_notification_intents (
  intent_id TEXT PRIMARY KEY,
  recipients INTEGER NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS pod_notification_intents_created ON pod_notification_intents (created_at);
`;

const COLUMNS =
  'id::text AS id, account, kind, protocol, actor_uri, actor_did, actor_handle, subject_uri, subject_at_uri, status_uri, activity_uri, emoji, emoji_url, excerpt, group_key, created_at';

/** A positive bigint id as text, or null. Ids travel as strings, as in Mastodon's API. */
export function parseId(value: unknown): string | null {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value > 0) return String(value);
  if (typeof value !== 'string' || !/^[1-9][0-9]{0,18}$/.test(value)) return null;
  return BigInt(value) <= 9223372036854775807n ? value : null;
}

function clampLimit(value: unknown, fallback = DEFAULT_LIMIT): number {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 1) return fallback;
  return Math.min(MAX_LIMIT, Math.trunc(n));
}

function trimOrNull(value: unknown, max: number): string | null {
  if (typeof value !== 'string') return null;
  const t = value.trim();
  return t ? t.slice(0, max) : null;
}

export function toView(row: NotificationRow, lastReadId: string): NotificationView {
  return {
    id: row.id,
    type: row.kind,
    protocol: row.protocol,
    created_at: new Date(row.created_at).toISOString(),
    unread: BigInt(row.id) > BigInt(lastReadId || '0'),
    account: { uri: row.actor_uri, did: row.actor_did, handle: row.actor_handle },
    subject: row.subject_uri || row.subject_at_uri ? { uri: row.subject_uri, at_uri: row.subject_at_uri } : null,
    status: row.status_uri || row.excerpt ? { uri: row.status_uri, excerpt: row.excerpt } : null,
    emoji: row.emoji ? { name: row.emoji, url: row.emoji_url } : null,
    group_key: row.group_key
  };
}

export class NotificationsStore {
  readonly pool: PoolLike;
  private ready: Promise<void> | null = null;

  constructor(pool: PoolLike) {
    this.pool = pool;
  }

  /** Creates the tables once; concurrent starts wait on one advisory lock. */
  ensureSchema(): Promise<void> {
    if (!this.ready) {
      this.ready = (async () => {
        const client = await this.pool.connect();
        try {
          await client.query('SELECT pg_advisory_lock($1)', [SCHEMA_LOCK]);
          try {
            await client.query(SCHEMA_SQL);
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

  /**
   * Writes drafts for one account; returns how many were new. `created`, when given, receives each new row
   * (for push: a redelivery writes nothing, so it pushes nothing).
   */
  async insert(
    account: string,
    drafts: NotificationDraft[],
    db: Queryable = this.pool,
    created?: CreatedNotification[]
  ): Promise<number> {
    let added = 0;
    for (const d of drafts) {
      const res = await db.query<{ id: string }>(
        `INSERT INTO pod_notifications
           (account, kind, protocol, actor_uri, actor_did, actor_handle, subject_uri, subject_at_uri, status_uri,
            activity_uri, emoji, emoji_url, excerpt, group_key, dedupe_key, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
         ON CONFLICT ON CONSTRAINT pod_notifications_account_dedupe DO NOTHING
         RETURNING id::text AS id`,
        [
          account,
          d.kind,
          d.protocol,
          trimOrNull(d.actorUri, 2048),
          trimOrNull(d.actorDid, 512),
          trimOrNull(d.actorHandle, 512),
          trimOrNull(d.subjectUri, 2048),
          trimOrNull(d.subjectAtUri, 2048),
          trimOrNull(d.statusUri, 2048),
          trimOrNull(d.activityUri, 2048),
          trimOrNull(d.emoji, 64),
          trimOrNull(d.emojiUrl, 2048),
          trimOrNull(d.excerpt, 600),
          d.groupKey.slice(0, 2600),
          d.dedupeKey.slice(0, 2600),
          d.createdAt
        ]
      );
      added += res.rowCount ?? 0;
      if (created && res.rows[0]) {
        created.push({
          id: res.rows[0].id,
          account,
          kind: d.kind,
          protocol: d.protocol,
          actorUri: d.actorUri ?? null,
          actorDid: d.actorDid ?? null,
          actorHandle: d.actorHandle ?? null,
          statusUri: d.statusUri ?? null,
          subjectUri: d.subjectUri ?? null,
          emoji: d.emoji ?? null,
          excerpt: d.excerpt ?? null,
          groupKey: d.groupKey
        });
      }
    }
    return added;
  }

  /**
   * Removes what an Undo withdrew or what a deleted post was about, only where the sender of the
   * Undo or Delete is the actor of the notification: nobody can remove another actor's notifications.
   */
  async remove(account: string, removals: NotificationRemoval[]): Promise<number> {
    let removed = 0;
    for (const r of removals) {
      if (!r.actorUri) continue;
      if (r.activityUri) {
        const res = await this.pool.query(
          'DELETE FROM pod_notifications WHERE account = $1 AND activity_uri = $2 AND actor_uri = $3',
          [account, r.activityUri, r.actorUri]
        );
        removed += res.rowCount ?? 0;
      }
      if (r.statusUri) {
        const res = await this.pool.query(
          'DELETE FROM pod_notifications WHERE account = $1 AND status_uri = $2 AND actor_uri = $3',
          [account, r.statusUri, r.actorUri]
        );
        removed += res.rowCount ?? 0;
      }
    }
    return removed;
  }

  async getMarker(account: string): Promise<string> {
    const res = await this.pool.query<{ last_read_id: string }>(
      'SELECT last_read_id::text AS last_read_id FROM pod_notification_markers WHERE account = $1',
      [account]
    );
    return res.rows[0]?.last_read_id ?? '0';
  }

  /** Moves the read marker forward only, so a stale device can't mark newer items unread. */
  async setMarker(account: string, lastReadId: string): Promise<string> {
    const res = await this.pool.query<{ last_read_id: string }>(
      `INSERT INTO pod_notification_markers (account, last_read_id, updated_at) VALUES ($1, $2::bigint, now())
       ON CONFLICT (account) DO UPDATE
         SET last_read_id = GREATEST(pod_notification_markers.last_read_id, EXCLUDED.last_read_id), updated_at = now()
       RETURNING last_read_id::text AS last_read_id`,
      [account, lastReadId]
    );
    return res.rows[0]?.last_read_id ?? lastReadId;
  }

  /** The blocked servers an account has notifications from, as its rows name them. */
  async blockedHosts(account: string, servers: SuspendedServers): Promise<string[]> {
    const res = await this.pool.query<{ host: string }>(
      `SELECT DISTINCT ${ACTOR_HOST_SQL} AS host FROM pod_notifications WHERE account = $1 AND actor_uri IS NOT NULL`,
      [account]
    );
    return res.rows.map(row => row.host).filter(host => {
      const name = hostOf(`https://${host}`);
      return name !== null && standingOf(name, servers) === 'suspended';
    });
  }

  /** Unread notifications after the marker, capped like Mastodon's unread_count. */
  async unreadCount(account: string, exclude?: Exclusions, excludeKinds?: NotificationKind[]): Promise<number> {
    const marker = await this.getMarker(account);
    const values: unknown[] = [account, marker];
    const clauses = [exclusionSql(exclude, values)].filter(Boolean);
    if (excludeKinds && excludeKinds.length > 0) {
      values.push(excludeKinds);
      clauses.push(`NOT (kind = ANY($${values.length}::text[]))`);
    }
    const excluded = clauses.join(' AND ');
    const res = await this.pool.query<{ n: string }>(
      `SELECT count(*)::text AS n FROM (
         SELECT 1 FROM pod_notifications WHERE account = $1 AND id > $2::bigint${excluded ? ` AND ${excluded}` : ''}
         ORDER BY id DESC LIMIT ${UNREAD_CAP}
       ) t`,
      values
    );
    return Number(res.rows[0]?.n ?? 0);
  }

  /**
   * The rows a Bluesky app can show, newest first: someone with a Bluesky identity, and an at:// record behind the
   * notification (the like, repost or follow record, or the post itself). Same mutes, blocks and hidden kinds as
   * the list apps read; `maxId` pages back.
   */
  async atprotoPage(
    account: string,
    options: {
      limit?: number;
      maxId?: string;
      types?: NotificationKind[];
      excludeTypes?: NotificationKind[];
      exclude?: Exclusions;
    }
  ): Promise<{ rows: AtprotoNotificationRow[]; lastReadId: string }> {
    const limit = Math.min(ATPROTO_MAX_LIMIT, Math.max(1, Math.trunc(Number(options.limit) || ATPROTO_DEFAULT_LIMIT)));
    const values: unknown[] = [];
    const where = this.where(account, { ...options, types: options.types ?? [...ATPROTO_KINDS] }, values);
    const res = await this.pool.query<NotificationRow>(
      `SELECT ${COLUMNS} FROM pod_notifications WHERE ${where} AND ${ATPROTO_SHOWABLE_SQL}
       ORDER BY id DESC LIMIT ${limit}`,
      values
    );
    const lastReadId = await this.getMarker(account);
    return {
      lastReadId,
      rows: res.rows.map(row => ({
        id: row.id,
        kind: row.kind,
        actorDid: row.actor_did as string,
        uri: (row.activity_uri?.startsWith('at://') ? row.activity_uri : row.status_uri) as string,
        reasonSubject: row.subject_at_uri,
        createdAt: new Date(row.created_at).toISOString(),
        isRead: BigInt(row.id) <= BigInt(lastReadId || '0')
      }))
    };
  }

  /** Unread rows a Bluesky app can show, capped like unreadCount. */
  async atprotoUnreadCount(account: string, exclude?: Exclusions, excludeKinds?: NotificationKind[]): Promise<number> {
    const marker = await this.getMarker(account);
    const values: unknown[] = [account, marker, [...ATPROTO_KINDS]];
    const clauses = [exclusionSql(exclude, values)].filter(Boolean);
    if (excludeKinds && excludeKinds.length > 0) {
      values.push(excludeKinds);
      clauses.push(`NOT (kind = ANY($${values.length}::text[]))`);
    }
    const excluded = clauses.join(' AND ');
    const res = await this.pool.query<{ n: string }>(
      `SELECT count(*)::text AS n FROM (
         SELECT 1 FROM pod_notifications
         WHERE account = $1 AND id > $2::bigint AND kind = ANY($3::text[]) AND ${ATPROTO_SHOWABLE_SQL}${excluded ? ` AND ${excluded}` : ''}
         ORDER BY id DESC LIMIT ${UNREAD_CAP}
       ) t`,
      values
    );
    return Number(res.rows[0]?.n ?? 0);
  }

  /** When the account last marked its notifications seen, or null. */
  async seenAt(account: string): Promise<string | null> {
    const res = await this.pool.query<{ updated_at: Date }>(
      'SELECT updated_at FROM pod_notification_markers WHERE account = $1',
      [account]
    );
    return res.rows[0] ? new Date(res.rows[0].updated_at).toISOString() : null;
  }

  /** Bluesky's updateSeen: everything that arrived up to `seenAt` is read. The marker only moves forward. */
  async markSeenUntil(account: string, seenAt: Date): Promise<string> {
    const res = await this.pool.query<{ id: string | null }>(
      'SELECT max(id)::text AS id FROM pod_notifications WHERE account = $1 AND created_at <= $2',
      [account, seenAt.toISOString()]
    );
    const id = res.rows[0]?.id;
    if (!id) return this.getMarker(account);
    return this.setMarker(account, id);
  }

  private where(account: string, options: ListOptions, values: unknown[]): string {
    values.push(account);
    const clauses = [`account = $${values.length}`];
    const maxId = parseId(options.maxId);
    if (maxId) {
      values.push(maxId);
      clauses.push(`id < $${values.length}::bigint`);
    }
    const lower = parseId(options.minId) ?? parseId(options.sinceId);
    if (lower) {
      values.push(lower);
      clauses.push(`id > $${values.length}::bigint`);
    }
    if (options.types && options.types.length > 0) {
      values.push(options.types);
      clauses.push(`kind = ANY($${values.length}::text[])`);
    }
    if (options.excludeTypes && options.excludeTypes.length > 0) {
      values.push(options.excludeTypes);
      clauses.push(`NOT (kind = ANY($${values.length}::text[]))`);
    }
    const excluded = exclusionSql(options.exclude, values);
    if (excluded) clauses.push(excluded);
    return clauses.join(' AND ');
  }

  /** Newest first; min_id pages forward (oldest first, then reversed), as Mastodon does. */
  async list(account: string, options: ListOptions = {}): Promise<{ items: NotificationView[]; lastReadId: string }> {
    const limit = clampLimit(options.limit);
    const values: unknown[] = [];
    const where = this.where(account, options, values);
    const ascending = !!parseId(options.minId);
    const res = await this.pool.query<NotificationRow>(
      `SELECT ${COLUMNS} FROM pod_notifications WHERE ${where} ORDER BY id ${ascending ? 'ASC' : 'DESC'} LIMIT ${limit}`,
      values
    );
    const rows = ascending ? res.rows.reverse() : res.rows;
    const lastReadId = await this.getMarker(account);
    return { items: rows.map(row => toView(row, lastReadId)), lastReadId };
  }

  /**
   * Groups the newest notifications by group_key (a post's likes in a day, a day's follows), Mastodon
   * 4.3 style. Scans a bounded window of rows, then counts each group exactly from its own index.
   * A group cut by the page edge can show again on the next page with its older members; apps merge
   * by group_key, as Mastodon's clients do.
   */
  async grouped(
    account: string,
    options: ListOptions = {}
  ): Promise<{ groups: NotificationGroupView[]; nextMaxId: string | null; lastReadId: string }> {
    const limit = clampLimit(options.limit);
    const values: unknown[] = [];
    const where = this.where(account, { ...options, minId: undefined }, values);
    const scan = limit * GROUP_SCAN_FACTOR;
    const res = await this.pool.query<NotificationRow>(
      `SELECT ${COLUMNS} FROM pod_notifications WHERE ${where} ORDER BY id DESC LIMIT ${scan}`,
      values
    );
    const lastReadId = await this.getMarker(account);
    const order: string[] = [];
    const byKey = new Map<string, NotificationRow[]>();
    let consumedMin: string | null = null;
    for (const row of res.rows) {
      if (!byKey.has(row.group_key)) {
        if (order.length >= limit) break;
        order.push(row.group_key);
        byKey.set(row.group_key, []);
      }
      byKey.get(row.group_key)!.push(row);
      consumedMin = row.id;
    }
    if (order.length === 0) return { groups: [], nextMaxId: null, lastReadId };

    const countValues: unknown[] = [account, order, lastReadId];
    const excluded = exclusionSql(options.exclude, countValues);
    const counts = await this.pool.query<{ group_key: string; total: string; unread: string }>(
      `SELECT group_key, count(*)::text AS total, count(*) FILTER (WHERE id > $3::bigint)::text AS unread
         FROM pod_notifications WHERE account = $1 AND group_key = ANY($2::text[])${excluded ? ` AND ${excluded}` : ''}
         GROUP BY group_key`,
      countValues
    );
    const countBy = new Map(counts.rows.map(r => [r.group_key, r]));

    const groups = order.map(key => {
      const rows = byKey.get(key)!;
      const head = rows[0]!;
      const seen = new Set<string>();
      const sample: NotificationGroupView['sample_accounts'] = [];
      for (const r of rows) {
        const k = r.actor_uri ?? r.actor_did ?? '';
        if (!k || seen.has(k)) continue;
        seen.add(k);
        sample.push({ uri: r.actor_uri, did: r.actor_did, handle: r.actor_handle });
        if (sample.length >= SAMPLE_ACCOUNTS) break;
      }
      const c = countBy.get(key);
      return {
        group_key: key,
        type: head.kind,
        notifications_count: Number(c?.total ?? rows.length),
        unread_count: Number(c?.unread ?? 0),
        most_recent_notification_id: head.id,
        page_min_id: rows[rows.length - 1]!.id,
        page_max_id: head.id,
        latest_page_notification_at: new Date(head.created_at).toISOString(),
        sample_accounts: sample,
        subject:
          head.subject_uri || head.subject_at_uri ? { uri: head.subject_uri, at_uri: head.subject_at_uri } : null,
        status: head.status_uri || head.excerpt ? { uri: head.status_uri, excerpt: head.excerpt } : null,
        emoji: head.emoji ? { name: head.emoji, url: head.emoji_url } : null
      };
    });
    const exhausted = res.rows.length < scan && consumedMin === res.rows[res.rows.length - 1]?.id;
    return { groups, nextMaxId: exhausted ? null : consumedMin, lastReadId };
  }

  /**
   * New posts from accounts the account gets alerts from, for Stories: the newest `perSubject` of each person
   * within `sinceHours`, people with the newest post first, at most `people`.
   */
  async recentStatuses(
    account: string,
    options: { sinceHours: number; people: number; perSubject: number; exclude?: Exclusions }
  ): Promise<NotificationRow[]> {
    const values: unknown[] = [account, Math.max(1, Math.min(168, options.sinceHours))];
    const excluded = exclusionSql(options.exclude, values);
    const res = await this.pool.query<NotificationRow>(
      `SELECT ${COLUMNS} FROM (
         SELECT *, row_number() OVER (PARTITION BY COALESCE(actor_uri, actor_did) ORDER BY id DESC) AS n
           FROM pod_notifications
          WHERE account = $1 AND kind = 'status' AND created_at > now() - make_interval(hours => $2::int)
                ${excluded ? `AND ${excluded}` : ''}
          ORDER BY id DESC LIMIT 2000
       ) t WHERE n <= ${Math.max(1, Math.min(20, options.perSubject))} ORDER BY id DESC`,
      values
    );
    const people: string[] = [];
    const out: NotificationRow[] = [];
    for (const row of res.rows) {
      const who = row.actor_uri ?? row.actor_did ?? '';
      if (!people.includes(who)) {
        if (people.length >= options.people) continue;
        people.push(who);
      }
      out.push(row);
    }
    return out;
  }

  async dismiss(account: string, id: string): Promise<boolean> {
    const res = await this.pool.query('DELETE FROM pod_notifications WHERE account = $1 AND id = $2::bigint', [
      account,
      id
    ]);
    return (res.rowCount ?? 0) > 0;
  }

  async dismissGroup(account: string, groupKey: string): Promise<number> {
    const res = await this.pool.query('DELETE FROM pod_notifications WHERE account = $1 AND group_key = $2', [
      account,
      groupKey
    ]);
    return res.rowCount ?? 0;
  }

  async clear(account: string): Promise<number> {
    const res = await this.pool.query('DELETE FROM pod_notifications WHERE account = $1', [account]);
    return res.rowCount ?? 0;
  }

  /**
   * Records a canonical intent and its notifications in one transaction. `duplicate` when the
   * intent was already recorded: nothing is written twice, and the sidecar gets its 409.
   */
  async recordIntent(
    intentId: string,
    perAccount: { account: string; drafts: NotificationDraft[] }[],
    created?: CreatedNotification[]
  ): Promise<{ duplicate: boolean; recipients: number }> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const claim = await client.query<{ recipients: number }>(
        `INSERT INTO pod_notification_intents (intent_id, recipients) VALUES ($1, $2)
         ON CONFLICT (intent_id) DO NOTHING RETURNING recipients`,
        [intentId, perAccount.length]
      );
      if ((claim.rowCount ?? 0) === 0) {
        await client.query('ROLLBACK');
        // On the checked-out client: the pool may have no other connection free.
        const prior = await client.query<{ recipients: number }>(
          'SELECT recipients FROM pod_notification_intents WHERE intent_id = $1',
          [intentId]
        );
        return { duplicate: true, recipients: Number(prior.rows[0]?.recipients ?? 0) };
      }
      const rows: CreatedNotification[] = [];
      for (const { account, drafts } of perAccount) await this.insert(account, drafts, client, rows);
      await client.query('COMMIT');
      // Only once committed: a rolled-back intent pushes nothing.
      created?.push(...rows);
      return { duplicate: false, recipients: perAccount.length };
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  }

  /** Deletes notifications and intent receipts older than the retention, in bounded batches. */
  async prune(retentionDays: number, batch = 5000): Promise<number> {
    const client = await this.pool.connect();
    let total = 0;
    try {
      const lock = await client.query<{ ok: boolean }>('SELECT pg_try_advisory_lock($1) AS ok', [RETENTION_LOCK]);
      if (!lock.rows[0]?.ok) return 0;
      try {
        for (const table of ['pod_notifications', 'pod_notification_intents']) {
          const key = table === 'pod_notifications' ? 'id' : 'intent_id';
          for (let i = 0; i < 200; i += 1) {
            const res = await client.query(
              `DELETE FROM ${table} WHERE ${key} IN (
                 SELECT ${key} FROM ${table} WHERE created_at < now() - ($1::int * interval '1 day') LIMIT ${batch}
               )`,
              [retentionDays]
            );
            total += res.rowCount ?? 0;
            if ((res.rowCount ?? 0) < batch) break;
          }
        }
      } finally {
        await client.query('SELECT pg_advisory_unlock($1)', [RETENTION_LOCK]);
      }
    } finally {
      client.release();
    }
    return total;
  }
}
