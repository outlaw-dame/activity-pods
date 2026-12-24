/**
 * Follow requests this Pod's accounts have sent and that are not answered yet, beside the notification list in
 * Postgres. ActivityPub keeps no record of them: a Follow of an account that approves followers stays in the
 * outbox until an Accept (the follow is then in `following`) or a Reject arrives, and nothing says it is waiting.
 * So an app could not tell "Requested" from "Follow" once its page was reopened.
 *
 * One row per account and target. It is written when the account's outbox posts a Follow, and removed when the
 * follow is recorded (an Accept), when the target answers with a Reject, or when the account undoes the Follow.
 * A row older than MAX_AGE_DAYS counts as answered, because a server that never answers should not keep a
 * request on screen forever.
 */
import type { PoolLike } from './notifications-store.mts';

export const MAX_AGE_DAYS = 90;
const SCHEMA_LOCK = 734_221_905;
const MAX_URI = 2048;

export const FOLLOW_REQUESTS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS pod_follow_requests (
  account TEXT NOT NULL,
  target TEXT NOT NULL,
  follow_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (account, target)
);
CREATE INDEX IF NOT EXISTS pod_follow_requests_follow ON pod_follow_requests (follow_id) WHERE follow_id IS NOT NULL;
`;

export interface FollowRequestRow {
  target: string;
  followId: string | null;
  createdAt: string;
}

/** An https URI no longer than the store keeps, or null. */
export function requestUri(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > MAX_URI) return null;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password ? value : null;
  } catch {
    return null;
  }
}

export class FollowRequestsStore {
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
            await client.query(FOLLOW_REQUESTS_SCHEMA_SQL);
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

  /** Records a sent Follow; a newer Follow of the same target replaces the older one. */
  async put(account: string, target: string, followId: string | null): Promise<void> {
    await this.pool.query(
      `INSERT INTO pod_follow_requests (account, target, follow_id) VALUES ($1, $2, $3)
       ON CONFLICT (account, target) DO UPDATE SET follow_id = EXCLUDED.follow_id, created_at = now()`,
      [account, target, followId]
    );
  }

  /** The account's unanswered request to the target, if any and not older than MAX_AGE_DAYS. */
  async get(account: string, target: string): Promise<FollowRequestRow | null> {
    const res = await this.pool.query(
      `SELECT target, follow_id, created_at FROM pod_follow_requests
        WHERE account = $1 AND target = $2 AND created_at > now() - make_interval(days => $3)`,
      [account, target, MAX_AGE_DAYS]
    );
    const row = res.rows[0] as { target: string; follow_id: string | null; created_at: Date | string } | undefined;
    return row
      ? { target: row.target, followId: row.follow_id, createdAt: new Date(row.created_at).toISOString() }
      : null;
  }

  /** Forgets the request: answered, undone or followed. */
  async remove(account: string, target: string): Promise<void> {
    await this.pool.query('DELETE FROM pod_follow_requests WHERE account = $1 AND target = $2', [account, target]);
  }

  /** Forgets the request whose Follow an Undo names by id. */
  async removeByFollowId(account: string, followId: string): Promise<void> {
    await this.pool.query('DELETE FROM pod_follow_requests WHERE account = $1 AND follow_id = $2', [account, followId]);
  }

  /** Forgets the request a Reject answered, by the Follow's id, only when the Reject came from its target. */
  async removeAnswered(account: string, target: string, followId: string | null): Promise<void> {
    await this.pool.query(
      `DELETE FROM pod_follow_requests WHERE account = $1 AND target = $2
         AND ($3::text IS NULL OR follow_id IS NULL OR follow_id = $3)`,
      [account, target, followId]
    );
  }
}
