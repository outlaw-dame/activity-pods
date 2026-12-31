/**
 * Where bringing in old fediverse posts stands (services/old-posts.service.mts), in the Pod's Postgres.
 *
 * One row for each old account, and one for each of its posts. The original's address is the key, so that reading the
 * old server again never adds a post twice, not even one that was deleted here since.
 */
import type { PoolLike } from './notifications-store.mts';
import type { OldPost } from '../lib/fediverse-old-posts.mts';

export type ImportState = 'reading' | 'adding' | 'done' | 'stopped' | 'failed';
export interface ImportRow {
  account: string;
  source: string;
  state: ImportState;
  /** The page of the old outbox to read next; null for the outbox itself. */
  page: string | null;
  pages: number;
  tries: number;
  reason: string | null;
}
export interface ImportStatus extends Pick<ImportRow, 'source' | 'state' | 'reason'> {
  found: number;
  added: number;
  left_out: number;
}
export interface PostRow {
  original: string;
  post: Record<string, unknown>;
  state: 'waiting' | 'adding';
  tries: number;
}
export interface OriginalRow {
  original: string;
  likes: number | null;
  shares: number | null;
  counted_at: Date | string;
}
export type ImportChange = Partial<Pick<ImportRow, 'state' | 'page' | 'pages' | 'tries' | 'reason'>>;

const SCHEMA_LOCK = 734_221_932;

export const OLD_POSTS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS pod_old_post_imports (
  account TEXT NOT NULL,
  source TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('reading', 'adding', 'done', 'stopped', 'failed')),
  page TEXT,
  pages INTEGER NOT NULL DEFAULT 0,
  tries INTEGER NOT NULL DEFAULT 0,
  reason TEXT,
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  next_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  media_bytes BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (account, source)
);
ALTER TABLE pod_old_post_imports ADD COLUMN IF NOT EXISTS media_bytes BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS pod_old_post_imports_due ON pod_old_post_imports (next_at) WHERE state IN ('reading', 'adding');
CREATE TABLE IF NOT EXISTS pod_old_posts (
  account TEXT NOT NULL,
  original TEXT NOT NULL,
  source TEXT NOT NULL,
  published TIMESTAMPTZ NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('waiting', 'adding', 'added', 'left_out')),
  tries INTEGER NOT NULL DEFAULT 0,
  post JSONB,
  copy TEXT,
  likes INTEGER,
  shares INTEGER,
  counted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (account, original)
);
CREATE INDEX IF NOT EXISTS pod_old_posts_next ON pod_old_posts (account, source, published, original)
  WHERE state IN ('waiting', 'adding');
CREATE INDEX IF NOT EXISTS pod_old_posts_copy ON pod_old_posts (copy) WHERE copy IS NOT NULL;
CREATE INDEX IF NOT EXISTS pod_old_posts_counts ON pod_old_posts (account, source, state);
`;

const COLUMNS = 'account, source, state, page, pages, tries, reason';

export class OldPostsStore {
  pool: PoolLike;

  constructor(pool: PoolLike) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query('SELECT pg_advisory_lock($1)', [SCHEMA_LOCK]);
      try {
        await client.query(OLD_POSTS_SCHEMA_SQL);
      } finally {
        await client.query('SELECT pg_advisory_unlock($1)', [SCHEMA_LOCK]);
      }
    } finally {
      client.release();
    }
  }

  async status(account: string): Promise<ImportStatus[]> {
    const { rows } = await this.pool.query<ImportStatus>(
      `SELECT i.source, i.state, i.reason,
              count(p.original)::int AS found,
              (count(*) FILTER (WHERE p.state = 'added'))::int AS added,
              (count(*) FILTER (WHERE p.state = 'left_out'))::int AS left_out
         FROM pod_old_post_imports i
         LEFT JOIN pod_old_posts p ON p.account = i.account AND p.source = i.source
        WHERE i.account = $1
        GROUP BY i.source, i.state, i.reason, i.started_at
        ORDER BY i.started_at`,
      [account]
    );
    return rows;
  }

  /** Reads the old outbox from the top, also after a stop: what is known already is passed over. */
  async begin(account: string, source: string): Promise<void> {
    await this.pool.query(
      `INSERT INTO pod_old_post_imports (account, source, state) VALUES ($1, $2, 'reading')
       ON CONFLICT (account, source) DO UPDATE SET
         state = 'reading', page = NULL, pages = 0, tries = 0, reason = NULL, started_at = now(), next_at = now()
        WHERE pod_old_post_imports.state NOT IN ('reading', 'adding')`,
      [account, source]
    );
    // Posts that could not be added get another chance.
    await this.pool.query(
      `UPDATE pod_old_posts SET state = 'adding', tries = 0
        WHERE account = $1 AND source = $2 AND state = 'left_out' AND post IS NOT NULL`,
      [account, source]
    );
  }

  async halt(account: string, source: string): Promise<void> {
    await this.pool.query(
      `UPDATE pod_old_post_imports SET state = 'stopped' WHERE account = $1 AND source = $2 AND state IN ('reading', 'adding')`,
      [account, source]
    );
  }

  /** The import to go on with, kept from the other servers for as long as a step may take. */
  async claim(holdMs: number): Promise<ImportRow | null> {
    const { rows } = await this.pool.query<ImportRow>(
      `UPDATE pod_old_post_imports SET next_at = now() + $1 * interval '1 millisecond' WHERE (account, source) IN (
         SELECT account, source FROM pod_old_post_imports
          WHERE state IN ('reading', 'adding') AND next_at <= now()
          ORDER BY next_at LIMIT 1 FOR UPDATE SKIP LOCKED)
       RETURNING ${COLUMNS}`,
      [holdMs]
    );
    return rows[0] ?? null;
  }

  /** Keeps an import that takes long from the other servers for longer. */
  async hold(row: ImportRow, holdMs: number): Promise<void> {
    await this.pool.query(
      `UPDATE pod_old_post_imports SET next_at = now() + $3 * interval '1 millisecond' WHERE account = $1 AND source = $2`,
      [row.account, row.source, holdMs]
    );
  }

  /** How much media this import has copied. */
  async mediaBytes(account: string, source: string): Promise<number> {
    const { rows } = await this.pool.query<{ media_bytes: string }>(
      'SELECT media_bytes FROM pod_old_post_imports WHERE account = $1 AND source = $2',
      [account, source]
    );
    return Number(rows[0]?.media_bytes ?? 0);
  }

  async addMedia(account: string, source: string, bytes: number): Promise<void> {
    await this.pool.query(
      'UPDATE pod_old_post_imports SET media_bytes = media_bytes + $3 WHERE account = $1 AND source = $2',
      [account, source, bytes]
    );
  }

  /** Where a step left off. Nothing changes when the person stopped it meanwhile. */
  async leaveOff(row: ImportRow, change: ImportChange, waitMs: number): Promise<void> {
    const now = { ...row, ...change };
    await this.pool.query(
      `UPDATE pod_old_post_imports SET state = $4, page = $5, pages = $6, tries = $7, reason = $8,
              next_at = now() + $9 * interval '1 millisecond'
        WHERE account = $1 AND source = $2 AND state = $3`,
      [row.account, row.source, row.state, now.state, now.page, now.pages, now.tries, now.reason, waitMs]
    );
  }

  async known(account: string, originals: string[]): Promise<Set<string>> {
    const { rows } = await this.pool.query<{ original: string }>(
      'SELECT original FROM pod_old_posts WHERE account = $1 AND original = ANY($2)',
      [account, originals]
    );
    return new Set(rows.map(row => row.original));
  }

  async keep(account: string, source: string, posts: OldPost[]): Promise<void> {
    if (posts.length === 0) return;
    await this.pool.query(
      `INSERT INTO pod_old_posts (account, source, original, published, post, likes, shares, state)
       SELECT $1, $2, p.original, p.published, p.post, p.likes, p.shares,
              CASE WHEN p.post IS NULL THEN 'left_out' ELSE 'waiting' END
         FROM jsonb_to_recordset($3::jsonb) AS p(original text, published timestamptz, post jsonb, likes int, shares int)
       ON CONFLICT (account, original) DO NOTHING`,
      // An absent post is left out of the JSON, so that it is NULL and not a JSON null.
      [account, source, JSON.stringify(posts.map(({ post, ...rest }) => (post ? { ...rest, post } : rest)))]
    );
  }

  /** The oldest posts not added yet: a reply comes after what it replies to. */
  async next(account: string, source: string, limit: number): Promise<PostRow[]> {
    const { rows } = await this.pool.query<PostRow>(
      `SELECT original, post, state, tries FROM pod_old_posts
        WHERE account = $1 AND source = $2 AND state IN ('waiting', 'adding')
        ORDER BY published, original LIMIT $3`,
      [account, source, limit]
    );
    return rows;
  }

  async trying(account: string, original: string): Promise<void> {
    await this.pool.query(
      `UPDATE pod_old_posts SET state = 'adding', tries = tries + 1 WHERE account = $1 AND original = $2`,
      [account, original]
    );
  }

  /** Tried too often: left out until the person starts the import again. */
  async passOver(account: string, original: string): Promise<void> {
    await this.pool.query(`UPDATE pod_old_posts SET state = 'left_out' WHERE account = $1 AND original = $2`, [
      account,
      original
    ]);
  }

  /** The post is dealt with: `copy` is its address here, or null when it was left out. */
  async settle(account: string, original: string, copy: string | null): Promise<void> {
    await this.pool.query(
      `UPDATE pod_old_posts SET state = CASE WHEN $3::text IS NULL THEN 'left_out' ELSE 'added' END, copy = $3, post = NULL
        WHERE account = $1 AND original = $2`,
      [account, original, copy]
    );
  }

  async copyOf(account: string, original: string): Promise<string | null> {
    const { rows } = await this.pool.query<{ copy: string | null }>(
      'SELECT copy FROM pod_old_posts WHERE account = $1 AND original = $2',
      [account, original]
    );
    return rows[0]?.copy ?? null;
  }

  /** The post that `copy` was made from, with the numbers its server gave when it was read. */
  async originalOf(copy: string): Promise<OriginalRow | null> {
    const { rows } = await this.pool.query<OriginalRow>(
      `SELECT original, likes, shares, counted_at FROM pod_old_posts WHERE copy = $1 LIMIT 1`,
      [copy]
    );
    return rows[0] ?? null;
  }

  async forget(account: string): Promise<void> {
    await this.pool.query('DELETE FROM pod_old_post_imports WHERE account = $1', [account]);
    await this.pool.query('DELETE FROM pod_old_posts WHERE account = $1', [account]);
  }
}
