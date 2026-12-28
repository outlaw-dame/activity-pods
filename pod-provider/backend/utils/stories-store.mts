/**
 * The clock and the shared index of stories that are up (lib/stories.mts), in Postgres.
 *
 * The author's own copy is in their Pod and moves with it; a row here lasts only as long as the story is up. It is
 * what lets one server find the live stories of the people someone follows in one read, and take every story down on
 * time, whether or not its author is online. `next_at` is when a row next needs work: sending it, or taking it down.
 * A server claims a row for a short while before it works on it, so several can share the work.
 */
import type { AtBlob, Story } from '../lib/stories.mts';
import type { PoolLike } from './notifications-store.mts';

/**
 * posting: being written to ATProto; seen by nobody yet. live: up. ending: being taken down on both networks.
 */
export type StoryState = 'posting' | 'live' | 'ending';

/** One follower's address on each server that got the story, to take it down from the same servers. */
export interface StoryTarget {
  actorUri: string;
  inboxUrl: string;
  sharedInboxUrl?: string;
  targetDomain: string;
}

export interface StoryRow {
  story: Story;
  state: StoryState;
  /** What a server fetches the story with. */
  key: string;
  blob: AtBlob | null;
  mediaUrl: string | null;
  /** null until the story goes to the fediverse (an empty list when no server there shows it). Kept before it goes. */
  targets: StoryTarget[] | null;
  /** Whether the author's private copy stays once the story is down. */
  keepCopy: boolean;
  attempts: number;
}

/** People, each by their address here or their ATProto identity. */
export interface People {
  uris: string[];
  dids: string[];
}

export interface LiveStory {
  story: Story;
  mediaUrl: string | null;
  mimeType: string | null;
}

const SCHEMA_LOCK = 734_221_911;
/** How long a claimed row is left alone: longer than one try at it can take. */
const LEASE_SECONDS = 300;
/**
 * When a story that is taken down is worked on: now when it was at rest (up and sent, so next due at its end), else a
 * minute from now at most. That leaves whoever is posting or sending it the time to finish, and to say so (`takeBack`,
 * `sent`), which makes it due at once.
 */
const END_AT = `CASE WHEN next_at >= expires_at THEN now()
                     ELSE GREATEST(now(), LEAST(next_at, now() + interval '1 minute')) END`;
/** A story whose posting never finished (the server stopped) is cleaned up after this. */
const POSTING_LIMIT_SECONDS = 600;

export const STORIES_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS pod_stories (
  id TEXT PRIMARY KEY,
  author TEXT NOT NULL,
  state TEXT NOT NULL,
  story JSONB NOT NULL,
  key TEXT NOT NULL,
  blob JSONB,
  media_url TEXT,
  targets JSONB,
  keep_copy BOOLEAN NOT NULL DEFAULT true,
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  next_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS pod_stories_next ON pod_stories (next_at);
CREATE INDEX IF NOT EXISTS pod_stories_author ON pod_stories (author, created_at);
CREATE INDEX IF NOT EXISTS pod_stories_did ON pod_stories ((story->>'did'));
CREATE UNIQUE INDEX IF NOT EXISTS pod_stories_file ON pod_stories (author, (story->>'file')) WHERE state <> 'ending';
CREATE TABLE IF NOT EXISTS pod_story_seen (
  account TEXT NOT NULL,
  author TEXT NOT NULL,
  seen_to TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (account, author)
);
CREATE INDEX IF NOT EXISTS pod_story_seen_to ON pod_story_seen (seen_to);
`;

type Row = Record<string, unknown>;

const LIVE_COLUMNS = `story, media_url, blob->>'mimeType' AS mime_type`;
/** The most stories in one read; past it, the newest are kept. */
const MAX_ROWS = 3000;

function liveStoryOf(row: Row): LiveStory {
  return {
    story: row.story as Story,
    mediaUrl: (row.media_url as string | null) ?? null,
    mimeType: (row.mime_type as string | null) ?? null
  };
}

function rowOf(row: Row): StoryRow {
  return {
    story: row.story as Story,
    state: row.state as StoryState,
    key: String(row.key),
    blob: (row.blob as AtBlob | null) ?? null,
    mediaUrl: (row.media_url as string | null) ?? null,
    targets: (row.targets as StoryTarget[] | null) ?? null,
    keepCopy: row.keep_copy === true,
    attempts: Number(row.attempts) || 0
  };
}

export class StoriesStore {
  pool: PoolLike;

  constructor(pool: PoolLike) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query('SELECT pg_advisory_lock($1)', [SCHEMA_LOCK]);
      try {
        await client.query(STORIES_SCHEMA_SQL);
      } finally {
        await client.query('SELECT pg_advisory_unlock($1)', [SCHEMA_LOCK]);
      }
    } finally {
      client.release();
    }
  }

  /** False when this file is a story already, up or being posted: one file is one story at a time. */
  async begin(story: Story, key: string): Promise<boolean> {
    const { rowCount } = await this.pool.query(
      `INSERT INTO pod_stories (id, author, state, story, key, created_at, expires_at, next_at)
       VALUES ($1, $2, 'posting', $3::jsonb, $4, $5, $6, now() + make_interval(secs => ${POSTING_LIMIT_SECONDS}))
       ON CONFLICT (author, (story->>'file')) WHERE state <> 'ending' DO NOTHING`,
      [story.id, story.author, JSON.stringify(story), key, story.createdAt, story.expiresAt]
    );
    return rowCount === 1;
  }

  /** The story is on ATProto: it is up, and next goes to the fediverse. False when it was taken back meanwhile. */
  async publish(id: string, blob: AtBlob, mediaUrl: string | null): Promise<boolean> {
    const { rowCount } = await this.pool.query(
      `UPDATE pod_stories SET state = 'live', blob = $2::jsonb, media_url = $3, attempts = 0, next_at = now()
        WHERE id = $1 AND state = 'posting'`,
      [id, JSON.stringify(blob), mediaUrl]
    );
    return rowCount === 1;
  }

  /**
   * Posting didn't work out, or the story was taken down meanwhile: what was written of it comes down, copy included.
   * The row is made again when the clock was already done with it, since the ATProto record can have come after that.
   */
  async takeBack(story: Story, key: string): Promise<void> {
    await this.pool.query(
      `INSERT INTO pod_stories (id, author, state, story, key, keep_copy, created_at, expires_at, next_at)
       VALUES ($1, $2, 'ending', $3::jsonb, $4, false, $5, $6, now())
       ON CONFLICT (id) DO UPDATE SET state = 'ending', keep_copy = false,
                                     attempts = pod_stories.attempts + 1, next_at = now()`,
      [story.id, story.author, JSON.stringify(story), key, story.createdAt, story.expiresAt]
    );
  }

  /**
   * The story is about to go to these servers: kept first, so that whoever takes it down knows them. False when it was
   * taken down meanwhile, and then it must not go.
   */
  async sending(id: string, targets: StoryTarget[]): Promise<boolean> {
    const { rowCount } = await this.pool.query(
      `UPDATE pod_stories
          SET targets = $2::jsonb, next_at = GREATEST(next_at, now() + interval '1 minute')
        WHERE id = $1 AND state = 'live'`,
      [id, JSON.stringify(targets)]
    );
    return rowCount === 1;
  }

  /** The story went to the fediverse: nothing more to do until it expires. False when its row is gone already. */
  async sent(id: string, targets: StoryTarget[], mediaUrl: string | null): Promise<boolean> {
    const { rowCount } = await this.pool.query(
      `UPDATE pod_stories
          SET targets = $2::jsonb, media_url = $3, attempts = 0,
              next_at = CASE WHEN state = 'live' THEN expires_at ELSE now() END
        WHERE id = $1`,
      [id, JSON.stringify(targets), mediaUrl]
    );
    return rowCount === 1;
  }

  /** Takes a story down as soon as possible. False when the author has no such story up. */
  async end(id: string, author: string, keepCopy: boolean): Promise<boolean> {
    const { rowCount } = await this.pool.query(
      `UPDATE pod_stories
          SET state = 'ending', keep_copy = keep_copy AND $3, attempts = attempts + 1,
              next_at = ${END_AT}
        WHERE id = $1 AND author = $2`,
      [id, author, keepCopy]
    );
    return rowCount === 1;
  }

  /** The account is being deleted: everything it has up comes down. */
  async endAll(author: string): Promise<void> {
    await this.pool.query(
      `UPDATE pod_stories SET state = 'ending', attempts = attempts + 1, next_at = ${END_AT} WHERE author = $1`,
      [author]
    );
  }

  /**
   * Rows whose time has come, each claimed for this server. A live one past its time, and one whose posting never
   * finished, are turned to `ending` here, so no reader sees them from then on. With `id`, only that row.
   */
  async claim(limit: number, id: string | null = null): Promise<StoryRow[]> {
    const { rows } = await this.pool.query(
      `UPDATE pod_stories AS s
          SET next_at = now() + make_interval(secs => ${LEASE_SECONDS}),
              attempts = s.attempts + 1,
              keep_copy = s.keep_copy AND s.state <> 'posting',
              state = CASE WHEN s.state = 'live' AND s.expires_at > now() THEN 'live' ELSE 'ending' END
         FROM (SELECT id FROM pod_stories
                WHERE next_at <= now() AND ($2::text IS NULL OR id = $2)
                ORDER BY next_at LIMIT $1 FOR UPDATE SKIP LOCKED) AS due
        WHERE s.id = due.id
        RETURNING s.*`,
      [limit, id]
    );
    return rows.map(rowOf);
  }

  /** The work on a claimed row failed: try again later, sooner at first. Never past a live story's end. */
  async retry(id: string, attempts: number): Promise<void> {
    const seconds = Math.min(3600, 15 * 2 ** Math.min(attempts, 10));
    await this.pool.query(
      `UPDATE pod_stories
          SET next_at = CASE WHEN state = 'live' THEN LEAST(expires_at, now() + make_interval(secs => $2))
                             ELSE now() + make_interval(secs => $2) END
        WHERE id = $1`,
      [id, seconds]
    );
  }

  /**
   * The claimed row's story is down everywhere. When something was asked of it since the claim (each ask counts
   * `attempts` up), the row stays for that.
   */
  async remove(id: string, attempts: number): Promise<void> {
    await this.pool.query('DELETE FROM pod_stories WHERE id = $1 AND attempts = $2', [id, attempts]);
  }

  /** A live story by its id, for a server that has its key. */
  async live(id: string): Promise<StoryRow | null> {
    const { rows } = await this.pool.query(
      `SELECT * FROM pod_stories WHERE id = $1 AND state = 'live' AND expires_at > now()`,
      [id]
    );
    return rows[0] ? rowOf(rows[0]) : null;
  }

  /** The story that this file is: up, still being posted, or null when it is neither. */
  async ofFile(author: string, file: string): Promise<LiveStory | 'posting' | null> {
    const { rows } = await this.pool.query(
      `SELECT ${LIVE_COLUMNS}, state FROM pod_stories
        WHERE author = $1 AND story->>'file' = $2 AND state <> 'ending' AND expires_at > now()`,
      [author, file]
    );
    if (!rows[0]) return null;
    return rows[0].state === 'posting' ? 'posting' : liveStoryOf(rows[0]);
  }

  /**
   * The live stories of those of these people who posted last, oldest story first. With `followed`, only of those who
   * are in it too; never of anyone in `except` (addresses and DIDs).
   */
  async liveOf(
    of: People,
    {
      followed = null,
      except = [],
      people = 100
    }: { followed?: People | null; except?: string[]; people?: number } = {}
  ): Promise<LiveStory[]> {
    if (of.uris.length + of.dids.length === 0) return [];
    const { rows } = await this.pool.query(
      `WITH up AS (
         SELECT ${LIVE_COLUMNS}, author, created_at FROM pod_stories
          WHERE (author = ANY($1::text[]) OR story->>'did' = ANY($2::text[]))
            AND ($3::text[] IS NULL OR author = ANY($3) OR story->>'did' = ANY($4::text[]))
            AND author <> ALL($5::text[]) AND COALESCE(story->>'did', '') <> ALL($5)
            AND state = 'live' AND expires_at > now()
       ), latest AS (
         SELECT author FROM up GROUP BY author ORDER BY max(created_at) DESC LIMIT $6
       )
       SELECT * FROM up WHERE author IN (SELECT author FROM latest) ORDER BY created_at DESC LIMIT ${MAX_ROWS}`,
      [of.uris, of.dids, followed?.uris ?? null, followed?.dids ?? null, except, people]
    );
    return rows.map(liveStoryOf).reverse();
  }

  /** Which of these ATProto records are stories posted here. */
  async postedHere(did: string, ids: string[]): Promise<Set<string>> {
    const { rows } = await this.pool.query(
      `SELECT id FROM pod_stories WHERE id = ANY($1::text[]) AND story->>'did' = $2`,
      [ids, did]
    );
    return new Set(rows.map(row => String(row.id)));
  }

  /** How many stories the author has up or on their way. */
  async count(author: string): Promise<number> {
    const { rows } = await this.pool.query<{ count: string }>(
      `SELECT count(*) AS count FROM pod_stories WHERE author = $1 AND state <> 'ending'`,
      [author]
    );
    return Number(rows[0]?.count) || 0;
  }

  /** Up to when the account has seen each author's stories. Only the account's own apps read this. */
  async seen(account: string): Promise<Map<string, number>> {
    const { rows } = await this.pool.query('SELECT author, seen_to FROM pod_story_seen WHERE account = $1', [account]);
    return new Map(rows.map(row => [String(row.author), new Date(row.seen_to as string | Date).getTime()]));
  }

  async markSeen(account: string, author: string, to: string): Promise<void> {
    await this.pool.query(
      `INSERT INTO pod_story_seen (account, author, seen_to) VALUES ($1, $2, LEAST($3::timestamptz, now()))
       ON CONFLICT (account, author) DO UPDATE SET seen_to = GREATEST(pod_story_seen.seen_to, EXCLUDED.seen_to)`,
      [account, author, to]
    );
  }

  /** What was seen matters only while the story is up. */
  async prune(): Promise<void> {
    await this.pool.query(`DELETE FROM pod_story_seen WHERE seen_to < now() - interval '2 days'`);
  }
}
