/**
 * Stories from other apps and servers while they are up, in Postgres: one row each, whoever here may see it.
 *
 * The sidecar reads each network's formats into one shape and sends them (POST /api/internal/stories). Nothing of
 * them goes into a Pod: they belong to their author, and are gone when they are over or their author takes them down.
 */
import { newTid, STORY_WARNINGS, type StoryWarning } from '../lib/stories.mts';
import { alertDid, alertUri } from './alerts-store.mts';
import type { PoolLike } from './notifications-store.mts';
import type { People } from './stories-store.mts';

/** A story as the sidecar sends it. */
export interface OutsideStory {
  /** Its at:// address, or the one it has on its own server. */
  uri: string;
  /** The author: an address, or for someone known only on ATProto their DID. */
  author: string;
  /** Their ATProto identity, where the story came from there. */
  did: string | null;
  type: 'image' | 'video';
  /** Where the file is on its own server. */
  media: string;
  mediaType: string | null;
  alt: string;
  text: string;
  warning: StoryWarning | null;
  /** Null where its format doesn't say. */
  seconds: number | null;
  width: number | null;
  height: number | null;
  createdAt: string;
  expiresAt: string;
}

/** `id` is made here: a TID, like that of a story posted here. */
export type KeptStory = OutsideStory & { id: string };

/** The most one person can have up; past it the newest stay. */
const MAX_PER_AUTHOR = 100;
/** The most stories in one read. */
const MAX_ROWS = 3000;
const SCHEMA_LOCK = 734_221_913;

export const OUTSIDE_STORIES_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS pod_outside_stories (
  id TEXT PRIMARY KEY,
  uri TEXT NOT NULL UNIQUE,
  author TEXT NOT NULL,
  did TEXT,
  story JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS pod_outside_stories_author ON pod_outside_stories (author, created_at);
CREATE INDEX IF NOT EXISTS pod_outside_stories_did ON pod_outside_stories (did, created_at);
CREATE INDEX IF NOT EXISTS pod_outside_stories_expires ON pod_outside_stories (expires_at);
`;

const text = (value: unknown, max: number) => (typeof value === 'string' ? value.slice(0, max) : '');
const number = (value: unknown) => (typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : null);
const date = (value: unknown) =>
  typeof value === 'string' && !Number.isNaN(Date.parse(value)) ? new Date(value).toISOString() : null;

/** A story from the sidecar's request, or null when it isn't one. */
export function outsideStoryOf(value: unknown): OutsideStory | null {
  const row = (value && typeof value === 'object' ? value : {}) as Record<string, unknown>;
  const did = alertDid(row.author);
  const author = did ?? (alertUri(row.author) ? (row.author as string) : null);
  const createdAt = date(row.createdAt);
  const expiresAt = date(row.expiresAt);
  const { uri, type } = row;
  if (typeof uri !== 'string' || uri.length === 0 || uri.length > 2048 || !author || !createdAt || !expiresAt)
    return null;
  if ((type !== 'image' && type !== 'video') || !alertUri(row.media)) return null;
  return {
    uri,
    author,
    did,
    type,
    media: row.media as string,
    mediaType: typeof row.mediaType === 'string' ? row.mediaType.slice(0, 100) : null,
    alt: text(row.alt, 4000),
    text: text(row.text, 2000),
    warning: STORY_WARNINGS.includes(row.warning as StoryWarning) ? (row.warning as StoryWarning) : null,
    seconds: number(row.seconds),
    width: number(row.width),
    height: number(row.height),
    createdAt,
    expiresAt
  };
}

type Row = Record<string, unknown>;
const keptOf = (row: Row): KeptStory => ({ ...(row.story as OutsideStory), id: String(row.id) });
const mediaOf = (rows: Row[]) => rows.map(row => String(row.media));

export class OutsideStoriesStore {
  pool: PoolLike;

  constructor(pool: PoolLike) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query('SELECT pg_advisory_lock($1)', [SCHEMA_LOCK]);
      try {
        await client.query(OUTSIDE_STORIES_SCHEMA_SQL);
      } finally {
        await client.query('SELECT pg_advisory_unlock($1)', [SCHEMA_LOCK]);
      }
    } finally {
      client.release();
    }
  }

  /** Keeps these; one that is here already is brought up to date. */
  async put(stories: OutsideStory[]): Promise<void> {
    if (stories.length === 0) return;
    const rows = [...new Map(stories.map(story => [story.uri, story])).values()].map(story => ({
      id: newTid(),
      story
    }));
    await this.pool.query(
      `INSERT INTO pod_outside_stories (id, uri, author, did, story, created_at, expires_at)
       SELECT one->>'id', one->'story'->>'uri', one->'story'->>'author', one->'story'->>'did', one->'story',
              (one->'story'->>'createdAt')::timestamptz, (one->'story'->>'expiresAt')::timestamptz
         FROM jsonb_array_elements($1::jsonb) AS one
       ON CONFLICT (uri) DO UPDATE SET story = EXCLUDED.story, created_at = EXCLUDED.created_at,
                                       expires_at = EXCLUDED.expires_at, received_at = now()
        WHERE pod_outside_stories.author = EXCLUDED.author`,
      [JSON.stringify(rows)]
    );
    await this.pool.query(
      `DELETE FROM pod_outside_stories WHERE id IN (
         SELECT id FROM (SELECT id, row_number() OVER (PARTITION BY author ORDER BY created_at DESC, id DESC) AS place
                           FROM pod_outside_stories WHERE author = ANY($1::text[])) AS placed
          WHERE place > ${MAX_PER_AUTHOR})`,
      [[...new Set(stories.map(({ author }) => author))]]
    );
  }

  /**
   * What an ATProto account has up, as just read from its own repo: anything else of theirs is over. One that came in
   * the last minute stays, since the reading can be older. Answers the files that aren't needed any more.
   */
  async replace(did: string, stories: OutsideStory[]): Promise<string[]> {
    const { rows } = await this.pool.query(
      `DELETE FROM pod_outside_stories
        WHERE did = $1 AND uri <> ALL($2::text[]) AND received_at < now() - interval '1 minute'
        RETURNING story->>'media' AS media`,
      [did, stories.map(({ uri }) => uri)]
    );
    await this.put(stories);
    return mediaOf(rows);
  }

  /** The author (an address or a DID) took this story down, or without `uri` everything. Answers the files. */
  async remove(author: string, uri: string | null = null): Promise<string[]> {
    const { rows } = await this.pool.query(
      `DELETE FROM pod_outside_stories WHERE (author = $1 OR did = $1) AND ($2::text IS NULL OR uri = $2)
        RETURNING story->>'media' AS media`,
      [author, uri]
    );
    return mediaOf(rows);
  }

  /** This story of the author's, with the same file's records in other formats: an app can write one in several. */
  async sameAs(id: string, author: string): Promise<KeptStory[]> {
    const { rows } = await this.pool.query(
      `SELECT other.id, other.story FROM pod_outside_stories AS one
         JOIN pod_outside_stories AS other
           ON other.author = one.author AND other.story->>'media' = one.story->>'media'
          AND (other.id = one.id OR split_part(other.uri, '/', 4) <> split_part(one.uri, '/', 4))
        WHERE one.id = $1 AND one.author = $2`,
      [id, author]
    );
    return rows.map(keptOf);
  }

  /** The live stories of these people, newest `people` of them, as in StoriesStore.liveOf. */
  async liveOf(
    of: People,
    {
      followed = null,
      except = [],
      people = 100
    }: { followed?: People | null; except?: string[]; people?: number } = {}
  ): Promise<KeptStory[]> {
    if (of.uris.length + of.dids.length === 0) return [];
    const { rows } = await this.pool.query(
      `WITH up AS (
         SELECT id, story, author, created_at FROM pod_outside_stories
          WHERE (author = ANY($1::text[]) OR did = ANY($2::text[]))
            AND ($3::text[] IS NULL OR author = ANY($3) OR did = ANY($4::text[]))
            AND author <> ALL($5::text[]) AND COALESCE(did, '') <> ALL($5)
            AND expires_at > now()
       ), latest AS (
         SELECT author FROM up GROUP BY author ORDER BY max(created_at) DESC LIMIT $6
       )
       SELECT id, story FROM up WHERE author IN (SELECT author FROM latest) ORDER BY created_at DESC LIMIT ${MAX_ROWS}`,
      [of.uris, of.dids, followed?.uris ?? null, followed?.dids ?? null, except, people]
    );
    return rows.map(keptOf).reverse();
  }

  /** Drops those that are over. Answers their files. */
  async prune(): Promise<string[]> {
    const { rows } = await this.pool.query(
      `DELETE FROM pod_outside_stories WHERE expires_at <= now() RETURNING story->>'media' AS media`
    );
    return mediaOf(rows);
  }
}
