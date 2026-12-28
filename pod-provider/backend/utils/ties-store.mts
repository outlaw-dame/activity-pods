/**
 * Whom an account interacts with most, for the people in its Stories: a few points for each like, repost, reply,
 * quote, mention or message it sends to someone, on either network, added up by day.
 *
 * Someone is close when that happened on several different days of the last month, so one busy evening isn't enough.
 * It is made from what the account did itself, never from what others did to it. Only the account's own Stories read
 * it, nobody is told, and it is gone after a month.
 */
import type { NotificationKind } from './notifications-classifier.mts';
import type { PoolLike } from './notifications-store.mts';

const POINTS: Partial<Record<NotificationKind, number>> = {
  reply: 3,
  quote: 3,
  mention: 3,
  direct: 3,
  reblog: 2,
  favourite: 1,
  reaction: 1
};
/** The most one day counts for one person. */
const DAY_POINTS = 5;
const DAYS = 30;
/** What makes someone close: this many points, on this many different days. */
const CLOSE_POINTS = 6;
const CLOSE_DAYS = 3;
/** The most people who are close at once: those with the most points. */
export const MAX_CLOSE = 30;

const SCHEMA_LOCK = 734_221_912;

export const TIES_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS pod_ties (
  account TEXT NOT NULL,
  person TEXT NOT NULL,
  day DATE NOT NULL,
  points SMALLINT NOT NULL,
  PRIMARY KEY (account, person, day)
);
CREATE INDEX IF NOT EXISTS pod_ties_day ON pod_ties (day);
`;

export class TiesStore {
  pool: PoolLike;

  constructor(pool: PoolLike) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query('SELECT pg_advisory_lock($1)', [SCHEMA_LOCK]);
      try {
        await client.query(TIES_SCHEMA_SQL);
      } finally {
        await client.query('SELECT pg_advisory_unlock($1)', [SCHEMA_LOCK]);
      }
    } finally {
      client.release();
    }
  }

  /** `account` did something of this kind to `person`, an address or a DID. Kinds that aren't an interaction, like a follow, add nothing. */
  async add(account: string, person: string, kind: NotificationKind): Promise<void> {
    const points = POINTS[kind];
    if (!points || account === person) return;
    await this.pool.query(
      `INSERT INTO pod_ties (account, person, day, points) VALUES ($1, $2, current_date, $3)
       ON CONFLICT (account, person, day) DO UPDATE SET points = LEAST(${DAY_POINTS}, pod_ties.points + EXCLUDED.points)
        WHERE pod_ties.points < ${DAY_POINTS}`,
      [account, person, points]
    );
  }

  /** The people the account is close to, the closest first. */
  async close(account: string): Promise<string[]> {
    const { rows } = await this.pool.query<{ person: string }>(
      `SELECT person FROM pod_ties WHERE account = $1 AND day > current_date - ${DAYS}
        GROUP BY person HAVING count(*) >= ${CLOSE_DAYS} AND sum(points) >= ${CLOSE_POINTS}
        ORDER BY sum(points) DESC, max(day) DESC LIMIT ${MAX_CLOSE}`,
      [account]
    );
    return rows.map(row => row.person);
  }

  async prune(): Promise<void> {
    await this.pool.query(`DELETE FROM pod_ties WHERE day <= current_date - ${DAYS}`);
  }
}
