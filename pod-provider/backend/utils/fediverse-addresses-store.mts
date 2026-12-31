/**
 * Which accounts use an address on a domain of their own, in the Pod's Postgres.
 *
 * `wanted`: being set up; WebFinger already answers for it, because the check from outside needs that answer.
 * `active`: the account's address. `former`: used before; it goes on leading to the account, under its present address.
 */
import type { PoolLike } from './notifications-store.mts';

export type AddressState = 'wanted' | 'active' | 'former';
export interface AddressRow {
  account: string;
  username: string;
  domain: string;
  state: AddressState;
  failing_since: Date | string | null;
}

const SCHEMA_LOCK = 734_221_931;
/** Domains one account can be setting up or have used; the oldest give way. */
const MAX_DOMAINS = 20;

export const FEDIVERSE_ADDRESSES_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS pod_fediverse_addresses (
  account TEXT NOT NULL,
  username TEXT NOT NULL,
  domain TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('wanted', 'active', 'former')),
  changed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  checked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  failing_since TIMESTAMPTZ,
  PRIMARY KEY (account, domain)
);
CREATE UNIQUE INDEX IF NOT EXISTS pod_fediverse_addresses_active ON pod_fediverse_addresses (account) WHERE state = 'active';
CREATE INDEX IF NOT EXISTS pod_fediverse_addresses_name ON pod_fediverse_addresses (lower(username));
`;

const COLUMNS = 'account, username, domain, state, failing_since';

export class FediverseAddressesStore {
  pool: PoolLike;

  constructor(pool: PoolLike) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query('SELECT pg_advisory_lock($1)', [SCHEMA_LOCK]);
      try {
        await client.query(FEDIVERSE_ADDRESSES_SCHEMA_SQL);
      } finally {
        await client.query('SELECT pg_advisory_unlock($1)', [SCHEMA_LOCK]);
      }
    } finally {
      client.release();
    }
  }

  async active(account: string): Promise<AddressRow | null> {
    const { rows } = await this.pool.query<AddressRow>(
      `SELECT ${COLUMNS} FROM pod_fediverse_addresses WHERE account = $1 AND state = 'active'`,
      [account]
    );
    return rows[0] ?? null;
  }

  /** Every row of the account with this name: what WebFinger needs to answer. Names are unique on a server. */
  async ofName(username: string): Promise<AddressRow[]> {
    const { rows } = await this.pool.query<AddressRow>(
      `SELECT ${COLUMNS} FROM pod_fediverse_addresses WHERE lower(username) = lower($1)`,
      [username]
    );
    return rows;
  }

  /** Starts setting a domain up, also one used before. One that is in use stays as it is. */
  async want(account: string, username: string, domain: string): Promise<void> {
    await this.pool.query(
      `INSERT INTO pod_fediverse_addresses (account, username, domain, state) VALUES ($1, $2, $3, 'wanted')
       ON CONFLICT (account, domain) DO UPDATE SET changed_at = now(),
         state = CASE WHEN pod_fediverse_addresses.state = 'active' THEN 'active' ELSE 'wanted' END`,
      [account, username, domain]
    );
    await this.pool.query(
      `DELETE FROM pod_fediverse_addresses WHERE account = $1 AND state <> 'active' AND domain NOT IN (
         SELECT domain FROM pod_fediverse_addresses WHERE account = $1
          ORDER BY (state = 'active') DESC, changed_at DESC LIMIT ${MAX_DOMAINS})`,
      [account]
    );
  }

  /** Makes a domain the account's address; null goes back to this server's name. */
  async use(account: string, domain: string | null): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        `UPDATE pod_fediverse_addresses SET state = 'former', changed_at = now(), failing_since = NULL
          WHERE account = $1 AND state = 'active' AND domain IS DISTINCT FROM $2`,
        [account, domain]
      );
      if (domain) {
        await client.query(
          `UPDATE pod_fediverse_addresses SET state = 'active', changed_at = now(), checked_at = now(), failing_since = NULL
            WHERE account = $1 AND domain = $2`,
          [account, domain]
        );
      }
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  }

  /** Addresses not looked at for a day. Taking them marks them as looked at, so two servers never take the same one. */
  async due(limit: number): Promise<AddressRow[]> {
    const { rows } = await this.pool.query<AddressRow>(
      `UPDATE pod_fediverse_addresses SET checked_at = now() WHERE (account, domain) IN (
         SELECT account, domain FROM pod_fediverse_addresses
          WHERE state = 'active' AND checked_at < now() - interval '1 day'
          ORDER BY checked_at LIMIT $1 FOR UPDATE SKIP LOCKED)
       RETURNING ${COLUMNS}`,
      [limit]
    );
    return rows;
  }

  /** Keeps since when a domain has stopped leading here; returns that time, or null when it does lead here. */
  async looked(account: string, domain: string, ok: boolean): Promise<Date | null> {
    const { rows } = await this.pool.query<AddressRow>(
      `UPDATE pod_fediverse_addresses SET failing_since = CASE WHEN $3 THEN NULL ELSE COALESCE(failing_since, now()) END
        WHERE account = $1 AND domain = $2 AND state = 'active' RETURNING ${COLUMNS}`,
      [account, domain, ok]
    );
    const since = rows[0]?.failing_since;
    return since ? new Date(since) : null;
  }

  async forget(account: string): Promise<void> {
    await this.pool.query('DELETE FROM pod_fediverse_addresses WHERE account = $1', [account]);
  }
}
