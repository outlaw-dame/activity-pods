/**
 * Which Pods open with the sign-in of another Pod on this server (services/login-identities.service.mts), in Postgres.
 *
 * `making`: the Pod is being created. Such a row opens nothing, so a name that someone else gets meanwhile is never
 * theirs. `request` is a random mark that the new account keeps too: when the server stopped halfway, it tells their Pod
 * from someone else's (settle in services/login-identities.service.mts). `own_sign_in`: the Pod had an email and password before it was brought in, and keeps them.
 *
 * One level only: a Pod that opens others is never opened by another. A lock around every new row keeps it so.
 */
import type { PoolLike } from './notifications-store.mts';

export interface IdentityRow {
  identity: string;
  login: string;
  own_sign_in: boolean;
}
export interface UnfinishedRow {
  identity: string;
  login: string;
  request: string | null;
  /** So old that nothing can still be making it. */
  over: boolean;
}
export type AddAnswer = 'added' | 'full' | 'taken';

const SCHEMA_LOCK = 734_221_947;
const ADD_LOCK = 734_221_948;

export const LOGIN_IDENTITIES_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS pod_login_identities (
  identity TEXT PRIMARY KEY,
  login TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('making', 'ready')),
  own_sign_in BOOLEAN NOT NULL DEFAULT false,
  request TEXT,
  added_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (identity <> login)
);
CREATE INDEX IF NOT EXISTS pod_login_identities_login ON pod_login_identities (login);
`;

export class LoginIdentitiesStore {
  pool: PoolLike;

  constructor(pool: PoolLike) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query('SELECT pg_advisory_lock($1)', [SCHEMA_LOCK]);
      try {
        await client.query(LOGIN_IDENTITIES_SCHEMA_SQL);
      } finally {
        await client.query('SELECT pg_advisory_unlock($1)', [SCHEMA_LOCK]);
      }
    } finally {
      client.release();
    }
  }

  /** The Pods that open with this one's sign-in, oldest first. */
  async ofLogin(login: string): Promise<IdentityRow[]> {
    const { rows } = await this.pool.query<IdentityRow>(
      `SELECT identity, login, own_sign_in FROM pod_login_identities WHERE login = $1 AND state = 'ready'
        ORDER BY added_at, identity`,
      [login]
    );
    return rows;
  }

  async find(identity: string): Promise<IdentityRow | null> {
    const { rows } = await this.pool.query<IdentityRow>(
      `SELECT identity, login, own_sign_in FROM pod_login_identities WHERE identity = $1 AND state = 'ready'`,
      [identity]
    );
    return rows[0] ?? null;
  }

  /** `most`: how many Pods one sign-in may open, its own included. */
  async add(
    login: string,
    identity: string,
    most: number,
    row: { state: 'making'; ownSignIn: false; request: string } | { state: 'ready'; ownSignIn: boolean }
  ): Promise<AddAnswer> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock($1)', [ADD_LOCK]);
      const { rows } = await client.query<{ identity: string; login: string }>(
        'SELECT identity, login FROM pod_login_identities WHERE identity = ANY($1) OR login = ANY($1)',
        [[login, identity]]
      );
      let answer: AddAnswer = 'added';
      if (rows.some(one => one.identity === login || one.identity === identity || one.login === identity))
        answer = 'taken';
      else if (rows.length + 1 >= most) answer = 'full';
      else {
        await client.query(
          'INSERT INTO pod_login_identities (identity, login, state, own_sign_in, request) VALUES ($1, $2, $3, $4, $5)',
          [identity, login, row.state, row.ownSignIn, row.state === 'making' ? row.request : null]
        );
      }
      await client.query('COMMIT');
      return answer;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  }

  /** What a stopped server may have left half made: for this sign-in, or for all. */
  async unfinished(login: string | null): Promise<UnfinishedRow[]> {
    const { rows } = await this.pool.query<UnfinishedRow>(
      `SELECT identity, login, request, added_at < now() - interval '1 hour' AS over FROM pod_login_identities
        WHERE state = 'making' AND added_at < now() - interval '5 minutes' AND ($1::text IS NULL OR login = $1)
        ORDER BY added_at LIMIT 100`,
      [login]
    );
    return rows;
  }

  /** The Pod exists now. False when the row is gone. */
  async ready(login: string, identity: string): Promise<boolean> {
    const { rowCount } = await this.pool.query(
      `UPDATE pod_login_identities SET state = 'ready', request = NULL WHERE login = $1 AND identity = $2`,
      [login, identity]
    );
    return Boolean(rowCount);
  }

  async remove(login: string, identity: string): Promise<void> {
    await this.pool.query('DELETE FROM pod_login_identities WHERE login = $1 AND identity = $2', [login, identity]);
  }

  async forget(account: string): Promise<void> {
    await this.pool.query('DELETE FROM pod_login_identities WHERE identity = $1 OR login = $1', [account]);
  }
}
