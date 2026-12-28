/**
 * Keys that people bring for a service of their own (utils/translation-own.mts, utils/ai-own.mts): one row per account
 * in Postgres, sealed. The encryption keys are derived from ATPROTO_SYNC_SECRET_KEY, which already guards the outside
 * passwords people store here.
 */
import crypto from 'crypto';
import { decryptWithKey, encryptWithKey } from '../lib/atproto-sync-secret.mts';
import type { PoolLike } from './notifications-store.mts';

/** A key per purpose, so what is sealed for one can't be opened as (or swapped with) another stored secret. */
export const ownKeyFor = (master: Buffer, purpose: string): Buffer =>
  Buffer.from(crypto.hkdfSync('sha256', master, '', purpose, 32));

/** The account is sealed in, so a row copied to another account does not open there. */
export const sealOwn = (key: Buffer, account: string, own: object): string =>
  encryptWithKey(key, JSON.stringify({ account, ...own }));

/** Null when it can't be opened: the provider's secret changed, or the row is not this account's. */
export function openOwn<Own extends object>(key: Buffer, account: string, sealed: string): Own | null {
  try {
    const { account: owner, ...own } = JSON.parse(decryptWithKey(key, sealed)) as Own & { account: string };
    return owner === account ? (own as unknown as Own) : null;
  } catch {
    return null;
  }
}

export interface OwnKeyRow<Service extends string = string> {
  service: Service;
  sealed: string;
}

export class OwnKeyStore<Service extends string = string> {
  pool: PoolLike;
  table: string;
  lock: number;
  ready: Promise<void> | null = null;

  /** `table` is written into the SQL: a name from the code, never from a request. `lock` is the table's own number. */
  constructor(pool: PoolLike, table: string, lock: number) {
    this.pool = pool;
    this.table = table;
    this.lock = lock;
  }

  /** Before each use, so a database that was away when the Pod started is found once it is back. */
  ensureSchema(): Promise<void> {
    this.ready ??= (async () => {
      const client = await this.pool.connect();
      try {
        await client.query('SELECT pg_advisory_lock($1)', [this.lock]);
        try {
          await client.query(`
CREATE TABLE IF NOT EXISTS ${this.table} (
  account TEXT PRIMARY KEY,
  service TEXT NOT NULL,
  sealed TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`);
        } finally {
          await client.query('SELECT pg_advisory_unlock($1)', [this.lock]);
        }
      } finally {
        client.release();
      }
    })().catch(error => {
      this.ready = null;
      throw error;
    });
    return this.ready;
  }

  async get(account: string): Promise<OwnKeyRow<Service> | null> {
    await this.ensureSchema();
    const { rows } = await this.pool.query(`SELECT service, sealed FROM ${this.table} WHERE account = $1`, [account]);
    const row = rows[0];
    return row ? { service: String(row.service) as Service, sealed: String(row.sealed) } : null;
  }

  async set(account: string, { service, sealed }: OwnKeyRow<Service>): Promise<void> {
    await this.ensureSchema();
    await this.pool.query(
      `INSERT INTO ${this.table} (account, service, sealed) VALUES ($1, $2, $3)
       ON CONFLICT (account) DO UPDATE SET service = $2, sealed = $3, updated_at = now()`,
      [account, service, sealed]
    );
  }

  async remove(account: string): Promise<void> {
    await this.ensureSchema();
    await this.pool.query(`DELETE FROM ${this.table} WHERE account = $1`, [account]);
  }
}
