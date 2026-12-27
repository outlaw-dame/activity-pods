/**
 * A person's own translation service (services/translation-api.service.mts): their key for DeepL or Proton Translate,
 * or the address of a LibreTranslate server, used for their translations instead of the provider's service.
 *
 * It is kept in Postgres beside the notifications, encrypted, and never answered by the API: an app can see which
 * service is set, replace it or remove it. The encryption key is derived from ATPROTO_SYNC_SECRET_KEY, which already
 * guards the outside passwords people store here.
 */
import crypto from 'crypto';
import fetch from 'node-fetch';
import moleculer from 'moleculer';
import { decryptWithKey, encryptWithKey } from '../lib/atproto-sync-secret.mts';
import type { PoolLike } from './notifications-store.mts';
import { assertSafeTarget, guardedAgent } from './oauth-http.mts';
import { TRANSLATION_SERVICES, readTranslationSettings, translationError } from './translation.mts';
import type { TranslationFetch, TranslationServiceId, TranslationSettings } from './translation.mts';

const { MoleculerError } = moleculer.Errors;

export interface OwnTranslation {
  service: TranslationServiceId;
  /** Null only for a LibreTranslate server that asks for none. */
  key: string | null;
  /** The LibreTranslate server; null for the other two, which have one address. */
  url: string | null;
}

const MAX_KEY = 512;
const MAX_URL = 2048;
/** A translation of MAX_CHARACTERS is far smaller, in any script. */
const MAX_ANSWER_BYTES = 2_000_000;

const invalid = (message: string) => new MoleculerError(message, 400, 'INVALID_INPUT');

/** What an app sent, checked; throws INVALID_INPUT. */
export function readOwnTranslation({ service, key, url }: Record<string, unknown>): OwnTranslation {
  if (typeof service !== 'string' || !Object.hasOwn(TRANSLATION_SERVICES, service)) {
    throw invalid('service must be libretranslate, deepl or proton');
  }
  const trimmed = typeof key === 'string' ? key.trim() : '';
  // It goes into a header: one word of visible ASCII.
  if (trimmed && !/^[\x21-\x7e]+$/u.test(trimmed)) throw invalid('key must be one word without spaces');
  if (trimmed.length > MAX_KEY) throw invalid('key is too long');
  if (service !== 'libretranslate') {
    if (!trimmed) throw invalid('key is required for this service');
    return { service: service as TranslationServiceId, key: trimmed, url: null };
  }
  const address = typeof url === 'string' && url.length <= MAX_URL && URL.canParse(url.trim()) ? new URL(url.trim()) : null;
  if (!address || address.protocol !== 'https:' || address.username || address.password) {
    throw invalid('url must be the https address of a LibreTranslate server');
  }
  return {
    service: 'libretranslate',
    key: trimmed || null,
    url: `${address.origin}${address.pathname}`.replace(/\/+$/u, '')
  };
}

/** DeepL's keys for its free API end in ":fx"; its terms let DeepL keep those texts, so an app should say so. */
export const isFreeDeepl = ({ service, key }: OwnTranslation) => service === 'deepl' && Boolean(key?.endsWith(':fx'));

/** Their key pays, so the provider's daily characters do not apply. DeepL's free API is theirs to choose. */
export function ownTranslationSettings({ service, key, url }: OwnTranslation, timeoutMs?: number): TranslationSettings {
  const { settings } = readTranslationSettings({
    TRANSLATION_SERVICE: service,
    LIBRETRANSLATE_URL: url ?? '',
    LIBRETRANSLATE_API_KEY: key ?? '',
    DEEPL_API_KEY: key ?? '',
    DEEPL_ALLOW_FREE_API: 'true',
    PROTON_TRANSLATE_API_KEY: key ?? '',
    TRANSLATION_DAILY_CHARACTERS: '0',
    TRANSLATION_DAILY_CHARACTERS_PER_ACCOUNT: '0',
    ...(timeoutMs ? { TRANSLATION_TIMEOUT_MS: String(timeoutMs) } : {})
  } as NodeJS.ProcessEnv);
  if (!settings) throw invalid('This translation service can not be used');
  return settings;
}

/**
 * Requests to an address a person typed: https, to public addresses only (checked again when the socket connects), and
 * with a bounded answer, so it can't be used to reach this provider's own network.
 */
export const fetchPublic: TranslationFetch = async (url, init) => {
  await assertSafeTarget(url, false);
  const signal = init.signal as AbortSignal;
  try {
    const response = await fetch(url, {
      method: init.method,
      headers: init.headers as Record<string, string>,
      ...(init.body ? { body: init.body as string } : {}),
      redirect: 'error',
      signal: signal as never,
      agent: guardedAgent,
      size: MAX_ANSWER_BYTES
    });
    const body = await response.text();
    return new Response([204, 205, 304].includes(response.status) ? null : body, { status: response.status });
  } catch (error) {
    // node-fetch says only that it was aborted; the signal knows it was the time limit.
    throw signal.aborted ? signal.reason : error;
  }
};

/** The answer when a person's own service fails: what they can put right is told apart from what they can't. */
export function ownTranslationError(error: unknown, service: TranslationServiceId) {
  const answer = translationError(error);
  if (answer.type === 'TRANSLATION_REFUSED') {
    return new MoleculerError('Your translation service refused your key', 422, 'TRANSLATION_KEY_REFUSED');
  }
  if (answer.type === 'TRANSLATION_CREDIT_USED_UP') {
    return new MoleculerError('The credit of your translation key is used up', 422, 'TRANSLATION_KEY_USED_UP');
  }
  const noServer = ['TRANSLATION_UNREACHABLE', 'TRANSLATION_FAILED', 'TRANSLATION_TIMEOUT'].includes(answer.type);
  if (service === 'libretranslate' && noServer) {
    return new MoleculerError('Your LibreTranslate server did not answer', 422, 'TRANSLATION_SERVER_FAILED');
  }
  return answer;
}

// ─── Storage ─────────────────────────────────────────────────────────────────

/** A key of its own, so what is sealed here can't be opened as (or swapped with) the other stored secrets. */
export const ownTranslationKey = (master: Buffer): Buffer =>
  Buffer.from(crypto.hkdfSync('sha256', master, '', 'activitypods:translation-own-key:v1', 32));

/** The account is sealed in, so a row copied to another account does not open there. */
export const sealOwnTranslation = (key: Buffer, account: string, own: OwnTranslation): string =>
  encryptWithKey(key, JSON.stringify({ account, ...own }));

/** Null when it can't be opened: the provider's secret changed, or the row is not this account's. */
export function openOwnTranslation(key: Buffer, account: string, sealed: string): OwnTranslation | null {
  try {
    const { account: owner, ...own } = JSON.parse(decryptWithKey(key, sealed)) as OwnTranslation & { account: string };
    return owner === account ? own : null;
  } catch {
    return null;
  }
}

export interface OwnTranslationRow {
  service: TranslationServiceId;
  sealed: string;
}

const SCHEMA_LOCK = 734_221_917;
const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS pod_translation_own (
  account TEXT PRIMARY KEY,
  service TEXT NOT NULL,
  sealed TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`;

export class OwnTranslationStore {
  pool: PoolLike;
  ready: Promise<void> | null = null;

  constructor(pool: PoolLike) {
    this.pool = pool;
  }

  /** Before each use, so a database that was away when the Pod started is found once it is back. */
  ensureSchema(): Promise<void> {
    this.ready ??= (async () => {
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
    return this.ready;
  }

  async get(account: string): Promise<OwnTranslationRow | null> {
    await this.ensureSchema();
    const { rows } = await this.pool.query('SELECT service, sealed FROM pod_translation_own WHERE account = $1', [account]);
    const row = rows[0];
    return row ? { service: String(row.service) as TranslationServiceId, sealed: String(row.sealed) } : null;
  }

  async set(account: string, { service, sealed }: OwnTranslationRow): Promise<void> {
    await this.ensureSchema();
    await this.pool.query(
      `INSERT INTO pod_translation_own (account, service, sealed) VALUES ($1, $2, $3)
       ON CONFLICT (account) DO UPDATE SET service = $2, sealed = $3, updated_at = now()`,
      [account, service, sealed]
    );
  }

  async remove(account: string): Promise<void> {
    await this.ensureSchema();
    await this.pool.query('DELETE FROM pod_translation_own WHERE account = $1', [account]);
  }
}
