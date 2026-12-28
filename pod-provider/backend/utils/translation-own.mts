/**
 * A person's own translation service (services/translation-api.service.mts): their key for DeepL or Proton Translate,
 * or the address of a LibreTranslate server, used for their translations instead of the provider's service.
 *
 * It is kept in Postgres beside the notifications, encrypted, and never answered by the API: an app can see which
 * service is set, replace it or remove it. The encryption key is derived from ATPROTO_SYNC_SECRET_KEY, which already
 * guards the outside passwords people store here.
 */
import fetch from 'node-fetch';
import moleculer from 'moleculer';
import type { PoolLike } from './notifications-store.mts';
import { assertSafeTarget, guardedAgent } from './oauth-http.mts';
import { OwnKeyStore, openOwn, ownKeyFor, sealOwn } from './own-key-store.mts';
import type { OwnKeyRow } from './own-key-store.mts';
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

export const ownTranslationKey = (master: Buffer): Buffer => ownKeyFor(master, 'activitypods:translation-own-key:v1');

export const sealOwnTranslation = (key: Buffer, account: string, own: OwnTranslation): string =>
  sealOwn(key, account, own);

export const openOwnTranslation = (key: Buffer, account: string, sealed: string): OwnTranslation | null =>
  openOwn<OwnTranslation>(key, account, sealed);

export type OwnTranslationRow = OwnKeyRow<TranslationServiceId>;

export class OwnTranslationStore extends OwnKeyStore<TranslationServiceId> {
  constructor(pool: PoolLike) {
    super(pool, 'pod_translation_own', 734_221_917);
  }
}
