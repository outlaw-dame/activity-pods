/**
 * Machine translation through one service that whoever runs this provider chooses (services/translation-api.service.mts):
 *
 *  - hymt:           the Hy-MT3 model on the provider's own server, with LibreTranslate behind it (translation-hymt.mts)
 *  - libretranslate: a LibreTranslate server, usually the provider's own (free software, AGPL-3.0)
 *  - deepl:          the DeepL API
 *  - proton:         the Proton Translate API (paid from a Lumo API balance)
 *
 * This module holds the settings, what is sent to and read from each service, and the matching of language tags.
 * Texts are never logged: people translate posts that may not be public.
 */
import moleculer from 'moleculer';
import { retryWithBackoff } from './backoff.mts';
import { decodeHtmlEntities } from './text-sanitize.mts';
import {
  HYMT_LANGUAGES,
  hymtAnswer,
  hymtRequest,
  isHardForLibre,
  joinParts,
  keepsAddresses,
  partsOf,
  workOf
} from './translation-hymt.mts';

const { MoleculerError } = moleculer.Errors;

export type TranslationServiceId = 'hymt' | 'libretranslate' | 'deepl' | 'proton';
export type TranslationFormat = 'text' | 'html';

export interface TranslationSettings {
  service: TranslationServiceId;
  /** Where the service answers, without a trailing slash. */
  baseUrl: string;
  /** Null only for a LibreTranslate server that asks for none. */
  apiKey: string | null;
  timeoutMs: number;
  /** Characters sent to the service in a day (UTC), for the whole provider and for one account; 0 is no limit. */
  dailyCharacters: number;
  dailyCharactersPerAccount: number;
  /** The LibreTranslate server behind Hy-MT3; for that service alone. */
  fallback?: { baseUrl: string; apiKey: string | null };
}
/** The settings, or why translation is off: `problem` is null when nobody asked for it. */
export type TranslationSettingsResult =
  | { settings: TranslationSettings; problem: null }
  | { settings: null; problem: string | null };

export interface TranslatedText {
  text: string;
  /** The language the text was in (BCP 47), null when the service did not say. */
  source: string | null;
  /** The service that stood in for the chosen one; left out when the chosen one did it. */
  by?: TranslationServiceId;
  /** Worth keeping for a short while only: a better one may be had soon. */
  passing?: true;
}
export interface ServiceLanguage {
  /** The code the service itself uses. */
  code: string;
  name: string;
  source: boolean;
  target: boolean;
  /** The targets this source can be translated to, when the service does not translate every pair. */
  targets?: string[];
}
export interface TranslationRequest {
  texts: string[];
  /** Service codes, as matchLanguage answers them; a null source is detected by the service. */
  source: string | null;
  target: string;
  format: TranslationFormat;
  /** The target as the app asked for it: a service that stands in may offer it ("pt-BR") where the chosen one doesn't. */
  askedTarget?: string;
  /** Who asks, so that one account can't take a shared model for itself. It is never sent. */
  account?: string;
  /** The deadline, when the request is a part of another. */
  signal?: AbortSignal;
  /** Called after the answer, with a better translation of a text that was answered with a `passing` one. */
  onBetter?: (text: string, translated: TranslatedText) => void;
}
export interface TranslationClient {
  /** Someone has an app open: a model that rests may get ready. It doesn't wait, and never fails. */
  wake?(): void;
  languages(signal?: AbortSignal): Promise<ServiceLanguage[]>;
  translate(request: TranslationRequest): Promise<TranslatedText[]>;
  /**
   * The language of each text: null for one it can't tell, undefined for one it didn't answer on. Only LibreTranslate
   * tells languages on their own.
   */
  detect?(texts: string[], format: TranslationFormat, signal: AbortSignal): Promise<(string | null | undefined)[]>;
}
export type TranslationFetch = (url: string, init: RequestInit) => Promise<Response>;

/** What an app shows beside a translation. DeepL's terms ask that its name or logo is shown. */
export const TRANSLATION_SERVICES: Record<TranslationServiceId, { name: string; url: string }> = {
  hymt: { name: 'Hy-MT3', url: 'https://huggingface.co/tencent/Hy-MT3-1.8B' },
  libretranslate: { name: 'LibreTranslate', url: 'https://libretranslate.com' },
  deepl: { name: 'DeepL', url: 'https://www.deepl.com' },
  proton: { name: 'Proton Translate', url: 'https://translate.proton.me' }
};

const DEEPL_URL = 'https://api.deepl.com';
const DEEPL_FREE_URL = 'https://api-free.deepl.com';
const PROTON_URL = 'https://translate-api.proton.me';

/** DeepL takes 50 texts a request and the others at least as many; all three take these characters in one body. */
export const MAX_TEXTS = 50;
export const MAX_CHARACTERS = 20_000;

const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_DAILY_CHARACTERS = 1_000_000;
const DEFAULT_DAILY_CHARACTERS_PER_ACCOUNT = 50_000;

const value = (raw: string | undefined): string => (raw ?? '').trim();

/** A whole number of 0 or more, or null when it is set to something else. */
function wholeNumber(raw: string | undefined, fallback: number): number | null {
  if (!value(raw)) return fallback;
  const parsed = Number(value(raw));
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : null;
}

/** The address of a server someone runs, without a trailing slash, or what is wrong with it. */
function serverAddress(raw: string | undefined, name: string, what: string): { baseUrl: string } | { problem: string } {
  let url: URL;
  try {
    url = new URL(value(raw));
  } catch {
    return { problem: `${name} must be the address of a ${what} server` };
  }
  if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.username || url.password) {
    return { problem: `${name} must be an http(s) address without a user name or password` };
  }
  return { baseUrl: `${url.origin}${url.pathname}`.replace(/\/+$/u, '') };
}

const off = (problem: string | null): TranslationSettingsResult => ({ settings: null, problem });

/** Reads TRANSLATION_* and the chosen service's own settings. A wrong value turns translation off and says why. */
export function readTranslationSettings(env: NodeJS.ProcessEnv = process.env): TranslationSettingsResult {
  const service = value(env.TRANSLATION_SERVICE).toLowerCase();
  if (!service) return off(null);
  if (!Object.hasOwn(TRANSLATION_SERVICES, service)) {
    return off('TRANSLATION_SERVICE must be hymt, libretranslate, deepl or proton');
  }

  // A mistyped limit must not become no limit on a paid service.
  const dailyCharacters = wholeNumber(env.TRANSLATION_DAILY_CHARACTERS, DEFAULT_DAILY_CHARACTERS);
  const dailyCharactersPerAccount = wholeNumber(
    env.TRANSLATION_DAILY_CHARACTERS_PER_ACCOUNT,
    DEFAULT_DAILY_CHARACTERS_PER_ACCOUNT
  );
  const timeoutMs = wholeNumber(env.TRANSLATION_TIMEOUT_MS, DEFAULT_TIMEOUT_MS);
  if (dailyCharacters === null) return off('TRANSLATION_DAILY_CHARACTERS must be a whole number (0 for no limit)');
  if (dailyCharactersPerAccount === null) {
    return off('TRANSLATION_DAILY_CHARACTERS_PER_ACCOUNT must be a whole number (0 for no limit)');
  }
  if (!timeoutMs || timeoutMs > 300_000) return off('TRANSLATION_TIMEOUT_MS must be between 1 and 300000');
  const limits = { timeoutMs, dailyCharacters, dailyCharactersPerAccount };

  if (service === 'libretranslate' || service === 'hymt') {
    const libre = serverAddress(env.LIBRETRANSLATE_URL, 'LIBRETRANSLATE_URL', 'LibreTranslate');
    if ('problem' in libre) return off(libre.problem);
    const libreServer = { ...libre, apiKey: value(env.LIBRETRANSLATE_API_KEY) || null };
    if (service === 'libretranslate') return { settings: { service, ...libreServer, ...limits }, problem: null };
    const hymt = serverAddress(env.HYMT_URL, 'HYMT_URL', 'Hy-MT3');
    if ('problem' in hymt) return off(hymt.problem);
    const apiKey = value(env.HYMT_API_KEY);
    // Anything else can't be sent, and the error would have the key in it.
    if (!/^[\x21-\x7e]+$/u.test(apiKey)) return off('HYMT_API_KEY must be set, to a key without spaces or line breaks');
    return { settings: { service, ...hymt, apiKey, ...limits, fallback: libreServer }, problem: null };
  }

  if (service === 'deepl') {
    const apiKey = value(env.DEEPL_API_KEY);
    if (!apiKey) return off('DEEPL_API_KEY is not set');
    // DeepL's keys for the free API end in ":fx", and work only on its own address.
    const free = apiKey.endsWith(':fx');
    if (free && value(env.DEEPL_ALLOW_FREE_API).toLowerCase() !== 'true') {
      return off(
        "DEEPL_API_KEY is for DeepL's free API, whose terms forbid personal data and let DeepL keep texts for good. " +
          'Use a paid key, or set DEEPL_ALLOW_FREE_API=true (e.g. to try it with test accounts)'
      );
    }
    return { settings: { service, baseUrl: free ? DEEPL_FREE_URL : DEEPL_URL, apiKey, ...limits }, problem: null };
  }

  const apiKey = value(env.PROTON_TRANSLATE_API_KEY);
  if (!apiKey) return off('PROTON_TRANSLATE_API_KEY is not set');
  return { settings: { service: 'proton', baseUrl: PROTON_URL, apiKey, ...limits }, problem: null };
}

// ─── Language tags ───────────────────────────────────────────────────────────

/** Other spellings services and apps use for one language, tried when the tag itself is not offered. */
const SAME_LANGUAGE: Record<string, string[]> = {
  no: ['nb'],
  nb: ['no'],
  tl: ['fil'],
  fil: ['tl'],
  // LibreTranslate's older codes for simplified and traditional Chinese are zh and zt.
  'zh-hans': ['zh'],
  'zh-hant': ['zt'],
  zh: ['zh-hans'],
  // Where only variants are offered.
  en: ['en-us', 'en-gb'],
  pt: ['pt-pt', 'pt-br']
};

/** A tag in the form of BCP 47 ("PT-br" is "pt-BR"), or null when it is not one. */
export function canonicalTag(tag: unknown): string | null {
  if (typeof tag !== 'string' || !tag || tag.length > 35) return null;
  if (tag.toLowerCase() === 'zt') return 'zh-Hant';
  try {
    return Intl.getCanonicalLocales(tag.replaceAll('_', '-'))[0] ?? null;
  } catch {
    return null;
  }
}

/** The tag itself, then ever wider ones: zh-TW is written in traditional characters, en-AU is English. */
function candidates(tag: string): string[] {
  const locale = new Intl.Locale(tag);
  const found = [tag.toLowerCase()];
  const add = (candidate: string) => {
    for (const each of [candidate, ...(SAME_LANGUAGE[candidate] ?? [])]) if (!found.includes(each)) found.push(each);
  };
  add(tag.toLowerCase());
  if (locale.language === 'zh') {
    // Never the other script: "zh" alone is simplified on every service.
    add(`zh-${(locale.script ?? locale.maximize().script ?? 'Hans').toLowerCase()}`);
    return found;
  }
  add(locale.language);
  return found;
}

/** The offered code for a tag, or null when the service has nothing for it. */
export function matchLanguage(tag: unknown, codes: string[]): string | null {
  const canonical = canonicalTag(tag);
  if (!canonical) return null;
  const offered = new Map(codes.map(code => [code.toLowerCase(), code]));
  for (const candidate of candidates(canonical)) {
    const code = offered.get(candidate);
    if (code) return code;
  }
  return null;
}

// ─── The services ────────────────────────────────────────────────────────────

/** A refusal by the service, kept apart from the answer an app gets. */
class ServiceError extends Error {
  status: number;
  constructor(status: number) {
    super(`The translation service answered ${status}`);
    this.name = 'ServiceError';
    this.status = status;
  }
}

/** Hy-MT3 knows the language and LibreTranslate, which had to stand in, doesn't. */
class UnsupportedError extends Error {}

/** What failed after Hy-MT3 did a part of the texts: that part was work, and counts. */
class PartlyDoneError extends Error {}

/**
 * The error an app gets. The service's own message stays out: it can repeat the text or the key.
 * `billed` is true when the service may have done (and charged for) the work.
 */
export function translationError(error: unknown): InstanceType<typeof MoleculerError> & { data: { billed: boolean } } {
  const make = (message: string, code: number, type: string, billed = false) =>
    new MoleculerError(message, code, type, { billed }) as InstanceType<typeof MoleculerError> & {
      data: { billed: boolean };
    };
  if (error instanceof PartlyDoneError) {
    const answer = translationError(error.cause);
    answer.data.billed = true;
    return answer;
  }
  if (error instanceof UnsupportedError) {
    return make('The translation service does not translate between these two languages', 422, 'TRANSLATION_LANGUAGE_UNSUPPORTED');
  }
  if (!(error instanceof ServiceError)) {
    const timedOut = (error as Error | null)?.name === 'TimeoutError';
    return timedOut
      ? make('The translation took too long', 504, 'TRANSLATION_TIMEOUT', true)
      : make('The translation service could not be reached', 502, 'TRANSLATION_UNREACHABLE', true);
  }
  const { status } = error;
  if (status === 401 || status === 403) {
    return make('The translation service refused this provider', 503, 'TRANSLATION_REFUSED');
  }
  if (status === 402 || status === 456) {
    return make("The provider's translation credit is used up", 503, 'TRANSLATION_CREDIT_USED_UP');
  }
  if (status === 413) return make('The text is too long to translate', 413, 'TRANSLATION_TOO_LONG');
  if (status === 429 || status === 503 || status === 529) {
    return make('The translation service is busy, please try again later', 503, 'TRANSLATION_BUSY');
  }
  // 200 with a body that is not a translation: the service did the work.
  return make('The translation failed', 502, 'TRANSLATION_FAILED', status < 400);
}

/** Statuses all three services ask to retry with backoff; none of them charges for a refused request. */
const RETRIED = new Set([429, 500, 503, 529]);

/** Of the time a request has, what Hy-MT3 may use: LibreTranslate needs the rest for what is not done by then. */
const HYMT_SHARE = 0.65;
/** And what telling the languages may take of that: when LibreTranslate hangs, Hy-MT3 translates without them. */
const DETECT_SHARE = 0.15;
/** Texts sent to Hy-MT3 at the same time: as many as its server works on. */
const HYMT_AT_ONCE = 2;
/** Work under way at Hy-MT3 (see workOf), for everyone and for one account: it does 40 to 90 a second. */
const HYMT_CHARACTERS = 1_200;
const HYMT_CHARACTERS_PER_ACCOUNT = 900;
/** Of the time limit, what LibreTranslate has for texts it does at once. It needs well under a second when it is well. */
const AT_ONCE_SHARE = 0.2;
/** Work waiting for Hy-MT3 after LibreTranslate's answer: a minute or two of it. What is over that is done when asked again. */
const HYMT_LATER_CHARACTERS = 4_000;
const HYMT_LATER_PAUSE_MS = 250;
/** After this many requests in a row that got nothing from Hy-MT3, it is left alone for a while. */
const HYMT_STRIKES = 3;
const HYMT_REST_MS = 60_000;
/** Its server lets go of the model after half an hour without work, and then takes some 20 seconds to have it again. */
const HYMT_AWAKE_MS = 5 * 60_000;
const HYMT_WAKING_MS = 120_000;
const HYMT_STATE_MS = 2_000;
/** What a text LibreTranslate is poor at may wait for it to wake, which takes about 9 seconds: 0.4 of 30 seconds is 12. */
const HYMT_WAIT_SHARE = 0.4;
/** LibreTranslate's languages change only when it is started again with others. */
const LIBRE_LANGUAGES_MS = 3_600_000;

/** /detect requests to LibreTranslate at the same time. */
const DETECTED_AT_ONCE = 8;

type Json = Record<string, unknown>;
const isObject = (candidate: unknown): candidate is Json => typeof candidate === 'object' && candidate !== null;
const badAnswer = () => new ServiceError(200);

function translationsFrom(items: unknown, count: number, sourceKey: string): TranslatedText[] {
  if (!Array.isArray(items) || items.length !== count) throw badAnswer();
  return items.map(item => {
    if (!isObject(item) || typeof item.text !== 'string') throw badAnswer();
    return { text: item.text, source: canonicalTag(item[sourceKey]) };
  });
}

/** The words of a text, to tell its language by: no markup, links, mentions or hashtags. */
export function wordsOf(text: string, format: TranslationFormat): string {
  const plain =
    format === 'html'
      ? decodeHtmlEntities(text.replace(/<(?:\/p|br|\/li|\/h[1-6]|\/blockquote)\b[^<>]*>/giu, ' ').replace(/<[^<>]*>/gu, ''))
      : text;
  return plain
    .split(/\s+/u)
    .filter(word => /\p{L}/u.test(word) && !/^\W*(?:https?:\/\/|www\.|[@#])/iu.test(word))
    .join(' ');
}

interface ClientOptions {
  fetchImpl?: TranslationFetch;
  retryDelayMs?: number;
  /** Told when LibreTranslate translates for Hy-MT3: how many texts, and why. Never the texts. */
  onStandIn?: (texts: number, why: string, done: boolean) => void;
}

export function createTranslationClient(
  settings: TranslationSettings,
  { fetchImpl = (url, init) => fetch(url, init), retryDelayMs = 300, onStandIn }: ClientOptions = {}
): TranslationClient {
  const { service, baseUrl, apiKey, timeoutMs } = settings;
  const authorization: Record<string, string> =
    service === 'deepl'
      ? { authorization: `DeepL-Auth-Key ${apiKey}` }
      : service === 'proton'
        ? { authorization: `Bearer ${apiKey}` }
        : service === 'hymt'
          ? { authorization: `Bearer ${apiKey}` }
          : {};

  /** One deadline covers every attempt. A request that got no answer is not sent again: it may already be charged. */
  const request = async (
    path: string,
    body?: Json,
    signal = AbortSignal.timeout(timeoutMs),
    maxRetries = 2
  ): Promise<unknown> => {
    return retryWithBackoff(
      async () => {
        const response = await fetchImpl(`${baseUrl}${path}`, {
          method: body ? 'POST' : 'GET',
          headers: {
            accept: 'application/json',
            ...(body ? { 'content-type': 'application/json' } : {}),
            ...authorization
          },
          ...(body ? { body: JSON.stringify(body) } : {}),
          // The key and the texts go to the configured address and nowhere else.
          redirect: 'error',
          signal
        });
        if (!response.ok) {
          await response.body?.cancel().catch(() => undefined);
          throw new ServiceError(response.status);
        }
        try {
          return (await response.json()) as unknown;
        } catch (error) {
          throw (error as Error).name === 'TimeoutError' ? error : badAnswer();
        }
      },
      {
        maxRetries,
        baseDelayMs: retryDelayMs,
        maxDelayMs: retryDelayMs * 8,
        retryIf: error => !signal.aborted && error instanceof ServiceError && RETRIED.has(error.status)
      }
    );
  };

  if (service === 'hymt') {
    return createHymtClient(settings, { fetchImpl, retryDelayMs, onStandIn }, (path, body, signal) =>
      request(path, body, signal, 0)
    );
  }

  if (service === 'libretranslate') {
    const key = apiKey ? { api_key: apiKey } : {};
    // LibreTranslate tells one language for a whole request, and reads a post's markup and links as words. So each
    // text's language is asked for on its own, by its words, and the texts of one language are sent together.
    const detectOne = async (text: string, format: TranslationFormat, signal: AbortSignal): Promise<string | null> => {
      const words = wordsOf(text, format);
      if (!words) return null;
      const answer = await request('/detect', { q: words, ...key }, signal);
      const best: unknown = Array.isArray(answer) ? answer[0] : null;
      if (!isObject(best) || typeof best.language !== 'string') throw badAnswer();
      // It answers English with a confidence of 0 when it can't tell.
      return Number(best.confidence) > 0 ? best.language : null;
    };
    const detectEach = async <Lenient extends boolean>(
      texts: string[],
      format: TranslationFormat,
      signal: AbortSignal,
      lenient: Lenient
    ) => {
      type Found = string | null | (Lenient extends true ? undefined : never);
      const one = (text: string): Promise<Found> => {
        const told: Promise<string | null> = detectOne(text, format, signal);
        return lenient ? told.catch(() => undefined as Found) : told;
      };
      const found: Found[] = [];
      for (let start = 0; start < texts.length; start += DETECTED_AT_ONCE) {
        const some = texts.slice(start, start + DETECTED_AT_ONCE);
        found.push(...(await Promise.all(some.map(one))));
      }
      return found;
    };
    return {
      detect: (texts, format, signal) => detectEach(texts, format, signal, true),
      async languages(signal) {
        const answer = await request('/languages', undefined, signal);
        if (!Array.isArray(answer)) throw badAnswer();
        const listed = answer.filter(isObject).filter(item => typeof item.code === 'string');
        const reachable = new Set(listed.flatMap(item => (Array.isArray(item.targets) ? item.targets : [item.code])));
        return listed.map(item => ({
          code: item.code as string,
          name: String(item.name ?? item.code),
          source: true,
          target: reachable.has(item.code),
          ...(Array.isArray(item.targets) ? { targets: item.targets.map(String) } : {})
        }));
      },
      async translate({ texts, source, target, format, signal = AbortSignal.timeout(timeoutMs) }) {
        const sources = source ? texts.map(() => source) : await detectEach(texts, format, signal, false);

        // A text in no language it can tell, or in the asked one already, stays as it is.
        const results = texts.map((text, index) => ({ text, source: canonicalTag(sources[index]) }));
        for (const from of new Set(sources)) {
          if (from === null || from === target) continue;
          const group = texts.flatMap((_text, index) => (sources[index] === from ? [index] : []));
          const answer = await request(
            '/translate',
            { q: group.map(index => texts[index]), source: from, target, format, ...key },
            signal
          );
          const translated = isObject(answer) ? answer.translatedText : null;
          if (!Array.isArray(translated) || translated.length !== group.length) throw badAnswer();
          group.forEach((index, position) => {
            const text: unknown = translated[position];
            if (typeof text !== 'string') throw badAnswer();
            results[index] = { text, source: canonicalTag(from) };
          });
        }
        return results;
      }
    };
  }

  if (service === 'deepl') {
    return {
      async languages() {
        const answer = await request('/v3/languages?resource=translate_text');
        if (!Array.isArray(answer)) throw badAnswer();
        return answer
          .filter(isObject)
          .filter(item => typeof item.lang === 'string')
          .map(item => ({
            code: item.lang as string,
            name: String(item.name ?? item.lang),
            source: item.usable_as_source === true,
            target: item.usable_as_target === true
          }));
      },
      async translate({ texts, source, target, format }) {
        const answer = await request('/v2/translate', {
          text: texts,
          target_lang: target.toUpperCase(),
          ...(source ? { source_lang: source.toUpperCase() } : {}),
          ...(format === 'html' ? { tag_handling: 'html' } : {})
        });
        return translationsFrom(isObject(answer) ? answer.translations : null, texts.length, 'detected_source_language');
      }
    };
  }

  return {
    async languages() {
      const answer = await request('/v1/languages');
      if (!isObject(answer) || !Array.isArray(answer.languages)) throw badAnswer();
      return answer.languages
        .filter(isObject)
        .filter(item => typeof item.code === 'string')
        .map(item => ({ code: item.code as string, name: String(item.name ?? item.code), source: true, target: true }));
    },
    async translate({ texts, source, target, format }) {
      const answer = await request('/v1/translate', {
        texts,
        target,
        ...(source ? { source } : {}),
        format,
        // Each text on its own: a kept translation must not depend on what else one person sent with it.
        related: false
      });
      return translationsFrom(isObject(answer) ? answer.translations : null, texts.length, 'source');
    }
  };
}

/**
 * Hy-MT3 first. LibreTranslate tells the languages, and translates what Hy-MT3 can't: marked-up texts, which the model
 * was not tried with, and those it fails on, has no time for, or answers with something that is not a translation.
 */
function createHymtClient(
  settings: TranslationSettings,
  { onStandIn, ...options }: ClientOptions,
  askServer: (path: string, body: Json | undefined, signal: AbortSignal) => Promise<unknown>
): TranslationClient {
  const { timeoutMs } = settings;
  const libre = createTranslationClient({ ...settings, ...settings.fallback!, service: 'libretranslate' }, options);
  const codes = HYMT_LANGUAGES.map(({ code }) => code);
  const underWay = new Map<string, number>();
  const count = (account: string, characters: number) => {
    const now = (underWay.get(account) ?? 0) + characters;
    if (now > 0) underWay.set(account, now);
    else underWay.delete(account);
  };
  let strikes = 0;
  let restUntil = 0;
  let answeredAt = 0;
  /** While it is being woken: whether it slept. */
  let waking: Promise<boolean> | null = null;
  /** Ends when it is awake, or couldn't be woken. */
  let woken: Promise<unknown> = Promise.resolve();
  const ask = async (body: Json, signal: AbortSignal): Promise<unknown> => {
    const answer = await askServer('/v1/chat/completions', body, signal);
    answeredAt = Date.now();
    return answer;
  };
  // A translation may wait for this, so it is a small part of its time.
  const stateMs = Math.min(HYMT_STATE_MS, Math.ceil(timeoutMs / 10));
  /** Asking doesn't wake it. Without an answer it is taken to be awake, and tried. */
  const isAsleep = async (): Promise<boolean> => {
    const state = await askServer('/props', undefined, AbortSignal.timeout(stateMs)).catch(() => null);
    return isObject(state) && state.is_sleeping === true;
  };
  /** A word to translate makes the server read the model again, or stay awake. */
  const wake = () => {
    if (waking || answeredAt > Date.now() - HYMT_AWAKE_MS) return;
    waking = isAsleep();
    woken = waking
      .then(() => ask({ ...hymtRequest('Hallo', 'en'), max_tokens: 1 }, AbortSignal.timeout(HYMT_WAKING_MS)))
      .catch(() => undefined)
      .finally(() => {
        waking = null;
      });
  };
  /** Whether it is of no use now. Only who is `patient` waits while it gets ready. */
  const sleeps = async (patient: boolean): Promise<boolean> => {
    if (answeredAt > Date.now() - HYMT_AWAKE_MS) return false;
    const asleep = await (waking ?? isAsleep());
    if (!asleep) return false;
    wake();
    if (!patient) return true;
    let timer: NodeJS.Timeout | undefined;
    const enough = new Promise<void>(resolve => {
      timer = setTimeout(resolve, timeoutMs * HYMT_WAIT_SHARE);
    });
    await Promise.race([woken, enough]);
    clearTimeout(timer);
    return answeredAt <= Date.now() - HYMT_AWAKE_MS;
  };
  let libreOffers: { languages: ServiceLanguage[]; until: number } | null = null;
  const libreLanguages = async (signal: AbortSignal): Promise<ServiceLanguage[]> => {
    if (!libreOffers || libreOffers.until <= Date.now()) {
      libreOffers = { languages: await libre.languages(signal), until: Date.now() + LIBRE_LANGUAGES_MS };
    }
    return libreOffers.languages;
  };

  interface LibrePair {
    source: string | null;
    target: string;
  }
  /** The two languages by LibreTranslate's codes, or an error when it doesn't translate between them. */
  const librePair = (languages: ServiceLanguage[], from: string | null, request: TranslationRequest): LibrePair => {
    const offered = languages.map(({ code }) => code);
    const target = matchLanguage(request.askedTarget ?? request.target, offered);
    const source = from && matchLanguage(from, offered);
    // Sent without it, LibreTranslate would take the text for one of its own languages, and mostly answer it as it is.
    if (from && !source) throw new UnsupportedError();
    const pairs = languages.find(({ code }) => code === source)?.targets;
    if (!target || (source !== target && pairs && !pairs.includes(target))) throw new UnsupportedError();
    return { source, target };
  };

  /** Each text's translation, or why there is none. */
  const byHymt = async (
    texts: string[],
    target: string,
    signal: AbortSignal,
    alone: boolean
  ): Promise<{ text: string | null; why: string }[]> => {
    if (texts.length === 0) return [];
    if (restUntil > Date.now()) return texts.map(() => ({ text: null, why: 'Hy-MT3 is left alone after failing' }));
    if (await sleeps(alone || texts.some(text => isHardForLibre(text, target)))) {
      return texts.map(() => ({ text: null, why: 'Hy-MT3 is waking up' }));
    }
    const work = texts.map(text => ({ text, parts: partsOf(text), done: partsOf(text), why: '' }));
    const jobs = work.flatMap(each => each.parts.map((part, at) => ({ each, part, at })));
    let answered = false;
    let away = '';
    const worker = async () => {
      for (let job = jobs.shift(); job; job = jobs.shift()) {
        const { each, part, at } = job;
        if (each.why || !/\p{L}/u.test(part)) continue;
        if (signal.aborted || away) {
          each.why = away || 'out of time';
          continue;
        }
        try {
          const answer = hymtAnswer(await ask(hymtRequest(part, target), signal));
          answered = true;
          if (answer === null) each.why = 'no whole translation';
          // The model answers without the spaces and lines around a part.
          else each.done[at] = `${/^\s*/u.exec(part)![0]}${answer}${/\s*$/u.exec(part)![0]}`;
        } catch (error) {
          each.why = signal.aborted ? 'out of time' : String((error as Error)?.message);
          // A refused text says nothing about the next one; no answer at all does.
          if (!signal.aborted && !(error instanceof ServiceError)) away = each.why;
        }
      }
    };
    await Promise.all(Array.from({ length: HYMT_AT_ONCE }, worker));
    // Counted by the request, however many texts it had: many that are late are one overrun.
    // Long ones that nobody else can do may just be slow, and leaving it alone would help nobody.
    strikes = answered || (alone && signal.aborted) ? 0 : strikes + 1;
    if (strikes >= HYMT_STRIKES) restUntil = Date.now() + HYMT_REST_MS;
    return work.map(({ text, parts, done, why }) => {
      const translated = joinParts(parts, done, target);
      if (!why && !keepsAddresses(text, translated)) return { text: null, why: 'an address was changed' };
      return { text: why ? null : translated, why };
    });
  };

  const later: {
    text: string;
    target: string;
    source: string | null;
    onBetter: NonNullable<TranslationRequest['onBetter']>;
  }[] = [];
  let laterWork = 0;
  let improving = false;
  /** One text at a time, and only while nobody waits for Hy-MT3. */
  const improve = async () => {
    if (improving) return;
    improving = true;
    try {
      for (let next = later[0]; next; next = later[0]) {
        while (underWay.size > 0) await new Promise(resolve => setTimeout(resolve, HYMT_LATER_PAUSE_MS).unref());
        later.shift();
        laterWork -= workOf(next.text, next.target);
        const [done] = await byHymt([next.text], next.target, AbortSignal.timeout(timeoutMs), false);
        if (done?.text) next.onBetter(next.text, { text: done.text, source: canonicalTag(next.source) });
      }
    } finally {
      improving = false;
    }
  };
  const improveLater = (job: (typeof later)[number]) => {
    const work = workOf(job.text, job.target);
    if (laterWork + work > HYMT_LATER_CHARACTERS) return;
    later.push(job);
    laterWork += work;
    // What goes wrong here costs nobody anything: the translation they have stays.
    improve().catch(() => undefined);
  };

  return {
    wake,
    /** Hy-MT3's, and those only LibreTranslate is used for. */
    async languages() {
      const others = await libreLanguages(AbortSignal.timeout(Math.min(timeoutMs, 5_000))).catch(() => []);
      const added = others.filter(({ code }) => !matchLanguage(code, codes));
      const all = [...codes, ...added.map(({ code }) => code)];
      // Its targets by the codes of this list: what it calls "zh" is "zh-Hans" here.
      const named = (targets: string[]) => targets.flatMap(code => matchLanguage(code, all) ?? []);
      return [
        ...HYMT_LANGUAGES,
        ...added.map(each => (each.targets ? { ...each, targets: named(each.targets) } : each))
      ];
    },
    async translate(request) {
      const { texts, source, target, format, account = '' } = request;
      // One deadline for everything, and an earlier one for Hy-MT3: LibreTranslate needs time for what is not done by then.
      const deadline = AbortSignal.timeout(timeoutMs);
      const known = (code: string) => matchLanguage(code, codes) !== null;
      const notForHymt = format === 'html' || !known(target);
      const earlier = AbortSignal.timeout(Math.floor(timeoutMs * HYMT_SHARE));

      // Hy-MT3 reads any of its languages without being told which. So when none can be asked for, it still translates.
      const sources = source ? texts.map(() => source) : await libre.detect!(texts, format, AbortSignal.timeout(Math.ceil(timeoutMs * DETECT_SHARE)));
      const results: TranslatedText[] = texts.map((text, index) => ({ text, source: canonicalTag(sources[index]) }));
      let left = texts.flatMap((text, index) => {
        const from = sources[index];
        const asIs = from === null || !wordsOf(text, format) || (from && matchLanguage(from, codes) === target);
        return asIs ? [] : [index];
      });

      // Without its list, LibreTranslate is taken to have the language, and tried.
      const libreHas = left.length > 0 ? await libreLanguages(AbortSignal.timeout(stateMs)).catch(() => null) : null;
      const standsIn = (index: number): boolean => {
        if (!libreHas) return true;
        try {
          librePair(libreHas, sources[index] ?? null, request);
          return true;
        } catch {
          return false;
        }
      };

      // Nobody waits for Hy-MT3 where LibreTranslate does well: it needs a fraction of a second, Hy-MT3 several. Hy-MT3's
      // takes its place afterwards, for whoever asks next. When LibreTranslate fails, Hy-MT3 does them below.
      const { onBetter } = request;
      const atOnce = left.filter(index => {
        const from = sources[index];
        return (
          onBetter &&
          !notForHymt &&
          from &&
          known(from) &&
          libreHas &&
          standsIn(index) &&
          !isHardForLibre(texts[index] as string, target)
        );
      });
      const answered = new Set<number>();
      const quick = AbortSignal.timeout(Math.ceil(timeoutMs * AT_ONCE_SHARE));
      await Promise.all(
        [...new Set(atOnce.map(index => sources[index] as string))].map(async from => {
          const indexes = atOnce.filter(index => sources[index] === from);
          const some = indexes.map(index => texts[index] as string);
          const pair = librePair(libreHas!, from, request);
          const made = await libre.translate({ ...request, ...pair, texts: some, signal: quick }).catch(() => null);
          made?.forEach((each, at) => {
            const index = indexes[at] as number;
            results[index] = { ...each, by: 'libretranslate', passing: true };
            answered.add(index);
            improveLater({ text: texts[index] as string, target, source: from, onBetter: onBetter! });
          });
        })
      );
      const all = left.length;
      left = left.filter(index => !answered.has(index));

      const why = new Map<number, string>();
      const others: number[] = [];
      const taken: number[] = [];
      let characters = 0;
      for (const index of left) {
        const from = sources[index];
        if (notForHymt || (from && !known(from))) {
          others.push(index);
          continue;
        }
        const work = workOf(texts[index] as string, target);
        const busy = [...underWay.values()].reduce((sum, each) => sum + each, 0);
        // A long one that nobody else can do is taken when nothing else is under way.
        const longAlone = busy === 0 && work <= 2 * HYMT_CHARACTERS && !standsIn(index);
        const tooMuch =
          busy + work > HYMT_CHARACTERS || (underWay.get(account) ?? 0) + work > HYMT_CHARACTERS_PER_ACCOUNT;
        if (tooMuch && !longAlone) {
          why.set(index, 'too much at once');
        } else {
          taken.push(index);
          count(account, work);
          characters += work;
        }
      }
      try {
        // With nobody to do the rest, Hy-MT3 has all the time there is.
        const alone = ![...taken, ...others, ...why.keys()].some(standsIn);
        const done = await byHymt(taken.map(index => texts[index] as string), target, alone ? deadline : earlier, alone);
        taken.forEach((index, at) => {
          const { text, why: reason } = done[at]!;
          if (text === null) why.set(index, reason);
          // Without its language it may be one that needed no translation.
          else results[index] = { text, source: results[index]!.source, ...(sources[index] ? {} : { passing: true }) };
        });
      } finally {
        count(account, -characters);
      }

      // Nobody can do these now: they stay as they are, and may be asked for again soon.
      const undone = [...why.keys()].filter(index => !standsIn(index));
      const undoneWhy = undone.map(index => why.get(index) as string);
      for (const index of undone) {
        results[index] = { ...results[index]!, passing: true };
        why.delete(index);
      }
      if (undone.length > 0) onStandIn?.(undone.length, [...new Set(undoneWhy)].join(', '), false);
      if (why.size > 0) onStandIn?.(why.size, [...new Set(why.values())].join(', '), true);
      const rest = [...why.keys(), ...others];
      // Each with the language already told, so it is not asked again and a pair it lacks is refused.
      const groups = [...new Set(rest.map(index => sources[index] ?? null))].map(from => ({
        from,
        indexes: rest.filter(index => (sources[index] ?? null) === from)
      }));
      let pairs: LibrePair[];
      try {
        // All of them before any is sent: a refused pair then costs nothing.
        const languages = groups.length > 0 ? await libreLanguages(deadline) : [];
        pairs = groups.map(({ from }) => librePair(languages, from, request));
      } catch (error) {
        throw rest.length < all ? new PartlyDoneError((error as Error)?.message, { cause: error }) : error;
      }
      const ended = await Promise.allSettled(
        groups.map(async ({ indexes }, at) => {
          const some = indexes.map(index => texts[index] as string);
          const stoodIn = await libre.translate({ ...request, ...pairs[at]!, texts: some, signal: deadline });
          indexes.forEach((index, each) => {
            const made = { ...(stoodIn[each] as TranslatedText), by: 'libretranslate' as const };
            results[index] = { ...made, ...(why.has(index) ? { passing: true } : {}) };
          });
        })
      );
      const failures = ended.flatMap(each => (each.status === 'rejected' ? [each.reason as unknown] : []));
      if (failures.length > 0) {
        // What was translated before or beside it, or may have been, was work and counts.
        const billed = failures.some(each => translationError(each).data.billed);
        const some = rest.length < all || failures.length < ended.length || billed;
        throw some ? new PartlyDoneError((failures[0] as Error)?.message, { cause: failures[0] }) : failures[0];
      }
      return results;
    }
  };
}
