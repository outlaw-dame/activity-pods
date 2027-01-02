/**
 * Translation for the signed-in account's apps, through the service this provider is set up with
 * (utils/translation.mts; TRANSLATION_SERVICE and the settings beside it in .env.example):
 *
 *  - GET  /api/translation            whether translation is on, which service does it, and the limits of a request
 *  - GET  /api/translation/languages  the languages it translates from and to
 *  - POST /api/translation            { texts, target, source?, format? } -> { translations: [{ text, source }], ... }
 *  - DELETE /api/translation/own      removes an account's own key that is still kept here
 *
 * People's own keys are not taken here any more: whoever runs this provider could open them. Paper keeps them on people's
 * devices and asks the service from there. One set before that stays in use, for its account only, until it is removed
 * (utils/translation-own.mts); it is never answered. When their service fails the provider's does not step in: the texts would go somewhere they did not choose.
 *
 * The service's key stays here, and its server never sees who asked: only the texts and the languages are sent. An app
 * should say which service translated (`service` is in every answer), and must clean translated HTML as it cleans the
 * original. Translations are kept in memory for a day, so a post many people open is sent once; nothing is stored.
 */
import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { resolveAtprotoSyncKeys } from '../lib/atproto-sync-secret.mts';
import {
  MAX_CHARACTERS,
  MAX_TEXTS,
  TRANSLATION_SERVICES,
  canonicalTag,
  createTranslationClient,
  matchLanguage,
  readTranslationSettings,
  translationError
} from '../utils/translation.mts';
import type {
  ServiceLanguage,
  TranslatedText,
  TranslationClient,
  TranslationFormat,
  TranslationServiceId,
  TranslationSettings
} from '../utils/translation.mts';
import {
  OwnTranslationStore,
  fetchPublic,
  isFreeDeepl,
  openOwnTranslation,
  ownTranslationError,
  ownTranslationKey,
  ownTranslationSettings
} from '../utils/translation-own.mts';
import type { OwnTranslation, OwnTranslationRow } from '../utils/translation-own.mts';
import type { PoolLike } from '../utils/notifications-store.mts';
import { takeCharacters } from '../utils/translation-usage.mts';
import { providerInvitationRedis } from '../utils/provider-invitations.mts';
import type { InvitationRedis } from '../utils/provider-invitations.mts';
import { enforceUserRateLimit, hashIdentifier } from '../utils/user-rate-limit.mts';

const { MoleculerError } = moleculer.Errors;

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
/** For a translation a better one may soon take the place of, as one by the service that stood in. */
const PASSING_MS = 10 * 60_000;
/** Kept translations: at most this many characters (source and translation), the least recently used leave first. */
const MAX_KEPT_CHARACTERS = 5_000_000;
/** Accounts whose own service is kept ready in memory; the others are read again when they translate. */
const MAX_OWN_ENGINES = 500;

interface ApiContext {
  params: Record<string, unknown>;
  meta: {
    webId?: unknown;
    impersonatedUser?: unknown;
    $responseHeaders?: Record<string, string>;
  };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
interface Kept {
  translated: TranslatedText;
  characters: number;
  until: number;
}
/** One service in use: the provider's, or an account's own. */
interface Engine {
  /** Null is the provider's. An account's translations are kept for that account only. */
  own: { account: string; row: OwnTranslationRow; details: OwnTranslation } | null;
  settings: TranslationSettings;
  client: TranslationClient;
  offered: { languages: ServiceLanguage[]; until: number } | null;
}
interface OwnTranslations {
  store: Pick<OwnTranslationStore, 'get' | 'remove'>;
  key: Buffer;
}
interface TranslationApiThis {
  settings: { routePath: string; baseUrl: string; pgUrl: string; ownKeys: boolean };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: { info: (message: string) => void; warn: (message: string) => void; error: (message: string) => void };
  /** The provider's service; null when it has none. */
  provider: Engine | null;
  /** Null when accounts can't set their own. */
  ownTranslations: OwnTranslations | null;
  /** Also there while own keys are turned off, so that a deleted account leaves none behind. */
  ownStore: OwnTranslationStore | null;
  closeStore: (() => Promise<void>) | null;
  ownEngines: Map<string, Engine>;
  /** Set by tests; the shared connection otherwise. */
  usageRedis?: () => Promise<InvitationRedis>;
  kept: Map<string, Kept>;
  keptCharacters: number;
  requireAccount: (ctx: ApiContext) => Promise<string>;
  requireOwnTranslations: () => OwnTranslations;
  /** Tests replace it. */
  createClient: typeof createTranslationClient;
  ownRow: (account: string) => Promise<OwnTranslationRow | null>;
  ownEngine: (account: string, row: OwnTranslationRow, details: OwnTranslation) => Engine;
  engineFor: (account: string) => Promise<Engine>;
  statusFor: (account: string) => Promise<Record<string, unknown>>;
  languages: (engine: Engine) => Promise<ServiceLanguage[]>;
  recall: (key: string) => TranslatedText | null;
  keep: (key: string, original: string, translated: TranslatedText) => void;
  fail: (error: unknown, engine: Engine) => never;
}

const invalid = (message: string) => new MoleculerError(message, 400, 'INVALID_INPUT');
const unsupported = (message: string) => new MoleculerError(message, 422, 'TRANSLATION_LANGUAGE_UNSUPPORTED');
const serviceInfo = (service: TranslationServiceId) => ({ id: service, ...TRANSLATION_SERVICES[service] });
const keyLost = () =>
  new MoleculerError('Your translation key can no longer be read, please enter it again', 422, 'TRANSLATION_KEY_LOST');

function readTexts(value: unknown): string[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_TEXTS) {
    throw invalid(`texts must be a list of 1 to ${MAX_TEXTS} texts`);
  }
  if (!value.every((text): text is string => typeof text === 'string')) throw invalid('Each text must be a string');
  if (value.reduce((sum, text) => sum + text.length, 0) > MAX_CHARACTERS) {
    throw new MoleculerError(`The texts are longer than ${MAX_CHARACTERS} characters`, 413, 'TRANSLATION_TOO_LONG');
  }
  return value;
}

export const TranslationApiService = {
  name: 'translation-api',
  dependencies: ['api'],
  settings: {
    routePath: '/api/translation',
    baseUrl: (process.env.SEMAPPS_HOME_URL || '').replace(/\/+$/u, ''),
    pgUrl: process.env.NOTIFICATIONS_PG_URL || process.env.DATABASE_URL || '',
    ownKeys: (process.env.TRANSLATION_OWN_KEYS || '').trim().toLowerCase() !== 'false'
  },
  created(this: TranslationApiThis) {
    this.kept = new Map();
    this.keptCharacters = 0;
    this.ownTranslations = null;
    this.ownStore = null;
    this.closeStore = null;
    this.ownEngines = new Map();
    this.createClient = createTranslationClient;
    const { settings, problem } = readTranslationSettings();
    const onStandIn = (texts: number, why: string, done: boolean) =>
      this.logger.warn(
        done
          ? `[Translation] LibreTranslate stood in for ${texts} text(s): ${why}`
          : `[Translation] ${texts} text(s) left as they were, as LibreTranslate lacks the language: ${why}`
      );
    this.provider = settings && {
      own: null,
      settings,
      client: createTranslationClient(settings, { onStandIn }),
      offered: null
    };
    if (problem) this.logger.error(`[Translation] Off: ${problem}`);
    if (settings) this.logger.info(`[Translation] On, with ${TRANSLATION_SERVICES[settings.service].name}`);
  },
  async started(this: TranslationApiThis) {
    if (this.settings.pgUrl) {
      const { Pool } = createRequire(import.meta.url)('pg') as {
        Pool: new (config: object) => PoolLike & { on: (event: string, listener: (error: Error) => void) => void };
      };
      const pool = new Pool({
        connectionString: this.settings.pgUrl,
        max: 2,
        connectionTimeoutMillis: 5000,
        idleTimeoutMillis: 30_000,
        query_timeout: 10_000,
        allowExitOnIdle: true
      });
      pool.on('error', error => this.logger.error(`[Translation] Postgres: ${error.message}`));
      this.ownStore = new OwnTranslationStore(pool);
      this.closeStore = async () => pool.end?.();
    }
    if (this.settings.ownKeys && this.ownStore) {
      this.ownTranslations = { store: this.ownStore, key: ownTranslationKey(resolveAtprotoSyncKeys().current) };
    } else {
      this.logger.info('[Translation] Accounts cannot add their own key (TRANSLATION_OWN_KEYS, NOTIFICATIONS_PG_URL)');
    }
    await this.broker.call('api.addRoute', {
      route: {
        name: 'translation-api',
        path: this.settings.routePath,
        authorization: true,
        authentication: true,
        // Room for MAX_CHARACTERS in any script, escaped or not.
        bodyParsers: { json: { strict: true, limit: '256kb' } },
        onBeforeCall(ctx: ApiContext) {
          ctx.meta.$responseHeaders = {
            ...(ctx.meta.$responseHeaders || {}),
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff'
          };
        },
        aliases: {
          'GET /': 'translation-api.status',
          'GET /languages': 'translation-api.languages',
          'POST /': 'translation-api.translate',
          'DELETE /own': 'translation-api.removeOwn'
        }
      },
      toBottom: false
    });
  },
  async stopped(this: TranslationApiThis) {
    await this.closeStore?.().catch(() => undefined);
  },
  actions: {
    async status(this: TranslationApiThis, ctx: ApiContext) {
      const status = await this.statusFor(await this.requireAccount(ctx));
      // Apps ask this when someone opens them: by the time they translate, the model is there.
      if (!status.own) this.provider?.client.wake?.();
      return status;
    },

    async removeOwn(this: TranslationApiThis, ctx: ApiContext) {
      const account = await this.requireAccount(ctx);
      const { store } = this.requireOwnTranslations();
      try {
        await store.remove(account);
      } catch (error) {
        this.logger.error(`[Translation] An account's own service was not removed: ${(error as Error)?.message}`);
        throw new MoleculerError('Your key could not be removed, please try again', 503, 'TRANSLATION_UNAVAILABLE');
      }
      this.ownEngines.delete(account);
      return this.statusFor(account);
    },

    /** Called when an account is deleted (services/management.mts); not on the API. */
    forgetAccount: {
      visibility: 'public',
      async handler(this: TranslationApiThis, ctx: { params: { webId: string } }) {
        this.ownEngines.delete(ctx.params.webId);
        await this.ownStore?.remove(ctx.params.webId);
      }
    },

    async languages(this: TranslationApiThis, ctx: ApiContext) {
      const engine = await this.engineFor(await this.requireAccount(ctx));
      const offered = await this.languages(engine);
      return {
        service: serviceInfo(engine.settings.service),
        languages: offered.map(({ code, name, source, target }) => ({
          tag: canonicalTag(code) ?? code,
          name,
          source,
          target
        }))
      };
    },

    async translate(this: TranslationApiThis, ctx: ApiContext) {
      const account = await this.requireAccount(ctx);

      const texts = readTexts(ctx.params.texts);
      const format = (ctx.params.format ?? 'text') as TranslationFormat;
      if (format !== 'text' && format !== 'html') throw invalid('format must be text or html');
      if (!canonicalTag(ctx.params.target)) throw invalid('target must be a language tag, such as "fr" or "pt-BR"');
      const named = ctx.params.source ?? null;
      if (named !== null && !canonicalTag(named)) throw invalid('source must be a language tag, or left out');
      await enforceUserRateLimit(ctx, 'translation', account, this.logger);

      const engine = await this.engineFor(account);
      const { settings, client, own } = engine;
      const offered = await this.languages(engine);
      const target = matchLanguage(ctx.params.target, offered.filter(l => l.target).map(l => l.code));
      if (!target) throw unsupported('This language is not one the translation service translates to');
      // A post's stated language can be one the service does not know by that name: then it detects the language.
      const source = named === null ? null : matchLanguage(named, offered.filter(l => l.source).map(l => l.code));
      const pairs = source === null ? undefined : offered.find(l => l.code === source)?.targets;
      if (source !== target && pairs && !pairs.includes(target)) {
        throw unsupported('The translation service does not translate between these two languages');
      }

      // Nothing to translate in an empty text, or in one already in the asked language.
      const asIs = (text: string) => !text.trim() || source === target;
      // What came from someone's own key is theirs, and a new key or service starts afresh.
      const scope = own && [own.account, own.row.sealed];
      // The service that stands in may tell apart what is one language to the chosen one (pt-BR and pt-PT).
      const asked = settings.fallback ? canonicalTag(ctx.params.target) : null;
      const keyOf = (text: string) => hashIdentifier(JSON.stringify([scope, source, target, asked, format, text]));
      const results = texts.map(text =>
        asIs(text) ? { text, source: canonicalTag(source) } : this.recall(keyOf(text))
      );
      const missing = [...new Set(texts.filter((_text, index) => !results[index]))];

      if (missing.length > 0) {
        const giveBack = own
          ? null
          : await takeCharacters(
              account,
              missing.reduce((sum, text) => sum + text.length, 0),
              { ...settings, redis: this.usageRedis ?? providerInvitationRedis }
            );
        let fresh: TranslatedText[];
        try {
          fresh = await client.translate({
            texts: missing,
            source,
            target,
            format,
            askedTarget: canonicalTag(ctx.params.target) ?? target,
            account,
            onBetter: (text, translated) => this.keep(keyOf(text), text, translated)
          });
        } catch (error) {
          if (!translationError(error).data.billed) await giveBack?.();
          return this.fail(error, engine);
        }
        const byText = new Map(missing.map((text, index) => [text, fresh[index] as TranslatedText]));
        for (const [text, translated] of byText) this.keep(keyOf(text), text, translated);
        texts.forEach((text, index) => {
          results[index] ??= byText.get(text) as TranslatedText;
        });
      }

      // Each translation says so when another service than the named one made it; when all were, that one is named.
      const made = (results as TranslatedText[]).filter((_result, index) => !asIs(texts[index] as string));
      const stoodIn = made.length > 0 && made.every(({ by }) => by && by === made[0]!.by) ? made[0]!.by : null;
      const service = stoodIn ?? settings.service;
      const translations = (results as TranslatedText[]).map(({ text, source: from, by, passing }) => ({
        text,
        source: from,
        // A better one may be had soon: an app keeps this one for a short while only.
        ...(passing ? { passing } : {}),
        ...(by && by !== service ? { service: serviceInfo(by) } : {})
      }));
      return { service: serviceInfo(service), target: canonicalTag(target) ?? target, translations };
    }
  },
  methods: {
    /** The signed-in account, or the one behind an app it registered: each uses the account's own daily characters. */
    async requireAccount(this: TranslationApiThis, ctx: ApiContext) {
      const caller = typeof ctx.meta.webId === 'string' ? ctx.meta.webId.trim() : '';
      if (!caller || caller === 'anon' || caller === 'system') {
        throw new MoleculerError('Authentication required', 401, 'LOGIN_REQUIRED');
      }
      const impersonated = typeof ctx.meta.impersonatedUser === 'string' ? ctx.meta.impersonatedUser.trim() : '';
      const account = impersonated || caller;
      const base = this.settings.baseUrl;
      if (!base || !account.startsWith(`${base}/`)) {
        throw new MoleculerError('Only accounts of this provider can translate here', 403, 'FORBIDDEN');
      }
      if (account !== caller) {
        const registered = await ctx.call<boolean>('app-registrations.isRegistered', {
          appUri: caller,
          podOwner: account
        });
        if (!registered) throw new MoleculerError('Only registered applications can translate here', 403, 'FORBIDDEN');
      }
      return account;
    },
    requireOwnTranslations(this: TranslationApiThis) {
      if (!this.ownTranslations) {
        throw new MoleculerError('This provider does not take personal translation keys', 409, 'TRANSLATION_OWN_OFF');
      }
      return this.ownTranslations;
    },
    async ownRow(this: TranslationApiThis, account: string) {
      if (!this.ownTranslations) return null;
      try {
        return await this.ownTranslations.store.get(account);
      } catch (error) {
        // Not the provider's service instead: this account may have chosen another for its texts.
        this.logger.error(`[Translation] Personal keys can't be read: ${(error as Error)?.message}`);
        throw new MoleculerError('Translation is not available right now', 503, 'TRANSLATION_UNAVAILABLE');
      }
    },
    ownEngine(this: TranslationApiThis, account: string, row: OwnTranslationRow, details: OwnTranslation) {
      const settings = ownTranslationSettings(details, this.provider?.settings.timeoutMs);
      const client = this.createClient(settings, details.url === null ? {} : { fetchImpl: fetchPublic });
      return { own: { account, row, details }, settings, client, offered: null };
    },
    /** The account's own service when it has one, else the provider's. */
    async engineFor(this: TranslationApiThis, account: string) {
      const row = await this.ownRow(account);
      if (!row) {
        this.ownEngines.delete(account);
        if (this.provider) return this.provider;
        throw new MoleculerError('Translation is not set up on this provider', 503, 'TRANSLATION_OFF');
      }
      // Read each time, so a key replaced or removed through another process of the backend counts here at once.
      const ready = this.ownEngines.get(account);
      if (ready?.own?.row.sealed === row.sealed) return ready;
      const details = openOwnTranslation(this.requireOwnTranslations().key, account, row.sealed);
      if (!details) throw keyLost();
      const engine = this.ownEngine(account, row, details);
      this.ownEngines.delete(account);
      this.ownEngines.set(account, engine);
      if (this.ownEngines.size > MAX_OWN_ENGINES) this.ownEngines.delete(this.ownEngines.keys().next().value as string);
      return engine;
    },
    async statusFor(this: TranslationApiThis, account: string) {
      const row = await this.ownRow(account);
      const details = row && openOwnTranslation(this.requireOwnTranslations().key, account, row.sealed);
      const inUse = row ? row.service : (this.provider?.settings.service ?? null);
      return {
        available: Boolean(inUse),
        service: inUse && serviceInfo(inUse),
        providerService: this.provider && serviceInfo(this.provider.settings.service),
        // `readable` is false when the key has to be entered again; the key itself is never answered.
        own: row && {
          service: serviceInfo(row.service),
          url: details?.url ?? null,
          free: Boolean(details && isFreeDeepl(details)),
          readable: Boolean(details)
        },
        // The services an account could set a key for here: none, any more. Apps from before still read this.
        ownServices: [],
        limits: { texts: MAX_TEXTS, characters: MAX_CHARACTERS }
      };
    },
    async languages(this: TranslationApiThis, engine: Engine) {
      if (engine.offered && engine.offered.until > Date.now()) return engine.offered.languages;
      try {
        const languages = await engine.client.languages();
        // With a service behind the chosen one, its languages are missing while it is away.
        engine.offered = { languages, until: Date.now() + (engine.settings.fallback ? HOUR_MS : DAY_MS) };
        return languages;
      } catch (error) {
        // Languages are only ever added: a list from yesterday is better than no translation.
        if (engine.offered) return engine.offered.languages;
        return this.fail(error, engine);
      }
    },
    recall(this: TranslationApiThis, key: string) {
      const found = this.kept.get(key);
      if (!found) return null;
      this.kept.delete(key);
      if (found.until <= Date.now()) {
        this.keptCharacters -= found.characters;
        return null;
      }
      // Back in at the end: the first entries are the ones used longest ago.
      this.kept.set(key, found);
      return found.translated;
    },
    keep(this: TranslationApiThis, key: string, original: string, translated: TranslatedText) {
      // Nobody could translate it just now: the next one who asks may have more luck.
      if (translated.passing && translated.source && !translated.by && translated.text === original) return;
      const before = this.kept.get(key);
      // Another request had the chosen service's meanwhile.
      if (translated.passing && before && !before.translated.passing && before.until > Date.now()) return;
      this.keptCharacters -= before?.characters ?? 0;
      this.kept.delete(key);
      const characters = original.length + translated.text.length;
      this.kept.set(key, { translated, characters, until: Date.now() + (translated.passing ? PASSING_MS : DAY_MS) });
      this.keptCharacters += characters;
      for (const [oldest, { characters: freed }] of this.kept) {
        if (this.keptCharacters <= MAX_KEPT_CHARACTERS) break;
        this.kept.delete(oldest);
        this.keptCharacters -= freed;
      }
    },
    /** Logs what went wrong, never the texts, and answers the app. */
    fail(this: TranslationApiThis, error: unknown, { own, settings }: Engine): never {
      const answer = own ? ownTranslationError(error, settings.service) : translationError(error);
      this.logger.warn(`[Translation] ${answer.type}: ${(error as Error)?.message}`);
      throw answer;
    }
  }
};

// Moleculer's service loader reads the default export.
export default TranslationApiService;
