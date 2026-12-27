/**
 * Translation for the signed-in account's apps, through the service this provider is set up with
 * (utils/translation.mts; TRANSLATION_SERVICE and the settings beside it in .env.example):
 *
 *  - GET  /api/translation            whether translation is on, which service does it, and the limits of a request
 *  - GET  /api/translation/languages  the languages it translates from and to
 *  - POST /api/translation            { texts, target, source?, format? } -> { translations: [{ text, source }], ... }
 *
 * The service's key stays here, and its server never sees who asked: only the texts and the languages are sent. An app
 * should say which service translated (`service` is in every answer), and must clean translated HTML as it cleans the
 * original. Translations are kept in memory for a day, so a post many people open is sent once; nothing is stored.
 */
import moleculer from 'moleculer';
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
  TranslationSettings
} from '../utils/translation.mts';
import { takeCharacters } from '../utils/translation-usage.mts';
import { providerInvitationRedis } from '../utils/provider-invitations.mts';
import type { InvitationRedis } from '../utils/provider-invitations.mts';
import { enforceUserRateLimit, hashIdentifier } from '../utils/user-rate-limit.mts';

const { MoleculerError } = moleculer.Errors;

const DAY_MS = 86_400_000;
/** Kept translations: at most this many characters (source and translation), the least recently used leave first. */
const MAX_KEPT_CHARACTERS = 5_000_000;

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
interface TranslationApiThis {
  settings: { routePath: string; baseUrl: string };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: { info: (message: string) => void; warn: (message: string) => void; error: (message: string) => void };
  translation: TranslationSettings | null;
  client: TranslationClient | null;
  /** Set by tests; the shared connection otherwise. */
  usageRedis?: () => Promise<InvitationRedis>;
  kept: Map<string, Kept>;
  keptCharacters: number;
  offered: { languages: ServiceLanguage[]; until: number } | null;
  requireAccount: (ctx: ApiContext) => Promise<string>;
  requireClient: () => { settings: TranslationSettings; client: TranslationClient };
  languages: () => Promise<ServiceLanguage[]>;
  recall: (key: string) => TranslatedText | null;
  keep: (key: string, original: string, translated: TranslatedText) => void;
  fail: (error: unknown) => never;
}

const invalid = (message: string) => new MoleculerError(message, 400, 'INVALID_INPUT');
const unsupported = (message: string) => new MoleculerError(message, 422, 'TRANSLATION_LANGUAGE_UNSUPPORTED');
const serviceInfo = (settings: TranslationSettings) => ({
  id: settings.service,
  ...TRANSLATION_SERVICES[settings.service]
});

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
    baseUrl: (process.env.SEMAPPS_HOME_URL || '').replace(/\/+$/u, '')
  },
  created(this: TranslationApiThis) {
    this.kept = new Map();
    this.keptCharacters = 0;
    this.offered = null;
    const { settings, problem } = readTranslationSettings();
    this.translation = settings;
    this.client = settings && createTranslationClient(settings);
    if (problem) this.logger.error(`[Translation] Off: ${problem}`);
    if (settings) this.logger.info(`[Translation] On, with ${TRANSLATION_SERVICES[settings.service].name}`);
  },
  async started(this: TranslationApiThis) {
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
          'POST /': 'translation-api.translate'
        }
      },
      toBottom: false
    });
  },
  actions: {
    async status(this: TranslationApiThis, ctx: ApiContext) {
      await this.requireAccount(ctx);
      return {
        available: Boolean(this.translation),
        service: this.translation && serviceInfo(this.translation),
        limits: { texts: MAX_TEXTS, characters: MAX_CHARACTERS }
      };
    },

    async languages(this: TranslationApiThis, ctx: ApiContext) {
      await this.requireAccount(ctx);
      const { settings } = this.requireClient();
      const offered = await this.languages();
      return {
        service: serviceInfo(settings),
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
      const { settings, client } = this.requireClient();

      const texts = readTexts(ctx.params.texts);
      const format = (ctx.params.format ?? 'text') as TranslationFormat;
      if (format !== 'text' && format !== 'html') throw invalid('format must be text or html');
      if (!canonicalTag(ctx.params.target)) throw invalid('target must be a language tag, such as "fr" or "pt-BR"');
      const named = ctx.params.source ?? null;
      if (named !== null && !canonicalTag(named)) throw invalid('source must be a language tag, or left out');
      await enforceUserRateLimit(ctx, 'translation', account, this.logger);

      const offered = await this.languages();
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
      const keyOf = (text: string) => hashIdentifier(JSON.stringify([source, target, format, text]));
      const results = texts.map(text =>
        asIs(text) ? { text, source: canonicalTag(source) } : this.recall(keyOf(text))
      );
      const missing = [...new Set(texts.filter((_text, index) => !results[index]))];

      if (missing.length > 0) {
        const giveBack = await takeCharacters(
          account,
          missing.reduce((sum, text) => sum + text.length, 0),
          { ...settings, redis: this.usageRedis ?? providerInvitationRedis }
        );
        let fresh: TranslatedText[];
        try {
          fresh = await client.translate({ texts: missing, source, target, format });
        } catch (error) {
          if (!translationError(error).data.billed) await giveBack();
          return this.fail(error);
        }
        const byText = new Map(missing.map((text, index) => [text, fresh[index] as TranslatedText]));
        for (const [text, translated] of byText) this.keep(keyOf(text), text, translated);
        texts.forEach((text, index) => {
          results[index] ??= byText.get(text) as TranslatedText;
        });
      }

      return { service: serviceInfo(settings), target: canonicalTag(target) ?? target, translations: results };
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
    requireClient(this: TranslationApiThis) {
      if (!this.translation || !this.client) {
        throw new MoleculerError('Translation is not set up on this provider', 503, 'TRANSLATION_OFF');
      }
      return { settings: this.translation, client: this.client };
    },
    async languages(this: TranslationApiThis) {
      if (this.offered && this.offered.until > Date.now()) return this.offered.languages;
      const { client } = this.requireClient();
      try {
        const languages = await client.languages();
        this.offered = { languages, until: Date.now() + DAY_MS };
        return languages;
      } catch (error) {
        // Languages are only ever added: a list from yesterday is better than no translation.
        if (this.offered) return this.offered.languages;
        return this.fail(error);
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
      this.keptCharacters -= this.kept.get(key)?.characters ?? 0;
      this.kept.delete(key);
      const characters = original.length + translated.text.length;
      this.kept.set(key, { translated, characters, until: Date.now() + DAY_MS });
      this.keptCharacters += characters;
      for (const [oldest, { characters: freed }] of this.kept) {
        if (this.keptCharacters <= MAX_KEPT_CHARACTERS) break;
        this.kept.delete(oldest);
        this.keptCharacters -= freed;
      }
    },
    /** Logs what went wrong, never the texts, and answers the app. */
    fail(this: TranslationApiThis, error: unknown): never {
      const answer = translationError(error);
      this.logger.warn(`[Translation] ${answer.type}: ${(error as Error)?.message}`);
      throw answer;
    }
  }
};

// Moleculer's service loader reads the default export.
export default TranslationApiService;
