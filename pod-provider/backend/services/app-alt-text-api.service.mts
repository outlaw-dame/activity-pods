/**
 * A first version of the alt text of a picture, a GIF or a video, for the signed-in account and its apps:
 *
 *   GET  /api/alt-text                                 -> { available, model: { name, url, own } | null }
 *   POST /api/alt-text { kind, pictures, language? }   -> { text, language, model }
 *
 * `pictures` are JPEG files in base64 that the app made small: the picture itself, or up to four moments of a video in
 * their order. `language` (BCP 47) is the one to write in, English without it. An app asks only when the author taps
 * for it, and the answer is for the author to check: nothing is stored, published or logged.
 *
 * The small model on the provider's own server is good at English only, so its words are translated into any other
 * language by this provider's translation service, when that runs here too. Without one the answer is in English, which
 * `language` then says.
 *
 * The model runs on this provider's own server unless ALT_TEXT_SERVICE=cloudflare; `model.own` says which, so an app
 * can tell the author before the picture goes anywhere. Who may ask: whoever may post for the account
 * (utils/app-acting-account.mts).
 */
import moleculer from 'moleculer';
import {
  AltTextError,
  createAltTextClient,
  jpegSize,
  languageName,
  MAX_PICTURE_BYTES,
  MAX_PICTURES,
  MAX_SIDE,
  readAltTextSettings,
  type AltTextClient,
  type AltTextKind,
  type AltTextSettings
} from '../utils/alt-text.mts';
import { resolveActingAccount, type ActingAccountContext } from '../utils/app-acting-account.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';

const { MoleculerError } = moleculer.Errors;

interface ApiContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown> & {
    webId?: string;
    impersonatedUser?: string;
    $responseHeaders?: Record<string, string>;
  };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
interface ServiceThis {
  translated: (ctx: ApiContext, text: string, target: string) => Promise<string | null>;
  settings: { path: string; baseUrl: string };
  broker: { call: (action: string, params?: object) => Promise<unknown> };
  logger: {
    info: (message: string) => void;
    warn: (message: string, meta?: Record<string, unknown>) => void;
    error: (message: string) => void;
  };
  engine: { settings: AltTextSettings; client: AltTextClient } | null;
}

/** Services of ours (services/translation-api.service.mts): a description goes to no other company unannounced. */
const TRANSLATES_HERE = new Set<unknown>(['hymt', 'libretranslate']);

const KINDS: readonly AltTextKind[] = ['picture', 'gif', 'video'];
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/u;
/** Room for the pictures in base64, and the little around them. */
const BODY_LIMIT = Math.ceil((MAX_PICTURES * MAX_PICTURE_BYTES * 4) / 3) + 8_192;

const invalid = (message: string) => new MoleculerError(message, 400, 'InvalidRequest');

function readPictures(given: unknown, kind: AltTextKind): string[] {
  const most = kind === 'picture' ? 1 : MAX_PICTURES;
  if (!Array.isArray(given) || given.length === 0 || given.length > most) {
    throw invalid(`pictures must be a list of 1 to ${most} JPEG files in base64`);
  }
  return given.map((picture: unknown) => {
    if (typeof picture !== 'string' || picture.length > (MAX_PICTURE_BYTES * 4) / 3 + 4 || !BASE64.test(picture)) {
      throw invalid(`Each picture must be a JPEG file of up to ${MAX_PICTURE_BYTES} bytes in base64`);
    }
    const size = jpegSize(Buffer.from(picture, 'base64'));
    if (!size || Math.max(size.width, size.height) > MAX_SIDE) {
      throw invalid(`Each picture must be a JPEG file with sides of up to ${MAX_SIDE} pixels`);
    }
    return picture;
  });
}

const AppAltTextApiService = {
  name: 'app-alt-text-api',
  dependencies: ['api'],
  settings: {
    path: '/api/alt-text',
    baseUrl: String(process.env.SEMAPPS_HOME_URL || '').replace(/\/$/u, '')
  },
  created(this: ServiceThis) {
    const { settings, problem } = readAltTextSettings();
    this.engine = settings && { settings, client: createAltTextClient(settings) };
    if (problem) this.logger.error(`[app-alt-text-api] Off: ${problem}`);
    if (settings) this.logger.info(`[app-alt-text-api] On, with ${settings.shown.name}`);
  },
  async started(this: ServiceThis) {
    await this.broker.call('api.addRoute', {
      route: {
        name: 'app-alt-text',
        path: this.settings.path,
        authorization: true,
        authentication: true,
        bodyParsers: { json: { strict: true, limit: BODY_LIMIT } },
        onBeforeCall: (ctx: ApiContext) => {
          ctx.meta.$responseHeaders = {
            ...(ctx.meta.$responseHeaders || {}),
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff'
          };
        },
        aliases: {
          'GET /': 'app-alt-text-api.status',
          'POST /': 'app-alt-text-api.write'
        }
      },
      toBottom: false
    });
  },
  actions: {
    status: {
      async handler(this: ServiceThis, ctx: ApiContext) {
        await resolveActingAccount(ctx as unknown as ActingAccountContext, this.settings.baseUrl);
        // An app asks this when its author opens the description: by the time they tap, the model is there.
        this.engine?.client.wake();
        return { available: Boolean(this.engine), model: this.engine?.settings.shown ?? null };
      }
    },
    write: {
      async handler(this: ServiceThis, ctx: ApiContext) {
        const account = await resolveActingAccount(ctx as unknown as ActingAccountContext, this.settings.baseUrl);
        const kind = ctx.params.kind as AltTextKind;
        if (!KINDS.includes(kind)) throw invalid('kind must be picture, gif or video');
        const tag = (ctx.params.language ?? 'en') as string;
        const language = languageName(tag);
        if (!language) throw invalid('language must be a language tag such as "pt-BR"');
        const inEnglish = /^en(?:-|$)/iu.test(tag.trim());
        const pictures = readPictures(ctx.params.pictures, kind);
        if (!this.engine) {
          throw new MoleculerError('Alt text is not written on this provider', 503, 'Unavailable', { reason: 'off' });
        }
        await enforceUserRateLimit(ctx, 'alt_text_write', account, this.logger);
        try {
          const { client, settings } = this.engine;
          const model = settings.shown;
          if (!model.own || inEnglish) {
            return { text: await client.write({ kind, pictures, language }), language: tag, model };
          }
          const text = await client.write({ kind, pictures, language: 'English' });
          const translated = await this.translated(ctx, text, tag);
          return translated === null ? { text, language: 'en', model } : { text: translated, language: tag, model };
        } catch (error) {
          const reason = error instanceof AltTextError ? error.reason : 'unavailable';
          this.logger.warn('[app-alt-text-api] No alt text', { reason, error: (error as Error)?.message });
          throw new MoleculerError('Alt text cannot be written right now', 503, 'Unavailable', { reason });
        }
      }
    }
  },
  methods: {
    async translated(this: ServiceThis, ctx: ApiContext, text: string, target: string) {
      try {
        const { service } = await ctx.call<{ service?: { id?: unknown } | null }>('translation-api.status', {});
        if (!TRANSLATES_HERE.has(service?.id)) return null;
        const { translations } = await ctx.call<{ translations?: { text?: unknown }[] }>('translation-api.translate', {
          texts: [text],
          source: 'en',
          target
        });
        const said = translations?.[0]?.text;
        return typeof said === 'string' && said.trim() ? said.trim() : null;
      } catch (error) {
        this.logger.warn('[app-alt-text-api] Left in English', { error: (error as Error)?.name });
        return null;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default AppAltTextApiService;
export { AppAltTextApiService };
