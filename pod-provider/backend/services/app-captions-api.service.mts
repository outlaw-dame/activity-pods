/**
 * Captions for the signed-in account's own videos and sounds, for it and its apps:
 *
 *   POST /api/captions       { url, language? }  -> 202 { id, status, progress, language, vtt }
 *   GET  /api/captions/{id}                      -> the same, until status is "done" (vtt holds WebVTT) or "failed"
 *
 * The words are made on this server's own machines by open models (the captions service, through the media pipeline);
 * the file goes to nobody else. The answer is a first version for the author to check: nothing is stored or published.
 * An app that posts them saves the WebVTT as a file on the Pod and names it in the attachment's `subtitleLanguage`, or
 * for a post on Bluesky gives it to POST /api/atproto/records/media.
 *
 * Who may ask: whoever may post for the account (utils/app-acting-account.mts), for a file it may read itself. An id
 * is signed for the account it was given to, so no other account can fetch the words with it.
 *
 * `language` (BCP 47) is the author's word for what is spoken; without it the service listens for the language.
 * Off switch: POD_CAPTIONS=false; also off where the pipeline has no captions service.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
import moleculer from 'moleculer';
import { resolveActingAccount, type ActingAccountContext } from '../utils/app-acting-account.mts';
import { readableOwnFile } from '../utils/own-file.mts';
import { originOf } from '../utils/remote-media-links.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';

const { MoleculerError } = moleculer.Errors;

/** The pipeline first takes the sound out of the file, which for a long video takes a while. */
const START_TIMEOUT_MS = 170_000;
const READ_TIMEOUT_MS = 20_000;
const JOB_ID = /^([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\.([A-Za-z0-9_-]{43})$/u;
const LANGUAGE = /^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8}){0,4}$/u;

interface ApiContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown> & {
    webId?: string;
    impersonatedUser?: string;
    $statusCode?: number;
    $responseHeaders?: Record<string, string>;
  };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
interface ServiceThis {
  settings: { path: string; enabled: boolean; baseUrl: string; pipeline: string; token: string };
  broker: { call: (action: string, params?: object) => Promise<unknown> };
  logger: { warn: (message: string, meta?: Record<string, unknown>) => void };
  sign: (job: string, account: string) => string;
  ask: (ctx: ApiContext, account: string, path: string, init: RequestInit, timeoutMs: number) => Promise<unknown>;
}

/** What the pipeline says is wrong with a file, as an app gets it. */
const REFUSED: Record<string, string> = {
  'no-sound': 'The file has no sound to make captions from',
  'too-long': 'The file is too long to make captions for',
  'unsupported-media-type': 'Captions can only be made for a video or a sound'
};

const AppCaptionsApiService = {
  name: 'app-captions-api',
  dependencies: ['api'],
  settings: {
    path: '/api/captions',
    enabled: process.env.POD_CAPTIONS !== 'false',
    baseUrl: String(process.env.SEMAPPS_HOME_URL || '').replace(/\/$/u, ''),
    pipeline: originOf(process.env.MEDIA_PIPELINE_INGRESS_URL || '') || '',
    token: String(process.env.MEDIA_PIPELINE_TOKEN || '').trim()
  },
  async started(this: ServiceThis) {
    if (!this.settings.enabled || !this.settings.pipeline || !this.settings.token) return;
    await this.broker.call('api.addRoute', {
      route: {
        name: 'app-captions',
        path: this.settings.path,
        authorization: true,
        authentication: true,
        bodyParsers: { json: { strict: true, limit: '8kb' } },
        onBeforeCall: (ctx: ApiContext) => {
          ctx.meta.$responseHeaders = {
            ...(ctx.meta.$responseHeaders || {}),
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff'
          };
        },
        aliases: {
          'POST /': 'app-captions-api.make',
          'GET /:id': 'app-captions-api.get'
        }
      },
      toBottom: false
    });
  },
  actions: {
    make: {
      async handler(this: ServiceThis, ctx: ApiContext) {
        const account = await resolveActingAccount(ctx as unknown as ActingAccountContext, this.settings.baseUrl);
        const { language } = ctx.params;
        if (language !== undefined && language !== null && (typeof language !== 'string' || !LANGUAGE.test(language))) {
          throw new MoleculerError('language must be a language tag such as "pt-BR"', 400, 'InvalidRequest');
        }
        const sourceUrl = await readableOwnFile(ctx, ctx.params.url, account);
        await enforceUserRateLimit(ctx, 'captions_make', account, this.logger);
        return this.ask(
          ctx,
          account,
          '/internal/captions',
          {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ sourceUrl, ...(language ? { language } : {}) })
          },
          START_TIMEOUT_MS
        );
      }
    },
    get: {
      async handler(this: ServiceThis, ctx: ApiContext) {
        const account = await resolveActingAccount(ctx as unknown as ActingAccountContext, this.settings.baseUrl);
        const [, job, signature] = JOB_ID.exec(typeof ctx.params.id === 'string' ? ctx.params.id : '') || [];
        const expected = job ? this.sign(job, account) : '';
        if (!job || !signature || !timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
          throw new MoleculerError('There are no such captions', 404, 'NotFound');
        }
        return this.ask(ctx, account, `/internal/captions/${job}`, { method: 'GET' }, READ_TIMEOUT_MS);
      }
    }
  },
  methods: {
    /** Ties a job to the account it was made for, with nothing to store. */
    sign(this: ServiceThis, job: string, account: string) {
      return createHmac('sha256', this.settings.token).update(`captions\n${account}\n${job}`).digest('base64url');
    },
    async ask(this: ServiceThis, ctx: ApiContext, account: string, path: string, init: RequestInit, timeoutMs: number) {
      let status = 0;
      let body: Record<string, unknown> | null = null;
      try {
        const response = await fetch(new URL(path, this.settings.pipeline), {
          ...init,
          headers: { ...(init.headers as Record<string, string>), authorization: `Bearer ${this.settings.token}` },
          redirect: 'error',
          signal: AbortSignal.timeout(timeoutMs)
        });
        status = response.status;
        body = (await response.json().catch(() => null)) as Record<string, unknown> | null;
      } catch (error) {
        this.logger.warn('[app-captions-api] The media pipeline did not answer', { error: (error as Error).message });
      }
      if (body && (status === 200 || status === 202) && typeof body.id === 'string') {
        ctx.meta.$statusCode = status;
        const { id, progress, language, vtt } = body;
        return { id: `${id}.${this.sign(id as string, account)}`, status: body.status, progress, language, vtt };
      }
      const reason = typeof body?.error === 'string' ? body.error : '';
      if (status === 404) throw new MoleculerError('There are no such captions, or no such file', 404, 'NotFound');
      if (status === 422) {
        throw new MoleculerError(REFUSED[reason] || 'Captions could not be made for this file', 422, 'Unusable', {
          reason
        });
      }
      throw new MoleculerError('Captions cannot be made right now', 503, 'Unavailable', {
        reason: status === 501 ? 'off' : reason === 'busy' ? 'busy' : 'unavailable'
      });
    }
  }
};

// Moleculer's service loader reads the default export.
export default AppCaptionsApiService;
export { AppCaptionsApiService };
