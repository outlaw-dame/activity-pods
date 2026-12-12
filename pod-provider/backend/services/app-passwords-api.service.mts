/**
 * App passwords for ATProto apps that sign in with a password (utils/app-passwords.mts says what they are).
 *
 *   GET    /auth/app-passwords        the account's app passwords (names and dates, never the passwords)
 *   POST   /auth/app-passwords        { name } -> the new app password, shown this once
 *   DELETE /auth/app-passwords/:id    remove one and sign out the ATProto sessions it started
 *
 * Every route needs a verified session (utils/owner-session.mts); creating one also needs a sign-in from the
 * last 10 minutes, and both changes mail the owner. Changes are rate limited per account.
 *
 * Signing out ATProto sessions: the sidecar keeps the ATProto sessions, labelled with the credential that
 * started them. revokeAtprotoSessions asks it to end every session of an account, or only those of one app
 * password (POST /api/internal/atproto/sessions/revoke). The emailed password reset and a password change call
 * it for the whole account. A failure stops the removal, so it can be retried.
 */
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import {
  MAX_APP_PASSWORDS,
  appPasswordCredential,
  newAppPasswordRecord,
  normalizeAppPasswordName,
  readAppPasswords,
  writeAppPasswords
} from '../utils/app-passwords.mts';
import { requireRecentSignIn, verifyOwnerSession } from '../utils/owner-session.mts';
import { sidecarBaseUrl } from '../utils/sidecar-base-url.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as Record<string, string | undefined>;

const { MoleculerError } = moleculer.Errors;

interface Account { '@id'?: string; webId?: string; appPasswords?: unknown; deletedAt?: unknown }
interface AppPasswordsContext {
  params: { name?: unknown; id?: unknown; webId?: string; credential?: string };
  meta: { $headers?: Record<string, unknown>; $statusCode?: number };
  call: <T = unknown>(action: string, params?: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<T>;
}
interface AppPasswordsServiceThis {
  settings: { routePath: string; reauthMaxAgeSec: number; sidecarBaseUrl: string; token: string; timeoutMs: number };
  broker: { call: (action: string, params?: Record<string, unknown>) => Promise<unknown> };
  logger: { info: (message: string) => void; warn: (message: string) => void };
  now?: () => number;
  fetchImpl?: typeof fetch;
  currentTime(): number;
  findAccount(ctx: AppPasswordsContext, webId: string): Promise<Account>;
  saveAppPasswords(ctx: AppPasswordsContext, account: Account, field: string | null): Promise<void>;
  revokeSessions(webId: string, credential?: string): Promise<void>;
  notifyOwner(ctx: AppPasswordsContext, webId: string, change: 'added' | 'removed', name: string): void;
}

const ID_PATTERN = /^[0-9a-f]{32}$/;

export const AppPasswordsApiService = {
  name: 'app-passwords-api',
  dependencies: ['api', 'auth.account', 'auth.jwt'],

  settings: {
    routePath: '/auth/app-passwords',
    reauthMaxAgeSec: 10 * 60,
    sidecarBaseUrl: sidecarBaseUrl(process.env, [
      'ATPROTO_SESSIONS_SIDECAR_URL',
      'ATPROTO_BLOCKS_SIDECAR_URL',
      'MRF_ADMIN_BASE_URL'
    ]),
    token: process.env.ACTIVITYPODS_TOKEN || '',
    timeoutMs: 5000
  },

  async started(this: AppPasswordsServiceThis) {
    const origin = String(process.env.WEBAUTHN_ORIGIN || CONFIG.FRONTEND_URL || CONFIG.BASE_URL).replace(/\/$/, '');
    await this.broker.call('api.addRoute', {
      route: {
        name: 'app-passwords-api',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false } },
        onBeforeCall(
          ctx: AppPasswordsContext,
          _route: unknown,
          req: { headers: Record<string, unknown> },
          res: { setHeader: (name: string, value: string) => void }
        ) {
          ctx.meta.$headers = req.headers;
          res.setHeader('Cache-Control', 'no-store');
        },
        aliases: {
          'GET /': 'app-passwords-api.list',
          'POST /': 'app-passwords-api.create',
          'DELETE /:id': 'app-passwords-api.remove'
        },
        cors: { origin: [origin], methods: ['GET', 'POST', 'DELETE', 'OPTIONS'], credentials: false }
      },
      toBottom: false
    });
    this.logger.info(`[AppPasswords] Routes registered under ${this.settings.routePath}`);
  },

  actions: {
    async list(this: AppPasswordsServiceThis, ctx: AppPasswordsContext) {
      const { webId } = await verifyOwnerSession(ctx);
      const account = await this.findAccount(ctx, webId);
      return readAppPasswords(account.appPasswords).map(({ id, name, createdAt }) => ({ id, name, createdAt }));
    },

    async create(this: AppPasswordsServiceThis, ctx: AppPasswordsContext) {
      const session = await verifyOwnerSession(ctx);
      requireRecentSignIn(session, this.currentTime(), this.settings.reauthMaxAgeSec, 'APP_PASSWORD_REAUTH_REQUIRED',
        'Sign in again to add an app password');
      const { webId } = session;
      const name = normalizeAppPasswordName(ctx.params.name);
      await enforceUserRateLimit(ctx, 'app_password_change', webId, this.logger);

      const account = await this.findAccount(ctx, webId);
      const records = readAppPasswords(account.appPasswords);
      if (records.length >= MAX_APP_PASSWORDS) {
        throw new MoleculerError(`An account can hold at most ${MAX_APP_PASSWORDS} app passwords; remove one first`,
          409, 'APP_PASSWORD_LIMIT_REACHED');
      }
      if (records.some(record => record.name.toLowerCase() === name.toLowerCase())) {
        throw new MoleculerError('An app password with this name already exists', 409, 'APP_PASSWORD_NAME_TAKEN');
      }

      const { record, password } = newAppPasswordRecord(name, this.currentTime());
      await this.saveAppPasswords(ctx, account, writeAppPasswords([...records, record]));
      this.notifyOwner(ctx, webId, 'added', name);
      ctx.meta.$statusCode = 201;
      return { id: record.id, name: record.name, createdAt: record.createdAt, password };
    },

    async remove(this: AppPasswordsServiceThis, ctx: AppPasswordsContext) {
      const { webId } = await verifyOwnerSession(ctx);
      const id = typeof ctx.params.id === 'string' ? ctx.params.id : '';
      if (!ID_PATTERN.test(id)) throw new MoleculerError('App password not found', 404, 'APP_PASSWORD_NOT_FOUND');
      await enforceUserRateLimit(ctx, 'app_password_change', webId, this.logger);

      const account = await this.findAccount(ctx, webId);
      const records = readAppPasswords(account.appPasswords);
      const record = records.find(entry => entry.id === id);
      if (!record) throw new MoleculerError('App password not found', 404, 'APP_PASSWORD_NOT_FOUND');

      // Sign out its sessions first: if that fails nothing changed and the person can try again.
      await this.revokeSessions(webId, appPasswordCredential(id));
      const rest = records.filter(entry => entry.id !== id);
      await this.saveAppPasswords(ctx, account, rest.length ? writeAppPasswords(rest) : null);
      this.notifyOwner(ctx, webId, 'removed', record.name);
      return { ok: true };
    },

    /** Emailed password reset: sign out every ATProto session, then remove every app password. */
    removeAllForWebId: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1 } },
      async handler(this: AppPasswordsServiceThis, ctx: AppPasswordsContext) {
        const webId = ctx.params.webId as string;
        await this.revokeSessions(webId);
        const account = await this.findAccount(ctx, webId).catch(() => null);
        if (account && readAppPasswords(account.appPasswords).length) await this.saveAppPasswords(ctx, account, null);
        return { ok: true };
      }
    },

    /** Sign out every ATProto session of an account (a password change). */
    revokeAtprotoSessions: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1 } },
      async handler(this: AppPasswordsServiceThis, ctx: AppPasswordsContext) {
        await this.revokeSessions(ctx.params.webId as string);
        return { ok: true };
      }
    }
  },

  methods: {
    currentTime(this: AppPasswordsServiceThis) {
      return this.now ? this.now() : Date.now();
    },

    async findAccount(this: AppPasswordsServiceThis, ctx: AppPasswordsContext, webId: string) {
      const account = await ctx.call<Account | null>('auth.account.findByWebId', { webId });
      if (!account || account.webId !== webId || account.deletedAt || !account['@id']) {
        throw new MoleculerError('Authentication required', 401, 'AUTH_REQUIRED');
      }
      return account;
    },

    async saveAppPasswords(this: AppPasswordsServiceThis, ctx: AppPasswordsContext, account: Account, field: string | null) {
      await ctx.call('auth.account.update', { id: account['@id'], appPasswords: field });
    },

    async revokeSessions(this: AppPasswordsServiceThis, webId: string, credential?: string) {
      const { sidecarBaseUrl: base, token, timeoutMs } = this.settings;
      if (!token) {
        throw new MoleculerError('ATProto sign-out is not configured', 503, 'ATPROTO_SESSIONS_UNAVAILABLE',
          { retryable: true });
      }
      let status = 0;
      try {
        const response = await (this.fetchImpl || fetch)(`${base}/api/internal/atproto/sessions/revoke`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
          body: JSON.stringify({ canonicalAccountId: webId, ...(credential ? { credential } : {}) }),
          signal: AbortSignal.timeout(timeoutMs)
        });
        status = response.status;
      } catch (error) {
        this.logger.warn(`[AppPasswords] ATProto sign-out request failed: ${(error as Error)?.name}`);
      }
      if (status !== 200) {
        throw new MoleculerError('Could not sign out ATProto apps right now; try again in a few minutes', 503,
          'ATPROTO_SESSIONS_UNAVAILABLE', { retryable: true, status });
      }
    },

    notifyOwner(this: AppPasswordsServiceThis, ctx: AppPasswordsContext, webId: string, change: 'added' | 'removed', name: string) {
      const when = new Date(this.currentTime()).toUTCString();
      const label = name.replace(/[\r\n]+/g, ' ').slice(0, 64);
      const title = change === 'added' ? 'An app password was added to your account' : 'An app password was removed';
      const content = change === 'added'
        ? `An app password named "${label}" was added to your account on ${when}. If you did not add it, reset ` +
          'your password from the sign-in page: a reset signs out every session and removes every app password.'
        : `The app password named "${label}" was removed on ${when}, and apps using it were signed out.`;
      ctx.call('mail-notifications.notify', {
        template: { title, content },
        recipientUri: webId,
        activity: { actor: webId, type: 'apods:AppPasswordChange', id: `urn:activitypods:app-password-change:${crypto.randomUUID()}` }
      }).catch((error: unknown) => {
        this.logger.warn(`[AppPasswords] could not mail the owner: ${(error as Error)?.message}`);
      });
    }
  }
};

// Moleculer's service loader reads the default export.
export default AppPasswordsApiService;
