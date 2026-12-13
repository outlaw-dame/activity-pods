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
 * Storage: one resource per app password in the provider's settings dataset (as passkeys are), holding the
 * WebID, name, SHA-256 digest and creation time. The generic auth.account.update is closed in production
 * (middlewares/account-enrollment.mts), so they are not kept on the account record.
 *
 * Signing out ATProto sessions: the sidecar keeps the ATProto sessions, labelled with the credential that
 * started them. revokeAtprotoSessions asks it to end every session of an account, or only those of one app
 * password (POST /api/internal/atproto/sessions/revoke). The emailed password reset and a password change call
 * it for the whole account. A failure stops the removal, so it can be retried.
 */
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import moleculer from 'moleculer';
import { retryWithBackoff } from '../utils/backoff.mts';
import {
  type AppPasswordRecord,
  MAX_APP_PASSWORDS,
  appPasswordCredential,
  isAppPasswordId,
  matchAppPassword,
  newAppPasswordRecord,
  normalizeAppPasswordName,
  toAppPasswordRecord
} from '../utils/app-passwords.mts';
import { credentialFenceAt, credentialsResetError, predatesFence } from '../utils/credential-fence.mts';
import { requireRecentSignIn, verifyOwnerSession } from '../utils/owner-session.mts';
import { sidecarBaseUrl } from '../utils/sidecar-base-url.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as Record<string, string | undefined>;

const { MoleculerError } = moleculer.Errors;

interface Account { webId?: string; deletedAt?: unknown }
type SparqlRow = Record<string, unknown>;
/** A stored app password; removing is set once its removal has begun, after which it no longer signs anything in. */
type StoredAppPassword = AppPasswordRecord & { removing: boolean; sessionIssuedAt: number | null };
interface AppPasswordsContext {
  params: { name?: unknown; id?: unknown; webId?: string; password?: string };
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
  requireLiveAccount(ctx: AppPasswordsContext, webId: string): Promise<void>;
  listRecords(ctx: AppPasswordsContext, webId: string): Promise<StoredAppPassword[]>;
  fenceRecords(ctx: AppPasswordsContext, webId: string, ids: string[]): Promise<void>;
  insertRecord(ctx: AppPasswordsContext, webId: string, record: AppPasswordRecord, sessionIssuedAt: number): Promise<void>;
  fenceAt(ctx: AppPasswordsContext, webId: string): Promise<number>;
  deleteRecords(ctx: AppPasswordsContext, webId: string, ids: string[]): Promise<void>;
  recordUri(id: string): string;
  triplestore(ctx: AppPasswordsContext, action: 'triplestore.query' | 'triplestore.update', query: string): Promise<unknown>;
  revokeSessions(webId: string, credential?: string): Promise<void>;
  notifyOwner(ctx: AppPasswordsContext, webId: string, change: 'added' | 'removed', name: string): void;
}

const APODS = 'http://activitypods.org/ns/core#';
const literal = (value: unknown) => JSON.stringify(String(value));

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
      await this.requireLiveAccount(ctx, webId);
      // One whose removal did not finish is still listed, so it can be removed again.
      return (await this.listRecords(ctx, webId)).map(({ id, name, createdAt, removing }) =>
        removing ? { id, name, createdAt, removing } : { id, name, createdAt });
    },

    async create(this: AppPasswordsServiceThis, ctx: AppPasswordsContext) {
      const session = await verifyOwnerSession(ctx);
      requireRecentSignIn(session, this.currentTime(), this.settings.reauthMaxAgeSec, 'APP_PASSWORD_REAUTH_REQUIRED',
        'Sign in again to add an app password');
      const { webId } = session;
      const name = normalizeAppPasswordName(ctx.params.name);
      await enforceUserRateLimit(ctx, 'app_password_change', webId, this.logger);

      await this.requireLiveAccount(ctx, webId);
      // A session from before an emailed reset adds nothing (utils/credential-fence.mts).
      if (predatesFence(session.iat, await this.fenceAt(ctx, webId))) throw credentialsResetError();
      const records = await this.listRecords(ctx, webId);
      if (records.length >= MAX_APP_PASSWORDS) {
        throw new MoleculerError(`An account can hold at most ${MAX_APP_PASSWORDS} app passwords; remove one first`,
          409, 'APP_PASSWORD_LIMIT_REACHED');
      }
      if (records.some(record => record.name.toLowerCase() === name.toLowerCase())) {
        throw new MoleculerError('An app password with this name already exists', 409, 'APP_PASSWORD_NAME_TAKEN');
      }

      const { record, password } = newAppPasswordRecord(name, this.currentTime());
      const sessionIssuedAt = Number(session.iat);
      await this.insertRecord(ctx, webId, record, sessionIssuedAt);
      // A reset that began while this was written: take it back. (The password check ignores it either way.)
      if (predatesFence(sessionIssuedAt, await this.fenceAt(ctx, webId))) {
        await this.deleteRecords(ctx, webId, [record.id]);
        throw credentialsResetError();
      }
      this.notifyOwner(ctx, webId, 'added', name);
      ctx.meta.$statusCode = 201;
      return { id: record.id, name: record.name, createdAt: record.createdAt, password };
    },

    async remove(this: AppPasswordsServiceThis, ctx: AppPasswordsContext) {
      const { webId } = await verifyOwnerSession(ctx);
      const id = ctx.params.id;
      if (!isAppPasswordId(id)) throw new MoleculerError('App password not found', 404, 'APP_PASSWORD_NOT_FOUND');
      await enforceUserRateLimit(ctx, 'app_password_change', webId, this.logger);

      await this.requireLiveAccount(ctx, webId);
      const record = (await this.listRecords(ctx, webId)).find(entry => entry.id === id);
      if (!record) throw new MoleculerError('App password not found', 404, 'APP_PASSWORD_NOT_FOUND');

      // Fence it first so no new sign-in can start between the sign-out and the deletion, then sign its sessions
      // out, then delete it. If the sign-out fails it stays fenced and listed, and the removal can be retried.
      await this.fenceRecords(ctx, webId, [id]);
      await this.revokeSessions(webId, appPasswordCredential(id));
      await this.deleteRecords(ctx, webId, [id]);
      this.notifyOwner(ctx, webId, 'removed', record.name);
      return { ok: true };
    },

    /**
     * Emailed password reset and account deletion: fence every app password, sign out every ATProto session,
     * then remove the app passwords. Any failure is thrown, so the reset or deletion stops rather than leaving an
     * app password or a session behind.
     */
    removeAllForWebId: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1, max: 2048 } },
      async handler(this: AppPasswordsServiceThis, ctx: AppPasswordsContext) {
        const webId = ctx.params.webId as string;
        const records = await this.listRecords(ctx, webId);
        const ids = records.map(record => record.id);
        if (ids.length) await this.fenceRecords(ctx, webId, ids);
        await this.revokeSessions(webId);
        if (ids.length) await this.deleteRecords(ctx, webId, ids);
        return { removed: records.length };
      }
    },

    /**
     * For the ATProto password check (lib/internal-password-verify.mts): which of the account's app passwords
     * this is, if any. Not reachable over HTTP; a lookup failure is thrown, never read as "no match".
     */
    matchForWebId: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1, max: 2048 }, password: { type: 'string', max: 1024 } },
      async handler(this: AppPasswordsServiceThis, ctx: AppPasswordsContext) {
        const webId = ctx.params.webId as string;
        const [records, fencedAt] = await Promise.all([this.listRecords(ctx, webId), this.fenceAt(ctx, webId)]);
        // Not one being removed, and not one added by a session from before the latest emailed reset.
        const usable = records.filter(record => !record.removing && !predatesFence(record.sessionIssuedAt, fencedAt));
        const match = matchAppPassword(usable, String(ctx.params.password));
        return match ? { id: match.id } : null;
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

    async requireLiveAccount(this: AppPasswordsServiceThis, ctx: AppPasswordsContext, webId: string) {
      const account = await ctx.call<Account | null>('auth.account.findByWebId', { webId });
      if (!account || account.webId !== webId || account.deletedAt) {
        throw new MoleculerError('Authentication required', 401, 'AUTH_REQUIRED');
      }
    },

    recordUri(id: string) {
      return `${String(CONFIG.BASE_URL || 'urn:activitypods').replace(/\/$/, '')}/_app-passwords/${id}`;
    },

    async listRecords(this: AppPasswordsServiceThis, ctx: AppPasswordsContext, webId: string) {
      const rows = (await this.triplestore(ctx, 'triplestore.query', sanitizeSparqlQuery`
        PREFIX apods: <${APODS}>
        SELECT ?id ?name ?digest ?createdAt ?removedAt ?sessionIssuedAt
        WHERE {
          ?record a apods:AppPassword ;
            apods:webId ${literal(webId)} ;
            apods:appPasswordId ?id ;
            apods:name ?name ;
            apods:digest ?digest ;
            apods:createdAt ?createdAt .
          OPTIONAL { ?record apods:removedAt ?removedAt . }
          OPTIONAL { ?record apods:sessionIssuedAt ?sessionIssuedAt . }
        }
        ORDER BY ?createdAt
      `)) as SparqlRow[] | null;
      const value = (row: SparqlRow, key: string) => {
        const cell = row?.[key];
        if (typeof cell === 'string') return cell;
        return cell && typeof cell === 'object' && typeof (cell as { value?: unknown }).value === 'string'
          ? (cell as { value: string }).value
          : undefined;
      };
      const stored: StoredAppPassword[] = [];
      for (const row of rows || []) {
        const record = toAppPasswordRecord({
          id: value(row, 'id'), name: value(row, 'name'), digest: value(row, 'digest'), createdAt: value(row, 'createdAt')
        });
        const issued = Number(value(row, 'sessionIssuedAt'));
        if (record) {
          stored.push({ ...record, removing: value(row, 'removedAt') !== undefined, sessionIssuedAt: Number.isFinite(issued) ? issued : null });
        }
      }
      return stored;
    },

    async fenceRecords(this: AppPasswordsServiceThis, ctx: AppPasswordsContext, webId: string, ids: string[]) {
      const removedAt = literal(new Date(this.currentTime()).toISOString());
      for (const id of ids) {
        if (!isAppPasswordId(id)) continue;
        // Bound to the owner's WebID; marking twice is harmless.
        await this.triplestore(ctx, 'triplestore.update', sanitizeSparqlQuery`
          PREFIX apods: <${APODS}>
          INSERT { <${this.recordUri(id)}> apods:removedAt ${removedAt} . }
          WHERE { <${this.recordUri(id)}> apods:webId ${literal(webId)} . }
        `);
      }
    },

    async fenceAt(this: AppPasswordsServiceThis, ctx: AppPasswordsContext, webId: string) {
      return credentialFenceAt((action, params) => ctx.call(action, params), webId);
    },

    async insertRecord(this: AppPasswordsServiceThis, ctx: AppPasswordsContext, webId: string, record: AppPasswordRecord,
      sessionIssuedAt: number) {
      await this.triplestore(ctx, 'triplestore.update', `
        PREFIX apods: <${APODS}>
        INSERT DATA {
          <${this.recordUri(record.id)}> a apods:AppPassword ;
            apods:webId ${literal(webId)} ;
            apods:appPasswordId ${literal(record.id)} ;
            apods:name ${literal(record.name)} ;
            apods:digest ${literal(record.digest)} ;
            apods:createdAt ${literal(record.createdAt)} ;
            apods:sessionIssuedAt ${literal(sessionIssuedAt)} .
        }
      `);
    },

    async deleteRecords(this: AppPasswordsServiceThis, ctx: AppPasswordsContext, webId: string, ids: string[]) {
      for (const id of ids) {
        if (!isAppPasswordId(id)) continue;
        // Bound to the owner's WebID, so one account can never remove another's.
        await this.triplestore(ctx, 'triplestore.update', sanitizeSparqlQuery`
          PREFIX apods: <${APODS}>
          DELETE { <${this.recordUri(id)}> ?p ?o . }
          WHERE {
            <${this.recordUri(id)}> apods:webId ${literal(webId)} ;
              ?p ?o .
          }
        `);
      }
    },

    async triplestore(this: AppPasswordsServiceThis, ctx: AppPasswordsContext, action: 'triplestore.query' | 'triplestore.update', query: string) {
      return retryWithBackoff(() => ctx.call(action, { query, dataset: 'settings', webId: 'system' }), {
        maxRetries: 3,
        baseDelayMs: 60,
        maxDelayMs: 1200,
        retryIf: (error: unknown) => {
          const code = Number((error as { code?: unknown })?.code);
          return (error as Error)?.name === 'TimeoutError' || code === 408 || code === 429 || code >= 500 ||
            /timeout|temporar|unavailable|econn|socket/i.test(String((error as Error)?.message || ''));
        }
      });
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
