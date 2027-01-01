/**
 * Several identities under one sign-in.
 *
 * Each identity is a full Pod: its own WebID, DID, followers, inbox, blocks and app approvals. One of them is the main
 * one, whose email, password and passkeys open the others too. Everything behind a sign-in still sees one WebID; no
 * code acts "as the person". What is added here is only the list, and a session for another Pod on that list.
 *
 * For the main one's owner, signed in on this provider's own pages (an app's token is not enough):
 *   GET    /api/identities                                 the identities, the main one first
 *   POST   /api/identities {username}                      a new Pod, opened by this sign-in
 *   POST   /api/identities/switch {webId}                  a session for one of them
 *   POST   /api/identities/bring {token}                   a Pod that exists: `token` is a recent sign-in to it
 *   POST   /api/identities/separate {webId, email, password}   gives one a sign-in of its own
 *
 * - Only the main one's own session can do any of this. A session of another identity opens that Pod alone and is not
 *   told which the main one is, so a stolen one leads nowhere else. The website keeps the main one's session to go back.
 * - A session started here ends with the one it came from: it has the same sign-in time and expiry, and stops when the
 *   main one's password changes, when the passkey it was started with is removed, or when the identity is taken off the
 *   list (middlewares/session-lifetime.mts).
 * - That two Pods belong together is kept in this list alone. Nothing public, no token an app gets and no mail says so.
 *
 * Needs Postgres (NOTIFICATIONS_PG_URL or DATABASE_URL). LOGIN_IDENTITIES_MAX: how many Pods one sign-in may open, its
 * own included (5); 1 stops new ones, and those that exist go on working.
 */
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { raiseSignInFence } from '../utils/credential-fence.mts';
import { LoginIdentitiesStore } from '../utils/login-identities-store.mts';
import type { AddAnswer } from '../utils/login-identities-store.mts';
import type { PoolLike } from '../utils/notifications-store.mts';
import { requireRecentSignIn, verifyOwnerSession } from '../utils/owner-session.mts';
import type { OwnerSession } from '../utils/owner-session.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';

const { MoleculerError } = moleculer.Errors;
const require = createRequire(import.meta.url);
// config/config.js is still CommonJS.
const CONFIG = require('../config/config.js') as { BASE_URL?: string };

const DEFAULT_MOST = 5;
const MOST_POSSIBLE = 50;
/** Adding, bringing in and separating need a sign-in this recent, like a new passkey does. */
const RECENT_SECONDS = 15 * 60;
const USERNAME = /^(?=.{3,30}$)(?!\d+$)[a-z0-9]+(?:[._-][a-z0-9]+)*$/;
/** As in middlewares/account-route-guards.mts. */
const PASSWORD_MIN_LENGTH = 8;
const PASSWORD_MAX_LENGTH = 1024;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

interface Account {
  '@id'?: string;
  webId?: string;
  username?: string;
  email?: string;
  group?: unknown;
  deletedAt?: string | null;
  identityRequest?: unknown;
}
interface Session extends OwnerSession {
  exp?: number;
  lsv?: unknown;
}
interface IdentitiesContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown> & { $headers?: Record<string, unknown> };
  call: <T = unknown>(action: string, params?: object, opts?: object) => Promise<T>;
}
interface IdentitiesThis {
  settings: { pgUrl: string; most: number };
  broker: { call: IdentitiesContext['call'] };
  logger: Record<'info' | 'warn' | 'error', (message: string, data?: object) => void>;
  store: LoginIdentitiesStore | null;
  tables: Promise<void> | null;
  ready(): Promise<LoginIdentitiesStore>;
  mainSession(ctx: IdentitiesContext, recent?: boolean): Promise<Session>;
  liveAccount(ctx: IdentitiesContext, webId: string): Promise<Account | null>;
  settle(login: string | null): Promise<void>;
  refuse(answer: AddAnswer): void;
}

export function mostIdentities(raw: unknown = process.env.LOGIN_IDENTITIES_MAX): number {
  if (raw === undefined || raw === '') return DEFAULT_MOST;
  const value = Number(raw);
  return Number.isSafeInteger(value) && value >= 1 && value <= MOST_POSSIBLE ? value : DEFAULT_MOST;
}

const recent = (session: { iat?: unknown }) =>
  requireRecentSignIn(session, Date.now(), RECENT_SECONDS, 'RECENT_SIGN_IN_REQUIRED', 'Sign in again to do this');
const nameIn = (webId: string) => new URL(webId).pathname.split('/')[1] ?? '';

export const LoginIdentitiesService = {
  name: 'login-identities',

  dependencies: ['api', 'auth', 'auth.account'],

  settings: {
    pgUrl: process.env.NOTIFICATIONS_PG_URL || process.env.DATABASE_URL || '',
    most: mostIdentities()
  },

  created(this: IdentitiesThis) {
    this.store = null;
    this.tables = null;
  },

  async started(this: IdentitiesThis) {
    if (!this.settings.pgUrl) {
      this.logger.warn('[login-identities] No NOTIFICATIONS_PG_URL or DATABASE_URL: one identity for each sign-in');
      return;
    }
    const { Pool } = require('pg') as {
      Pool: new (config: object) => PoolLike & { on: (event: string, handler: (error: Error) => void) => void };
    };
    const pool = new Pool({
      connectionString: this.settings.pgUrl,
      max: 3,
      connectionTimeoutMillis: 5000,
      idleTimeoutMillis: 30000,
      query_timeout: 10000,
      allowExitOnIdle: true
    });
    pool.on('error', error => this.logger.error('[login-identities] Postgres pool error', { error: error.message }));
    this.store = new LoginIdentitiesStore(pool);
    // The Pod must not go down with this database: it is tried again when it is needed.
    await this.ready()
      .then(() => this.settle(null))
      .catch(error =>
        this.logger.error('[login-identities] Postgres did not answer', { error: (error as Error).message })
      );

    await this.broker.call('api.addRoute', {
      route: {
        name: 'login-identities',
        path: '/api/identities',
        authorization: false,
        authentication: false,
        onBeforeCall: (
          ctx: IdentitiesContext,
          _route: unknown,
          req: { headers: Record<string, unknown> },
          res: { setHeader: (name: string, value: string) => void }
        ) => {
          ctx.meta.$headers = req.headers;
          res.setHeader('Cache-Control', 'no-store');
        },
        bodyParsers: { json: { strict: true, limit: '8kb' } },
        aliases: {
          'GET /': 'login-identities.list',
          'POST /': 'login-identities.create',
          'POST /switch': 'login-identities.switch',
          'POST /bring': 'login-identities.bring',
          'POST /separate': 'login-identities.separate'
        }
      },
      toBottom: false
    });
  },

  async stopped(this: IdentitiesThis) {
    await this.store?.pool.end?.().catch(() => undefined);
  },

  actions: {
    async list(this: IdentitiesThis, ctx: IdentitiesContext) {
      const session = (await verifyOwnerSession(ctx as never)) as Session;
      const store = await this.ready();
      const own = await store.find(session.webId);
      // To a session of another identity, only what it is about itself: that it opens with a sign-in elsewhere.
      if (own || session.lsv !== undefined) {
        return {
          main: false,
          ownSignIn: own?.own_sign_in ?? true,
          most: 1,
          identities: [
            { webId: session.webId, username: nameIn(session.webId), main: false, ownSignIn: own?.own_sign_in ?? true }
          ]
        };
      }
      await this.settle(session.webId);
      const rows = await store.ofLogin(session.webId);
      return {
        main: true,
        ownSignIn: true,
        most: this.settings.most,
        identities: [
          { webId: session.webId, username: nameIn(session.webId), main: true, ownSignIn: true },
          ...rows.map(row => ({
            webId: row.identity,
            username: nameIn(row.identity),
            main: false,
            ownSignIn: row.own_sign_in
          }))
        ]
      };
    },

    create: {
      params: { username: { type: 'string', min: 1, max: 100 }, language: { type: 'string', max: 35, optional: true } },
      async handler(this: IdentitiesThis, ctx: IdentitiesContext) {
        const session = await this.mainSession(ctx, true);
        await enforceUserRateLimit(ctx as never, 'login_identity_add', session.webId, this.logger as never);
        // First, so that a name the server stopped on is either in the list or free again.
        await this.settle(session.webId);
        const username = String(ctx.params.username).trim().toLowerCase();
        if (!USERNAME.test(username))
          throw new MoleculerError('This name cannot be used', 400, 'IDENTITY_NAME_INVALID');
        if (await ctx.call('auth.account.usernameExists', { username })) {
          throw new MoleculerError('This name is taken', 409, 'IDENTITY_NAME_TAKEN');
        }
        const store = await this.ready();
        // The address the Pod will have, kept first: a Pod without a password must never be left without an owner.
        const identity = `${String(CONFIG.BASE_URL).replace(/\/+$/, '')}/${username}`;
        const request = crypto.randomUUID();
        this.refuse(
          await store.add(session.webId, identity, this.settings.most, { state: 'making', ownSignIn: false, request })
        );
        let made: { webId?: string; left?: boolean | null };
        try {
          made = await ctx.call(
            'auth.signupIdentity',
            {
              username,
              login: session.webId,
              request,
              ...(ctx.params.language ? { language: ctx.params.language } : {})
            },
            { timeout: 0 }
          );
        } catch (error) {
          // Kept only when the Pod is there all the same; then its owner has to be able to open it.
          const left = (error as { data?: { accountLeft?: unknown } })?.data?.accountLeft;
          if (left === true) await store.ready(session.webId, identity);
          else if (left === false) await store.remove(session.webId, identity);
          // Not known: settle() looks again.
          throw error;
        }
        if (made.webId !== identity || !(await store.ready(session.webId, identity))) {
          this.logger.error('[login-identities] A new Pod could not be put under its sign-in', { webId: made.webId });
          throw new MoleculerError('The identity could not be added', 500, 'IDENTITY_NOT_ADDED');
        }
        return { webId: identity, username };
      }
    },

    switch: {
      params: { webId: { type: 'string', min: 1, max: 2048 } },
      async handler(this: IdentitiesThis, ctx: IdentitiesContext) {
        const session = await this.mainSession(ctx);
        const webId = String(ctx.params.webId);
        const row = await (await this.ready()).find(webId);
        if (!row || row.login !== session.webId || !(await this.liveAccount(ctx, webId))) {
          throw new MoleculerError('This identity is not one of yours', 404, 'IDENTITY_NOT_FOUND');
        }
        const token = await ctx.call('auth.jwt.generateServerSignedToken', {
          payload: {
            webId,
            // Still the same sign-in: nothing that asks for a recent one is fooled by switching, and it lasts no longer.
            login: session.webId,
            iat: session.iat,
            exp: session.exp,
            ...(session.cid ? { cid: session.cid } : {})
          }
        });
        return { token, webId };
      }
    },

    bring: {
      params: { token: { type: 'string', min: 1, max: 4096 } },
      async handler(this: IdentitiesThis, ctx: IdentitiesContext) {
        const session = await this.mainSession(ctx, true);
        await enforceUserRateLimit(ctx as never, 'login_identity_add', session.webId, this.logger as never);
        const other = await ctx
          .call<Session | false | null>('auth.jwt.verifyServerSignedToken', { token: ctx.params.token })
          .catch(() => null);
        const webId = other && typeof other.webId === 'string' ? other.webId : '';
        const account = webId && webId !== session.webId ? await this.liveAccount(ctx, webId) : null;
        // A session that came by switching proves nothing about who knows that Pod's own sign-in.
        if (!other || !account || account.group || other.lsv !== undefined) {
          throw new MoleculerError('Sign in to that Pod first', 401, 'IDENTITY_NOT_PROVEN');
        }
        recent(other);
        this.refuse(
          await (await this.ready()).add(session.webId, webId, this.settings.most, { state: 'ready', ownSignIn: true })
        );
        return { webId, username: nameIn(webId) };
      }
    },

    separate: {
      params: {
        webId: { type: 'string', min: 1, max: 2048 },
        email: { type: 'string', max: 320, optional: true },
        password: { type: 'string', max: PASSWORD_MAX_LENGTH, optional: true }
      },
      async handler(this: IdentitiesThis, ctx: IdentitiesContext) {
        const session = await this.mainSession(ctx, true);
        const webId = String(ctx.params.webId);
        const store = await this.ready();
        const row = await store.find(webId);
        const account = row?.login === session.webId ? await this.liveAccount(ctx, webId) : null;
        if (!row || !account) throw new MoleculerError('This identity is not one of yours', 404, 'IDENTITY_NOT_FOUND');
        if (!row.own_sign_in) {
          const email = String(ctx.params.email ?? '')
            .trim()
            .toLowerCase();
          const { password } = ctx.params;
          if (!EMAIL.test(email)) {
            throw new MoleculerError('Enter a valid email address', 400, 'IDENTITY_EMAIL_INVALID');
          }
          if (typeof password !== 'string' || password.length < PASSWORD_MIN_LENGTH) {
            throw new MoleculerError(
              `The password must have ${PASSWORD_MIN_LENGTH} characters or more`,
              400,
              'IDENTITY_PASSWORD_WEAK'
            );
          }
          const holder = await ctx.call<Account | null>('auth.account.findByEmail', { email });
          if (holder && holder.webId !== webId) {
            throw new MoleculerError('This email address cannot be used', 409, 'IDENTITY_EMAIL_TAKEN');
          }
          // The Pod stays on the list until it has both, so it can always be opened one way or the other.
          await ctx.call('auth.account.setPassword', { webId, password });
          await ctx.call('auth.account.update', { '@id': account['@id'], email });
        }
        // Apps may have been signed in with the shared sign-in: they start again with the Pod's own. When that fails the
        // Pod stays on the list, and separating it can be tried again.
        try {
          await raiseSignInFence((action, params) => ctx.call(action, params), webId, Date.now());
          await ctx.call('app-passwords-api.revokeAtprotoSessions', { webId });
        } catch (error) {
          this.logger.warn('[login-identities] Apps could not be signed out of a Pod', {
            error: (error as Error).message
          });
          throw new MoleculerError('Its apps could not be signed out; try again', 503, 'IDENTITY_APPS_SIGNED_IN');
        }
        await store.remove(session.webId, webId);
        return { webId };
      }
    },

    /** The WebIDs of the other Pods this account's sign-in opens. Throws when that can't be known. No HTTP route. */
    ofLogin: {
      visibility: 'public',
      params: { webId: 'string' },
      async handler(this: IdentitiesThis, ctx: IdentitiesContext) {
        if (!this.store) return [];
        return (await (await this.ready()).ofLogin(String(ctx.params.webId))).map(row => row.identity);
      }
    },

    /** The account whose sign-in opens this Pod, or null. Throws when that can't be known. No HTTP route. */
    loginOf: {
      visibility: 'public',
      params: { webId: 'string' },
      async handler(this: IdentitiesThis, ctx: IdentitiesContext) {
        if (!this.store) return null;
        return (await (await this.ready()).find(String(ctx.params.webId)))?.login ?? null;
      }
    },

    /** Before an account is deleted: throws while other Pods open with its sign-in. No HTTP route. */
    refuseWhileOpeningOthers: {
      visibility: 'public',
      params: { webId: 'string' },
      async handler(this: IdentitiesThis, ctx: IdentitiesContext) {
        if (!this.store || (await (await this.ready()).ofLogin(String(ctx.params.webId))).length === 0) return;
        throw new MoleculerError(
          'Other identities open with this sign-in: give them one of their own, or delete them, first',
          409,
          'ACCOUNT_HAS_IDENTITIES',
          { retryable: false }
        );
      }
    },

    /** Called when an account is deleted. */
    forgetAccount: {
      visibility: 'public',
      params: { webId: 'string' },
      async handler(this: IdentitiesThis, ctx: IdentitiesContext) {
        if (this.store) await (await this.ready()).forget(String(ctx.params.webId));
      }
    }
  },

  methods: {
    async ready(this: IdentitiesThis) {
      const { store } = this;
      if (!store) throw new MoleculerError('Several identities are not available here', 503, 'IDENTITIES_OFF');
      this.tables ??= store.ensureSchema().catch(error => {
        this.tables = null;
        throw error;
      });
      await this.tables;
      return store;
    },

    /** The session of someone signed in to their main identity, by its own password or passkey. */
    async mainSession(this: IdentitiesThis, ctx: IdentitiesContext, mustBeRecent = false) {
      const session = (await verifyOwnerSession(ctx as never)) as Session;
      if (session.lsv !== undefined || (await (await this.ready()).find(session.webId))) {
        throw new MoleculerError('Go back to your main identity first', 403, 'IDENTITY_NOT_MAIN');
      }
      if (mustBeRecent) recent(session);
      return session;
    },

    /**
     * Ends what a stopped server left half made: a Pod that is there is put on the list, and the row of one that never
     * came to be goes. What can't be told yet stays for the next time.
     */
    async settle(this: IdentitiesThis, login: string | null) {
      const store = await this.ready();
      for (const row of await store.unfinished(login)) {
        try {
          const account = await this.broker.call<Account | null>('auth.account.findByWebId', { webId: row.identity });
          if (account?.webId === row.identity) {
            const theirs = typeof row.request === 'string' && account.identityRequest === row.request;
            if (theirs && !account.deletedAt) await store.ready(row.login, row.identity);
            else await store.remove(row.login, row.identity);
          } else if (row.over) {
            // An account whose Pod was never finished keeps its name, and nobody can open it.
            if (await this.broker.call('auth.account.usernameExists', { username: nameIn(row.identity) })) {
              this.logger.warn('[login-identities] A Pod was left unfinished', { webId: row.identity });
            }
            await store.remove(row.login, row.identity);
          }
        } catch (error) {
          this.logger.warn('[login-identities] An unfinished identity was not settled', {
            error: (error as Error).message
          });
        }
      }
    },

    async liveAccount(this: IdentitiesThis, ctx: IdentitiesContext, webId: string) {
      const account = await ctx.call<Account | null>('auth.account.findByWebId', { webId });
      return account?.webId === webId && !account.deletedAt ? account : null;
    },

    refuse(answer: AddAnswer) {
      if (answer === 'full') throw new MoleculerError('There is no room for another identity', 409, 'IDENTITIES_FULL');
      if (answer === 'taken') throw new MoleculerError('This Pod already belongs to a sign-in', 409, 'IDENTITY_TAKEN');
    }
  }
};

// Moleculer's service loader reads the default export.
export default LoginIdentitiesService;
