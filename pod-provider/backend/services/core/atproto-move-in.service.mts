/**
 * People bring their ATProto account (a Bluesky account, say) here, with its identity, followers and posts.
 *
 * In the browser, before there is a Pod:
 *   GET  /api/move-in                      whether accounts can move in here now
 *   GET  /api/move-in/start?handle=        to the old server's own page, where the person approves the move
 *   GET  /api/move-in/callback             back from it, on to the frontend with a one-time ticket
 *   POST /api/move-in/ticket {ticket}      what the sign-up page shows about the account
 *   GET  /api/move-in/client-metadata.json who we are, for the old server
 * Sign-up takes the ticket (`moveInTicket`, services/core/auth.mts) and makes a Pod around the account's identity.
 *
 * For the owner of that Pod, signed in on this provider's own pages (an app's token is not enough):
 *   GET  /api/account-move                 where the move stands
 *   POST /api/account-move/connect         {url}: sign in at the old server again
 *   POST /api/account-move/code            have the old server mail its code
 *   POST /api/account-move/finish {code}   the identity comes here
 *   POST /api/account-move/resume, /stop, /turn-off-old
 *
 * The move itself is lib/atproto-move-in-runner.mts; signing in at the old server is lib/atproto-oauth-client.mts. No
 * password of the old account reaches this server. The session there is kept encrypted, and dropped after the move.
 *
 * Environment:
 *   ATPROTO_MOVE_IN                      `false` turns moving in off (default on)
 *   ATPROTO_MIGRATION_SECRET_ENC_KEY_HEX encrypts the sessions (default: OAUTH_REFRESH_TOKEN_ENC_KEY_HEX)
 *   ATPROTO_XRPC_UPSTREAM_URL            the ATProto sidecar, which keeps pictures and app settings
 */
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import type { Readable } from 'node:stream';
import Redis from 'ioredis';
import moleculer from 'moleculer';
import fetch from 'node-fetch';
import type { RequestInit, Response } from 'node-fetch';
import { mayChangeIdentity, MOVE_IN_SCOPE, MOVING_IN_STATUS, tidyHandle } from '../../lib/atproto-move-in.mts';
import { MoveInError, MoveInRunner } from '../../lib/atproto-move-in-runner.mts';
import type { MoveInState, NewServer, OldServer, PlcCredentials } from '../../lib/atproto-move-in-runner.mts';
import { AtprotoOAuthClient, AtprotoOAuthError } from '../../lib/atproto-oauth-client.mts';
import type { OAuthSession, PendingSignIn } from '../../lib/atproto-oauth-client.mts';
import { validatePlcAuditLog } from '../../lib/atproto-plc-log.mts';
import { OldServerPace } from '../../lib/old-server-pace.mts';
import { lookUpHandle } from '../../lib/atproto-own-handle.mts';
import { callRepo, resolveRepoNode } from '../../lib/atproto-repo/repo-router.mts';
import type { RouterBroker } from '../../lib/atproto-repo/repo-router.mts';
import type { PlcSignedOperation } from '../../lib/atproto-signing-policy.mts';
import { resolvePlcDirectory } from '../../utils/atproto-plc-directory-policy.mts';
import { fetchPlcAuditLog } from '../../utils/atproto-plc-submission.mts';
import { retryWithBackoff } from '../../utils/backoff.mts';
import { guardedAgent } from '../../utils/oauth-http.mts';
import { verifyOwnerSession } from '../../utils/owner-session.mts';
import { enforceUserRateLimit } from '../../utils/user-rate-limit.mts';
import { upstreamFromEnv } from '../app-atproto-records-api.service.mts';
import { atprotoProvisioningReleased } from './atproto-provisioning.mts';

const { MoleculerError } = moleculer.Errors;
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as {
  BASE_URL?: string;
  FRONTEND_URL?: string;
  INSTANCE_NAME?: string;
};

const PUBLIC_PATH = '/api/move-in';
const OWNER_PATH = '/api/account-move';
const COOKIE = 'move-in';
const MINUTE = 60;
const DAY = 24 * 60 * MINUTE;
const START_TTL_SEC = 30 * MINUTE;
const TICKET_TTL_SEC = 60 * MINUTE;
/** Servers end the sessions of apps like this one after two weeks. */
const SESSION_TTL_SEC = 14 * DAY;
const FINISHED_TTL_SEC = 90 * DAY;
const LEASE_MS = 60_000;
const SWEEP_MS = 5 * MINUTE * 1000;
/** Moves that go on at once after a restart; the others follow. */
const SWEEP_AT_ONCE = 3;
/** How often a picture is asked for again when the old server says it was asked too often. */
const BLOB_TURNS = 5;
/** When this server takes in as many repositories as it can, others wait this long for their turn. */
const REPO_TURN_MS = 10_000;
const REQUEST_TIMEOUT_MS = 20_000;
/** A repository is up to 1 GiB, a video up to 99 MB. */
const REPO_TIMEOUT_MS = 30 * MINUTE * 1000;
const BLOB_TIMEOUT_MS = 5 * MINUTE * 1000;
/** No answer that is read whole (as text or JSON) is larger. Repositories and pictures are streamed, past this limit. */
const MAX_ANSWER_BYTES = 4 * 1024 * 1024;
const HANDLE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const DID_PLC = /^did:plc:[a-z2-7]{24}$/;

/** What a proven sign-in leaves for the sign-up that follows it. */
interface Ticket {
  did: string;
  oldHandle: string;
  /** The handle to keep: a domain of the person's own. Null for a name of the old server's. */
  keepHandle: string | null;
  oldPdsUrl: string;
  emailConfirmed: boolean | null;
  session: OAuthSession;
}
interface PendingStart {
  signIn: PendingSignIn;
  oldHandle: string;
  keepHandle: string | null;
  /** Hash of the cookie of the browser that started. */
  browser: string;
  /** The Pod whose move goes on, when the person signs in at the old server again. */
  account: string | null;
}
interface Binding {
  atprotoDid?: string | null;
  atprotoHandle?: string | null;
  atprotoPdsUrl?: string | null;
  status?: string | null;
}
interface MoveInContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown> & {
    $headers?: Record<string, unknown>;
    $statusCode?: number;
    $location?: string;
    $responseHeaders?: Record<string, string>;
  };
  call: <T = unknown>(action: string, params?: object, opts?: object) => Promise<T>;
}
interface MoveInServiceThis {
  settings: { enabled: boolean; baseUrl: string; frontendUrl: string; upstream: string; token: string };
  broker: RouterBroker & { call: MoveInContext['call'] };
  logger: { info: (m: string) => void; warn: (m: string) => void; error: (m: string) => void };
  redis: Redis;
  encKey: Buffer | null;
  oauth: AtprotoOAuthClient<Response>;
  sweepTimer: NodeJS.Timeout | null;
  /** The moves this process works on now, for a clean stop. */
  working: Set<Promise<unknown>>;
  stopping: boolean;
  isOpen(): boolean;
  requireOpen(): void;
  publicError(error: unknown): string;
  owner(ctx: MoveInContext): Promise<string>;
  resolveAccount(input: string): Promise<{ did: string; handle: string; pdsUrl: string }>;
  ownDomain(account: { did: string; handle: string; pdsUrl: string }): Promise<boolean>;
  toFrontend(ctx: MoveInContext, result: Record<string, string>): void;
  seal(value: unknown): string;
  open<T>(sealed: string | null): T | null;
  loadState(account: string): Promise<MoveInState | null>;
  saveState(state: MoveInState): Promise<void>;
  drop(account: string): Promise<void>;
  saveSession(account: string, session: OAuthSession): Promise<void>;
  freshSession(account: string, force?: boolean): Promise<OAuthSession>;
  oldServer(state: MoveInState): OldServer;
  newServer(): NewServer;
  runner(state: MoveInState, checkLease?: () => void): MoveInRunner;
  sidecar(path: string, init: RequestInit, timeoutMs?: number): Promise<Response>;
  withLease<T>(account: string, work: (check: () => void) => Promise<T>): Promise<T | null>;
  kick(account: string): void;
  work(account: string): Promise<void>;
  sweep(): Promise<void>;
  goOn(account: string): Promise<void>;
  newState(account: string, ticket: Ticket, handle: string): MoveInState;
  act(ctx: MoveInContext, step: (runner: MoveInRunner) => Promise<void>): Promise<unknown>;
}

const digest = (value: string): string => createHash('sha256').update(value).digest('hex');
const key = (kind: string, id: string): string => `atproto:move-in:${kind}:${digest(id)}`;
const ACTIVE_SET = 'atproto:move-in:active';

/**
 * A request to a server of someone's choosing: https only, no private addresses, limited in time. No redirects, unless
 * the request allows them (`redirect: 'follow'`): then every address on the way is held to the same rules.
 */
function guardedFetch(url: string, init: RequestInit = {}, timeoutMs = REQUEST_TIMEOUT_MS): Promise<Response> {
  return fetch(url, {
    size: MAX_ANSWER_BYTES,
    redirect: 'error',
    ...init,
    agent: guardedAgent,
    signal: AbortSignal.timeout(timeoutMs) as RequestInit['signal']
  });
}

async function jsonOf(response: Response): Promise<Record<string, unknown>> {
  try {
    const value: unknown = await response.json();
    return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

/** Read an answer that is not needed, so that its connection is free again. */
function discard(response: Response): void {
  (response.body as Readable | null)?.resume?.();
}

/** For all moves together: the old server counts them together too. */
const oldServerPace = new OldServerPace();

const unknownHandle = () => new MoleculerError('No account has this handle', 404, 'MOVE_IN_UNKNOWN_HANDLE');

const busy = () =>
  new MoveInError('old-server-unavailable', 'The old server is not answering right now', { transient: true });

/** The answer of the old server, or what its refusal means. */
async function accepted(response: Response): Promise<Response> {
  if (response.ok) return response;
  const { error } = await jsonOf(response);
  if (response.status === 429 || response.status >= 500) throw busy();
  if (error === 'ExpiredToken' || error === 'InvalidToken') {
    // At signPlcOperation these name the mailed code; elsewhere, the session.
    throw new MoveInError(response.status === 400 ? 'code-wrong' : 'sign-in-again', 'The old server refused it');
  }
  if (response.status === 401) throw new MoveInError('sign-in-again', 'The sign-in at the old server has ended');
  if (response.status === 403) throw new MoveInError('permission-missing', 'The old server says it was not allowed');
  throw new MoveInError('old-server-refused', 'The old server refused a step');
}

/** Reads are tried again when the old server is busy or the connection fails. */
function reading<T>(work: () => Promise<T>): Promise<T> {
  return retryWithBackoff(
    async () => {
      try {
        return await work();
      } catch (error) {
        throw error instanceof MoveInError || error instanceof AtprotoOAuthError ? error : busy();
      }
    },
    {
      maxRetries: 3,
      baseDelayMs: 1000,
      maxDelayMs: 15_000,
      retryIf: error => (error as MoveInError).transient === true
    }
  );
}

/** Errors of signing in, as problems of the move. */
function asMoveInError(error: unknown): unknown {
  if (!(error instanceof AtprotoOAuthError)) return error;
  if (error.code === 'expired') return new MoveInError('sign-in-again', error.message);
  return error.code === 'unavailable' ? busy() : new MoveInError('old-server-refused', error.message);
}

/** What the page shows: no address, no session, and only how many pictures are missing. */
export function publicState(state: MoveInState) {
  const reasons = Object.values(state.blobs?.missing ?? {});
  const count = (reason: string) => reasons.filter(item => item === reason).length;
  return {
    phase: state.phase,
    problem: state.problem,
    handle: state.handle,
    oldHandle: state.oldHandle,
    oldServer: new URL(state.oldPdsUrl).host,
    emailConfirmed: state.emailConfirmed,
    records: state.repo?.records ?? null,
    media: state.blobs
      ? { total: state.blobs.total, gone: count('gone'), refused: count('refused'), later: count('later') }
      : null,
    codeRequestedAt: state.codeRequestedAt,
    oldAccountOff: state.oldAccountOff,
    startedAt: state.startedAt,
    finishedAt: state.finishedAt
  };
}

function clientAddress(ctx: MoveInContext): string | null {
  const forwarded = ctx.meta.$headers?.['x-forwarded-for'];
  const address = typeof forwarded === 'string' ? (forwarded.split(',')[0] ?? '').trim() : '';
  return address.length <= 64 && /^[0-9A-Fa-f:.]+$/.test(address) ? address : null;
}

function cookieOf(ctx: MoveInContext): string {
  const header = String(ctx.meta.$headers?.cookie ?? '');
  return new RegExp(`(?:^|;\\s*)${COOKIE}=([A-Za-z0-9_-]{20,100})`).exec(header)?.[1] ?? '';
}

export const AtprotoMoveInService = {
  name: 'atproto-move-in',

  dependencies: ['api', 'identitybindings', 'atproto-provisioning', 'atproto-plc-identity'],

  settings: {
    enabled: process.env.ATPROTO_MOVE_IN !== 'false',
    baseUrl: CONFIG.BASE_URL ?? '',
    frontendUrl: CONFIG.FRONTEND_URL ?? '',
    upstream: upstreamFromEnv(),
    token: process.env.ACTIVITYPODS_TOKEN || ''
  },

  created(this: MoveInServiceThis) {
    const hex = process.env.ATPROTO_MIGRATION_SECRET_ENC_KEY_HEX || process.env.OAUTH_REFRESH_TOKEN_ENC_KEY_HEX || '';
    this.encKey = /^[0-9a-fA-F]{64}$/.test(hex) ? Buffer.from(hex, 'hex') : null;
    this.sweepTimer = null;
    this.working = new Set();
    this.stopping = false;
    const base = this.settings.baseUrl.replace(/\/+$/, '');
    this.oauth = new AtprotoOAuthClient<Response>({
      clientId: `${base}${PUBLIC_PATH}/client-metadata.json`,
      redirectUri: `${base}${PUBLIC_PATH}/callback`,
      scope: MOVE_IN_SCOPE,
      fetch: (url, init) => guardedFetch(url, init)
    });
  },

  async started(this: MoveInServiceThis) {
    if (!this.settings.enabled) return;
    if (!this.encKey) {
      this.logger.warn('[move-in] off: set ATPROTO_MIGRATION_SECRET_ENC_KEY_HEX to keep sessions at old servers safe');
    }
    this.redis = new Redis(process.env.SEMAPPS_REDIS_CACHE_URL || 'redis://localhost:6379');
    const onBeforeCall = (
      ctx: MoveInContext,
      _route: unknown,
      req: { headers: Record<string, unknown> },
      res: { setHeader: (name: string, value: string) => void }
    ) => {
      ctx.meta.$headers = req.headers;
      res.setHeader('Cache-Control', 'no-store');
    };
    const route = { authorization: false, authentication: false, onBeforeCall, logging: false };
    await this.broker.call('api.addRoute', {
      route: {
        ...route,
        name: 'move-in',
        path: PUBLIC_PATH,
        bodyParsers: { json: { strict: true, limit: '4kb' } },
        aliases: {
          'GET /': 'atproto-move-in.availability',
          'GET /client-metadata.json': 'atproto-move-in.clientMetadata',
          'GET /start': 'atproto-move-in.start',
          'GET /callback': 'atproto-move-in.callback',
          'POST /ticket': 'atproto-move-in.describeTicket'
        }
      },
      toBottom: false
    });
    await this.broker.call('api.addRoute', {
      route: {
        ...route,
        name: 'account-move',
        path: OWNER_PATH,
        bodyParsers: { json: { strict: true, limit: '4kb' } },
        aliases: {
          'GET /': 'atproto-move-in.status',
          'POST /connect': 'atproto-move-in.connect',
          'POST /code': 'atproto-move-in.requestCode',
          'POST /finish': 'atproto-move-in.finish',
          'POST /resume': 'atproto-move-in.resume',
          'POST /stop': 'atproto-move-in.stop',
          'POST /turn-off-old': 'atproto-move-in.turnOffOld'
        }
      },
      toBottom: false
    });
    // Moves that a restart broke off, or that wait for a server that was busy.
    const sweep = () =>
      this.sweep().catch((error: Error) => this.logger.warn(`[move-in] sweep failed: ${error.message}`));
    this.sweepTimer = setInterval(sweep, SWEEP_MS);
    this.sweepTimer.unref();
    // Soon after a restart, once the process before this one has surely let go.
    setTimeout(sweep, LEASE_MS + 5_000).unref();
  },

  async stopped(this: MoveInServiceThis) {
    this.stopping = true;
    if (this.sweepTimer) clearInterval(this.sweepTimer);
    await Promise.race([
      Promise.allSettled(this.working),
      new Promise(resolve => {
        setTimeout(resolve, 5_000).unref();
      })
    ]);
    if (this.redis) await this.redis.quit().catch(() => this.redis.disconnect());
  },

  actions: {
    /** For the sign-up page: whether to offer it at all. */
    availability(this: MoveInServiceThis) {
      return { open: this.isOpen() };
    },

    clientMetadata(this: MoveInServiceThis) {
      return this.oauth.metadata(CONFIG.INSTANCE_NAME || new URL(this.settings.baseUrl).host);
    },

    /** A page load, not a request of a script: the cookie ties the way back to this browser. */
    async start(this: MoveInServiceThis, ctx: MoveInContext) {
      try {
        this.requireOpen();
        const address = clientAddress(ctx);
        if (address) await enforceUserRateLimit(ctx, 'move_in_start', address, this.logger);
        let account: string | null = null;
        let name = tidyHandle(ctx.params.handle);
        if (typeof ctx.params.connect === 'string') {
          account = await this.redis.getdel(key('connect', ctx.params.connect));
          const state = account ? await this.loadState(account) : null;
          const binding = account
            ? await ctx.call<Binding | null>('identitybindings.getByCanonicalAccountId', {
                canonicalAccountId: account
              })
            : null;
          if (!binding?.atprotoDid) throw new MoveInError('sign-in-again', 'This link was used already');
          name = state?.did ?? binding.atprotoDid;
        }
        const { did, handle, pdsUrl } = await this.resolveAccount(name);
        if (!account && (await ctx.call<Binding | null>('identitybindings.getByDid', { atprotoDid: did }))) {
          return this.toFrontend(ctx, { error: 'already-here' });
        }
        const keepHandle = (await this.ownDomain({ did, handle, pdsUrl })) ? handle : null;
        const state = randomBytes(32).toString('base64url');
        const browser = randomBytes(32).toString('base64url');
        const { url, pending } = await this.oauth.start({ did, pdsUrl, loginHint: handle, state });
        const start: PendingStart = {
          signIn: pending,
          oldHandle: handle,
          keepHandle,
          browser: digest(browser),
          account
        };
        await this.redis.set(key('start', state), this.seal(start), 'EX', START_TTL_SEC);
        ctx.meta.$responseHeaders = {
          'Set-Cookie': `${COOKIE}=${browser}; Path=${PUBLIC_PATH}; Max-Age=${START_TTL_SEC}; HttpOnly; Secure; SameSite=Lax`
        };
        ctx.meta.$statusCode = 302;
        ctx.meta.$location = url;
        return undefined;
      } catch (error) {
        return this.toFrontend(ctx, { error: this.publicError(error) });
      }
    },

    async callback(this: MoveInServiceThis, ctx: MoveInContext) {
      try {
        this.requireOpen();
        const { state, code, iss, error } = ctx.params;
        const start = this.open<PendingStart>(
          typeof state === 'string' && state ? await this.redis.getdel(key('start', state)) : null
        );
        if (!start || start.browser !== digest(cookieOf(ctx))) return this.toFrontend(ctx, { error: 'start-again' });
        if (error || typeof code !== 'string') return this.toFrontend(ctx, { error: 'not-approved' });
        const session = await this.oauth.finish(start.signIn, { code, iss: typeof iss === 'string' ? iss : null });
        if (!mayChangeIdentity(session.scope)) {
          await this.oauth.signOut(session);
          return this.toFrontend(ctx, { error: 'permission-missing' });
        }
        // Without a mail address that works, the code that finishes the move never arrives: say so before it starts.
        let emailConfirmed: boolean | null = null;
        const about = await this.oauth
          .request(session, '/xrpc/com.atproto.server.getSession', { method: 'GET' })
          .catch(() => null);
        if (about?.ok) {
          const known = await jsonOf(about);
          if (typeof known.emailConfirmed === 'boolean') emailConfirmed = known.emailConfirmed;
        } else if (about) discard(about);
        const ticket: Ticket = {
          did: session.did,
          oldHandle: start.oldHandle,
          keepHandle: start.keepHandle,
          oldPdsUrl: session.pdsUrl,
          emailConfirmed,
          session
        };
        if (start.account) {
          const binding = await ctx.call<Binding | null>('identitybindings.getByCanonicalAccountId', {
            canonicalAccountId: start.account
          });
          if (binding?.atprotoDid !== session.did) return this.toFrontend(ctx, { error: 'another-account' });
          await this.saveSession(start.account, session);
          const known = await this.loadState(start.account);
          const next = known ?? this.newState(start.account, ticket, binding.atprotoHandle ?? start.oldHandle);
          if (next.phase === 'stopped') next.phase = 'copying';
          await this.saveState({ ...next, emailConfirmed, problem: null });
          this.kick(start.account);
          return this.toFrontend(ctx, { connected: '1' });
        }
        const id = randomBytes(32).toString('base64url');
        await this.redis.set(key('ticket', id), this.seal(ticket), 'EX', TICKET_TTL_SEC);
        return this.toFrontend(ctx, { ticket: id });
      } catch (error) {
        return this.toFrontend(ctx, { error: this.publicError(error) });
      }
    },

    describeTicket: {
      params: { ticket: { type: 'string', min: 20, max: 100 } },
      async handler(this: MoveInServiceThis, ctx: MoveInContext) {
        this.requireOpen();
        const ticket = this.open<Ticket>(await this.redis.get(key('ticket', ctx.params.ticket as string)));
        if (!ticket) throw new MoleculerError('This sign-in has ended: start again', 410, 'MOVE_IN_TICKET_ENDED');
        const { oldHandle, keepHandle, emailConfirmed } = ticket;
        return { oldHandle, keepsHandle: keepHandle !== null, emailConfirmed };
      }
    },

    /**
     * For sign-up (no HTTP route): take the ticket, so that no second sign-up can use it. `returnTicket` gives it back
     * when the sign-up left no account.
     */
    takeTicket: {
      params: { ticket: { type: 'string', min: 20, max: 100 } },
      async handler(this: MoveInServiceThis, ctx: MoveInContext) {
        this.requireOpen();
        const id = ctx.params.ticket as string;
        const sealed = await this.redis.getdel(key('ticket', id));
        const ticket = this.open<Ticket>(sealed);
        if (!ticket) throw new MoleculerError('This sign-in has ended: start again', 410, 'MOVE_IN_TICKET_ENDED');
        await this.redis.set(key('taken', id), sealed as string, 'EX', TICKET_TTL_SEC);
        return { did: ticket.did, keepHandle: ticket.keepHandle };
      }
    },

    returnTicket: {
      params: { ticket: { type: 'string', min: 20, max: 100 } },
      async handler(this: MoveInServiceThis, ctx: MoveInContext) {
        const id = ctx.params.ticket as string;
        const sealed = await this.redis.getdel(key('taken', id));
        if (sealed) await this.redis.set(key('ticket', id), sealed, 'EX', TICKET_TTL_SEC);
      }
    },

    /** For sign-up (no HTTP route): the Pod is there and prepared, so the copying starts. */
    begin: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        ticket: { type: 'string', min: 20, max: 100 },
        handle: { type: 'string', min: 1 }
      },
      async handler(this: MoveInServiceThis, ctx: MoveInContext) {
        const { canonicalAccountId, ticket: id, handle } = ctx.params as Record<string, string>;
        const ticket = this.open<Ticket>(await this.redis.getdel(key('taken', id as string)));
        if (!ticket) throw new MoleculerError('This sign-in has ended: start again', 410, 'MOVE_IN_TICKET_ENDED');
        const account = canonicalAccountId as string;
        await this.saveSession(account, ticket.session);
        await this.saveState(this.newState(account, ticket, handle as string));
        this.kick(account);
        return { started: true };
      }
    },

    /** Before an account is deleted (no HTTP route): what was brought here for a move that never finished. */
    forget: {
      params: { canonicalAccountId: { type: 'string', min: 1 } },
      async handler(this: MoveInServiceThis, ctx: MoveInContext) {
        if (!this.settings.enabled) return;
        const account = ctx.params.canonicalAccountId as string;
        const binding = await ctx.call<Binding | null>('identitybindings.getByCanonicalAccountId', {
          canonicalAccountId: account
        });
        if (binding?.status === MOVING_IN_STATUS && binding.atprotoDid) {
          const response = await this.sidecar('forget', {
            method: 'POST',
            body: JSON.stringify({ did: binding.atprotoDid })
          }).catch(() => null);
          if (response) discard(response);
          if (!response?.ok) this.logger.warn('[move-in] the pictures of a deleted account could not be dropped');
        }
        await this.drop(account);
      }
    },

    async status(this: MoveInServiceThis, ctx: MoveInContext) {
      const account = await this.owner(ctx);
      const state = await this.loadState(account);
      if (state && state.phase !== 'done') return publicState(state);
      const binding = await ctx.call<Binding | null>('identitybindings.getByCanonicalAccountId', {
        canonicalAccountId: account
      });
      // The address to sign in at from now on, which apps ask for.
      if (state)
        return { ...publicState(state), server: binding?.atprotoPdsUrl ? new URL(binding.atprotoPdsUrl).host : null };
      // The state is lost, but the move is not: signing in at the old server again takes it up.
      return binding?.status === MOVING_IN_STATUS
        ? { phase: 'copying', problem: 'sign-in-again', handle: binding.atprotoHandle }
        : { phase: 'none' };
    },

    async connect(this: MoveInServiceThis, ctx: MoveInContext) {
      const account = await this.owner(ctx);
      const id = randomBytes(32).toString('base64url');
      await this.redis.set(key('connect', id), account, 'EX', 5 * MINUTE);
      return { url: `${this.settings.baseUrl.replace(/\/+$/, '')}${PUBLIC_PATH}/start?connect=${id}` };
    },

    async requestCode(this: MoveInServiceThis, ctx: MoveInContext) {
      return this.act(ctx, runner => runner.requestCode());
    },

    finish: {
      params: { code: { type: 'string', trim: true, min: 4, max: 64 } },
      async handler(this: MoveInServiceThis, ctx: MoveInContext) {
        return this.act(ctx, runner => runner.useCode(ctx.params.code as string));
      }
    },

    async resume(this: MoveInServiceThis, ctx: MoveInContext) {
      return this.act(ctx, async runner => {
        if (runner.state.phase === 'stopped') runner.state.phase = 'copying';
        runner.state.problem = null;
        await this.saveState(runner.state);
      });
    },

    async stop(this: MoveInServiceThis, ctx: MoveInContext) {
      return this.act(ctx, async runner => {
        await runner.stop();
        const session = this.open<OAuthSession>(
          await this.redis.getdel(key('session', runner.state.canonicalAccountId))
        );
        if (session) await this.oauth.signOut(session);
      });
    },

    /** The person decides to do without what is still missing. */
    async turnOffOld(this: MoveInServiceThis, ctx: MoveInContext) {
      return this.act(ctx, runner => runner.turnOffOldAccount());
    }
  },

  methods: {
    isOpen(this: MoveInServiceThis) {
      const usable = this.settings.enabled && this.encKey !== null && this.settings.baseUrl.startsWith('https://');
      return usable && atprotoProvisioningReleased();
    },

    requireOpen(this: MoveInServiceThis) {
      if (!this.isOpen()) {
        throw new MoleculerError('Accounts cannot move in here right now', 503, 'MOVE_IN_OFF');
      }
    },

    async owner(this: MoveInServiceThis, ctx: MoveInContext) {
      const { webId } = await verifyOwnerSession(ctx as never);
      this.requireOpen();
      return webId;
    },

    /** One word for the page, never the error itself. */
    publicError(this: MoveInServiceThis, error: unknown): string {
      const known = asMoveInError(error);
      if (known instanceof MoveInError) return known.problem;
      const type = (error as { type?: string }).type;
      if (type === 'RATE_LIMITED') return 'too-many-tries';
      if (type === 'MOVE_IN_OFF') return 'off';
      if (type === 'MOVE_IN_UNKNOWN_HANDLE') return 'unknown-handle';
      this.logger.warn(`[move-in] a sign-in failed: ${(error as Error)?.message}`);
      return 'failed-here';
    },

    /** The account behind a handle (or a DID), as the identity directory has it. */
    async resolveAccount(this: MoveInServiceThis, input: string) {
      let did = DID_PLC.test(input) ? input : null;
      if (!did) {
        if (!HANDLE.test(input) || input.length > 253) throw unknownHandle();
        ({ did } = await lookUpHandle(input));
      }
      if (!did) throw unknownHandle();
      const { operation } = await identityOf(did);
      const claimed = operation.alsoKnownAs.find(name => name.startsWith('at://'))?.slice('at://'.length) ?? '';
      const pdsUrl = operation.services.atproto_pds?.endpoint;
      if (!pdsUrl) throw new MoveInError('old-server-refused', 'The identity names no server');
      return { did, handle: HANDLE.test(claimed) ? claimed : did, pdsUrl: new URL(pdsUrl).origin };
    },

    /** Whether the handle is the person's own domain, not a name the old server gives out. It has to work today. */
    async ownDomain(this: MoveInServiceThis, { did, handle, pdsUrl }: { did: string; handle: string; pdsUrl: string }) {
      if (!HANDLE.test(handle)) return false;
      const about = await reading(async () =>
        jsonOf(await accepted(await guardedFetch(`${pdsUrl}/xrpc/com.atproto.server.describeServer`)))
      );
      const given = Array.isArray(about.availableUserDomains) ? about.availableUserDomains : [];
      if (given.some(domain => typeof domain === 'string' && handle.endsWith(domain.toLowerCase()))) return false;
      // The same look as sign-up takes: a name under this server's own domain is no domain of theirs either.
      const { problem } = await this.broker.call<{ problem: string | null }>('atproto-handle.problemOf', {
        handle,
        did
      });
      return problem === null;
    },

    toFrontend(this: MoveInServiceThis, ctx: MoveInContext, result: Record<string, string>) {
      // After the #, so that neither a log nor a referrer holds the ticket.
      ctx.meta.$statusCode = 302;
      ctx.meta.$location = `${this.settings.frontendUrl.replace(/\/+$/, '')}/move-in#${new URLSearchParams(result)}`;
    },

    seal(this: MoveInServiceThis, value: unknown) {
      const iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', this.encKey as Buffer, iv);
      const body = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
      return Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64');
    },

    open(this: MoveInServiceThis, sealed: string | null) {
      if (!sealed) return null;
      try {
        const bytes = Buffer.from(sealed, 'base64');
        const decipher = createDecipheriv('aes-256-gcm', this.encKey as Buffer, bytes.subarray(0, 12));
        decipher.setAuthTag(bytes.subarray(12, 28));
        return JSON.parse(Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]).toString('utf8'));
      } catch {
        // Another key, or not ours: as if it were not there.
        return null;
      }
    },

    newState(this: MoveInServiceThis, account: string, ticket: Ticket, handle: string): MoveInState {
      const now = new Date().toISOString();
      return {
        canonicalAccountId: account,
        did: ticket.did,
        handle,
        oldHandle: ticket.oldHandle,
        oldPdsUrl: ticket.oldPdsUrl,
        phase: 'copying',
        problem: null,
        emailConfirmed: ticket.emailConfirmed,
        repo: null,
        preferences: null,
        blobs: null,
        codeRequestedAt: null,
        oldAccountOff: false,
        startedAt: now,
        updatedAt: now,
        finishedAt: null
      };
    },

    async loadState(this: MoveInServiceThis, account: string) {
      const raw = await this.redis.get(key('state', account));
      return raw ? (JSON.parse(raw) as MoveInState) : null;
    },

    async saveState(this: MoveInServiceThis, state: MoveInState) {
      const account = state.canonicalAccountId;
      const over = state.oldAccountOff || state.phase === 'stopped';
      if (state.oldAccountOff)
        await this.redis.set(key('state', account), JSON.stringify(state), 'EX', FINISHED_TTL_SEC);
      else await this.redis.set(key('state', account), JSON.stringify(state));
      if (over) await this.redis.srem(ACTIVE_SET, account);
      else await this.redis.sadd(ACTIVE_SET, account);
    },

    /** Forget what is kept here about a move. */
    async drop(this: MoveInServiceThis, account: string) {
      await this.redis.srem(ACTIVE_SET, account);
      await this.redis.del(key('state', account), key('session', account), key('operation', account));
    },

    async saveSession(this: MoveInServiceThis, account: string, session: OAuthSession) {
      await this.redis.set(key('session', account), this.seal(session), 'EX', SESSION_TTL_SEC);
    },

    /** The session, renewed when it is about to end. One renewal at a time: a refresh token works once. */
    async freshSession(this: MoveInServiceThis, account: string, force = false) {
      const load = async () => {
        const session = this.open<OAuthSession>(await this.redis.get(key('session', account)));
        if (!session) throw new MoveInError('sign-in-again', 'The sign-in at the old server has ended');
        return session;
      };
      const before = await load();
      if (!force && before.expiresAt - MINUTE * 1000 > Date.now()) return before;
      const lock = key('renewing', account);
      const token = randomBytes(16).toString('hex');
      for (let tries = 0; tries < 130; tries += 1) {
        if (await this.redis.set(lock, token, 'PX', 60_000, 'NX')) {
          try {
            const current = await load();
            // Someone else renewed it meanwhile.
            if (current.accessToken !== before.accessToken) return current;
            const session = await this.oauth.refreshed(current, { force: true });
            await this.saveSession(account, session);
            return session;
          } catch (error) {
            throw asMoveInError(error);
          } finally {
            await this.redis.eval(
              "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end return 0",
              1,
              lock,
              token
            );
          }
        }
        await new Promise(resolve => {
          setTimeout(resolve, 500);
        });
      }
      throw busy();
    },

    oldServer(this: MoveInServiceThis, state: MoveInState): OldServer {
      const { canonicalAccountId: account, did, oldPdsUrl } = state;
      const asAccount = async (nsid: string, init: { method: string; json?: unknown }) => {
        const path = `/xrpc/${nsid}`;
        let response = await this.oauth.request(await this.freshSession(account), path, init);
        if (response.status === 401) {
          discard(response);
          response = await this.oauth.request(await this.freshSession(account, true), path, init);
        }
        return accepted(response);
      };
      const open = async (nsid: string, query: Record<string, string>, timeoutMs?: number, init?: RequestInit) =>
        guardedFetch(`${oldPdsUrl}/xrpc/${nsid}?${new URLSearchParams(query)}`, init, timeoutMs);
      return {
        latestRev: () =>
          reading(async () => {
            const { rev } = await jsonOf(await accepted(await open('com.atproto.sync.getLatestCommit', { did })));
            if (typeof rev !== 'string') throw new MoveInError('old-server-refused', 'The old server names no commit');
            return rev;
          }),
        repo: () =>
          reading(async () => {
            const response = await accepted(await open('com.atproto.sync.getRepo', { did }, REPO_TIMEOUT_MS));
            return response.body as unknown as AsyncIterable<Uint8Array>;
          }),
        preferences: () =>
          reading(async () => {
            const { preferences } = await jsonOf(await asAccount('app.bsky.actor.getPreferences', { method: 'GET' }));
            return Array.isArray(preferences) ? preferences : [];
          }),
        blob: cid =>
          reading(async () => {
            const ask = async () => {
              await oldServerPace.turn(oldPdsUrl, () => {
                if (this.stopping) throw new MoveInError('failed-here', 'This server is stopping');
              });
              // Bluesky's servers answer with the address of a public copy. Whoever sends the bytes, they are checked
              // against the CID when they are kept.
              return open('com.atproto.sync.getBlob', { did, cid }, BLOB_TIMEOUT_MS, { redirect: 'follow', follow: 3 });
            };
            let response = await ask();
            for (let turn = 1; response.status === 429 && turn < BLOB_TURNS; turn += 1) {
              discard(response);
              oldServerPace.hold(oldPdsUrl, response.headers);
              response = await ask();
            }
            if (response.status === 400 || response.status === 404) {
              discard(response);
              return null;
            }
            const { body, headers } = await accepted(response);
            return { body, mimeType: headers.get('content-type') || 'application/octet-stream' };
          }),
        ownKeys: () =>
          reading(async () => {
            const { rotationKeys, verificationMethods } = await jsonOf(
              await asAccount('com.atproto.identity.getRecommendedDidCredentials', { method: 'GET' })
            );
            return {
              rotationKeys: Array.isArray(rotationKeys)
                ? rotationKeys.filter((item): item is string => typeof item === 'string')
                : [],
              verificationMethods: Object.keys(Object(verificationMethods))
            };
          }),
        requestCode: async () => {
          discard(await asAccount('com.atproto.identity.requestPlcOperationSignature', { method: 'POST' }));
        },
        signOperation: async (code, credentials) => {
          const answer = await asAccount('com.atproto.identity.signPlcOperation', {
            method: 'POST',
            json: { token: code, ...credentials }
          });
          return (await jsonOf(answer)).operation;
        },
        isActive: () =>
          reading(async () => {
            const { active } = await jsonOf(await accepted(await open('com.atproto.sync.getRepoStatus', { did })));
            return active !== false;
          }),
        turnOff: async () => {
          discard(await asAccount('com.atproto.server.deactivateAccount', { method: 'POST', json: {} }));
        }
      };
    },

    /** The routes of the sidecar for a move (fedify-sidecar/src/at-adapter/xrpc/AtMoveInRoutes.ts). */
    sidecar(this: MoveInServiceThis, path: string, init: RequestInit, timeoutMs = REQUEST_TIMEOUT_MS) {
      return fetch(`${this.settings.upstream}/api/internal/atproto/move-in/${path}`, {
        ...init,
        headers: {
          'content-type': 'application/json',
          ...(init.headers as Record<string, string>),
          authorization: `Bearer ${this.settings.token}`
        },
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs) as RequestInit['signal']
      });
    },

    newServer(this: MoveInServiceThis): NewServer {
      const { broker } = this;
      const kept = async (path: string, init: RequestInit, timeoutMs?: number) => {
        const response = await this.sidecar(path, init, timeoutMs);
        if (response.ok) return jsonOf(response);
        discard(response);
        throw new MoveInError('failed-here', `The ATProto service answered ${response.status}`, { transient: true });
      };
      const tellFinished = async (state: MoveInState, more: { mediaArrived?: true } = {}) => {
        // The account is live whatever becomes of this, so the move doesn't wait for long.
        for (const waitMs of [2_000, 10_000, 0]) {
          try {
            await kept('finished', {
              method: 'POST',
              body: JSON.stringify({ canonicalAccountId: state.canonicalAccountId, ...more })
            });
            return;
          } catch {
            if (waitMs === 0) {
              this.logger.warn("[move-in] an account's labelers and old posts did not reach its Settings and profile");
            } else {
              await new Promise(resolve => {
                setTimeout(resolve, waitMs);
              });
            }
          }
        }
      };
      return {
        importRepo: (did, car, signingKey) =>
          broker
            .call<{ records: number }>('atproto-repo.importRepo', car as unknown as object, {
              nodeID: resolveRepoNode(broker, did),
              timeout: 0,
              meta: { repoImport: { did, signingKey } }
            })
            .catch((error: { type?: string; code?: unknown; message?: string }) => {
              const refused = error.type === 'InvalidRequest';
              this.logger.warn(`[move-in] a repository was not taken in: ${error.message}`);
              throw new MoveInError(refused ? 'repository-unusable' : 'failed-here', 'The posts could not be copied', {
                transient: !refused,
                // Others are being taken in right now.
                ...(error.type === 'RepoBusy' ? { againInMs: REPO_TURN_MS } : {})
              });
            }),
        recordBlobs: (did, cursor) => callRepo(broker, broker as never, 'listRecordBlobs', { did, limit: 500, cursor }),
        linkBlobs: async (did, blobs) => {
          const { missing } = await kept(
            'blobs',
            { method: 'POST', body: JSON.stringify({ did, blobs }) },
            MINUTE * 1000
          );
          return Array.isArray(missing) ? missing.filter((cid): cid is string => typeof cid === 'string') : [];
        },
        putBlob: async (did, cid, { body, mimeType }) => {
          const response = await this.sidecar(
            `blob?${new URLSearchParams({ did, cid })}`,
            { method: 'PUT', headers: { 'content-type': mimeType }, body },
            BLOB_TIMEOUT_MS
          );
          discard(response);
          if (response.ok) return true;
          if (response.status >= 400 && response.status < 500 && response.status !== 401) return false;
          throw new MoveInError('failed-here', 'A picture could not be kept', { transient: true });
        },
        putPreferences: async (did, preferences) => {
          const { count } = await kept('preferences', { method: 'POST', body: JSON.stringify({ did, preferences }) });
          return Number(count) || 0;
        },
        identity: identityOf,
        recommendedCredentials: state =>
          broker.call<PlcCredentials>('atproto-plc-identity.getRecommendedDidCredentials', {
            canonicalAccountId: state.canonicalAccountId,
            did: state.did
          }),
        submitOperation: async (state, operation) => {
          try {
            await broker.call('atproto-plc-identity.submitPlcOperation', {
              canonicalAccountId: state.canonicalAccountId,
              did: state.did,
              operation
            });
            return true;
          } catch (error) {
            // Refused for good, by the directory or by our own checks; anything else may still go through.
            if ((error as { type?: string }).type === 'InvalidRequest') return false;
            throw new MoveInError('failed-here', 'The change could not be sent yet', { transient: true });
          }
        },
        complete: async state => {
          try {
            await broker.call('atproto-provisioning.completeMoveIn', { canonicalAccountId: state.canonicalAccountId });
          } catch (error) {
            if ((error as { type?: string }).type === 'ATPROTO_IDENTITY_NOT_MOVED') return false;
            throw new MoveInError('failed-here', 'The account could not go live yet', { transient: true });
          }
          await tellFinished(state);
          return true;
        },
        mediaArrived: state => tellFinished(state, { mediaArrived: true })
      };
    },

    runner(this: MoveInServiceThis, state: MoveInState, checkLease?: () => void) {
      const operationKey = key('operation', state.canonicalAccountId);
      return new MoveInRunner({
        state,
        oldServer: this.oldServer(state),
        newServer: this.newServer(),
        checkLease,
        record: {
          save: next => this.saveState(next),
          saveOperation: async operation => {
            if (operation) await this.redis.set(operationKey, this.seal(operation));
            else await this.redis.del(operationKey);
          },
          loadOperation: async () => this.open<PlcSignedOperation>(await this.redis.get(operationKey))
        }
      });
    },

    /** One process works on a move at a time. Null when another one does. */
    async withLease<T>(this: MoveInServiceThis, account: string, work: (check: () => void) => Promise<T>) {
      const lease = key('lease', account);
      const token = randomBytes(16).toString('hex');
      if (!(await this.redis.set(lease, token, 'PX', LEASE_MS, 'NX'))) return null;
      let held = true;
      const timer = setInterval(() => {
        this.redis
          .eval(
            "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('PEXPIRE', KEYS[1], ARGV[2]) end return 0",
            1,
            lease,
            token,
            String(LEASE_MS)
          )
          .then(kept => {
            if (Number(kept) !== 1) held = false;
          })
          .catch(() => undefined);
      }, LEASE_MS / 3);
      try {
        return await work(() => {
          if (!held || this.stopping) {
            throw new MoveInError('failed-here', 'Another process goes on with this move', { transient: true });
          }
        });
      } finally {
        clearInterval(timer);
        await this.redis.eval(
          "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end return 0",
          1,
          lease,
          token
        );
      }
    },

    /** Go on with a move without anyone waiting for it. */
    kick(this: MoveInServiceThis, account: string) {
      const work = this.work(account)
        .catch((error: Error) => this.logger.error(`[move-in] a move broke off: ${error.message}`))
        .finally(() => this.working.delete(work));
      this.working.add(work);
    },

    async work(this: MoveInServiceThis, account: string) {
      await this.withLease(account, async checkLease => {
        const state = await this.loadState(account);
        if (!state) return;
        // The account may be gone: deleted while this worked on it, or its sign-up failed after all.
        const binding = await this.broker.call<Binding | null>('identitybindings.getByCanonicalAccountId', {
          canonicalAccountId: account
        });
        if (binding?.atprotoDid !== state.did) {
          await this.drop(account);
          return;
        }
        await this.runner(state, checkLease).run();
        if (state.oldAccountOff) {
          const session = this.open<OAuthSession>(await this.redis.getdel(key('session', account)));
          if (session) await this.oauth.signOut(session);
        }
      });
    },

    async sweep(this: MoveInServiceThis) {
      if (this.stopping) return;
      const accounts = await this.redis.smembers(ACTIVE_SET);
      const next = async () => {
        for (let account = accounts.shift(); account !== undefined; account = accounts.shift()) {
          if (this.stopping) return;
          // One move that breaks, or takes long, must not keep the others waiting.
          await this.goOn(account).catch((error: Error) =>
            this.logger.error(`[move-in] a move broke off: ${error.message}`)
          );
        }
      };
      await Promise.all(Array.from({ length: SWEEP_AT_ONCE }, next));
    },

    async goOn(this: MoveInServiceThis, account: string) {
      const state = await this.loadState(account);
      if (!state) await this.redis.srem(ACTIVE_SET, account);
      // These wait for the person; the rest may go better this time.
      else if (
        state.phase !== 'needs-code' &&
        !['sign-in-again', 'permission-missing', 'repository-unusable'].includes(state.problem ?? '')
      ) {
        await this.work(account);
      }
    },

    /** A step the person takes, then whatever follows from it by itself. */
    async act(this: MoveInServiceThis, ctx: MoveInContext, step: (runner: MoveInRunner) => Promise<void>) {
      const account = await this.owner(ctx);
      await enforceUserRateLimit(ctx, 'move_in_step', account, this.logger);
      const state = await this.withLease(account, async () => {
        const current = await this.loadState(account);
        if (!current) throw new MoleculerError('No account is moving in', 404, 'MOVE_IN_NOT_FOUND');
        try {
          await step(this.runner(current));
        } catch (error) {
          const known = asMoveInError(error);
          if (!(known instanceof MoveInError)) throw error;
          throw new MoleculerError(known.message, known.transient ? 503 : 409, 'MOVE_IN_STEP_FAILED', {
            problem: known.problem
          });
        }
        return current;
      });
      if (!state) throw new MoleculerError('The move is busy: try again in a moment', 409, 'MOVE_IN_BUSY');
      if (state.phase !== 'needs-code' && state.phase !== 'stopped') this.kick(account);
      return publicState(state);
    }
  }
};

/** The checked state of an identity in the directory. */
async function identityOf(did: string) {
  let log: unknown;
  try {
    log = await fetchPlcAuditLog({ directory: resolvePlcDirectory(), did, timeoutMs: REQUEST_TIMEOUT_MS });
  } catch {
    throw new MoveInError('old-server-unavailable', 'The identity directory is not answering', { transient: true });
  }
  return validatePlcAuditLog(did, log);
}

// Moleculer's service loader reads the default export.
export default AtprotoMoveInService;
