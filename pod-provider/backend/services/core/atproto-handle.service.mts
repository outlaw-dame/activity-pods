/**
 * The ATProto handle of an account that lives here: a name of this server, or a domain of the person's own.
 *
 * For the owner, signed in on this provider's own pages (an app's token is not enough):
 *   GET  /api/atproto-handle                 the handle now, the one this server gives, and the DID
 *   POST /api/atproto-handle/check {handle}  whether that domain names the account, and what to add if not
 *   POST /api/atproto-handle {handle}        use it
 *
 * For Bluesky's app and others, com.atproto.identity.updateHandle in the sidecar ends in `updateForSidecar`.
 *
 * Only the handle changes. The DID, the WebID, the fediverse address, posts and followers stay as they are. The name
 * this server gave comes from the username, so nobody else can take it, and the person can go back to it.
 */
import moleculer from 'moleculer';
import { isPublicHandle, ownHandleProblem, tidyOwnHandle } from '../../lib/atproto-own-handle.mts';
import type { HandleProblem } from '../../lib/atproto-own-handle.mts';
import { verifyOwnerSession } from '../../utils/owner-session.mts';
import { enforceUserRateLimit } from '../../utils/user-rate-limit.mts';

const { MoleculerError } = moleculer.Errors;

const PATH = '/api/atproto-handle';

interface Binding {
  webId?: string | null;
  atprotoDid?: string | null;
  atprotoHandle?: string | null;
  atprotoSource?: string | null;
  atprotoManaged?: unknown;
  status?: string | null;
}
interface HandleContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown> & { $headers?: Record<string, unknown> };
  call: <T = unknown>(action: string, params?: Record<string, unknown>, opts?: object) => Promise<T>;
}
interface HandleServiceThis {
  settings: { handleDomain: string };
  broker: { call: HandleContext['call'] };
  logger: { info: (m: string) => void; warn: (m: string) => void };
  hosted(ctx: HandleContext, account: string): Promise<Binding & { atprotoDid: string }>;
  problem(handle: string, did: string): Promise<HandleProblem | null>;
  use(ctx: HandleContext, account: string, wanted: unknown): Promise<{ handle: string; status: string }>;
}

/** What the person is told, in the words Bluesky's own server uses where it has them. */
const REFUSALS: Record<HandleProblem, string> = {
  invalid: 'This name cannot be used as a handle',
  'not-found': 'External handle did not resolve to DID',
  'another-account': 'External handle did not resolve to DID',
  'several-records': 'The domain has records for more than one account',
  unreachable: 'The domain could not be checked right now; try again later'
};

export const AtprotoHandleService = {
  name: 'atproto-handle',

  dependencies: ['api', 'identitybindings', 'atproto-provisioning', 'atproto-plc-identity'],

  settings: { handleDomain: process.env.APODS_ATPROTO_HANDLE_DOMAIN || '' },

  async started(this: HandleServiceThis) {
    await this.broker.call('api.addRoute', {
      route: {
        name: 'atproto-handle',
        path: PATH,
        authorization: false,
        authentication: false,
        onBeforeCall: (
          ctx: HandleContext,
          _route: unknown,
          req: { headers: Record<string, unknown> },
          res: { setHeader: (name: string, value: string) => void }
        ) => {
          ctx.meta.$headers = req.headers;
          res.setHeader('Cache-Control', 'no-store');
        },
        bodyParsers: { json: { strict: true, limit: '4kb' } },
        aliases: {
          'GET /': 'atproto-handle.get',
          'POST /': 'atproto-handle.change',
          'POST /check': 'atproto-handle.check'
        }
      },
      toBottom: false
    });
  },

  actions: {
    async get(this: HandleServiceThis, ctx: HandleContext) {
      const { webId } = await verifyOwnerSession(ctx as never);
      const binding = await this.hosted(ctx, webId);
      return {
        did: binding.atprotoDid,
        handle: binding.atprotoHandle ?? null,
        serverHandle: await ctx.call<string>('atproto-provisioning.serverHandle', { webId })
      };
    },

    check: {
      params: { handle: { type: 'string', min: 1, max: 300 } },
      async handler(this: HandleServiceThis, ctx: HandleContext) {
        const { webId } = await verifyOwnerSession(ctx as never);
        const { atprotoDid: did } = await this.hosted(ctx, webId);
        await enforceUserRateLimit(ctx as never, 'atproto_handle_check', webId, this.logger as never);
        const handle = tidyOwnHandle(ctx.params.handle);
        const problem = await this.problem(handle, did);
        return {
          handle,
          problem,
          ...(problem === 'invalid'
            ? {}
            : {
                // Either one is enough.
                dns: { name: `_atproto.${handle}`, type: 'TXT', value: `did=${did}` },
                web: { url: `https://${handle}/.well-known/atproto-did`, body: did }
              })
        };
      }
    },

    change: {
      params: { handle: { type: 'string', min: 1, max: 300 } },
      async handler(this: HandleServiceThis, ctx: HandleContext) {
        const { webId } = await verifyOwnerSession(ctx as never);
        return this.use(ctx, webId, ctx.params.handle);
      }
    },

    /** com.atproto.identity.updateHandle. The sidecar has checked the session and what it may do. */
    updateForSidecar: {
      params: {
        canonicalAccountId: { type: 'string', min: 1, max: 2048 },
        did: { type: 'string', min: 1, max: 2048 },
        handle: { type: 'string', min: 1, max: 300 }
      },
      async handler(this: HandleServiceThis, ctx: HandleContext) {
        const account = ctx.params.canonicalAccountId as string;
        const binding = await this.hosted(ctx, account);
        if (binding.atprotoDid !== ctx.params.did) {
          throw new MoleculerError('The session DID is not the DID of this account', 400, 'InvalidRequest');
        }
        return this.use(ctx, account, ctx.params.handle);
      }
    },

    /** For the move of an account into this server (no HTTP route): whether a domain names this DID now. */
    problemOf: {
      params: { handle: { type: 'string', min: 1, max: 300 }, did: { type: 'string', min: 1, max: 2048 } },
      async handler(this: HandleServiceThis, ctx: HandleContext) {
        const handle = tidyOwnHandle(ctx.params.handle);
        return { handle, problem: await this.problem(handle, ctx.params.did as string) };
      }
    }
  },

  methods: {
    /** The account's binding. While an account is still moving in, its old server decides about its handle. */
    async hosted(this: HandleServiceThis, ctx: HandleContext, account: string) {
      const binding = await ctx.call<Binding | null>('identitybindings.getByCanonicalAccountId', {
        canonicalAccountId: account
      });
      if (
        !binding?.atprotoDid?.startsWith('did:plc:') ||
        binding.atprotoSource === 'external' ||
        binding.atprotoManaged === false
      ) {
        throw new MoleculerError('This account has no did:plc hosted here', 404, 'ATPROTO_NO_PLC_IDENTITY');
      }
      if (binding.status && binding.status !== 'active') {
        throw new MoleculerError('This identity is not active', 409, 'ATPROTO_IDENTITY_INACTIVE');
      }
      return binding as Binding & { atprotoDid: string };
    },

    async problem(this: HandleServiceThis, handle: string, did: string) {
      const ours = this.settings.handleDomain
        .trim()
        .toLowerCase()
        .replace(/^\.+|\.+$/g, '');
      // Names under this server's own domain are given out by username, never claimed.
      if (!isPublicHandle(handle) || (ours && (handle === ours || handle.endsWith(`.${ours}`)))) return 'invalid';
      return ownHandleProblem(handle, did);
    },

    async use(this: HandleServiceThis, ctx: HandleContext, account: string, wanted: unknown) {
      const binding = await this.hosted(ctx, account);
      await enforceUserRateLimit(ctx as never, 'atproto_handle_change', account, this.logger as never);
      const handle = tidyOwnHandle(wanted);
      const serverHandle = await ctx.call<string>('atproto-provisioning.serverHandle', { webId: account });
      if (handle !== serverHandle) {
        const problem = await this.problem(handle, binding.atprotoDid);
        if (problem) {
          throw new MoleculerError(
            REFUSALS[problem],
            problem === 'unreachable' ? 503 : 400,
            'ATPROTO_HANDLE_NOT_PROVEN',
            { problem }
          );
        }
      }
      const holder = await ctx.call<Binding | null>('identitybindings.getByHandle', { atprotoHandle: handle });
      if (holder && holder.webId !== account) {
        throw new MoleculerError(`Handle already taken: ${handle}`, 400, 'ATPROTO_HANDLE_TAKEN');
      }
      if (handle === binding.atprotoHandle) {
        // Asked for again, as people do when an app shows the handle as invalid: have others look it up anew.
        await ctx.call('atproto-plc-identity.announceHandle', { canonicalAccountId: account });
        return { handle, status: 'confirmed' };
      }
      const result = await ctx.call<{ status?: string }>('atproto-plc-identity.submitTransition', {
        canonicalAccountId: account,
        transition: { kind: 'update-handle', handle, userRequested: true }
      });
      if (result?.status === 'failed') {
        throw new MoleculerError('The identity directory refused the change', 400, 'ATPROTO_HANDLE_REFUSED');
      }
      this.logger.info(`[atproto-handle] a handle change was ${result?.status ?? 'sent'}`);
      return { handle, status: result?.status ?? 'pending' };
    }
  }
};

// Moleculer's service loader reads the default export.
export default AtprotoHandleService;
