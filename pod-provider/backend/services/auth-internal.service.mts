import moleculer from 'moleculer';
import { internalTokenMatches, readInternalToken } from '../lib/internal-bearer-token.mts';
import { PasswordVerifyLimiter, verifyInternalPassword } from '../lib/internal-password-verify.mts';

const { Errors } = moleculer;
const { MoleculerError } = Errors;

/** The parts of a Moleculer Context the action, the route hook and the method use. */
interface AuthInternalContext {
  params: { canonicalAccountId: string; password: string };
  meta: {
    $headers?: Record<string, unknown> & { authorization?: unknown; Authorization?: unknown };
    $statusCode?: number;
  };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
/** The parts of the service started(), the action and the method use. */
interface AuthInternalServiceThis {
  settings: { auth: { bearerToken: string } };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: { info: (message: string) => void };
  passwordVerifyLimiter?: PasswordVerifyLimiter;
  _auth: (ctx: AuthInternalContext) => void;
}

export const AuthInternalService = {
  name: 'auth-internal',
  dependencies: ['api', 'auth.account'],

  settings: {
    auth: {
      // The sidecar's password check sends its own token when one is configured (ATPROTO_PASSWORD_VERIFY_TOKEN); only
      // that token is accepted then. Unset, the shared internal token (ACTIVITYPODS_TOKEN) is, as before.
      bearerToken: readInternalToken(['ATPROTO_PASSWORD_VERIFY_TOKEN', 'ACTIVITYPODS_TOKEN'])
    }
  },

  async started(this: AuthInternalServiceThis) {
    await this.broker.call('api.addRoute', {
      route: {
        name: 'auth-internal',
        path: '/api/internal/auth',
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false } },
        onBeforeCall(ctx: AuthInternalContext, route: unknown, req: { headers: Record<string, unknown> }) {
          ctx.meta.$headers = req.headers;
        },
        aliases: {
          'POST /verify': 'auth-internal.verify'
        }
      },
      toBottom: false
    });

    this.logger.info('[AuthInternal] Internal auth routes registered under /api/internal/auth');
  },

  actions: {
    verify: {
      rest: {
        method: 'POST',
        path: '/api/internal/auth/verify'
      },
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        password: { type: 'string', min: 1 }
      },
      async handler(this: AuthInternalServiceThis, ctx: AuthInternalContext) {
        this._auth(ctx);

        // An unknown account and a wrong password get the same 401, and
        // failures are rate limited per account (lib/internal-password-verify).
        this.passwordVerifyLimiter ??= new PasswordVerifyLimiter();
        return verifyInternalPassword(ctx, this.passwordVerifyLimiter);
      }
    }
  },

  methods: {
    _auth(this: AuthInternalServiceThis, ctx: AuthInternalContext) {
      const auth = ctx.meta?.$headers?.authorization || ctx.meta?.$headers?.Authorization;
      if (!auth || !String(auth).startsWith('Bearer ')) {
        throw new MoleculerError('Missing bearer token', 401, 'AUTH_FAILED');
      }

      const token = String(auth).slice(7);
      if (!internalTokenMatches(token, this.settings.auth.bearerToken)) {
        throw new MoleculerError('Invalid bearer token', 403, 'AUTH_FAILED');
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default AuthInternalService;
