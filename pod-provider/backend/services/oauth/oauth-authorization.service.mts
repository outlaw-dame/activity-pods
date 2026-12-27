import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { withoutTrailingSlash } from '../../utils/oauth-security.mts';
import * as pgEpoch from '../../utils/oauth-pg-epoch-policy.mts';

/** A pushed authorization request, as oauth-par stores it. */
interface ParRecord {
  requestUri: string;
  clientId: string;
  redirectUri: string;
  responseMode?: string;
  scope: string;
  expiresAt: number;
  loginHint?: string;
  state?: string;
  dpopJkt: string;
  codeChallenge: string;
  codeChallengeMethod: string;
}
/** A consent challenge, as oauth-consent-challenge stores it. */
interface ConsentChallenge {
  requestUri: string;
  fingerprint: string;
  csrfHash: string;
}
/** The parts of an identity binding the action reads. */
interface IdentityBinding {
  canonicalAccountId: string;
  atprotoDid?: string;
  atprotoManaged?: boolean;
}
/** An owner consent grant, as oauth-consent returns it. */
interface ConsentGrant {
  grantId?: string;
  revoked?: boolean;
  canonicalAccountId?: string;
  clientId?: string;
  scope?: string;
}
/** The parameters of the actions. */
interface AuthorizationParams {
  request_uri: string;
  decision: 'approve' | 'deny';
  consentChallenge: string;
  requestFingerprint: string;
  csrfToken: string;
  canonicalAccountId: string;
  ownerSessionId?: string;
}
/** The parts of a Moleculer Context the actions use. */
interface AuthorizationContext {
  params: AuthorizationParams;
  call: <T = unknown>(action: string, params?: object) => Promise<T>;
}
/** The parts of the service the actions use. */
interface AuthorizationServiceThis {
  settings: { issuer: string };
  buildRedirect: (base: string, params: Record<string, unknown> | null | undefined, responseMode?: string) => string;
}

const { MoleculerError } = moleculer.Errors;
// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { BASE_URL?: string };

export const OauthAuthorizationService = {
  name: 'oauth-authorization',
  dependencies: ['oauth-par', 'oauth-code-store', 'oauth-consent', 'oauth-consent-challenge', 'identitybindings'],

  settings: {
    // As in oauth-authorization-server-metadata: a client compares the two.
    issuer: withoutTrailingSlash(process.env.OAUTH_ISSUER || process.env.SEMAPPS_HOME_URL || CONFIG.BASE_URL)
  },

  actions: {
    getAuthorizationContext: {
      params: {
        request_uri: { type: 'string', min: 1 }
      },
      async handler(ctx: AuthorizationContext) {
        const record = await ctx.call<ParRecord | null>('oauth-par.get', {
          requestUri: ctx.params.request_uri
        });

        if (!record) {
          throw new MoleculerError('request_uri is invalid or expired', 400, 'INVALID_REQUEST_URI');
        }

        return {
          request_uri: record.requestUri,
          client_id: record.clientId,
          scope: record.scope,
          expires_at: record.expiresAt,
          redirect_uri: record.redirectUri,
          login_hint: record.loginHint || undefined
        };
      }
    },

    authorize: {
      params: {
        request_uri: { type: 'string', min: 1 },
        decision: { type: 'enum', values: ['approve', 'deny'] },
        consentChallenge: { type: 'string', min: 8 },
        requestFingerprint: { type: 'string', min: 8 },
        csrfToken: { type: 'string', min: 16 },
        canonicalAccountId: { type: 'string', min: 1 },
        ownerSessionId: { type: 'string', pattern: '^[A-Za-z0-9_-]{43}$', optional: true }
      },
      async handler(this: AuthorizationServiceThis, ctx: AuthorizationContext) {
        // Never consume an approval challenge/PAR or persist owner consent
        // while the production PDS OAuth authorization authority is unreleased.
        // Denial remains available, but approval cannot fall back to Redis.
        if (ctx.params.decision === 'approve') pgEpoch.enabled();
        const requestUri = String(ctx.params.request_uri).trim();
        const challenge = await ctx.call<ConsentChallenge | null>('oauth-consent-challenge.consume', {
          challengeId: ctx.params.consentChallenge
        });

        if (!challenge) {
          throw new MoleculerError('Consent challenge is invalid or expired', 400, 'INVALID_REQUEST_URI');
        }

        if (challenge.requestUri !== requestUri) {
          throw new MoleculerError('Consent challenge request mismatch', 400, 'INVALID_REQUEST_URI');
        }

        if (challenge.fingerprint !== ctx.params.requestFingerprint) {
          throw new MoleculerError('Consent challenge fingerprint mismatch', 403, 'LOGIN_REQUIRED');
        }

        const csrfValid = await ctx.call<boolean>('oauth-consent-challenge.verifyCsrf', {
          expectedHash: challenge.csrfHash,
          csrfToken: ctx.params.csrfToken
        });
        if (!csrfValid) {
          throw new MoleculerError('CSRF validation failed', 403, 'LOGIN_REQUIRED');
        }

        const parRecord = await ctx.call<ParRecord | null>('oauth-par.consume', { requestUri });

        if (!parRecord) {
          throw new MoleculerError('request_uri is invalid or expired', 400, 'INVALID_REQUEST_URI');
        }

        if (ctx.params.decision === 'deny') {
          return {
            redirect_uri: this.buildRedirect(parRecord.redirectUri, {
              error: 'access_denied',
              state: parRecord.state,
              iss: this.settings.issuer
            }, parRecord.responseMode)
          };
        }

        if (!ctx.params.canonicalAccountId) {
          throw new MoleculerError('Login is required to approve authorization', 401, 'LOGIN_REQUIRED');
        }

        const binding = await ctx.call<IdentityBinding | null>('identitybindings.getByCanonicalAccountId', {
          canonicalAccountId: String(ctx.params.canonicalAccountId).trim()
        });

        if (!binding || !binding.atprotoDid || binding.atprotoManaged === false) {
          throw new MoleculerError('Managed local account is required for this authorization flow', 403, 'LOGIN_REQUIRED');
        }

        const currentGrant = await ctx.call<ConsentGrant | null | undefined>('oauth-consent.upsert', {
          canonicalAccountId: binding.canonicalAccountId,
          clientId: parRecord.clientId,
          scope: parRecord.scope,
          ownerSessionId: ctx.params.ownerSessionId
        });
        if(!/^[A-Za-z0-9_-]{32}$/u.test(currentGrant?.grantId||'')||
           currentGrant!.revoked!==false||
           currentGrant!.canonicalAccountId!==binding.canonicalAccountId||
           currentGrant!.clientId!==parRecord.clientId||
           currentGrant!.scope!==parRecord.scope){
          throw new MoleculerError('Consent state unavailable',403,'ACCESS_DENIED');
        }

        const code = await ctx.call<{ code: string }>('oauth-code-store.issueCode', {
          clientId: parRecord.clientId,
          redirectUri: parRecord.redirectUri,
          canonicalAccountId: binding.canonicalAccountId,
          did: binding.atprotoDid,
          scope: parRecord.scope,
          consentGrantId: currentGrant!.grantId,
          dpopJkt: parRecord.dpopJkt,
          codeChallenge: parRecord.codeChallenge,
          codeChallengeMethod: parRecord.codeChallengeMethod,
          state: parRecord.state
        });

        return {
          redirect_uri: this.buildRedirect(parRecord.redirectUri, {
            code: code.code,
            state: parRecord.state,
            // RFC 9207: ATProto clients check which server answered.
            iss: this.settings.issuer
          }, parRecord.responseMode)
        };
      }
    }
  },

  methods: {
    buildRedirect(base: string, params: Record<string, unknown> | null | undefined, responseMode?: string) {
      const url = new URL(base);
      const answer = responseMode === 'fragment' ? new URLSearchParams() : url.searchParams;
      for (const [key, value] of Object.entries(params || {})) {
        if (value == null || value === '') continue;
        answer.set(key, String(value));
      }
      if (responseMode === 'fragment') url.hash = answer.toString();
      return url.toString();
    }
  }
};

// Moleculer's service loader reads the default export.
export default OauthAuthorizationService;
