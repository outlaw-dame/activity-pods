/**
 * Provider-mediated G1 reservation, built on the EXISTING Solid-OIDC gateway.
 *
 * The provider authenticates the Solid client token and resolves signed app
 * (azp) and person (webid). This action independently re-verifies the same
 * token and matches the gateway's identity projection. The authoritative
 * reservation service rechecks CURRENT SAI permissions before writing.
 *
 * No new login ceremony, passkeys, Group-only token issuer, or AP/AT issuance.
 * The route remains disabled by default pending live-provider integration and
 * revoke-versus-write transaction fencing.
 */
import crypto from 'node:crypto';
import { CONSENT_BRIDGE_RELEASED } from './utils/collective-release-gate.mts';
import moleculer from 'moleculer';
import { approvedBrowserOrigins, canonicalOrigin } from './utils/collective-endpoint-policy.mts';
import { reserveFingerprint } from './utils/collective-grant-claims.mts';
import * as membershipGrant from './utils/collective-membership-grant.mts';

/** The claims of a verified Solid-OIDC token, as authenticatedPrincipal reads them. */
interface TokenClaims {
  webid?: unknown;
  azp?: unknown;
  sub?: unknown;
  iss?: unknown;
  aud?: unknown;
}
/** The parameters of the actions. */
interface CollectiveReservationsApiParams {
  canonicalGroupId: string;
  cursor?: string;
  limit: number;
  displayName: string;
}
/** The parts of a Moleculer Context the route hook, the actions and the helpers use. */
interface CollectiveReservationsApiContext {
  params: CollectiveReservationsApiParams;
  meta: {
    $collectivesAuthHeader?: unknown;
    $collectivesIdempotencyKey?: unknown;
    $statusCode?: number;
    $responseHeaders?: Record<string, string>;
    webId?: unknown;
    impersonatedUser?: unknown;
    tokenPayload?: TokenClaims;
  };
  call: <T = unknown>(action: string, params: object) => Promise<T>;
}
/** The parts of the service the lifecycle handler and the actions use. */
interface CollectiveReservationsApiServiceThis {
  settings: {
    enabled: boolean;
    providerOrigin: string;
    grantSecret: string;
    membershipApiEnabled: boolean;
    membershipGrantSecret: string;
    allowedOriginsConfig: string;
  };
  broker: { call: (action: string, params: object) => Promise<unknown> };
}

const { MoleculerError } = moleculer.Errors;

const PURPOSE = 'provider.collective.reservation.v1';

function fail(code: string, status = 403): never {
  throw new MoleculerError(code, status, code);
}
function matchAudience(audience: unknown, clientId: unknown) {
  return typeof audience === 'string' ? audience === clientId : Array.isArray(audience) && audience.includes(clientId);
}
function makeProviderGrant(secret: string, principal: string, app: string, operation: string, requestHash: string) {
  const issuedAt = Date.now();
  const expiresAt = issuedAt + 60000;
  const fields = [PURPOSE, principal, app, operation, requestHash, issuedAt, expiresAt];
  return {
    purpose: PURPOSE,
    principal,
    app,
    operation,
    requestHash,
    issuedAt,
    expiresAt,
    mac: crypto.createHmac('sha256', secret).update(JSON.stringify(fields)).digest('hex')
  };
}

async function authenticatedPrincipal(ctx: CollectiveReservationsApiContext, providerOrigin: string) {
  const authorization = ctx.meta?.$collectivesAuthHeader;
  // Remove the secret before calling any downstream action, including the JWK
  // service. JWT bytes are supplied solely as the explicit verifyToken input.
  if (ctx.meta) delete ctx.meta.$collectivesAuthHeader;
  if (
    typeof authorization !== 'string' ||
    authorization.length > 8192 ||
    !/^Bearer [A-Za-z0-9._~-]+$/u.test(authorization)
  ) {
    fail('COLLECTIVE_AUTHENTICATION_REQUIRED', 401);
  }
  const signed = await ctx.call<TokenClaims | null>('jwk.verifyToken', { token: authorization.slice(7) });
  const issuer = expectedIssuer(providerOrigin);
  if (
    !signed ||
    typeof signed.webid !== 'string' ||
    typeof signed.azp !== 'string' ||
    signed.sub !== signed.webid ||
    ![issuer, issuer + '/'].includes(signed.iss as string) ||
    !matchAudience(signed.aud, signed.azp) ||
    signed.azp !== ctx.meta?.webId ||
    signed.webid !== ctx.meta?.impersonatedUser ||
    ctx.meta?.tokenPayload?.azp !== signed.azp ||
    ctx.meta?.tokenPayload?.webid !== signed.webid ||
    ctx.meta?.tokenPayload?.sub !== signed.sub
  ) {
    fail('COLLECTIVE_AUTHENTICATION_REQUIRED', 401);
  }
  return { principal: signed.webid, app: signed.azp };
}

function expectedIssuer(origin: string) {
  const issuer = canonicalOrigin(origin);
  if (!issuer) fail('COLLECTIVE_API_DISABLED', 503);
  return issuer;
}

export const CollectiveReservationsApiService = {
  name: 'collective-reservations-api',
  dependencies: ['api', 'jwk', 'collective-reservations'],
  settings: {
    enabled:
      CONSENT_BRIDGE_RELEASED &&
      process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED === 'true' &&
      process.env.PROVIDER_COLLECTIVES_RESERVATIONS_ENABLED === 'true' &&
      process.env.PROVIDER_COLLECTIVES_API_ENABLED === 'true',
    providerOrigin: process.env.SEMAPPS_HOME_URL || '',
    grantSecret: process.env.PROVIDER_COLLECTIVES_GRANT_SECRET || '',
    membershipApiEnabled:
      CONSENT_BRIDGE_RELEASED &&
      process.env.PROVIDER_COLLECTIVES_MEMBERSHIPS_ENABLED === 'true' &&
      process.env.PROVIDER_COLLECTIVES_MEMBERS_API_ENABLED === 'true',
    membershipGrantSecret: process.env.PROVIDER_COLLECTIVES_MEMBERSHIP_SECRET || '',
    allowedOriginsConfig: process.env.PROVIDER_COLLECTIVES_ALLOWED_ORIGINS || ''
  },

  async started(this: CollectiveReservationsApiServiceThis) {
    if (!this.settings.enabled) return;
    await this.broker.call('api.addRoute', {
      route: {
        name: 'collective-reservations-api',
        path: '/api/collectives',
        // Reuse the provider's current Solid-OIDC authentication, not a new
        // feature-specific credential scheme or passkey flow.
        authentication: true,
        authorization: true,
        bodyParsers: { json: true },
        cors: {
          origin: approvedBrowserOrigins(this.settings.providerOrigin, this.settings.allowedOriginsConfig),
          methods: ['GET', 'POST', 'OPTIONS'],
          allowedHeaders: ['Authorization', 'Idempotency-Key', 'Content-Type'],
          credentials: false
        },
        onBeforeCall(
          ctx: CollectiveReservationsApiContext,
          route: unknown,
          req: { headers: Record<string, string | undefined> }
        ) {
          ctx.meta.$collectivesAuthHeader = req.headers.authorization;
          ctx.meta.$collectivesIdempotencyKey = req.headers['idempotency-key'];
        },
        aliases: {
          'POST /reserve': 'collective-reservations-api.reserve',
          'GET /:canonicalGroupId': 'collective-reservations-api.get',
          ...(this.settings.membershipApiEnabled
            ? {
                'GET /:canonicalGroupId/members': 'collective-reservations-api.listMembers'
              }
            : {})
        }
      },
      toBottom: false
    });
  },

  actions: {
    listMembers: {
      params: {
        canonicalGroupId: { type: 'string', pattern: '^cg_[a-f0-9]{32}$' },
        cursor: { type: 'string', optional: true },
        limit: { type: 'number', integer: true, min: 1, max: 1000, convert: true }
      },
      async handler(this: CollectiveReservationsApiServiceThis, ctx: CollectiveReservationsApiContext) {
        if (
          !this.settings.enabled ||
          !this.settings.membershipApiEnabled ||
          typeof this.settings.membershipGrantSecret !== 'string' ||
          Buffer.byteLength(this.settings.membershipGrantSecret) < 32
        ) {
          if (ctx.meta) delete ctx.meta.$collectivesAuthHeader;
          fail('GROUP_MEMBERSHIP_ISSUER_DISABLED', 503);
        }
        const { principal, app } = await authenticatedPrincipal(ctx, this.settings.providerOrigin);
        const params = {
          groupId: ctx.params.canonicalGroupId,
          owner: principal,
          app,
          limit: ctx.params.limit,
          cursor: ctx.params.cursor
        };
        let grant;
        try {
          grant = membershipGrant.issueGrant(this.settings.membershipGrantSecret, 'list', params);
        } catch {
          fail('GROUP_MEMBERSHIP_INVALID_INPUT', 400);
        }
        const result = await ctx.call('collective-memberships.list', { ...params, grant });
        ctx.meta.$responseHeaders = {
          ...(ctx.meta.$responseHeaders || {}),
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff'
        };
        return result;
      }
    },
    reserve: {
      params: { displayName: { type: 'string', min: 1 } },
      async handler(this: CollectiveReservationsApiServiceThis, ctx: CollectiveReservationsApiContext) {
        if (
          !this.settings.enabled ||
          typeof this.settings.grantSecret !== 'string' ||
          Buffer.byteLength(this.settings.grantSecret) < 32
        ) {
          fail('COLLECTIVE_API_DISABLED', 503);
        }
        const idempotencyKey = ctx.meta?.$collectivesIdempotencyKey;
        if (typeof idempotencyKey !== 'string' || !/^[A-Za-z0-9_-]{24,128}$/u.test(idempotencyKey)) {
          // Invalid parameters require no cryptographic work or downstream
          // calls, and the raw bearer must not linger in request metadata.
          if (ctx.meta) delete ctx.meta.$collectivesAuthHeader;
          fail('COLLECTIVE_INVALID_IDEMPOTENCY', 400);
        }
        const { principal, app } = await authenticatedPrincipal(ctx, this.settings.providerOrigin);
        const requestHash = reserveFingerprint(principal, app, idempotencyKey, ctx.params.displayName);
        const grant = makeProviderGrant(this.settings.grantSecret, principal, app, 'reserve', requestHash);

        const outcome = await ctx.call('collective-reservations.reserve', {
          principal,
          app,
          idempotencyKey,
          displayName: ctx.params.displayName,
          grant
        });
        ctx.meta.$statusCode = 202;
        ctx.meta.$responseHeaders = {
          ...(ctx.meta.$responseHeaders || {}),
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff'
        };
        return outcome;
      }
    },
    get: {
      params: {
        canonicalGroupId: { type: 'string', pattern: '^cg_[a-f0-9]{32}$' }
      },
      async handler(this: CollectiveReservationsApiServiceThis, ctx: CollectiveReservationsApiContext) {
        if (
          !this.settings.enabled ||
          typeof this.settings.grantSecret !== 'string' ||
          Buffer.byteLength(this.settings.grantSecret) < 32
        ) {
          fail('COLLECTIVE_API_DISABLED', 503);
        }
        const { principal, app } = await authenticatedPrincipal(ctx, this.settings.providerOrigin);
        const canonicalGroupId = ctx.params.canonicalGroupId;
        // Validate at the service boundary too: internal Moleculer calls can
        // bypass route-level FastestValidator declarations.
        if (typeof canonicalGroupId !== 'string' || !/^cg_[a-f0-9]{32}$/u.test(canonicalGroupId)) {
          fail('COLLECTIVE_INVALID_ID', 400);
        }
        const grant = makeProviderGrant(this.settings.grantSecret, principal, app, 'read', canonicalGroupId);
        const outcome = await ctx.call('collective-reservations.get', {
          principal,
          app,
          canonicalGroupId,
          grant
        });
        ctx.meta.$responseHeaders = {
          ...(ctx.meta.$responseHeaders || {}),
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff'
        };
        return outcome;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default CollectiveReservationsApiService;
