import moleculer from 'moleculer';
import crypto from 'crypto';

/** An app approved for Entryway bootstrap, as parseApprovedApps reads it. */
interface ApprovedApp {
  appClientId: string;
  appUri: string;
  acceptedAccessNeeds: string[];
  acceptedSpecialRights: string[];
}
/** An SAI resource or account record, as the actions it calls answer. */
type SaiRecord = Record<string, unknown>;
/** What provider-capabilities.assertCompletedAccountBootstrap answers. */
interface BootstrapProof {
  verified?: unknown;
  consentRevision?: unknown;
  grantUri?: unknown;
  accountId?: unknown;
  accountGeneration?: unknown;
}
/** The parameters of the bootstrap action. */
interface BootstrapParams {
  accountId?: string;
  idempotencyKey: string;
  canonicalAccountId: string;
  username: string;
  webId: string;
  actorId: string;
  podStorageUrl: string;
  providerId?: string;
  appClientId: string;
  redirectUri?: string;
  atprotoDid?: string;
  atprotoHandle?: string;
}
/** The parts of a Moleculer Context the route hook, the action and the methods use. */
interface BootstrapContext {
  params: BootstrapParams;
  meta: { $headers?: Record<string, unknown> };
  call: <T = unknown>(action: string, params: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<T>;
}
/** The parts of the service the lifecycle handler, the action and the methods use. */
interface BootstrapServiceThis {
  settings: { enabled: boolean; internalBearerToken: string; approvedApps: ApprovedApp[] };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: { info: (message: string) => void };
  sameUniqueUris: (left: unknown[], right: unknown[]) => boolean;
  assertInternalBearer: (ctx: BootstrapContext) => void;
  findApprovedApp: (appClientId: unknown) => ApprovedApp | undefined;
  assertAbsoluteHttpUrl: (value: unknown, field: string) => string;
}

const { MoleculerError } = moleculer.Errors;

function parseBoolean(value: unknown, fallback = false) {
  if (value === undefined || value === null || value === '') return fallback;
  const normalized = String(value).trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(normalized)) return true;
  if (['0', 'false', 'no', 'off'].includes(normalized)) return false;
  return fallback;
}

function asArray(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  if (value === undefined || value === null || value === '') return [];
  return [value];
}

function normalizeString(value: unknown) {
  return typeof value === 'string' ? value.trim() : '';
}

function normalizeStringArray(value: unknown) {
  return asArray(value)
    .flatMap(item => (typeof item === 'string' && item.includes(',') ? item.split(',') : [item]))
    .map(normalizeString)
    .filter(Boolean);
}

function parseApprovedApps(value: unknown): ApprovedApp[] {
  const raw = String(value || '').trim();
  if (!raw) return [];

  const parsed = JSON.parse(raw);
  const entries: Record<string, unknown>[] = Array.isArray(parsed)
    ? parsed
    : Array.isArray(parsed.apps)
      ? parsed.apps
      : Object.entries(parsed).map(([clientId, config]) => ({ clientId, ...(config || {}) }));

  return entries
    .map(entry => ({
      appClientId: normalizeString(entry.clientId || entry.appClientId || entry.appUri || entry.id),
      appUri: normalizeString(entry.appUri || entry.clientId || entry.appClientId || entry.id),
      acceptedAccessNeeds: normalizeStringArray([
        entry.acceptedAccessNeed,
        ...asArray(entry.acceptedAccessNeeds),
        ...asArray(entry.accessNeeds)
      ]),
      acceptedSpecialRights: normalizeStringArray([
        entry.acceptedSpecialRight,
        ...asArray(entry.acceptedSpecialRights),
        ...asArray(entry.specialRights)
      ])
    }))
    .filter(app => app.appClientId && app.appUri);
}

function timingSafeEquals(a: unknown, b: unknown) {
  if (!a || !b) return false;
  const left = Buffer.from(String(a), 'utf8');
  const right = Buffer.from(String(b), 'utf8');
  if (left.length !== right.length) return false;
  return crypto.timingSafeEqual(left, right);
}

export const EntrywayAppBootstrapApiService = {
  name: 'entryway-app-bootstrap-api',
  dependencies: [
    'api',
    'app-registrations',
    'access-grants',
    'access-authorizations',
    'data-authorizations',
    'provider-capabilities',
    'auth.account'
  ],

  settings: {
    enabled: parseBoolean(process.env.ENTRYWAY_APP_BOOTSTRAP_PROVIDER_ENABLED, false),
    internalBearerToken: process.env.ACTIVITYPODS_TOKEN || '',
    approvedApps: parseApprovedApps(process.env.ENTRYWAY_APP_BOOTSTRAP_APPS_JSON || '[]')
  },

  async started(this: BootstrapServiceThis) {
    if (!this.settings.enabled) {
      this.logger.info('[EntrywayAppBootstrap] Provider bootstrap endpoint disabled');
      return;
    }

    await this.broker.call('api.addRoute', {
      route: {
        name: 'entryway-app-bootstrap-api',
        path: '/api/internal/entryway',
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false } },
        onBeforeCall(ctx: BootstrapContext, route: unknown, req: { headers: Record<string, unknown> }) {
          ctx.meta.$headers = req.headers;
        },
        aliases: {
          'POST /app-bootstrap': 'entryway-app-bootstrap-api.bootstrap'
        }
      },
      toBottom: false
    });

    this.logger.info('[EntrywayAppBootstrap] Internal route registered under /api/internal/entryway');
  },

  actions: {
    bootstrap: {
      params: {
        accountId: { type: 'string', optional: true },
        // The provider-issued idempotency reference is a scoped signup
        // lookup, not a caller-provided consent or ownership assertion.
        idempotencyKey: { type: 'string', min: 1 },
        canonicalAccountId: { type: 'string', min: 1 },
        username: { type: 'string', min: 1 },
        webId: { type: 'string', min: 1 },
        actorId: { type: 'string', min: 1 },
        podStorageUrl: { type: 'string', min: 1 },
        providerId: { type: 'string', optional: true },
        appClientId: { type: 'string', min: 1 },
        redirectUri: { type: 'string', optional: true },
        atprotoDid: { type: 'string', optional: true },
        atprotoHandle: { type: 'string', optional: true }
      },
      async handler(this: BootstrapServiceThis, ctx: BootstrapContext) {
        if (!this.settings.enabled) {
          throw new MoleculerError('Entryway app bootstrap is disabled', 404, 'ENTRYWAY_APP_BOOTSTRAP_DISABLED');
        }

        this.assertInternalBearer(ctx);

        const webId = this.assertAbsoluteHttpUrl(ctx.params.webId, 'webId');
        const canonicalAccountId = this.assertAbsoluteHttpUrl(ctx.params.canonicalAccountId, 'canonicalAccountId');
        if (canonicalAccountId !== webId) {
          throw new MoleculerError(
            'canonicalAccountId must match webId for current bootstrap path',
            400,
            'IDENTITY_MISMATCH'
          );
        }

        const appConfig = this.findApprovedApp(ctx.params.appClientId);
        if (!appConfig) {
          throw new MoleculerError('App is not approved for Entryway bootstrap', 403, 'UNAUTHORIZED_APP');
        }

        // A shared backend bearer does not authorize operations on any Pod.
        // Verify the exact previously completed signup in the provider-owned
        // ledger, then independently check that the canonical local account
        // still exists and is not disabled before creating any SAI rights.
        const readinessScope = {
          appClientId: appConfig.appClientId,
          idempotencyKey: ctx.params.idempotencyKey,
          username: ctx.params.username,
          canonicalAccountId,
          webId,
          actorId: this.assertAbsoluteHttpUrl(ctx.params.actorId, 'actorId'),
          podStorageUrl: this.assertAbsoluteHttpUrl(ctx.params.podStorageUrl, 'podStorageUrl'),
          atprotoDid: ctx.params.atprotoDid,
          atprotoHandle: ctx.params.atprotoHandle
        };
        const durableProof = await ctx.call<BootstrapProof | null | undefined>(
          'provider-capabilities.assertCompletedAccountBootstrap',
          readinessScope
        );
        if (durableProof?.verified !== true) {
          throw new MoleculerError(
            'Durable account authority could not be confirmed',
            503,
            'BOOTSTRAP_DURABLE_AUTHORITY_REQUIRED',
            { retryable: false }
          );
        }
        const account = await ctx.call<SaiRecord | null | undefined>('auth.account.findByWebId', { webId });
        if (!account || account.disabled === true || account.username !== ctx.params.username) {
          throw new MoleculerError('Bootstrap owner is not an active local account', 403, 'BOOTSTRAP_OWNER_UNVERIFIED');
        }

        if (durableProof.consentRevision) {
          // The v5 SQL candidate proves WebID/AP/AT account identity, but
          // the Pod storage URL is owned by Solid, not a second PG table.
          // Resolve it through the actual provider service. An unverified
          // client-supplied storage URL must never be marked ready.
          let actualStorageUrl;
          try {
            actualStorageUrl = await ctx.call('solid-storage.getUrl', { webId }, { timeout: 3000 });
          } catch {
            throw new MoleculerError(
              'Current Pod storage authority is unavailable',
              503,
              'BOOTSTRAP_STORAGE_UNVERIFIED',
              { retryable: true }
            );
          }
          if (
            typeof actualStorageUrl !== 'string' ||
            this.assertAbsoluteHttpUrl(actualStorageUrl, 'podStorageUrl') !==
              this.assertAbsoluteHttpUrl(ctx.params.podStorageUrl, 'podStorageUrl')
          ) {
            throw new MoleculerError(
              'Bootstrap storage URL differs from Pod owner',
              409,
              'BOOTSTRAP_STORAGE_MISMATCH',
              { retryable: false }
            );
          }
        }

        // Provider approval is NOT consent from the Pod owner. Only the
        // existing authenticated SAI authorization-agent flow may create
        // grants. Entryway confirms the owner's already persisted decision.
        const appRegistration = await ctx.call<SaiRecord | null | undefined>('app-registrations.getForApp', {
          appUri: appConfig.appUri,
          podOwner: webId
        });
        if (
          !appRegistration ||
          appRegistration['interop:registeredBy'] !== webId ||
          appRegistration['interop:registeredAgent'] !== appConfig.appUri
        ) {
          throw new MoleculerError(
            'Pod owner application authorization is required',
            428,
            'BOOTSTRAP_OWNER_CONSENT_REQUIRED',
            { retryable: false }
          );
        }

        const appRegistrationUri = this.assertAbsoluteHttpUrl(
          appRegistration.id || appRegistration['@id'],
          'appRegistrationUri'
        );

        // Read persisted SAI resources rather than deriving access from a
        // caller body, app allowlist, or unverified bootstrap claim.
        const [accessGrants, accessAuthorizations, dataAuthorizations] = await Promise.all([
          ctx.call('access-grants.getForApp', { appUri: appConfig.appUri, podOwner: webId }),
          ctx.call('access-authorizations.getForApp', { appUri: appConfig.appUri, podOwner: webId }),
          ctx.call('data-authorizations.getForApp', { appUri: appConfig.appUri, podOwner: webId })
        ]);

        const grantUris = (asArray(accessGrants) as (SaiRecord | null | undefined)[]).map(grant => {
          if (!grant || grant['interop:grantedBy'] !== webId || grant['interop:grantee'] !== appConfig.appUri) {
            throw new MoleculerError(
              'SAI access grant ownership is inconsistent',
              409,
              'BOOTSTRAP_CONSENT_SCOPE_MISMATCH'
            );
          }
          return this.assertAbsoluteHttpUrl(grant.id || grant['@id'], 'accessGrantUri');
        });
        if (durableProof.grantUri && !grantUris.includes(durableProof.grantUri as string)) {
          throw new MoleculerError(
            'The canonical PostgreSQL grant differs from Pod SAI',
            409,
            'BOOTSTRAP_CANONICAL_SAI_MISMATCH',
            { retryable: false }
          );
        }

        // Linked access-grant IDs must match the live grant set exactly.
        // A revoked grant must never be acknowledged by stale registration.
        const linkedGrants = asArray(appRegistration['interop:hasAccessGrant']).map(uri =>
          this.assertAbsoluteHttpUrl(uri, 'linkedAccessGrantUri')
        );
        if (
          !this.sameUniqueUris(grantUris, linkedGrants) ||
          (appConfig.acceptedAccessNeeds.length + appConfig.acceptedSpecialRights.length > 0 && grantUris.length === 0)
        ) {
          throw new MoleculerError(
            'Pod owner application authorization must be refreshed',
            428,
            'BOOTSTRAP_OWNER_CONSENT_REQUIRED',
            { retryable: false }
          );
        }

        // Persisted owner-approved rights must remain within provider policy,
        // but policy cannot silently authorize rights the owner did not grant.
        for (const authorization of asArray(accessAuthorizations) as (SaiRecord | null | undefined)[]) {
          if (
            !authorization ||
            authorization['interop:grantedBy'] !== webId ||
            authorization['interop:grantee'] !== appConfig.appUri ||
            asArray(authorization['apods:hasSpecialRights']).some(
              right => typeof right !== 'string' || !appConfig.acceptedSpecialRights.includes(right)
            )
          ) {
            throw new MoleculerError(
              'SAI authorization exceeds approved application policy',
              409,
              'BOOTSTRAP_CONSENT_SCOPE_MISMATCH'
            );
          }
        }
        for (const authorization of asArray(dataAuthorizations) as (SaiRecord | null | undefined)[]) {
          if (
            !authorization ||
            authorization['interop:dataOwner'] !== webId ||
            authorization['interop:grantee'] !== appConfig.appUri ||
            !appConfig.acceptedAccessNeeds.includes(normalizeString(authorization['interop:satisfiesAccessNeed']))
          ) {
            throw new MoleculerError(
              'SAI data authorization exceeds approved application policy',
              409,
              'BOOTSTRAP_CONSENT_SCOPE_MISMATCH'
            );
          }
        }

        // The first PostgreSQL snapshot is not a durable lease on SAI
        // permission. Recheck the exact same account and consent revision
        // after the Pod RDF read; the final response creates no new rights.
        if (durableProof.consentRevision) {
          const finalProof = await ctx.call<BootstrapProof | null | undefined>(
            'provider-capabilities.assertCompletedAccountBootstrap',
            readinessScope
          );
          if (
            !finalProof ||
            finalProof.verified !== true ||
            finalProof.accountId !== durableProof.accountId ||
            finalProof.accountGeneration !== durableProof.accountGeneration ||
            finalProof.consentRevision !== durableProof.consentRevision ||
            finalProof.grantUri !== durableProof.grantUri ||
            !grantUris.includes(finalProof.grantUri as string)
          ) {
            throw new MoleculerError(
              'Canonical account consent changed during bootstrap',
              409,
              'BOOTSTRAP_CANONICAL_SAI_MISMATCH',
              { retryable: false }
            );
          }
        }

        return {
          appRegistrationUri,
          accessGrantUris: grantUris,
          // Consent metadata is not an OIDC authentication result. Never
          // return a configured, reusable redirect/handoff identifier as if
          // the owner's browser had completed Solid-OIDC.
          bootstrappedAt: new Date().toISOString()
        };
      }
    }
  },

  methods: {
    sameUniqueUris(left: unknown[], right: unknown[]) {
      const a = new Set(left);
      const b = new Set(right);
      return a.size === left.length && b.size === right.length && a.size === b.size && [...a].every(uri => b.has(uri));
    },

    assertInternalBearer(this: BootstrapServiceThis, ctx: BootstrapContext) {
      const expected = String(this.settings.internalBearerToken || '').trim();
      if (!expected) {
        throw new MoleculerError('Internal bootstrap token is not configured', 503, 'BOOTSTRAP_AUTH_NOT_CONFIGURED');
      }

      const header = normalizeString(ctx.meta?.$headers?.authorization || ctx.meta?.$headers?.Authorization);
      const actual = header.startsWith('Bearer ') ? header.slice('Bearer '.length) : '';
      if (!timingSafeEquals(actual, expected)) {
        throw new MoleculerError('Unauthorized', 401, 'UNAUTHORIZED');
      }
    },

    findApprovedApp(this: BootstrapServiceThis, appClientId: unknown) {
      const normalized = normalizeString(appClientId);
      return this.settings.approvedApps.find(app => app.appClientId === normalized || app.appUri === normalized);
    },

    assertAbsoluteHttpUrl(value: unknown, field: string) {
      const normalized = normalizeString(value);
      let parsed: URL;
      try {
        parsed = new URL(normalized);
      } catch (_error) {
        throw new MoleculerError(`${field} must be an absolute HTTP URL`, 400, 'INVALID_REQUEST');
      }

      if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) {
        throw new MoleculerError(`${field} must be an absolute HTTP URL without credentials`, 400, 'INVALID_REQUEST');
      }

      return parsed.toString();
    }
  }
};

// Moleculer's service loader reads the default export.
export default EntrywayAppBootstrapApiService;
