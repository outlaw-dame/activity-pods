import { createRequire } from 'node:module';
import crypto from 'crypto';
import moleculer from 'moleculer';
import paperReleaseMode from '../utils/paper-release-mode.mts';
import { MAX_SIGNUP_CHALLENGE_BYTES } from './utils/signup-challenge.mts';

const { isHostedStaging } = paperReleaseMode;
const { MoleculerError } = moleculer.Errors;

// pg and the disposable PostgreSQL bootstrap candidate are CommonJS, and are loaded only in that disposable mode.
const require = createRequire(import.meta.url);

const ACCOUNT_PROVISIONING_CAPABILITY = 'provider.account.provisioning';

/** An approved application, normalized from the provider's configuration. */
interface ApprovedApp {
  clientId: string;
  bearerTokens: string[];
  verificationTokens: string[];
  allowedOrigins: string[];
  allowedRedirectUris: string[];
  allowAtproto: boolean;
  allowUnsigned: boolean;
  maxAccountsPerDay: number | null;
}
/** An approved application, as the configuration lists it (every field is checked before it is used). */
type ApprovedAppEntry = Record<string, unknown>;
/** Requested protocols, as a caller gives them. */
interface ProtocolsInput {
  solid?: unknown;
  activitypub?: unknown;
  atproto?: unknown;
}
/** The protocols a provisioning request asks for. */
interface RequestedProtocols {
  solid: boolean;
  activitypub: boolean;
  atproto: boolean;
}
/** User verification, as a caller gives it. */
interface VerificationInput {
  method?: unknown;
  challengeToken?: unknown;
  token?: unknown;
  verified?: unknown;
}
/** An account provisioning request, as the actions receive it. */
interface ProvisioningInput {
  appClientId?: unknown;
  authorization?: unknown;
  origin?: unknown;
  redirectUri?: unknown;
  idempotencyKey?: unknown;
  requestFingerprint?: unknown;
  username?: unknown;
  email?: unknown;
  requestedProtocols?: ProtocolsInput;
  verification?: VerificationInput;
}
/** A refused provisioning decision. */
interface Denial {
  allowed: false;
  capabilityId: string;
  providerProfile: string;
  reasonCode: string;
  message: string;
  retryable: boolean;
  statusCode: number;
}
/** An allowed provisioning decision, with what the granting step adds. */
interface Grant {
  allowed: true;
  capabilityId: string;
  providerProfile: string;
  appClientId: string;
  approvedApp: boolean;
  verifiedUser: true;
  verificationMethod: string;
  requestedProtocols: RequestedProtocols;
  idempotencyKey: string | null;
  requestFingerprint: string | null;
  issuedAt: string;
  retryable: false;
  username?: string;
  dailyLimit?: number;
  idempotency?: {
    key: string;
    state: string;
    replay: boolean;
    response?: unknown;
    statusCode?: number;
  };
}
/** A provisioning grant, as a caller hands it back (every field is checked before it is trusted). */
interface GrantInput {
  allowed?: unknown;
  approvedApp?: unknown;
  verifiedUser?: unknown;
  capabilityId?: unknown;
  appClientId?: unknown;
  idempotencyKey?: unknown;
  idempotency?: { key?: unknown } | null;
  issuedAt?: unknown;
  requestedProtocols?: { atproto?: unknown } | null;
}
/** A completed account, as unified-account.create answers it and the idempotency record keeps it. */
interface CompletedAccount {
  canonicalAccountId?: unknown;
  webId?: unknown;
  solid?: { webId?: unknown; podBaseUrl?: unknown } | null;
  activitypub?: { actorId?: unknown } | null;
  atproto?: { did?: unknown; handle?: unknown } | null;
}
/** An idempotency record of the volatile, non-production provisioning ledger. */
interface IdempotencyRecord {
  key: string;
  appClientId: string;
  username: string;
  requestFingerprint: string;
  status: string;
  createdAt: number;
  updatedAt: number;
  expiresAt: number;
  usageDay: string;
  response?: unknown;
  statusCode?: number;
  completedAt?: number;
  failedAt?: number;
  failure?: { reasonCode: string; message: string | null };
}
/** The parameters of assertCompletedAccountBootstrap. */
interface BootstrapInput {
  appClientId: string;
  idempotencyKey: string;
  username: string;
  canonicalAccountId: string;
  webId: string;
  actorId: string;
  podStorageUrl: string;
  atprotoDid?: string;
  atprotoHandle?: string;
}
/** The disposable PostgreSQL bootstrap reader of candidates/postgres-bootstrap-readiness.js. */
interface PgBootstrapReadiness {
  assertReaderRole: () => Promise<unknown>;
  assertCurrent: (input: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of a pg Pool the service uses. */
interface PgPool {
  end: () => Promise<void>;
}
/** A Moleculer Context, with the parameters of the action. */
interface ActionContext<P> {
  params: P;
}
type ProviderCapabilitiesMethods = (typeof ProviderCapabilitiesService)['methods'];
/** The parts of the service the lifecycle handlers, the actions and the methods use. */
interface ProviderCapabilitiesThis extends ProviderCapabilitiesMethods {
  settings: (typeof ProviderCapabilitiesService)['settings'];
  idempotencyRecords: Map<string, IdempotencyRecord>;
  dailyUsage: Map<string, number>;
  pgBootstrapReadiness: PgBootstrapReadiness | null;
  pgBootstrapPool: PgPool | null;
  pgBootstrapAppClientId: string | null;
}

function parseBoolean(value: unknown, fallback = false) {
  if (value === undefined || value === null || value === '') return fallback;
  const normalized = String(value).trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(normalized)) return true;
  if (['0', 'false', 'no', 'off'].includes(normalized)) return false;
  return fallback;
}

function parseInteger(value: unknown, fallback: number, min: number, max: number) {
  const parsed = Number.parseInt(String(value || ''), 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(Math.max(parsed, min), max);
}

function splitCsv(value: unknown) {
  return String(value || '')
    .split(',')
    .map(item => item.trim())
    .filter(Boolean);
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
    .flatMap(item => (typeof item === 'string' && item.includes(',') ? splitCsv(item) : [item]))
    .map(normalizeString)
    .filter(Boolean);
}

function parseApprovedApps(value: unknown) {
  const raw = String(value || '').trim();
  if (!raw) return [];

  try {
    const parsed = JSON.parse(raw) as unknown;
    const entries = (Array.isArray(parsed)
      ? parsed
      : Array.isArray((parsed as { apps?: unknown }).apps)
        ? (parsed as { apps: unknown[] }).apps
        : Object.entries(parsed as object).map(([clientId, config]) => ({ clientId, ...((config as object | null) || {}) }))) as ApprovedAppEntry[];

    return entries.map(normalizeApprovedApp).filter(app => app.clientId);
  } catch (_error) {
    return splitCsv(raw).map(clientId => normalizeApprovedApp({ clientId }));
  }
}

function normalizeApprovedApp(entry: string | ApprovedAppEntry): ApprovedApp {
  if (typeof entry === 'string') {
    return {
      clientId: entry.trim(),
      bearerTokens: [],
      verificationTokens: [],
      allowedOrigins: [],
      allowedRedirectUris: [],
      allowAtproto: true,
      allowUnsigned: false,
      maxAccountsPerDay: null
    };
  }

  const bearerTokens = normalizeStringArray([
    entry.bearerToken,
    entry.token,
    entry.signupToken,
    ...asArray(entry.bearerTokens),
    ...asArray(entry.tokens),
    ...asArray(entry.signupTokens)
  ]);

  return {
    clientId: normalizeString(entry.clientId || entry.appClientId || entry.id || entry.appUri),
    bearerTokens,
    verificationTokens: normalizeStringArray([entry.verificationToken, ...asArray(entry.verificationTokens)]),
    allowedOrigins: normalizeStringArray([entry.origin, ...asArray(entry.allowedOrigins), ...asArray(entry.origins)]),
    allowedRedirectUris: normalizeStringArray([
      entry.redirectUri,
      ...asArray(entry.allowedRedirectUris),
      ...asArray(entry.redirectUris)
    ]),
    allowAtproto: entry.allowAtproto !== false,
    allowUnsigned: entry.allowUnsigned === true,
    maxAccountsPerDay: entry.maxAccountsPerDay != null && Number.isFinite(Number(entry.maxAccountsPerDay)) ? Number(entry.maxAccountsPerDay) : null
  };
}

function timingSafeEquals(a: unknown, b: unknown) {
  if (!a || !b) return false;
  const left = Buffer.from(String(a), 'utf8');
  const right = Buffer.from(String(b), 'utf8');
  if (left.length !== right.length) return false;
  return crypto.timingSafeEqual(left, right);
}

export const ProviderCapabilitiesService = {
  name: 'provider-capabilities',

  settings: {
    schemaVersion: '1.0.0',
    providerId: process.env.PROVIDER_ID || process.env.SEMAPPS_HOME_URL || 'activitypods-provider',
    providerDisplayName:
      process.env.PROVIDER_DISPLAY_NAME || process.env.SEMAPPS_INSTANCE_NAME || 'ActivityPods Provider',
    providerRegion: process.env.PROVIDER_REGION || 'local',
    providerProfile: process.env.PROVIDER_CAPABILITIES_PROFILE || null,
    atprotoEnabled: parseBoolean(process.env.PROVIDER_ATPROTO_ENABLED, true),
    accountProvisioningEnabled: parseBoolean(process.env.PROVIDER_ACCOUNT_PROVISIONING_ENABLED, true),
    requiresApprovedApps: parseBoolean(process.env.PROVIDER_ACCOUNT_PROVISIONING_APPROVED_APPS_REQUIRED, true),
    requiresUserVerification: parseBoolean(process.env.PROVIDER_ACCOUNT_PROVISIONING_REQUIRES_USER_VERIFICATION, true),
    requireBearerToken: parseBoolean(process.env.PROVIDER_ACCOUNT_PROVISIONING_REQUIRES_BEARER, true),
    allowTrustedVerification: parseBoolean(process.env.PROVIDER_ACCOUNT_PROVISIONING_ALLOW_TRUSTED_VERIFICATION, false),
    maxAccountsPerAppPerDay: parseInteger(
      process.env.PROVIDER_ACCOUNT_PROVISIONING_MAX_ACCOUNTS_PER_APP_PER_DAY,
      250,
      1,
      100000
    ),
    grantTtlMs: parseInteger(
      process.env.PROVIDER_ACCOUNT_PROVISIONING_GRANT_TTL_MS,
      5 * 60 * 1000,
      1000,
      60 * 60 * 1000
    ),
    requireIdempotencyKey: parseBoolean(process.env.PROVIDER_ACCOUNT_PROVISIONING_REQUIRE_IDEMPOTENCY_KEY, true),
    idempotencyTtlMs: parseInteger(
      process.env.PROVIDER_ACCOUNT_PROVISIONING_IDEMPOTENCY_TTL_MS,
      24 * 60 * 60 * 1000,
      60 * 1000,
      7 * 24 * 60 * 60 * 1000
    ),
    idempotencyMaxEntries: parseInteger(
      process.env.PROVIDER_ACCOUNT_PROVISIONING_IDEMPOTENCY_MAX_ENTRIES,
      10000,
      100,
      1000000
    ),
    approvedApps: parseApprovedApps(
      process.env.PROVIDER_ACCOUNT_PROVISIONING_APPROVED_APPS_JSON ||
        process.env.PROVIDER_ACCOUNT_PROVISIONING_APPROVED_APPS ||
        ''
    ),
    verificationTokens: normalizeStringArray(process.env.PROVIDER_ACCOUNT_PROVISIONING_VERIFICATION_TOKENS),
    verificationSecret: process.env.PROVIDER_ACCOUNT_PROVISIONING_VERIFICATION_SECRET || ''
  },

  created(this: ProviderCapabilitiesThis) {
    this.idempotencyRecords = new Map();
    this.dailyUsage = new Map();
    this.pgBootstrapReadiness = null;
    this.pgBootstrapPool = null;
    this.pgBootstrapAppClientId = null;

    // Disposable provider integration only. A production environment flag
    // can never activate PG-based signup or mint a grant: the actual signup
    // release fuse remains closed in all HTTP and identity-minting actions.
    if (process.env.NODE_ENV !== 'test' ||
        process.env.APODS_ENTRYWAY_PG_PROOF_DISPOSABLE !== 'confirmed') return;

    const dsn = process.env.APODS_ENTRYWAY_PG_PROOF_DSN || '';
    const secret = process.env.APODS_ENTRYWAY_PG_HMAC_KEY_BASE64 || '';
    const hmacKey = /^[A-Za-z0-9+/]{43}=$/u.test(secret)
      ? Buffer.from(secret, 'base64') : Buffer.alloc(0);
    const appClientId = process.env.APODS_ENTRYWAY_PG_APP_CLIENT_ID || '';
    const appUri = process.env.APODS_ENTRYWAY_PG_APP_URI || '';
    const providerId = process.env.APODS_ENTRYWAY_PG_PROVIDER_ID || '';
    const version = Number(process.env.APODS_ENTRYWAY_PG_HMAC_KEY_VERSION || '1');
    if (!/^postgres(?:ql)?:\/\/[^@\s]+@127\.0\.0\.1:5547\/paper_account_completion_test$/u.test(dsn) ||
        hmacKey.length !== 32 || !Number.isInteger(version) || version < 1 || version > 255) {
      throw new MoleculerError('Disposable PostgreSQL bootstrap config is invalid',
        503, 'BOOTSTRAP_PG_CONFIGURATION_INVALID', { retryable: false });
    }

    // Sensitive pool credentials and the HMAC key remain in process-local
    // provider ownership, never Moleculer settings/meta or HTTP responses.
    const { Pool } = require('pg') as { Pool: new (config: Record<string, unknown>) => PgPool };
    const { createPgBootstrapReadiness } = require('../candidates/postgres-bootstrap-readiness') as {
      createPgBootstrapReadiness: (options: Record<string, unknown>) => PgBootstrapReadiness;
    };
    const pool = new Pool({
      connectionString: dsn,
      max: 2,
      connectionTimeoutMillis: 2500,
      statement_timeout: 3000,
      query_timeout: 3500,
      idleTimeoutMillis: 5000,
      allowExitOnIdle: true
    });
    try {
      this.pgBootstrapReadiness = createPgBootstrapReadiness({
        pool, providerId, appClientId, appUri,
        hmacKey, hmacKeyVersion: version, fixtureOnly: true,
        requireRestrictedReader: true
      });
      // This scope must accompany the injected PG reader. A caller whose
      // approved app differs must never borrow another app's signup proof,
      // even when both clients map to the same native SAI resource URI.
      this.pgBootstrapAppClientId = appClientId;
      this.pgBootstrapPool = pool;
    } catch (error) {
      // Pool is lazy and has not opened a socket, but always close its
      // resources if provider-scoped configuration cannot be validated.
      void pool.end();
      throw error;
    }
  },

  async started(this: ProviderCapabilitiesThis) {
    if (!this.pgBootstrapReadiness) return;
    try {
      // The provider must not start serving bootstrap requests with a DB
      // login that can read journal HMACs or mutate canonical permissions.
      // Every subsequent proof also rechecks privileges at call time.
      await this.pgBootstrapReadiness.assertReaderRole();
    } catch {
      const pool = this.pgBootstrapPool;
      this.pgBootstrapReadiness = null;
      this.pgBootstrapPool = null;
      this.pgBootstrapAppClientId = null;
      if (pool) await pool.end().catch(() => undefined);
      throw new MoleculerError(
        'Restricted PostgreSQL bootstrap reader is unavailable',
        503, 'BOOTSTRAP_PG_READER_NOT_AUTHORIZED', { retryable: false }
      );
    }
  },

  async stopped(this: ProviderCapabilitiesThis) {
    if (this.pgBootstrapPool) {
      const pool = this.pgBootstrapPool;
      this.pgBootstrapPool = null;
      this.pgBootstrapReadiness = null;
      this.pgBootstrapAppClientId = null;
      await pool.end();
    }
  },

  actions: {
    getDocument: {
      handler(this: ProviderCapabilitiesThis) {
        return this.buildDocument();
      }
    },

    evaluateAccountProvisioning: {
      params: {
        appClientId: { type: 'string', optional: true },
        authorization: { type: 'string', optional: true },
        origin: { type: 'string', optional: true },
        redirectUri: { type: 'string', optional: true },
        idempotencyKey: { type: 'string', optional: true },
        username: { type: 'string', optional: true },
        email: { type: 'string', optional: true },
        requestedProtocols: { type: 'object', optional: true, strict: false },
        verification: { type: 'object', optional: true, strict: false }
      },
      handler(this: ProviderCapabilitiesThis, ctx: ActionContext<ProvisioningInput>) {
        return this.evaluateAccountProvisioning(ctx.params);
      }
    },

    authorizeAccountProvisioning: {
      params: {
        appClientId: { type: 'string', optional: true },
        authorization: { type: 'string', optional: true },
        origin: { type: 'string', optional: true },
        redirectUri: { type: 'string', optional: true },
        idempotencyKey: { type: 'string', optional: true },
        username: { type: 'string', optional: true },
        email: { type: 'string', optional: true },
        requestedProtocols: { type: 'object', optional: true, strict: false },
        verification: { type: 'object', optional: true, strict: false }
      },
      handler(this: ProviderCapabilitiesThis, ctx: ActionContext<ProvisioningInput>) {
        const result = this.evaluateAccountProvisioning(ctx.params);
        if (!result.allowed) {
          this.throwDenied(result);
        }
        return result;
      }
    },

    // Higher-assurance authorization used only by the nonactivated durable
    // account coordinator. Never return app bearer or verification tokens.
    authorizeDurableAccountProvisioning: {
      params: {
        appClientId: { type: 'string' },
        authorization: { type: 'string' },
        origin: { type: 'string' },
        redirectUri: { type: 'string' },
        idempotencyKey: { type: 'string' },
        requestFingerprint: { type: 'string' },
        username: { type: 'string' },
        email: { type: 'string', optional: true },
        requestedProtocols: { type: 'object', strict: false },
        verification: { type: 'object', strict: false }
      },
      handler(this: ProviderCapabilitiesThis, ctx: ActionContext<ProvisioningInput>) {
        const decision = this.authorizeDurableAccountProvisioning(ctx.params);
        if (!decision.allowed) this.throwDenied(decision);
        return decision;
      }
    },

    reserveAccountProvisioning: {
      params: {
        appClientId: { type: 'string', optional: true },
        authorization: { type: 'string', optional: true },
        origin: { type: 'string', optional: true },
        redirectUri: { type: 'string', optional: true },
        idempotencyKey: { type: 'string', optional: true },
        requestFingerprint: { type: 'string', optional: true },
        username: { type: 'string', optional: true },
        email: { type: 'string', optional: true },
        requestedProtocols: { type: 'object', optional: true, strict: false },
        verification: { type: 'object', optional: true, strict: false }
      },
      handler(this: ProviderCapabilitiesThis, ctx: ActionContext<ProvisioningInput>) {
        const result = this.reserveAccountProvisioning(ctx.params);
        if (!result.allowed) {
          this.throwDenied(result);
        }
        return result;
      }
    },

    completeAccountProvisioning: {
      params: {
        grant: { type: 'object', optional: true, strict: false },
        response: { type: 'object', optional: true, strict: false },
        statusCode: { type: 'number', optional: true }
      },
      handler(this: ProviderCapabilitiesThis, ctx: ActionContext<{ grant?: GrantInput; response?: unknown; statusCode?: number }>) {
        return this.completeAccountProvisioning(
          ctx.params.grant || {},
          ctx.params.response || {},
          ctx.params.statusCode
        );
      }
    },

    failAccountProvisioning: {
      params: {
        grant: { type: 'object', optional: true, strict: false },
        reasonCode: { type: 'string', optional: true },
        message: { type: 'string', optional: true }
      },
      handler(this: ProviderCapabilitiesThis, ctx: ActionContext<{ grant?: GrantInput; reasonCode?: string; message?: string }>) {
        return this.failAccountProvisioning(ctx.params.grant || {}, {
          reasonCode: ctx.params.reasonCode,
          message: ctx.params.message
        });
      }
    },

    assertAccountProvisioningGrant: {
      params: {
        grant: { type: 'object', optional: true, strict: false },
        requestedProtocols: { type: 'object', optional: true, strict: false }
      },
      handler(this: ProviderCapabilitiesThis, ctx: ActionContext<{ grant?: GrantInput; requestedProtocols?: ProtocolsInput }>) {
        const result = this.assertGrant(ctx.params.grant || {}, ctx.params.requestedProtocols || {});
        if (!result.allowed) {
          this.throwDenied(result);
        }
        return result;
      }
    },

    // Provider-owned authority check: never treat caller-supplied account
    // identifiers or the shared internal bearer as proof of Pod ownership.
    assertCompletedAccountBootstrap: {
      params: {
        appClientId: { type: 'string', min: 1 },
        idempotencyKey: { type: 'string', min: 1 },
        username: { type: 'string', min: 1 },
        canonicalAccountId: { type: 'string', min: 1 },
        webId: { type: 'string', min: 1 },
        actorId: { type: 'string', min: 1 },
        podStorageUrl: { type: 'string', min: 1 },
        atprotoDid: { type: 'string', optional: true },
        atprotoHandle: { type: 'string', optional: true }
      },
      async handler(this: ProviderCapabilitiesThis, ctx: ActionContext<BootstrapInput>) {
        // This is a disposable integration, not a production cutover.
        // Even an erroneously injected reader cannot bypass the existing
        // production signup / bootstrap release fuses.
        if (process.env.NODE_ENV === 'production') {
          this.assertCompletedAccountBootstrap(ctx.params);
        }
        if (this.pgBootstrapReadiness) {
          if (!this.pgBootstrapAppClientId ||
              ctx.params.appClientId !== this.pgBootstrapAppClientId) {
            throw new MoleculerError('Bootstrap application client differs from provider scope',
              403, 'BOOTSTRAP_PG_SCOPE_INVALID', { retryable: false });
          }
          // The reader is scoped to the configured provider/app/HMAC and
          // checks current account + signed PDS + SAI state. Never fall back
          // to the volatile Map after a PostgreSQL outage or proof mismatch.
          if (ctx.params.canonicalAccountId !== ctx.params.webId) {
            throw new MoleculerError('Canonical account does not match Pod owner',
              403, 'BOOTSTRAP_PG_SCOPE_INVALID', { retryable: false });
          }
          try {
            return await this.pgBootstrapReadiness.assertCurrent({
              idempotencyKey: ctx.params.idempotencyKey,
              username: ctx.params.username,
              webId: ctx.params.webId,
              actorId: ctx.params.actorId,
              atprotoDid: ctx.params.atprotoDid,
              atprotoHandle: ctx.params.atprotoHandle
            });
          } catch (error) {
            throw new MoleculerError('Durable account bootstrap proof unavailable',
              503, (error as { code?: unknown } | null)?.code === 'BOOTSTRAP_PG_NOT_READY'
                ? 'BOOTSTRAP_PG_NOT_READY' : 'BOOTSTRAP_PG_PROOF_UNAVAILABLE',
              { retryable: false });
          }
        }
        this.assertCompletedAccountBootstrap(ctx.params);
        return { verified: true };
      }
    }
  },

  methods: {
    buildDocument(this: ProviderCapabilitiesThis) {
      const profile = this.getProviderProfile();
      const accountCapability = this.buildAccountProvisioningCapability();

      return {
        schemaVersion: this.settings.schemaVersion,
        provider: {
          id: this.settings.providerId,
          displayName: this.settings.providerDisplayName,
          region: this.settings.providerRegion
        },
        profiles: {
          active: [profile],
          supported: ['ap-core', 'ap-scale', 'dual-protocol-standard']
        },
        protocols: {
          activitypub: {
            enabled: true,
            version: '1.0',
            status: 'enabled'
          },
          atproto: this.settings.atprotoEnabled
            ? {
                enabled: true,
                version: '1.0',
                status: 'enabled'
              }
            : {
                enabled: false,
                status: 'disabled',
                disabledReason: 'provider_policy'
              }
        },
        capabilities: [accountCapability],
        entitlements: {
          plan: process.env.PROVIDER_PLAN || 'standard',
          effectiveAt: new Date().toISOString(),
          overrides: []
        },
        degradation: { modes: [] },
        events: {
          catalogVersion: '1.0.0',
          topics: []
        },
        security: {
          internalApisAuth: 'bearer',
          signingKeysLocation: 'activitypods-only',
          failClosed: true
        }
      };
    },

    buildAccountProvisioningCapability(this: ProviderCapabilitiesThis) {
      // Production signup completion remains unreleased, including signed
      // hosted precompletion. A configuration flag must not advertise an
      // account-creation capability that cannot return a complete account.
      const released = process.env.NODE_ENV !== 'production';
      const enabled = released && this.settings.accountProvisioningEnabled === true;
      return {
        id: ACCOUNT_PROVISIONING_CAPABILITY,
        version: '1.0.0',
        status: enabled ? 'enabled' : 'disabled',
        dependencies: [],
        limits: {
          approvedAppsRequired: this.settings.requiresApprovedApps === true,
          requiresUserVerification: this.settings.requiresUserVerification === true,
          maxAccountsPerAppPerDay: this.settings.maxAccountsPerAppPerDay,
          supportedProtocolSet: this.settings.atprotoEnabled ? 'solid,activitypub,atproto' : 'solid,activitypub'
        },
        ...(enabled ? {} : { disabledReason: 'provider_policy' })
      };
    },

    getProviderProfile(this: ProviderCapabilitiesThis): string {
      return this.settings.providerProfile || (this.settings.atprotoEnabled ? 'dual-protocol-standard' : 'ap-scale');
    },

    evaluateAccountProvisioning(this: ProviderCapabilitiesThis, input: ProvisioningInput): Grant | Denial {
      if (!this.settings.accountProvisioningEnabled) {
        return this.deny('feature_disabled', 'Account provisioning is disabled for this provider profile', false, 403);
      }

      const requestedProtocols = this.normalizeRequestedProtocols(input.requestedProtocols || {});
      if (requestedProtocols.atproto && !this.settings.atprotoEnabled) {
        return this.deny('protocol_disabled', 'ATProto provisioning is disabled by provider policy', false, 403);
      }

      const appClientId = normalizeString(input.appClientId);
      const app = this.findApprovedApp(appClientId);

      if (this.settings.requiresApprovedApps) {
        if (!app) {
          return this.deny(
            'unauthorized_app',
            'Account provisioning is only available to approved applications',
            false,
            403
          );
        }

        if (!this.verifyAppAuthorization(app, input.authorization)) {
          return this.deny(
            'unauthorized_app',
            'Approved application authorization is required for account provisioning',
            false,
            403
          );
        }

        if (!this.matchesAllowedValue(app.allowedOrigins, input.origin)) {
          return this.deny(
            'unauthorized_app',
            'Application origin is not approved for account provisioning',
            false,
            403
          );
        }

        if (!this.matchesAllowedValue(app.allowedRedirectUris, input.redirectUri)) {
          return this.deny(
            'unauthorized_app',
            'Application redirect URI is not approved for account provisioning',
            false,
            403
          );
        }

        if (requestedProtocols.atproto && app.allowAtproto === false) {
          return this.deny(
            'protocol_disabled',
            'Approved application is not allowed to request ATProto provisioning',
            false,
            403
          );
        }
      }

      const verifiedUser = this.verifyUser(input, app);
      if (!verifiedUser) {
        return this.deny('user_verification_required', 'Account provisioning requires user verification', true, 403);
      }

      const now = new Date().toISOString();
      return {
        allowed: true,
        capabilityId: ACCOUNT_PROVISIONING_CAPABILITY,
        providerProfile: this.getProviderProfile(),
        appClientId,
        approvedApp: !this.settings.requiresApprovedApps || Boolean(app),
        verifiedUser: true,
        verificationMethod: normalizeString(input.verification?.method) || 'provider_policy',
        requestedProtocols,
        idempotencyKey: normalizeString(input.idempotencyKey) || null,
        requestFingerprint: normalizeString(input.requestFingerprint) || null,
        issuedAt: now,
        retryable: false
      };
    },

    authorizeDurableAccountProvisioning(this: ProviderCapabilitiesThis, input: ProvisioningInput): Grant | Denial {
      // Source-controlled nonrelease boundary: a production configuration
      // change must not activate new WebID / DID identities.
      // A signed, unexpired, exact-deployment staging authorization admits
      // only this higher-assurance grant check, not account completion.
      // Normal production and unsigned/mis-scoped staging remain CLOSED.
      if (!isHostedStaging() && (process.env.NODE_ENV !== 'test' ||
          process.env.APODS_ACCOUNT_COORDINATOR_DISPOSABLE !== 'confirmed' ||
          process.env.APODS_ACCOUNT_RESERVATION_DISPOSABLE !== 'confirmed' ||
          process.env.ATPROTO_REPO_PROOF_DISPOSABLE !== 'confirmed')) {
        return this.deny('durable_account_coordinator_not_released',
          'Durable account coordinator is not released', false, 503);
      }
      // Do not re-use the permissive legacy origin/redirect matching or
      // trusted-user-boolean bypass for a durable account reservation.
      if (!this.settings.requiresApprovedApps || !this.settings.requireBearerToken ||
          !this.settings.requiresUserVerification || this.settings.allowTrustedVerification) {
        return this.deny('durable_account_policy_unsafe',
          'Account coordinator requires mandatory approved app and user verification', false, 503);
      }
      const appClientId = normalizeString(input.appClientId);
      const app = this.findApprovedApp(appClientId);
      if (!app || app.allowUnsigned ||
          !Array.isArray(app.bearerTokens) || !app.bearerTokens.length ||
          !Array.isArray(app.allowedOrigins) || !app.allowedOrigins.length ||
          !Array.isArray(app.allowedRedirectUris) || !app.allowedRedirectUris.length ||
          !app.allowedOrigins.includes(normalizeString(input.origin)) ||
          !app.allowedRedirectUris.includes(normalizeString(input.redirectUri))) {
        return this.deny('unauthorized_app',
          'Approved application origin, redirect and bearer authorization required', false, 403);
      }
      const challenge = normalizeString(
        input.verification?.challengeToken || input.verification?.token);
      if (!challenge || input.verification?.verified === true ||
          !this.verifyDurableSignupChallenge(input)) {
        return this.deny('user_verification_required',
          'A signed, account-bound verification challenge is required', false, 403);
      }
      const key = normalizeString(input.idempotencyKey);
      const username = normalizeString(input.username);
      const fp = normalizeString(input.requestFingerprint);
      if (!/^[A-Za-z0-9._:-]{8,128}$/.test(key) ||
          !/^[a-z][a-z0-9_-]{1,31}$/.test(username) ||
          !/^[a-f0-9]{64}$/.test(fp)) {
        return this.deny('invalid_reservation_scope',
          'Canonical account reservation scope is invalid', false, 400);
      }
      const protocols = this.normalizeRequestedProtocols(input.requestedProtocols);
      if (!protocols.solid || !protocols.activitypub || !protocols.atproto) {
        return this.deny('protocol_disabled',
          'New unified accounts must provision Solid, ActivityPub and ATProto together', false, 403);
      }
      const result = this.evaluateAccountProvisioning(input);
      if (!result.allowed) return result;
      return {
        ...result,
        idempotencyKey: key,
        requestFingerprint: fp,
        username,
        // The app identifier is hashed by the restricted coordinator client
        // before it reaches the PostgreSQL per-app quota ledger.
        dailyLimit: this.resolveDailyLimit(app)
      };
    },

    reserveAccountProvisioning(this: ProviderCapabilitiesThis, input: ProvisioningInput): Grant | Denial {
      // The in-memory Map is intentionally a non-production fixture. A
      // successful reserve must survive another Pod cell and process death
      // before account/DID/PDS side effects become possible.
      if (process.env.NODE_ENV === 'production') {
        return this.deny(
          'durable_account_provisioning_not_ready',
          'Account provisioning requires the reviewed PostgreSQL lifecycle authority',
          true,
          503
        );
      }
      this.pruneIdempotencyRecords();

      const authorization = this.evaluateAccountProvisioning(input);
      if (!authorization.allowed) {
        return authorization;
      }

      const idempotencyKey = normalizeString(input.idempotencyKey);
      if (this.settings.requireIdempotencyKey && !idempotencyKey) {
        return this.deny('idempotency_key_required', 'Idempotency-Key is required for account provisioning', true, 400);
      }

      if (!idempotencyKey) {
        return authorization;
      }

      const appClientId = authorization.appClientId || 'provider';
      const idempotencyRecordKey = this.buildIdempotencyRecordKey(appClientId, idempotencyKey);
      const requestFingerprint =
        normalizeString(input.requestFingerprint) || this.fingerprintProvisioningRequest(input);
      const existing = this.idempotencyRecords.get(idempotencyRecordKey);

      if (existing && existing.expiresAt > Date.now()) {
        if (existing.requestFingerprint !== requestFingerprint) {
          return this.deny(
            'idempotency_key_conflict',
            'Idempotency-Key has already been used with a different account provisioning request',
            false,
            409
          );
        }

        if (existing.status === 'completed') {
          return {
            ...authorization,
            idempotency: {
              key: idempotencyKey,
              state: 'completed',
              replay: true,
              response: existing.response,
              statusCode: existing.statusCode || 201
            }
          };
        }

        if (existing.status === 'in_progress') {
          return this.deny(
            'idempotency_request_in_progress',
            'Account provisioning is already in progress for this Idempotency-Key',
            true,
            409
          );
        }
      }

      const app = this.findApprovedApp(appClientId);
      const dailyLimit = this.resolveDailyLimit(app);
      const usage = this.reserveDailyUsage(appClientId, dailyLimit);
      if (!usage.allowed) {
        return this.deny(
          'limit_exceeded',
          `Approved application exceeded account provisioning limit of ${dailyLimit} accounts per day`,
          true,
          429
        );
      }

      const now = Date.now();
      const expiresAt = now + this.settings.idempotencyTtlMs;
      this.idempotencyRecords.set(idempotencyRecordKey, {
        key: idempotencyKey,
        appClientId,
        username: normalizeString(input.username),
        requestFingerprint,
        status: 'in_progress',
        createdAt: now,
        updatedAt: now,
        expiresAt,
        usageDay: usage.day
      });
      this.enforceIdempotencyMaxEntries();

      return {
        ...authorization,
        idempotencyKey,
        requestFingerprint,
        idempotency: {
          key: idempotencyKey,
          state: 'reserved',
          replay: false
        }
      };
    },

    completeAccountProvisioning(this: ProviderCapabilitiesThis, grant: GrantInput, response: unknown, statusCode: unknown) {
      const idempotencyKey = normalizeString(grant.idempotencyKey || grant.idempotency?.key);
      const appClientId = normalizeString(grant.appClientId) || 'provider';
      if (!idempotencyKey) return { ok: true, stored: false };

      const recordKey = this.buildIdempotencyRecordKey(appClientId, idempotencyKey);
      const existing = this.idempotencyRecords.get(recordKey);
      if (!existing) return { ok: true, stored: false };

      const now = Date.now();
      this.idempotencyRecords.set(recordKey, {
        ...existing,
        status: 'completed',
        response,
        statusCode: Number.isFinite(Number(statusCode)) ? Number(statusCode) : 201,
        updatedAt: now,
        completedAt: now,
        expiresAt: now + this.settings.idempotencyTtlMs
      });

      return { ok: true, stored: true };
    },

    assertCompletedAccountBootstrap(this: ProviderCapabilitiesThis, input: BootstrapInput): void {
      // This volatile map is non-production only. Never release production
      // grants until the canonical PostgreSQL ledger provides durable proof.
      if (process.env.NODE_ENV === 'production') {
        throw new MoleculerError('Durable account bootstrap authority is not released',
          503, 'BOOTSTRAP_DURABLE_AUTHORITY_REQUIRED', { retryable: false });
      }
      const key = normalizeString(input.idempotencyKey);
      const appClientId = normalizeString(input.appClientId);
      if (!/^entryway:acct_[0-9a-f-]{36}:[a-f0-9]{24}$/i.test(key)) {
        throw new MoleculerError('Valid Entryway provisioning reference required',
          403, 'BOOTSTRAP_PROVISIONING_UNVERIFIED');
      }
      const record = this.idempotencyRecords.get(
        this.buildIdempotencyRecordKey(appClientId, key));
      const account = record?.response as CompletedAccount | null | undefined;
      if (!record || record.status !== 'completed' || record.expiresAt <= Date.now() ||
          record.appClientId !== appClientId ||
          !record.requestFingerprint ||
          record.username !== normalizeString(input.username) ||
          !account || typeof account !== 'object' ||
          account.canonicalAccountId !== input.canonicalAccountId ||
          account.webId !== input.webId ||
          account.solid?.webId !== input.webId ||
          account.activitypub?.actorId !== input.actorId ||
          account.solid?.podBaseUrl !== input.podStorageUrl ||
          input.canonicalAccountId !== input.webId ||
          (input.atprotoDid && account.atproto?.did !== input.atprotoDid) ||
          (input.atprotoHandle && account.atproto?.handle !== input.atprotoHandle)) {
        throw new MoleculerError('Account bootstrap does not match a completed signup',
          403, 'BOOTSTRAP_PROVISIONING_UNVERIFIED');
      }
    },

    failAccountProvisioning(this: ProviderCapabilitiesThis, grant: GrantInput, failure: { reasonCode?: string; message?: string }) {
      const idempotencyKey = normalizeString(grant.idempotencyKey || grant.idempotency?.key);
      const appClientId = normalizeString(grant.appClientId) || 'provider';
      if (!idempotencyKey) return { ok: true, stored: false };

      const recordKey = this.buildIdempotencyRecordKey(appClientId, idempotencyKey);
      const existing = this.idempotencyRecords.get(recordKey);
      if (!existing || existing.status === 'completed') return { ok: true, stored: false };

      const now = Date.now();
      this.idempotencyRecords.set(recordKey, {
        ...existing,
        status: 'failed',
        failure: {
          reasonCode: normalizeString(failure.reasonCode) || 'provisioning_failed',
          message: normalizeString(failure.message) || null
        },
        updatedAt: now,
        failedAt: now,
        expiresAt: now + this.settings.idempotencyTtlMs
      });

      return { ok: true, stored: true };
    },

    assertGrant(this: ProviderCapabilitiesThis, grant: GrantInput, requestedProtocols: ProtocolsInput):
      Denial | { allowed: true; capabilityId: string; providerProfile: string } {
      if (!this.settings.accountProvisioningEnabled) {
        return this.deny('feature_disabled', 'Account provisioning is disabled for this provider profile', false, 403);
      }

      const normalizedProtocols = this.normalizeRequestedProtocols(requestedProtocols || {});
      if (normalizedProtocols.atproto && !this.settings.atprotoEnabled) {
        return this.deny('protocol_disabled', 'ATProto provisioning is disabled by provider policy', false, 403);
      }

      if (
        !grant ||
        grant.capabilityId !== ACCOUNT_PROVISIONING_CAPABILITY ||
        grant.allowed !== true ||
        grant.approvedApp !== true
      ) {
        return this.deny('unauthorized_app', 'Account provisioning requires an approved application grant', false, 403);
      }

      if (grant.verifiedUser !== true) {
        return this.deny('user_verification_required', 'Account provisioning requires user verification', true, 403);
      }

      if (!this.isGrantFresh(grant)) {
        return this.deny('unauthorized_app', 'Account provisioning grant expired', true, 403);
      }

      if (normalizedProtocols.atproto && grant.requestedProtocols?.atproto !== true) {
        return this.deny('protocol_disabled', 'Provisioning grant did not authorize ATProto provisioning', false, 403);
      }

      return {
        allowed: true,
        capabilityId: ACCOUNT_PROVISIONING_CAPABILITY,
        providerProfile: this.getProviderProfile()
      };
    },

    normalizeRequestedProtocols(input: ProtocolsInput | null | undefined): RequestedProtocols {
      // A missing or malformed protocol list asks for no ATProto, so a unified
      // signup is turned down as protocol_disabled instead of throwing.
      const protocols: ProtocolsInput = input && typeof input === 'object' ? input : {};
      return {
        solid: protocols.solid !== false,
        activitypub: protocols.activitypub !== false,
        atproto: protocols.atproto === true || (protocols.atproto as { enabled?: unknown } | null | undefined)?.enabled === true
      };
    },

    findApprovedApp(this: ProviderCapabilitiesThis, appClientId: string): ApprovedApp | null {
      if (!appClientId) return null;
      const apps = Array.isArray(this.settings.approvedApps) ? this.settings.approvedApps : [];
      return apps.find(app => app.clientId === appClientId) || null;
    },

    verifyAppAuthorization(this: ProviderCapabilitiesThis, app: ApprovedApp, authorization: unknown): boolean {
      if (app.allowUnsigned === true && this.settings.requireBearerToken !== true) return true;

      const token = this.parseBearerToken(authorization);
      if (!token) return false;

      return app.bearerTokens.some(expected => timingSafeEquals(expected, token));
    },

    verifyUser(this: ProviderCapabilitiesThis, input: ProvisioningInput, app: ApprovedApp | null): boolean {
      if (!this.settings.requiresUserVerification) return true;

      const verification = input.verification || {};
      const challengeToken = normalizeString(verification.challengeToken || verification.token);

      if (this.settings.allowTrustedVerification && verification.verified === true) {
        return true;
      }

      if (challengeToken) {
        // The legacy reusable verifier is not sufficient for either the
        // restricted coordinator fixture or signed hosted staging: only the
        // exact short-lived, account/app/idempotency-bound HMAC is accepted.
        if (((process.env.NODE_ENV === 'test' &&
               process.env.APODS_ACCOUNT_COORDINATOR_DISPOSABLE === 'confirmed') ||
              isHostedStaging()) && this.verifyDurableSignupChallenge(input)) {
          return true;
        }
        const configuredTokens = [
          ...(Array.isArray(this.settings.verificationTokens) ? this.settings.verificationTokens : []),
          ...(Array.isArray(app?.verificationTokens) ? app.verificationTokens : [])
        ];

        if (configuredTokens.some(expected => timingSafeEquals(expected, challengeToken))) {
          return true;
        }

        if (this.verifySignedVerificationToken(challengeToken, input)) {
          return true;
        }
      }

      return false;
    },

    verifyDurableSignupChallenge(input: ProvisioningInput): boolean {
      // The legacy provider accepts reusable, static verification tokens.
      // New canonical identities require a short-lived provider-signed
      // challenge bound to the *entire* approved signup + idempotency scope.
      // Only an independent trusted verifier may issue these tokens.
      const token = normalizeString(
        input?.verification?.challengeToken || input?.verification?.token);
      const secret = process.env.APODS_ACCOUNT_VERIFICATION_HMAC_KEY;
      if (!token || token.length > 1400 ||
          typeof secret !== 'string' ||
          !/^[A-Za-z0-9_-]{43}$/.test(secret)) return false;
      const key = Buffer.from(secret, 'base64url');
      if (key.length !== 32 || key.toString('base64url') !== secret) return false;
      const pieces = token.split('.') as [string, string];
      if (pieces.length !== 2 ||
          !/^[A-Za-z0-9_-]{32,1300}$/.test(pieces[0]) ||
          !/^[A-Za-z0-9_-]{43}$/.test(pieces[1])) return false;
      const signature = Buffer.from(pieces[1], 'base64url');
      if (signature.length !== 32 ||
          signature.toString('base64url') !== pieces[1]) return false;
      const expected = crypto.createHmac('sha256', key)
        .update('activitypods:durable-user-verification:v1\0', 'utf8')
        .update(pieces[0], 'utf8').digest();
      if (!crypto.timingSafeEqual(signature, expected)) return false;
      const bytes = Buffer.from(pieces[0], 'base64url');
      if (bytes.toString('base64url') !== pieces[0] ||
          bytes.length > MAX_SIGNUP_CHALLENGE_BYTES) return false;
      let payload: Record<string, unknown> | null;
      try { payload = JSON.parse(bytes.toString('utf8')) as Record<string, unknown> | null; }
      catch { return false; }
      const keys = [
        'version','purpose','appClientId','username','email','origin',
        'redirectUri','idempotencyKey','requestFingerprint',
        'issuedAtMs','expiresAtMs','nonce'
      ];
      if (!payload || typeof payload !== 'object' ||
          Array.isArray(payload) ||
          Object.keys(payload).length !== keys.length ||
          keys.some((name,index) => Object.keys(payload as object)[index] !== name) ||
          JSON.stringify(payload) !== bytes.toString('utf8')) return false;
      const now = Date.now();
      return payload.version === 1 &&
        payload.purpose === 'activitypods:new-account:v1' &&
        payload.appClientId === normalizeString(input.appClientId) &&
        payload.username === normalizeString(input.username) &&
        payload.email === normalizeString(input.email) &&
        payload.origin === normalizeString(input.origin) &&
        payload.redirectUri === normalizeString(input.redirectUri) &&
        payload.idempotencyKey === normalizeString(input.idempotencyKey) &&
        payload.requestFingerprint === normalizeString(input.requestFingerprint) &&
        Number.isSafeInteger(payload.issuedAtMs) &&
        Number.isSafeInteger(payload.expiresAtMs) &&
        now >= (payload.issuedAtMs as number) - 30000 &&
        now < (payload.expiresAtMs as number) &&
        (payload.expiresAtMs as number) - (payload.issuedAtMs as number) >= 1000 &&
        (payload.expiresAtMs as number) - (payload.issuedAtMs as number) <= 120000 &&
        typeof payload.nonce === 'string' &&
        /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(payload.nonce);
    },

    verifySignedVerificationToken(this: ProviderCapabilitiesThis, token: unknown, input: ProvisioningInput): boolean {
      if (!this.settings.verificationSecret) return false;

      const [payloadSegment, signatureSegment] = String(token).split('.');
      if (!payloadSegment || !signatureSegment) return false;

      const expected = crypto
        .createHmac('sha256', this.settings.verificationSecret)
        .update(payloadSegment)
        .digest('base64url');

      if (!timingSafeEquals(expected, signatureSegment)) return false;

      let payload: Record<string, unknown>;
      try {
        payload = JSON.parse(Buffer.from(payloadSegment, 'base64url').toString('utf8')) as Record<string, unknown>;
      } catch (_error) {
        return false;
      }

      const expiresAt = Number(payload.expiresAt || payload.exp || 0);
      if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) return false;

      if (payload.appClientId && payload.appClientId !== normalizeString(input.appClientId)) return false;
      if (payload.username && payload.username !== normalizeString(input.username)) return false;
      if (payload.email && payload.email !== normalizeString(input.email)) return false;

      const method = normalizeString(input.verification?.method);
      if (payload.method && method && payload.method !== method) return false;

      return true;
    },

    parseBearerToken(authorization: unknown): string {
      const header = normalizeString(authorization);
      if (!header) return '';
      const [scheme, token] = header.split(' ');
      if (scheme !== 'Bearer' || !token) return '';
      return token.trim();
    },

    matchesAllowedValue(allowedValues: unknown, value: unknown): boolean {
      if (!Array.isArray(allowedValues) || allowedValues.length === 0) return true;
      const normalized = normalizeString(value);
      if (!normalized) return true;
      return allowedValues.includes(normalized);
    },

    isGrantFresh(this: ProviderCapabilitiesThis, grant: GrantInput): boolean {
      if (!this.settings.grantTtlMs) return true;
      const issuedAt = Date.parse((grant.issuedAt as string) || '');
      if (!Number.isFinite(issuedAt)) return false;
      return Date.now() - issuedAt <= this.settings.grantTtlMs;
    },

    fingerprintProvisioningRequest(this: ProviderCapabilitiesThis, input: ProvisioningInput): string {
      return crypto
        .createHash('sha256')
        .update(
          JSON.stringify({
            appClientId: normalizeString(input.appClientId),
            username: normalizeString(input.username),
            email: normalizeString(input.email),
            requestedProtocols: this.normalizeRequestedProtocols(input.requestedProtocols || {})
          })
        )
        .digest('hex');
    },

    buildIdempotencyRecordKey(appClientId: string, idempotencyKey: string): string {
      const scopedKey = `${appClientId}\n${idempotencyKey}`;
      return crypto.createHash('sha256').update(scopedKey).digest('hex');
    },

    resolveDailyLimit(this: ProviderCapabilitiesThis, app: ApprovedApp | null): number {
      if (app?.maxAccountsPerDay != null && Number.isFinite(Number(app.maxAccountsPerDay))) {
        return Math.max(1, Number(app.maxAccountsPerDay));
      }
      return Math.max(1, Number(this.settings.maxAccountsPerAppPerDay) || 1);
    },

    reserveDailyUsage(this: ProviderCapabilitiesThis, appClientId: string, limit: number) {
      const day = new Date().toISOString().slice(0, 10);
      const key = `${appClientId}:${day}`;
      const current = this.dailyUsage.get(key) || 0;
      if (current >= limit) {
        return { allowed: false, day, count: current, limit };
      }

      this.dailyUsage.set(key, current + 1);
      return { allowed: true, day, count: current + 1, limit };
    },

    pruneIdempotencyRecords(this: ProviderCapabilitiesThis): void {
      const now = Date.now();
      for (const [key, record] of this.idempotencyRecords.entries()) {
        if (record.expiresAt <= now) {
          this.idempotencyRecords.delete(key);
        }
      }
    },

    enforceIdempotencyMaxEntries(this: ProviderCapabilitiesThis): void {
      const maxEntries = this.settings.idempotencyMaxEntries;
      if (this.idempotencyRecords.size <= maxEntries) return;

      const entries = [...this.idempotencyRecords.entries()].sort(
        (a, b) => (a[1].updatedAt || a[1].createdAt || 0) - (b[1].updatedAt || b[1].createdAt || 0)
      );

      for (const [key] of entries.slice(0, this.idempotencyRecords.size - maxEntries)) {
        this.idempotencyRecords.delete(key);
      }
    },

    deny(this: ProviderCapabilitiesThis, reasonCode: string, message: string, retryable: boolean, statusCode: number): Denial {
      return {
        allowed: false,
        capabilityId: ACCOUNT_PROVISIONING_CAPABILITY,
        providerProfile: this.getProviderProfile(),
        reasonCode,
        message,
        retryable,
        statusCode
      };
    },

    throwDenied(result: Denial): never {
      throw new MoleculerError(result.message, result.statusCode || 403, result.reasonCode || 'feature_disabled', {
        capabilityId: result.capabilityId,
        providerProfile: result.providerProfile,
        reasonCode: result.reasonCode,
        retryable: result.retryable === true
      });
    }
  }
};

export default ProviderCapabilitiesService;
