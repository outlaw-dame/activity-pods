import Redis from 'ioredis';
import crypto from 'crypto';
import moleculer from 'moleculer';

/** An identity binding, as identitybindings.getByCanonicalAccountId returns it. */
interface IdentityBinding {
  canonicalAccountId: string;
  webId?: string;
  activityPubActorId?: string;
  activityPubHandle?: string;
  atprotoDid: string;
  atprotoHandle: string;
  atprotoSource?: string;
  atprotoManaged?: boolean;
  atprotoPdsUrl: string;
  atSigningKeyRef?: string;
  atRotationKeyRef?: string;
  status?: string;
  repoRootCid?: string | null;
  repoRev?: string | null;
}
/** What a blob transfer left behind, as the migration record keeps it. */
interface BlobTransferSummary {
  copiedCount: number;
  missingCount: number;
  sourceCount: number;
  failedCids: string[];
}
/** What a preferences transfer left behind, as the migration record keeps it. */
interface PreferencesTransferSummary {
  migrated: boolean;
  count: number;
  warning: string | null;
}
/** What a permissioned spaces transfer left behind (atproto-space-transfer.service.mts). */
interface SpaceTransferSummary {
  blobCount?: number;
  supported: boolean;
  spaceCount: number;
  governedCount: number;
  repoCount: number;
}
/** A migration record, as it is kept in Redis. */
interface MigrationState {
  canonicalAccountId: string;
  did?: string | null;
  migrationState: string;
  migrationOldPdsUrl?: string;
  migrationNewPdsUrl?: string;
  migrationStartedAt?: string;
  migrationCompletedAt?: string | null;
  migrationLastErrorCode?: string | null;
  migrationLastErrorAt?: string | null;
  migrationFailedFromState?: string | null;
  migrationRolledBackFromState?: string | null;
  migrationHighestStep?: string;
  migrationDryRun?: boolean;
  initiatedBy?: string | null;
  confirmedAt?: string | null;
  confirmedBy?: string | null;
  blobTransfer?: BlobTransferSummary | null;
  preferencesTransfer?: PreferencesTransferSummary | null;
  spacesTransfer?: SpaceTransferSummary | null;
  secretRef?: string | null;
  createdAt?: string;
  updatedAt?: string;
}
/** The tokens a migration keeps, encrypted, while it runs. */
interface SecretBundle {
  sourceAccessToken?: string;
  serviceAuth?: string;
  targetAccessToken?: string;
  targetRefreshToken?: string;
}
/** What executeMigration takes. */
interface ExecuteMigrationArgs {
  state: MigrationState;
  binding: IdentityBinding;
  dryRun: boolean;
  migrateBlobs: boolean;
  migratePreferences: boolean;
  sourceAccessToken?: string;
  correlationId: string;
}
/** What getOrCreateState takes. */
interface CreateStateArgs {
  canonicalAccountId: string;
  binding: IdentityBinding;
  dryRun: boolean;
  oldPdsUrl?: string;
  newPdsUrl?: string;
  initiatedBy: string | null;
}
/** The parameters of the actions. */
interface MigrationParams {
  canonicalAccountId: string;
  dryRun?: boolean;
  migrateBlobs?: boolean;
  migratePreferences?: boolean;
  oldPdsUrl?: string;
  newPdsUrl?: string;
  sourceAccessToken?: string;
  initiatedBy?: string;
}
/** The parts of a Moleculer Context the actions and the methods use. */
interface MigrationContext {
  params: MigrationParams;
  meta: {
    initiatedBy?: unknown;
    correlationId?: string;
    $headers?: Record<string, string | undefined>;
    $responseHeaders?: Record<string, string>;
  };
  call: <T = unknown>(action: string, params?: object) => Promise<T>;
}
/** An error's message, code and type, as markFailed and wrapError read them. */
type ErrorFields = { message?: string; type?: unknown; code?: unknown } | null | undefined;
/** The parts of the service the lifecycle handlers, the actions and the methods use. */
interface MigrationServiceThis {
  settings: {
    redisUrl: string;
    statePrefix: string;
    secretPrefix: string;
    stateTtlSec: number;
    secretTtlSec: number;
    encKeyHex: string;
    managedPdsUrl: string;
    requiredBlobCompletionRatio: number;
    allowHttpLocalhost: boolean;
  };
  logger: {
    info: (message: string, detail?: Record<string, unknown>) => void;
    warn: (message: string) => void;
  };
  redis: Redis;
  encKey: Buffer;
  executeMigration: (ctx: MigrationContext, args: ExecuteMigrationArgs) => Promise<MigrationState>;
  assertMigrationAllowed: (binding: IdentityBinding | null | undefined) => asserts binding is IdentityBinding;
  assertManagedPdsConfigured: (newPdsUrl: string) => void;
  statusResponse: (
    state: MigrationState,
    correlationId: string,
    extra?: Record<string, unknown>
  ) => Record<string, unknown>;
  hasReachedState: (state: MigrationState, targetState: string) => boolean;
  updateState: (canonicalAccountId: string, state: MigrationState, migrationState: string) => Promise<MigrationState>;
  markFailed: (state: MigrationState, error: unknown, correlationId: string) => Promise<MigrationState>;
  wrapError: (error: unknown, correlationId: string, migrationState: string) => Error;
  getOrCreateState: (args: CreateStateArgs) => Promise<MigrationState>;
  getState: (canonicalAccountId: string) => Promise<MigrationState | null>;
  setState: (canonicalAccountId: string, state: MigrationState) => Promise<void>;
  setSecretBundle: (secretRef: string, secretPayload: SecretBundle) => Promise<void>;
  getSecretBundle: (secretRef: string | null | undefined) => Promise<SecretBundle | null>;
  deleteSecretBundle: (secretRef: string | null | undefined) => Promise<void>;
  encrypt: (payload: SecretBundle) => string;
  decrypt: (value: string) => SecretBundle;
  hashCanonicalAccountId: (canonicalAccountId: string) => string;
  requireCorrelationId: (ctx: MigrationContext) => string;
  normalizePdsUrl: (rawUrl: unknown) => string;
  audit: (event: string, payload: Record<string, unknown>) => void;
}

const { MoleculerError } = moleculer.Errors;

const MIGRATION_STATES = [
  'none',
  'pending',
  'service_auth_ready',
  'managed_account_created',
  'repo_imported',
  'blobs_migrated',
  'spaces_migrated',
  'preferences_migrated',
  'identity_updated',
  'activated',
  'completed',
  'failed',
  'rolled_back'
];

const TERMINAL_STATES = new Set(['completed', 'failed', 'rolled_back']);

function nowIso() {
  return new Date().toISOString();
}

function sanitizeErrorMessage(message: unknown) {
  return String(message || 'ATProto migration failed')
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/g, 'Bearer [redacted]')
    .replace(/[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/g, '[redacted-jwt]');
}

export const AtprotoMigrationService = {
  name: 'atproto-migration',

  dependencies: [
    'identitybindings',
    'atproto-service-auth',
    'atproto-repo-transfer',
    'atproto-blob-transfer',
    'atproto-preferences-transfer',
    'atproto-space-transfer',
    'atproto-identity-transfer'
  ],

  settings: {
    redisUrl: process.env.SEMAPPS_REDIS_CACHE_URL || 'redis://localhost:6379',
    statePrefix: 'atproto:migration:state',
    secretPrefix: 'atproto:migration:secret',
    stateTtlSec: Math.max(900, Math.min(Number(process.env.ATPROTO_MIGRATION_STATE_TTL_SECONDS) || 172800, 1209600)),
    secretTtlSec: Math.max(300, Math.min(Number(process.env.ATPROTO_MIGRATION_SECRET_TTL_SECONDS) || 1800, 86400)),
    encKeyHex: process.env.ATPROTO_MIGRATION_SECRET_ENC_KEY_HEX || process.env.OAUTH_REFRESH_TOKEN_ENC_KEY_HEX || '',
    managedPdsUrl: process.env.ATPROTO_MANAGED_PDS_URL || process.env.ATPROTO_PDS_URL || '',
    requiredBlobCompletionRatio: Math.max(0, Math.min(Number(process.env.ATPROTO_MIGRATION_REQUIRED_BLOB_COMPLETION_RATIO) || 1, 1)),
    allowHttpLocalhost:
      process.env.ATPROTO_MIGRATION_ALLOW_HTTP_LOCALHOST === 'true' || process.env.NODE_ENV !== 'production'
  },

  created(this: MigrationServiceThis) {
    this.redis = new Redis(this.settings.redisUrl);
    if (this.settings.encKeyHex && !/^[0-9a-fA-F]{64}$/.test(this.settings.encKeyHex)) {
      throw new Error('ATPROTO_MIGRATION_SECRET_ENC_KEY_HEX must be 64 hex chars');
    }
    if (this.settings.encKeyHex) {
      this.encKey = Buffer.from(this.settings.encKeyHex, 'hex');
      return;
    }

    if (process.env.NODE_ENV === 'production') {
      throw new Error('ATPROTO_MIGRATION_SECRET_ENC_KEY_HEX is required in production');
    }

    this.encKey = crypto.randomBytes(32);
    this.logger.warn('[AtprotoMigration] Using ephemeral in-memory encryption key for migration secrets');
  },

  async stopped(this: MigrationServiceThis) {
    if (this.redis) {
      await this.redis.quit().catch(() => this.redis.disconnect());
    }
  },

  actions: {
    startMigration: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        dryRun: { type: 'boolean', optional: true, default: false },
        migrateBlobs: { type: 'boolean', optional: true, default: true },
        migratePreferences: { type: 'boolean', optional: true, default: true },
        oldPdsUrl: { type: 'string', optional: true },
        newPdsUrl: { type: 'string', optional: true },
        sourceAccessToken: { type: 'string', optional: true },
        initiatedBy: { type: 'string', optional: true }
      },
      async handler(this: MigrationServiceThis, ctx: MigrationContext) {
        const canonicalAccountId = String(ctx.params.canonicalAccountId).trim();
        const correlationId = this.requireCorrelationId(ctx);
        const initiatedBy = String(ctx.params.initiatedBy || '').trim() || null;

        const binding = await ctx.call<IdentityBinding | null | undefined>('identitybindings.getByCanonicalAccountId', {
          canonicalAccountId
        });
        this.assertMigrationAllowed(binding);

        const state = await this.getOrCreateState({
          canonicalAccountId,
          binding,
          dryRun: Boolean(ctx.params.dryRun),
          oldPdsUrl: ctx.params.oldPdsUrl,
          newPdsUrl: ctx.params.newPdsUrl,
          initiatedBy
        });

        if (state.migrationState === 'completed') {
          return this.statusResponse(state, correlationId, { alreadyCompleted: true });
        }

        try {
          const nextState = await this.executeMigration(ctx, {
            state,
            binding,
            dryRun: Boolean(ctx.params.dryRun),
            migrateBlobs: Boolean(ctx.params.migrateBlobs),
            migratePreferences: Boolean(ctx.params.migratePreferences),
            sourceAccessToken: ctx.params.sourceAccessToken || undefined,
            correlationId
          });

          return this.statusResponse(nextState, correlationId);
        } catch (error) {
          const failedState = await this.markFailed(state, error, correlationId);
          throw this.wrapError(error, correlationId, failedState.migrationState);
        }
      }
    },

    resumeMigration: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        sourceAccessToken: { type: 'string', optional: true },
        migrateBlobs: { type: 'boolean', optional: true, default: true },
        migratePreferences: { type: 'boolean', optional: true, default: true }
      },
      async handler(this: MigrationServiceThis, ctx: MigrationContext) {
        const canonicalAccountId = String(ctx.params.canonicalAccountId).trim();
        const correlationId = this.requireCorrelationId(ctx);

        const state = await this.getState(canonicalAccountId);
        if (!state) {
          throw new MoleculerError('Migration state not found', 404, 'ATPROTO_MIGRATION_VERIFICATION_FAILED');
        }
        if (state.migrationState === 'completed') {
          return this.statusResponse(state, correlationId, { alreadyCompleted: true });
        }

        const binding = await ctx.call<IdentityBinding | null | undefined>('identitybindings.getByCanonicalAccountId', {
          canonicalAccountId
        });
        this.assertMigrationAllowed(binding);

        try {
          const nextState = await this.executeMigration(ctx, {
            state,
            binding,
            dryRun: Boolean(state.migrationDryRun),
            migrateBlobs: Boolean(ctx.params.migrateBlobs),
            migratePreferences: Boolean(ctx.params.migratePreferences),
            sourceAccessToken: ctx.params.sourceAccessToken || undefined,
            correlationId
          });
          return this.statusResponse(nextState, correlationId);
        } catch (error) {
          const failedState = await this.markFailed(state, error, correlationId);
          throw this.wrapError(error, correlationId, failedState.migrationState);
        }
      }
    },

    confirmMigration: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 }
      },
      async handler(this: MigrationServiceThis, ctx: MigrationContext) {
        const canonicalAccountId = String(ctx.params.canonicalAccountId).trim();
        const correlationId = this.requireCorrelationId(ctx);
        const state = await this.getState(canonicalAccountId);

        if (!state) {
          throw new MoleculerError('Migration state not found', 404, 'ATPROTO_MIGRATION_VERIFICATION_FAILED');
        }

        state.confirmedAt = nowIso();
        state.confirmedBy = String(ctx.meta?.initiatedBy || '').trim() || null;
        await this.setState(canonicalAccountId, state);

        return this.statusResponse(state, correlationId, { confirmed: true });
      }
    },

    rollbackMigration: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 }
      },
      async handler(this: MigrationServiceThis, ctx: MigrationContext) {
        const canonicalAccountId = String(ctx.params.canonicalAccountId).trim();
        const correlationId = this.requireCorrelationId(ctx);
        const state = await this.getState(canonicalAccountId);

        if (!state) {
          throw new MoleculerError('Migration state not found', 404, 'ATPROTO_MIGRATION_VERIFICATION_FAILED');
        }

        const secrets = await this.getSecretBundle(state.secretRef);

        if (secrets?.targetAccessToken && state.migrationNewPdsUrl) {
          await ctx.call('atproto-identity-transfer.deactivateAccount', {
            pdsUrl: state.migrationNewPdsUrl,
            accessToken: secrets.targetAccessToken
          }).catch(() => undefined);
        }

        // Rollback only deactivates the account here; it does not undo a PLC
        // operation. Keep the step the move had reached so callers can tell
        // whether the identity may still point at this server.
        if (state.migrationState !== 'rolled_back') {
          state.migrationRolledBackFromState =
            state.migrationState === 'failed' ? state.migrationFailedFromState || null : state.migrationState || null;
        }
        state.migrationState = 'rolled_back';
        state.migrationLastErrorCode = null;
        state.migrationLastErrorAt = null;
        state.migrationCompletedAt = nowIso();
        await this.deleteSecretBundle(state.secretRef);
        state.secretRef = null;
        state.updatedAt = nowIso();
        await this.setState(canonicalAccountId, state);

        return this.statusResponse(state, correlationId, { rolledBack: true });
      }
    },

    getMigrationStatus: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 }
      },
      async handler(this: MigrationServiceThis, ctx: MigrationContext) {
        const canonicalAccountId = String(ctx.params.canonicalAccountId).trim();
        const correlationId = this.requireCorrelationId(ctx);
        const state = await this.getState(canonicalAccountId);

        if (!state) {
          return {
            canonicalAccountId,
            migrationState: 'none',
            correlationId
          };
        }

        return this.statusResponse(state, correlationId);
      }
    }
  },

  methods: {
    async executeMigration(this: MigrationServiceThis, ctx: MigrationContext, args: ExecuteMigrationArgs) {
      const {
        state,
        binding,
        dryRun,
        migrateBlobs,
        migratePreferences,
        sourceAccessToken,
        correlationId
      } = args;

      const canonicalAccountId = state.canonicalAccountId;
      const oldPdsUrl = this.normalizePdsUrl(state.migrationOldPdsUrl || binding.atprotoPdsUrl);
      const newPdsUrl = this.normalizePdsUrl(state.migrationNewPdsUrl || this.settings.managedPdsUrl);
      this.assertManagedPdsConfigured(newPdsUrl);
      state.migrationOldPdsUrl = oldPdsUrl;
      state.migrationNewPdsUrl = newPdsUrl;

      const secretRef = state.secretRef || crypto.randomUUID();
      state.secretRef = secretRef;
      const secrets: SecretBundle = (await this.getSecretBundle(secretRef)) || {};

      if (sourceAccessToken) {
        secrets.sourceAccessToken = String(sourceAccessToken);
        await this.setSecretBundle(secretRef, secrets);
      }

      if (!secrets.sourceAccessToken) {
        throw new MoleculerError(
          'Missing source access token for external account migration',
          400,
          'ATPROTO_MIGRATION_SERVICE_AUTH_FAILED'
        );
      }

      await this.updateState(canonicalAccountId, state, 'pending');

      if (dryRun) {
        await ctx.call('atproto-service-auth.getServiceAuth', {
          oldPdsUrl,
          sessionAccessToken: secrets.sourceAccessToken,
          aud: newPdsUrl,
          did: binding.atprotoDid
        });

        await this.deleteSecretBundle(secretRef);
        state.secretRef = null;
        state.migrationState = 'completed';
        state.migrationCompletedAt = nowIso();
        state.updatedAt = nowIso();
        await this.setState(canonicalAccountId, state);

        this.audit('migration.dry_run.completed', {
          correlationId,
          canonicalAccountId,
          did: binding.atprotoDid,
          oldPdsUrl,
          newPdsUrl,
          initiatedBy: state.initiatedBy || null
        });

        return state;
      }

      if (!this.hasReachedState(state, 'service_auth_ready')) {
        const serviceAuth = await ctx.call<{ token: string }>('atproto-service-auth.getServiceAuth', {
          oldPdsUrl,
          sessionAccessToken: secrets.sourceAccessToken,
          aud: newPdsUrl,
          did: binding.atprotoDid
        });
        secrets.serviceAuth = serviceAuth.token;
        await this.setSecretBundle(secretRef, secrets);
        await this.updateState(canonicalAccountId, state, 'service_auth_ready');
      }

      if (!this.hasReachedState(state, 'managed_account_created')) {
        const managedAccount = await ctx.call<{ accessJwt: string; refreshJwt: string | null }>(
          'atproto-repo-transfer.createManagedHostingForExistingDid',
          {
            canonicalAccountId,
            did: binding.atprotoDid,
            handle: binding.atprotoHandle,
            newPdsUrl,
            serviceAuth: secrets.serviceAuth
          }
        );

        secrets.targetAccessToken = managedAccount.accessJwt;
        if (managedAccount.refreshJwt) {
          secrets.targetRefreshToken = managedAccount.refreshJwt;
        }
        await this.setSecretBundle(secretRef, secrets);
        await this.updateState(canonicalAccountId, state, 'managed_account_created');
      }

      if (!this.hasReachedState(state, 'repo_imported')) {
        const repoCar = await ctx.call<{ spoolPath: string; sha256: string; bytes: number }>(
          'atproto-repo-transfer.fetchRepoCar',
          {
            oldPdsUrl,
            did: binding.atprotoDid,
            accessToken: secrets.sourceAccessToken
          }
        );

        try {
          await ctx.call('atproto-repo-transfer.importRepoCar', {
            newPdsUrl,
            did: binding.atprotoDid,
            accessToken: secrets.targetAccessToken,
            spoolPath: repoCar.spoolPath,
            expectedSha256: repoCar.sha256,
            expectedBytes: repoCar.bytes
          });

          await ctx.call('atproto-repo-transfer.verifyImportedRepo', {
            newPdsUrl,
            did: binding.atprotoDid,
            accessToken: secrets.targetAccessToken
          });
        } finally {
          await ctx.call('atproto-repo-transfer.cleanupTempCar', {
            spoolPath: repoCar.spoolPath
          }).catch(() => undefined);
        }

        await this.updateState(canonicalAccountId, state, 'repo_imported');
      }

      if (migrateBlobs && !this.hasReachedState(state, 'blobs_migrated')) {
        const blobResult = await ctx.call<BlobTransferSummary & { completionMet: boolean }>(
          'atproto-blob-transfer.transferMissingBlobs',
          {
            oldPdsUrl,
            newPdsUrl,
            did: binding.atprotoDid,
            sourceAccessToken: secrets.sourceAccessToken,
            targetAccessToken: secrets.targetAccessToken,
            requiredCompletionRatio: this.settings.requiredBlobCompletionRatio
          }
        );

        state.blobTransfer = {
          copiedCount: blobResult.copiedCount,
          missingCount: blobResult.missingCount,
          sourceCount: blobResult.sourceCount,
          failedCids: blobResult.failedCids
        };

        if (!blobResult.completionMet) {
          throw new MoleculerError(
            'Required blob transfer completion threshold not met',
            409,
            'ATPROTO_MIGRATION_BLOB_TRANSFER_FAILED'
          );
        }

        await this.updateState(canonicalAccountId, state, 'blobs_migrated');
      }

      if (!migrateBlobs && !this.hasReachedState(state, 'blobs_migrated')) {
        state.blobTransfer = {
          copiedCount: 0,
          missingCount: 0,
          sourceCount: 0,
          failedCids: []
        };
        await this.updateState(canonicalAccountId, state, 'blobs_migrated');
      }

      // The account's permissioned spaces: those it governs (settings, members, writer set) and its repos in every
      // space. Required, unlike preferences: their data lives nowhere else once the identity points here.
      if (!this.hasReachedState(state, 'spaces_migrated')) {
        state.spacesTransfer = await ctx.call<SpaceTransferSummary>('atproto-space-transfer.transferSpaces', {
          oldPdsUrl,
          newPdsUrl,
          did: binding.atprotoDid,
          sourceAccessToken: secrets.sourceAccessToken,
          targetAccessToken: secrets.targetAccessToken
        });
        await this.updateState(canonicalAccountId, state, 'spaces_migrated');
      }

      if (migratePreferences && !this.hasReachedState(state, 'preferences_migrated')) {
        try {
          const exported = await ctx.call<{ preferences: unknown }>('atproto-preferences-transfer.exportPreferences', {
            oldPdsUrl,
            accessToken: secrets.sourceAccessToken
          });
          await ctx.call('atproto-preferences-transfer.importPreferences', {
            newPdsUrl,
            accessToken: secrets.targetAccessToken,
            preferences: exported.preferences
          });
          state.preferencesTransfer = {
            migrated: true,
            count: Array.isArray(exported.preferences) ? exported.preferences.length : 0,
            warning: null
          };
        } catch (error) {
          state.preferencesTransfer = {
            migrated: false,
            count: 0,
            warning: sanitizeErrorMessage((error as ErrorFields)?.message || 'preferences migration warning')
          };
        }
        await this.updateState(canonicalAccountId, state, 'preferences_migrated');
      }

      if (!migratePreferences && !this.hasReachedState(state, 'preferences_migrated')) {
        state.preferencesTransfer = {
          migrated: false,
          count: 0,
          warning: 'preferences migration skipped by caller'
        };
        await this.updateState(canonicalAccountId, state, 'preferences_migrated');
      }

      if (!state.confirmedAt) {
        state.migrationLastErrorCode = 'ATPROTO_MIGRATION_REQUIRES_CONFIRMATION';
        state.migrationLastErrorAt = nowIso();
        state.updatedAt = nowIso();
        await this.setState(canonicalAccountId, state);
        return state;
      }

      if (!this.hasReachedState(state, 'identity_updated')) {
        const did = binding.atprotoDid;

        if (did.startsWith('did:web:')) {
          await ctx.call('atproto-identity-transfer.verifyIdentityNowPointsToNewPds', {
            did,
            expectedPdsUrl: newPdsUrl
          });
        } else {
          const credentials = await ctx.call('atproto-identity-transfer.getRecommendedDidCredentials', {
            newPdsUrl,
            accessToken: secrets.targetAccessToken
          });

          const signature = await ctx.call<{ token?: unknown }>(
            'atproto-identity-transfer.requestPlcOperationSignature',
            {
              oldPdsUrl,
              accessToken: secrets.sourceAccessToken
            }
          );

          const signedOperation = await ctx.call('atproto-identity-transfer.signPlcOperation', {
            oldPdsUrl,
            accessToken: secrets.sourceAccessToken,
            token: String(signature.token || ''),
            requestedDidCredentials: credentials
          });

          await ctx.call('atproto-identity-transfer.submitPlcOperation', {
            newPdsUrl,
            accessToken: secrets.targetAccessToken,
            signedOperation
          });

          await ctx.call('atproto-identity-transfer.verifyIdentityNowPointsToNewPds', {
            did,
            expectedPdsUrl: newPdsUrl
          });
        }

        await this.updateState(canonicalAccountId, state, 'identity_updated');
      }

      if (!this.hasReachedState(state, 'activated')) {
        await ctx.call('atproto-identity-transfer.activateAccount', {
          pdsUrl: newPdsUrl,
          accessToken: secrets.targetAccessToken
        });

        await ctx.call('atproto-identity-transfer.deactivateAccount', {
          pdsUrl: oldPdsUrl,
          accessToken: secrets.sourceAccessToken
        });

        await this.updateState(canonicalAccountId, state, 'activated');
      }

      await ctx.call('identitybindings.upsert', {
        canonicalAccountId: binding.canonicalAccountId,
        webId: binding.webId,
        activityPubActorId: binding.activityPubActorId,
        activityPubHandle: binding.activityPubHandle,
        atprotoDid: binding.atprotoDid,
        atprotoHandle: binding.atprotoHandle,
        atprotoSource: 'local',
        atprotoManaged: true,
        atprotoPdsUrl: newPdsUrl,
        atSigningKeyRef: binding.atSigningKeyRef,
        atRotationKeyRef: binding.atRotationKeyRef,
        status: binding.status || 'active',
        repoInitialized: true,
        repoRootCid: binding.repoRootCid || null,
        repoRev: binding.repoRev || null
      });

      state.migrationState = 'completed';
      state.migrationCompletedAt = nowIso();
      state.migrationLastErrorCode = null;
      state.migrationLastErrorAt = null;
      state.updatedAt = nowIso();
      await this.setState(canonicalAccountId, state);

      await this.deleteSecretBundle(secretRef);
      state.secretRef = null;

      this.audit('migration.completed', {
        correlationId,
        canonicalAccountId,
        did: binding.atprotoDid,
        oldPdsUrl,
        newPdsUrl,
        initiatedBy: state.initiatedBy || null
      });

      return state;
    },

    assertMigrationAllowed(binding: IdentityBinding | null | undefined): asserts binding is IdentityBinding {
      if (!binding) {
        throw new MoleculerError('Identity binding not found', 404, 'ATPROTO_MIGRATION_NOT_EXTERNAL');
      }
      if (binding.atprotoSource !== 'external' || binding.atprotoManaged !== false) {
        throw new MoleculerError(
          'ATProto binding is not in external unmanaged mode',
          409,
          'ATPROTO_MIGRATION_NOT_EXTERNAL'
        );
      }
      if (!binding.atprotoDid || !binding.atprotoHandle || !binding.atprotoPdsUrl) {
        throw new MoleculerError(
          'ATProto binding is missing required DID/handle/PDS fields',
          409,
          'ATPROTO_MIGRATION_VERIFICATION_FAILED'
        );
      }
    },

    assertManagedPdsConfigured(newPdsUrl: string) {
      if (!newPdsUrl) {
        throw new MoleculerError(
          'Managed PDS URL is not configured',
          500,
          'ATPROTO_MIGRATION_VERIFICATION_FAILED'
        );
      }
    },

    statusResponse(state: MigrationState, correlationId: string, extra: Record<string, unknown> = {}) {
      return {
        canonicalAccountId: state.canonicalAccountId,
        migrationState: state.migrationState,
        migrationOldPdsUrl: state.migrationOldPdsUrl,
        migrationNewPdsUrl: state.migrationNewPdsUrl,
        migrationStartedAt: state.migrationStartedAt,
        migrationCompletedAt: state.migrationCompletedAt,
        migrationLastErrorCode: state.migrationLastErrorCode,
        migrationLastErrorAt: state.migrationLastErrorAt,
        migrationFailedFromState: state.migrationFailedFromState || null,
        migrationRolledBackFromState: state.migrationRolledBackFromState || null,
        migrationHighestStep: state.migrationHighestStep || null,
        migrationDryRun: Boolean(state.migrationDryRun),
        requiresConfirmation: state.migrationLastErrorCode === 'ATPROTO_MIGRATION_REQUIRES_CONFIRMATION' && !state.confirmedAt,
        confirmedAt: state.confirmedAt || null,
        blobTransfer: state.blobTransfer || null,
        preferencesTransfer: state.preferencesTransfer || null,
        spacesTransfer: state.spacesTransfer || null,
        correlationId,
        ...extra
      };
    },

    hasReachedState(state: MigrationState, targetState: string) {
      const currentIndex = MIGRATION_STATES.indexOf(state.migrationState);
      const targetIndex = MIGRATION_STATES.indexOf(targetState);
      return currentIndex >= targetIndex;
    },

    async updateState(
      this: MigrationServiceThis,
      canonicalAccountId: string,
      state: MigrationState,
      migrationState: string
    ) {
      if (!MIGRATION_STATES.includes(migrationState)) {
        throw new Error(`Invalid migration state: ${migrationState}`);
      }
      state.migrationState = migrationState;
      // The furthest step any attempt reached. A resume starts again from
      // pending, but a PLC operation sent by an earlier attempt stays sent,
      // so this is never lowered.
      const reached = MIGRATION_STATES.indexOf(migrationState);
      const highest = MIGRATION_STATES.indexOf(state.migrationHighestStep || 'none');
      if (!TERMINAL_STATES.has(migrationState) && reached > highest) {
        state.migrationHighestStep = migrationState;
      }
      state.migrationFailedFromState = null;
      state.migrationLastErrorCode = null;
      state.migrationLastErrorAt = null;
      state.updatedAt = nowIso();
      await this.setState(canonicalAccountId, state);
      return state;
    },

    async markFailed(this: MigrationServiceThis, state: MigrationState, error: unknown, correlationId: string) {
      // Keep the last step reached: it tells whether the move had already
      // changed anything outside this server (PLC operation, activation).
      if (state.migrationState !== 'failed') {
        state.migrationFailedFromState = state.migrationState || null;
      }
      state.migrationState = 'failed';
      state.migrationLastErrorCode = String(
        (error as ErrorFields)?.type || (error as ErrorFields)?.code || 'ATPROTO_MIGRATION_VERIFICATION_FAILED'
      );
      state.migrationLastErrorAt = nowIso();
      state.updatedAt = nowIso();
      await this.setState(state.canonicalAccountId, state);

      this.audit('migration.failed', {
        correlationId,
        canonicalAccountId: state.canonicalAccountId,
        did: state.did || null,
        oldPdsUrl: state.migrationOldPdsUrl,
        newPdsUrl: state.migrationNewPdsUrl,
        failureCode: state.migrationLastErrorCode,
        initiatedBy: state.initiatedBy || null
      });

      return state;
    },

    wrapError(error: unknown, correlationId: string, migrationState: string) {
      if (error instanceof MoleculerError) {
        return new MoleculerError(
          sanitizeErrorMessage(error.message),
          Number(error.code) || 500,
          String(error.type || 'ATPROTO_MIGRATION_VERIFICATION_FAILED'),
          {
            correlationId,
            migrationState
          }
        );
      }
      return new MoleculerError(
        sanitizeErrorMessage((error as ErrorFields)?.message || 'ATProto migration failed'),
        500,
        'ATPROTO_MIGRATION_VERIFICATION_FAILED',
        {
          correlationId,
          migrationState
        }
      );
    },

    async getOrCreateState(
      this: MigrationServiceThis,
      { canonicalAccountId, binding, dryRun, oldPdsUrl, newPdsUrl, initiatedBy }: CreateStateArgs
    ) {
      const existing = await this.getState(canonicalAccountId);
      if (existing && !TERMINAL_STATES.has(existing.migrationState)) {
        return existing;
      }

      const state: MigrationState = {
        canonicalAccountId,
        did: binding.atprotoDid,
        migrationState: 'none',
        migrationOldPdsUrl: this.normalizePdsUrl(oldPdsUrl || binding.atprotoPdsUrl),
        migrationNewPdsUrl: this.normalizePdsUrl(newPdsUrl || this.settings.managedPdsUrl),
        migrationStartedAt: nowIso(),
        migrationCompletedAt: null,
        migrationLastErrorCode: null,
        migrationLastErrorAt: null,
        migrationDryRun: Boolean(dryRun),
        initiatedBy: initiatedBy || null,
        confirmedAt: null,
        confirmedBy: null,
        blobTransfer: null,
        preferencesTransfer: null,
        spacesTransfer: null,
        secretRef: crypto.randomUUID(),
        createdAt: nowIso(),
        updatedAt: nowIso()
      };

      await this.setState(canonicalAccountId, state);
      return state;
    },

    async getState(this: MigrationServiceThis, canonicalAccountId: string) {
      const key = `${this.settings.statePrefix}:${this.hashCanonicalAccountId(canonicalAccountId)}`;
      const raw = await this.redis.get(key);
      if (!raw) return null;
      try {
        return JSON.parse(raw) as MigrationState;
      } catch {
        return null;
      }
    },

    async setState(this: MigrationServiceThis, canonicalAccountId: string, state: MigrationState) {
      const key = `${this.settings.statePrefix}:${this.hashCanonicalAccountId(canonicalAccountId)}`;
      await this.redis.set(key, JSON.stringify(state), 'EX', this.settings.stateTtlSec);
    },

    async setSecretBundle(this: MigrationServiceThis, secretRef: string, secretPayload: SecretBundle) {
      const key = `${this.settings.secretPrefix}:${secretRef}`;
      await this.redis.set(key, this.encrypt(secretPayload), 'EX', this.settings.secretTtlSec);
    },

    async getSecretBundle(this: MigrationServiceThis, secretRef: string | null | undefined) {
      if (!secretRef) return null;
      const key = `${this.settings.secretPrefix}:${secretRef}`;
      const raw = await this.redis.get(key);
      if (!raw) return null;
      try {
        return this.decrypt(raw);
      } catch {
        return null;
      }
    },

    async deleteSecretBundle(this: MigrationServiceThis, secretRef: string | null | undefined) {
      if (!secretRef) return;
      await this.redis.del(`${this.settings.secretPrefix}:${secretRef}`);
    },

    encrypt(this: MigrationServiceThis, payload: SecretBundle) {
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', this.encKey, iv);
      const body = Buffer.from(JSON.stringify(payload), 'utf8');
      const ciphertext = Buffer.concat([cipher.update(body), cipher.final()]);
      const tag = cipher.getAuthTag();
      return JSON.stringify({
        iv: iv.toString('base64url'),
        tag: tag.toString('base64url'),
        ciphertext: ciphertext.toString('base64url')
      });
    },

    decrypt(this: MigrationServiceThis, value: string) {
      const parsed = JSON.parse(value) as { iv: string; tag: string; ciphertext: string };
      const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        this.encKey,
        Buffer.from(parsed.iv, 'base64url')
      );
      decipher.setAuthTag(Buffer.from(parsed.tag, 'base64url'));
      const clear = Buffer.concat([
        decipher.update(Buffer.from(parsed.ciphertext, 'base64url')),
        decipher.final()
      ]);
      return JSON.parse(clear.toString('utf8')) as SecretBundle;
    },

    hashCanonicalAccountId(canonicalAccountId: string) {
      return crypto.createHash('sha256').update(String(canonicalAccountId), 'utf8').digest('hex');
    },

    requireCorrelationId(ctx: MigrationContext) {
      const headerValue =
        ctx?.meta?.$headers?.['x-request-id'] ||
        ctx?.meta?.$headers?.['X-Request-Id'] ||
        ctx?.meta?.correlationId;
      const value = String(headerValue || '').trim();
      const correlationId = value ? value.replace(/[^\w.-]/g, '').slice(0, 128) : crypto.randomUUID();
      ctx.meta.correlationId = correlationId;
      ctx.meta.$responseHeaders = {
        ...(ctx.meta.$responseHeaders || {}),
        'X-Request-Id': correlationId,
        'Cache-Control': 'no-store',
        Pragma: 'no-cache'
      };
      return correlationId;
    },

    normalizePdsUrl(this: MigrationServiceThis, rawUrl: unknown) {
      let parsed: URL;
      try {
        parsed = new URL(String(rawUrl || '').trim());
      } catch {
        throw new MoleculerError('Invalid PDS URL', 400, 'ATPROTO_MIGRATION_VERIFICATION_FAILED');
      }

      if (parsed.username || parsed.password || parsed.search || parsed.hash) {
        throw new MoleculerError('Invalid PDS URL', 400, 'ATPROTO_MIGRATION_VERIFICATION_FAILED');
      }

      if (parsed.pathname && parsed.pathname !== '/') {
        throw new MoleculerError('Invalid PDS URL', 400, 'ATPROTO_MIGRATION_VERIFICATION_FAILED');
      }

      const isLocalhost =
        parsed.hostname === 'localhost' ||
        parsed.hostname === '127.0.0.1' ||
        parsed.hostname === '[::1]';

      const allowedScheme =
        parsed.protocol === 'https:' ||
        (this.settings.allowHttpLocalhost && isLocalhost && parsed.protocol === 'http:');

      if (!allowedScheme) {
        throw new MoleculerError('PDS URL must use HTTPS', 400, 'ATPROTO_MIGRATION_VERIFICATION_FAILED');
      }

      return parsed.origin;
    },

    audit(this: MigrationServiceThis, event: string, payload: Record<string, unknown>) {
      this.logger.info(`[AtprotoMigration] ${event}`, {
        event,
        at: nowIso(),
        ...payload
      });
    }
  }
};

// Moleculer's service loader reads the default export.
export default AtprotoMigrationService;
