import crypto from 'crypto';
import moleculer from 'moleculer';

/** The parts of a Moleculer Context the route hook, the actions and the methods use. */
interface MigrationApiContext {
  params?: Record<string, unknown>;
  meta: Record<string, unknown> & {
    webId?: unknown;
    correlationId?: string;
    $query?: { canonicalAccountId?: unknown };
    $statusCode?: number;
    $responseHeaders?: Record<string, string>;
  };
  call: (action: string, params: Record<string, unknown>, opts: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the HTTP request the route hook reads. */
interface MigrationApiRequest {
  headers: Record<string, string | undefined>;
  query?: { canonicalAccountId?: unknown };
}
/** The parts of the service the lifecycle handler, the actions and the methods use. */
interface MigrationApiServiceThis {
  settings: { routePath: string; recentReauthWindowSec: number };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: { info: (message: string) => void };
  actions: { cancel: (params: unknown, opts: { ctx: MigrationApiContext }) => Promise<unknown> };
  sanitizeCorrelationId: (value: unknown) => string;
  requireAuthenticatedWebId: (ctx: MigrationApiContext) => string;
  resolveCanonicalAccountId: (ctx: MigrationApiContext, ownerWebId: string) => string;
  assertOwner: (ownerWebId: string, canonicalAccountId: string) => void;
  verifyRecentReauth: (canonicalAccountId: string, password: string) => Promise<void>;
  asBoolean: (value: unknown, fallback: boolean) => boolean;
  optionalString: (value: unknown) => string | undefined;
}

const { MoleculerError } = moleculer.Errors;

export const AtprotoMigrationApiService = {
  name: 'atproto-migration-api',

  dependencies: ['api', 'auth.account', 'atproto-migration'],

  settings: {
    routePath: '/api/accounts/migrate-atproto',
    recentReauthWindowSec: Math.max(
      60,
      Math.min(Number(process.env.ATPROTO_MIGRATION_RECENT_REAUTH_WINDOW_SEC) || 300, 1800)
    )
  },

  async started(this: MigrationApiServiceThis) {
    await this.broker.call('api.addRoute', {
      route: {
        name: 'atproto-migration-api',
        path: this.settings.routePath,
        authorization: true,
        authentication: true,
        bodyParsers: {
          json: { strict: false },
          urlencoded: { extended: false }
        },
        onBeforeCall: (ctx: MigrationApiContext, route: unknown, req: MigrationApiRequest) => {
          ctx.meta.$headers = req.headers;
          ctx.meta.$query = req.query;
          const requestId = this.sanitizeCorrelationId(req.headers['x-request-id'] || req.headers['X-Request-Id']);
          ctx.meta.correlationId = requestId;
          ctx.meta.$responseHeaders = {
            ...(ctx.meta.$responseHeaders || {}),
            'X-Request-Id': requestId,
            'Cache-Control': 'no-store',
            Pragma: 'no-cache',
            'X-Content-Type-Options': 'nosniff'
          };
        },
        aliases: {
          'POST /': 'atproto-migration-api.start',
          'GET /status': 'atproto-migration-api.status',
          'POST /confirm': 'atproto-migration-api.confirm',
          'POST /cancel': 'atproto-migration-api.cancel',
          'POST /resume': 'atproto-migration-api.resume',
          'POST /rollback': 'atproto-migration-api.rollback'
        }
      },
      toBottom: false
    });

    this.logger.info('[AtprotoMigrationApi] Routes registered under /api/accounts/migrate-atproto');
  },

  actions: {
    start: {
      async handler(this: MigrationApiServiceThis, ctx: MigrationApiContext) {
        const ownerWebId = this.requireAuthenticatedWebId(ctx);
        const canonicalAccountId = this.resolveCanonicalAccountId(ctx, ownerWebId);
        this.assertOwner(ownerWebId, canonicalAccountId);

        const result = await ctx.call(
          'atproto-migration.startMigration',
          {
            canonicalAccountId,
            dryRun: this.asBoolean(ctx.params?.dryRun, false),
            migrateBlobs: this.asBoolean(ctx.params?.migrateBlobs, true),
            migratePreferences: this.asBoolean(ctx.params?.migratePreferences, true),
            oldPdsUrl: this.optionalString(ctx.params?.oldPdsUrl),
            newPdsUrl: this.optionalString(ctx.params?.newPdsUrl),
            sourceAccessToken: this.optionalString(ctx.params?.sourceAccessToken),
            initiatedBy: ownerWebId
          },
          {
            meta: {
              ...ctx.meta,
              initiatedBy: ownerWebId,
              correlationId: ctx.meta.correlationId
            }
          }
        );

        ctx.meta.$statusCode = 202;
        return result;
      }
    },

    status: {
      async handler(this: MigrationApiServiceThis, ctx: MigrationApiContext) {
        const ownerWebId = this.requireAuthenticatedWebId(ctx);
        const canonicalAccountId = this.resolveCanonicalAccountId(ctx, ownerWebId);
        this.assertOwner(ownerWebId, canonicalAccountId);

        return ctx.call(
          'atproto-migration.getMigrationStatus',
          {
            canonicalAccountId
          },
          {
            meta: {
              ...ctx.meta,
              initiatedBy: ownerWebId,
              correlationId: ctx.meta.correlationId
            }
          }
        );
      }
    },

    confirm: {
      async handler(this: MigrationApiServiceThis, ctx: MigrationApiContext) {
        const ownerWebId = this.requireAuthenticatedWebId(ctx);
        const canonicalAccountId = this.resolveCanonicalAccountId(ctx, ownerWebId);
        this.assertOwner(ownerWebId, canonicalAccountId);

        const password = String(ctx.params?.password || '');
        if (!password) {
          throw new MoleculerError(
            'password is required for migration confirmation',
            400,
            'ATPROTO_MIGRATION_REQUIRES_CONFIRMATION'
          );
        }

        await this.verifyRecentReauth(canonicalAccountId, password);

        await ctx.call(
          'atproto-migration.confirmMigration',
          {
            canonicalAccountId
          },
          {
            meta: {
              ...ctx.meta,
              initiatedBy: ownerWebId,
              correlationId: ctx.meta.correlationId
            }
          }
        );

        const resumed = (await ctx.call(
          'atproto-migration.resumeMigration',
          {
            canonicalAccountId,
            migrateBlobs: this.asBoolean(ctx.params?.migrateBlobs, true),
            migratePreferences: this.asBoolean(ctx.params?.migratePreferences, true),
            sourceAccessToken: this.optionalString(ctx.params?.sourceAccessToken)
          },
          {
            meta: {
              ...ctx.meta,
              initiatedBy: ownerWebId,
              correlationId: ctx.meta.correlationId
            }
          }
        )) as Record<string, unknown>;

        return {
          ...resumed,
          reauthWindowSec: this.settings.recentReauthWindowSec
        };
      }
    },

    resume: {
      async handler(this: MigrationApiServiceThis, ctx: MigrationApiContext) {
        const ownerWebId = this.requireAuthenticatedWebId(ctx);
        const canonicalAccountId = this.resolveCanonicalAccountId(ctx, ownerWebId);
        this.assertOwner(ownerWebId, canonicalAccountId);

        return ctx.call(
          'atproto-migration.resumeMigration',
          {
            canonicalAccountId,
            migrateBlobs: this.asBoolean(ctx.params?.migrateBlobs, true),
            migratePreferences: this.asBoolean(ctx.params?.migratePreferences, true),
            sourceAccessToken: this.optionalString(ctx.params?.sourceAccessToken)
          },
          {
            meta: {
              ...ctx.meta,
              initiatedBy: ownerWebId,
              correlationId: ctx.meta.correlationId
            }
          }
        );
      }
    },

    cancel: {
      async handler(this: MigrationApiServiceThis, ctx: MigrationApiContext) {
        const ownerWebId = this.requireAuthenticatedWebId(ctx);
        const canonicalAccountId = this.resolveCanonicalAccountId(ctx, ownerWebId);
        this.assertOwner(ownerWebId, canonicalAccountId);

        const result = (await ctx.call(
          'atproto-migration.rollbackMigration',
          {
            canonicalAccountId
          },
          {
            meta: {
              ...ctx.meta,
              initiatedBy: ownerWebId,
              correlationId: ctx.meta.correlationId
            }
          }
        )) as Record<string, unknown>;

        return {
          ...result,
          cancelled: true
        };
      }
    },

    rollback: {
      async handler(this: MigrationApiServiceThis, ctx: MigrationApiContext) {
        // Moleculer's this.actions.cancel is a function (it has no .handler); passing { ctx } runs cancel on this same
        // context, so the caller's identity, query and response headers carry over.
        return this.actions.cancel(ctx.params, { ctx });
      }
    }
  },

  methods: {
    sanitizeCorrelationId(value: unknown) {
      const normalized = String(value || '').trim();
      return normalized ? normalized.replace(/[^\w.-]/g, '').slice(0, 128) : crypto.randomUUID();
    },

    requireAuthenticatedWebId(ctx: MigrationApiContext) {
      const webId = String(ctx.meta?.webId || '').trim();
      if (!webId || webId === 'anon') {
        throw new MoleculerError('Authentication required', 401, 'LOGIN_REQUIRED');
      }
      return webId;
    },

    resolveCanonicalAccountId(ctx: MigrationApiContext, ownerWebId: string) {
      const raw = ctx.params?.canonicalAccountId ?? ctx.meta?.$query?.canonicalAccountId;
      const canonicalAccountId = String(raw || ownerWebId).trim();
      if (!canonicalAccountId) {
        throw new MoleculerError('canonicalAccountId is required', 400, 'INVALID_REQUEST');
      }
      return canonicalAccountId;
    },

    assertOwner(ownerWebId: string, canonicalAccountId: string) {
      if (String(ownerWebId).trim() !== String(canonicalAccountId).trim()) {
        throw new MoleculerError('Canonical account ownership mismatch', 403, 'ACCESS_DENIED');
      }
    },

    async verifyRecentReauth(this: MigrationApiServiceThis, canonicalAccountId: string, password: string) {
      const account = (await this.broker.call('auth.account.findByWebId', {
        webId: canonicalAccountId
      })) as { username?: string } | null | undefined;

      if (!account?.username) {
        throw new MoleculerError('Account not found', 404, 'ACTIVITYPODS_ACCOUNT_NOT_FOUND');
      }

      try {
        await this.broker.call('auth.account.verify', {
          username: account.username,
          password: String(password)
        });
      } catch (_error) {
        throw new MoleculerError('Recent re-authentication failed', 401, 'ATPROTO_MIGRATION_REQUIRES_CONFIRMATION');
      }
    },

    asBoolean(value: unknown, fallback: boolean) {
      if (typeof value === 'boolean') return value;
      if (typeof value === 'string') {
        const normalized = value.trim().toLowerCase();
        if (normalized === 'true' || normalized === '1') return true;
        if (normalized === 'false' || normalized === '0') return false;
      }
      if (value === undefined || value === null || value === '') return fallback;
      throw new MoleculerError('Invalid boolean value', 400, 'INVALID_REQUEST');
    },

    optionalString(value: unknown) {
      const normalized = String(value || '').trim();
      return normalized || undefined;
    }
  }
};

// Moleculer's service loader reads the default export.
export default AtprotoMigrationApiService;
