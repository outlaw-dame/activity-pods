import crypto from 'crypto';
import moleculer from 'moleculer';
import moleculerWeb from 'moleculer-web';

/**
 * moleculer-web's errors, as the route hook uses them. Its declarations give UnAuthorizedError two parameters;
 * the hook passes a third, which the constructor ignores.
 */
interface WebErrorsUsed {
  UnAuthorizedError: new (type: string, data: unknown, message: string) => Error;
  ERR_INVALID_TOKEN: string;
}
/** An identity binding, as identitybindings.list returns it. */
interface IdentityBinding {
  canonicalAccountId: string;
  webId?: string;
  atprotoDid?: unknown;
  atprotoSource?: string;
  atprotoManaged?: boolean;
}
/** A migration record, as atproto-migration.getMigrationStatus returns it. */
interface MigrationStatus {
  migrationState?: unknown;
  migrationFailedFromState?: unknown;
  migrationRolledBackFromState?: unknown;
  migrationHighestStep?: unknown;
  confirmedAt?: unknown;
}
/** What detachOne returns for an account. */
interface DetachResult {
  canonicalAccountId: string;
  detached: boolean;
  reason: unknown;
  moderationSyncCleared?: boolean;
}
/** The parameters of the actions. */
interface LinkingRetirementParams {
  confirm?: unknown;
  limit?: unknown;
  after?: unknown;
}
/** The parts of a Moleculer Context the route hook, the actions and the methods use. */
interface LinkingRetirementContext {
  params: LinkingRetirementParams;
  meta: { $responseHeaders?: Record<string, string> };
  call: <T = unknown>(action: string, params?: object) => Promise<T>;
}
/** The parts of the HTTP request the route hook reads. */
interface LinkingRetirementRequest {
  headers?: { authorization?: string; Authorization?: string };
}
/** The parts of the service the lifecycle handler, the actions and the methods use. */
interface LinkingRetirementServiceThis {
  settings: { bearerToken: string; routePath: string; managedPdsUrl: string };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: {
    info: (message: string, detail?: Record<string, unknown>) => void;
    warn: (message: string, detail?: Record<string, unknown>) => void;
  };
  actions: {
    count: (params: object, opts: { parentCtx: LinkingRetirementContext }) => Promise<unknown>;
    detachAll: (params: object, opts: { parentCtx: LinkingRetirementContext }) => Promise<unknown>;
  };
  authorizeRequest: (ctx: LinkingRetirementContext, req: LinkingRetirementRequest | null | undefined) => void;
  parseLimit: (value: unknown) => number | undefined;
  parseAfter: (value: unknown) => string | undefined;
  detachOne: (ctx: LinkingRetirementContext, binding: IdentityBinding) => Promise<DetachResult>;
  clearModerationSync: (ctx: LinkingRetirementContext, canonicalAccountId: string, webId: string) => Promise<boolean>;
  skipReason: (ctx: LinkingRetirementContext, binding: IdentityBinding) => Promise<string | null>;
  identitySkipReason: (ctx: LinkingRetirementContext, binding: IdentityBinding) => Promise<string | null>;
  normalizeOrigin: (value: unknown) => string | null;
  migrationSkipReason: (ctx: LinkingRetirementContext, canonicalAccountId: string) => Promise<string | null>;
  furthestStep: (stoppedAt: unknown, status: MigrationStatus | null | undefined) => string | null;
  stoppedMigrationIsSafe: (from: unknown, status: MigrationStatus) => boolean;
  isLinked: (binding: IdentityBinding) => boolean;
  findLinkedBindings: (ctx: LinkingRetirementContext) => Promise<IdentityBinding[]>;
  parseBearerToken: (authHeader: unknown) => string | null;
  safeTokenEquals: (expected: unknown, provided: unknown) => boolean;
}

/** An error's code and type, as the logs and the results report them. */
type ErrorFields = { type?: unknown; code?: unknown } | null | undefined;

const { MoleculerError } = moleculer.Errors;
const { Errors: WebErrors } = moleculerWeb as unknown as { Errors: WebErrorsUsed };

/**
 * Account linking (attaching an existing Bluesky account that stays on its
 * own server) is retired: accounts are either created here or moved in.
 *
 * This service finds identity bindings still marked as linked and, only when
 * explicitly confirmed, detaches them. GET lists them (dry run, changes
 * nothing); POST with {"confirm": true} detaches, optionally only up to
 * {"limit": n} accounts per call so a large population can be done in
 * batches within the HTTP timeout. A batched run returns nextCursor; pass it
 * back as {"after": "..."} so accounts that keep failing to detach can't
 * hold every later batch. Internal route, bearer token only.
 *
 * An account whose move to this server (atproto-migration) is under way is
 * never detached: its binding stays external until the move's final write.
 * A failed or rolled-back move is skipped too unless it stopped before
 * changing anything outside this server (migration_failed_unresolved or
 * migration_rollback_unresolved: resolve it first). If the migration state
 * cannot be read, the account is skipped. Last, the DID document itself is
 * read: an identity that already points at this server's PDS was moved here
 * (identity_points_here), and one that cannot be read is skipped
 * (identity_unverified), because a move record can expire.
 *
 * Stored Bluesky sessions for linked accounts live in the sidecar's Redis and
 * are removed by the sidecar's own retirement script.
 */
const PAGE_SIZE = 200;
const MAX_PAGES = 5000; // hard stop: 1,000,000 bindings
const MAX_LIMIT = 1000;

// Migration states in which no move is running. Anything else (pending,
// service_auth_ready, ... activated) means a move is mid-way. 'failed' and
// 'rolled_back' are handled separately: see stoppedMigrationIsSafe.
const MIGRATION_IDLE_STATES = new Set(['none', 'completed']);

// Steps of a move that change nothing outside this server. A move that failed
// from one of these left the identity where it was; a move that failed later
// may already have sent its PLC operation or activated the account here.
const MIGRATION_STEP_ORDER = [
  'none',
  'pending',
  'service_auth_ready',
  'managed_account_created',
  'repo_imported',
  'blobs_migrated',
  'preferences_migrated',
  'identity_updated',
  'activated'
];

const MIGRATION_LOCAL_ONLY_STEPS = new Set([
  'none',
  'pending',
  'service_auth_ready',
  'managed_account_created',
  'repo_imported',
  'blobs_migrated'
]);

// Plain code-unit order, the same on every run and every Node version.
function compareIds(a: unknown, b: unknown) {
  const x = String(a);
  const y = String(b);
  if (x < y) return -1;
  if (x > y) return 1;
  return 0;
}

export const AtprotoLinkingRetirementService = {
  name: 'atproto-linking-retirement',

  dependencies: ['api', 'identitybindings', 'atproto-verification'],

  settings: {
    // Same internal tokens as internal-atproto-repair-api.
    bearerToken: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || '',
    routePath: '/api/internal/atproto/linking-retirement',
    // This server's own PDS: an identity already pointing here was moved in.
    managedPdsUrl: process.env.ATPROTO_MANAGED_PDS_URL || process.env.ATPROTO_PDS_URL || ''
  },

  async started(this: LinkingRetirementServiceThis) {
    if (!this.settings.bearerToken) {
      this.logger.warn('[AtprotoLinkingRetirement] No internal bearer token configured; all requests will be rejected');
    }
    await this.broker.call('api.addRoute', {
      route: {
        name: 'atproto-linking-retirement-internal',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: true },
        onBeforeCall: (
          ctx: LinkingRetirementContext,
          route: unknown,
          req: LinkingRetirementRequest | null | undefined
        ) => this.authorizeRequest(ctx, req),
        aliases: {
          'GET /': 'atproto-linking-retirement.countHttp',
          'POST /': 'atproto-linking-retirement.detachHttp'
        }
      },
      toBottom: false
    });
  },

  actions: {
    /**
     * Dry run: list linked bindings and which of them a detach run would
     * skip, and why. Changes nothing.
     */
    count: {
      async handler(this: LinkingRetirementServiceThis, ctx: LinkingRetirementContext) {
        const linked = await this.findLinkedBindings(ctx);
        const skipped: { canonicalAccountId: string; reason: string }[] = [];
        for (const binding of linked) {
          const skip = await this.skipReason(ctx, binding);
          if (skip) skipped.push({ canonicalAccountId: binding.canonicalAccountId, reason: skip });
        }
        return {
          dryRun: true,
          linkedCount: linked.length,
          detachableCount: linked.length - skipped.length,
          canonicalAccountIds: linked.map(b => b.canonicalAccountId),
          skipped
        };
      }
    },

    /**
     * Detach linked bindings. Requires confirm: true. Idempotent. With
     * limit, stops after that many detach attempts; run again for the rest.
     */
    detachAll: {
      params: {
        confirm: { type: 'equal', value: true, strict: true },
        limit: { type: 'number', integer: true, min: 1, max: MAX_LIMIT, optional: true },
        after: { type: 'string', min: 1, max: 2048, optional: true }
      },
      async handler(this: LinkingRetirementServiceThis, ctx: LinkingRetirementContext) {
        const limit = (ctx.params.limit as number | undefined) || Infinity;
        const after = ctx.params.after as string | undefined;
        // Walk accounts in account-id order so a cursor stays valid between
        // runs: a detached account leaves the list, a failed one keeps its
        // place behind the cursor instead of coming back at the front.
        const linked = (await this.findLinkedBindings(ctx))
          .sort((a, b) => compareIds(a.canonicalAccountId, b.canonicalAccountId))
          .filter(b => after === undefined || compareIds(b.canonicalAccountId, after) > 0);
        const results: DetachResult[] = [];
        let attempted = 0;
        let examined = 0;
        let lastExamined: string | null = null;

        for (const binding of linked) {
          if (attempted >= limit) break;
          examined += 1;
          lastExamined = binding.canonicalAccountId;
          const { canonicalAccountId } = binding;

          const skip = await this.skipReason(ctx, binding);
          if (skip) {
            this.logger.info('[AtprotoLinkingRetirement] skipped', { canonicalAccountId, reason: skip });
            results.push({ canonicalAccountId, detached: false, reason: skip });
            continue;
          }

          attempted += 1;
          results.push(await this.detachOne(ctx, binding));
        }

        const detachedCount = results.filter(r => r.detached).length;
        const remainingCount = linked.length - examined;
        const hasMore = remainingCount > 0;
        this.logger.info('[AtprotoLinkingRetirement] detach run finished', {
          linkedCount: linked.length,
          attempted,
          detachedCount,
          remainingCount
        });
        return {
          dryRun: false,
          linkedCount: linked.length,
          detachedCount,
          remainingCount,
          hasMore,
          // Pass back as "after" for the next batch. When a full pass ends,
          // start again without it to retry accounts that failed.
          nextCursor: hasMore ? lastExamined : null,
          results
        };
      }
    },

    countHttp: {
      async handler(this: LinkingRetirementServiceThis, ctx: LinkingRetirementContext) {
        return this.actions.count({}, { parentCtx: ctx });
      }
    },

    detachHttp: {
      async handler(this: LinkingRetirementServiceThis, ctx: LinkingRetirementContext) {
        if (ctx.params?.confirm !== true) {
          throw new MoleculerError(
            'Send {"confirm": true} to detach linked accounts; GET counts them first',
            400,
            'CONFIRM_REQUIRED'
          );
        }
        const limit = this.parseLimit(ctx.params?.limit);
        const after = this.parseAfter(ctx.params?.after);
        return this.actions.detachAll(
          { confirm: true, ...(limit !== undefined ? { limit } : {}), ...(after !== undefined ? { after } : {}) },
          { parentCtx: ctx }
        );
      }
    }
  },

  methods: {
    authorizeRequest(
      this: LinkingRetirementServiceThis,
      ctx: LinkingRetirementContext,
      req: LinkingRetirementRequest | null | undefined
    ) {
      const headers = req?.headers || {};
      const token = this.parseBearerToken(headers.authorization || headers.Authorization || '');
      if (!this.safeTokenEquals(this.settings.bearerToken, token)) {
        throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
      }
      ctx.meta.$responseHeaders = {
        ...(ctx.meta.$responseHeaders || {}),
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff'
      };
    },

    parseLimit(value: unknown) {
      if (value === undefined || value === null || value === '') return undefined;
      const limit = typeof value === 'string' && /^\d+$/.test(value.trim()) ? Number(value.trim()) : value;
      if (!Number.isInteger(limit) || (limit as number) < 1 || (limit as number) > MAX_LIMIT) {
        throw new MoleculerError(`limit must be a whole number from 1 to ${MAX_LIMIT}`, 400, 'INVALID_INPUT');
      }
      return limit as number;
    },

    parseAfter(value: unknown) {
      if (value === undefined || value === null || value === '') return undefined;
      if (typeof value !== 'string' || value.length > 2048) {
        throw new MoleculerError('after must be the nextCursor of an earlier run', 400, 'INVALID_INPUT');
      }
      return value;
    },

    async detachOne(this: LinkingRetirementServiceThis, ctx: LinkingRetirementContext, binding: IdentityBinding) {
      const { canonicalAccountId } = binding;
      let result: { detached?: boolean; reason?: unknown; previousDid?: unknown; webId?: string } | null | undefined;
      try {
        result = await ctx.call('identitybindings.detachExternalAtproto', { canonicalAccountId });
      } catch (error) {
        const reason = (error as ErrorFields)?.type || (error as ErrorFields)?.code || 'error';
        this.logger.warn('[AtprotoLinkingRetirement] detach failed', { canonicalAccountId, reason });
        return { canonicalAccountId, detached: false, reason };
      }

      if (!result?.detached) {
        const reason = result?.reason || null;
        this.logger.info('[AtprotoLinkingRetirement] not detached', { canonicalAccountId, reason });
        return { canonicalAccountId, detached: false, reason };
      }

      this.logger.info('[AtprotoLinkingRetirement] detached', {
        canonicalAccountId,
        previousDid: result.previousDid || null
      });
      const moderationSyncCleared = await this.clearModerationSync(
        ctx,
        canonicalAccountId,
        result.webId || binding.webId || canonicalAccountId
      );
      return { canonicalAccountId, detached: true, reason: null, moderationSyncCleared };
    },

    /**
     * Turn off ATProto moderation sync and drop the stored sign-in of the
     * outside account. Best effort: the detach itself already happened.
     */
    async clearModerationSync(
      this: LinkingRetirementServiceThis,
      ctx: LinkingRetirementContext,
      canonicalAccountId: string,
      webId: string
    ) {
      try {
        const cleared = await ctx.call<{ cleared?: unknown } | null | undefined>(
          'user-settings-api.clearAtprotoSyncConfigInternal',
          { webId }
        );
        return Boolean(cleared?.cleared);
      } catch (error) {
        this.logger.warn('[AtprotoLinkingRetirement] moderation sync config not cleared', {
          canonicalAccountId,
          reason: (error as ErrorFields)?.type || (error as ErrorFields)?.code || 'error'
        });
        return false;
      }
    },

    /**
     * Returns null when the account may be detached, otherwise the reason
     * it must be skipped: first the move record, then the identity itself.
     */
    async skipReason(this: LinkingRetirementServiceThis, ctx: LinkingRetirementContext, binding: IdentityBinding) {
      return (
        (await this.migrationSkipReason(ctx, binding.canonicalAccountId)) ||
        (await this.identitySkipReason(ctx, binding))
      );
    },

    /**
     * The move record can be gone (it expires) or incomplete, so the DID
     * document decides last: an identity that already points at this
     * server's PDS was moved here and must not lose its DID and handle. An
     * identity that cannot be read is skipped too.
     */
    async identitySkipReason(
      this: LinkingRetirementServiceThis,
      ctx: LinkingRetirementContext,
      binding: IdentityBinding
    ) {
      const did = typeof binding.atprotoDid === 'string' ? binding.atprotoDid.trim() : '';
      if (!did) return null; // nothing to erase
      const ourPds = this.normalizeOrigin(this.settings.managedPdsUrl);
      if (!ourPds) return 'managed_pds_unknown';
      let pdsUrl: unknown;
      try {
        ({ pdsUrl } = await ctx.call<{ pdsUrl: unknown }>('atproto-verification.resolvePdsEndpoint', { did }));
      } catch (error) {
        this.logger.warn('[AtprotoLinkingRetirement] identity unreadable', {
          canonicalAccountId: binding.canonicalAccountId,
          reason: (error as ErrorFields)?.type || (error as ErrorFields)?.code || 'error'
        });
        return 'identity_unverified';
      }
      const current = this.normalizeOrigin(pdsUrl);
      if (!current) return 'identity_unverified';
      return current === ourPds ? 'identity_points_here' : null;
    },

    normalizeOrigin(value: unknown) {
      try {
        const url = new URL(String(value || '').trim());
        if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
        return url.origin.toLowerCase();
      } catch {
        return null;
      }
    },

    async migrationSkipReason(
      this: LinkingRetirementServiceThis,
      ctx: LinkingRetirementContext,
      canonicalAccountId: string
    ) {
      let status: MigrationStatus | null | undefined;
      try {
        status = await ctx.call<MigrationStatus | null | undefined>('atproto-migration.getMigrationStatus', {
          canonicalAccountId
        });
      } catch (error) {
        this.logger.warn('[AtprotoLinkingRetirement] migration status unavailable', {
          canonicalAccountId,
          reason: (error as ErrorFields)?.type || (error as ErrorFields)?.code || 'error'
        });
        return 'migration_status_unknown';
      }
      const state = status?.migrationState;
      if (typeof state !== 'string') return 'migration_status_unknown';
      if (state === 'failed') {
        return this.stoppedMigrationIsSafe(
          this.furthestStep((status as MigrationStatus).migrationFailedFromState, status),
          status as MigrationStatus
        )
          ? null
          : 'migration_failed_unresolved';
      }
      if (state === 'rolled_back') {
        return this.stoppedMigrationIsSafe(
          this.furthestStep((status as MigrationStatus).migrationRolledBackFromState, status),
          status as MigrationStatus
        )
          ? null
          : 'migration_rollback_unresolved';
      }
      return MIGRATION_IDLE_STATES.has(state) ? null : 'migration_in_progress';
    },

    /**
     * A failed or rolled-back move may be detached only when it is known to
     * have stopped before touching anything outside this server (a rollback
     * deactivates the account here but does not undo a PLC operation).
     * preferences_migrated is the step right before the identity update: it
     * is safe only while the move was never confirmed, because the PLC
     * operation follows the confirmation. An older record without the step
     * is never safe.
     */
    /**
     * The further of the step an attempt stopped at and the furthest step
     * any attempt reached (a resume restarts from pending). null when the
     * record carries neither.
     */
    furthestStep(stoppedAt: unknown, status: MigrationStatus | null | undefined) {
      const steps = [stoppedAt, status?.migrationHighestStep].filter(
        (s): s is string => typeof s === 'string' && MIGRATION_STEP_ORDER.includes(s)
      );
      if (steps.length === 0) return null;
      return steps.reduce((a, b) => (MIGRATION_STEP_ORDER.indexOf(a) >= MIGRATION_STEP_ORDER.indexOf(b) ? a : b));
    },

    stoppedMigrationIsSafe(from: unknown, status: MigrationStatus) {
      if (typeof from !== 'string') return false;
      if (MIGRATION_LOCAL_ONLY_STEPS.has(from)) return true;
      return from === 'preferences_migrated' && !status.confirmedAt;
    },

    isLinked(binding: IdentityBinding) {
      return Boolean(binding) && (binding.atprotoSource === 'external' || binding.atprotoManaged === false);
    },

    async findLinkedBindings(this: LinkingRetirementServiceThis, ctx: LinkingRetirementContext) {
      const linked = new Map<string, IdentityBinding>();
      let since: string | undefined;
      for (let page = 0; page < MAX_PAGES; page += 1) {
        const result = await ctx.call<{ items?: IdentityBinding[]; nextCursor?: string } | null | undefined>(
          'identitybindings.list',
          {
            limit: PAGE_SIZE,
            ...(since ? { since } : {})
          }
        );
        for (const binding of result?.items || []) {
          // The index may repeat an account across pages (its updatedAt can
          // change mid-scan); keep one entry per account.
          if (this.isLinked(binding) && binding.canonicalAccountId && !linked.has(binding.canonicalAccountId)) {
            linked.set(binding.canonicalAccountId, binding);
          }
        }
        if (!result?.nextCursor) return [...linked.values()];
        since = result.nextCursor;
      }
      throw new MoleculerError('Identity binding scan exceeded its page limit', 503, 'IDENTITY_BINDING_SCAN_LIMIT');
    },

    parseBearerToken(authHeader: unknown) {
      if (!authHeader || typeof authHeader !== 'string') return null;
      const [scheme, token] = authHeader.split(' ');
      if (scheme !== 'Bearer' || !token) return null;
      return token.trim();
    },

    safeTokenEquals(expected: unknown, provided: unknown) {
      if (!expected || !provided) return false;
      const a = Buffer.from(String(expected), 'utf8');
      const b = Buffer.from(String(provided), 'utf8');
      if (a.length !== b.length) return false;
      return crypto.timingSafeEqual(a, b);
    }
  }
};

// Moleculer's service loader reads the default export.
export default AtprotoLinkingRetirementService;
