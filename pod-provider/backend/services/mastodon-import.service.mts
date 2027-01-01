/**
 * Import of Mastodon export files (follows, blocks, mutes, blocked domains).
 *
 *   POST /api/mastodon-import  { type: 'following' | 'blocks' | 'mutes' | 'domain_blocks', csv: string }
 *
 * Each account address is resolved with WebFinger and its actor fetched fresh
 * (fediverse-move.resolveActor, SSRF-guarded), then the pod's existing
 * mechanisms are used:
 *   following      Follow through the outbox (skipped when already followed, or when a
 *                  recent Follow is still unanswered)
 *   blocks         dashboard block entry (apods:Block) + Block activity, which the
 *                  activitypub.blocked service adds to the FEP-c648 blocked collection
 *   mutes          dashboard mute entry (apods:Mute), the source of the muted collection
 *   domain_blocks  per-user `domain-blocklist` trust source (as the Trust sources page does)
 *
 * The request is synchronous and bounded (row cap, concurrency, retries, a
 * per-user request rate limit). The settings page sends large files in chunks
 * so each request stays short.
 *
 * Writes are retried only when they cannot have happened twice: a call that
 * timed out (Moleculer RequestTimeoutError, which may still complete) is not
 * repeated; when possible the existing activity or entry is looked up instead.
 * Row failures carry a short reason code, never an upstream error text.
 */

import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { jitteredDelay } from '../utils/backoff.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';
import { isEnabled as isBlockEnforcementEnabled, normalizeBlockSubject } from '../lib/block-enforcement.mts';
import { domainPatternMatchesHost, hostOf } from '../utils/domain-blocks.mts';
import { serverBlocks } from '../utils/server-blocks.mts';
import {
  idOf,
  normalizeHttpIri,
  blockedCollectionOf,
  isRequestTimeout,
  isTransientError,
  buildBlockLookupQuery,
  buildOutboxBlockLookupQuery,
  buildFollowLookupQuery,
  type FollowLookupOptions
} from '../utils/fediverse-move.mts';
import {
  IMPORT_TYPES,
  MAX_IMPORT_ROWS,
  MAX_IMPORT_CHARS,
  parseMastodonCsv,
  mapWithConcurrency,
  type ImportRow,
  type ImportType,
  type ParsedMastodonCsv
} from '../utils/mastodon-csv.mts';

/** A record of the user's settings (a block, a mute, a trust source), as user-settings-api.list answers it. */
type SettingsItem = Record<string, unknown> | null | undefined;
/** An ActivityPub actor, as activitypub.actor.get answers it. */
interface Actor {
  outbox?: unknown;
  [key: string]: unknown;
}
/** What loadExistingState reads once per import. */
interface ImportState {
  dataset: string;
  actor: Actor;
  existing: Set<string>;
  domainBlocks: string[] | null;
}
/** The result of importing one row. */
interface RowResult {
  status: string;
  reason?: string;
  actorUri?: string;
  note?: string;
}
/** An error carrying a reason code that may be shown to the owner. */
interface ReasonError {
  message?: string;
  data?: { reason?: string };
  publicReason?: string;
}
/** A query builder of utils/fediverse-move.mts. */
type LookupQueryBuilder = (collectionUri: string, objectUri: string, options?: FollowLookupOptions) => string;
/** The parts of a Moleculer Context the action and the methods use. */
interface MastodonImportContext {
  params: { type: ImportType; csv: string };
  meta: { webId?: string };
  call: <T = unknown>(action: string, params: Record<string, unknown>, opts?: object) => Promise<T>;
}
/** The parts of the service the lifecycle handler, the action and the methods use. */
interface MastodonImportServiceThis {
  settings: { maxRows: number; concurrency: number; retries: number };
  broker: { call: (action: string, params: object) => Promise<unknown> };
  logger: {
    info: (message: string, detail: Record<string, unknown>) => void;
    warn: (message: string, detail?: Record<string, unknown>) => void;
  };
  runImport: (ctx: MastodonImportContext, webId: string, parsed: ParsedMastodonCsv) => Promise<unknown>;
  loadExistingState: (ctx: MastodonImportContext, webId: string, type: ImportType) => Promise<ImportState>;
  loadDomainBlocks: (ctx: MastodonImportContext, webId: string) => Promise<string[] | null>;
  writeWithRetry: <T>(
    fn: () => Promise<T>,
    options?: { confirm?: () => Promise<boolean> }
  ) => Promise<T | { confirmed: true }>;
  hasSettingsEntry: (ctx: MastodonImportContext, container: string, actorUri: string) => Promise<boolean>;
  hasDomainBlockSource: (ctx: MastodonImportContext, domain: string) => Promise<boolean>;
  importRow: (
    ctx: MastodonImportContext,
    webId: string,
    type: ImportType,
    row: ImportRow,
    state: ImportState,
    claimed: Set<string | undefined>
  ) => Promise<RowResult>;
  importFollow: (ctx: MastodonImportContext, webId: string, actorUri: string, state: ImportState) => Promise<RowResult>;
  blockStateFor: (ctx: MastodonImportContext, state: ImportState, actorUri: string) => Promise<string | null>;
  importBlock: (ctx: MastodonImportContext, webId: string, actorUri: string, state: ImportState) => Promise<RowResult>;
  ensureBlockActivity: (
    ctx: MastodonImportContext,
    webId: string,
    actorUri: string,
    state: ImportState
  ) => Promise<boolean>;
  importMute: (ctx: MastodonImportContext, actorUri: string, row: ImportRow) => Promise<RowResult>;
  hasRow: (
    ctx: MastodonImportContext,
    dataset: string,
    buildQuery: LookupQueryBuilder,
    collectionUri: unknown,
    objectUri: unknown,
    options?: FollowLookupOptions
  ) => Promise<boolean>;
}

// middlewares/trust-evaluator.mts is read with require(), as before.
const require = createRequire(import.meta.url);
const { loadEnabledTrustSources, resolveTrustEvalMode } = require('../middlewares/trust-evaluator.mts') as {
  loadEnabledTrustSources: (
    ctx: MastodonImportContext,
    webId: string,
    options: { strict: boolean }
  ) => Promise<SettingsItem[]>;
  resolveTrustEvalMode: () => 'enforce' | 'observe';
};
const { MoleculerError } = moleculer.Errors;

const AP_PROTOCOL = 'ap';

const SUCCESS_STATUS: Record<ImportType, string> = {
  following: 'followed',
  blocks: 'blocked',
  mutes: 'muted',
  domain_blocks: 'domain_blocked'
};

// Invalid rows listed in a response; the total is always counted.
const MAX_INVALID_ROWS_REPORTED = 100;

const PUBLIC_REASONS = new Set(['invalid_target', 'target_unreachable', 'not_an_actor', 'timeout']);

const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

// Reason codes returned to the owner: never an upstream error text or body.
const publicReason = (error: unknown) => {
  const reason = (error as ReasonError)?.data?.reason || (error as ReasonError)?.publicReason;
  if (PUBLIC_REASONS.has(reason!)) return reason;
  if (isRequestTimeout(error)) return 'timeout';
  return 'failed';
};

const scalar = (value: unknown): unknown =>
  value && typeof value === 'object' && '@value' in value ? value['@value'] : value;
const scopesOf = (value: unknown) => {
  const raw = scalar(value);
  const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
  return list.map(item => String(scalar(item)));
};

export const MastodonImportService = {
  name: 'mastodon-import',
  dependencies: ['api', 'fediverse-move', 'user-settings-api'],

  settings: {
    maxRows: MAX_IMPORT_ROWS,
    concurrency: 4,
    retries: 2
  },

  async started(this: MastodonImportServiceThis) {
    await this.broker.call('api.addRoute', {
      route: {
        path: '/api/mastodon-import',
        authorization: true,
        authentication: true,
        // CSV is sent as a JSON string; 1 MiB of CSV plus JSON escaping.
        bodyParsers: { json: { strict: true, limit: '2mb' } },
        aliases: {
          'POST /': 'mastodon-import.importCsv'
        }
      },
      toBottom: false
    });
  },

  actions: {
    importCsv: {
      params: {
        type: { type: 'enum', values: IMPORT_TYPES },
        csv: { type: 'string', max: MAX_IMPORT_CHARS }
      },
      async handler(this: MastodonImportServiceThis, ctx: MastodonImportContext) {
        const webId = ctx.meta.webId;
        if (!webId || webId === 'anon' || webId === 'system') {
          throw new MoleculerError('Authentication required', 401, 'UNAUTHORIZED');
        }
        await enforceUserRateLimit(ctx, 'mastodon_import', webId, this.logger);

        let parsed;
        try {
          parsed = parseMastodonCsv(ctx.params.type, ctx.params.csv, { maxRows: this.settings.maxRows });
        } catch (error) {
          throw new MoleculerError(
            (error as Error).message,
            400,
            (error as Error & { code?: string }).code || 'INVALID_CSV'
          );
        }

        return this.runImport(ctx, webId, parsed);
      }
    }
  },

  methods: {
    async runImport(
      this: MastodonImportServiceThis,
      ctx: MastodonImportContext,
      webId: string,
      parsed: ParsedMastodonCsv
    ) {
      const { type } = parsed;
      const state = await this.loadExistingState(ctx, webId, type);
      const claimed = new Set<string | undefined>();

      const results = await mapWithConcurrency(
        parsed.rows,
        this.settings.concurrency,
        async (row): Promise<RowResult> => {
          try {
            return await this.importRow(ctx, webId, type, row, state, claimed);
          } catch (error) {
            const reason = publicReason(error);
            this.logger.info('[mastodon-import] row failed', {
              type,
              line: row.line,
              reason,
              error: (error as Error)?.message
            });
            return { status: 'failed', reason };
          }
        }
      );

      const rows: { line: number; status: string }[] = parsed.rows.map((row, index) => ({
        line: row.line,
        value: row.account || row.domain,
        ...(results[index] as RowResult)
      }));
      const invalidRows = parsed.invalid
        .slice(0, MAX_INVALID_ROWS_REPORTED)
        .map(item => ({ line: item.line, status: 'invalid', reason: item.reason }));

      const counts: Record<string, number> = {};
      for (const row of rows) counts[row.status] = (counts[row.status] || 0) + 1;
      if (parsed.invalid.length > 0) counts.invalid = parsed.invalid.length;

      const trustEvaluationMode = resolveTrustEvalMode();
      return {
        type,
        total: parsed.totalRecords,
        processed: rows.length,
        duplicatesInFile: parsed.duplicates,
        truncated: parsed.truncated,
        maxRows: this.settings.maxRows,
        counts,
        invalidTotal: parsed.invalid.length,
        invalidRowsTruncated: parsed.invalid.length > invalidRows.length,
        ...(type === 'domain_blocks'
          ? {
              // Domain blocks are trust sources: they reject inbound activities only
              // when the server runs trust evaluation in enforce mode.
              trustEvaluationMode,
              domainBlocksEnforced: trustEvaluationMode === 'enforce'
            }
          : {}),
        rows: [...rows, ...invalidRows].sort((a, b) => a.line - b.line)
      };
    },

    /**
     * Reads what already exists once per import so rows can be skipped without
     * re-following, re-blocking or duplicating dashboard entries.
     */
    async loadExistingState(
      this: MastodonImportServiceThis,
      ctx: MastodonImportContext,
      webId: string,
      type: ImportType
    ) {
      const account = await ctx.call<{ username?: string } | null>('auth.account.findByWebId', { webId });
      const dataset = account?.username;
      if (!dataset) throw new MoleculerError('No local account', 404, 'ACCOUNT_NOT_FOUND');
      const actor = await ctx.call<Actor | null>(
        'activitypub.actor.get',
        { actorUri: webId, webId: 'system' },
        { meta: { dataset } }
      );
      if (!actor) throw new MoleculerError('Actor not found', 404, 'ACTOR_NOT_FOUND');

      const state: ImportState = { dataset, actor, existing: new Set(), domainBlocks: [] };

      if (type === 'blocks' || type === 'mutes') {
        const listed = await ctx.call<{ data?: SettingsItem[] } | null>('user-settings-api.list', { container: type });
        for (const item of listed?.data || []) {
          if (String(item?.subjectProtocol || '').toLowerCase() !== AP_PROTOCOL) continue;
          // Entries added by hand or by the dashboard CSV import may be @user@host handles. Handles and hosts
          // compare case-insensitively; an actor URI's path keeps its case (/users/Alice and /users/alice can be
          // two actors).
          const key = normalizeBlockSubject(String(item?.subjectCanonicalId || ''));
          if (key) state.existing.add(key);
        }
      } else if (type === 'following') {
        // Imported follows skip accounts on domains this person blocked.
        state.domainBlocks = await this.loadDomainBlocks(ctx, webId);
      } else if (type === 'domain_blocks') {
        const listed = await ctx.call<{ data?: SettingsItem[] } | null>('user-settings-api.list', {
          container: 'trust-sources'
        });
        for (const item of listed?.data || []) {
          if (item?.sourceType !== 'domain-blocklist') continue;
          const key = String(item?.source || '')
            .trim()
            .toLowerCase();
          if (key) state.existing.add(key);
        }
      }

      return state;
    },

    /**
     * The domain patterns of this person's enabled domain blocks (filter:actor),
     * or null when they cannot all be read. The sources are read in strict mode,
     * so one unreadable source makes the whole list unknown instead of silently
     * shorter; follow rows then fail closed with 'block_check_failed'. Reads are
     * retried with backoff first.
     */
    async loadDomainBlocks(this: MastodonImportServiceThis, ctx: MastodonImportContext, webId: string) {
      for (let attempt = 0; ; attempt += 1) {
        try {
          const sources = await loadEnabledTrustSources(ctx, webId, { strict: true });
          return sources
            .filter(
              item => scalar(item?.sourceType) === 'domain-blocklist' && scopesOf(item?.scopes).includes('filter:actor')
            )
            .map(item => String(scalar(item?.source) || ''));
        } catch (error) {
          if (attempt >= this.settings.retries) {
            this.logger.warn('[mastodon-import] domain blocks could not be read; not following anyone', {
              error: (error as Error).message
            });
            return null;
          }
          await sleep(jitteredDelay(attempt, 250, 2000));
        }
      }
    },

    /**
     * Runs one write, retrying transient failures with backoff. Each write is
     * retried on its own so a retry never repeats an earlier, successful step.
     *
     * `confirm` (optional) checks whether the write happened anyway; it runs
     * after any transient failure before deciding. A timed-out call is never
     * repeated, because it may still complete: unless `confirm` finds the
     * result, the row fails with the reason `timeout`.
     */
    async writeWithRetry<T>(
      this: MastodonImportServiceThis,
      fn: () => Promise<T>,
      { confirm }: { confirm?: () => Promise<boolean> } = {}
    ) {
      for (let attempt = 0; ; attempt += 1) {
        try {
          return await fn();
        } catch (error) {
          const timedOut = isRequestTimeout(error);
          if ((timedOut || isTransientError(error)) && confirm) {
            const done = await confirm().catch(() => false);
            if (done) return { confirmed: true };
          }
          if (timedOut) throw Object.assign(new Error('write timed out'), { publicReason: 'timeout' });
          if (!isTransientError(error) || attempt >= this.settings.retries) throw error;
          await sleep(jitteredDelay(attempt, 250, 2000));
        }
      }
    },

    async hasSettingsEntry(ctx: MastodonImportContext, container: string, actorUri: string) {
      const listed = await ctx.call<{ data?: SettingsItem[] } | null>('user-settings-api.list', { container });
      return (listed?.data || []).some(
        item => normalizeBlockSubject(String(item?.subjectCanonicalId || '')) === normalizeBlockSubject(actorUri)
      );
    },

    async hasDomainBlockSource(ctx: MastodonImportContext, domain: string) {
      const listed = await ctx.call<{ data?: SettingsItem[] } | null>('user-settings-api.list', {
        container: 'trust-sources'
      });
      return (listed?.data || []).some(
        item =>
          item?.sourceType === 'domain-blocklist' &&
          String(item?.source || '')
            .trim()
            .toLowerCase() === domain
      );
    },

    async importRow(
      this: MastodonImportServiceThis,
      ctx: MastodonImportContext,
      webId: string,
      type: ImportType,
      row: ImportRow,
      state: ImportState,
      claimed: Set<string | undefined>
    ) {
      if (type === 'domain_blocks') {
        if (state.existing.has(row.domain!) || claimed.has(row.domain)) return { status: 'already_present' };
        claimed.add(row.domain);
        await this.writeWithRetry(
          () =>
            ctx.call('user-settings-api.create', {
              container: 'trust-sources',
              data: {
                source: row.domain,
                sourceType: 'domain-blocklist',
                name: `Domain block: ${row.domain}`,
                description: 'Imported from a Mastodon export',
                enabled: true,
                weight: 1,
                scopes: ['label:actor', 'filter:actor']
              }
            }),
          { confirm: () => this.hasDomainBlockSource(ctx, row.domain!) }
        );
        return { status: SUCCESS_STATUS.domain_blocks };
      }

      const handleKey = normalizeBlockSubject(row.account);
      // A block's Settings entry can exist while its Block activity never went
      // out (an earlier import stopped in between), so blocks are resolved and
      // completed below instead of being skipped here.
      if (type !== 'blocks' && state.existing.has(handleKey)) return { status: 'already_present' };

      // Resolution retries transient network errors itself (fediverse-move.safeFetchJson).
      const { actorUri } = await ctx.call<{ actorUri: string }>('fediverse-move.resolveActor', {
        identifier: row.account,
        signAs: webId
      });
      if (actorUri === webId) return { status: 'skipped', reason: 'self' };

      const actorKey = normalizeBlockSubject(actorUri);
      if (claimed.has(actorKey)) return { status: 'already_present', actorUri };
      if (state.existing.has(actorKey) || state.existing.has(handleKey)) {
        claimed.add(actorKey);
        if (type !== 'blocks') return { status: 'already_present', actorUri };
        const posted = await this.ensureBlockActivity(ctx, webId, actorUri, state);
        return posted ? { status: SUCCESS_STATUS.blocks, actorUri } : { status: 'already_present', actorUri };
      }
      claimed.add(actorKey);

      if (type === 'following') return this.importFollow(ctx, webId, actorUri, state);
      if (type === 'blocks') return this.importBlock(ctx, webId, actorUri, state);
      return this.importMute(ctx, actorUri, row);
    },

    async importFollow(
      this: MastodonImportServiceThis,
      ctx: MastodonImportContext,
      webId: string,
      actorUri: string,
      state: ImportState
    ) {
      const { actor, dataset } = state;
      const following = await ctx.call(
        'activitypub.follow.isFollowing',
        { follower: webId, following: actorUri },
        { meta: { dataset } }
      );
      if (following) return { status: 'already_present', actorUri };

      const followPending = () =>
        this.hasRow(ctx, dataset, buildFollowLookupQuery, actor.outbox, actorUri, { pendingOnly: true });
      if (await followPending()) {
        return { status: 'already_present', reason: 'follow_pending', actorUri };
      }

      const block = await this.blockStateFor(ctx, state, actorUri);
      if (block) return { status: 'skipped', reason: block, actorUri };

      await this.writeWithRetry(
        () =>
          ctx.call('activitypub.outbox.post', {
            collectionUri: actor.outbox,
            '@context': 'https://www.w3.org/ns/activitystreams',
            type: 'Follow',
            actor: webId,
            object: actorUri,
            to: actorUri
          }),
        { confirm: followPending }
      );
      return { status: SUCCESS_STATUS.following, actorUri };
    },

    /**
     * Why an account must not be followed: 'blocked' (blocked collection or a
     * domain block), 'block_check_failed' when the blocks cannot be read (fail
     * closed), or null.
     */
    async blockStateFor(
      this: MastodonImportServiceThis,
      ctx: MastodonImportContext,
      state: ImportState,
      actorUri: string
    ) {
      if (!Array.isArray(state.domainBlocks)) return 'block_check_failed';
      const host = hostOf(actorUri);
      if (host && state.domainBlocks.some(source => domainPatternMatchesHost(source, host))) return 'blocked';
      if (await serverBlocks().isSuspended(actorUri)) return 'blocked';
      const blocked = blockedCollectionOf(state.actor);
      if (!normalizeHttpIri(blocked, { allowHttp: true })) return 'block_check_failed';
      try {
        return (await this.hasRow(ctx, state.dataset, buildBlockLookupQuery, blocked, actorUri)) ? 'blocked' : null;
      } catch (error) {
        this.logger.warn('[mastodon-import] block lookup failed', { error: (error as Error).message });
        return 'block_check_failed';
      }
    },

    async importBlock(
      this: MastodonImportServiceThis,
      ctx: MastodonImportContext,
      webId: string,
      actorUri: string,
      state: ImportState
    ) {
      await this.writeWithRetry(
        () =>
          ctx.call('user-settings-api.create', {
            container: 'blocks',
            data: { subjectCanonicalId: actorUri, subjectProtocol: AP_PROTOCOL }
          }),
        { confirm: () => this.hasSettingsEntry(ctx, 'blocks', actorUri) }
      );
      // With block enforcement on, the new Settings entry sends its own Block (user-settings-api's block sync,
      // idempotent on the blocked collection): posting another here would race it and send two. With it off,
      // Settings sends nothing, so the import does. An entry whose Block never went out (an import that stopped
      // in between) is completed by the reimport path above (ensureBlockActivity), either way.
      if (!isBlockEnforcementEnabled()) await this.ensureBlockActivity(ctx, webId, actorUri, state);
      return { status: SUCCESS_STATUS.blocks, actorUri };
    },

    /**
     * Sends the Block activity unless the account is already in the blocked
     * collection (activitypub.blocked fills it when the Block goes out).
     * Returns true when it sent one.
     */
    async ensureBlockActivity(
      this: MastodonImportServiceThis,
      ctx: MastodonImportContext,
      webId: string,
      actorUri: string,
      state: ImportState
    ) {
      const { actor, dataset } = state;
      const blockedCollection = blockedCollectionOf(actor);
      const alreadyInCollection = await this.hasRow(ctx, dataset, buildBlockLookupQuery, blockedCollection, actorUri);
      if (alreadyInCollection || !idOf(actor.outbox)) return false;
      await this.writeWithRetry(
        () =>
          ctx.call('activitypub.outbox.post', {
            collectionUri: actor.outbox,
            '@context': 'https://www.w3.org/ns/activitystreams',
            type: 'Block',
            actor: webId,
            object: actorUri,
            to: actorUri
          }),
        { confirm: () => this.hasRow(ctx, dataset, buildOutboxBlockLookupQuery, actor.outbox, actorUri) }
      );
      return true;
    },

    async importMute(this: MastodonImportServiceThis, ctx: MastodonImportContext, actorUri: string, row: ImportRow) {
      await this.writeWithRetry(
        () =>
          ctx.call('user-settings-api.create', {
            container: 'mutes',
            data: { subjectCanonicalId: actorUri, subjectProtocol: AP_PROTOCOL }
          }),
        { confirm: () => this.hasSettingsEntry(ctx, 'mutes', actorUri) }
      );
      // Mute entries have no "hide notifications" field; report when the file asked for false.
      return row.hideNotifications === false
        ? { status: SUCCESS_STATUS.mutes, actorUri, note: 'hide_notifications_not_supported' }
        : { status: SUCCESS_STATUS.mutes, actorUri };
    },

    async hasRow(
      ctx: MastodonImportContext,
      dataset: string,
      buildQuery: LookupQueryBuilder,
      collectionUri: unknown,
      objectUri: unknown,
      options?: FollowLookupOptions
    ) {
      const collection = normalizeHttpIri(collectionUri, { allowHttp: true });
      const object = normalizeHttpIri(objectUri, { allowHttp: true });
      if (!collection || !object) return false;
      const rows = await ctx.call('triplestore.query', {
        query: buildQuery(collection, object, options),
        webId: 'system',
        dataset
      });
      return Array.isArray(rows) && rows.length > 0;
    }
  }
};

// Moleculer's service loader reads the default export.
export default MastodonImportService;
