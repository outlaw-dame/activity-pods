'use strict';

/**
 * Import of Mastodon export files (follows, blocks, mutes, blocked domains).
 *
 *   POST /api/mastodon-import  { type: 'following' | 'blocks' | 'mutes' | 'domain_blocks', csv: string }
 *
 * Each account address is resolved with WebFinger and its actor fetched fresh
 * (fediverse-move.resolveActor, SSRF-guarded), then the pod's existing
 * mechanisms are used:
 *   following      Follow through the outbox (skipped when already followed or pending)
 *   blocks         dashboard block entry (apods:Block) + Block activity, which the
 *                  activitypub.blocked service adds to the FEP-c648 blocked collection
 *   mutes          dashboard mute entry (apods:Mute), the source of the muted collection
 *   domain_blocks  per-user `domain-blocklist` trust source (as the Trust sources page does)
 *
 * The request is synchronous and bounded (row cap, concurrency, retries). The
 * settings page sends large files in chunks so each request stays short.
 */

const { MoleculerError } = require('moleculer').Errors;
const { retryWithBackoff } = require('../utils/backoff');
const { idOf, normalizeHttpIri, buildBlockLookupQuery, buildFollowLookupQuery } = require('../utils/fediverse-move');
const {
  IMPORT_TYPES,
  MAX_IMPORT_ROWS,
  MAX_IMPORT_CHARS,
  parseMastodonCsv,
  mapWithConcurrency
} = require('../utils/mastodon-csv');

const AP_PROTOCOL = 'ap';

const SUCCESS_STATUS = {
  following: 'followed',
  blocks: 'blocked',
  mutes: 'muted',
  domain_blocks: 'domain_blocked'
};

const isTransientError = error => {
  const status = Number(error?.status || error?.code);
  if (status === 429 || (status >= 500 && status < 600)) return true;
  const message = String(error?.message || '').toLowerCase();
  return ['timeout', 'econnreset', 'econnrefused', 'etimedout', 'socket hang up', 'network'].some(part =>
    message.includes(part)
  );
};

// Messages returned to the owner: short, no stack traces or remote bodies.
const publicReason = error => {
  const message = String(error?.message || 'failed');
  return message.length > 200 ? `${message.slice(0, 197)}...` : message;
};

module.exports = {
  name: 'mastodon-import',
  dependencies: ['api', 'fediverse-move', 'user-settings-api'],

  settings: {
    maxRows: MAX_IMPORT_ROWS,
    concurrency: 4,
    retries: 2
  },

  async started() {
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
      async handler(ctx) {
        const webId = ctx.meta.webId;
        if (!webId || webId === 'anon' || webId === 'system') {
          throw new MoleculerError('Authentication required', 401, 'UNAUTHORIZED');
        }

        let parsed;
        try {
          parsed = parseMastodonCsv(ctx.params.type, ctx.params.csv, { maxRows: this.settings.maxRows });
        } catch (error) {
          throw new MoleculerError(error.message, 400, error.code || 'INVALID_CSV');
        }

        return this.runImport(ctx, webId, parsed);
      }
    }
  },

  methods: {
    async runImport(ctx, webId, parsed) {
      const { type } = parsed;
      const state = await this.loadExistingState(ctx, webId, type);
      const claimed = new Set();

      const results = await mapWithConcurrency(parsed.rows, this.settings.concurrency, async row => {
        try {
          return await this.importRow(ctx, webId, type, row, state, claimed);
        } catch (error) {
          return { status: 'failed', reason: publicReason(error) };
        }
      });

      const rows = parsed.rows.map((row, index) => ({
        line: row.line,
        value: row.account || row.domain,
        ...results[index]
      }));
      const invalidRows = parsed.invalid.map(item => ({ line: item.line, status: 'invalid', reason: item.reason }));

      const counts = {};
      for (const row of [...rows, ...invalidRows]) counts[row.status] = (counts[row.status] || 0) + 1;

      return {
        type,
        total: parsed.totalRecords,
        processed: rows.length,
        duplicatesInFile: parsed.duplicates,
        truncated: parsed.truncated,
        maxRows: this.settings.maxRows,
        counts,
        rows: [...rows, ...invalidRows].sort((a, b) => a.line - b.line)
      };
    },

    /**
     * Reads what already exists once per import so rows can be skipped without
     * re-following, re-blocking or duplicating dashboard entries.
     */
    async loadExistingState(ctx, webId, type) {
      const account = await ctx.call('auth.account.findByWebId', { webId });
      const dataset = account?.username;
      if (!dataset) throw new MoleculerError('No local account', 404, 'ACCOUNT_NOT_FOUND');
      const actor = await ctx.call(
        'activitypub.actor.get',
        { actorUri: webId, webId: 'system' },
        { meta: { dataset } }
      );
      if (!actor) throw new MoleculerError('Actor not found', 404, 'ACTOR_NOT_FOUND');

      const state = { dataset, actor, existing: new Set() };

      if (type === 'blocks' || type === 'mutes') {
        const listed = await ctx.call('user-settings-api.list', { container: type });
        for (const item of listed?.data || []) {
          if (String(item?.subjectProtocol || '').toLowerCase() !== AP_PROTOCOL) continue;
          // Entries added by hand or by the dashboard CSV import may be @user@host handles.
          const key = String(item?.subjectCanonicalId || '')
            .trim()
            .replace(/^@/u, '')
            .toLowerCase();
          if (key) state.existing.add(key);
        }
      } else if (type === 'domain_blocks') {
        const listed = await ctx.call('user-settings-api.list', { container: 'trust-sources' });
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
     * Retries one write with backoff on transient failures. Each write is
     * retried on its own so a retry never repeats an earlier, successful step.
     */
    withRetry(fn) {
      return retryWithBackoff(fn, {
        maxRetries: this.settings.retries,
        baseDelayMs: 250,
        maxDelayMs: 2000,
        retryIf: isTransientError
      });
    },

    async importRow(ctx, webId, type, row, state, claimed) {
      if (type === 'domain_blocks') {
        if (state.existing.has(row.domain) || claimed.has(row.domain)) return { status: 'already_present' };
        claimed.add(row.domain);
        await this.withRetry(() =>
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
          })
        );
        return { status: SUCCESS_STATUS.domain_blocks };
      }

      const handleKey = row.account.toLowerCase();
      if (state.existing.has(handleKey)) return { status: 'already_present' };

      // Resolution retries transient network errors itself (fediverse-move.safeFetchJson).
      const { actorUri } = await ctx.call('fediverse-move.resolveActor', { identifier: row.account, signAs: webId });
      if (actorUri === webId) return { status: 'skipped', reason: 'self' };

      const actorKey = actorUri.toLowerCase();
      if (state.existing.has(actorKey) || claimed.has(actorKey)) return { status: 'already_present', actorUri };
      claimed.add(actorKey);

      if (type === 'following') return this.importFollow(ctx, webId, actorUri, state);
      if (type === 'blocks') return this.importBlock(ctx, webId, actorUri, state);
      return this.importMute(ctx, actorUri, row);
    },

    async importFollow(ctx, webId, actorUri, state) {
      const { actor, dataset } = state;
      const following = await ctx.call(
        'activitypub.follow.isFollowing',
        { follower: webId, following: actorUri },
        { meta: { dataset } }
      );
      if (following) return { status: 'already_present', actorUri };

      if (await this.hasRow(ctx, dataset, buildFollowLookupQuery, actor.outbox, actorUri, { pendingOnly: true })) {
        return { status: 'already_present', reason: 'follow_pending', actorUri };
      }

      await this.withRetry(() =>
        ctx.call('activitypub.outbox.post', {
          collectionUri: actor.outbox,
          '@context': 'https://www.w3.org/ns/activitystreams',
          type: 'Follow',
          actor: webId,
          object: actorUri,
          to: actorUri
        })
      );
      return { status: SUCCESS_STATUS.following, actorUri };
    },

    async importBlock(ctx, webId, actorUri, state) {
      const { actor, dataset } = state;
      await this.withRetry(() =>
        ctx.call('user-settings-api.create', {
          container: 'blocks',
          data: { subjectCanonicalId: actorUri, subjectProtocol: AP_PROTOCOL }
        })
      );

      const alreadyInCollection = await this.hasRow(ctx, dataset, buildBlockLookupQuery, actor.blocked, actorUri);
      if (!alreadyInCollection && idOf(actor.outbox)) {
        await this.withRetry(() =>
          ctx.call('activitypub.outbox.post', {
            collectionUri: actor.outbox,
            '@context': 'https://www.w3.org/ns/activitystreams',
            type: 'Block',
            actor: webId,
            object: actorUri,
            to: actorUri
          })
        );
      }
      return { status: SUCCESS_STATUS.blocks, actorUri };
    },

    async importMute(ctx, actorUri, row) {
      await this.withRetry(() =>
        ctx.call('user-settings-api.create', {
          container: 'mutes',
          data: { subjectCanonicalId: actorUri, subjectProtocol: AP_PROTOCOL }
        })
      );
      // Mute entries have no "hide notifications" field; report when the file asked for false.
      return row.hideNotifications === false
        ? { status: SUCCESS_STATUS.mutes, actorUri, note: 'hide_notifications_not_supported' }
        : { status: SUCCESS_STATUS.mutes, actorUri };
    },

    async hasRow(ctx, dataset, buildQuery, collectionUri, objectUri, options) {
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
