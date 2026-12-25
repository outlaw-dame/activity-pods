import crypto from 'crypto';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { retryWithBackoff } from '../utils/backoff.mts';
import { isPossibleFollowersCollectionUri } from '../utils/followers-collection-uri.mts';

/** A row of a SPARQL SELECT answer. */
type SparqlRow = Record<string, unknown> | null | undefined;
/** A projection change waiting for a rebuild to finish. */
interface Mutation {
  operation: string;
  itemUri: string;
}
/** An error, as the retry checks read it. */
interface CodedError {
  code?: unknown;
}
/** Something that can call Moleculer actions: a Context or the broker. */
interface Caller {
  call: <T = unknown>(action: string, params: object) => Promise<T>;
}
/** The parts of a Moleculer Context the event handlers and the actions use. */
interface FollowerServerBaseIndexContext extends Caller {
  params: { collectionUri: string; itemUri?: unknown; serverBaseUri: string };
}
/** The parts of the service the lifecycle handlers, the event handlers, the actions and the methods use. */
interface FollowerServerBaseIndexServiceThis {
  broker: Caller;
  logger: {
    debug: (message: string, detail: Record<string, unknown>) => void;
    warn: (message: string, detail: Record<string, unknown>) => void;
  };
  rebuilds: Map<string, Promise<number>>;
  pendingMutations: Map<string, Mutation[]>;
  dirtyCollections: Set<string>;
  readyCollections: Set<string>;
  stateUri: (collectionUri: string) => string;
  entryUri: (collectionUri: string, followerUri: string) => string;
  readBinding: (row: SparqlRow, key: string) => string | boolean | null;
  triQuery: (ctx: Caller, query: string) => Promise<unknown>;
  triUpdate: (ctx: Caller, query: string) => Promise<unknown>;
  queryAuthoritativeMembers: (ctx: Caller, collectionUri: string, followerUris: string[]) => Promise<Set<string>>;
  isReady: (ctx: Caller, collectionUri: string) => Promise<boolean>;
  ensureReady: (ctx: Caller, collectionUri: string) => Promise<number | undefined>;
  queryFollowerPage: (
    ctx: Caller,
    collectionUri: string,
    dataset: string | undefined,
    cursor: string | null
  ) => Promise<unknown>;
  renderProjectionEntry: (collectionUri: string, followerUri: string) => string | null;
  clearCollectionProjection: (ctx: Caller, collectionUri: string) => Promise<void>;
  insertProjectionEntries: (ctx: Caller, collectionUri: string, followerUris: string[]) => Promise<number>;
  rebuildCollection: (ctx: Caller, collectionUri: string) => Promise<number>;
  queueMutation: (collectionUri: string, mutation: Mutation) => void;
  drainPendingMutations: (ctx: Caller, collectionUri: string) => Promise<void>;
  handleCollectionMutation: (
    ctx: Caller,
    operation: string,
    collectionUriValue: unknown,
    itemUriValue: unknown
  ) => Promise<void>;
  applyMutation: (ctx: Caller, operation: string, collectionUri: string, followerUri: string) => Promise<void>;
  deleteEntries: (ctx: Caller, entries: string[]) => Promise<void>;
}

const APODS = 'http://activitypods.org/ns/core#';
const ENTRY_TYPE = 'apods:FollowerServerBaseIndexEntry';
const STATE_TYPE = 'apods:FollowerServerBaseIndexState';
const MEMBERSHIP_QUERY_MAX_ITEMS = 500;
const MEMBERSHIP_VALUES_MAX_CHARS = 64 * 1024;
const REBUILD_PAGE_SIZE = 500;
const REBUILD_INSERT_MAX_ITEMS = 250;
const REBUILD_INSERT_MAX_CHARS = 64 * 1024;
const MAX_HTTP_URI_LENGTH = 4096;

function sparqlLiteral(value: unknown) {
  return JSON.stringify(String(value));
}

function normalizeHttpUri(value: unknown) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > MAX_HTTP_URI_LENGTH) return null;
  try {
    const parsed = new URL(trimmed);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) return null;
    const normalized = parsed.toString();
    return normalized.length <= MAX_HTTP_URI_LENGTH ? normalized : null;
  } catch {
    return null;
  }
}

function normalizeServerBaseUri(value: unknown) {
  if (typeof value !== 'string' || !value || value.length > MAX_HTTP_URI_LENGTH) return null;
  try {
    const parsed = new URL(value);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) return null;
    if (parsed.search || parsed.hash || parsed.pathname !== '/') return null;
    return `${parsed.origin}/`;
  } catch {
    return null;
  }
}

function serverBaseUriForFollower(followerUri: unknown) {
  const normalized = normalizeHttpUri(followerUri);
  if (!normalized) return null;
  const parsed = new URL(normalized);
  return `${parsed.origin}/`;
}

function chunkByRenderedSize<T>(items: T[], render: (item: T) => string, maxItems: number, maxChars: number) {
  const batches: T[][] = [];
  let batch: T[] = [];
  let chars = 0;

  for (const item of items) {
    const rendered = render(item);
    const renderedLength = rendered.length + 1;
    if (batch.length > 0 && (batch.length >= maxItems || chars + renderedLength > maxChars)) {
      batches.push(batch);
      batch = [];
      chars = 0;
    }
    batch.push(item);
    chars += renderedLength;
  }
  if (batch.length > 0) batches.push(batch);
  return batches;
}

function chunkSparqlIris(items: string[]) {
  return chunkByRenderedSize(items, item => `<${item}>`, MEMBERSHIP_QUERY_MAX_ITEMS, MEMBERSHIP_VALUES_MAX_CHARS);
}

export const ActivityPubFollowerServerBaseIndexService = {
  name: 'activitypub.follower-server-base-index',
  dependencies: ['activitypub.collection', 'triplestore'],

  created(this: FollowerServerBaseIndexServiceThis) {
    this.rebuilds = new Map();
    this.pendingMutations = new Map();
    this.dirtyCollections = new Set();
    this.readyCollections = new Set();
  },

  async started(this: FollowerServerBaseIndexServiceThis) {
    this.readyCollections.clear();
    await this.triUpdate(
      this.broker,
      `
        PREFIX apods: <${APODS}>
        DELETE { ?state apods:ready true . }
        WHERE {
          ?state a ${STATE_TYPE} ;
                 apods:ready true .
        }
      `
    );
  },

  events: {
    'activitypub.collection.added': {
      async handler(this: FollowerServerBaseIndexServiceThis, ctx: FollowerServerBaseIndexContext) {
        await this.handleCollectionMutation(ctx, 'add', ctx.params?.collectionUri, ctx.params?.itemUri);
      }
    },
    'activitypub.collection.removed': {
      async handler(this: FollowerServerBaseIndexServiceThis, ctx: FollowerServerBaseIndexContext) {
        await this.handleCollectionMutation(ctx, 'remove', ctx.params?.collectionUri, ctx.params?.itemUri);
      }
    }
  },

  actions: {
    getForServerBaseUri: {
      params: {
        collectionUri: { type: 'string', min: 1 },
        serverBaseUri: { type: 'string', min: 1 }
      },
      async handler(this: FollowerServerBaseIndexServiceThis, ctx: FollowerServerBaseIndexContext) {
        const collectionUri = normalizeHttpUri(ctx.params.collectionUri);
        const serverBaseUri = normalizeServerBaseUri(ctx.params.serverBaseUri);
        if (!collectionUri || !serverBaseUri) return [];

        await this.ensureReady(ctx, collectionUri);

        const rows = await this.triQuery(
          ctx,
          `
            PREFIX apods: <${APODS}>
            SELECT ?entry ?followerUri
            WHERE {
              ?entry a ${ENTRY_TYPE} ;
                     apods:collectionUri ${sparqlLiteral(collectionUri)} ;
                     apods:serverBaseUri ${sparqlLiteral(serverBaseUri)} ;
                     apods:followerUri ?followerUri .
            }
          `
        );

        const candidates = (Array.isArray(rows) ? rows : [])
          .map((row: SparqlRow) => ({
            entry: this.readBinding(row, 'entry'),
            followerUri: normalizeHttpUri(this.readBinding(row, 'followerUri'))
          }))
          .filter(row => row.entry && row.followerUri) as { entry: string; followerUri: string }[];

        const authoritativeMembers = await this.queryAuthoritativeMembers(ctx, collectionUri, [
          ...new Set(candidates.map(candidate => candidate.followerUri))
        ]);
        const valid: string[] = [];
        const staleEntries: string[] = [];
        for (const candidate of candidates) {
          if (
            authoritativeMembers.has(candidate.followerUri) &&
            serverBaseUriForFollower(candidate.followerUri) === serverBaseUri
          ) {
            valid.push(candidate.followerUri);
          } else {
            staleEntries.push(candidate.entry);
          }
        }

        if (staleEntries.length > 0) {
          await this.deleteEntries(ctx, staleEntries).catch((error: unknown) => {
            this.logger.debug('[FollowerServerBaseIndex] stale-entry cleanup deferred', {
              collectionUri,
              error: error instanceof Error ? error.message : String(error)
            });
          });
        }

        return [...new Set(valid)];
      }
    },

    rebuild: {
      params: { collectionUri: { type: 'string', min: 1 } },
      async handler(this: FollowerServerBaseIndexServiceThis, ctx: FollowerServerBaseIndexContext) {
        const collectionUri = normalizeHttpUri(ctx.params.collectionUri);
        if (!collectionUri) return { rebuilt: false, count: 0 };
        const count = await this.rebuildCollection(ctx, collectionUri);
        return { rebuilt: true, count };
      }
    }
  },

  methods: {
    stateUri(collectionUri: string) {
      const digest = crypto.createHash('sha256').update(collectionUri).digest('hex').slice(0, 32);
      return `urn:activitypods:follower-server-base-state:${digest}`;
    },

    entryUri(collectionUri: string, followerUri: string) {
      const digest = crypto
        .createHash('sha256')
        .update(collectionUri)
        .update('\u0000')
        .update(followerUri)
        .digest('hex');
      return `urn:activitypods:follower-server-base-entry:${digest}`;
    },

    readBinding(row: SparqlRow, key: string) {
      const value = row?.[key];
      if (typeof value === 'string' || typeof value === 'boolean') return value;
      if (value && typeof value === 'object' && typeof (value as { value?: unknown }).value === 'string')
        return (value as { value: string }).value;
      return null;
    },

    async triQuery(ctx: Caller, query: string) {
      return retryWithBackoff(
        () => ctx.call('triplestore.query', { query, dataset: 'settings', webId: 'system', accept: MIME_TYPES.JSON }),
        {
          maxRetries: 2,
          baseDelayMs: 50,
          maxDelayMs: 500,
          retryIf: (error: unknown) =>
            Number((error as CodedError)?.code) === 429 || Number((error as CodedError)?.code) >= 500
        }
      );
    },

    async triUpdate(ctx: Caller, query: string) {
      return retryWithBackoff(() => ctx.call('triplestore.update', { query, dataset: 'settings', webId: 'system' }), {
        maxRetries: 2,
        baseDelayMs: 50,
        maxDelayMs: 500,
        retryIf: (error: unknown) =>
          Number((error as CodedError)?.code) === 429 || Number((error as CodedError)?.code) >= 500
      });
    },

    async queryAuthoritativeMembers(
      this: FollowerServerBaseIndexServiceThis,
      ctx: Caller,
      collectionUri: string,
      followerUris: string[]
    ) {
      if (followerUris.length === 0) return new Set<string>();
      const dataset = getDatasetFromUri(collectionUri);
      const authoritativeMembers = new Set<string>();

      for (const batch of chunkSparqlIris(followerUris)) {
        const values = batch.map(followerUri => `<${followerUri}>`).join(' ');
        const rows = await retryWithBackoff(
          () =>
            ctx.call('triplestore.query', {
              query: `
                PREFIX as: <https://www.w3.org/ns/activitystreams#>
                SELECT DISTINCT ?followerUri
                WHERE {
                  VALUES ?followerUri { ${values} }
                  <${collectionUri}> as:items ?followerUri .
                }
              `,
              dataset,
              webId: 'system',
              accept: MIME_TYPES.JSON
            }),
          {
            maxRetries: 2,
            baseDelayMs: 50,
            maxDelayMs: 500,
            retryIf: (error: unknown) =>
              Number((error as CodedError)?.code) === 429 || Number((error as CodedError)?.code) >= 500
          }
        );
        for (const row of (Array.isArray(rows) ? rows : []) as SparqlRow[]) {
          const followerUri = normalizeHttpUri(this.readBinding(row, 'followerUri'));
          if (followerUri) authoritativeMembers.add(followerUri);
        }
      }
      return authoritativeMembers;
    },

    async isReady(this: FollowerServerBaseIndexServiceThis, ctx: Caller, collectionUri: string) {
      if (this.dirtyCollections.has(collectionUri)) return false;
      if (this.readyCollections.has(collectionUri)) return true;
      const rows = await this.triQuery(
        ctx,
        `
          PREFIX apods: <${APODS}>
          SELECT ?ready
          WHERE {
            <${this.stateUri(collectionUri)}> a ${STATE_TYPE} ;
              apods:ready ?ready .
            FILTER(?ready = true)
          }
          LIMIT 1
        `
      );
      const ready = Array.isArray(rows) && rows.length > 0;
      if (ready) this.readyCollections.add(collectionUri);
      return ready;
    },

    async ensureReady(this: FollowerServerBaseIndexServiceThis, ctx: Caller, collectionUri: string) {
      const active = this.rebuilds.get(collectionUri);
      if (active) return active;
      if (await this.isReady(ctx, collectionUri)) return;
      return this.rebuildCollection(ctx, collectionUri);
    },

    async queryFollowerPage(ctx: Caller, collectionUri: string, dataset: string | undefined, cursor: string | null) {
      const cursorFilter = cursor ? `FILTER(STR(?followerUri) > ${sparqlLiteral(cursor)})` : '';
      return retryWithBackoff(
        () =>
          ctx.call('triplestore.query', {
            query: `
              PREFIX as: <https://www.w3.org/ns/activitystreams#>
              SELECT DISTINCT ?followerUri
              WHERE {
                <${collectionUri}> as:items ?followerUri .
                FILTER(isIRI(?followerUri))
                ${cursorFilter}
              }
              ORDER BY STR(?followerUri)
              LIMIT ${REBUILD_PAGE_SIZE}
            `,
            dataset,
            webId: 'system',
            accept: MIME_TYPES.JSON
          }),
        {
          maxRetries: 2,
          baseDelayMs: 50,
          maxDelayMs: 500,
          retryIf: (error: unknown) =>
            Number((error as CodedError)?.code) === 429 || Number((error as CodedError)?.code) >= 500
        }
      );
    },

    renderProjectionEntry(this: FollowerServerBaseIndexServiceThis, collectionUri: string, followerUri: string) {
      const serverBaseUri = serverBaseUriForFollower(followerUri);
      if (!serverBaseUri) return null;
      const entryUri = this.entryUri(collectionUri, followerUri);
      return (
        `<${entryUri}> a ${ENTRY_TYPE} ;\n` +
        `  apods:collectionUri ${sparqlLiteral(collectionUri)} ;\n` +
        `  apods:serverBaseUri ${sparqlLiteral(serverBaseUri)} ;\n` +
        `  apods:followerUri ${sparqlLiteral(followerUri)} .`
      );
    },

    async clearCollectionProjection(this: FollowerServerBaseIndexServiceThis, ctx: Caller, collectionUri: string) {
      const stateUri = this.stateUri(collectionUri);
      await this.triUpdate(
        ctx,
        `
          PREFIX apods: <${APODS}>
          DELETE {
            ?entry ?p ?o .
            <${stateUri}> ?stateP ?stateO .
          }
          WHERE {
            OPTIONAL {
              ?entry a ${ENTRY_TYPE} ;
                     apods:collectionUri ${sparqlLiteral(collectionUri)} ;
                     ?p ?o .
            }
            OPTIONAL { <${stateUri}> ?stateP ?stateO . }
          }
        `
      );
    },

    async insertProjectionEntries(
      this: FollowerServerBaseIndexServiceThis,
      ctx: Caller,
      collectionUri: string,
      followerUris: string[]
    ) {
      const entries = followerUris
        .map(followerUri => ({ followerUri, block: this.renderProjectionEntry(collectionUri, followerUri) }))
        .filter(entry => entry.block) as { followerUri: string; block: string }[];

      const batches = chunkByRenderedSize(
        entries,
        entry => entry.block,
        REBUILD_INSERT_MAX_ITEMS,
        REBUILD_INSERT_MAX_CHARS
      );
      for (const batch of batches) {
        const blocks = batch.map(entry => entry.block).join('\n');
        await this.triUpdate(
          ctx,
          `
            PREFIX apods: <${APODS}>
            INSERT DATA {
              ${blocks}
            }
          `
        );
      }
      return entries.length;
    },

    async rebuildCollection(this: FollowerServerBaseIndexServiceThis, ctx: Caller, collectionUri: string) {
      const active = this.rebuilds.get(collectionUri);
      if (active) return active;

      const promise = (async () => {
        const dataset = getDatasetFromUri(collectionUri);
        const stateUri = this.stateUri(collectionUri);
        let cursor: string | null = null;
        let projectedCount = 0;

        this.readyCollections.delete(collectionUri);
        await this.clearCollectionProjection(ctx, collectionUri);

        for (;;) {
          const rows = await this.queryFollowerPage(ctx, collectionUri, dataset, cursor);
          const pageRows = Array.isArray(rows) ? rows : [];
          if (pageRows.length === 0) break;

          const rawUris = pageRows
            .map((row: SparqlRow) => this.readBinding(row, 'followerUri'))
            .filter(Boolean) as string[];
          if (rawUris.length === 0) {
            throw new Error(
              `Follower server-base projection page for ${collectionUri} contained no usable cursor binding`
            );
          }

          const nextCursor = rawUris[rawUris.length - 1]!;
          if (cursor && nextCursor <= cursor) {
            throw new Error(`Follower server-base projection cursor did not advance for ${collectionUri}`);
          }

          const followers = rawUris.map(normalizeHttpUri).filter(Boolean) as string[];
          projectedCount += await this.insertProjectionEntries(ctx, collectionUri, followers);
          cursor = nextCursor;

          if (pageRows.length < REBUILD_PAGE_SIZE) break;
        }

        await this.drainPendingMutations(ctx, collectionUri);
        await this.triUpdate(
          ctx,
          `
            PREFIX apods: <${APODS}>
            DELETE { <${stateUri}> ?p ?o . }
            INSERT {
              <${stateUri}> a ${STATE_TYPE} ;
                apods:collectionUri ${sparqlLiteral(collectionUri)} ;
                apods:ready true .
            }
            WHERE { OPTIONAL { <${stateUri}> ?p ?o . } }
          `
        );
        await this.drainPendingMutations(ctx, collectionUri);
        this.dirtyCollections.delete(collectionUri);
        this.readyCollections.add(collectionUri);
        return projectedCount;
      })();

      this.rebuilds.set(collectionUri, promise);
      try {
        return await promise;
      } catch (error) {
        this.dirtyCollections.add(collectionUri);
        this.readyCollections.delete(collectionUri);
        throw error;
      } finally {
        this.rebuilds.delete(collectionUri);
      }
    },

    queueMutation(this: FollowerServerBaseIndexServiceThis, collectionUri: string, mutation: Mutation) {
      const queue = this.pendingMutations.get(collectionUri) || [];
      queue.push(mutation);
      this.pendingMutations.set(collectionUri, queue);
    },

    async drainPendingMutations(this: FollowerServerBaseIndexServiceThis, ctx: Caller, collectionUri: string) {
      while (true) {
        const queue = this.pendingMutations.get(collectionUri) || [];
        if (queue.length === 0) {
          this.pendingMutations.delete(collectionUri);
          return;
        }
        this.pendingMutations.set(collectionUri, []);
        for (const mutation of queue) {
          await this.applyMutation(ctx, mutation.operation, collectionUri, mutation.itemUri);
        }
      }
    },

    async handleCollectionMutation(
      this: FollowerServerBaseIndexServiceThis,
      ctx: Caller,
      operation: string,
      collectionUriValue: unknown,
      itemUriValue: unknown
    ) {
      const collectionUri = normalizeHttpUri(collectionUriValue);
      const itemUri = normalizeHttpUri(itemUriValue);
      if (!collectionUri || !itemUri) return;
      // Inbox, outbox, likes, ... can never have a followers owner: skip the per-item owner query.
      if (!isPossibleFollowersCollectionUri(collectionUri)) return;

      if (this.rebuilds.has(collectionUri)) {
        this.queueMutation(collectionUri, { operation, itemUri });
        return;
      }

      // Stay completely dormant for collections whose exact FEP index has never
      // been requested in this process. The first v2 query will rebuild from the
      // authoritative collection, so unsupported/non-FEP peers create no steady
      // mutation overhead here.
      if (!this.readyCollections.has(collectionUri)) return;

      let owner;
      try {
        owner = await ctx.call('activitypub.collection.getOwner', { collectionUri, collectionKey: 'followers' });
      } catch {
        return;
      }
      if (!owner) return;

      try {
        await this.applyMutation(ctx, operation, collectionUri, itemUri);
      } catch (error) {
        this.dirtyCollections.add(collectionUri);
        this.readyCollections.delete(collectionUri);
        this.logger.warn('[FollowerServerBaseIndex] projection mutation failed; collection marked dirty', {
          collectionUri,
          operation,
          error: error instanceof Error ? error.message : String(error)
        });
      }
    },

    async applyMutation(
      this: FollowerServerBaseIndexServiceThis,
      ctx: Caller,
      operation: string,
      collectionUri: string,
      followerUri: string
    ) {
      const entryUri = this.entryUri(collectionUri, followerUri);
      if (operation === 'remove') {
        await this.triUpdate(ctx, `DELETE WHERE { <${entryUri}> ?p ?o . }`);
        return;
      }
      const serverBaseUri = serverBaseUriForFollower(followerUri);
      if (!serverBaseUri) return;
      await this.triUpdate(
        ctx,
        `
          PREFIX apods: <${APODS}>
          DELETE { <${entryUri}> ?p ?o . }
          INSERT {
            <${entryUri}> a ${ENTRY_TYPE} ;
              apods:collectionUri ${sparqlLiteral(collectionUri)} ;
              apods:serverBaseUri ${sparqlLiteral(serverBaseUri)} ;
              apods:followerUri ${sparqlLiteral(followerUri)} .
          }
          WHERE { OPTIONAL { <${entryUri}> ?p ?o . } }
        `
      );
    },

    async deleteEntries(this: FollowerServerBaseIndexServiceThis, ctx: Caller, entries: string[]) {
      if (!entries.length) return;
      for (const batch of chunkSparqlIris(entries)) {
        const values = batch.map(entry => `<${entry}>`).join(' ');
        await this.triUpdate(
          ctx,
          `
            DELETE { ?entry ?p ?o . }
            WHERE {
              VALUES ?entry { ${values} }
              ?entry ?p ?o .
            }
          `
        );
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default ActivityPubFollowerServerBaseIndexService;
