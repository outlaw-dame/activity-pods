// Pod-side block enforcement. A block used to be recorded only: activitypub.blocked adds the owner's Block
// activities to the FEP-c648 blocked collection, and nothing else happened. This service makes it bite:
//
//  - When the owner blocks an actor (any Block through the owner's outbox), the actor is removed from the
//    owner's followers, and if the owner follows the actor (or has a Follow pending), that Follow is undone
//    with an Undo(Follow) through the outbox (Mastodon semantics: a block breaks both directions).
//    Undo(Block) restores nothing. Blocks made before this ran (or while it was switched off) are applied
//    once at startup (runFollowBackfill, behind a migration marker).
//  - isBlocked / filterRecipients / blockedByOwner: per owner, the set of blocked actors (one query, cached
//    for a short while, an empty set for the many owners who block nobody) or, for an owner with very many
//    blocks, one query per batch of actors. Dropped as soon as the owner blocks or unblocks (broadcast to
//    every node). middlewares/block-enforcement.mts uses it to drop inbound activities from blocked actors
//    (and activities carrying their posts) on every path that stores an activity for a recipient, to leave
//    blocked actors out of the owner's own deliveries, and to answer signed GETs from them with a 404.
//  - rejectFollow: a Follow of the owner from a blocked actor is answered with a Reject (once per Follow).
//  - blockFromSettings / unblockFromSettings: an ActivityPub entry added to (removed from) the dashboard
//    "blocks" list sends the Block (its Undo) through the owner's outbox, so all of the above runs. The
//    subject is resolved to the actor's own id (lib/actor-resolver.mts: https only, public hosts only, 8 s).
//
// On by default; POD_BLOCK_ENFORCEMENT=false turns it all off (the blocked collection is still recorded).
import { ActivitiesHandlerMixin, ACTIVITY_TYPES } from '@semapps/activitypub';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { sanitizeSparqlQuery, sanitizeSparqlUri } from '@semapps/triplestore';
import {
  INVALIDATE_EVENT,
  boundedMap,
  errorMessage,
  hasType,
  authorsOfObject as authorsCarriedBy,
  idOf,
  innerObjectToDereference,
  isEnabled,
  isHttpUri,
  isObject,
  sameOrigin,
  sameUri,
  typesOf,
  uriVariants,
  warnThrottled,
  ACTOR_TYPES
} from '../lib/block-enforcement.mts';
import { DEFAULT_TIMEOUT_MS, resolveActorUri, type ResolvedActor } from '../lib/actor-resolver.mts';

/** An activity, an actor or an account, as the handlers read them. */
type ApObject = Record<string, unknown>;
/** A row of a SPARQL SELECT answer. */
type SparqlRow = Record<string, { value?: string } | undefined> | null | undefined;
/** Fetches a resource for an activity matcher. */
type Fetcher = (resourceUri: string) => Promise<unknown>;
/** What the cache keeps per owner (see ownerSummary). */
interface OwnerSummary {
  exists: boolean;
  actors: Set<string> | null;
}
/** A cached answer. */
interface CacheEntry {
  value: unknown;
  owner: string | null;
  weight: number;
  expiresAt: number;
}
/** What severFollows did. */
interface SeverResult {
  removedFollower: boolean;
  undoneFollow: boolean;
}
/** A blocks entry of the owner's Settings, as the Settings actions take it. */
interface SettingsEntryParams {
  ownerUri: string;
  subjectCanonicalId: string;
  subjectProtocol?: string;
  subjectActorUri?: string;
}
/** What filterRecipients takes. */
interface FilterRecipientsParams {
  actorUri?: string;
  actorUris?: string[];
  objectUri?: string;
  recipients: string[];
}
/** Something that can call Moleculer actions: a Context or the broker. */
interface Caller {
  call: <T = unknown>(action: string, params?: object, opts?: object) => Promise<T>;
}
/** The parameters of the actions and of the event. */
interface BlockEnforcementParams extends SettingsEntryParams, FilterRecipientsParams {
  direction?: 'block' | 'unblock';
  actorUri: string;
  actorUris: string[];
  fresh?: boolean;
  activity: ApObject;
  subject: string;
  force?: boolean;
}
/** The parts of a Moleculer Context the actions, the event handler, the activity handlers and the methods use. */
interface BlockEnforcementContext extends Caller {
  params: BlockEnforcementParams;
  broadcast: (event: string, payload: object) => Promise<unknown>;
}
/** blocked-list-members.among */
interface ListedAnswer {
  lists: number;
  blocked: string[];
  settled: boolean;
}
/** What a check found, and why it could not see everything (null when it did). */
interface CheckedAmong {
  blocked: Set<string>;
  failure: unknown;
}
/** The parts of the service the lifecycle handlers, the actions, the handlers and the methods use. */
interface BlockEnforcementServiceThis {
  settings: {
    cacheTtlMs: number;
    cacheMaxEntries: number;
    summaryMaxActors: number;
    filterConcurrency: number;
    backfillMaxPerOwner: number;
    resolveTimeoutMs: number;
    baseUrl: string | null;
  };
  broker: Caller & { waitForServices: (names: string[], timeout: number) => Promise<unknown> };
  logger: {
    info: (message: string, detail?: unknown) => void;
    warn: (message: string, detail?: unknown) => void;
  };
  blockCache: Map<string, CacheEntry>;
  blockCacheWeight: number;
  blockCacheGeneration: number;
  recentRejects: Map<string, number>;
  actorResolver: typeof resolveActorUri;
  followBackfill: Promise<unknown> | null;
  cacheGet: (key: string) => unknown;
  cacheSet: (key: string, value: unknown, options?: { owner?: string | null; weight?: number }) => void;
  dropCachedOwner: (ownerUri: string) => void;
  invalidateOwner: (ctx: BlockEnforcementContext, ownerUri: unknown) => Promise<void>;
  listBlockedActors: (ctx: Caller, ownerUri: string, options: { limit: number; offset?: number }) => Promise<string[]>;
  ownerSummary: (ctx: Caller, ownerUri: string) => Promise<OwnerSummary>;
  queryBlockedAmong: (ctx: Caller, ownerUri: string, candidates: string[]) => Promise<Set<string>>;
  checkAmong: (
    ctx: Caller,
    ownerUri: string,
    candidates: string[] | null | undefined,
    options?: { fresh?: boolean }
  ) => Promise<CheckedAmong>;
  blockedAmong: (
    ctx: Caller,
    ownerUri: string,
    candidates: string[] | null | undefined,
    options?: { fresh?: boolean }
  ) => Promise<Set<string>>;
  namedAmong: (ctx: Caller, ownerUri: string, valid: string[], summary: OwnerSummary | null) => Promise<Set<string>>;
  listedAmong: (ctx: Caller, ownerUri: string, ids: string[], fresh: boolean) => Promise<ListedAnswer>;
  isBlockedBy: (ctx: Caller, ownerUri: string, actorUri: string, options?: { fresh?: boolean }) => Promise<boolean>;
  filterBlockingRecipients: (
    ctx: Caller,
    params: FilterRecipientsParams
  ) => Promise<{ blocked: string[]; unknown: string[] }>;
  authorsOfObject: (ctx: Caller, objectUri: string, ownerUri: string) => Promise<string[]>;
  fetchedObjectAuthors: (object: ApObject, fetchedUri: string, depth: number) => string[];
  innerObjectToDereference: (activity: unknown) => string | null;
  fetchObject: (ctx: Caller, objectUri: string, ownerUri: string) => Promise<unknown>;
  undoesBlock: (activity: ApObject, fetcher?: Fetcher) => Promise<boolean>;
  getOwnerActor: (ctx: Caller, ownerUri: string) => Promise<ApObject | null>;
  postToOutbox: (ctx: Caller, ownerUri: string, outboxUri: unknown, activity: ApObject) => Promise<unknown>;
  collectionIncludes: (ctx: Caller, ownerUri: string, collectionUri: unknown, itemUri: string) => Promise<boolean>;
  findPendingFollowId: (ctx: Caller, ownerUri: string, outboxUri: unknown, targetUri: string) => Promise<string | null>;
  severFollows: (
    ctx: Caller,
    ownerUri: string,
    blockedUri: string,
    options?: { awaitUndo?: boolean }
  ) => Promise<SeverResult>;
  rejectFollowFrom: (ctx: Caller, ownerUri: string, followActivity: ApObject) => Promise<Record<string, unknown>>;
  followBackfillDone: (ctx: Caller) => Promise<boolean>;
  clearFollowBackfillMarker: (ctx: Caller) => Promise<void>;
  runFollowBackfill: (caller: Caller, options?: { force?: boolean }) => Promise<Record<string, unknown>>;
  isActivityPubSubject: (subjectProtocol: unknown) => boolean;
  resolveSubject: (subject: unknown) => Promise<ResolvedActor | null>;
  resolveSubjectActorUri: (
    ctx: Caller,
    subjectCanonicalId: string,
    subjectActorUri: string | undefined
  ) => Promise<string | null>;
  resolveForSettings: (ctx: Caller, params: SettingsEntryParams) => Promise<string | null>;
  findActiveBlockIds: (ctx: Caller, ownerUri: string, actorUri: string) => Promise<string[]>;
  blockFromSettingsEntry: (ctx: Caller, params: SettingsEntryParams) => Promise<Record<string, unknown>>;
  unblockFromSettingsEntry: (ctx: Caller, params: SettingsEntryParams) => Promise<Record<string, unknown>>;
}

const AS_CONTEXT = 'https://www.w3.org/ns/activitystreams';
const BLOCKED_PREDICATE = 'https://purl.archive.org/socialweb/blocked#blocked';
/** A block the owner keeps private (a Settings blocks entry, never in the collection): its enforcement value. */
const PRIVATE_ENFORCEMENT = 'private';
const COMPLETED_PREDICATE = 'http://activitypods.org/ns/core#completed';
const FOLLOW_BACKFILL_MARKER = 'urn:activitypods:migration:block-enforcement-follows-v1';
const AP_SUBJECT_PROTOCOLS = new Set(['ap', 'activitypub']);
const SYSTEM = { meta: { webId: 'system', dataset: undefined } };

const DEFAULT_CACHE_TTL_MS = 60 * 1000;
const DEFAULT_CACHE_MAX_ENTRIES = 50000;
// Owners with at most this many blocked actors keep the whole set in the cache; above it, one query per batch.
const DEFAULT_SUMMARY_MAX_ACTORS = 2000;
const QUERY_BATCH_SIZE = 100;
const DEFAULT_FILTER_CONCURRENCY = 8;
const OBJECT_FETCH_TIMEOUT_MS = 8000;
// Activities whose object, given by id, is fetched too when an Announce names the activity by id.
const REJECT_DEDUPE_TTL_MS = 10 * 60 * 1000;
const REJECT_DEDUPE_MAX = 10000;
const BACKFILL_PAGE_SIZE = 200;
const DEFAULT_BACKFILL_MAX_PER_OWNER = 10000;
const BACKFILL_WAIT_FOR_SERVICES_MS = 10 * 60 * 1000;

function positiveInteger(raw: string | undefined, fallback: number) {
  return /^[1-9]\d*$/u.test(String(raw || '')) ? Number(raw) : fallback;
}

// The pod (dataset) a local actor URI belongs to.
function datasetOf(actorUri: string) {
  const dataset = getDatasetFromUri(actorUri);
  if (!dataset) throw new Error(`No pod dataset for ${actorUri}`);
  return dataset;
}

/** <pod>/data/, where the owner's Settings entries are. */
function dataContainerOf(ownerUri: string) {
  const base = new URL(ownerUri);
  base.hash = '';
  return `${base.toString().replace(/\/?$/u, '/')}data/`;
}

function iriList(uris: string[]) {
  return uris.map(uri => `<${sanitizeSparqlUri(uri)}>`).join(' ');
}

function withTimeout<T>(promise: Promise<T>, ms: number, label: string) {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    promise,
    new Promise<never>((resolve, reject) => {
      timer = setTimeout(() => reject(new Error(`${label} timed out`)), ms);
      if (typeof timer.unref === 'function') timer.unref();
    })
  ]).finally(() => clearTimeout(timer));
}

function rowValues(rows: unknown, name: string) {
  return ((Array.isArray(rows) ? rows : []) as SparqlRow[]).map(row => row?.[name]?.value).filter(Boolean) as string[];
}

export const ActivityPubBlockEnforcementService = {
  name: 'activitypub.block-enforcement',
  mixins: [ActivitiesHandlerMixin],
  settings: {
    cacheTtlMs: positiveInteger(process.env.POD_BLOCK_ENFORCEMENT_CACHE_TTL_MS, DEFAULT_CACHE_TTL_MS),
    cacheMaxEntries: positiveInteger(process.env.POD_BLOCK_ENFORCEMENT_CACHE_MAX_ENTRIES, DEFAULT_CACHE_MAX_ENTRIES),
    summaryMaxActors: DEFAULT_SUMMARY_MAX_ACTORS,
    filterConcurrency: DEFAULT_FILTER_CONCURRENCY,
    backfillMaxPerOwner: positiveInteger(
      process.env.POD_BLOCK_ENFORCEMENT_BACKFILL_MAX_PER_OWNER,
      DEFAULT_BACKFILL_MAX_PER_OWNER
    ),
    resolveTimeoutMs: DEFAULT_TIMEOUT_MS,
    baseUrl: process.env.SEMAPPS_HOME_URL || null
  },
  dependencies: ['activitypub.blocked', 'activitypub.follow', 'activitypub.outbox', 'triplestore'],
  created(this: BlockEnforcementServiceThis) {
    // One LRU map for every cached answer, capped by weight (an owner's set weighs one per actor):
    //   o:<owner>          { exists, actors: Set | null }   (null: too many blocks to keep, ask per batch)
    //   p:<owner>\n<actor>  boolean                         (owners whose set is not kept)
    //   a:<object>         [author URIs]                     (Announced objects given by id only)
    this.blockCache = new Map();
    this.blockCacheWeight = 0;
    // Bumped on every invalidation, so that a check started before a block or unblock is not cached after it.
    this.blockCacheGeneration = 0;
    // <owner>\n<follow id> -> expiry: one Reject per Follow.
    this.recentRejects = new Map();
    this.actorResolver = resolveActorUri;
  },
  started(this: BlockEnforcementServiceThis) {
    // Off the startup path: a large Pod cell may take a while, and nothing waits for it.
    // Every node runs it; it is idempotent, and the marker stops it once one run has completed.
    this.followBackfill = isEnabled()
      ? this.broker
          .waitForServices(['auth.account', 'activitypub.collection', 'ldp.resource'], BACKFILL_WAIT_FOR_SERVICES_MS)
          .then(() => this.runFollowBackfill(this.broker))
          .catch((error: unknown) => {
            this.logger.warn('[block-enforcement] follow backfill stopped; it runs again at the next startup', {
              error: errorMessage(error)
            });
          })
      : null;
  },
  actions: {
    isBlocked: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        actorUri: { type: 'string', min: 1 },
        fresh: { type: 'boolean', optional: true }
      },
      async handler(this: BlockEnforcementServiceThis, ctx: BlockEnforcementContext) {
        const { ownerUri, actorUri, fresh } = ctx.params;
        return this.isBlockedBy(ctx, ownerUri, actorUri, { fresh: fresh === true });
      }
    },
    /**
     * Which recipients (local owners) blocked one of actorUris, or the author of objectUri (an Announced
     * object given by id: fetched only for recipients who block someone), and which of them could not be checked.
     */
    filterRecipients: {
      visibility: 'public',
      params: {
        actorUri: { type: 'string', min: 1, optional: true },
        actorUris: { type: 'array', items: 'string', optional: true },
        objectUri: { type: 'string', min: 1, optional: true },
        recipients: { type: 'array', items: 'string' }
      },
      async handler(this: BlockEnforcementServiceThis, ctx: BlockEnforcementContext) {
        return this.filterBlockingRecipients(ctx, ctx.params);
      }
    },
    /**
     * Which of actorUris the local actor ownerUri blocked (an empty list for anyone else), and which of them could
     * not be checked.
     */
    blockedByOwner: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        actorUris: { type: 'array', items: 'string' }
      },
      async handler(this: BlockEnforcementServiceThis, ctx: BlockEnforcementContext) {
        const { ownerUri, actorUris } = ctx.params;
        const { blocked, failure } = await this.checkAmong(ctx, ownerUri, actorUris);
        return {
          blocked: actorUris.filter(uri => blocked.has(uri)),
          unknown: failure ? actorUris.filter(uri => !blocked.has(uri)) : []
        };
      }
    },
    rejectFollow: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        activity: 'object'
      },
      async handler(this: BlockEnforcementServiceThis, ctx: BlockEnforcementContext) {
        return this.rejectFollowFrom(ctx, ctx.params.ownerUri, ctx.params.activity);
      }
    },
    invalidate: {
      visibility: 'public',
      params: { ownerUri: { type: 'string', min: 1 } },
      async handler(this: BlockEnforcementServiceThis, ctx: BlockEnforcementContext) {
        await this.invalidateOwner(ctx, ctx.params.ownerUri);
      }
    },
    /** What a Settings subject (handle or URI) names: { actorUri, verified } or null. */
    resolveSubject: {
      visibility: 'public',
      params: { subject: { type: 'string', min: 1 } },
      async handler(this: BlockEnforcementServiceThis, ctx: BlockEnforcementContext) {
        const result = await this.resolveSubject(ctx.params.subject);
        return result ? { actorUri: result.actorUri, verified: result.verified === true } : null;
      }
    },
    blockFromSettings: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        subjectCanonicalId: { type: 'string', min: 1 },
        subjectProtocol: { type: 'string', optional: true },
        subjectActorUri: { type: 'string', optional: true }
      },
      async handler(this: BlockEnforcementServiceThis, ctx: BlockEnforcementContext) {
        return this.blockFromSettingsEntry(ctx, ctx.params);
      }
    },
    /**
     * A private block was added to (removed from) Settings: the check reads it from now on, and a new one cuts the
     * follows between the two. No Block or Undo of one is sent; the owner's own follow ends as any unfollow does.
     */
    applyPrivateBlock: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        direction: { type: 'enum', values: ['block', 'unblock'] },
        actorUri: { type: 'string', optional: true }
      },
      async handler(this: BlockEnforcementServiceThis, ctx: BlockEnforcementContext) {
        const { ownerUri, actorUri } = ctx.params;
        await this.invalidateOwner(ctx, ownerUri);
        if (ctx.params.direction !== 'block' || !isEnabled()) return null;
        if (!isHttpUri(actorUri) || sameUri(actorUri, ownerUri)) return null;
        return this.severFollows(ctx, ownerUri, actorUri);
      }
    },
    unblockFromSettings: {
      visibility: 'public',
      params: {
        ownerUri: { type: 'string', min: 1 },
        subjectCanonicalId: { type: 'string', min: 1 },
        subjectProtocol: { type: 'string', optional: true },
        subjectActorUri: { type: 'string', optional: true }
      },
      async handler(this: BlockEnforcementServiceThis, ctx: BlockEnforcementContext) {
        return this.unblockFromSettingsEntry(ctx, ctx.params);
      }
    },
    /** Apply every recorded Block to follows again (idempotent). Runs once at startup on its own. */
    backfillFollows: {
      visibility: 'public',
      params: { force: { type: 'boolean', optional: true } },
      async handler(this: BlockEnforcementServiceThis, ctx: BlockEnforcementContext) {
        return this.runFollowBackfill(ctx, { force: ctx.params.force === true });
      }
    }
  },
  events: {
    [INVALIDATE_EVENT](this: BlockEnforcementServiceThis, ctx: BlockEnforcementContext) {
      const ownerUri = ctx.params && ctx.params.ownerUri;
      if (typeof ownerUri === 'string') this.dropCachedOwner(ownerUri);
    }
  },
  activities: {
    // Runs after activitypub.blocked (priority 10) has added the Block to the blocked collection.
    enforceBlock: {
      priority: 20,
      async match(activity: ApObject) {
        return { match: hasType(activity, ACTIVITY_TYPES.BLOCK), dereferencedActivity: activity };
      },
      async onEmit(
        this: BlockEnforcementServiceThis,
        ctx: BlockEnforcementContext,
        activity: ApObject,
        emitterUri: string
      ) {
        // Never throw: an error here would make the outbox delete the Block it just stored.
        try {
          await this.invalidateOwner(ctx, emitterUri);
          if (!isEnabled()) {
            // This Block severs nothing now: have the next startup with enforcement on apply it.
            await this.clearFollowBackfillMarker(ctx);
            return;
          }
          const blockedUri = idOf(activity && activity.object);
          if (!isHttpUri(blockedUri) || sameUri(blockedUri, emitterUri)) return;
          // This runs inside the outbox's processOutbox job: the Undo(Follow) is not awaited (its own
          // processOutbox job would wait for a free slot held by this one).
          await this.severFollows(ctx, emitterUri, blockedUri, { awaitUndo: false });
        } catch (error) {
          this.logger.warn('[block-enforcement] could not apply a block to follows', {
            ownerUri: emitterUri,
            blockId: idOf(activity),
            error: errorMessage(error)
          });
        }
      }
    },
    // Unblocking only drops the cached answers: nothing that the block removed is restored.
    invalidateOnUndoBlock: {
      priority: 20,
      async match(this: BlockEnforcementServiceThis, activity: ApObject, fetcher?: Fetcher) {
        return { match: await this.undoesBlock(activity, fetcher), dereferencedActivity: activity };
      },
      async onEmit(
        this: BlockEnforcementServiceThis,
        ctx: BlockEnforcementContext,
        activity: ApObject,
        emitterUri: string
      ) {
        try {
          await this.invalidateOwner(ctx, emitterUri);
        } catch (error) {
          this.logger.warn('[block-enforcement] could not drop cached block state', {
            ownerUri: emitterUri,
            error: errorMessage(error)
          });
        }
      }
    }
  },
  methods: {
    // ------------------------------------------------------------------------------------------------ cache
    cacheGet(this: BlockEnforcementServiceThis, key: string) {
      const entry = this.blockCache.get(key);
      if (!entry) return undefined;
      this.blockCache.delete(key);
      if (entry.expiresAt <= Date.now()) {
        this.blockCacheWeight -= entry.weight;
        return undefined;
      }
      // Most recently used last: eviction takes the first.
      this.blockCache.set(key, entry);
      return entry.value;
    },
    cacheSet(
      this: BlockEnforcementServiceThis,
      key: string,
      value: unknown,
      { owner = null, weight = 1 }: { owner?: string | null; weight?: number } = {}
    ) {
      const previous = this.blockCache.get(key);
      if (previous) {
        this.blockCache.delete(key);
        this.blockCacheWeight -= previous.weight;
      }
      const max = this.settings.cacheMaxEntries;
      // An entry heavier than the whole cache is not kept (an owner set is capped well below it).
      if (weight > max) return;
      this.blockCache.set(key, { value, owner, weight, expiresAt: Date.now() + this.settings.cacheTtlMs });
      this.blockCacheWeight += weight;
      while (this.blockCacheWeight > max && this.blockCache.size > 0) {
        const [oldestKey, oldest] = this.blockCache.entries().next().value!;
        this.blockCache.delete(oldestKey);
        this.blockCacheWeight -= oldest.weight;
      }
    },
    dropCachedOwner(this: BlockEnforcementServiceThis, ownerUri: string) {
      this.blockCacheGeneration += 1;
      for (const [key, entry] of this.blockCache) {
        if (entry.owner === ownerUri) {
          this.blockCache.delete(key);
          this.blockCacheWeight -= entry.weight;
        }
      }
    },
    async invalidateOwner(this: BlockEnforcementServiceThis, ctx: BlockEnforcementContext, ownerUri: unknown) {
      if (typeof ownerUri !== 'string') return;
      this.dropCachedOwner(ownerUri);
      // Every node keeps its own cache.
      await ctx.broadcast(INVALIDATE_EVENT, { ownerUri });
    },

    // ------------------------------------------------------------------------------------------- the check
    /** Actors the owner blocks, in their blocked collection or privately, as stored (paged for the backfill). */
    async listBlockedActors(ctx: Caller, ownerUri: string, { limit, offset = 0 }: { limit: number; offset?: number }) {
      const rows = await ctx.call('triplestore.query', {
        query: sanitizeSparqlQuery`
          PREFIX as: <https://www.w3.org/ns/activitystreams#>
          PREFIX apods: <https://activitypods.org/ns/core#>
          SELECT DISTINCT ?actor
          WHERE {
            {
              <${ownerUri}> <${BLOCKED_PREDICATE}> ?blocked .
              ?blocked as:items ?block .
              ?block a as:Block ;
                     as:object ?actor .
            } UNION {
              ?entry a apods:Block ;
                     apods:enforcement ?enforcement ;
                     apods:subjectActorUri ?subject .
              FILTER(STR(?enforcement) = "${PRIVATE_ENFORCEMENT}")
              FILTER(STRSTARTS(STR(?entry), "${dataContainerOf(ownerUri)}"))
              BIND(IRI(STR(?subject)) AS ?actor)
            }
            FILTER(isIRI(?actor))
          }
          ORDER BY ?actor
          LIMIT ${Number(limit)}
          OFFSET ${Number(offset)}
        `,
        accept: MIME_TYPES.JSON,
        dataset: datasetOf(ownerUri),
        webId: 'system'
      });
      return rowValues(rows, 'actor');
    },
    /**
     * What the cache keeps per owner: whether ownerUri is an account here at all (a signed GET of a path
     * that is no Pod costs one lookup per TTL), and the set of blocked actors (stored and normalised forms),
     * or null when there are too many to keep.
     */
    async ownerSummary(this: BlockEnforcementServiceThis, ctx: Caller, ownerUri: string) {
      const key = `o:${ownerUri}`;
      const cached = this.cacheGet(key);
      if (cached) return cached as OwnerSummary;
      const generation = this.blockCacheGeneration;
      let summary: OwnerSummary = { exists: false, actors: new Set() };
      if (isHttpUri(ownerUri)) {
        const account = await ctx.call('auth.account.findByWebId', { webId: ownerUri }, SYSTEM);
        if (account) {
          const max = this.settings.summaryMaxActors;
          const stored = await this.listBlockedActors(ctx, ownerUri, { limit: max + 1 });
          if (stored.length > max) {
            summary = { exists: true, actors: null };
          } else {
            const actors = new Set<string>();
            for (const uri of stored) for (const variant of uriVariants(uri)) actors.add(variant);
            summary = { exists: true, actors };
          }
        }
      }
      if (generation === this.blockCacheGeneration) {
        this.cacheSet(key, summary, { owner: ownerUri, weight: 1 + (summary.actors ? summary.actors.size : 0) });
      }
      return summary;
    },
    /** Which of candidates the owner blocks, in their blocked collection or privately: one query per batch, no cache. */
    async queryBlockedAmong(ctx: Caller, ownerUri: string, candidates: string[]) {
      const blocked = new Set<string>();
      for (let start = 0; start < candidates.length; start += QUERY_BATCH_SIZE) {
        const batch = candidates.slice(start, start + QUERY_BATCH_SIZE);
        const variants = [...new Set(batch.flatMap(uriVariants))];
        // eslint-disable-next-line no-await-in-loop
        const rows = await ctx.call('triplestore.query', {
          // The VALUES list is built from sanitised IRIs (iriList); the template checks the owner's.
          query: sanitizeSparqlQuery`
            PREFIX as: <https://www.w3.org/ns/activitystreams#>
            PREFIX apods: <https://activitypods.org/ns/core#>
            SELECT DISTINCT ?actor
            WHERE {
              VALUES ?actor { ${iriList(variants)} }
              {
                <${ownerUri}> <${BLOCKED_PREDICATE}> ?blocked .
                ?blocked as:items ?block .
                ?block a as:Block ;
                       as:object ?actor .
              } UNION {
                ?entry a apods:Block ;
                       apods:enforcement ?enforcement ;
                       apods:subjectActorUri ?subject .
                FILTER(STR(?enforcement) = "${PRIVATE_ENFORCEMENT}")
                FILTER(STRSTARTS(STR(?entry), "${dataContainerOf(ownerUri)}"))
                BIND(IRI(STR(?subject)) AS ?actor)
              }
            }
          `,
          accept: MIME_TYPES.JSON,
          dataset: datasetOf(ownerUri),
          webId: 'system'
        });
        const found = new Set(rowValues(rows, 'actor'));
        for (const candidate of batch) {
          if (uriVariants(candidate).some(variant => found.has(variant))) blocked.add(candidate);
        }
      }
      return blocked;
    },
    /**
     * The subset of candidates the local actor ownerUri blocked: by name (compared as stored and normalised), or
     * as members of a list they block. `failure` says why the others are not known to be clear, when a check could
     * not run or a list has not been read yet.
     */
    async checkAmong(
      this: BlockEnforcementServiceThis,
      ctx: Caller,
      ownerUri: string,
      candidates: string[] | null | undefined,
      { fresh = false }: { fresh?: boolean } = {}
    ): Promise<CheckedAmong> {
      const none = { blocked: new Set<string>(), failure: null };
      const valid = [...new Set((candidates || []).filter(uri => isHttpUri(uri) && !sameUri(uri, ownerUri)))];
      if (valid.length === 0 || !isHttpUri(ownerUri)) return none;
      const summary = fresh ? null : await this.ownerSummary(ctx, ownerUri);
      if (summary && !summary.exists) return none;
      const [named, listed] = await Promise.allSettled([
        this.namedAmong(ctx, ownerUri, valid, summary),
        this.listedAmong(ctx, ownerUri, valid, fresh)
      ]);
      const blocked = new Set<string>([
        ...(named.status === 'fulfilled' ? named.value : []),
        ...(listed.status === 'fulfilled' ? listed.value.blocked : [])
      ]);
      let failure: unknown = null;
      if (named.status === 'rejected') failure = named.reason;
      else if (listed.status === 'rejected') failure = listed.reason;
      else if (!listed.value.settled) failure = new Error('A blocked list has not been read yet');
      return { blocked, failure };
    },
    /** checkAmong's blocked actors; throws when it found none and could not see everything. */
    async blockedAmong(
      this: BlockEnforcementServiceThis,
      ctx: Caller,
      ownerUri: string,
      candidates: string[] | null | undefined,
      options: { fresh?: boolean } = {}
    ) {
      const { blocked, failure } = await this.checkAmong(ctx, ownerUri, candidates, options);
      if (blocked.size === 0 && failure) throw failure;
      return blocked;
    },
    /** Which of these are on a list the owner blocks (services/blocked-list-members.service.mts). */
    async listedAmong(ctx: Caller, ownerUri: string, ids: string[], fresh: boolean) {
      const answer = await ctx.call(
        'blocked-list-members.among',
        { ownerUri, ids, ...(fresh ? { fresh } : {}) },
        SYSTEM
      );
      return answer as ListedAnswer;
    },
    /** Which of these the owner blocks by name; without their summary, asked anew. */
    async namedAmong(
      this: BlockEnforcementServiceThis,
      ctx: Caller,
      ownerUri: string,
      valid: string[],
      summary: OwnerSummary | null
    ) {
      if (!summary) return this.queryBlockedAmong(ctx, ownerUri, valid);
      if (summary.actors) {
        return new Set(valid.filter(uri => uriVariants(uri).some(variant => summary.actors!.has(variant))));
      }

      // Too many blocks to keep: per (owner, actor) answers, the misses in batches.
      const blocked = new Set<string>();
      const misses: string[] = [];
      for (const uri of valid) {
        const cached = this.cacheGet(`p:${ownerUri}\n${uri}`);
        if (cached === undefined) misses.push(uri);
        else if (cached) blocked.add(uri);
      }
      if (misses.length > 0) {
        const generation = this.blockCacheGeneration;
        const found = await this.queryBlockedAmong(ctx, ownerUri, misses);
        for (const uri of misses) {
          if (found.has(uri)) blocked.add(uri);
          if (generation === this.blockCacheGeneration) {
            this.cacheSet(`p:${ownerUri}\n${uri}`, found.has(uri), { owner: ownerUri });
          }
        }
      }
      return blocked;
    },
    /**
     * Is actorUri in the blocked collection of the local actor ownerUri? Throws when the check cannot run
     * (the caller decides what to do then).
     */
    async isBlockedBy(
      this: BlockEnforcementServiceThis,
      ctx: Caller,
      ownerUri: string,
      actorUri: string,
      { fresh = false }: { fresh?: boolean } = {}
    ) {
      if (!isHttpUri(ownerUri) || !isHttpUri(actorUri) || sameUri(ownerUri, actorUri)) return false;
      return (await this.blockedAmong(ctx, ownerUri, [actorUri], { fresh })).size > 0;
    },
    async filterBlockingRecipients(
      this: BlockEnforcementServiceThis,
      ctx: Caller,
      { actorUri, actorUris, objectUri, recipients }: FilterRecipientsParams
    ) {
      const actors = [...new Set([actorUri, ...(actorUris || [])].filter(isHttpUri))];
      const owners = [...new Set(recipients || [])];
      let objectAuthors: Promise<string[]> | null = null;
      const authorsOfObject = (ownerUri: string) => {
        if (!objectAuthors) objectAuthors = this.authorsOfObject(ctx, objectUri!, ownerUri);
        return objectAuthors;
      };
      const flags = await boundedMap(owners, this.settings.filterConcurrency, async ownerUri => {
        try {
          if ((await this.blockedAmong(ctx, ownerUri, actors)).size > 0) return true;
          if (!isHttpUri(objectUri)) return false;
          // Fetch the object only for an owner who blocks someone, by name or by a list.
          const summary = await this.ownerSummary(ctx, ownerUri);
          if (!summary.exists) return false;
          if (summary.actors && summary.actors.size === 0) {
            if ((await this.listedAmong(ctx, ownerUri, [], false)).lists === 0) return false;
          }
          const authors = await authorsOfObject(ownerUri);
          return authors.length > 0 && (await this.blockedAmong(ctx, ownerUri, authors)).size > 0;
        } catch (error) {
          // Neither blocked nor clear: the caller holds the activity for this recipient and asks again.
          warnThrottled(this.logger, 'filter-recipients', '[block-enforcement] blocked-actor check failed', {
            ownerUri,
            actorUri: actors[0],
            error: errorMessage(error)
          });
          return null;
        }
      });
      return {
        blocked: owners.filter((_, index) => flags[index]),
        unknown: owners.filter((_, index) => flags[index] === null)
      };
    },
    /**
     * The authors of an object given by id (an Announce's), checked as an embedded one is (actorsToCheck):
     * attributedTo / actor, or the actor itself, and the same one level down, for an activity that carries
     * another object (Announce of a Create by id, the Create embedding a Note). When that inner object is
     * itself given by id only, it is fetched too, within the same time limit: the outer fetch already went to
     * the remote server, the second runs only for a Create / Update that names its object by id, and the
     * answer is cached under the outer id. Without it a Create whose actor is not blocked could carry, by id,
     * a Note attributed to a blocked actor. Fail open: no author is known when a fetch fails, and a partial
     * answer (the inner fetch failed) is not cached.
     */
    async authorsOfObject(this: BlockEnforcementServiceThis, ctx: Caller, objectUri: string, ownerUri: string) {
      const key = `a:${objectUri}`;
      const cached = this.cacheGet(key);
      if (cached) return cached as string[];
      const deadline = Date.now() + OBJECT_FETCH_TIMEOUT_MS;
      let authors: string[] = [];
      try {
        const object = await withTimeout(
          this.fetchObject(ctx, objectUri, ownerUri),
          OBJECT_FETCH_TIMEOUT_MS,
          'object fetch'
        );
        let complete = true;
        if (isObject(object)) {
          authors = this.fetchedObjectAuthors(object, objectUri, 1);
          const innerUri = this.innerObjectToDereference(object);
          if (innerUri) {
            try {
              const remaining = deadline - Date.now();
              if (remaining <= 0) throw new Error('object fetch timed out');
              const inner = await withTimeout(this.fetchObject(ctx, innerUri, ownerUri), remaining, 'object fetch');
              if (isObject(inner)) authors.push(...this.fetchedObjectAuthors(inner, innerUri, 0));
            } catch (error) {
              complete = false;
              warnThrottled(
                this.logger,
                'object-authors',
                '[block-enforcement] could not fetch the object of an announced activity, delivering normally',
                { objectUri: innerUri, error: errorMessage(error) }
              );
            }
          }
          authors = [...new Set(authors.filter(isHttpUri))];
        }
        if (complete) this.cacheSet(key, authors, { weight: 1 + authors.length });
      } catch (error) {
        warnThrottled(
          this.logger,
          'object-authors',
          '[block-enforcement] could not fetch an announced object, delivering normally',
          {
            objectUri,
            error: errorMessage(error)
          }
        );
      }
      return authors;
    },
    /** authorsOfObject (lib) for a fetched object, whose id may be missing: it is then the id it was fetched at. */
    fetchedObjectAuthors(object: ApObject, fetchedUri: string, depth: number) {
      const authors = authorsCarriedBy(object, depth);
      if (!idOf(object) && typesOf(object).some(type => ACTOR_TYPES.has(type))) authors.push(fetchedUri);
      return authors;
    },
    /** The id of the object a fetched Create / Update names by reference only (lib innerObjectToDereference). */
    innerObjectToDereference(activity: unknown) {
      return innerObjectToDereference(activity);
    },
    async fetchObject(this: BlockEnforcementServiceThis, ctx: Caller, objectUri: string, ownerUri: string) {
      if (this.settings.baseUrl && sameOrigin(objectUri, this.settings.baseUrl)) {
        return ctx.call(
          'ldp.resource.get',
          { resourceUri: objectUri, accept: MIME_TYPES.JSON, webId: 'system' },
          { meta: { webId: 'system', dataset: datasetOf(objectUri) } }
        );
      }
      // Signed as the owner, through the Pod's remote-fetch path (and its cache).
      return ctx.call(
        'ldp.remote.get',
        { resourceUri: objectUri, accept: MIME_TYPES.JSON, webId: ownerUri },
        { meta: { webId: ownerUri, dataset: datasetOf(ownerUri) } }
      );
    },
    /** An Undo of a Block: an embedded Block, or an id that resolves to one (or that cannot be resolved). */
    async undoesBlock(activity: ApObject, fetcher?: Fetcher) {
      if (!hasType(activity, ACTIVITY_TYPES.UNDO)) return false;
      const object = activity && activity.object;
      if (object && typeof object === 'object' && !Array.isArray(object)) {
        return hasType(object, ACTIVITY_TYPES.BLOCK);
      }
      if (typeof object !== 'string') return false;
      let resolved: unknown = null;
      if (typeof fetcher === 'function') {
        try {
          resolved = await fetcher(object);
        } catch {
          resolved = null;
        }
      }
      // Unknown: drop the cached answers anyway (cheap), rather than keep a stale "blocked".
      if (!resolved || typesOf(resolved).length === 0) return true;
      return hasType(resolved, ACTIVITY_TYPES.BLOCK);
    },

    // --------------------------------------------------------------------------------------------- follows
    async getOwnerActor(ctx: Caller, ownerUri: string) {
      return ctx.call<ApObject | null>(
        'activitypub.actor.get',
        { actorUri: ownerUri, webId: ownerUri },
        { meta: { dataset: datasetOf(ownerUri), webId: ownerUri } }
      );
    },
    async postToOutbox(ctx: Caller, ownerUri: string, outboxUri: unknown, activity: ApObject) {
      return ctx.call(
        'activitypub.outbox.post',
        { collectionUri: outboxUri, '@context': AS_CONTEXT, actor: ownerUri, ...activity },
        { meta: { webId: ownerUri, dataset: datasetOf(ownerUri) } }
      );
    },
    async collectionIncludes(ctx: Caller, ownerUri: string, collectionUri: unknown, itemUri: string) {
      if (!collectionUri) return false;
      return Boolean(
        await ctx.call(
          'activitypub.collection.includes',
          { collectionUri, itemUri },
          { meta: { dataset: datasetOf(ownerUri), webId: 'system' } }
        )
      );
    },
    /** The latest Follow of targetUri in the outbox that has not been undone, if any. */
    async findPendingFollowId(ctx: Caller, ownerUri: string, outboxUri: unknown, targetUri: string) {
      if (!outboxUri) return null;
      const rows = await ctx.call<SparqlRow[]>('triplestore.query', {
        query: sanitizeSparqlQuery`
          PREFIX as: <https://www.w3.org/ns/activitystreams#>
          SELECT ?follow
          WHERE {
            <${outboxUri}> as:items ?follow .
            ?follow a as:Follow ;
                    as:object <${targetUri}> .
            OPTIONAL { ?follow as:published ?published . }
            FILTER NOT EXISTS {
              <${outboxUri}> as:items ?undo .
              ?undo a as:Undo ;
                    as:object ?follow .
            }
          }
          ORDER BY DESC(?published)
          LIMIT 1
        `,
        accept: MIME_TYPES.JSON,
        dataset: datasetOf(ownerUri),
        webId: 'system'
      });
      return (Array.isArray(rows) && rows[0]?.follow?.value) || null;
    },
    /**
     * Block both directions: the blocked actor stops following the owner, the owner stops following them.
     * Idempotent. With awaitUndo false the Undo(Follow) is sent without waiting (see enforceBlock).
     */
    async severFollows(
      this: BlockEnforcementServiceThis,
      ctx: Caller,
      ownerUri: string,
      blockedUri: string,
      { awaitUndo = true }: { awaitUndo?: boolean } = {}
    ) {
      const owner = await this.getOwnerActor(ctx, ownerUri);
      if (!owner || typeof owner !== 'object') return { removedFollower: false, undoneFollow: false };

      let removedFollower = false;
      if (await this.collectionIncludes(ctx, ownerUri, owner.followers, blockedUri)) {
        await ctx.call('activitypub.follow.removeFollower', { follower: blockedUri, following: ownerUri });
        removedFollower = true;
        this.logger.info('[block-enforcement] removed a blocked actor from followers', { ownerUri, blockedUri });
      }

      const following = await this.collectionIncludes(ctx, ownerUri, owner.following, blockedUri);
      const followId = await this.findPendingFollowId(ctx, ownerUri, owner.outbox, blockedUri);
      if (!(following || followId) || !owner.outbox) return { removedFollower, undoneFollow: false };

      // The Undo goes through the outbox: SemApps' undoFollow side effect removes the actor from following,
      // and the blocked actor's server is told.
      const undo = this.postToOutbox(ctx, ownerUri, owner.outbox, {
        type: ACTIVITY_TYPES.UNDO,
        object: {
          ...(followId ? { id: followId } : {}),
          type: ACTIVITY_TYPES.FOLLOW,
          actor: ownerUri,
          object: blockedUri
        },
        to: blockedUri
      }).then(() => {
        this.logger.info('[block-enforcement] undid the follow of a blocked actor', { ownerUri, blockedUri });
      });
      if (awaitUndo) {
        await undo;
      } else {
        undo.catch((error: unknown) => {
          this.logger.warn('[block-enforcement] could not undo the follow of a blocked actor', {
            ownerUri,
            blockedUri,
            error: errorMessage(error)
          });
        });
      }
      return { removedFollower, undoneFollow: true };
    },
    async rejectFollowFrom(this: BlockEnforcementServiceThis, ctx: Caller, ownerUri: string, followActivity: ApObject) {
      if (!isEnabled() || !hasType(followActivity, ACTIVITY_TYPES.FOLLOW)) return { rejected: false };
      const followerUri = idOf(followActivity.actor);
      if (!isHttpUri(followerUri) || sameUri(followerUri, ownerUri)) return { rejected: false };
      // Only a Follow of this owner is theirs to reject.
      if (!sameUri(idOf(followActivity.object), ownerUri)) return { rejected: false, reason: 'not-for-owner' };

      const now = Date.now();
      const key = `${ownerUri}\n${idOf(followActivity) || followerUri}`;
      const until = this.recentRejects.get(key);
      if (until && until > now) return { rejected: false, reason: 'already-rejected' };
      this.recentRejects.delete(key);
      this.recentRejects.set(key, now + REJECT_DEDUPE_TTL_MS);
      while (this.recentRejects.size > REJECT_DEDUPE_MAX) {
        this.recentRejects.delete(this.recentRejects.keys().next().value!);
      }

      try {
        const owner = await this.getOwnerActor(ctx, ownerUri);
        if (!owner?.outbox) {
          this.recentRejects.delete(key);
          return { rejected: false };
        }
        const followObject = { ...followActivity };
        delete followObject['@context'];
        await this.postToOutbox(ctx, ownerUri, owner.outbox, {
          type: ACTIVITY_TYPES.REJECT,
          object: followObject,
          to: followerUri
        });
        return { rejected: true };
      } catch (error) {
        // Let a redelivery try again.
        this.recentRejects.delete(key);
        throw error;
      }
    },

    // ---------------------------------------------------------------------------------------- the backfill
    async followBackfillDone(ctx: Caller) {
      const rows = await ctx.call('triplestore.query', {
        query: `
          SELECT ?completed
          WHERE {
            <${FOLLOW_BACKFILL_MARKER}> <${COMPLETED_PREDICATE}> ?completed .
            FILTER(?completed = true)
          }
          LIMIT 1
        `,
        accept: MIME_TYPES.JSON,
        dataset: 'settings',
        webId: 'system'
      });
      return Array.isArray(rows) && rows.length > 0;
    },
    async clearFollowBackfillMarker(this: BlockEnforcementServiceThis, ctx: Caller) {
      try {
        await ctx.call('triplestore.update', {
          query: `DELETE WHERE { <${FOLLOW_BACKFILL_MARKER}> <${COMPLETED_PREDICATE}> ?completed . }`,
          dataset: 'settings',
          webId: 'system'
        });
      } catch (error) {
        this.logger.warn('[block-enforcement] could not reset the follow backfill marker', {
          error: errorMessage(error)
        });
      }
    },
    /**
     * Sever the follows of every actor in every owner's blocked collection (blocks made before enforcement
     * ran, or while it was off). Paged, sequential, idempotent; the marker is set once a run completes with
     * no failure, and cleared by a Block made while enforcement is off. `caller` is the broker at startup.
     */
    async runFollowBackfill(
      this: BlockEnforcementServiceThis,
      caller: Caller,
      { force = false }: { force?: boolean } = {}
    ) {
      if (!isEnabled()) return { skipped: 'disabled' };
      if (!force && (await this.followBackfillDone(caller))) return { skipped: 'done' };
      const accounts = await caller.call<ApObject[]>('auth.account.find', {}, SYSTEM);
      const pageSize = BACKFILL_PAGE_SIZE;
      const maxPerOwner = this.settings.backfillMaxPerOwner;
      let failures = 0;
      let owners = 0;
      let severed = 0;
      for (const account of Array.isArray(accounts) ? accounts : []) {
        const ownerUri = account?.webId as string;
        if (!isHttpUri(ownerUri) || account.deletedAt) continue;
        if (!isEnabled()) return { skipped: 'disabled', owners, severed, failures };
        owners += 1;
        try {
          for (let offset = 0; offset < maxPerOwner; offset += pageSize) {
            // eslint-disable-next-line no-await-in-loop
            const page = await this.listBlockedActors(caller, ownerUri, { limit: pageSize, offset });
            for (const blockedUri of page) {
              if (!isHttpUri(blockedUri) || sameUri(blockedUri, ownerUri)) continue;
              try {
                // eslint-disable-next-line no-await-in-loop
                const result = await this.severFollows(caller, ownerUri, blockedUri, { awaitUndo: true });
                if (result.removedFollower || result.undoneFollow) severed += 1;
              } catch (error) {
                failures += 1;
                this.logger.warn('[block-enforcement] follow backfill skipped a blocked actor', {
                  ownerUri,
                  blockedUri,
                  error: errorMessage(error)
                });
              }
            }
            if (page.length < pageSize) break;
            if (offset + pageSize >= maxPerOwner) {
              this.logger.warn('[block-enforcement] follow backfill stopped at the per-owner limit', {
                ownerUri,
                limit: maxPerOwner
              });
            }
          }
        } catch (error) {
          failures += 1;
          this.logger.warn('[block-enforcement] follow backfill skipped an owner', {
            ownerUri,
            error: errorMessage(error)
          });
        }
      }
      if (failures === 0) {
        await caller.call(
          'triplestore.update',
          {
            query: `INSERT DATA { <${FOLLOW_BACKFILL_MARKER}> <${COMPLETED_PREDICATE}> true }`,
            dataset: 'settings',
            webId: 'system'
          },
          SYSTEM
        );
      }
      this.logger.info('[block-enforcement] follow backfill finished', { owners, severed, failures });
      return { owners, severed, failures };
    },

    // ------------------------------------------------------------------------------------------- Settings
    isActivityPubSubject(subjectProtocol: unknown) {
      return AP_SUBJECT_PROTOCOLS.has(
        String(subjectProtocol || '')
          .trim()
          .toLowerCase()
      );
    },
    async resolveSubject(this: BlockEnforcementServiceThis, subject: unknown) {
      return this.actorResolver(subject, {
        localOrigin: this.settings.baseUrl || undefined,
        timeoutMs: this.settings.resolveTimeoutMs
      });
    },
    /**
     * The actor URI of a dashboard entry: the one resolved when it was made (subjectActorUri), or the
     * subject resolved now (a handle through WebFinger, a URI through the actor's own document).
     */
    async resolveSubjectActorUri(
      this: BlockEnforcementServiceThis,
      ctx: Caller,
      subjectCanonicalId: string,
      subjectActorUri: string | undefined
    ) {
      if (isHttpUri(subjectActorUri)) return subjectActorUri;
      const result = await this.resolveSubject(subjectCanonicalId);
      if (!result || !isHttpUri(result.actorUri)) return null;
      if (!result.verified) {
        this.logger.warn('[block-enforcement] could not read the actor of a blocks entry, using the URI as typed', {
          subject: result.actorUri,
          error: errorMessage((result as { error?: unknown }).error)
        });
      }
      return result.actorUri;
    },
    async resolveForSettings(this: BlockEnforcementServiceThis, ctx: Caller, params: SettingsEntryParams) {
      try {
        return await this.resolveSubjectActorUri(ctx, params.subjectCanonicalId, params.subjectActorUri);
      } catch (error) {
        this.logger.warn('[block-enforcement] could not resolve the subject of a blocks entry', {
          ownerUri: params.ownerUri,
          error: errorMessage(error)
        });
        return null;
      }
    },
    /** Ids of the owner's Block activities against actorUri that are in the blocked collection now. */
    async findActiveBlockIds(ctx: Caller, ownerUri: string, actorUri: string) {
      const rows = await ctx.call('triplestore.query', {
        query: sanitizeSparqlQuery`
          PREFIX as: <https://www.w3.org/ns/activitystreams#>
          SELECT DISTINCT ?block
          WHERE {
            VALUES ?actor { ${iriList(uriVariants(actorUri))} }
            <${ownerUri}> <${BLOCKED_PREDICATE}> ?blocked .
            ?blocked as:items ?block .
            ?block a as:Block ;
                   as:object ?actor .
          }
        `,
        accept: MIME_TYPES.JSON,
        dataset: datasetOf(ownerUri),
        webId: 'system'
      });
      return rowValues(rows, 'block');
    },
    async blockFromSettingsEntry(this: BlockEnforcementServiceThis, ctx: Caller, params: SettingsEntryParams) {
      const { ownerUri, subjectProtocol } = params;
      if (!isEnabled()) return { sent: false, reason: 'disabled' };
      if (!this.isActivityPubSubject(subjectProtocol)) return { sent: false, reason: 'not-activitypub' };
      const actorUri = await this.resolveForSettings(ctx, params);
      if (!actorUri) return { sent: false, reason: 'unresolved' };
      if (sameUri(actorUri, ownerUri)) return { sent: false, reason: 'self' };
      // Idempotent: a Block already in the collection (for instance one an import just sent) is not sent again.
      // A private block of the same actor does not count: this one is to be published.
      if ((await this.findActiveBlockIds(ctx, ownerUri, actorUri)).length > 0) {
        return { sent: false, reason: 'already-blocked', actorUri };
      }
      const owner = await this.getOwnerActor(ctx, ownerUri);
      if (!owner?.outbox) return { sent: false, reason: 'no-outbox', actorUri };
      await this.postToOutbox(ctx, ownerUri, owner.outbox, {
        type: ACTIVITY_TYPES.BLOCK,
        object: actorUri,
        to: actorUri
      });
      return { sent: true, actorUri };
    },
    async unblockFromSettingsEntry(this: BlockEnforcementServiceThis, ctx: Caller, params: SettingsEntryParams) {
      const { ownerUri, subjectProtocol } = params;
      if (!isEnabled()) return { sent: 0, reason: 'disabled' };
      if (!this.isActivityPubSubject(subjectProtocol)) return { sent: 0, reason: 'not-activitypub' };
      const actorUri = await this.resolveForSettings(ctx, params);
      if (!actorUri) return { sent: 0, reason: 'unresolved' };
      const blockIds = await this.findActiveBlockIds(ctx, ownerUri, actorUri);
      if (blockIds.length === 0) return { sent: 0, reason: 'not-blocked', actorUri };
      const owner = await this.getOwnerActor(ctx, ownerUri);
      if (!owner?.outbox) return { sent: 0, reason: 'no-outbox', actorUri };
      for (const blockId of blockIds) {
        // activitypub.blocked removes the Block named by the Undo's object id from the blocked collection.
        // eslint-disable-next-line no-await-in-loop
        await this.postToOutbox(ctx, ownerUri, owner.outbox, {
          type: ACTIVITY_TYPES.UNDO,
          object: { id: blockId, type: ACTIVITY_TYPES.BLOCK, actor: ownerUri, object: actorUri },
          to: actorUri
        });
      }
      return { sent: blockIds.length, actorUri };
    }
  }
};

// Moleculer's service loader reads the default export.
export default ActivityPubBlockEnforcementService;
