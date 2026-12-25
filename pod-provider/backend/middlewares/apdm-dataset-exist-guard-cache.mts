import { createRequire } from 'node:module';

/** The parts of a Moleculer Context the middleware reads. */
interface GuardContext {
  params?: { dataset?: unknown } | null;
  parentCtx?: { action?: { name: string } | null } | null;
  caller?: unknown;
}
type ActionHandler = (ctx: GuardContext) => unknown;
/** The parts of a Moleculer action the middleware reads. */
interface GuardedAction {
  name: string;
  service?: { existingDatasets?: unknown } | null;
}
export interface ApdmDatasetExistGuardCacheOptions {
  enabled?: unknown;
  ttlMs?: unknown;
  maxEntries?: unknown;
  now?: () => number;
}

// apdm-local-delivery-dataset-exist-memo is still CommonJS. require() reads its exports however they are written; a
// named ESM import would depend on Node spotting the properties it adds to module.exports.
const require = createRequire(import.meta.url);
const { DATASET_EXIST_ACTION, getDataset, isDatasetMutation } =
  require('./apdm-local-delivery-dataset-exist-memo.js') as {
    DATASET_EXIST_ACTION: string;
    getDataset: (ctx: unknown) => string | undefined;
    isDatasetMutation: (actionName: unknown) => boolean;
  };

// SemApps checks that the dataset exists before every data operation: triplestore.query,
// update, insert, tripleExist and countTriplesOfSubject each call triplestore.dataset.exist first,
// which is an HTTP GET to Fuseki's admin API. So every SPARQL round trip costs two, everywhere in the
// app (the fan-out profile counts two per follower after every other reduction).
//
// This middleware remembers a positive answer for a short time, and serves it only to that guard, the
// call a data operation makes on its own dataset just before sending its query. If the dataset was
// deleted meanwhile by another node, the query itself reaches Fuseki, which answers 404, so the
// operation still fails; only its error message differs. Every other caller (dataset creation,
// provisioning, anything deciding whether to create or delete) always reaches Fuseki, and a negative
// answer or a dataset mutation on this node drops the entry at once.
//
// Default ON; APDM_DATASET_EXIST_GUARD_CACHE=false turns it off; APDM_DATASET_EXIST_GUARD_CACHE_TTL_MS
// sets how long a positive answer is reused (default 30 s).
//
// SemApps 1.3.6 (bd70818d) added its own cache inside triplestore.dataset.exist: a per-process Set of
// datasets once seen to exist, kept until this node deletes the dataset, and served to every caller.
// In a multi-node Pod cell a dataset deleted on another node then stays "existing" here for the life of
// the process, so dataset creation on this node can skip creating it. This middleware keeps the
// narrower contract above by removing the dataset from that Set before every check it lets through,
// whether or not the guard cache is enabled, so a check that is not served from here reaches Fuseki.
export const GUARD_CALLERS = new Set<unknown>([
  'triplestore.query',
  'triplestore.update',
  'triplestore.insert',
  'triplestore.tripleExist',
  'triplestore.countTriplesOfSubject'
]);
export const DEFAULT_TTL_MS = 30000;
const DEFAULT_MAX_ENTRIES = 50000;

// Moleculer 0.14 does not keep parentCtx on a child context, only ctx.caller (the calling service's
// full name). Every action of the "triplestore" service that checks existence is a data operation on
// that dataset, so a check called by that service is the guard. Where parentCtx is available, the
// calling action must also be one of GUARD_CALLERS.
function isGuardCall(ctx: GuardContext | null | undefined) {
  const parentAction = ctx && ctx.parentCtx && ctx.parentCtx.action ? ctx.parentCtx.action.name : undefined;
  if (parentAction) return GUARD_CALLERS.has(parentAction);
  return Boolean(ctx) && ctx!.caller === 'triplestore';
}

// SemApps 1.3.6 triplestore.dataset service keeps `existingDatasets` (a Set) on the service instance.
export function evictUpstreamExistCache(action: GuardedAction | null | undefined, dataset: unknown) {
  const known = action && action.service ? action.service.existingDatasets : undefined;
  if (known instanceof Set) known.delete(dataset);
}

export const ApdmDatasetExistGuardCacheMiddleware = ({
  enabled = false,
  ttlMs = DEFAULT_TTL_MS,
  maxEntries = DEFAULT_MAX_ENTRIES,
  now = Date.now
}: ApdmDatasetExistGuardCacheOptions = {}) => {
  const ttl = Number.isFinite(ttlMs) && (ttlMs as number) > 0 ? (ttlMs as number) : DEFAULT_TTL_MS;
  const max = Number.isInteger(maxEntries) && (maxEntries as number) > 0 ? (maxEntries as number) : DEFAULT_MAX_ENTRIES;
  const verified = new Map<string, number>(); // dataset -> expiry; insertion order doubles as age for eviction
  let mutationEpoch = 0;
  const stats = { hits: 0, misses: 0 };

  function remember(dataset: string) {
    verified.delete(dataset);
    verified.set(dataset, now() + ttl);
    if (verified.size > max) verified.delete(verified.keys().next().value!);
  }

  function forget(dataset: string | undefined) {
    // Advancing the epoch stops an existence check that started before this change from storing
    // its (possibly outdated) positive answer afterwards.
    mutationEpoch += 1;
    if (dataset) verified.delete(dataset);
    else verified.clear();
  }

  return {
    name: 'ApdmDatasetExistGuardCacheMiddleware',

    localAction(next: ActionHandler, action: GuardedAction) {
      if (!enabled) {
        if (action.name !== DATASET_EXIST_ACTION) return next;
        return async (ctx: GuardContext) => {
          const dataset = getDataset(ctx);
          if (dataset) evictUpstreamExistCache(action, dataset);
          return next(ctx);
        };
      }

      if (action.name === DATASET_EXIST_ACTION) {
        return async (ctx: GuardContext) => {
          const dataset = getDataset(ctx);
          if (!dataset) return next(ctx);
          if (isGuardCall(ctx)) {
            const expiry = verified.get(dataset);
            if (expiry !== undefined && expiry > now()) {
              stats.hits += 1;
              return true;
            }
          }
          stats.misses += 1;
          const epochAtStart = mutationEpoch;
          evictUpstreamExistCache(action, dataset);
          const exists = await next(ctx);
          if (exists === true) {
            if (mutationEpoch === epochAtStart) remember(dataset);
          } else {
            verified.delete(dataset);
          }
          return exists;
        };
      }

      if (isDatasetMutation(action.name)) {
        return async (ctx: GuardContext) => {
          const dataset = getDataset(ctx);
          forget(dataset);
          try {
            return await next(ctx);
          } finally {
            forget(dataset);
          }
        };
      }

      return next;
    },

    // For tests and diagnostics.
    stats() {
      return { ...stats, entries: verified.size };
    }
  };
};
