'use strict';

const { DATASET_EXIST_ACTION, getDataset, isDatasetMutation } = require('./apdm-local-delivery-dataset-exist-memo');

// SemApps 1.1.4 checks that the dataset exists before every data operation: triplestore.query,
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
const GUARD_CALLERS = new Set([
  'triplestore.query',
  'triplestore.update',
  'triplestore.insert',
  'triplestore.tripleExist',
  'triplestore.countTriplesOfSubject'
]);
const DEFAULT_TTL_MS = 30000;
const DEFAULT_MAX_ENTRIES = 50000;

// Moleculer 0.14 does not keep parentCtx on a child context, only ctx.caller (the calling service's
// full name). Every action of the "triplestore" service that checks existence is a data operation on
// that dataset, so a check called by that service is the guard. Where parentCtx is available, the
// calling action must also be one of GUARD_CALLERS.
function isGuardCall(ctx) {
  const parentAction = ctx && ctx.parentCtx && ctx.parentCtx.action ? ctx.parentCtx.action.name : undefined;
  if (parentAction) return GUARD_CALLERS.has(parentAction);
  return Boolean(ctx) && ctx.caller === 'triplestore';
}

module.exports = ({
  enabled = false,
  ttlMs = DEFAULT_TTL_MS,
  maxEntries = DEFAULT_MAX_ENTRIES,
  now = Date.now
} = {}) => {
  const ttl = Number.isFinite(ttlMs) && ttlMs > 0 ? ttlMs : DEFAULT_TTL_MS;
  const max = Number.isInteger(maxEntries) && maxEntries > 0 ? maxEntries : DEFAULT_MAX_ENTRIES;
  const verified = new Map(); // dataset -> expiry; insertion order doubles as age for eviction
  let mutationEpoch = 0;
  const stats = { hits: 0, misses: 0 };

  function remember(dataset) {
    verified.delete(dataset);
    verified.set(dataset, now() + ttl);
    if (verified.size > max) verified.delete(verified.keys().next().value);
  }

  function forget(dataset) {
    // Advancing the epoch stops an existence check that started before this change from storing
    // its (possibly outdated) positive answer afterwards.
    mutationEpoch += 1;
    if (dataset) verified.delete(dataset);
    else verified.clear();
  }

  return {
    name: 'ApdmDatasetExistGuardCacheMiddleware',

    localAction(next, action) {
      if (!enabled) return next;

      if (action.name === DATASET_EXIST_ACTION) {
        return async ctx => {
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
        return async ctx => {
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

module.exports.GUARD_CALLERS = GUARD_CALLERS;
module.exports.DEFAULT_TTL_MS = DEFAULT_TTL_MS;
