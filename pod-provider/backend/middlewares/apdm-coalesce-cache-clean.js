'use strict';

/**
 * Coalesces identical Moleculer cacher.clean(pattern) calls (default OFF).
 *
 * SemApps invalidates `ldp.resource.get:<uri>**` and `ldp.resource.getTypes:<uri>**` every
 * time ldp.remote.stored fires. Local ActivityPub delivery stores the same Activity once per
 * recipient Pod, so a post to N local followers asks for N identical cleans of the same
 * patterns. With the Redis cacher every clean is a SCAN over the whole cache keyspace.
 *
 * Correctness rule kept here: a clean that covers a write must START after that write. So a
 * request never joins a clean that is already running. At most one clean per pattern runs, and
 * every request that arrives while it runs joins one shared trailing clean, which starts only
 * after the running one finishes (and therefore after all of those requests arrived). Each
 * caller still awaits a clean that started after its own call, and errors propagate to every
 * caller of the clean that failed. Non-string patterns pass straight through.
 */

function createCleanCoalescer(clean, { onCoalesced } = {}) {
  const states = new Map();

  function run(pattern, state) {
    const promise = Promise.resolve().then(() => clean(pattern));
    state.running = promise;
    const settle = () => {
      state.running = null;
      const trailing = state.trailing;
      if (trailing) {
        state.trailing = null;
        run(pattern, state).then(trailing.resolve, trailing.reject);
      } else {
        states.delete(pattern);
      }
    };
    promise.then(settle, settle);
    return promise;
  }

  return function coalescedClean(pattern) {
    if (typeof pattern !== 'string') return clean(pattern);
    let state = states.get(pattern);
    if (!state) {
      state = { running: null, trailing: null };
      states.set(pattern, state);
    }
    if (!state.running) return run(pattern, state);
    if (!state.trailing) {
      let resolve;
      let reject;
      const promise = new Promise((res, rej) => {
        resolve = res;
        reject = rej;
      });
      state.trailing = { promise, resolve, reject };
    } else if (typeof onCoalesced === 'function') {
      try {
        onCoalesced(pattern);
      } catch (_ignored) {
        // metrics hooks never affect cache cleaning
      }
    }
    return state.trailing.promise;
  };
}

module.exports = ({ enabled = false } = {}) => ({
  name: 'ApdmCoalesceCacheCleanMiddleware',
  created(broker) {
    if (!enabled || !broker.cacher || typeof broker.cacher.clean !== 'function') return;
    if (broker.cacher.__apdmCoalescedClean) return;
    const original = broker.cacher.clean.bind(broker.cacher);
    broker.cacher.clean = createCleanCoalescer(original);
    Object.defineProperty(broker.cacher, '__apdmCoalescedClean', { value: true });
  }
});

module.exports.createCleanCoalescer = createCleanCoalescer;
