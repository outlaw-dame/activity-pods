'use strict';

// A tiny model of what activitypub.block-enforcement asks the triplestore and the account service, shared by
// the block enforcement tests. `blockedBy[owner]` lists the actors in each owner's blocked collection, as
// stored; `accounts` lists the owners that are accounts here (default: every key of blockedBy).

const BLOCKED_OWNER_RE = /<([^>]+)> <https:\/\/purl\.archive\.org\/socialweb\/blocked#blocked>/u;

function valuesOf(query) {
  const match = /VALUES \?actor \{([^}]*)\}/u.exec(query);
  if (!match) return null;
  return [...match[1].matchAll(/<([^>]+)>/gu)].map(item => item[1]);
}

function createTriplestore(state) {
  return async function query(params) {
    if (state.queryError) throw state.queryError;
    const { query: sparql } = params;
    state.queries.push(sparql);
    if (/SELECT \?completed/u.test(sparql)) return state.backfillDone ? [{ completed: { value: 'true' } }] : [];
    if (/SELECT \?follow/u.test(sparql)) {
      const target = /as:object <([^>]+)>/u.exec(sparql)[1];
      const id = state.pendingFollows && state.pendingFollows[target];
      return id ? [{ follow: { value: id } }] : [];
    }
    const owner = (BLOCKED_OWNER_RE.exec(sparql) || [])[1];
    let stored = (owner && state.blockedBy[owner]) || [];
    const values = valuesOf(sparql);
    // The private blocks of Settings (`privatelyBlockedBy[owner]()`), read with the collection's.
    if (/"private"/u.test(sparql) && state.privatelyBlockedBy && state.privatelyBlockedBy[owner]) {
      stored = [...new Set([...stored, ...state.privatelyBlockedBy[owner]()])];
    }
    if (/SELECT DISTINCT \?block/u.test(sparql)) {
      return stored
        .filter(actor => values.includes(actor))
        .map(actor => ({ block: { value: (state.blockIds && state.blockIds[actor]) || `${owner}/block-1` } }));
    }
    if (/SELECT DISTINCT \?actor/u.test(sparql)) {
      if (values) {
        state.batchQueries += 1;
        return stored.filter(actor => values.includes(actor)).map(actor => ({ actor: { value: actor } }));
      }
      state.summaryQueries += 1;
      const limit = Number((/LIMIT (\d+)/u.exec(sparql) || [])[1] || stored.length);
      const offset = Number((/OFFSET (\d+)/u.exec(sparql) || [])[1] || 0);
      return [...stored]
        .sort()
        .slice(offset, offset + limit)
        .map(actor => ({ actor: { value: actor } }));
    }
    throw new Error(`unexpected query ${sparql}`);
  };
}

function createFakePodState({ blockedBy = {}, accounts, ...rest } = {}) {
  return {
    blockedBy,
    accounts: new Set(accounts || Object.keys(blockedBy)),
    queryError: null,
    queries: [],
    summaryQueries: 0,
    batchQueries: 0,
    accountLookups: 0,
    updates: [],
    ...rest
  };
}

/** Answers triplestore.query / triplestore.update / auth.account.*; returns undefined for anything else. */
function createFakePodCall(state) {
  const query = createTriplestore(state);
  return async (action, params) => {
    if (action === 'triplestore.query') return query(params);
    if (action === 'triplestore.update') {
      state.updates.push(params.query);
      if (/INSERT DATA/u.test(params.query)) state.backfillDone = true;
      if (/DELETE WHERE/u.test(params.query)) state.backfillDone = false;
      return undefined;
    }
    if (action === 'auth.account.findByWebId') {
      state.accountLookups += 1;
      return state.accounts.has(params.webId) ? { webId: params.webId } : null;
    }
    if (action === 'auth.account.find') return [...state.accounts].map(webId => ({ webId }));
    return undefined;
  };
}

module.exports = { createFakePodCall, createFakePodState };
