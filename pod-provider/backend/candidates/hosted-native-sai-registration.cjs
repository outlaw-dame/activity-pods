'use strict';
/** Provider-local initial registration candidate. No public Moleculer action,
 * no ordinary broker fallback, no network permission resolution, no replay
 * or cleanup of partially committed resources. All nested native actions
 * MUST be composed against the current reservation's storage and settings
 * authority. The composition is an explicit release prerequisite.
 */
const mode = require('../utils/paper-release-mode.mts').default;
const { assertHostedGroupApproval } = require('./hosted-sai-manifest');
const { accessAuthorizationRecord, applicationRegistrationRecord } = require('../services/utils/sai-native-records.mts');
const { MIME_TYPES } = require('@semapps/mime-types');
const I = 'http://www.w3.org/ns/solid/interop#';
const USER = /^claimtest-[a-z0-9]{8,24}$/u;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
function deny() {
  throw Object.assign(Error('Hosted native SAI registration requires reconciliation'), {
    code: 'HOSTED_NATIVE_SAI_REGISTRATION_REFUSED', retryable: false
  });
}
function canonical(value) {
  if (typeof value !== 'string' || value.length > 2048 || /[\s<>"{}|^`\\]/u.test(value)) deny();
  const url = new URL(value);
  if (url.href !== value || url.protocol !== 'https:' || url.username || url.password ||
      url.search || url.hash || /%(?:2f|5c|25|2e)/iu.test(url.pathname)) deny();
  return value;
}
function child(value, owner) {
  if (!canonical(value).startsWith(owner + '/')) deny();
  return value;
}
function id(row, owner) {
  if (!row || typeof row !== 'object' || (row.id && row['@id'] && row.id !== row['@id'])) deny();
  return child(row.id || row['@id'], owner);
}
function list(value) { return value === undefined ? [] : Array.isArray(value) ? value : [value]; }
function same(values, expected) {
  const actual = list(values);
  return actual.length === expected.length && new Set(actual).size === actual.length &&
    actual.every(value => expected.includes(value));
}
function exactRecord(rows, owner, app, group, rights, dataProperty) {
  if (!Array.isArray(rows) || rows.length !== 1) deny();
  const row = rows[0];
  const uri = id(row, owner);
  if (row['interop:grantedBy'] !== owner || row['interop:grantee'] !== app ||
      row['interop:hasAccessNeedGroup'] !== group || !same(row['apods:hasSpecialRights'], rights) ||
      list(row[dataProperty]).length) deny();
  return uri;
}
function freshQuery(app) {
  // Refuse even untyped/orphaned records or contradictory owners on this
  // Pod. A fresh signup must not adopt or delete existing authorization.
  const pattern = '?record ?relation <' + app + '> .';
  return 'ASK { { ' + pattern + ' } UNION { GRAPH ?graph { ' + pattern + ' } } ' +
    'VALUES ?relation { <' + I + 'registeredAgent> <' + I + 'grantee> } }';
}
function makeHostedNativeSaiRegistration({ providerOrigin, appClientId, composeNativeSai } = {}) {
  const app = canonical(appClientId);
  if (new URL(canonical(providerOrigin + '/')).origin !== providerOrigin ||
      typeof composeNativeSai !== 'function') deny();
  const active = new Set();
  function release() {
    const auth = mode.hostedStagingAuthorization();
    if (!auth || auth.origins.provider !== providerOrigin || auth.origins.callback !== new URL(app).origin) deny();
  }
  release();
  return async function registerHostedApp(input = {}) {
    let scope, activeOwner, failed = false;
    try {
      const { ownerWebId, dataset, reservationId, appUri, acceptedAccessNeeds,
        acceptedSpecialRights, approvedManifest, assertCurrent } = input;
      if (Object.getPrototypeOf(input) !== Object.prototype ||
          Object.keys(input).sort().join() !== 'acceptedAccessNeeds,acceptedSpecialRights,appUri,approvedManifest,assertCurrent,dataset,ownerWebId,reservationId' ||
          !USER.test(dataset || '') || typeof dataset !== 'string' ||
          ownerWebId !== providerOrigin + '/' + dataset || !UUID.test(reservationId || '') ||
          typeof reservationId !== 'string' || appUri !== app || typeof assertCurrent !== 'function' ||
          active.size >= 4 || active.has(ownerWebId)) deny();
      const approval = assertHostedGroupApproval(approvedManifest, { appUri, acceptedAccessNeeds, acceptedSpecialRights });
      const group = approval.manifest.groups[0], rights = approval.requirements.required;
      const binding = Object.freeze({ ownerWebId, dataset, reservationId, appUri: app, approvedManifest: approval });
      active.add(ownerWebId); activeOwner = ownerWebId;
      const current = async () => {
        release();
        if (await assertCurrent() === false) deny();
        release();
        if (scope && await scope.assertCurrent() !== true) deny();
        release();
      };
      await current();
      scope = await composeNativeSai(binding);
      if (!scope || typeof scope.call !== 'function' || typeof scope.assertCurrent !== 'function' ||
          typeof scope.close !== 'function') deny();
      await current();
      const dispatch = async (action, params) => {
        await current();
        const result = await scope.call(action, params, { meta: { webId: ownerWebId, dataset }, timeout: 15000, retries: 0 });
        await current();
        return result;
      };
      const identity = { appUri: app, podOwner: ownerWebId };
      if (await dispatch('triplestore.query', { dataset, webId: 'system', accept: 'application/json',
        query: freshQuery(app) }) !== false) deny();
      if ((await dispatch('app-registrations.getForApp', identity)) !== undefined) deny();
      const agentUri = child(await dispatch('auth-agent.getResourceUri', { webId: ownerWebId }), ownerWebId);
      // Hold the same durable Group ledger blocked across the entire native
      // registration, not merely across each individual pre/post hook.
      // The scoped composition must route this and nested hooks to the same
      // owner/app settings authority. Never finish an ambiguous mutation.
      const fenceIdentity = { principal: ownerWebId, app };
      const outer = await dispatch('collective-consent-fence.begin', fenceIdentity);
      if (!outer || outer.status !== 'blocked' || !Number.isSafeInteger(outer.revision) ||
          outer.revision < 1 || outer.revision > Number.MAX_SAFE_INTEGER - 2 || typeof outer.token !== 'string' || !UUID.test(outer.token)) deny();
      const authorizationUri = child(await dispatch('access-authorizations.post', {
        resource: accessAuthorizationRecord({ podOwner: ownerWebId, appUri: app, agentUri,
          groupUri: group.uri, dataAuthorizationUris: [], specialRightsUris: rights }),
        contentType: MIME_TYPES.JSON
      }), ownerWebId);
      // Native post hooks, not this writer, create the grant and attach the
      // authorization registry. Refuse missing/extra/incorrect readback.
      if (exactRecord(await dispatch('access-authorizations.getForApp', identity), ownerWebId, app,
        group.uri, rights, 'interop:hasDataAuthorization') !== authorizationUri) deny();
      const grantUri = exactRecord(await dispatch('access-grants.getForApp', identity), ownerWebId, app,
        group.uri, rights, 'interop:hasDataGrant');
      const receipt = child(await dispatch('app-registrations.post', {
        resource: applicationRegistrationRecord({ podOwner: ownerWebId, appUri: app, agentUri, grantUris: [grantUri] }),
        contentType: MIME_TYPES.JSON
      }), ownerWebId);
      const stored = await dispatch('app-registrations.getForApp', identity);
      if (id(stored, ownerWebId) !== receipt || stored['interop:registeredBy'] !== ownerWebId ||
          stored['interop:registeredAgent'] !== app || !same(stored['interop:hasAccessGrant'], [grantUri])) deny();
      const finished = await dispatch('collective-consent-fence.finish', { ...fenceIdentity, token: outer.token, expectedRevision: outer.revision + 2 });
      // Another outstanding mutation must never be mistaken for a complete
      // initial registration. The SQL consent is still pending here.
      if (!finished || finished.status !== 'stable' || !Number.isSafeInteger(finished.revision) ||
          finished.revision !== outer.revision + 2) deny();
      await current();
      return receipt;
    } catch { failed = true; deny(); }
    finally {
      try {
        if (scope && typeof scope.close === 'function') await scope.close();
      } catch { if (!failed) deny(); }
      finally { if (activeOwner) active.delete(activeOwner); }
    }
  };
}
module.exports = { makeHostedNativeSaiRegistration };
