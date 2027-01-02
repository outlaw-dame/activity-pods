'use strict';

/**
 * Cross-dataset G1 integration regression.
 *
 * Uses REAL Fuseki TDB2 datasets for the provider settings ledger and for
 * SAI-shaped Pod authorization/registration RDF. Invokes the actual SAI
 * lifecycle pre/post hooks, consent-fence actions and reservation service.
 * The LDP registry/container adapter and Solid-OIDC gateway are not running
 * here: their reads/callbacks use a narrow SPARQL-backed fixture. This is
 * not a deployed-provider browser-consent E2E test.
 */
const assert: typeof import('node:assert/strict') = require('node:assert/strict');
assert.equal(
  process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED,
  'true',
  'SAI integration requires hooks enabled only inside disposable test process'
);
const crypto: typeof import('node:crypto') = require('node:crypto');
const { AccessAuthorizationsService: access } = require('../services/sai/access-authorizations.mts');
const { AppRegistrationsService: registration } = require('../services/sai/app-registrations.mts');
const { DataRegistrationsService: dataRegistration } = require('../services/sai/data-registrations.mts');
const { CollectiveConsentFenceService: fence } = require('../services/collective-consent-fence.service.mts');
const { makeScopedCollectiveConsentFence } = require('../candidates/scoped-collective-consent-fence.cjs');
const { CollectiveReservationsService: reservation } = require('../services/collective-reservations.service.mts');
const { reserveFingerprint } = require('../services/utils/collective-grant-claims.mts');

const origin = (process.env.FUSEKI_URL || 'http://127.0.0.1:3040').replace(/\/+$/u, '');
const credentials =
  'Basic ' +
  Buffer.from((process.env.FUSEKI_USER || 'admin') + ':' + (process.env.FUSEKI_PASSWORD || 'admin')).toString('base64');
const principal = 'https://provider-proof.example/profile/sai#me';
const app = 'https://paper-proof.example/sai';
const account = '<urn:AuthAccount:g1-sai-proof>';
const reg = '<https://provider-proof.example/sai/registration/proof>';
const auth = '<https://provider-proof.example/sai/authorization/proof>';
const accountNs = 'http://semapps.org/ns/core#';
const interop = 'http://www.w3.org/ns/solid/interop#';
const groupNs = 'http://activitypods.org/ns/core#';
const secret = 'g'.repeat(48),
  idKey = 'i'.repeat(48);
const purpose = 'provider.collective.reservation.v1';
const keyA = 'sai-persisted-proof-key-aaaaaaaa';
const keyB = 'sai-persisted-proof-key-bbbbbbbb';

/** One SPARQL JSON term. */
interface Term {
  value: string;
}
/** A SPARQL JSON result row: one term per projected variable. */
type Row = Record<string, Term>;
/** Parameters of the service calls the SAI hooks and fences make through this harness. */
interface CallParams {
  dataset?: string;
  webId?: string;
  query?: string;
  podOwner?: string;
  appUri?: string;
  [key: string]: unknown;
}
/** A service error as the reservation service throws it. */
interface ServiceError {
  type?: string;
}
/** A stored reservation as the reservation service's _load reads it back. */
interface StoredReservation {
  consentRevision: string;
}
/** A reservation service object standing in for a started Moleculer service. */
interface ReservationInstance {
  settings: Record<string, unknown>;
  _load?: (ctx: unknown, groupId: string) => Promise<StoredReservation | null>;
}

function sparql(dataset: string, kind: 'query', query: string): Promise<Row[]>;
function sparql(dataset: string, kind: 'update', query: string): Promise<null>;
function sparql(dataset: string, kind: string, query: string): Promise<Row[] | boolean | null>;
async function sparql(dataset: string, kind: string, query: string) {
  const response = await fetch(origin + '/' + dataset + '/' + kind, {
    method: 'POST',
    headers: {
      authorization: credentials,
      'content-type': kind === 'query' ? 'application/sparql-query' : 'application/sparql-update',
      accept: 'application/sparql-results+json'
    },
    body: query,
    signal: AbortSignal.timeout(20000)
  });
  const result = await response.text();
  if (!response.ok)
    throw new Error('Fuseki ' + dataset + '/' + kind + ': HTTP ' + response.status + ': ' + result.slice(0, 600));
  if (kind !== 'query') return null;
  const parsed = JSON.parse(result);
  return typeof parsed.boolean === 'boolean' ? parsed.boolean : parsed.results.bindings;
}

const literal = JSON.stringify;
function saiAuthorizationResource() {
  return {
    type: 'interop:AccessAuthorization',
    'interop:grantedBy': principal,
    'interop:grantee': app,
    'interop:hasAccessNeedGroup': 'https://paper-proof.example/access-needs/groups',
    'apods:hasSpecialRights': ['apods:CreateGroup']
  };
}
function appRegistrationResource() {
  return {
    type: 'interop:ApplicationRegistration',
    'interop:registeredBy': principal,
    'interop:registeredAgent': app
  };
}
async function storeRegistration() {
  return sparql(
    'g1_sai_fixture',
    'update',
    'INSERT DATA { ' +
      reg +
      ' a <' +
      interop +
      'ApplicationRegistration> ; ' +
      '<' +
      interop +
      'registeredBy> ' +
      literal(principal) +
      ' ; ' +
      '<' +
      interop +
      'registeredAgent> ' +
      literal(app) +
      ' . }'
  );
}
async function storeAuthorization() {
  return sparql(
    'g1_sai_fixture',
    'update',
    'INSERT DATA { ' +
      auth +
      ' a <' +
      interop +
      'AccessAuthorization> ; ' +
      '<' +
      interop +
      'grantedBy> ' +
      literal(principal) +
      ' ; ' +
      '<' +
      interop +
      'grantee> ' +
      literal(app) +
      ' ; ' +
      '<' +
      interop +
      'hasAccessNeedGroup> ' +
      literal('https://paper-proof.example/access-needs/groups') +
      ' ; ' +
      '<' +
      groupNs +
      'hasSpecialRights> "apods:CreateGroup" . }'
  );
}
async function removeAuthorization() {
  return sparql('g1_sai_fixture', 'update', 'DELETE WHERE { ' + auth + ' ?p ?o . }');
}
async function getRegistration() {
  const rows = await sparql(
    'g1_sai_fixture',
    'query',
    'SELECT ?person ?app WHERE { ' +
      reg +
      ' <' +
      interop +
      'registeredBy> ?person ; <' +
      interop +
      'registeredAgent> ?app . }'
  );
  if (!rows.length) return null;
  assert.equal(rows.length, 1);
  return { 'interop:registeredBy': rows[0]!.person!.value, 'interop:registeredAgent': rows[0]!.app!.value };
}
async function getAuthorization() {
  const rows = await sparql(
    'g1_sai_fixture',
    'query',
    'SELECT ?person ?app ?right WHERE { ' +
      auth +
      ' <' +
      interop +
      'grantedBy> ?person ; <' +
      interop +
      'grantee> ?app ; <' +
      groupNs +
      'hasSpecialRights> ?right . }'
  );
  if (!rows.length) return null;
  return {
    ...saiAuthorizationResource(),
    'interop:grantedBy': rows[0]!.person!.value,
    'interop:grantee': rows[0]!.app!.value,
    'apods:hasSpecialRights': rows.map(row => row.right!.value)
  };
}

async function call(name: string, params: CallParams) {
  if (name === 'triplestore.update' || name === 'triplestore.query') {
    assert.equal(params.dataset, 'settings');
    assert.equal(params.webId, 'system');
    return sparql('settings', name.endsWith('update') ? 'update' : 'query', params.query!);
  }
  if (name === 'collective-consent-fence.begin' || name === 'collective-consent-fence.finish') {
    const method = name.slice('collective-consent-fence.'.length);
    return scopedFence[method](params);
  }
  if (name === 'auth.account.findByWebId') {
    const rows = await sparql(
      'settings',
      'query',
      'SELECT ?webId WHERE { ' +
        account +
        ' a <' +
        accountNs +
        'AuthAccount> ; <' +
        accountNs +
        'webId> ?webId . FILTER NOT EXISTS { ' +
        account +
        ' <' +
        accountNs +
        'deletedAt> ?deleted . } }'
    );
    return rows.length === 1 ? { webId: rows[0]!.webId!.value } : null;
  }
  if (name === 'app-registrations.isRegistered') {
    const registered = await getRegistration();
    return (
      !!registered &&
      registered['interop:registeredBy'] === params.podOwner &&
      registered['interop:registeredAgent'] === params.appUri
    );
  }
  if (name === 'access-authorizations.getSpecialRights') {
    const granted = await getAuthorization();
    return granted && granted['interop:grantedBy'] === params.podOwner && granted['interop:grantee'] === params.appUri
      ? granted['apods:hasSpecialRights']
      : [];
  }
  if (name === 'access-authorizations.get') return getAuthorization();
  if (name === 'app-registrations.get') return getRegistration();
  if (name === 'access-grants.getByAccessNeedGroup') return null;
  // Registry/AccessGrant and cached-resource callbacks are not the tested
  // storage adapter in this proof. Any other action is a harness error.
  if (
    [
      'agent-registry.add',
      'auth-registry.add',
      'auth-registry.remove',
      'ldp.remote.store',
      'applications.attach',
      'access-grants.post'
    ].includes(name)
  )
    return true;
  throw new Error('Unexpected SAI action ' + name);
}
// eslint-disable-next-line @typescript-eslint/no-empty-function -- the default I/O observer does nothing
const scopeFor = (person: string, current = async () => true, onIo = () => {}) =>
  makeScopedCollectiveConsentFence({
    principal: person,
    app,
    assertCurrent: current,
    async executeSettings(request: { principal: string; app: string; subject: string; kind: string; query: string }) {
      assert.equal(request.principal, person);
      assert.equal(request.app, app);
      assert.equal(request.subject, fence.consentSubject(person, app));
      onIo();
      return sparql('settings', request.kind, request.query);
    }
  });
const scopedFence = scopeFor(principal);
const interruptedPrincipal = 'https://provider-proof.example/profile/interrupted#me';
const stalePrincipal = 'https://provider-proof.example/profile/stale-outer#me';
const concurrentPrincipal = 'https://provider-proof.example/profile/concurrent-outer#me';
const ctx = (params: Record<string, unknown>) => ({ params, meta: {}, call });
// ControlledContainer mixin normally provides Moleculer action wrappers that
// convert params into ctx.params. This isolated adapter must preserve that
// calling contract, not invoke service handler functions with bare params.
const authHooks = {
  actions: {
    addPermissionsFromSpecialRights: (params: Record<string, unknown>) =>
      access.actions.addPermissionsFromSpecialRights({ params, call }),
    removePermissionsFromSpecialRights: (params: Record<string, unknown>) =>
      access.actions.removePermissionsFromSpecialRights({ params, call })
  }
};
async function createRegistration() {
  const context = ctx({ resource: appRegistrationResource() });
  await registration.hooks.before.post(context);
  await storeRegistration();
  await registration.hooks.after.post(context, reg.slice(1, -1));
}
async function createAuthorization() {
  const context = ctx({ resource: saiAuthorizationResource() });
  await access.hooks.before.post(context);
  await storeAuthorization();
  await access.hooks.after.post.call(authHooks, context, auth.slice(1, -1));
}
async function revokeAuthorization({ afterBegin }: { afterBegin?: () => Promise<void> } = {}) {
  const context = ctx({ resourceUri: auth.slice(1, -1), webId: 'system' });
  await access.hooks.before.delete(context);
  if (afterBegin) await afterBegin();
  const oldData = await getAuthorization();
  assert(oldData);
  await removeAuthorization();
  await access.hooks.after.delete.call(authHooks, context, {
    oldData,
    resourceUri: auth.slice(1, -1)
  });
}
function paramsFor(key: string) {
  const displayName = 'SAI persistence proof';
  const issuedAt = Date.now() - 1000,
    expiresAt = issuedAt + 60000;
  const requestHash = reserveFingerprint(principal, app, key, displayName);
  const fields = [purpose, principal, app, 'reserve', requestHash, issuedAt, expiresAt];
  return {
    principal,
    app,
    idempotencyKey: key,
    displayName,
    grant: {
      purpose,
      principal,
      app,
      operation: 'reserve',
      requestHash,
      issuedAt,
      expiresAt,
      mac: crypto.createHmac('sha256', secret).update(JSON.stringify(fields)).digest('hex')
    }
  };
}
function reservationInstance() {
  const instance: ReservationInstance = {
    settings: {
      enabled: true,
      consentBridgeEnabled: true,
      providerOrigin: 'https://provider-proof.example',
      secret,
      identityKey: idKey,
      approvedApps: [app]
    }
  };
  instance._load = reservation.methods._load.bind(instance);
  return instance;
}
async function reserve(key: string) {
  return reservation.actions.reserve.handler.call(reservationInstance(), ctx(paramsFor(key)));
}
async function stored(key: string) {
  const groupId =
    'cg_' +
    crypto
      .createHmac('sha256', idKey)
      .update(JSON.stringify([principal, app, key]))
      .digest('hex')
      .slice(0, 32);
  return reservationInstance()._load!(ctx({}), groupId);
}
async function ledger() {
  const rows = await sparql('settings', 'query', fence._test.stateQuery(principal, app));
  assert.equal(rows.length, 1);
  return { revision: Number(rows[0]!.revision!.value), status: rows[0]!.status!.value };
}
async function verifyInterruptedFence() {
  const rows = await sparql('settings', 'query', fence._test.stateQuery(interruptedPrincipal, app));
  assert.equal(rows.length, 1);
  assert.equal(rows[0]!.status!.value, 'blocked');
  assert.equal(Number(rows[0]!.revision!.value), 1);
}
async function proveScopedDenials() {
  let current = true,
    io = 0;
  const scope = scopeFor(
    interruptedPrincipal,
    async () => current,
    () => {
      io++;
    }
  );
  const binding = { principal: interruptedPrincipal, app };
  const denied = { code: 'SCOPED_COLLECTIVE_CONSENT_REFUSED', retryable: false };
  await assert.rejects(scope.begin({ ...binding, principal }), denied);
  await assert.rejects(scope.begin({ ...binding, app: app + '/other' }), denied);
  await assert.rejects(scope.begin({ ...binding, query: 'CLEAR ALL' }), denied);
  assert.equal(io, 0);
  const first = await scope.begin(binding);
  assert.equal(first.status, 'blocked');
  assert.equal(io, 2);
  // A token from this scope is not a transferable settings capability.
  await assert.rejects(scopedFence.finish({ principal, app, token: first.token }), denied);
  await assert.rejects(scope.finish({ ...binding, token: crypto.randomUUID() }), denied);
  assert.equal(io, 2);
  current = false;
  await assert.rejects(scope.finish({ ...binding, token: first.token }), denied);
  current = true;
  await assert.rejects(scope.finish({ ...binding, token: first.token }), denied);
  assert.equal(io, 2);
  scope.close();
  await assert.rejects(scope.begin(binding), denied);
  await verifyInterruptedFence();
  const stale = scopeFor(stalePrincipal);
  const staleBinding = { principal: stalePrincipal, app };
  const outer = await stale.begin(staleBinding);
  const nested = await stale.begin(staleBinding);
  // A competing mutation advances the ledger beyond the expected revision.
  const concurrentScope = scopeFor(stalePrincipal);
  const external = await concurrentScope.begin(staleBinding);
  const nestedResult = await stale.finish({ ...staleBinding, token: nested.token });
  assert.equal(nestedResult.status, 'blocked');
  await concurrentScope.finish({ ...staleBinding, token: external.token });
  // Even though competing tokens are now finished, their revision advance
  // means the outer finish must leave its token durably blocked.
  await assert.rejects(stale.finish({ ...staleBinding, token: outer.token, expectedRevision: 2 }), denied);
  stale.close();
  concurrentScope.close();
  await verifyStaleOuter();
  // Separate real-store control: even a matching revision is insufficient
  // while another mutation remains pending. The strict finish may not
  // consume either token.
  const concurrent = scopeFor(concurrentPrincipal);
  const concurrentBinding = { principal: concurrentPrincipal, app };
  const firstToken = await concurrent.begin(concurrentBinding);
  await concurrent.begin(concurrentBinding);
  await assert.rejects(
    concurrent.finish({ ...concurrentBinding, token: firstToken.token, expectedRevision: 2 }),
    denied
  );
  concurrent.close();
  await verifyConcurrentOuter();
}
async function verifyConcurrentOuter() {
  const rows = await sparql('settings', 'query', fence._test.stateQuery(concurrentPrincipal, app));
  assert.equal(rows.length, 1);
  assert.equal(rows[0]!.status!.value, 'blocked');
  assert.equal(Number(rows[0]!.revision!.value), 2);
  const pending = await sparql(
    'settings',
    'query',
    'PREFIX apods: <http://activitypods.org/ns/core#> SELECT ?pending WHERE { ' +
      fence.consentSubject(concurrentPrincipal, app) +
      ' apods:collectivePendingMutation ?pending } LIMIT 3'
  );
  assert.equal(pending.length, 2);
}
async function verifyStaleOuter() {
  const rows = await sparql('settings', 'query', fence._test.stateQuery(stalePrincipal, app));
  assert.equal(rows.length, 1);
  assert.equal(rows[0]!.status!.value, 'blocked');
  assert.equal(Number(rows[0]!.revision!.value), 3);
  const pending = await sparql(
    'settings',
    'query',
    'PREFIX apods: <http://activitypods.org/ns/core#> SELECT ?pending WHERE { ' +
      fence.consentSubject(stalePrincipal, app) +
      ' apods:collectivePendingMutation ?pending } LIMIT 2'
  );
  assert.equal(pending.length, 1);
}
// Actual SELECT executed by the native DataRegistration action on the same
// disposable persisted Jena dataset. Registry and containment reads use
// SPARQL fixture adapters; no claim of a mounted LDP gateway here.
async function proveDataRegistration(phase: 'prepare' | 'verify') {
  const dataset = 'g1_sai_fixture';
  const owner = 'https://provider-proof.example/' + dataset;
  const root = owner + '/data',
    container = root + '/articles',
    registry = root + '/registry';
  const resource = root + '/flat-resource',
    tree = 'https://shapes-proof.example/articles#tree';
  const registrySet = root + '/registry-set';
  const term = (value: string) => '<' + value + '>';
  const pred = (name: string) => term(interop + name);
  const ldpContains = '<http://www.w3.org/ns/ldp#contains>';
  const statement = (id: string) =>
    term(id) +
    ' a ' +
    pred('DataRegistration') +
    ' ; ' +
    pred('registeredBy') +
    ' ' +
    term(owner) +
    ' ; ' +
    pred('registeredShapeTree') +
    ' ' +
    term(tree) +
    ' . ';
  if (phase === 'prepare') {
    await sparql(
      dataset,
      'update',
      'INSERT DATA { ' +
        statement(container) +
        term(registry) +
        ' a ' +
        pred('DataRegistry') +
        ' ; ' +
        pred('hasDataRegistration') +
        ' ' +
        term(container) +
        ' . ' +
        term(container) +
        ' ' +
        ldpContains +
        ' ' +
        term(resource) +
        ' . ' +
        term(owner) +
        ' ' +
        pred('hasRegistrySet') +
        ' ' +
        term(registrySet) +
        ' . ' +
        term(registrySet) +
        ' a ' +
        pred('RegistrySet') +
        ' ; ' +
        pred('hasDataRegistry') +
        ' ' +
        term(registry) +
        ' . ' +
        term(resource) +
        ' a <urn:apods:proof:Article> . }'
    );
  }
  const calls: string[] = [];
  const context = {
    params: { podOwner: owner, shapeTreeUri: tree, resourceUri: resource },
    meta: { webId: owner },
    async call(name: string, params: CallParams) {
      calls.push(name);
      if (name === 'ldp.remote.isRemote') {
        assert.deepEqual(params, { resourceUri: owner, dataset });
        return false;
      }
      if (name === 'solid-storage.getUrl') {
        assert.equal(params.webId, owner);
        return root;
      }
      if (name === 'auth.account.findByWebId') {
        assert.equal(params.webId, owner);
        return { webId: owner, username: dataset };
      }
      if (name === 'triplestore.query') {
        assert.equal(params.dataset, dataset);
        assert.equal(params.webId, 'system');
        return sparql(dataset, 'query', params.query!);
      }
      if (name === 'registry-set.getResourceUri') {
        assert.equal(params.webId, owner);
        return registrySet;
      }
      if (name === 'data-registry.get') {
        assert.equal(params.webId, owner);
        const rows = await sparql(
          dataset,
          'query',
          'SELECT ?registration WHERE { ' +
            term(registry) +
            ' a ' +
            pred('DataRegistry') +
            ' ; ' +
            pred('hasDataRegistration') +
            ' ?registration }'
        );
        return {
          id: registry,
          type: 'interop:DataRegistry',
          'interop:hasDataRegistration': rows.map(r => r.registration!.value)
        };
      }
      if (name === 'ldp.container.includes') {
        assert.deepEqual(params, { containerUri: container, resourceUri: resource, webId: owner });
        const rows = await sparql(
          dataset,
          'query',
          'SELECT ?resource WHERE { ' +
            term(container) +
            ' ' +
            ldpContains +
            ' ?resource FILTER(?resource = ' +
            term(resource) +
            ') }'
        );
        return rows.length === 1;
      }
      throw Error('Unexpected membership action ' + name);
    }
  };
  interface ActionOpts {
    parentCtx: Record<string, unknown>;
  }
  const self = {
    actions: {
      getByShapeTree(params: Record<string, unknown>, opts: ActionOpts) {
        return dataRegistration.actions.getByShapeTree.call(self, { ...opts.parentCtx, params });
      },
      resolveResourceMembership(params: Record<string, unknown>, opts: ActionOpts) {
        return dataRegistration.actions.resolveResourceMembership.handler.call(self, { ...opts.parentCtx, params });
      },
      prepareResourceAuthorizationBatch(params: Record<string, unknown>, opts: ActionOpts) {
        return dataRegistration.actions.prepareResourceAuthorizationBatch.handler.call(self, {
          ...opts.parentCtx,
          params
        });
      }
    }
  };
  const read = () => dataRegistration.actions.getByShapeTree.call(self, context);
  const membership = () => dataRegistration.actions.resolveResourceMembership.handler.call(self, context);
  assert.equal(await read(), container);
  const expected = {
    owner,
    registryUri: registry,
    dataRegistrationUri: container,
    shapeTreeUri: tree,
    resourceUri: resource
  };
  assert.deepEqual(await membership(), expected);
  const batch = [
    { grantee: app, accessModes: ['acl:Read'] },
    { grantee: 'https://other-proof.example/bob', accessModes: [] }
  ];
  const preflight = (authorizations = batch) =>
    dataRegistration.actions.prepareResourceAuthorizationBatch.handler.call(self, {
      ...context,
      params: { shapeTreeUri: tree, resourceUri: resource, authorizations }
    });
  const mutationEvidence = () =>
    dataRegistration.actions.prepareResourceMutationEvidence.handler.call(self, {
      ...context,
      params: { shapeTreeUri: tree, resourceUri: resource, authorizations: batch }
    });
  const countTriples = async () =>
    (await sparql(dataset, 'query', 'SELECT (COUNT(*) AS ?count) WHERE { ?s ?p ?o }'))[0]!.count!.value;
  const before = await countTriples();
  assert.deepEqual(await preflight(), {
    ...expected,
    authorizations: batch,
    evidenceOnly: true,
    permissionsChanged: false
  });
  assert.deepEqual(await mutationEvidence(), {
    ...expected,
    storageRoot: root,
    registrySetUri: registrySet,
    authorizations: batch,
    evidenceOnly: true,
    permissionsChanged: false
  });
  const priorCalls = calls.length;
  await assert.rejects(
    () => preflight([...batch, { grantee: 'https://invalid-proof.example/app', accessModes: ['acl:Admin'] }]),
    { code: 'SAI_SCOPE_REFUSED' }
  );
  assert.deepEqual(calls.slice(priorCalls), ['auth.account.findByWebId']);
  assert.equal(await countTriples(), before, 'Preflight must not mutate persisted data');
  if (phase === 'prepare') {
    const registrySetLink = term(registrySet) + ' ' + pred('hasDataRegistry') + ' ' + term(registry) + ' .';
    await sparql(dataset, 'update', 'DELETE DATA { ' + registrySetLink + ' }');
    try {
      await preflight(); // Legacy evidence alone does not see the withdrawn link.
      await assert.rejects(mutationEvidence, { code: 'SAI_DATA_REGISTRATION_SCOPE_REFUSED' });
    } finally {
      await sparql(dataset, 'update', 'INSERT DATA { ' + registrySetLink + ' }');
    }
    const duplicate = root + '/duplicate-registration';
    await sparql(dataset, 'update', 'INSERT DATA { ' + statement(duplicate) + ' }');
    try {
      await assert.rejects(read, { code: 'SAI_DATA_REGISTRATION_SCOPE_REFUSED' });
    } finally {
      await sparql(dataset, 'update', 'DELETE WHERE { ' + term(duplicate) + ' ?p ?o }');
    }
    const triple = term(container) + ' ' + ldpContains + ' ' + term(resource) + ' .';
    await sparql(dataset, 'update', 'DELETE DATA { ' + triple + ' }');
    try {
      await assert.rejects(membership, { code: 'SAI_DATA_REGISTRATION_SCOPE_REFUSED' });
      await assert.rejects(preflight, { code: 'SAI_DATA_REGISTRATION_SCOPE_REFUSED' });
    } finally {
      await sparql(dataset, 'update', 'INSERT DATA { ' + triple + ' }');
    }
    const registryTriple = term(registry) + ' ' + pred('hasDataRegistration') + ' ' + term(container) + ' .';
    await sparql(dataset, 'update', 'DELETE DATA { ' + registryTriple + ' }');
    try {
      await assert.rejects(membership, { code: 'SAI_DATA_REGISTRATION_SCOPE_REFUSED' });
    } finally {
      await sparql(dataset, 'update', 'INSERT DATA { ' + registryTriple + ' }');
    }
  }
  console.log(
    JSON.stringify({
      ok: true,
      proof: 'native-data-registration-membership',
      phase,
      realTdb2: true,
      exactNativeLookup: true,
      flatResource: true,
      registryAndContainmentRequired: true,
      duplicateDenied: phase === 'prepare',
      boundedBatchPreflight: true,
      invalidBatchDeniedBeforeMembership: true,
      preflightDidNotMutate: true,
      mutationEvidenceReadOnly: true,
      caveat: 'Registry and containment actions use SPARQL-backed fixture adapters'
    })
  );
}
async function prepare() {
  await proveScopedDenials();
  await sparql(
    'settings',
    'update',
    'INSERT DATA { ' +
      account +
      ' a <' +
      accountNs +
      'AuthAccount> ; <' +
      accountNs +
      'webId> ' +
      literal(principal) +
      ' . }'
  );
  const outer = await scopedFence.begin({ principal, app });
  assert.deepEqual(await ledger(), { revision: 1, status: 'blocked' });
  await createRegistration();
  assert.deepEqual(await ledger(), { revision: 2, status: 'blocked' });
  await createAuthorization();
  // Both real native hooks finished, but the registration-wide token still
  // denies a Group reservation even with complete native capability records.
  assert.deepEqual(await ledger(), { revision: 3, status: 'blocked' });
  await assert.rejects(reserve(keyA), (err: ServiceError) => err.type === 'COLLECTIVE_CONSENT_FENCE_REQUIRED');
  const finished = await scopedFence.finish({ principal, app, token: outer.token, expectedRevision: 3 });
  assert.deepEqual(finished, { revision: 3, status: 'stable' });
  assert.deepEqual(await ledger(), { revision: 3, status: 'stable' });
  const first = await reserve(keyA);
  assert.equal(first.stage, 'reserved');
  assert.equal((await stored(keyA))!.consentRevision, '3');

  await revokeAuthorization({
    afterBegin: async () => {
      // The persisted SAI right still exists; durable pending marker must deny.
      assert.deepEqual(await ledger(), { revision: 4, status: 'blocked' });
      await assert.rejects(reserve(keyB), (err: ServiceError) => err.type === 'COLLECTIVE_CONSENT_FENCE_REQUIRED');
    }
  });
  assert.deepEqual(await ledger(), { revision: 4, status: 'stable' });
  await assert.rejects(reserve(keyB), (err: ServiceError) => err.type === 'COLLECTIVE_APP_CONSENT_MISSING');

  await createAuthorization();
  assert.deepEqual(await ledger(), { revision: 5, status: 'stable' });
  const second = await reserve(keyB);
  assert.equal(second.stage, 'reserved');
  await assert.rejects(reserve(keyA), (err: ServiceError) => err.type === 'COLLECTIVE_STALE_CONSENT_REVISION');
  assert.equal((await stored(keyB))!.consentRevision, '5');
  console.log(
    JSON.stringify({
      ok: true,
      proof: 'persisted-sai-revoke-regrant',
      phase: 'prepare',
      scopedSettingsFence: true,
      registrationWideFence: true,
      staleOuterBlocked: true,
      concurrentOuterBlocked: true,
      interruptedFenceBlocked: true,
      caveat: 'LDP, browser OAuth consent and settings storage credentials use fixture adapters'
    })
  );
}
async function verify() {
  await verifyInterruptedFence();
  await verifyStaleOuter();
  await verifyConcurrentOuter();
  assert.deepEqual(await ledger(), { revision: 5, status: 'stable' });
  assert(await getRegistration());
  assert.deepEqual((await getAuthorization())!['apods:hasSpecialRights'], ['apods:CreateGroup']);
  assert.equal((await stored(keyA))!.consentRevision, '3');
  assert.equal((await stored(keyB))!.consentRevision, '5');
  await assert.rejects(reserve(keyA), (err: ServiceError) => err.type === 'COLLECTIVE_STALE_CONSENT_REVISION');
  const response = await reserve(keyB);
  assert.equal(response.stage, 'reserved');
  console.log(
    JSON.stringify({
      ok: true,
      proof: 'persisted-sai-revoke-regrant',
      phase: 'verify',
      staleOuterBlockedAfterRestart: true,
      concurrentOuterBlockedAfterRestart: true,
      interruptedFenceBlockedAfterRestart: true,
      caveat: 'LDP and browser OAuth consent ceremony use fixture adapters'
    })
  );
}
(async () => {
  if (process.argv[2] === 'prepare') {
    await prepare();
    await proveDataRegistration('prepare');
  } else if (process.argv[2] === 'verify') {
    await verify();
    await proveDataRegistration('verify');
  } else throw new Error('Expected prepare or verify');
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
