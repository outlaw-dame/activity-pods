'use strict';
const assert = require('node:assert/strict');
const appCredentials = require('./lib/proof-app-credentials.mts');
const base = require('./fixtures/g1-provider-origin.cts').providerOrigin();
const endpoint = base + '/.disposable-sai-membership/';
const ns = 'http://www.w3.org/ns/solid/interop#';
interface Term {
  type: string;
  value: string;
}
/** A SPARQL JSON result row, with the variables these queries select. */
interface QueryRow {
  set: Term;
  registry: Term;
  registration: Term;
  tree: Term;
  resource: Term;
  p: Term;
  o: Term;
  agentRegistry: Term;
  appRegistration: Term;
}
/** The provider harness's direct, read-only SPARQL access to one Pod dataset. */
type Query = (dataset: string, sparql: string) => Promise<QueryRow[]>;
type Update = (dataset: string, sparql: string) => Promise<unknown>;
type Credential = string | null | undefined;
// The scoped-grant gateway's JSON answers are checked field by field with assertions below.
type JsonBody = any;
type Scoped = Awaited<ReturnType<typeof proveNativeScopedEndpoint>>;

const term = (value: string) => '<' + value + '>';
const pred = (name: string) => term(ns + name);
async function findMembership(owner: string, query: Query) {
  assert.equal(new URL(owner).origin, base);
  assert.match(new URL(owner).pathname, /^\/p8ms[0-9]{16}$/u);
  const dataset = new URL(owner).pathname.slice(1);
  const membershipQuery =
    'SELECT DISTINCT ?set ?registry ?registration ?tree ?resource WHERE { ' +
    term(owner) +
    ' ' +
    pred('hasRegistrySet') +
    ' ?set . ' +
    '?set ' +
    pred('hasDataRegistry') +
    ' ?registry . ' +
    '?registry ' +
    pred('hasDataRegistration') +
    ' ?registration . ' +
    '?registration a ' +
    pred('DataRegistration') +
    ' ; ' +
    pred('registeredBy') +
    ' ' +
    term(owner) +
    ' ; ' +
    pred('registeredShapeTree') +
    ' ?tree ; <http://www.w3.org/ns/ldp#contains> ?resource . ' +
    'FILTER(STRENDS(STR(?tree), "/shapetrees/as/Profile")) ' +
    'FILTER(STRSTARTS(STR(?resource), ' +
    JSON.stringify(owner + '/data/') +
    ')) ' +
    'FILTER EXISTS { ?resource ?p ?o } } ORDER BY ?resource LIMIT 2';
  // Native membership is installed by asynchronous provider listeners.
  // Await the real durable precondition, not a fixed startup delay or
  // fabricated registry. Missing membership still fails the proof.
  const deadline = Date.now() + 15000;
  let rows = await query(dataset, membershipQuery);
  while (!rows.length && Date.now() < deadline) {
    await new Promise(resolve => setTimeout(resolve, 250));
    rows = await query(dataset, membershipQuery);
  }
  assert(rows.length >= 1, 'Native profile registry membership missing');
  const row = rows[0]!;
  for (const key of ['set', 'registry', 'registration', 'resource'] as const) {
    assert.equal(row[key].type, 'uri');
    assert(row[key].value.startsWith(owner + '/data/'));
  }
  assert.equal(row.tree.type, 'uri');
  return {
    dataset,
    registrySetUri: row.set.value,
    registryUri: row.registry.value,
    dataRegistrationUri: row.registration.value,
    resourceUri: row.resource.value,
    shapeTreeUri: row.tree.value
  };
}
async function request(token: Credential, body: object) {
  const response = await fetch(endpoint, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/json', ...(await appCredentials.headers(token, 'POST', endpoint)) },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(30000)
  });
  const text = await response.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    data = null;
  }
  return { status: response.status, data, cache: response.headers.get('cache-control') };
}
async function proveNativeMembershipHttp({
  owner,
  token,
  other,
  appToken,
  query
}: {
  owner: string;
  token: string;
  other?: { webId: string; token: string };
  appToken?: string;
  query: Query;
}) {
  assert.equal(process.env.NODE_ENV, 'test');
  assert.equal(process.env.APODS_SAI_NATIVE_MEMBERSHIP_PROBE, 'confirmed');
  const e = await findMembership(owner, query);
  const input = { shapeTreeUri: e.shapeTreeUri, resourceUri: e.resourceUri };
  const permissions = async () =>
    query(
      e.dataset,
      'SELECT ?s ?p ?o WHERE { GRAPH <http://semapps.org/webacl> { ?s ' +
        '<http://www.w3.org/ns/auth/acl#accessTo> ' +
        term(e.resourceUri) +
        ' ; ?p ?o . } } ORDER BY ?s ?p ?o'
    );
  const before = await permissions();
  const valid = await request(token, input);
  assert.equal(
    valid.status,
    200,
    'Real native membership action refused the owner: ' + JSON.stringify(valid.data).slice(0, 400)
  );
  assert.equal(valid.cache, 'no-store');
  assert.equal(valid.data.owner, owner);
  for (const k of ['registrySetUri', 'registryUri', 'dataRegistrationUri', 'resourceUri', 'shapeTreeUri'] as const) {
    assert.equal(valid.data[k], e[k]);
  }
  assert.equal(valid.data.evidenceOnly, true);
  assert.equal(valid.data.permissionsChanged, false);
  assert.deepEqual(valid.data.authorizations, []);
  for (const [credential, body, label] of [
    [undefined, input, 'anonymous'],
    [token, { ...input, resourceUri: owner + '/data/nonexistent-native-proof' }, 'nonmember'],
    [token, { ...input, dataset: 'settings' }, 'caller dataset'],
    ...(other ? [[other.token, input, 'other owner']] : []),
    ...(appToken ? [[appToken, input, 'registered app impersonation']] : [])
  ] as [Credential, object, string][]) {
    const denied = await request(credential, body);
    assert(
      [400, 401, 403, 422].includes(denied.status),
      label + ' unexpectedly reached native membership: ' + denied.status
    );
  }
  if (other) {
    const foreign = await findMembership(other.webId, query);
    const denied = await request(token, { shapeTreeUri: foreign.shapeTreeUri, resourceUri: foreign.resourceUri });
    assert([400, 401, 403, 422].includes(denied.status), 'Cross-Pod resource selector admitted');
  }
  assert.deepEqual(await permissions(), before, 'Read-only membership probe changed native WebACL');
  console.log(
    JSON.stringify({
      ok: true,
      proof: 'native-membership-actual-https-provider',
      realRegistrySet: true,
      realDataRegistry: true,
      realLdpContainment: true,
      ownerOnly: true,
      otherOwner: Boolean(other),
      appImpersonation: Boolean(appToken),
      noAclMutation: true,
      disposableRouteOnly: true
    })
  );
}
async function proveNativeScopedEndpoint({
  owner,
  token,
  appToken,
  app,
  query,
  update
}: {
  owner: string;
  token: string;
  appToken: string;
  app: string;
  query: Query;
  update: Update;
}) {
  const { randomUUID } = require('node:crypto');
  assert.equal(process.env.APODS_SAI_SCOPED_ENDPOINT_DISPOSABLE, 'confirmed');
  const e = await findMembership(owner, query);
  const target = base + '/.auth-agent/resource-authorizations';
  const submit = async (credential: Credential, body: object) => {
    const res = await fetch(target, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/json', ...(await appCredentials.headers(credential, 'POST', target)) },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(30000)
    });
    const txt = await res.text();
    let data;
    try {
      data = JSON.parse(txt);
    } catch {
      data = null;
    }
    return { status: res.status, data, cache: res.headers.get('cache-control') };
  };
  const discover = async (credential: Credential, patch: Record<string, string> = {}) => {
    const url = new URL(target);
    const selectors = { shapeTreeUri: e.shapeTreeUri, resourceUri: e.resourceUri, agent: app, ...patch };
    for (const [key, value] of Object.entries(selectors)) url.searchParams.set(key, value);
    const res = await fetch(url, {
      redirect: 'manual',
      headers: { accept: 'application/json', ...(await appCredentials.headers(credential, 'GET', url.href)) },
      signal: AbortSignal.timeout(30000)
    });
    const text = await res.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
    return { status: res.status, data, cache: res.headers.get('cache-control') };
  };
  const get = async (resource: string, credential: Credential) => {
    const res = await fetch(resource, {
      redirect: 'manual',
      headers: { accept: 'application/ld+json', ...(await appCredentials.headers(credential, 'GET', resource)) },
      signal: AbortSignal.timeout(30000)
    });
    await res.body?.cancel();
    return res.status;
  };
  const managed = async () =>
    query(
      e.dataset,
      'SELECT ?s ?p ?o WHERE { GRAPH <http://semapps.org/webacl> { ' +
        '?s <http://www.w3.org/ns/auth/acl#agent> ' +
        term(app) +
        ' ; ?p ?o . ' +
        'FILTER(STRSTARTS(STR(?s), "urn:apods:sai:mutation:v1:acl:")) } } ORDER BY ?s ?p ?o'
    );
  const grant = {
    shapeTreeUri: e.shapeTreeUri,
    resourceUri: e.resourceUri,
    expectedRevision: 0,
    operationId: randomUUID(),
    authorizations: [{ grantee: app, accessModes: ['acl:Read'] }]
  };
  assert.equal(await get(e.resourceUri, token), 200);
  assert([403, 404].includes(await get(e.resourceUri, appToken)), 'App already has native private profile access');
  assert.equal((await managed()).length, 0);
  assert([403, 404].includes((await discover(token)).status), 'Discovery fabricated a grant');
  for (const [credential, body] of [
    [null, grant],
    [appToken, grant],
    [token, { ...grant, dataset: 'settings' }],
    [token, { ...grant, resourceUri: owner + '/data/missing-scoped-proof' }],
    [token, { ...grant, authorizations: [{ grantee: app, accessModes: ['acl:Control'] }] }],
    [
      token,
      { ...grant, authorizations: [{ grantee: 'https://unregistered.example/client', accessModes: ['acl:Read'] }] }
    ]
  ] as [Credential, object][]) {
    const denied = await submit(credential, body);
    assert([400, 401, 403, 409, 422].includes(denied.status), 'Invalid scoped operation admitted: ' + denied.status);
  }
  assert.equal((await managed()).length, 0);
  const accepted = await submit(token, grant);
  assert.equal(accepted.status, 200, 'Scoped grant refused: ' + JSON.stringify(accepted.data).slice(0, 400));
  assert.equal(accepted.cache, 'no-store');
  assert.equal(accepted.data.outcome, 'committed-current');
  assert.equal(accepted.data.revision, 1);
  const rows = await managed();
  assert(rows.length > 0);
  const accessTo = rows.filter(r => r.p.value === 'http://www.w3.org/ns/auth/acl#accessTo');
  assert.equal(accessTo.length, 1);
  assert.equal(accessTo[0]!.o.value, e.resourceUri);
  assert(!rows.some(r => r.p.value === 'http://www.w3.org/ns/auth/acl#default'));
  assert.equal(await get(e.resourceUri, appToken), 200, 'Committed scoped Read not effective over HTTP');
  const found = await discover(token);
  assert.equal(found.status, 200, 'Grant discovery refused owner: ' + JSON.stringify(found.data).slice(0, 400));
  assert.equal(found.cache, 'no-store');
  assert.equal(found.data.evidenceOnly, true);
  assert.equal(found.data.permissionsChanged, false);
  assert.equal(found.data.grant.owner, owner);
  assert.equal(found.data.grant.grantee, app);
  assert.equal(found.data.grant.resourceUri, e.resourceUri);
  assert.equal(found.data.grant.revision, 1);
  assert.deepEqual(found.data.grant.accessModes, ['acl:Read']);
  assert(found.data.grant.grantUri.startsWith(owner + '/data/'));
  assert.equal(found.data.grant.delegationAllowed, false);
  for (const [credential, patch] of [
    [null, {}],
    [appToken, {}],
    [token, { agent: 'https://foreign.example/app' }],
    [token, { resourceUri: 'https://foreign.example/data/one' }],
    [token, { dataset: 'settings' }],
    [token, { revision: '1' }]
  ] as [Credential, Record<string, string>][]) {
    assert(
      [400, 401, 403, 404, 422].includes((await discover(credential, patch)).status),
      'Unauthorized grant discovery'
    );
  }
  assert.deepEqual(await managed(), rows);
  const replay = await submit(token, grant);
  assert.equal(replay.status, 200);
  assert.deepEqual(replay.data, accepted.data);
  const conflict = await submit(token, { ...grant, authorizations: [{ grantee: app, accessModes: ['acl:Write'] }] });
  assert([409, 503].includes(conflict.status));
  assert.deepEqual(await managed(), rows);
  const revoke = {
    ...grant,
    expectedRevision: 1,
    operationId: randomUUID(),
    authorizations: [{ grantee: app, accessModes: [] }]
  };
  // Withdraw the real persisted registry association while leaving the
  // resource and its independent permissions intact. No production data.
  const membershipLink =
    term(e.registryUri) + ' ' + pred('hasDataRegistration') + ' ' + term(e.dataRegistrationUri) + ' .';
  await update(e.dataset, 'DELETE DATA { ' + membershipLink + ' }');
  try {
    const membership = await query(
      e.dataset,
      'SELECT ?r WHERE { ' +
        term(e.registryUri) +
        ' ' +
        pred('hasDataRegistration') +
        ' ?r FILTER(sameTerm(?r, ' +
        term(e.dataRegistrationUri) +
        ')) }'
    );
    assert.equal(membership.length, 0);
    assert([403, 404].includes((await discover(token)).status), 'Historical membership appeared current');
    const denied = await submit(token, {
      ...grant,
      expectedRevision: 1,
      operationId: randomUUID(),
      authorizations: [{ grantee: app, accessModes: ['acl:Write'] }]
    });
    assert([403, 409, 503].includes(denied.status), 'Historical membership permitted widening');
    assert.deepEqual(await managed(), rows);
    const removed = await submit(token, revoke);
    assert.equal(removed.status, 200, 'Scoped revoke refused: ' + JSON.stringify(removed.data).slice(0, 400));
    assert.equal(removed.data.revision, 2);
    assert.equal((await managed()).length, 0);
    const retry = await submit(token, revoke);
    assert.equal(retry.status, 200);
    assert.deepEqual(retry.data, removed.data);
    assert(
      [403, 404].includes(await get(e.resourceUri, appToken)),
      'App retained revoked Read with missing membership'
    );
  } finally {
    await update(e.dataset, 'INSERT DATA { ' + membershipLink + ' }');
  }
  assert([403, 404].includes(await get(e.resourceUri, appToken)), 'App retained revoked Read over HTTP');
  assert.equal(await get(e.resourceUri, token), 200);
  assert([403, 404].includes((await discover(token)).status), 'Revoked grant appeared current');
  const historical = await submit(token, grant);
  assert.equal(historical.status, 409);
  assert.equal(historical.data.outcome, 'committed-not-current');
  assert.equal((await managed()).length, 0);
  console.log(
    JSON.stringify({
      ok: true,
      proof: 'native-scoped-resource-endpoint',
      realOwner: true,
      registeredAppDeniedMutation: true,
      exactResourceAcl: true,
      httpGrantRevoke: true,
      cachedReadRevocation: true,
      replay: true,
      historicalReceipt: true,
      membershipLossRevocation: true,
      exactOwnerGrantDiscovery: true,
      productionReleaseClosed: true
    })
  );
  // Independent positive HTTP acceptance for immutable registry discovery.
  // Issue from the exact live provider state through the same conditional
  // compiler/executor, not a seeded pointer or mocked endpoint. The review
  // digest below is synthetic fixture evidence, not a test of remote
  // owner-confirmation UI or hosted document resolution.
  const {
    runScopedRequest,
    executeImmutableCandidate,
    readScopedRegistrySelection
  } = require('../services/utils/sai-scoped-execution.mts');
  const {
    compileReviewedScopedGrantPublication,
    compileScopedRegistryWithdrawal
  } = require('../services/utils/sai-scoped-transaction.mts');
  const { readScopedEpoch } = require('../services/utils/sai-scoped-epoch.mts');
  const storageRoot = owner + '/data';
  const evidence = {
    owner,
    storageRoot,
    registrySetUri: e.registrySetUri,
    registryUri: e.registryUri,
    dataRegistrationUri: e.dataRegistrationUri,
    resourceUri: e.resourceUri,
    shapeTreeUri: e.shapeTreeUri
  };
  const store = { select: (q: string) => query(e.dataset, q), update: (q: string) => update(e.dataset, q) };
  const native = await query(
    e.dataset,
    'SELECT ?agentRegistry ?appRegistration WHERE { ' +
      term(e.registrySetUri) +
      ' ' +
      pred('hasAgentRegistry') +
      ' ?agentRegistry . ?agentRegistry ' +
      pred('hasApplicationRegistration') +
      ' ?appRegistration . ' +
      '?appRegistration ' +
      pred('registeredAgent') +
      ' ' +
      term(app) +
      ' ; ' +
      pred('registeredBy') +
      ' ' +
      term(owner) +
      ' . } LIMIT 2'
  );
  assert.equal(native.length, 1, 'Missing exact native Agent Registry membership');
  const groupUri = app + '#scoped-http-proof',
    needUri = app + '#scoped-http-need';
  const registryIdentity = {
    owner,
    storageRoot,
    registrySetUri: e.registrySetUri,
    agentRegistryUri: native[0]!.agentRegistry.value,
    appRegistrationUri: native[0]!.appRegistration.value,
    grantee: app,
    groupUri
  };
  const epoch = await readScopedEpoch(store, owner, app);
  assert.equal(epoch?.status, 'open');
  const admissionEpochs = [{ grantee: app, token: epoch.token }];
  const approvedNeed = {
    needUri,
    groupUri,
    requestedModes: ['acl:Read'],
    reviewDigest: require('node:crypto')
      .createHash('sha256')
      .update(JSON.stringify(['disposable-reviewed-consent-proof', owner, e.resourceUri]))
      .digest('hex')
  };
  const reviewedRequest = {
    expectedRevision: 2,
    operationId: randomUUID(),
    desired: grant.authorizations,
    admissionEpochs,
    approvedNeed
  };
  const select = async (credential: Credential, patch: Record<string, string> = {}) => {
    const url = new URL(base + '/.auth-agent/scoped-grants');
    for (const [k, v] of Object.entries({ agent: app, groupUri, ...patch })) url.searchParams.set(k, v);
    const res = await fetch(url, {
      redirect: 'manual',
      headers: { accept: 'application/json', ...(await appCredentials.headers(credential, 'GET', url.href)) },
      signal: AbortSignal.timeout(30000)
    });
    let data: JsonBody;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    return { status: res.status, data, cache: res.headers.get('cache-control') };
  };
  assert([403, 404].includes((await select(token)).status), 'Unissued registry selection appeared current');
  assert.equal(await runScopedRequest(store, evidence, reviewedRequest), 'committed-current');
  const previous = await readScopedRegistrySelection(store, registryIdentity);
  assert.deepEqual(previous, { revision: 0, accessGrantUri: null });
  const publication = compileReviewedScopedGrantPublication(
    [{ evidence, input: { revision: 3, grantee: app, accessModes: ['acl:Read'], admissionEpochs, approvedNeed } }],
    '2026-12-12T00:00:00.000Z',
    registryIdentity,
    previous
  );
  assert.equal(await executeImmutableCandidate(store, publication), 'recorded-current');
  const beforeDiscovery = await managed();
  const selected = await select(token);
  assert.equal(
    selected.status,
    200,
    'Live registry discovery refused owner: ' + JSON.stringify(selected.data).slice(0, 400)
  );
  assert.equal(selected.cache, 'no-store');
  assert.deepEqual(selected.data, {
    evidenceOnly: true,
    permissionsChanged: false,
    owner,
    grantee: app,
    groupUri,
    revision: 1,
    accessGrantUri: publication.accessGrantUri,
    dataGrantUris: publication.dataGrantUris
  });
  for (const [credential, patch] of [
    [null, {}],
    [appToken, {}],
    [token, { agent: 'https://foreign.example/app' }],
    [token, { groupUri: 'https://foreign.example/group' }],
    [token, { dataset: 'settings' }],
    [token, { grantUri: publication.accessGrantUri }],
    [token, { revision: '1' }]
  ] as [Credential, Record<string, string>][]) {
    assert(
      [400, 401, 403, 404, 422].includes((await select(credential, patch)).status),
      'Unauthorized private registry discovery'
    );
  }
  assert.deepEqual(await managed(), beforeDiscovery, 'Registry discovery changed WebACL');
  const revoked = await submit(token, { ...revoke, expectedRevision: 3, operationId: randomUUID() });
  assert.equal(
    revoked.status,
    200,
    'Reviewed fixture grant revoke refused: ' + JSON.stringify(revoked.data).slice(0, 400)
  );
  assert.equal(revoked.data.revision, 4);
  assert.equal((await managed()).length, 0);
  assert([403, 404].includes((await select(token)).status), 'Revoked permission remained discoverable');
  const withdrawn = compileScopedRegistryWithdrawal(
    registryIdentity,
    await readScopedRegistrySelection(store, registryIdentity)
  );
  assert.equal(await executeImmutableCandidate(store, withdrawn), 'recorded-current');
  assert([403, 404].includes((await select(token)).status), 'Withdrawn selection remained discoverable');
  console.log(
    JSON.stringify({
      ok: true,
      proof: 'native-private-registry-live-https',
      ownerOnly: true,
      realNativeRegistration: true,
      persistedReviewedFixture: true,
      atomicGrantSelection: true,
      exactDiscovery: true,
      noAclMutationOnRead: true,
      revocationDenied: true,
      withdrawalDenied: true,
      disposableOnly: true
    })
  );
  return { grant, submit, get, managed, e, discover, revision: 4 };
}
/** Positive owner review and confirmation over the real HTTPS gateway,
 * using the live native membership, real hosted application documents and
 * configured Shape Repository. No seeded grant or synthetic review digest. */
async function proveHostedScopedConsentHttp({
  scoped,
  ownerToken,
  appToken,
  app
}: {
  scoped: Scoped;
  ownerToken: string;
  appToken: string;
  app: string;
}) {
  const { randomUUID } = require('node:crypto');
  const fs = require('node:fs/promises');
  const { createScopedConsentFixture } = require('./fixtures/sai-scoped-consent-app.cts');
  const { createLocalSignupApp } = require('../candidates/local-signup-app.js');
  assert.equal(process.env.NODE_ENV, 'test');
  assert.equal(process.env.APODS_SAI_SCOPED_CONSENT_HTTP_DISPOSABLE, 'confirmed');
  assert.equal(app, 'https://app-e2e.test:3443/app');
  const { grant, get, managed, e, submit } = scoped;
  const fixture = createScopedConsentFixture(3443, createLocalSignupApp(3443).appDocument);
  assert.equal(e.shapeTreeUri, fixture.profileTree, 'Real profile membership must match the hosted Need');
  const marker = '/app/e2e-scoped-consent-fixture/active';
  const request = {
    ...grant,
    expectedRevision: scoped.revision,
    operationId: randomUUID(),
    selection: { groupUri: fixture.group, needUri: fixture.need }
  };
  const post = async (route: string, credential: Credential, body: object) => {
    const res = await fetch(base + '/.auth-agent/scoped-consent/' + route, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'application/json',
        ...(await appCredentials.headers(credential, 'POST', base + '/.auth-agent/scoped-consent/' + route))
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(60000)
    });
    let data: JsonBody;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    return { status: res.status, data, cache: res.headers.get('cache-control') };
  };
  const selection = async () => {
    const url = new URL(base + '/.auth-agent/scoped-grants');
    url.searchParams.set('agent', app);
    url.searchParams.set('groupUri', fixture.group);
    const res = await fetch(url, {
      redirect: 'manual',
      headers: { accept: 'application/json', authorization: 'Bearer ' + ownerToken },
      signal: AbortSignal.timeout(30000)
    });
    let data: JsonBody;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    return { status: res.status, data, cache: res.headers.get('cache-control') };
  };
  assert.equal((await managed()).length, 0);
  assert([403, 404].includes(await get(e.resourceUri, appToken)));
  await fs.writeFile(marker, 'confirmed\n', { flag: 'wx', mode: 0o600 });
  try {
    const remote = await fetch(app, {
      headers: { accept: 'application/ld+json' },
      redirect: 'error',
      signal: AbortSignal.timeout(10000)
    });
    assert.equal(remote.status, 200);
    assert.equal(await remote.text(), fixture.appDocument, 'Independent hosted fixture was not selected');
    // Independently qualify the actual provider-owned document resolver
    // before calling the HTTP composition. Do not print remote documents,
    // credential material or arbitrary error messages.
    const {
      createHostedRequirementsResolver,
      activityPodsProfileShapeSubjectAliases
    } = require('../candidates/hosted-sai-document-resolver.mts');
    const resolve = createHostedRequirementsResolver({
      appUri: app,
      returnUri: 'https://app-e2e.test:3443/callback',
      allowedShapeOrigins: [new URL(process.env.SEMAPPS_SHAPE_REPOSITORY_URL!).origin],
      allowedSpecialRights: ['apods:CreateGroup', 'apods:ReadGroups', 'apods:ManageMembers'],
      trustedContexts: {},
      shapeSubjectAliases: activityPodsProfileShapeSubjectAliases
    });
    let manifest;
    try {
      manifest = await resolve(app);
    } catch (error) {
      const frames = String((error as Error | undefined)?.stack || '')
        .split('\n')
        .flatMap(line => {
          const match = line.match(/(hosted-sai-document-resolver\.mts|hosted-sai-manifest\.js):(\d+):\d+/u);
          return match ? [match[1] + ':' + match[2]] : [];
        })
        .slice(0, 5);
      console.error(JSON.stringify({ proof: 'hosted-scoped-resolver-preflight', ok: false, frames }));
      // The Profile Shape Tree is a fixed PUBLIC document, not a Pod
      // resource. In this disposable proof only, identify whether its
      // response uses a default graph wrapper or different subject IRI.
      // No credentials, arbitrary URLs, remote context fetches or raw body
      // in diagnostics.
      try {
        const { createRequire } = require('node:module');
        const jsonld = createRequire(require.resolve('@semapps/jsonld'))('jsonld');
        const fetchGuarded = require('node-fetch');
        const { clientFetchOptions } = require('../config/oidc-client-network-policy.js');
        const uri = fixture.profileTree;
        const result = await fetchGuarded(uri, {
          ...clientFetchOptions(uri),
          headers: { Accept: 'application/ld+json' },
          signal: AbortSignal.timeout(6000)
        });
        try {
          const raw = await result.text();
          assert(Buffer.byteLength(raw) <= 65536);
          const expanded = await jsonld.expand(JSON.parse(raw), {
            base: uri,
            documentLoader: async () => {
              throw Error('Unpinned context');
            }
          });
          const safeSubject = (value: unknown) => {
            if (typeof value !== 'string' || value.length > 2048) return null;
            try {
              const parsed = new URL(value);
              if (parsed.origin !== new URL(uri).origin || parsed.username || parsed.password || parsed.search)
                return null;
              return parsed.pathname + parsed.hash;
            } catch {
              return null;
            }
          };
          console.error(
            JSON.stringify({
              proof: 'public-profile-shape-subject-diagnostic',
              status: result.status,
              rows: expanded.slice(0, 8).map((row: Record<string, unknown>) => ({
                subject: safeSubject(row['@id']),
                graph: Array.isArray(row['@graph']),
                nested: Array.isArray(row['@graph'])
                  ? row['@graph'].slice(0, 8).map(node => safeSubject(node['@id']))
                  : [],
                hasShape: Array.isArray(row['http://www.w3.org/ns/shapetrees#shape'])
              }))
            })
          );
        } finally {
          result.body?.destroy();
        }
      } catch {
        console.error(JSON.stringify({ proof: 'public-profile-shape-subject-diagnostic', ok: false }));
      }
      throw Error('Hosted scoped resolver preflight refused');
    }
    const group = manifest.groups.find((row: { uri: string }) => row.uri === fixture.group);
    assert.equal(group?.necessity, 'optional');
    assert.equal(group?.needs.length, 1);
    assert.equal(group.needs[0].uri, fixture.need);
    assert.equal(group.needs[0].shapeTreeUri, e.shapeTreeUri);
    assert.deepEqual(group.needs[0].accessModes, ['acl:Read']);
    console.log(JSON.stringify({ proof: 'hosted-scoped-resolver-preflight', ok: true }));
    const reviewed = await post('review', ownerToken, request);
    assert.equal(reviewed.status, 200, 'Hosted owner review refused: ' + JSON.stringify(reviewed.data).slice(0, 300));
    assert.equal(reviewed.cache, 'no-store');
    assert.match(reviewed.data.reviewDigest, /^[a-f0-9]{64}$/u);
    assert.equal(reviewed.data.owner, e.resourceUri.split('/data/')[0]);
    assert.equal(reviewed.data.resourceUri, e.resourceUri);
    assert.deepEqual(reviewed.data.approvedModes, ['acl:Read']);
    assert.deepEqual(reviewed.data.previous, { revision: 0, accessGrantUri: null });
    assert.equal((await managed()).length, 0, 'Review must not mutate ACL');
    assert([403, 404].includes((await selection()).status), 'Review published a grant');
    for (const credential of [null, appToken]) {
      const denied = await post('review', credential, request);
      assert([400, 401, 403, 422].includes(denied.status), 'Nonowner review accepted');
    }
    const confirmation = { ...request, reviewDigest: reviewed.data.reviewDigest, previous: reviewed.data.previous };
    const confirmed = await post('confirm', ownerToken, confirmation);
    assert.equal(
      confirmed.status,
      200,
      'Hosted owner confirmation refused: ' + JSON.stringify(confirmed.data).slice(0, 400)
    );
    assert.equal(confirmed.cache, 'no-store');
    assert.equal(confirmed.data.permission.outcome, 'committed-current');
    assert.equal(confirmed.data.permission.revision, scoped.revision + 1);
    assert.equal(confirmed.data.publication.outcome, 'recorded-current');
    assert.equal(await get(e.resourceUri, appToken), 200, 'Confirmed Read not effective');
    const found = await selection();
    assert.equal(found.status, 200);
    assert.equal(found.cache, 'no-store');
    assert.equal(found.data.groupUri, fixture.group);
    assert.equal(found.data.revision, 1);
    assert(found.data.accessGrantUri);
    assert.equal(found.data.dataGrantUris.length, 1);
    const replay = await post('confirm', ownerToken, confirmation);
    assert.equal(replay.status, 200, 'Exact confirmation recovery refused');
    assert.equal(replay.data.permission.outcome, 'committed-current');
    assert.equal(replay.data.publication.outcome, 'recorded-current');
    assert.deepEqual((await selection()).data, found.data, 'Replay changed selected grant');
    const revoked = await submit(ownerToken, {
      ...grant,
      expectedRevision: scoped.revision + 1,
      operationId: randomUUID(),
      authorizations: [{ grantee: app, accessModes: [] }]
    });
    assert.equal(revoked.status, 200);
    assert.equal(revoked.data.revision, scoped.revision + 2);
    assert.equal((await managed()).length, 0);
    assert([403, 404].includes(await get(e.resourceUri, appToken)));
    assert([403, 404].includes((await selection()).status), 'Revoked grant remained discoverable');
    scoped.revision = revoked.data.revision;
    console.log(
      JSON.stringify({
        ok: true,
        proof: 'hosted-scoped-owner-confirmation-real-https',
        realNativeMembership: true,
        hostedNeed: true,
        configuredShapeRepository: true,
        reviewReadOnly: true,
        ownerOnly: true,
        exactEffectiveAcl: true,
        nativeGrantDiscovery: true,
        recovery: true,
        revocation: true,
        disposableOnly: true
      })
    );
  } finally {
    await fs.unlink(marker);
  }
}
async function proveNativeScopedUnregister({
  scoped,
  ownerToken,
  appToken,
  app
}: {
  scoped: Scoped;
  ownerToken: string;
  appToken: string;
  app: string;
}) {
  const { randomUUID } = require('node:crypto');
  const { grant, submit, get, managed, e, discover } = scoped;
  const request = { ...grant, expectedRevision: scoped.revision, operationId: randomUUID() };
  const accepted = await submit(ownerToken, request);
  assert.equal(accepted.status, 200, 'Lifecycle grant failed: ' + JSON.stringify(accepted.data).slice(0, 300));
  assert.equal(await get(e.resourceUri, appToken), 200);
  const remove = await fetch(base + '/.auth-agent/remove-app', {
    method: 'POST',
    redirect: 'manual',
    headers: { authorization: 'Bearer ' + ownerToken, 'content-type': 'application/json' },
    body: JSON.stringify({ appUri: app }),
    signal: AbortSignal.timeout(30000)
  });
  const text = await remove.text();
  assert(
    [200, 201, 204].includes(remove.status),
    'Owner unregister failed: ' + remove.status + ' ' + text.slice(0, 300)
  );
  assert.equal((await managed()).length, 0, 'Unregistration left managed ACL');
  assert([403, 404].includes((await discover(ownerToken)).status), 'Unregistered app grant appeared current');
  assert([401, 403, 404].includes(await get(e.resourceUri, appToken)), 'Unregistered app retained private read');
  const stale = await submit(ownerToken, request);
  assert([403, 409, 503].includes(stale.status), 'Old grant restored after unregister');
  assert.equal((await managed()).length, 0);
  console.log(
    JSON.stringify({
      ok: true,
      proof: 'native-scoped-app-unregister',
      owner: true,
      cleanup: true,
      staleReplayDenied: true
    })
  );
}
module.exports = {
  proveNativeMembershipHttp,
  proveNativeScopedEndpoint,
  proveHostedScopedConsentHttp,
  proveNativeScopedUnregister
};
