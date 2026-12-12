'use strict';
const assert = require('node:assert/strict');
const base = 'https://paper-e2e.test:3443';
const endpoint = base + '/.disposable-sai-membership/';
const ns = 'http://www.w3.org/ns/solid/interop#';
const term = value => '<' + value + '>';
const pred = name => term(ns + name);
async function findMembership(owner, query) {
  assert.match(owner, /^https:\/\/paper-e2e\.test:3443\/p8ms[0-9]{16}$/u);
  const dataset = new URL(owner).pathname.slice(1);
  const rows = await query(dataset, 'SELECT DISTINCT ?set ?registry ?registration ?tree ?resource WHERE { ' +
    term(owner) + ' ' + pred('hasRegistrySet') + ' ?set . ' +
    '?set ' + pred('hasDataRegistry') + ' ?registry . ' +
    '?registry ' + pred('hasDataRegistration') + ' ?registration . ' +
    '?registration a ' + pred('DataRegistration') + ' ; ' + pred('registeredBy') + ' ' + term(owner) + ' ; ' +
    pred('registeredShapeTree') + ' ?tree ; <http://www.w3.org/ns/ldp#contains> ?resource . ' +
    'FILTER(STRENDS(STR(?tree), "/shapetrees/as/Profile")) ' +
    'FILTER(STRSTARTS(STR(?resource), ' + JSON.stringify(owner + '/data/') + ')) ' +
    'FILTER EXISTS { ?resource ?p ?o } } ORDER BY ?resource LIMIT 2');
  assert(rows.length >= 1, 'Native profile registry membership missing');
  const row = rows[0];
  for (const key of ['set', 'registry', 'registration', 'resource']) {
    assert.equal(row[key].type, 'uri');
    assert(row[key].value.startsWith(owner + '/data/'));
  }
  assert.equal(row.tree.type, 'uri');
  return { dataset, registrySetUri: row.set.value, registryUri: row.registry.value,
    dataRegistrationUri: row.registration.value, resourceUri: row.resource.value, shapeTreeUri: row.tree.value };
}
async function request(token, body) {
  const response = await fetch(endpoint, { method: 'POST', redirect: 'manual',
    headers: { 'content-type': 'application/json', ...(token ? { authorization: 'Bearer ' + token } : {}) },
    body: JSON.stringify(body), signal: AbortSignal.timeout(30000) });
  const text = await response.text();
  let data; try { data = JSON.parse(text); } catch { data = null; }
  return { status: response.status, data, cache: response.headers.get('cache-control') };
}
async function proveNativeMembershipHttp({ owner, token, other, appToken, query }) {
  assert.equal(process.env.NODE_ENV, 'test');
  assert.equal(process.env.APODS_SAI_NATIVE_MEMBERSHIP_PROBE, 'confirmed');
  const e = await findMembership(owner, query);
  const input = { shapeTreeUri: e.shapeTreeUri, resourceUri: e.resourceUri };
  const permissions = async () => query(e.dataset,
    'SELECT ?s ?p ?o WHERE { GRAPH <http://semapps.org/webacl> { ?s ' +
    '<http://www.w3.org/ns/auth/acl#accessTo> ' + term(e.resourceUri) + ' ; ?p ?o . } } ORDER BY ?s ?p ?o');
  const before = await permissions();
  const valid = await request(token, input);
  assert.equal(valid.status, 200, 'Real native membership action refused the owner: ' +
    JSON.stringify(valid.data).slice(0, 400));
  assert.equal(valid.cache, 'no-store');
  assert.equal(valid.data.owner, owner);
  for (const k of ['registrySetUri', 'registryUri', 'dataRegistrationUri', 'resourceUri', 'shapeTreeUri']) {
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
  ]) {
    const denied = await request(credential, body);
    assert([400, 401, 403, 422].includes(denied.status), label + ' unexpectedly reached native membership: ' + denied.status);
  }
  if (other) {
    const foreign = await findMembership(other.webId, query);
    const denied = await request(token, { shapeTreeUri: foreign.shapeTreeUri, resourceUri: foreign.resourceUri });
    assert([400, 401, 403, 422].includes(denied.status), 'Cross-Pod resource selector admitted');
  }
  assert.deepEqual(await permissions(), before, 'Read-only membership probe changed native WebACL');
  console.log(JSON.stringify({ ok: true, proof: 'native-membership-actual-https-provider',
    realRegistrySet: true, realDataRegistry: true, realLdpContainment: true,
    ownerOnly: true, otherOwner: Boolean(other), appImpersonation: Boolean(appToken), noAclMutation: true,
    disposableRouteOnly: true }));
}
module.exports = { proveNativeMembershipHttp };
