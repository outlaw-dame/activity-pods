'use strict';

/** Disposable real native provider qualification, invoked by the existing
 * Solid-OIDC acceptance. No seeded grant and no hosted activation.
 * The fixture administrator is used solely to independently inspect
 * persisted RDF; this is NOT a qualified hosted storage-reader credential.
 */
const assert = require('node:assert/strict');
const { normalizeHostedManifest } = require('../candidates/hosted-sai-manifest');
const RIGHTS = Object.freeze(['apods:CreateGroup', 'apods:ManageMembers', 'apods:ReadGroups']);
const APODS = 'http://activitypods.org/ns/core#';
const I = 'http://www.w3.org/ns/solid/interop#';
const ACL = 'http://www.w3.org/ns/auth/acl#';
async function prepareHostedSaiProof({ appUri, returnUri, owner, query }) {
  assert.equal(process.env.NODE_ENV, 'test');
  assert.equal(process.env.APODS_ATPROTO_TEST_STORAGE_DISPOSABLE, 'confirmed');
  assert.equal(process.env.G1_E2E_ALLOW_PRIVATE_CLIENT_HOST, 'app-e2e.test');
  assert.equal(appUri, 'https://app-e2e.test:3443/app');
  assert.equal(returnUri, 'https://app-e2e.test:3443/callback');
  assert.match(owner, /^https:\/\/paper-e2e\.test:3443\/p8ms[0-9]{16}$/u);
  assert.equal(typeof query, 'function');
  const dataset = new URL(owner).pathname.slice(1);
  const { createHostedRequirementsResolver } = await import('../candidates/hosted-sai-document-resolver.mts');
  const options = { appUri, returnUri, allowedShapeOrigins: [], allowedSpecialRights: RIGHTS, trustedContexts: {} };
  const resolve = createHostedRequirementsResolver(options);
  // Actual CA-verified HTTPS through the existing guarded DNS/socket agent,
  // including both application and OIDC representations and the need group.
  const approval = normalizeHostedManifest(await resolve(appUri), { appUri, returnUri });
  assert.deepEqual(approval.requirements.required, RIGHTS);
  assert.deepEqual(approval.requirements.optional, []);
  assert.deepEqual(approval.manifest.groups, [{
    uri: new URL('/access-need', appUri).href, necessity: 'required', rights: RIGHTS, needs: []
  }]);
  assert.deepEqual(normalizeHostedManifest(await resolve(appUri), { appUri, returnUri }), approval);
  for (const path of ['/resolver-redirect', '/resolver-oversize', '/resolver-context']) {
    const address = new URL(path, appUri).href;
    await assert.rejects(createHostedRequirementsResolver({ ...options, appUri: address })(address));
  }
  const loopback = 'https://127.0.0.1:3443/app';
  await assert.rejects(createHostedRequirementsResolver({ ...options, appUri: loopback,
    returnUri: 'https://127.0.0.1:3443/callback' })(loopback));
  // These flags are confined to the independent disposable proof process.
  process.env.ATPROTO_SAI_ACTIVATION_DISPOSABLE = 'confirmed';
  process.env.ATPROTO_FUSEKI_ISOLATION_DISPOSABLE = 'confirmed';
  const { hostedSpecialRightsEvidenceScope, queryNativeSaiEvidence, verifyNativeSaiEvidence } =
    await import('../candidates/atproto-signed-repo-proof/native-sai-pg-consent-attestor.mjs');
  const scope = hostedSpecialRightsEvidenceScope({ owner, approval, acceptedAccessNeeds: [], acceptedSpecialRights: RIGHTS });
  const expected = RIGHTS.map(right => APODS + right.slice(6));
  async function assertNoDirectAcl() {
    // Inspect explicit application ACL entries in both default and named
    // graphs. This does NOT prove inherited/group/class effective rights.
    const pattern = '?authorization acl:agent <' + appUri + '> ; acl:mode ?mode ; ?predicate ?target .';
    const rows = await query(dataset, 'PREFIX acl: <' + ACL + '> SELECT ?authorization ?target ?mode WHERE { ' +
      '{ ' + pattern + ' } UNION { GRAPH ?g { ' + pattern + ' } } ' +
      'VALUES ?predicate { acl:accessTo acl:default acl:defaultForNew } ' +
      'FILTER(?target = <' + owner + '> || STRSTARTS(STR(?target), ' + JSON.stringify(owner + '/') + ')) } LIMIT 1');
    assert.equal(rows.length, 0, 'Group-only consent unexpectedly grants direct owner Pod ACL rights');
  }
  async function verifyPersisted() {
    const nativeQuery = queryNativeSaiEvidence(scope);
    const evidence = verifyNativeSaiEvidence(await query(dataset, nativeQuery), scope);
    assert.deepEqual(evidence.rights, expected);
    const rows = await query(dataset, 'PREFIX i: <' + I + '> PREFIX apods: <' + APODS + '> ' +
      'SELECT ?authorization ?registry ?right ?need ?data WHERE { ' +
      '?authorization a i:AccessAuthorization ; i:grantedBy <' + owner + '> ; i:grantee <' + appUri + '> . ' +
      'OPTIONAL { <' + owner + '> i:hasRegistrySet/i:hasAuthorizationRegistry ?registry . ' +
      '?registry i:hasAccessAuthorization ?authorization . } ' +
      'OPTIONAL { ?authorization apods:hasSpecialRights ?right . } ' +
      'OPTIONAL { ?authorization i:hasAccessNeedGroup ?need . } ' +
      'OPTIONAL { ?authorization i:hasDataAuthorization ?data . } } LIMIT 65');
    assert.equal(rows.length, expected.length, 'Unexpected native access authorization rows');
    assert.equal(new Set(rows.map(r => r.authorization.value)).size, 1);
    assert.equal(new Set(rows.map(r => r.registry?.value)).size, 1);
    for (const row of rows) {
      assert.equal(row.authorization.type, 'uri');
      assert(row.authorization.value.startsWith(owner + '/'));
      assert.equal(row.registry?.type, 'uri');
      assert(row.registry.value.startsWith(owner + '/'));
      assert.equal(row.right?.type, 'uri');
      assert.equal(row.need?.value, scope.needGroup);
      assert.equal(row.data, undefined, 'Group-only authorization unexpectedly links data authorization');
    }
    assert.deepEqual(rows.map(r => r.right.value).sort(), expected);
    await assertNoDirectAcl();
    const second = verifyNativeSaiEvidence(await query(dataset, nativeQuery), scope);
    assert.deepEqual(second.digest, evidence.digest);
  }
  return Object.freeze({ requiredRights: approval.requirements.required, assertNoDirectAcl, verifyPersisted });
}
module.exports = { prepareHostedSaiProof };
