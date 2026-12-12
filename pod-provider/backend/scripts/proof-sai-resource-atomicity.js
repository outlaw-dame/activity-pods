'use strict';

/**
 * Disposable cross-store proof, not a production authorization writer.
 * Synthetic grant identities, revision and membership; no HTTP route or
 * service wiring. Verify one conditional update spans default and ACL graphs.
 * Run prepare, replace the store container keeping its data, then verify.
 */
const assert = require('node:assert/strict');
const { createStoreClient } = require('../utils/triplestore-mirror.mts');

const store = createStoreClient({
  url: process.env.STORE_URL || 'http://127.0.0.1:3040/',
  user: process.env.STORE_USER || 'admin',
  password: process.env.STORE_PASSWORD || 'admin',
  timeoutMs: 20000
});
const dataset = 'saiatomicproof';
const prefix = `
PREFIX acl: <http://www.w3.org/ns/auth/acl#>
PREFIX interop: <http://www.w3.org/ns/solid/interop#>
PREFIX ldp: <http://www.w3.org/ns/ldp#>
PREFIX proof: <urn:apods:sai-atomic-proof:>
`;
const graph = '<http://semapps.org/webacl>';
const update = query => store.update(dataset, prefix + query);
const query = async q => JSON.parse(await store.query(dataset, prefix + q, 'application/sparql-results+json'));
const ask = async pattern => (await query('ASK WHERE { ' + pattern + ' }')).boolean;

// All interpolated terms below are fixed fixture identifiers; this is not
// a general-purpose SPARQL query builder or a trusted admission capability.
function grant(candidate, mode) {
  assert(['a', 'b'].includes(candidate));
  assert(['Read', 'Write'].includes(mode));
  return `
    DELETE { proof:state proof:revision 0 . }
    INSERT {
      proof:state proof:revision 1 ; proof:winner proof:${candidate} .
      proof:authorization a interop:DataAuthorization ; interop:grantee proof:app ;
        interop:scopeOfAuthorization interop:SelectedFromRegistry .
      proof:grant a interop:DataGrant ; interop:grantee proof:app ;
        interop:scopeOfGrant interop:SelectedFromRegistry .
      GRAPH ${graph} {
        proof:managed a acl:Authorization ; acl:agent proof:app ;
          acl:accessTo proof:resource ; acl:mode acl:${mode} .
      }
    }
    WHERE {
      proof:state proof:revision 0 .
      proof:container ldp:contains proof:resource .
      FILTER NOT EXISTS { proof:state proof:winner ?winner }
    }`;
}
async function winner() {
  const rows = (await query('SELECT ?winner WHERE { proof:state proof:revision 1 ; proof:winner ?winner }')).results.bindings;
  assert.equal(rows.length, 1);
  const value = rows[0].winner.value;
  assert(['urn:apods:sai-atomic-proof:a', 'urn:apods:sai-atomic-proof:b'].includes(value));
  return value.endsWith(':a') ? 'Read' : 'Write';
}
async function assertCommitted() {
  const mode = await winner();
  assert.equal(await ask(`proof:authorization a interop:DataAuthorization .
    proof:grant a interop:DataGrant .
    GRAPH ${graph} { proof:managed acl:accessTo proof:resource ; acl:agent proof:app ; acl:mode acl:${mode} . }`), true);
  assert.equal(await ask(`GRAPH ${graph} { proof:managed acl:mode acl:${mode === 'Read' ? 'Write' : 'Read'} }`), false);
  assert.equal(await ask(`GRAPH ${graph} { proof:managed acl:default ?container }`), false);
  assert.equal(await ask(`GRAPH ${graph} { proof:managed acl:accessTo proof:sibling }`), false);
}
async function assertRevoked() {
  assert.equal(await ask('proof:state proof:revision 2 ; proof:winner ?winner .'), true);
  assert.equal(await ask('proof:authorization ?p ?o'), false);
  assert.equal(await ask('proof:grant ?p ?o'), false);
  assert.equal(await ask(`GRAPH ${graph} { proof:managed ?p ?o }`), false);
  assert.equal(await ask(`GRAPH ${graph} { proof:independent acl:agent proof:app ; acl:accessTo proof:resource ; acl:mode acl:Read }`), true);
}
async function prepare() {
  assert.equal(await store.exists(dataset), false, 'Use a fresh disposable proof store');
  await store.create(dataset);
  await update(`INSERT DATA {
    proof:state proof:revision 0 .
    GRAPH ${graph} { proof:independent a acl:Authorization ; acl:agent proof:app ;
      acl:accessTo proof:resource ; acl:mode acl:Read . }
  }`);
  // A preflight without current membership cannot commit even a single graph.
  await update(grant('a', 'Read'));
  assert.equal(await ask('proof:state proof:revision 0'), true);
  assert.equal(await ask('proof:grant ?p ?o'), false);
  assert.equal(await ask(`GRAPH ${graph} { proof:managed ?p ?o }`), false);
  await update('INSERT DATA { proof:container ldp:contains proof:resource, proof:sibling . }');
  // Competing writers on one revision: exactly one request commits.
  await Promise.all([update(grant('a', 'Read')), update(grant('b', 'Write'))]);
  await assertCommitted();
}
async function verify() {
  // Fresh process and replacement store container must see the same commit.
  await assertCommitted();
  await update(grant('a', 'Read'));
  await update(grant('b', 'Write'));
  await assertCommitted();
  // Remove only the provenance owned by this fixture's scoped grant.
  await update(`
    DELETE {
      proof:state proof:revision 1 .
      proof:authorization ?ap ?ao .
      proof:grant ?gp ?go .
      GRAPH ${graph} { proof:managed ?wp ?wo . }
    }
    INSERT { proof:state proof:revision 2 . }
    WHERE {
      proof:state proof:revision 1 .
      proof:authorization ?ap ?ao .
      proof:grant ?gp ?go .
      GRAPH ${graph} { proof:managed ?wp ?wo . }
    }`);
  await assertRevoked();
  await update(grant('a', 'Read'));
  await assertRevoked();
  await store.delete(dataset);
}

(async () => {
  const phase = process.argv[2];
  assert(['prepare', 'verify'].includes(phase));
  await (phase === 'prepare' ? prepare() : verify());
  console.log(JSON.stringify({ ok: true, phase, proof: 'sai-resource-atomicity', synthetic: true }));
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
