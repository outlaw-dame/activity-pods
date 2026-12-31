/** Real-store fixture sharing the existing LDP store-proof broker. No keys
 * are provisioned or secrets written: the RDF records reproduce the exact
 * published SemApps 1.3.6 key metadata. This qualifies storage lookup only;
 * provider actor/key readback, proof signing and managed admission remain
 * separate gates. */
import assert from 'node:assert/strict';
import { resolveStoredAssertionKeyBinding } from '../lib/activitypub-assertion-key-binding.mts';
import { resolveStoredRootCreate } from '../middlewares/lazy-post-collections.mts';

interface Broker {
  call: (action: string, params: Record<string, unknown>, options?: { meta: Record<string, unknown> }) => Promise<unknown>;
}
const AS = 'https://www.w3.org/ns/activitystreams';
const PREFIX = `PREFIX as: <${AS}#>
PREFIX sec: <https://w3id.org/security#>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>`;
// Public fixture values only; no secret key bytes in the dataset or query.
const MATERIAL = 'z6MkwXG2WjeQnNxSoynSGYU8V9j3QzP3JSqhdmkHc6SaVWoT';
const OTHER_MATERIAL = 'z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2';

export async function proveAssertionKeyBinding(broker: Broker, { baseUrl, dataset }: { baseUrl: string; dataset: string }) {
  const actorUri = new URL(dataset, baseUrl).href;
  const publicKeyId = `${actorUri}/data/public-key/fixture`;
  const privateKeyId = `${actorUri}/data/key/fixture`;
  const duplicatePrivate = `${actorUri}/data/key/duplicate`;
  const duplicatePublic = `${actorUri}/data/public-key/duplicate`;
  const foreignActor = new URL('another-proof-pod', baseUrl).href;
  const ctx = { call: (action: string, params: Record<string, unknown>, opts?: { meta: Record<string, unknown> }) =>
    broker.call(action, params, opts) };
  const update = (operation: 'INSERT' | 'DELETE', triples: string) =>
    broker.call('triplestore.update', { dataset, webId: 'system', query: `${PREFIX} ${operation} DATA { ${triples} }` });
  const post = (resource: Record<string, unknown>) => broker.call('ldp.container.post', {
    containerUri: actorUri, resource: { '@context': AS, ...resource },
    contentType: 'application/ld+json', webId: 'system'
  });
  const rootUri = await post({ type: 'Note', attributedTo: actorUri, to: `${AS}#Public`, content: 'Public proof root' });
  assert.ok(typeof rootUri === 'string');
  const activityUri = await post({ type: 'Create', actor: actorUri, object: rootUri,
    to: `${AS}#Public`, context: `${rootUri}/context/history` });
  assert.ok(typeof activityUri === 'string');
  await broker.call('webacl.resource.addRights', {
    resourceUri: activityUri, additionalRights: { anon: { read: true } }, webId: 'system'
  }, { meta: { dataset, webId: 'system' } });
  await update('INSERT', `<${actorUri}> a as:Person ; as:outbox <${actorUri}/proof-outbox> .
    <${actorUri}/proof-outbox> a as:OrderedCollection ; as:items <${activityUri}> .`);
  // Use the same root Create authority as lazy history, with a real LDP/ACL
  // read, not a manufactured activity or mock of triplestore/keys.
  assert.equal(await resolveStoredRootCreate(ctx, { rootUri, ownerUri: actorUri, dataset, webId: 'anon', baseUrl }), activityUri);
  console.log('ok   the exact persisted public root Create is readable from its owner outbox');

  const keyRecords = (owner: string, pub: string, priv: string) =>
    `<${owner}> a as:Person ; sec:assertionMethod <${pub}> .
    <${pub}> a <urn:ed25519-key> ; sec:owner <${owner}> ; sec:controller <${owner}> ;
      sec:publicKeyMultibase "${MATERIAL}"^^sec:multibase .
    <${priv}> a <urn:ed25519-key> ; sec:owner <${owner}> ; sec:controller <${owner}> ;
      sec:publicKeyMultibase "${MATERIAL}"^^sec:multibase ; rdfs:seeAlso <${pub}> .`;
  let calls = 0;
  const selectorCtx = { call: async (action: string, params: Record<string, unknown>) => {
    calls += 1;
    assert.equal(action, 'triplestore.query');
    assert.equal(params.dataset, dataset);
    assert.equal(params.webId, 'system');
    assert.ok(typeof params.query === 'string');
    assert.match(params.query, /SELECT DISTINCT \?publicKey \?privateKey \?binding WHERE/);
    assert.match(params.query, /LIMIT 2$/);
    assert.doesNotMatch(params.query, /secretKeyMultibase|privateKeyPem/);
    assert.doesNotMatch(params.query, new RegExp(MATERIAL));
    return broker.call(action, params);
  } };
  const resolve = (ownerUri = actorUri, accountDataset = dataset, group = false) =>
    resolveStoredAssertionKeyBinding(selectorCtx, {
      actorUri: ownerUri, baseUrl, account: { webId: ownerUri, username: accountDataset, group }
    });
  const check = async (label: string, expected: unknown, owner = actorUri) => {
    const before = calls;
    assert.deepEqual(await resolve(owner), expected, label);
    assert.equal(calls - before, 1);
    console.log(`ok   ${label}`);
  };
  const change = async (label: string, triples: string) => {
    await update('INSERT', triples);
    try { await check(label, null); } finally { await update('DELETE', triples); }
  };
  const records = keyRecords(actorUri, publicKeyId, privateKeyId);
  await update('INSERT', records);
  await check('a unique current, attached Ed25519 key has the exact scoped IDs', { publicKeyId, privateKeyId });
  await change('a second private link, even without valid metadata, is ambiguous', `<${duplicatePrivate}> rdfs:seeAlso <${publicKeyId}> .`);
  await change('a second current assertion method, even without a private link, is ambiguous',
    `<${actorUri}> sec:assertionMethod <${duplicatePublic}> . <${duplicatePublic}> a <urn:ed25519-key> .`);
  await change('a conflicting controller is refused', `<${privateKeyId}> sec:controller <${foreignActor}> .`);
  await change('a conflicting owner is refused', `<${publicKeyId}> sec:owner <${foreignActor}> .`);
  await change('a revoked current verification method is refused', `<${publicKeyId}> sec:revoked true .`);
  await change('legacy expiry alias is refused until a lifecycle policy is qualified', `<${privateKeyId}> sec:expires "2030-01-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .`);
  await change('canonical expired public key date is refused', `<${publicKeyId}> sec:expiration "2000-01-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .`);
  await change('canonical future expiry is also refused until lifecycle is qualified', `<${privateKeyId}> sec:expiration "2099-01-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .`);
  await change('conflicting typed public material on the private record is refused (sameTerm)',
    `<${privateKeyId}> sec:publicKeyMultibase "${OTHER_MATERIAL}"^^sec:multibase .`);
  await change('conflicting typed public material on the public record is refused (sameTerm)',
    `<${publicKeyId}> sec:publicKeyMultibase "${OTHER_MATERIAL}"^^sec:multibase .`);
  await change('a second target of the private rdfs:seeAlso binding is refused',
    `<${privateKeyId}> rdfs:seeAlso <${duplicatePublic}> .`);
  await change('an actor typed both Person and Group is refused', `<${actorUri}> a as:Group .`);

  const attachment = `<${actorUri}> sec:assertionMethod <${publicKeyId}> .`;
  await update('DELETE', attachment);
  await check('a detached key is not recreated or selected', null);
  await update('INSERT', attachment);
  await check('the exact key remains readable again after attachment restoration', { publicKeyId, privateKeyId });

  // Exact typed WebID fragments must work; actor URL string-prefix checks
  // would wrongly refuse this key in the same Pod.
  const fragmentActor = `${actorUri}/profile/card#me`;
  const fragmentPub = `${actorUri}/data/public-key/fragment#ed25519`;
  const fragmentPriv = `${actorUri}/data/key/fragment`;
  const fragmentRecords = keyRecords(fragmentActor, fragmentPub, fragmentPriv);
  await update('INSERT', fragmentRecords);
  await check('a distinct typed WebID and verification-method fragment bind in their own dataset',
    { publicKeyId: fragmentPub, privateKeyId: fragmentPriv }, fragmentActor);
  await check('stripping the actor WebID fragment loses its exact authority', null, fragmentActor.slice(0, fragmentActor.indexOf('#')));

  await update('DELETE', fragmentRecords);
  const misplaced = keyRecords(fragmentActor, fragmentPub, `${foreignActor}/data/key/fragment`);
  await update('INSERT', misplaced);
  await check('a private key ID in another Pod is refused even if its metadata is copied here', null, fragmentActor);
  await update('DELETE', misplaced);

  const before = calls;
  assert.equal(await resolve(actorUri, 'another-proof-pod'), null);
  assert.equal(await resolve(actorUri, dataset, true), null);
  assert.equal(await resolveStoredAssertionKeyBinding(selectorCtx, {
    actorUri, baseUrl, account: { webId: foreignActor, username: dataset }
  }), null);
  assert.equal(calls, before);
  console.log('ok   wrong dataset, group account, or different WebID are rejected before a query');
}
