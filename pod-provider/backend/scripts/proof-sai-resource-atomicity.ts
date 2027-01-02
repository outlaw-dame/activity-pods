'use strict';

/**
 * Disposable cross-store proof, not a production authorization writer.
 * Synthetic grant identities and revision; native-shaped membership guard; no HTTP route or
 * service wiring. Verify one conditional update spans default and ACL graphs.
 * Run prepare, replace the store container keeping its data, then verify.
 */
const assert = require('node:assert/strict');
const { createStoreClient } = require('../utils/triplestore-mirror.mts');
const { nativeMembershipWhere } = require('../services/utils/sai-native-membership.mts');
const { beginScopedEpoch, finishScopedEpoch, readScopedEpoch } = require('../services/utils/sai-scoped-epoch.mts');
const {
  compileScopedTransaction,
  compileScopedDelegationPolicy,
  compileScopedDelegatedGrant,
  compileImmutableScopedGrantCandidate,
  compileImmutableAccessGrantCandidate,
  compileScopedRegistryReplacement,
  compileScopedRegistryWithdrawal,
  compileReviewedScopedGrantPublication
} = require('../services/utils/sai-scoped-transaction.mts');
const {
  executeScopedTransaction,
  readScopedOutcome,
  prepareScopedTransaction,
  runScopedRequest,
  readScopedRevocationEvidence,
  readScopedGrantEvidence,
  executeImmutableCandidate,
  readImmutableCandidateOutcome,
  readScopedRegistrySelection,
  discoverCurrentScopedRegistryGrant,
  discoverDurableScopedRegistryGrant,
  runReviewedScopedGrantPublication
} = require('../services/utils/sai-scoped-execution.mts');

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
const providerBase = 'https://provider-proof.example/';
const owner = providerBase + dataset;
const storageRoot = owner + '/data';
const evidence = {
  owner,
  storageRoot,
  registrySetUri: storageRoot + '/registries',
  registryUri: storageRoot + '/registry',
  dataRegistrationUri: storageRoot + '/articles',
  shapeTreeUri: 'https://shapes-proof.example/articles#tree',
  resourceUri: storageRoot + '/flat-resource'
};
/** The permission check withWebAcl() hands to its callback: the real WebACL evaluator's answer. */
type HasRight = (webId: string, resourceUri: string, mode: string) => Promise<boolean>;
/** The part of a cache-enabled Moleculer broker that the stale-cache proof seeds. */
interface CachingBroker {
  cacher: {
    getCacheKey(action: string, params: object, meta: object, keys: string[]): string;
    set(key: string, value: unknown): Promise<unknown>;
    get(key: string): Promise<unknown>;
  };
}

const iri = (value: string) => '<' + value + '>';
const resource = iri(evidence.resourceUri);
const siblingUri = storageRoot + '/sibling';
const sibling = iri(siblingUri);
const consentResourceUri = storageRoot + '/consent-resource';
const consentResource = iri(consentResourceUri);
const consentSecondUri = storageRoot + '/consent-resource-two',
  consentSecond = iri(consentSecondUri);
const delegatedResourceUri = storageRoot + '/delegated-resource';
const delegatedResource = iri(delegatedResourceUri);
const registration = iri(evidence.dataRegistrationUri);
const registry = iri(evidence.registryUri);
const registrySet = iri(evidence.registrySetUri);
const tree = iri(evidence.shapeTreeUri);
const membership = nativeMembershipWhere(evidence);
const membershipTriples = `
  ${iri(owner)} interop:hasRegistrySet ${registrySet} .
  ${registrySet} a interop:RegistrySet ; interop:hasDataRegistry ${registry} .
  ${registry} a interop:DataRegistry ; interop:hasDataRegistration ${registration} .
  ${registration} a interop:DataRegistration ; interop:registeredBy ${iri(owner)} ;
    interop:registeredShapeTree ${tree} ; ldp:contains ${resource}, ${sibling}, ${delegatedResource}, ${consentResource}, ${consentSecond} .
  ${resource} a proof:Article .
  ${sibling} a proof:Article .
  ${delegatedResource} a proof:Article .
  ${consentResource} a proof:Article .
  ${consentSecond} a proof:Article .
`;
const update = (query: string) => store.update(dataset, prefix + query);
const query = async (q: string) =>
  JSON.parse(await store.query(dataset, prefix + q, 'application/sparql-results+json'));
const ask = async (pattern: string) => (await query('ASK WHERE { ' + pattern + ' }')).boolean;

// All interpolated terms below are fixed fixture identifiers; this is not
// a general-purpose SPARQL query builder or a trusted admission capability.
function grant(candidate: string, mode: string) {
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
          acl:accessTo ${resource} ; acl:mode acl:${mode} .
      }
    }
    WHERE {
      proof:state proof:revision 0 .
      ${membership}
      FILTER NOT EXISTS { proof:state proof:winner ?winner }
    }`;
}
async function winner() {
  const rows = (await query('SELECT ?winner WHERE { proof:state proof:revision 1 ; proof:winner ?winner }')).results
    .bindings;
  assert.equal(rows.length, 1);
  const value = rows[0].winner.value;
  assert(['urn:apods:sai-atomic-proof:a', 'urn:apods:sai-atomic-proof:b'].includes(value));
  return value.endsWith(':a') ? 'Read' : 'Write';
}
async function assertCommitted() {
  const mode = await winner();
  assert.equal(
    await ask(`proof:authorization a interop:DataAuthorization .
    proof:grant a interop:DataGrant .
    GRAPH ${graph} { proof:managed acl:accessTo ${resource} ; acl:agent proof:app ; acl:mode acl:${mode} . }`),
    true
  );
  assert.equal(await ask(`GRAPH ${graph} { proof:managed acl:mode acl:${mode === 'Read' ? 'Write' : 'Read'} }`), false);
  assert.equal(await ask(`GRAPH ${graph} { proof:managed acl:default ?container }`), false);
  assert.equal(await ask(`GRAPH ${graph} { proof:managed acl:accessTo ${sibling} }`), false);
}
async function assertRevoked() {
  assert.equal(await ask('proof:state proof:revision 2 ; proof:winner ?winner .'), true);
  assert.equal(await ask('proof:authorization ?p ?o'), false);
  assert.equal(await ask('proof:grant ?p ?o'), false);
  assert.equal(await ask(`GRAPH ${graph} { proof:managed ?p ?o }`), false);
  assert.equal(
    await ask(
      `GRAPH ${graph} { proof:independent acl:agent proof:app ; acl:accessTo ${resource} ; acl:mode acl:Read }`
    ),
    true
  );
}
// Real store qualification of the reusable candidate compiler (no production route).
const client = 'https://app-proof.example/client',
  peer = 'https://app-proof.example/peer';
const row = (grantee: string, accessModes: string[] = []) => ({ grantee, accessModes });
const empty = [row(client), row(peer)];
const modesA = [row(client, ['acl:Read']), row(peer, ['acl:Write'])];
const modesB = [row(client, ['acl:Write']), row(peer, ['acl:Read'])];
const operation = (n: number) => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
const compile = (
  expectedRevision: number,
  n: number,
  previous: ReturnType<typeof row>[],
  desired: ReturnType<typeof row>[]
) => compileScopedTransaction(evidence, { expectedRevision, operationId: operation(n), previous, desired });
const applied = async (plan: { receiptQuery: string }) => (await query(plan.receiptQuery)).boolean;
const current = async (plan: { currentQuery: string }) => (await query(plan.currentQuery)).boolean;
const executionStore = { update, select: async (q: string) => (await query(q)).results.bindings };
async function scopedPrepare() {
  const a = await prepareScopedTransaction(executionStore, evidence, {
    expectedRevision: 0,
    operationId: operation(1),
    desired: modesA
  });
  const b = await prepareScopedTransaction(executionStore, evidence, {
    expectedRevision: 0,
    operationId: operation(2),
    desired: modesB
  });
  assert.deepEqual(a, compile(0, 1, empty, modesA));
  assert.deepEqual(b, compile(0, 2, empty, modesB));
  // A deterministic subject collision must refuse the ENTIRE batch.
  await update('INSERT DATA { ' + a.rows[1].grant + ' proof:foreign "preserve" . }');
  await update(a.update);
  assert.equal(await applied(a), false);
  assert.equal(await ask(a.rows[0].authorization + ' ?p ?o'), false);
  assert.equal(await ask(a.rows[1].grant + ' proof:foreign "preserve"'), true);
  await update('DELETE DATA { ' + a.rows[1].grant + ' proof:foreign "preserve" . }');
  // Stale membership must refuse the real compiler's projection too.
  const link = registration + ' ldp:contains ' + resource + ' .';
  await update('DELETE DATA { ' + link + ' }');
  await update(a.update);
  assert.equal(await applied(a), false);
  await update('INSERT DATA { ' + link + ' }');
  await Promise.all([executeScopedTransaction(executionStore, a), executeScopedTransaction(executionStore, b)]);
  const outcomes = await Promise.all([applied(a), applied(b)]);
  assert.equal(outcomes.filter(Boolean).length, 1);
  const winning = outcomes[0] ? a : b;
  assert.equal(await current(winning), true);
  assert.equal(await readScopedOutcome(executionStore, winning), 'committed-current');
  for (const item of winning.rows) {
    assert.equal(await ask(item.authorization + ' interop:hasDataInstance ' + resource), true);
    assert.equal(await ask(item.grant + ' interop:hasDataInstance ' + resource), true);
    assert.equal(await ask('GRAPH ' + graph + ' { ' + item.permission + ' acl:accessTo ' + resource + ' }'), true);
    assert.equal(await ask('GRAPH ' + graph + ' { ' + item.permission + ' acl:default ?x }'), false);
  }
}
// Real SemApps evaluator, not a stub of its permission decision. This broker
// intentionally does not mount public HTTP or enable the production cache.
async function withWebAcl(
  check: (hasRight: HasRight, broker: CachingBroker) => Promise<unknown>,
  { nodeID = 'sai-scoped-proof', cacheGrantee }: { nodeID?: string; cacheGrantee?: string } = {}
) {
  const path = require('node:path');
  const { ServiceBroker } = require('moleculer');
  const { TripleStoreService } = require('@semapps/triplestore');
  const { JsonLdService } = require('@semapps/jsonld');
  const { OntologiesService, as, dc, pair } = require('@semapps/ontologies');
  const { LdpService } = require('@semapps/ldp');
  const { WebAclService } = require('@semapps/webacl');
  const { ScopedAuthorizationCacheMiddleware } = require('../middlewares/sai-scoped-cache.mts');
  const broker = new ServiceBroker({
    nodeID,
    logger: false,
    ...(cacheGrantee
      ? {
          cacher: 'Memory',
          middlewares: [ScopedAuthorizationCacheMiddleware({ enabled: true, grantee: cacheGrantee })]
        }
      : {})
  });
  // eslint-disable-next-line @typescript-eslint/no-empty-function -- a stand-in API service whose routes are not served
  broker.createService({ name: 'api', actions: { addRoute() {}, removeRoute() {} } });
  broker.createService({ mixins: [OntologiesService], settings: { ontologies: [as, dc, pair] } });
  broker.createService({
    mixins: [JsonLdService],
    settings: {
      baseUri: providerBase,
      cachedContextFiles: [
        { uri: 'https://www.w3.org/ns/activitystreams', file: path.resolve(__dirname, '../config/context-as.json') }
      ]
    }
  });
  broker.createService({
    mixins: [TripleStoreService],
    settings: {
      url: process.env.STORE_URL || 'http://127.0.0.1:3040/',
      user: process.env.STORE_USER || 'admin',
      password: process.env.STORE_PASSWORD || 'admin',
      mainDataset: dataset
    }
  });
  broker.createService({ mixins: [WebAclService], settings: { baseUrl: providerBase, podProvider: true } });
  broker.createService({ mixins: [LdpService], settings: { baseUrl: providerBase, containers: [] } });
  await broker.start();
  try {
    await check(async (webId, resourceUri, mode) => {
      const rights = await broker.call(
        'webacl.resource.hasRights',
        {
          webId,
          resourceUri,
          rights: { [mode]: true }
        },
        { meta: { dataset } }
      );
      return rights?.[mode] === true;
    }, broker);
  } finally {
    await broker.stop();
  }
}
async function scopedVerify() {
  const a = compile(0, 1, empty, modesA),
    b = compile(0, 2, empty, modesB);
  const wonA = await applied(a);
  assert.notEqual(wonA, await applied(b));
  const winning = wonA ? a : b,
    before = wonA ? modesA : modesB;
  assert.equal(await current(winning), true);
  const originalRequest = { expectedRevision: 0, operationId: operation(wonA ? 1 : 2), desired: before };
  let recoveryWriteAttempts = 0;
  const readOnlyStore = {
    ...executionStore,
    update: async () => {
      recoveryWriteAttempts++;
      throw Error('Recovery attempted another write');
    }
  };
  assert.equal(await runScopedRequest(readOnlyStore, evidence, originalRequest), 'committed-current');
  assert.equal(
    await runScopedRequest(readOnlyStore, evidence, { ...originalRequest, desired: empty }),
    'reconciliation-required'
  );
  await withWebAcl(async hasRight => {
    const reader = wonA ? client : peer,
      writer = wonA ? peer : client;
    assert.equal(await hasRight(reader, evidence.resourceUri, 'read'), true);
    assert.equal(await hasRight(writer, evidence.resourceUri, 'write'), true);
    assert.equal(await hasRight(reader, siblingUri, 'read'), false);
    assert.equal(await hasRight(writer, evidence.dataRegistrationUri, 'write'), false);
    assert.equal(await hasRight('https://ungranted.example/app', evidence.resourceUri, 'read'), false);
  });
  // Replay cannot change a committed operation or reuse its ID with new content.
  await update(winning.update);
  const changed = compile(1, wonA ? 1 : 2, before, empty);
  await update(changed.update);
  assert.equal(await applied(changed), false);
  assert.equal(await current(winning), true);
  // Even a currently valid different registry identity may not overwrite
  // the resource ledger when old grants from the original identity exist.
  const relocated = { ...evidence, dataRegistrationUri: storageRoot + '/relocated' };
  const nextRegistration = iri(relocated.dataRegistrationUri);
  const oldTree = registration + ' interop:registeredShapeTree ' + tree + ' .';
  const moved =
    registry +
    ' interop:hasDataRegistration ' +
    nextRegistration +
    ' . ' +
    nextRegistration +
    ' a interop:DataRegistration ; interop:registeredBy ' +
    iri(owner) +
    ' ; interop:registeredShapeTree ' +
    tree +
    ' ; ldp:contains ' +
    resource +
    ' .';
  await update('DELETE DATA { ' + oldTree + ' }');
  await update('INSERT DATA { ' + moved + ' }');
  assert.equal(await ask(nativeMembershipWhere(relocated)), true);
  const newApp = 'https://new-grantee.example/client';
  assert.equal(
    await runScopedRequest(executionStore, relocated, {
      expectedRevision: 1,
      operationId: operation(5),
      desired: [row(newApp, ['acl:Read'])]
    }),
    'unconfirmed'
  );
  assert.equal(await current(winning), true);
  assert.equal(await ask('GRAPH ' + graph + ' { ?permission acl:agent ' + iri(newApp) + ' }'), false);
  await update('DELETE DATA { ' + moved + ' }');
  await update('INSERT DATA { ' + oldTree + ' }');
  // Unexpected provenance must block the entire revoke, not silently delete it.
  const revoke = await prepareScopedTransaction(executionStore, evidence, {
    expectedRevision: 1,
    operationId: operation(3),
    desired: empty
  });
  assert.deepEqual(revoke, compile(1, 3, before, empty));
  const foreign = revoke.rows[0].grant + ' proof:foreign "preserve" .';
  await update('INSERT DATA { ' + foreign + ' }');
  await update(revoke.update);
  assert.equal(await applied(revoke), false);
  assert.equal(await ask(foreign), true);
  await update('DELETE DATA { ' + foreign + ' }');
  // Independent ACL granting the same grantee access remains intact.
  await update(
    'INSERT DATA { GRAPH ' +
      graph +
      ' { proof:scopedIndependent a acl:Authorization ; acl:agent <' +
      client +
      '> ; acl:accessTo ' +
      resource +
      ' ; acl:mode acl:Read . } }'
  );
  // Remove live membership before revoking: mixed/new permissions remain
  // blocked, but exact cleanup must work without the vanished registry link.
  const link = registration + ' ldp:contains ' + resource + ' .';
  await update('DELETE DATA { ' + link + ' }');
  assert.equal(await runScopedRequest(readOnlyStore, evidence, originalRequest), 'reconciliation-required');
  assert.equal(await readScopedOutcome(executionStore, winning), 'reconciliation-required');
  // Recovery must derive the original IDs from immutable ledger provenance,
  // even after live membership is removed and the process has restarted.
  const historicalEvidence = await readScopedRevocationEvidence(
    executionStore,
    owner,
    storageRoot,
    evidence.resourceUri,
    evidence.shapeTreeUri,
    empty
  );
  assert.deepEqual(historicalEvidence, evidence);
  await assert.rejects(
    readScopedRevocationEvidence(
      executionStore,
      owner,
      storageRoot,
      evidence.resourceUri,
      evidence.shapeTreeUri,
      modesA
    )
  );
  const widening = compile(
    1,
    4,
    before,
    modesA.map(r => row(r.grantee, ['acl:Read', 'acl:Write']))
  );
  assert.equal(await executeScopedTransaction(executionStore, widening), 'unconfirmed');
  // Simulate lost response after real commit, not a mock successful update.
  const lostResponse = {
    ...executionStore,
    async update(q: string) {
      await update(q);
      throw Error('simulated lost response');
    }
  };
  assert.equal(
    await runScopedRequest(lostResponse, historicalEvidence, {
      expectedRevision: 1,
      operationId: operation(3),
      desired: empty
    }),
    'committed-current'
  );
  assert.equal(await applied(revoke), true);
  assert.equal(await current(revoke), true);
  assert.equal(await current(winning), false);
  assert.equal(await readScopedOutcome(executionStore, winning), 'committed-not-current');
  assert.equal(await executeScopedTransaction(executionStore, revoke), 'committed-current');
  assert.equal(await runScopedRequest(readOnlyStore, evidence, originalRequest), 'committed-not-current');
  assert.equal(
    await runScopedRequest(readOnlyStore, evidence, { expectedRevision: 1, operationId: operation(3), desired: empty }),
    'committed-current'
  );
  assert.equal(recoveryWriteAttempts, 0, 'Restart recovery must not even attempt a write');
  for (const item of revoke.rows) {
    assert.equal(await ask(item.authorization + ' ?p ?o'), false);
    assert.equal(await ask(item.grant + ' ?p ?o'), false);
    assert.equal(await ask('GRAPH ' + graph + ' { ' + item.permission + ' ?p ?o }'), false);
  }
  await update(winning.update);
  assert.equal(await current(revoke), true);
  assert.equal(
    await ask('GRAPH ' + graph + ' { proof:scopedIndependent acl:agent <' + client + '> ; acl:mode acl:Read }'),
    true
  );
  await update('INSERT DATA { ' + link + ' }');
  await withWebAcl(async hasRight => {
    assert.equal(await hasRight(client, evidence.resourceUri, 'read'), true);
    assert.equal(await hasRight(client, evidence.resourceUri, 'write'), false);
    assert.equal(await hasRight(peer, evidence.resourceUri, 'read'), false);
    assert.equal(await hasRight(peer, evidence.resourceUri, 'write'), false);
  });
}
const grantor = 'https://social-proof.example/bob',
  child = 'https://social-proof.example/carol';
const delegatedEvidence = { ...evidence, resourceUri: delegatedResourceUri };
const parentModes = ['acl:Read', 'acl:Write'];
const parentRequest = { expectedRevision: 0, operationId: operation(21), desired: [row(grantor, parentModes)] };
const parentPlan = compileScopedTransaction(delegatedEvidence, { ...parentRequest, previous: [row(grantor)] });
const policyPlan = compileScopedDelegationPolicy(delegatedEvidence, {
  expectedRevision: 1,
  operationId: operation(22),
  grantor,
  parentModes,
  authenticatedOwner: owner
});
const delegatedRequest = {
  parentGrant: parentPlan.rows[0].grant.slice(1, -1),
  dataOwner: owner,
  grantedBy: grantor,
  grantee: child,
  granteeType: 'interop:SocialAgent',
  dataRegistration: evidence.dataRegistrationUri,
  shapeTree: evidence.shapeTreeUri,
  scope: 'interop:SelectedFromRegistry',
  instances: [delegatedResourceUri],
  accessModes: ['acl:Read']
};
const delegatedInput = {
  expectedRevision: 2,
  operationId: operation(23),
  grantor,
  parentModes,
  request: delegatedRequest,
  context: {
    authenticatedWebId: grantor,
    verifiedGranteeType: 'interop:SocialAgent',
    verifiedGranteeWebId: child,
    parentCurrent: true
  }
};
const delegatedPlan = compileScopedDelegatedGrant(delegatedEvidence, delegatedInput);
const versionInput = {
  revision: 3,
  grantee: grantor,
  accessModes: parentModes,
  delegation: { grantor, child: { grantee: child, accessModes: ['acl:Read'] } }
};
const version = compileImmutableScopedGrantCandidate(delegatedEvidence, versionInput);
const versionGraph = '<urn:apods:sai:immutable-grant-candidates:v1>';
const needGraph = '<urn:apods:sai:approved-need-snapshots:v1>';
const need = 'https://social-proof.example/bob#need-articles',
  group = 'https://social-proof.example/bob#need-group';
const bound = compileImmutableScopedGrantCandidate(delegatedEvidence, {
  ...versionInput,
  approvedNeed: {
    needUri: need,
    groupUri: group,
    requestedModes: ['acl:Read', 'acl:Write']
  }
});
const receipt = iri(bound.approvedNeedReceiptUri);
const needPred = (k: string) => iri('urn:apods:sai:mutation:v1:' + k);
// Disposable independently specified consent receipt. No production writer
// or remote request is authorized by this test fixture.
const needTriples = `${receipt} ${needPred('owner')} ${iri(owner)} ;
  ${needPred('grantee')} ${iri(grantor)} ;
  ${needPred('resourceUri')} ${delegatedResource} ;
  ${needPred('shapeTreeUri')} ${tree} ;
  ${needPred('revision')} 3 ;
  ${needPred('accessNeed')} ${iri(need)} ;
  ${needPred('accessNeedGroup')} ${iri(group)} ;
  ${needPred('requestedMode')} acl:Read, acl:Write ;
  ${needPred('approvedMode')} acl:Read, acl:Write .`;

// Independent direct owner-consent transaction fixture: same request
// commits exact ACL, approval evidence and operation receipt together.
// No synthetic approval graph seed for this case.
const consentAgent = 'https://social-proof.example/consent-app';
const consentEvidence = { ...evidence, resourceUri: consentResourceUri };
const approvedNeed = {
  needUri: consentAgent + '#need',
  groupUri: consentAgent + '#group',
  requestedModes: ['acl:Read', 'acl:Write'],
  reviewDigest: 'a'.repeat(64)
};
const consentRequest = {
  expectedRevision: 0,
  operationId: operation(61),
  desired: [row(consentAgent, ['acl:Read'])],
  approvedNeed
};
const consentInput = { revision: 1, grantee: consentAgent, accessModes: ['acl:Read'], approvedNeed };
const consentCandidate = compileImmutableScopedGrantCandidate(consentEvidence, consentInput);
const secondEvidence = { ...evidence, resourceUri: consentSecondUri };
const secondNeed = { ...approvedNeed, needUri: consentAgent + '#need-two' };
const secondRequest = {
  expectedRevision: 0,
  operationId: operation(63),
  desired: [row(consentAgent, ['acl:Read'])],
  approvedNeed: secondNeed
};
const secondInput = { ...consentInput, approvedNeed: secondNeed };
const secondCandidate = compileImmutableScopedGrantCandidate(secondEvidence, secondInput);
const envelopeItems = [
  { evidence: consentEvidence, input: consentInput },
  { evidence: secondEvidence, input: secondInput }
];
const envelope = compileImmutableAccessGrantCandidate(envelopeItems, '2026-12-12T00:00:00.000Z');
const envelopeGraph = '<urn:apods:sai:immutable-access-grant-candidates:v1>';
const registryIdentity = {
  owner,
  storageRoot,
  registrySetUri: evidence.registrySetUri,
  agentRegistryUri: storageRoot + '/agents',
  appRegistrationUri: storageRoot + '/consent-app-registration',
  grantee: consentAgent,
  groupUri: approvedNeed.groupUri
};
const agentRegistry = iri(registryIdentity.agentRegistryUri),
  appRegistration = iri(registryIdentity.appRegistrationUri);
const nativeAgentLink = registrySet + ' interop:hasAgentRegistry ' + agentRegistry + ' .';
const nativeRegistrationLink = agentRegistry + ' interop:hasApplicationRegistration ' + appRegistration + ' .';
const registrySelection = compileScopedRegistryReplacement(
  envelopeItems,
  '2026-12-12T00:00:00.000Z',
  registryIdentity,
  { revision: 0, accessGrantUri: null }
);
const selectionGraph = '<urn:apods:sai:scoped-registry-selections:v1>';
async function consentPrepare() {
  assert.equal(await executeImmutableCandidate(executionStore, consentCandidate), 'not-admitted');
  const plan = await prepareScopedTransaction(executionStore, consentEvidence, consentRequest);
  assert.equal(plan.approvedNeedReceiptUri, consentCandidate.approvedNeedReceiptUri);
  // A contradictory occupied approval identity prevents every write.
  const occupied = iri(plan.approvedNeedReceiptUri) + ' proof:foreign "preserve" .';
  await update('INSERT DATA { GRAPH ' + needGraph + ' { ' + occupied + ' } }');
  assert.equal(await runScopedRequest(executionStore, consentEvidence, consentRequest), 'unconfirmed');
  assert.equal(await ask(plan.rows[0].grant + ' ?p ?o'), false);
  await update('DELETE DATA { GRAPH ' + needGraph + ' { ' + occupied + ' } }');
  let writes = 0;
  const lost = {
    ...executionStore,
    update: async (q: string) => {
      writes++;
      await update(q);
      throw Error('lost consent acknowledgement');
    }
  };
  assert.equal(await runScopedRequest(lost, consentEvidence, consentRequest), 'committed-current');
  assert.equal(writes, 1);
  assert.equal(await runScopedRequest(lost, consentEvidence, consentRequest), 'committed-current');
  assert.equal(writes, 1);
  assert.equal(
    await runScopedRequest(lost, consentEvidence, {
      ...consentRequest,
      approvedNeed: { ...approvedNeed, needUri: consentAgent + '#changed' }
    }),
    'reconciliation-required'
  );
  assert.equal(writes, 1);
  assert.equal(await executeImmutableCandidate(executionStore, consentCandidate), 'recorded-current');
  assert.equal(await executeImmutableCandidate(executionStore, envelope), 'not-admitted');
  assert.equal(await runScopedRequest(executionStore, secondEvidence, secondRequest), 'committed-current');
  assert.equal(await executeImmutableCandidate(executionStore, secondCandidate), 'recorded-current');
  await Promise.all([
    executeImmutableCandidate(executionStore, envelope),
    executeImmutableCandidate(executionStore, envelope)
  ]);
  assert.equal(await readImmutableCandidateOutcome(executionStore, envelope), 'recorded-current');
  // Compare typed instants across engines, but a contradictory second
  // timestamp must never be accepted as a valid immutable envelope.
  const timestamp =
    iri(envelope.accessGrantUri) +
    ' interop:grantedAt "2026-12-12T00:00:09Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .';
  await update('INSERT DATA { GRAPH ' + envelopeGraph + ' { ' + timestamp + ' } }');
  assert.equal(await readImmutableCandidateOutcome(executionStore, envelope), 'reconciliation-required');
  await update('DELETE DATA { GRAPH ' + envelopeGraph + ' { ' + timestamp + ' } }');
  assert.equal(await readImmutableCandidateOutcome(executionStore, envelope), 'recorded-current');
  assert.equal(envelope.dataGrantUris.length, 2);
  assert(!envelope.dataGrantUris.includes(consentCandidate.grantUri));
  for (const grant of envelope.dataGrantUris)
    assert.equal(
      await ask(
        'GRAPH ' + envelopeGraph + ' { ' + iri(envelope.accessGrantUri) + ' interop:hasDataGrant ' + iri(grant) + ' }'
      ),
      true
    );
  const changedTime = compileImmutableAccessGrantCandidate(envelopeItems, '2026-12-12T00:00:01.000Z');
  assert.equal(changedTime.accessGrantUri, envelope.accessGrantUri);
  assert.equal(await executeImmutableCandidate(executionStore, changedTime), 'reconciliation-required');
  // A genuine current grant is insufficient without exact native app registration.
  assert.deepEqual(await readScopedRegistrySelection(executionStore, registryIdentity), {
    revision: 0,
    accessGrantUri: null
  });
  assert.equal(await executeImmutableCandidate(executionStore, registrySelection), 'not-admitted');
  await update(
    'INSERT DATA { ' +
      nativeAgentLink +
      ' ' +
      nativeRegistrationLink +
      ' ' +
      agentRegistry +
      ' a interop:AgentRegistry . ' +
      appRegistration +
      ' a interop:ApplicationRegistration ; interop:registeredBy ' +
      iri(owner) +
      ' ; interop:registeredAgent ' +
      iri(consentAgent) +
      ' ; interop:hasAccessGrant proof:unrelated . }'
  );
  const contradictory = appRegistration + ' interop:registeredAgent proof:otherApp .';
  await update('INSERT DATA { ' + contradictory + ' }');
  assert.equal(await executeImmutableCandidate(executionStore, registrySelection), 'not-admitted');
  await update('DELETE DATA { ' + contradictory + ' }');
  const lostRegistry = {
    ...executionStore,
    update: async (q: string) => {
      await update(q);
      throw Error('lost selection acknowledgement');
    }
  };
  assert.equal(await executeImmutableCandidate(lostRegistry, registrySelection), 'recorded-current');
  assert.equal(await executeImmutableCandidate(executionStore, registrySelection), 'recorded-current');
  assert.deepEqual(await readScopedRegistrySelection(executionStore, registryIdentity), {
    revision: 1,
    accessGrantUri: envelope.accessGrantUri
  });
  const extra = iri(registrySelection.selectionUri) + ' proof:foreign "preserve" .';
  await update('INSERT DATA { GRAPH ' + selectionGraph + ' { ' + extra + ' } }');
  await assert.rejects(readScopedRegistrySelection(executionStore, registryIdentity));
  await update('DELETE DATA { GRAPH ' + selectionGraph + ' { ' + extra + ' } }');
  assert.equal(await ask(appRegistration + ' interop:hasAccessGrant ' + iri(envelope.accessGrantUri)), false);
  assert.equal(await ask(appRegistration + ' interop:hasAccessGrant proof:unrelated'), true);
}
async function consentVerify() {
  const auth = async () => ({ principal: consentAgent, owner, dataset });
  const resolver = async () => ({
    store: executionStore,
    items: envelopeItems,
    grantedAt: '2026-12-12T00:00:00.000Z',
    registration: registryIdentity,
    previous: { revision: 0, accessGrantUri: null }
  });
  const discovered = await discoverCurrentScopedRegistryGrant(auth, resolver);
  assert.equal(discovered.accessGrantUri, envelope.accessGrantUri);
  assert.deepEqual(discovered.dataGrantUris, envelope.dataGrantUris);
  assert.equal(discovered.permissionsChanged, false);
  const resolveRegistration = async () => ({ store: executionStore, registration: registryIdentity });
  // Restart reconstruction from existing records only, no original items,
  // issuance timestamp, predecessor or caller-provided grant URI.
  assert.deepEqual(await discoverDurableScopedRegistryGrant(auth, resolveRegistration), discovered);
  await assert.rejects(
    discoverDurableScopedRegistryGrant(async () => ({ principal: peer, owner, dataset }), resolveRegistration)
  );
  await assert.rejects(discoverCurrentScopedRegistryGrant(async () => ({ principal: peer, owner, dataset }), resolver));
  assert.equal(await readImmutableCandidateOutcome(executionStore, registrySelection), 'recorded-current');
  assert.equal(await readImmutableCandidateOutcome(executionStore, envelope), 'recorded-current');
  assert.equal(await readImmutableCandidateOutcome(executionStore, consentCandidate), 'recorded-current');
  assert.equal(await runScopedRequest(executionStore, consentEvidence, consentRequest), 'committed-current');
  const plan = await prepareScopedTransaction(executionStore, consentEvidence, {
    expectedRevision: 1,
    operationId: operation(62),
    desired: [row(consentAgent)]
  });
  const approval = iri(consentCandidate.approvedNeedReceiptUri) + ' ' + needPred('approvedMode') + ' acl:Read .';
  await update('DELETE DATA { GRAPH ' + needGraph + ' { ' + approval + ' } }');
  assert.equal(await runScopedRequest(executionStore, consentEvidence, consentRequest), 'reconciliation-required');
  assert.equal(await readImmutableCandidateOutcome(executionStore, consentCandidate), 'recorded-not-current');
  await update('INSERT DATA { GRAPH ' + needGraph + ' { ' + approval + ' } }');
  await withWebAcl(async hasRight => {
    assert.equal(await hasRight(consentAgent, consentResourceUri, 'read'), true);
    assert.equal(await hasRight(consentAgent, consentResourceUri, 'write'), false);
    assert.equal(await hasRight(consentAgent, evidence.resourceUri, 'read'), false);
  });
  assert.equal(await executeScopedTransaction(executionStore, plan), 'committed-current');
  assert.equal(await runScopedRequest(executionStore, consentEvidence, consentRequest), 'committed-not-current');
  assert.equal(await readImmutableCandidateOutcome(executionStore, consentCandidate), 'recorded-not-current');
  assert.equal((await query(consentCandidate.recordedQuery)).boolean, true);
  assert.equal(await readImmutableCandidateOutcome(executionStore, envelope), 'recorded-not-current');
  assert.equal((await query(envelope.recordedQuery)).boolean, true);
  assert.equal(await readImmutableCandidateOutcome(executionStore, secondCandidate), 'recorded-current');
  const replacement = compileImmutableAccessGrantCandidate([envelopeItems[1]], '2026-12-12T00:00:02.000Z');
  assert.notEqual(replacement.accessGrantUri, envelope.accessGrantUri);
  assert(!envelope.dataGrantUris.includes(replacement.dataGrantUris[0]));
  // The new envelope is not separately materialized: issuance and
  // selection must commit together, or not at all.
  assert.equal(await readImmutableCandidateOutcome(executionStore, replacement), 'ready');
  assert.equal(await readImmutableCandidateOutcome(executionStore, registrySelection), 'recorded-not-current');
  await assert.rejects(discoverCurrentScopedRegistryGrant(auth, resolver));
  await assert.rejects(discoverDurableScopedRegistryGrant(auth, resolveRegistration));
  const next = compileReviewedScopedGrantPublication(
    [envelopeItems[1]],
    '2026-12-12T00:00:02.000Z',
    registryIdentity,
    await readScopedRegistrySelection(executionStore, registryIdentity)
  );
  await update('DELETE DATA { ' + nativeRegistrationLink + ' }');
  assert.equal(await executeImmutableCandidate(executionStore, next), 'not-admitted');
  assert.equal((await query(replacement.recordedQuery)).boolean, false);
  await update('INSERT DATA { ' + nativeRegistrationLink + ' }');
  const lostPublication = {
    ...executionStore,
    update: async (q: string) => {
      await update(q);
      throw Error('lost atomic publication acknowledgement');
    }
  };
  assert.equal(await executeImmutableCandidate(lostPublication, next), 'recorded-current');
  assert.equal(await executeImmutableCandidate(executionStore, next), 'recorded-current');
  assert.equal(await readImmutableCandidateOutcome(executionStore, replacement), 'recorded-current');
  const durableReplacement = await discoverDurableScopedRegistryGrant(auth, resolveRegistration);
  assert.equal(durableReplacement.accessGrantUri, replacement.accessGrantUri);
  assert.equal(durableReplacement.revision, 2);
  assert.equal(await executeImmutableCandidate(executionStore, registrySelection), 'recorded-not-current');
  const previous = await readScopedRegistrySelection(executionStore, registryIdentity);
  assert.deepEqual(previous, { revision: 2, accessGrantUri: replacement.accessGrantUri });
  const withdrawn = compileScopedRegistryWithdrawal(registryIdentity, previous);
  await update('DELETE DATA { ' + nativeRegistrationLink + ' }');
  assert.equal(await executeImmutableCandidate(executionStore, withdrawn), 'recorded-current');
  assert.equal(await readImmutableCandidateOutcome(executionStore, next), 'recorded-not-current');
  await assert.rejects(
    discoverCurrentScopedRegistryGrant(auth, async () => ({
      store: executionStore,
      items: [envelopeItems[1]],
      grantedAt: '2026-12-12T00:00:02.000Z',
      registration: registryIdentity,
      previous: { revision: 1, accessGrantUri: envelope.accessGrantUri }
    }))
  );
  assert.deepEqual(await readScopedRegistrySelection(executionStore, registryIdentity), {
    revision: 3,
    accessGrantUri: null
  });
  await assert.rejects(discoverDurableScopedRegistryGrant(auth, resolveRegistration));
  assert.equal(
    await ask(
      'GRAPH ' +
        selectionGraph +
        ' { ' +
        iri(withdrawn.selectionUri) +
        ' <urn:apods:sai:mutation:v1:accessGrantUri> ?grant }'
    ),
    false
  );
  assert.equal(await ask(appRegistration + ' interop:hasAccessGrant proof:unrelated'), true);
  assert.equal(await readImmutableCandidateOutcome(executionStore, replacement), 'recorded-current');
  await withWebAcl(async hasRight => assert.equal(await hasRight(consentAgent, consentResourceUri, 'read'), false));
  // New resource revision, new reviewed consent, no previously issued
  // direct version or envelope. Publication must materialize both and
  // advance the withdrawn selection in a single conditional update.
  await update('INSERT DATA { ' + nativeRegistrationLink + ' }');
  const newNeed = { ...secondNeed, reviewDigest: 'b'.repeat(64) };
  const newRequest = {
    expectedRevision: 1,
    operationId: operation(64),
    desired: [row(consentAgent, ['acl:Write'])],
    approvedNeed: newNeed
  };
  const newInput = { revision: 2, grantee: consentAgent, accessModes: ['acl:Write'], approvedNeed: newNeed };
  const newItems = [{ evidence: secondEvidence, input: newInput }];
  const newDirect = compileImmutableScopedGrantCandidate(secondEvidence, newInput);
  const newEnvelope = compileImmutableAccessGrantCandidate(newItems, '2026-12-12T00:00:03.000Z');
  const fresh = compileReviewedScopedGrantPublication(newItems, '2026-12-12T00:00:03.000Z', registryIdentity, {
    revision: 3,
    accessGrantUri: null
  });
  assert.equal(await executeImmutableCandidate(executionStore, fresh), 'not-admitted');
  assert.equal(await runScopedRequest(executionStore, secondEvidence, newRequest), 'committed-current');
  const directGraph = '<urn:apods:sai:immutable-grant-candidates:v1>';
  const conflict = iri(newDirect.grantUri) + ' proof:foreign "preserve" .';
  await update('INSERT DATA { GRAPH ' + directGraph + ' { ' + conflict + ' } }');
  assert.equal(await executeImmutableCandidate(executionStore, fresh), 'not-admitted');
  assert.equal((await query(newEnvelope.recordedQuery)).boolean, false);
  assert.deepEqual(await readScopedRegistrySelection(executionStore, registryIdentity), {
    revision: 3,
    accessGrantUri: null
  });
  await update('DELETE DATA { GRAPH ' + directGraph + ' { ' + conflict + ' } }');
  assert.equal(await readImmutableCandidateOutcome(executionStore, newDirect), 'ready');
  const original = { revision: 3, accessGrantUri: null };
  const lost = {
    ...executionStore,
    update: async (q: string) => {
      await update(q);
      throw Error('lost publication reply');
    }
  };
  const issued = await Promise.all([
    runReviewedScopedGrantPublication(lost, newItems, registryIdentity, original, () => '2026-12-12T00:00:03.000Z'),
    runReviewedScopedGrantPublication(
      executionStore,
      newItems,
      registryIdentity,
      original,
      () => '2026-12-12T00:00:04.000Z'
    )
  ]);
  // Competing timestamps cannot mint a second envelope; both recover the
  // exact committed original selection. Readback after a lost reply only.
  for (const outcome of issued)
    assert.deepEqual(outcome, {
      outcome: 'recorded-current',
      accessGrantUri: newEnvelope.accessGrantUri,
      dataGrantUris: newEnvelope.dataGrantUris,
      revision: 4
    });
  let recoveryWrites = 0;
  const readOnly = {
    ...executionStore,
    update: async () => {
      recoveryWrites++;
      throw Error('unexpected recovery write');
    }
  };
  assert.deepEqual(
    await runReviewedScopedGrantPublication(
      readOnly,
      newItems,
      registryIdentity,
      original,
      () => '2026-12-12T00:00:05.000Z'
    ),
    issued[0]
  );
  assert.equal(recoveryWrites, 0);
  const persisted = (await query(fresh.timestampQuery)).results.bindings;
  assert.equal(persisted.length, 1);
  const actualTime = new Date(persisted[0].timestamp.value).toISOString();
  const actual = compileReviewedScopedGrantPublication(newItems, actualTime, registryIdentity, original);
  assert.equal(await readImmutableCandidateOutcome(executionStore, actual), 'recorded-current');
  assert.equal(await readImmutableCandidateOutcome(executionStore, newDirect), 'recorded-current');
  assert.equal(
    await readImmutableCandidateOutcome(executionStore, compileImmutableAccessGrantCandidate(newItems, actualTime)),
    'recorded-current'
  );
  const reconstructed = await discoverDurableScopedRegistryGrant(auth, resolveRegistration);
  assert.equal(reconstructed.revision, 4);
  assert.equal(reconstructed.accessGrantUri, newEnvelope.accessGrantUri);
  assert.deepEqual(reconstructed.dataGrantUris, newEnvelope.dataGrantUris);
  assert.equal(await executeImmutableCandidate(executionStore, next), 'recorded-not-current');
  const finalWithdrawal = compileScopedRegistryWithdrawal(
    registryIdentity,
    await readScopedRegistrySelection(executionStore, registryIdentity)
  );
  assert.equal(await executeImmutableCandidate(executionStore, finalWithdrawal), 'recorded-current');
  assert.deepEqual(await runReviewedScopedGrantPublication(readOnly, newItems, registryIdentity, original), {
    outcome: 'recorded-not-current'
  });
  assert.equal(recoveryWrites, 0);
}
async function delegationPrepare() {
  assert.equal(await runScopedRequest(executionStore, delegatedEvidence, parentRequest), 'committed-current');
  // No owner opt-in: even an otherwise valid child plan at the current revision refuses.
  const premature = compileScopedDelegatedGrant(delegatedEvidence, { ...delegatedInput, expectedRevision: 1 });
  assert.equal(await executeScopedTransaction(executionStore, premature), 'unconfirmed');
  assert.equal(await executeScopedTransaction(executionStore, policyPlan), 'committed-current');
  const competing = compileScopedDelegatedGrant(delegatedEvidence, { ...delegatedInput, operationId: operation(24) });
  await Promise.all([
    executeScopedTransaction(executionStore, delegatedPlan),
    executeScopedTransaction(executionStore, competing)
  ]);
  assert.equal(Number(await applied(delegatedPlan)) + Number(await applied(competing)), 1);
  assert.equal(await ask(delegatedPlan.childGrant + ' interop:delegationOfGrant ' + parentPlan.rows[0].grant), true);
  const stale = compileImmutableScopedGrantCandidate(delegatedEvidence, { ...versionInput, revision: 2 });
  let staleWrites = 0;
  assert.equal(
    await executeImmutableCandidate(
      {
        ...executionStore,
        update: async () => {
          staleWrites++;
          throw Error('unexpected write');
        }
      },
      stale
    ),
    'not-admitted'
  );
  assert.equal(staleWrites, 0);
  assert.equal((await query(stale.recordedQuery)).boolean, false);
  let lostWrites = 0;
  const lostResponse = {
    ...executionStore,
    update: async (q: string) => {
      lostWrites++;
      await update(q);
      throw Error('lost acknowledgement');
    }
  };
  assert.equal(await executeImmutableCandidate(lostResponse, version), 'recorded-current');
  assert.equal(lostWrites, 1);
  assert.equal(await executeImmutableCandidate(lostResponse, version), 'recorded-current');
  assert.equal(lostWrites, 1);
  await Promise.all([update(version.update), update(version.update)]);
  assert.equal((await query(version.recordedQuery)).boolean, true);
  assert.equal((await query(version.currentQuery)).boolean, true);
  // A caller's need identifiers and a valid existing permission do not
  // authorize creation of a need-bound immutable grant.
  assert.equal(await executeImmutableCandidate(executionStore, bound), 'not-admitted');
  await update('INSERT DATA { GRAPH ' + needGraph + ' { ' + needTriples + ' } }');
  const wrong = compileImmutableScopedGrantCandidate(delegatedEvidence, {
    ...versionInput,
    approvedNeed: {
      needUri: need + '-other',
      groupUri: group,
      requestedModes: ['acl:Read', 'acl:Write']
    }
  });
  assert.equal(await executeImmutableCandidate(executionStore, wrong), 'not-admitted');
  const contradict = receipt + ' ' + needPred('approvedMode') + ' acl:Append .';
  await update('INSERT DATA { GRAPH ' + needGraph + ' { ' + contradict + ' } }');
  assert.equal(await executeImmutableCandidate(executionStore, bound), 'not-admitted');
  await update('DELETE DATA { GRAPH ' + needGraph + ' { ' + contradict + ' } }');
  assert.equal(await executeImmutableCandidate(executionStore, bound), 'recorded-current');
  assert.equal(
    await ask(
      'GRAPH ' + versionGraph + ' { ' + iri(bound.grantUri) + ' interop:satisfiesAccessNeed ' + iri(need) + ' }'
    ),
    true
  );
  assert.equal(
    await ask('GRAPH ' + versionGraph + ' { ' + iri(bound.childGrantUri) + ' interop:satisfiesAccessNeed ?need }'),
    false
  );
}
async function delegationVerify() {
  const competing = compileScopedDelegatedGrant(delegatedEvidence, { ...delegatedInput, operationId: operation(24) });
  assert.equal(Number(await applied(delegatedPlan)) + Number(await applied(competing)), 1);
  const snapshot = await readScopedGrantEvidence(executionStore, delegatedEvidence, { grantee: grantor, revision: 3 });
  assert.equal(snapshot.grantUri, parentPlan.rows[0].grant.slice(1, -1));
  assert.deepEqual(snapshot.accessModes, ['acl:Read', 'acl:Write']);
  assert.equal(snapshot.child.grantUri, delegatedPlan.childGrant.slice(1, -1));
  assert.equal(snapshot.child.parentGrantUri, snapshot.grantUri);
  assert.deepEqual(snapshot.child.accessModes, ['acl:Read']);
  // The need-bound record and independently approved snapshot survive
  // restart; loss of approval invalidates currentness without altering history.
  assert.equal(await readImmutableCandidateOutcome(executionStore, bound), 'recorded-current');
  await update('DELETE DATA { GRAPH ' + needGraph + ' { ' + needTriples + ' } }');
  assert.equal(await readImmutableCandidateOutcome(executionStore, bound), 'recorded-not-current');
  await update('INSERT DATA { GRAPH ' + needGraph + ' { ' + needTriples + ' } }');
  assert.equal(await readImmutableCandidateOutcome(executionStore, bound), 'recorded-current');
  // The immutable candidate was written before the store restart.
  assert.notEqual(version.grantUri, snapshot.grantUri);
  assert.notEqual(version.childGrantUri, snapshot.child.grantUri);
  assert.equal((await query(version.recordedQuery)).boolean, true);
  assert.equal((await query(version.currentQuery)).boolean, true);
  assert.equal(
    await ask(
      'GRAPH ' +
        versionGraph +
        ' { ' +
        iri(version.childGrantUri) +
        ' interop:delegationOfGrant ' +
        iri(version.grantUri) +
        ' }'
    ),
    true
  );
  assert.equal(await ask(iri(version.grantUri) + ' ?p ?o'), false);
  assert.equal(await ask('GRAPH ' + graph + ' { ' + iri(version.grantUri) + ' ?p ?o }'), false);
  // An unexpected predicate must never be overwritten by a repeat issuance.
  const corrupt = iri(version.grantUri) + ' proof:foreign "preserve" .';
  await update('INSERT DATA { GRAPH ' + versionGraph + ' { ' + corrupt + ' } }');
  assert.equal((await query(version.recordedQuery)).boolean, false);
  let corruptWrites = 0;
  assert.equal(
    await executeImmutableCandidate(
      {
        ...executionStore,
        update: async () => {
          corruptWrites++;
        }
      },
      version
    ),
    'reconciliation-required'
  );
  assert.equal(corruptWrites, 0);
  await update(version.update);
  assert.equal((await query(version.recordedQuery)).boolean, false);
  assert.equal(await ask('GRAPH ' + versionGraph + ' { ' + corrupt + ' }'), true);
  await update('DELETE DATA { GRAPH ' + versionGraph + ' { ' + corrupt + ' } }');
  assert.equal((await query(version.currentQuery)).boolean, true);
  // Contradictory child RDF must not be published as current grant evidence.
  const contradictory = delegatedPlan.childGrant + ' proof:foreign "preserve" .';
  await update('INSERT DATA { ' + contradictory + ' }');
  await assert.rejects(readScopedGrantEvidence(executionStore, delegatedEvidence, { grantee: grantor, revision: 3 }));
  await update('DELETE DATA { ' + contradictory + ' }');
  await assert.rejects(readScopedGrantEvidence(executionStore, delegatedEvidence, { grantee: grantor, revision: 2 }));
  await withWebAcl(async hasRight => {
    assert.equal(await hasRight(child, delegatedResourceUri, 'read'), true);
    assert.equal(await hasRight(child, delegatedResourceUri, 'write'), false);
    assert.equal(await hasRight(child, siblingUri, 'read'), false);
  });
  // A direct owner mutation reads the existing slot and atomically removes its
  // exact child projection, even if the registry link has since disappeared.
  const membershipLink = registration + ' ldp:contains ' + delegatedResource + ' .';
  await update('DELETE DATA { ' + membershipLink + ' }');
  const revoke = { expectedRevision: 3, operationId: operation(25), desired: [row(grantor)] };
  const plan = await prepareScopedTransaction(executionStore, delegatedEvidence, revoke);
  assert(plan.update.includes(delegatedPlan.childPermission));
  assert.equal(await runScopedRequest(executionStore, delegatedEvidence, revoke), 'committed-current');
  await assert.rejects(readScopedGrantEvidence(executionStore, delegatedEvidence, { grantee: grantor, revision: 4 }));
  assert.equal((await query(version.recordedQuery)).boolean, true);
  assert.equal((await query(version.currentQuery)).boolean, false);
  let historicalWrites = 0;
  assert.equal(await readImmutableCandidateOutcome(executionStore, version), 'recorded-not-current');
  assert.equal(await readImmutableCandidateOutcome(executionStore, bound), 'recorded-not-current');
  assert.equal(
    await executeImmutableCandidate(
      {
        ...executionStore,
        update: async () => {
          historicalWrites++;
        }
      },
      version
    ),
    'recorded-not-current'
  );
  assert.equal(historicalWrites, 0);
  await update(version.update);
  assert.equal((await query(version.currentQuery)).boolean, false);
  assert.equal(await ask(delegatedPlan.childGrant + ' ?p ?o'), false);
  assert.equal(await ask('GRAPH ' + graph + ' { ' + delegatedPlan.childPermission + ' ?p ?o }'), false);
  await update('INSERT DATA { ' + membershipLink + ' }');
  await update(delegatedPlan.update);
  await update(competing.update);
  assert.equal(await ask(delegatedPlan.childGrant + ' ?p ?o'), false);
  await withWebAcl(async hasRight => {
    assert.equal(await hasRight(grantor, delegatedResourceUri, 'read'), false);
    assert.equal(await hasRight(child, delegatedResourceUri, 'read'), false);
  });
}
// Two live independent cached brokers read the same authoritative store.
// Deliberately seed stale decisions AFTER the store update, as an old
// in-flight fill could. Neither broker may consume a stale allow or deny.
async function scopedCacheVerify() {
  const e = { ...evidence, resourceUri: siblingUri };
  const request = { expectedRevision: 0, operationId: operation(8), desired: [row(client, ['acl:Read'])] };
  const revoke = { expectedRevision: 1, operationId: operation(9), desired: [row(client)] };
  await withWebAcl(
    async (first, brokerA) => {
      await withWebAcl(
        async (second, brokerB) => {
          const params = { webId: client, resourceUri: siblingUri, rights: { read: true } };
          const poison = async (broker: CachingBroker, read: boolean) => {
            const key = broker.cacher.getCacheKey('webacl.resource.hasRights', params, { dataset }, [
              'resourceUri',
              'rights',
              'webId'
            ]);
            await broker.cacher.set(key, { read });
            assert.deepEqual(await broker.cacher.get(key), { read });
          };
          await Promise.all([poison(brokerA, true), poison(brokerB, true)]);
          assert.deepEqual(await Promise.all([first(client, siblingUri, 'read'), second(client, siblingUri, 'read')]), [
            false,
            false
          ]);
          assert.equal(await runScopedRequest(executionStore, e, request), 'committed-current');
          await Promise.all([poison(brokerA, false), poison(brokerB, false)]);
          assert.deepEqual(await Promise.all([first(client, siblingUri, 'read'), second(client, siblingUri, 'read')]), [
            true,
            true
          ]);
          assert.equal(await runScopedRequest(executionStore, e, revoke), 'committed-current');
          // A stale fill after revocation must not be used, even with no clean.
          await Promise.all([poison(brokerA, true), poison(brokerB, true)]);
          assert.deepEqual(await Promise.all([first(client, siblingUri, 'read'), second(client, siblingUri, 'read')]), [
            false,
            false
          ]);
        },
        { nodeID: 'sai-cache-proof-b', cacheGrantee: client }
      );
    },
    { nodeID: 'sai-cache-proof-a', cacheGrantee: client }
  );
}
async function lifecycleEpochVerify() {
  const grantee = 'https://epoch-proof.example/app',
    e = delegatedEvidence;
  const first = await beginScopedEpoch(executionStore, owner, grantee);
  await assert.rejects(beginScopedEpoch(executionStore, owner, grantee));
  await finishScopedEpoch(executionStore, owner, grantee, first.token, 'open');
  const desired = [row(grantee, ['acl:Read'])];
  const old = {
    expectedRevision: 4,
    operationId: operation(31),
    desired,
    admissionEpochs: [{ grantee, token: first.token }]
  };
  const prepared = await prepareScopedTransaction(executionStore, e, old);
  const blocked = await beginScopedEpoch(executionStore, owner, grantee);
  assert.equal(await executeScopedTransaction(executionStore, prepared), 'unconfirmed');
  await finishScopedEpoch(executionStore, owner, grantee, blocked.token, 'closed');
  const reopened = await beginScopedEpoch(executionStore, owner, grantee);
  await finishScopedEpoch(executionStore, owner, grantee, reopened.token, 'open');
  assert.equal(await executeScopedTransaction(executionStore, prepared), 'unconfirmed');
  assert.equal(await runScopedRequest(executionStore, e, { ...old, admissionEpochs: undefined }), 'unconfirmed');
  const fresh = { ...old, operationId: operation(32), admissionEpochs: [{ grantee, token: reopened.token }] };
  const freshPlan = await prepareScopedTransaction(executionStore, e, fresh);
  assert.equal(await runScopedRequest(executionStore, e, fresh), 'committed-current');
  await assert.rejects(readScopedGrantEvidence(executionStore, e, { grantee, admittedEpoch: first.token }));
  assert.equal(
    (await readScopedGrantEvidence(executionStore, e, { grantee, admittedEpoch: reopened.token })).revision,
    5
  );
  const removing = await beginScopedEpoch(executionStore, owner, grantee);
  assert.equal(await readScopedOutcome(executionStore, freshPlan), 'reconciliation-required');
  assert.equal(
    await runScopedRequest(
      {
        ...executionStore,
        update: async () => {
          throw Error('Blocked replay attempted write');
        }
      },
      e,
      fresh
    ),
    'reconciliation-required'
  );
  await assert.rejects(readScopedGrantEvidence(executionStore, e, { grantee, admittedEpoch: reopened.token }));
  assert.equal(
    await runScopedRequest(executionStore, e, {
      expectedRevision: 5,
      operationId: operation(33),
      desired: [row(grantee)]
    }),
    'committed-current'
  );
  await finishScopedEpoch(executionStore, owner, grantee, removing.token, 'closed');
  assert.deepEqual(await readScopedEpoch(executionStore, owner, grantee), { token: removing.token, status: 'closed' });
}
async function prepare() {
  assert.equal(await store.exists(dataset), false, 'Use a fresh disposable proof store');
  await store.create(dataset);
  await update(`INSERT DATA {
    proof:state proof:revision 0 .
    GRAPH ${graph} { proof:independent a acl:Authorization ; acl:agent proof:app ;
      acl:accessTo ${resource} ; acl:mode acl:Read . }
  }`);
  // A preflight without current membership cannot commit even a single graph.
  await update(grant('a', 'Read'));
  assert.equal(await ask('proof:state proof:revision 0'), true);
  assert.equal(await ask('proof:grant ?p ?o'), false);
  assert.equal(await ask(`GRAPH ${graph} { proof:managed ?p ?o }`), false);
  await update(`INSERT DATA { ${membershipTriples} }`);
  assert.equal(await ask(membership), true);
  const removed = [
    `${iri(owner)} interop:hasRegistrySet ${registrySet} .`,
    `${registrySet} interop:hasDataRegistry ${registry} .`,
    `${registry} interop:hasDataRegistration ${registration} .`,
    `${registration} ldp:contains ${resource} .`,
    `${resource} a proof:Article .`
  ];
  const contradictory = [
    `${iri(owner)} interop:hasRegistrySet proof:otherSet .`,
    `${registration} interop:registeredBy proof:otherOwner .`,
    `${registration} interop:registeredShapeTree proof:otherTree .`,
    `proof:otherRegistration a interop:DataRegistration ; interop:registeredBy ${iri(owner)} ;
      interop:registeredShapeTree ${tree} .`,
    `${registrySet} interop:hasDataRegistry proof:otherRegistry .
      proof:otherRegistry interop:hasDataRegistration ${registration} .`
  ];
  async function denied() {
    assert.equal(await ask(membership), false);
    await update(grant('a', 'Read'));
    assert.equal(await ask('proof:state proof:revision 0'), true);
    assert.equal(await ask('proof:authorization ?p ?o'), false);
    assert.equal(await ask('proof:grant ?p ?o'), false);
    assert.equal(await ask(`GRAPH ${graph} { proof:managed ?p ?o }`), false);
  }
  for (const triple of removed) {
    await update(`DELETE DATA { ${triple} }`);
    await denied();
    await update(`INSERT DATA { ${triple} }`);
  }
  for (const triples of contradictory) {
    await update(`INSERT DATA { ${triples} }`);
    await denied();
    await update(`DELETE DATA { ${triples} }`);
  }
  // Competing writers on one revision: exactly one request commits.
  await Promise.all([update(grant('a', 'Read')), update(grant('b', 'Write'))]);
  await assertCommitted();
  await scopedPrepare();
  await delegationPrepare();
  await consentPrepare();
}
async function verify() {
  // Fresh process and replacement store container must see the same commit.
  assert.equal(await ask(membership), true);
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
  await scopedVerify();
  await delegationVerify();
  await consentVerify();
  await scopedCacheVerify();
  await lifecycleEpochVerify();
  await store.delete(dataset);
}

(async () => {
  const phase = process.argv[2];
  assert((['prepare', 'verify'] as (string | undefined)[]).includes(phase));
  await (phase === 'prepare' ? prepare() : verify());
  console.log(
    JSON.stringify({
      ok: true,
      phase,
      proof: 'sai-resource-atomicity',
      synthetic: true,
      nativeMembershipGuard: true,
      scopedCompiler: true,
      realWebAclEvaluator: phase === 'verify',
      scopedExecutionRecovery: true,
      restartSafeRequestReceipt: true,
      durableRevocationProvenance: true,
      boundedDelegationPersistence: true,
      independentBrokerCacheBypass: phase === 'verify',
      durableAppLifecycleEpoch: phase === 'verify',
      exactScopedGrantEvidence: phase === 'verify',
      currentReceiptAdmission: phase === 'verify',
      atomicNeedApprovalReceipt: phase === 'verify',
      immutableAccessGrantEnvelope: phase === 'verify',
      atomicGrantRegistrySelection: phase === 'verify'
    })
  );
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
