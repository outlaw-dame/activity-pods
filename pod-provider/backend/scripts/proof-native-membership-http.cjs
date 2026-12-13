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
  const membershipQuery = 'SELECT DISTINCT ?set ?registry ?registration ?tree ?resource WHERE { ' +
    term(owner) + ' ' + pred('hasRegistrySet') + ' ?set . ' +
    '?set ' + pred('hasDataRegistry') + ' ?registry . ' +
    '?registry ' + pred('hasDataRegistration') + ' ?registration . ' +
    '?registration a ' + pred('DataRegistration') + ' ; ' + pred('registeredBy') + ' ' + term(owner) + ' ; ' +
    pred('registeredShapeTree') + ' ?tree ; <http://www.w3.org/ns/ldp#contains> ?resource . ' +
    'FILTER(STRENDS(STR(?tree), "/shapetrees/as/Profile")) ' +
    'FILTER(STRSTARTS(STR(?resource), ' + JSON.stringify(owner + '/data/') + ')) ' +
    'FILTER EXISTS { ?resource ?p ?o } } ORDER BY ?resource LIMIT 2';
  // Native membership is installed by asynchronous provider listeners.
  // Await the real durable precondition, not a fixed startup delay or
  // fabricated registry. Missing membership still fails the proof.
  const deadline=Date.now()+15000;
  let rows=await query(dataset,membershipQuery);
  while(!rows.length&&Date.now()<deadline){
    await new Promise(resolve=>setTimeout(resolve,250));
    rows=await query(dataset,membershipQuery);
  }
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
async function proveNativeScopedEndpoint({ owner, token, appToken, app, query, update }) {
  const { randomUUID } = require('node:crypto');
  assert.equal(process.env.APODS_SAI_SCOPED_ENDPOINT_DISPOSABLE, 'confirmed');
  const e = await findMembership(owner, query);
  const target = base + '/.auth-agent/resource-authorizations';
  const submit = async (credential, body) => {
    const res = await fetch(target, { method: 'POST', redirect: 'manual',
      headers: { 'content-type': 'application/json', ...(credential ? { authorization: 'Bearer ' + credential } : {}) },
      body: JSON.stringify(body), signal: AbortSignal.timeout(30000) });
    const txt = await res.text();
    let data; try { data = JSON.parse(txt); } catch { data = null; }
    return { status: res.status, data, cache: res.headers.get('cache-control') };
  };
  const discover=async (credential,patch={})=>{
    const url=new URL(target);
    const selectors={shapeTreeUri:e.shapeTreeUri,resourceUri:e.resourceUri,agent:app,...patch};
    for(const [key,value] of Object.entries(selectors))url.searchParams.set(key,value);
    const res=await fetch(url,{redirect:'manual',headers:{accept:'application/json',
      ...(credential?{authorization:'Bearer '+credential}:{})},signal:AbortSignal.timeout(30000)});
    const text=await res.text();
    let data;try{data=JSON.parse(text);}catch{data=null;}
    return {status:res.status,data,cache:res.headers.get('cache-control')};
  };
  const get = async (resource, credential) => {
    const res = await fetch(resource, { redirect: 'manual', headers: { accept: 'application/ld+json',
      ...(credential ? { authorization: 'Bearer ' + credential } : {}) }, signal: AbortSignal.timeout(30000) });
    await res.body?.cancel();
    return res.status;
  };
  const managed = async () => query(e.dataset, 'SELECT ?s ?p ?o WHERE { GRAPH <http://semapps.org/webacl> { ' +
    '?s <http://www.w3.org/ns/auth/acl#agent> ' + term(app) + ' ; ?p ?o . ' +
    'FILTER(STRSTARTS(STR(?s), "urn:apods:sai:mutation:v1:acl:")) } } ORDER BY ?s ?p ?o');
  const grant = { shapeTreeUri: e.shapeTreeUri, resourceUri: e.resourceUri, expectedRevision: 0,
    operationId: randomUUID(), authorizations: [{ grantee: app, accessModes: ['acl:Read'] }] };
  assert.equal(await get(e.resourceUri, token), 200);
  assert([403,404].includes(await get(e.resourceUri, appToken)), 'App already has native private profile access');
  assert.equal((await managed()).length, 0);
  assert([403,404].includes((await discover(token)).status),'Discovery fabricated a grant');
  for (const [credential, body] of [[null, grant], [appToken, grant],
    [token, { ...grant, dataset: 'settings' }],
    [token, { ...grant, resourceUri: owner + '/data/missing-scoped-proof' }],
    [token, { ...grant, authorizations: [{ grantee: app, accessModes: ['acl:Control'] }] }],
    [token, { ...grant, authorizations: [{ grantee: 'https://unregistered.example/client', accessModes: ['acl:Read'] }] }]]) {
    const denied = await submit(credential, body);
    assert([400,401,403,409,422].includes(denied.status), 'Invalid scoped operation admitted: ' + denied.status);
  }
  assert.equal((await managed()).length, 0);
  const accepted = await submit(token, grant);
  assert.equal(accepted.status, 200, 'Scoped grant refused: ' + JSON.stringify(accepted.data).slice(0,400));
  assert.equal(accepted.cache, 'no-store');
  assert.equal(accepted.data.outcome, 'committed-current');
  assert.equal(accepted.data.revision, 1);
  const rows = await managed();
  assert(rows.length > 0);
  const accessTo = rows.filter(r => r.p.value === 'http://www.w3.org/ns/auth/acl#accessTo');
  assert.equal(accessTo.length, 1);
  assert.equal(accessTo[0].o.value, e.resourceUri);
  assert(!rows.some(r => r.p.value === 'http://www.w3.org/ns/auth/acl#default'));
  assert.equal(await get(e.resourceUri, appToken), 200, 'Committed scoped Read not effective over HTTP');
  const found=await discover(token);
  assert.equal(found.status,200,'Grant discovery refused owner: '+JSON.stringify(found.data).slice(0,400));
  assert.equal(found.cache,'no-store');
  assert.equal(found.data.evidenceOnly,true);
  assert.equal(found.data.permissionsChanged,false);
  assert.equal(found.data.grant.owner,owner);
  assert.equal(found.data.grant.grantee,app);
  assert.equal(found.data.grant.resourceUri,e.resourceUri);
  assert.equal(found.data.grant.revision,1);
  assert.deepEqual(found.data.grant.accessModes,['acl:Read']);
  assert(found.data.grant.grantUri.startsWith(owner+'/data/'));
  assert.equal(found.data.grant.delegationAllowed,false);
  for(const [credential,patch] of [[null,{}],[appToken,{}],[token,{agent:'https://foreign.example/app'}],
    [token,{resourceUri:'https://foreign.example/data/one'}],[token,{dataset:'settings'}],[token,{revision:'1'}]]){
    assert([400,401,403,404,422].includes((await discover(credential,patch)).status),'Unauthorized grant discovery');
  }
  assert.deepEqual(await managed(),rows);
  const replay = await submit(token, grant);
  assert.equal(replay.status, 200);
  assert.deepEqual(replay.data, accepted.data);
  const conflict = await submit(token, { ...grant, authorizations: [{ grantee: app, accessModes: ['acl:Write'] }] });
  assert([409,503].includes(conflict.status));
  assert.deepEqual(await managed(), rows);
  const revoke = { ...grant, expectedRevision: 1, operationId: randomUUID(),
    authorizations: [{ grantee: app, accessModes: [] }] };
  // Withdraw the real persisted registry association while leaving the
  // resource and its independent permissions intact. No production data.
  const membershipLink = term(e.registryUri) + ' ' + pred('hasDataRegistration') + ' ' + term(e.dataRegistrationUri) + ' .';
  await update(e.dataset, 'DELETE DATA { ' + membershipLink + ' }');
  try {
    const membership = await query(e.dataset, 'SELECT ?r WHERE { ' + term(e.registryUri) + ' ' + pred('hasDataRegistration') +
      ' ?r FILTER(sameTerm(?r, ' + term(e.dataRegistrationUri) + ')) }');
    assert.equal(membership.length, 0);
    assert([403,404].includes((await discover(token)).status),'Historical membership appeared current');
    const denied = await submit(token, { ...grant, expectedRevision: 1, operationId: randomUUID(),
      authorizations: [{ grantee: app, accessModes: ['acl:Write'] }] });
    assert([403,409,503].includes(denied.status), 'Historical membership permitted widening');
    assert.deepEqual(await managed(), rows);
    const removed = await submit(token, revoke);
    assert.equal(removed.status, 200, 'Scoped revoke refused: ' + JSON.stringify(removed.data).slice(0,400));
    assert.equal(removed.data.revision, 2);
    assert.equal((await managed()).length, 0);
    const retry = await submit(token, revoke);
    assert.equal(retry.status, 200);
    assert.deepEqual(retry.data, removed.data);
    assert([403,404].includes(await get(e.resourceUri, appToken)), 'App retained revoked Read with missing membership');
  } finally {
    await update(e.dataset, 'INSERT DATA { ' + membershipLink + ' }');
  }
  assert([403,404].includes(await get(e.resourceUri, appToken)), 'App retained revoked Read over HTTP');
  assert.equal(await get(e.resourceUri, token), 200);
  assert([403,404].includes((await discover(token)).status),'Revoked grant appeared current');
  const historical = await submit(token, grant);
  assert.equal(historical.status, 409);
  assert.equal(historical.data.outcome, 'committed-not-current');
  assert.equal((await managed()).length, 0);
  console.log(JSON.stringify({ ok: true, proof: 'native-scoped-resource-endpoint',
    realOwner: true, registeredAppDeniedMutation: true, exactResourceAcl: true,
    httpGrantRevoke: true, cachedReadRevocation: true, replay: true, historicalReceipt: true, membershipLossRevocation: true,
    exactOwnerGrantDiscovery:true,productionReleaseClosed: true }));
  // Independent positive HTTP acceptance for immutable registry discovery.
  // Issue from the exact live provider state through the same conditional
  // compiler/executor, not a seeded pointer or mocked endpoint. The review
  // digest below is synthetic fixture evidence, not a test of remote
  // owner-confirmation UI or hosted document resolution.
  const {runScopedRequest,executeImmutableCandidate,readScopedRegistrySelection}=require('../services/utils/sai-scoped-execution.mts');
  const {compileReviewedScopedGrantPublication,compileScopedRegistryWithdrawal}=require('../services/utils/sai-scoped-transaction.mts');
  const {readScopedEpoch}=require('../services/utils/sai-scoped-epoch.mts');
  const storageRoot=owner+'/data';
  const evidence={owner,storageRoot,registrySetUri:e.registrySetUri,registryUri:e.registryUri,
    dataRegistrationUri:e.dataRegistrationUri,resourceUri:e.resourceUri,shapeTreeUri:e.shapeTreeUri};
  const store={select:q=>query(e.dataset,q),update:q=>update(e.dataset,q)};
  const native=await query(e.dataset,'SELECT ?agentRegistry ?appRegistration WHERE { '+term(e.registrySetUri)+' '+
    pred('hasAgentRegistry')+' ?agentRegistry . ?agentRegistry '+pred('hasApplicationRegistration')+' ?appRegistration . '+
    '?appRegistration '+pred('registeredAgent')+' '+term(app)+' ; '+pred('registeredBy')+' '+term(owner)+' . } LIMIT 2');
  assert.equal(native.length,1,'Missing exact native Agent Registry membership');
  const groupUri=app+'#scoped-http-proof',needUri=app+'#scoped-http-need';
  const registryIdentity={owner,storageRoot,registrySetUri:e.registrySetUri,
    agentRegistryUri:native[0].agentRegistry.value,appRegistrationUri:native[0].appRegistration.value,grantee:app,groupUri};
  const epoch=await readScopedEpoch(store,owner,app);
  assert.equal(epoch?.status,'open');
  const admissionEpochs=[{grantee:app,token:epoch.token}];
  const approvedNeed={needUri,groupUri,requestedModes:['acl:Read'],reviewDigest:require('node:crypto').createHash('sha256')
    .update(JSON.stringify(['disposable-reviewed-consent-proof',owner,e.resourceUri])).digest('hex')};
  const reviewedRequest={expectedRevision:2,operationId:randomUUID(),desired:grant.authorizations,admissionEpochs,approvedNeed};
  const select=async(credential,patch={})=>{
    const url=new URL(base+'/.auth-agent/scoped-grants');
    for(const [k,v] of Object.entries({agent:app,groupUri,...patch}))url.searchParams.set(k,v);
    const res=await fetch(url,{redirect:'manual',headers:{accept:'application/json',
      ...(credential?{authorization:'Bearer '+credential}:{})},signal:AbortSignal.timeout(30000)});
    let data;try{data=await res.json();}catch{data=null;}
    return {status:res.status,data,cache:res.headers.get('cache-control')};
  };
  assert([403,404].includes((await select(token)).status),'Unissued registry selection appeared current');
  assert.equal(await runScopedRequest(store,evidence,reviewedRequest),'committed-current');
  const previous=await readScopedRegistrySelection(store,registryIdentity);
  assert.deepEqual(previous,{revision:0,accessGrantUri:null});
  const publication=compileReviewedScopedGrantPublication([{evidence,input:{revision:3,grantee:app,
    accessModes:['acl:Read'],admissionEpochs,approvedNeed}}],'2026-12-12T00:00:00.000Z',registryIdentity,previous);
  assert.equal(await executeImmutableCandidate(store,publication),'recorded-current');
  const beforeDiscovery=await managed();
  const selected=await select(token);
  assert.equal(selected.status,200,'Live registry discovery refused owner: '+JSON.stringify(selected.data).slice(0,400));
  assert.equal(selected.cache,'no-store');
  assert.deepEqual(selected.data,{evidenceOnly:true,permissionsChanged:false,owner,grantee:app,groupUri,
    revision:1,accessGrantUri:publication.accessGrantUri,dataGrantUris:publication.dataGrantUris});
  for(const [credential,patch] of [[null,{}],[appToken,{}],[token,{agent:'https://foreign.example/app'}],
    [token,{groupUri:'https://foreign.example/group'}],[token,{dataset:'settings'}],
    [token,{grantUri:publication.accessGrantUri}],[token,{revision:'1'}]]){
    assert([400,401,403,404,422].includes((await select(credential,patch)).status),'Unauthorized private registry discovery');
  }
  assert.deepEqual(await managed(),beforeDiscovery,'Registry discovery changed WebACL');
  const revoked=await submit(token,{...revoke,expectedRevision:3,operationId:randomUUID()});
  assert.equal(revoked.status,200,'Reviewed fixture grant revoke refused: '+JSON.stringify(revoked.data).slice(0,400));
  assert.equal(revoked.data.revision,4);
  assert.equal((await managed()).length,0);
  assert([403,404].includes((await select(token)).status),'Revoked permission remained discoverable');
  const withdrawn=compileScopedRegistryWithdrawal(registryIdentity,await readScopedRegistrySelection(store,registryIdentity));
  assert.equal(await executeImmutableCandidate(store,withdrawn),'recorded-current');
  assert([403,404].includes((await select(token)).status),'Withdrawn selection remained discoverable');
  console.log(JSON.stringify({ok:true,proof:'native-private-registry-live-https',ownerOnly:true,
    realNativeRegistration:true,persistedReviewedFixture:true,atomicGrantSelection:true,exactDiscovery:true,
    noAclMutationOnRead:true,revocationDenied:true,withdrawalDenied:true,disposableOnly:true}));
  return {grant,submit,get,managed,e,discover,revision:4};
}
async function proveNativeScopedUnregister({ scoped, ownerToken, appToken, app }) {
  const { randomUUID }=require('node:crypto');
  const {grant,submit,get,managed,e,discover}=scoped;
  const request={...grant,expectedRevision:scoped.revision,operationId:randomUUID()};
  const accepted=await submit(ownerToken,request);
  assert.equal(accepted.status,200,'Lifecycle grant failed: '+JSON.stringify(accepted.data).slice(0,300));
  assert.equal(await get(e.resourceUri,appToken),200);
  const remove=await fetch(base+'/.auth-agent/remove-app',{method:'POST',redirect:'manual',
    headers:{authorization:'Bearer '+ownerToken,'content-type':'application/json'},
    body:JSON.stringify({appUri:app}),signal:AbortSignal.timeout(30000)});
  const text=await remove.text();
  assert([200,201,204].includes(remove.status),'Owner unregister failed: '+remove.status+' '+text.slice(0,300));
  assert.equal((await managed()).length,0,'Unregistration left managed ACL');
  assert([403,404].includes((await discover(ownerToken)).status),'Unregistered app grant appeared current');
  assert([401,403,404].includes(await get(e.resourceUri,appToken)),'Unregistered app retained private read');
  const stale=await submit(ownerToken,request);
  assert([403,409,503].includes(stale.status),'Old grant restored after unregister');
  assert.equal((await managed()).length,0);
  console.log(JSON.stringify({ok:true,proof:'native-scoped-app-unregister',owner:true,cleanup:true,staleReplayDenied:true}));
}
module.exports = { proveNativeMembershipHttp, proveNativeScopedEndpoint, proveNativeScopedUnregister };
