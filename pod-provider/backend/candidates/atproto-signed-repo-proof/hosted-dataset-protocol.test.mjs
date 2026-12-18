import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import wire from '../../services/utils/atproto-account-coordinator-client.mts';
import {signScopedDatasetClaim} from './dataset-claim-codec.mjs';
import {createHostedDatasetRequest,verifyHostedDatasetResponse,makeHostedDatasetProtocol} from './hosted-dataset-protocol.mjs';
const providerOrigin='https://provider.up.railway.app';
const keys=crypto.generateKeyPairSync('ed25519');
const secret=crypto.randomBytes(32).toString('base64url');
const options={secret,publicKey:keys.publicKey,providerOrigin};
function ticket(dataset='claimtest-abcdefgh'){
  const now=Date.now(),id=crypto.randomUUID();
  return signScopedDatasetClaim({version:1,issuer:providerOrigin+'/provider',
    audience:'urn:activitypods:dataset-admin:v1',dataset,ownerWebid:providerOrigin+'/'+dataset,
    reservationId:id,nonce:id,issuedAtMs:now,expiresAtMs:now+60000},keys.privateKey,providerOrigin);
}
test('authenticated observation binds exact request, ticket and reservation and cannot grant completion',async()=>{
  const t=ticket();
  const handler=makeHostedDatasetProtocol({...options,admit(){},
    provisioner:{async provision(input){assert.deepEqual(input,t);assert(Object.isFrozen(input.claim));
      return {outcome:'reconcile_required',observation:'present_active'};}}});
  const request=createHostedDatasetRequest({...options,ticket:t});
  const response=await handler(request);
  assert.deepEqual(verifyHostedDatasetResponse({...options,request,response}),
    {outcome:'reconcile_required',observation:'present_active'});
  for(const another of [createHostedDatasetRequest({...options,ticket:t}),createHostedDatasetRequest({...options,ticket:ticket()})])
    assert.throws(()=>verifyHostedDatasetResponse({...options,request:another,response}));
  for(const update of [{outcome:'created'},{created:true},{observation:'unknown'},{ticketSha256:'a'.repeat(64)},
    {reservationId:crypto.randomUUID()}]){
    const raw=JSON.stringify({...JSON.parse(response.raw),...update});
    assert.throws(()=>verifyHostedDatasetResponse({...options,request,response:{raw,
      mac:wire.computeMac(secret,'hosted-dataset-provision-response',raw)}}));
  }
});
test('invalid scope, MAC, forged signature, extra fields and stale requests fail before provisioning',async()=>{
  let calls=0;
  const handler=makeHostedDatasetProtocol({...options,admit(){},provisioner:{async provision(){calls++;}}});
  const req=createHostedDatasetRequest({...options,ticket:ticket()});
  const m=JSON.parse(req.raw);
  const signed=value=>{const raw=JSON.stringify(value);return {raw,mac:wire.computeMac(secret,'hosted-dataset-provision',raw)};};
  for(const bad of [{raw:req.raw,mac:wire.computeMac(secret,'hosted-reserve',req.raw)},
    signed({...m,issuedAtMs:Date.now()-31000}),signed({...m,dataset:'claimtest-otherdata'}),
    signed({...m,ticket:{...m.ticket,signature:'A'.repeat(86)}})])
    await assert.rejects(handler(bad),{code:'HOSTED_DATASET_RPC_RECONCILIATION_REQUIRED'});
  assert.equal(calls,0);
});
test('withdrawal or unsafe result after effect never yields a successful observation',async()=>{
  const req=createHostedDatasetRequest({...options,ticket:ticket()});
  let current=true;
  const handler=makeHostedDatasetProtocol({...options,admit(){if(!current)throw Error('withdrawn');},
    provisioner:{async provision(){current=false;return {outcome:'reconcile_required',observation:'present_active'};}}});
  await assert.rejects(handler(req));
  for(const result of [{created:true},{outcome:'reconcile_required',observation:'present_active',created:true}]){
    const unsafe=makeHostedDatasetProtocol({...options,admit(){},provisioner:{async provision(){return result;}}});
    await assert.rejects(unsafe(req));
  }
});
test('bounded active work and digest snapshot survive asynchronous provisioning',async()=>{
  const initial=createHostedDatasetRequest({...options,ticket:ticket()}),mutable={...initial};
  let calls=0,release;
  const wait=new Promise(r=>{release=r;});
  const handler=makeHostedDatasetProtocol({...options,admit(){},
    provisioner:{async provision(){calls++;mutable.raw='changed after admission';await wait;
      return {outcome:'reconcile_required',observation:'not_found'};}}});
  const pending=[handler(mutable),handler(initial),handler(initial),handler(initial)];
  await assert.rejects(handler(initial));
  assert.equal(calls,4);
  release();
  const results=await Promise.all(pending);
  for(const response of results)assert.deepEqual(verifyHostedDatasetResponse({...options,request:initial,response}),
    {outcome:'reconcile_required',observation:'not_found'});
  assert.equal((await handler(initial)).mac.length,43);
});
