import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import wire from '../../services/utils/atproto-account-coordinator-client.mts';
import {signScopedDatasetClaim} from './dataset-claim-codec.mjs';
import {createHostedReserveRequest,verifyHostedReserveResponse,createHostedConsumeRequest,
  verifyHostedConsumeResponse,makeHostedCoordinatorProtocol} from './hosted-coordinator-protocol.mjs';
const origin='https://provider.up.railway.app', username='claimtest-abcdefgh', appClientId='https://app.example/client.json';
const secret=crypto.randomBytes(32).toString('base64url'), keys=crypto.generateKeyPairSync('ed25519');
const grant={allowed:true,approvedApp:true,verifiedUser:true,capabilityId:'provider.account.provisioning',
  appClientId,username,idempotencyKey:crypto.randomUUID(),requestFingerprint:'a'.repeat(64),dailyLimit:2};
const options={secret,publicKey:keys.publicKey,providerOrigin:origin};
function setup({withdraw=false,onReserve=()=>{},onConsume=()=>{}}={}){
  let reserved=false,started=false,claimed=false,live=true,issues=0;
  const id=crypto.randomUUID(), fenceToken=crypto.randomUUID();
  const authority={
    async reserve(input){assert.equal(input.appClientId,wire.appScopeForClientId(appClientId));
      if(reserved)return {outcome:'already_reserved',reservationId:id,fenceToken:null};
      reserved=true;onReserve();if(withdraw)live=false;return {outcome:'reserved',reservationId:id,fenceToken};},
    async startSideEffects(f){assert.equal(f.fenceToken,fenceToken);if(started)return false;started=true;return true;},
    async claimSignup(input){assert.equal(input.reservationId,id);if(claimed)return false;claimed=true;onConsume();return true;}
  };
  const api=makeHostedCoordinatorProtocol({...options,authority,admit(){if(!live)throw Error('withdrawn');},
    async issue(f,dataset){issues++;const now=Date.now();return signScopedDatasetClaim({
      version:1,issuer:origin+'/provider',audience:'urn:activitypods:dataset-admin:v1',dataset,
      ownerWebid:origin+'/'+dataset,reservationId:f.reservationId,nonce:f.reservationId,issuedAtMs:now,expiresAtMs:now+60000
    },keys.privateKey,origin);}});
  return {api,counts:()=>({reserved,started,claimed,issues})};
}
const request=()=>createHostedReserveRequest({grant,username,appClientId,secret});
test('hosted reserve and consume bind exact request, ticket and nonce; replay never gets a second fence',async()=>{
  const {api,counts}=setup(),req=request(),response=await api.reserve(req);
  const result=verifyHostedReserveResponse({request:req,response,...options});
  assert.deepEqual(Object.keys(result.admission),['appScope','username','idempotencyKey','requestFingerprint','reservationId']);
  assert.equal(result.admission.fenceToken,undefined);
  assert.throws(()=>verifyHostedReserveResponse({request:request(),response,...options}));
  assert.throws(()=>verifyHostedReserveResponse({request:req,response,...options,publicKey:crypto.generateKeyPairSync('ed25519').publicKey}));
  await assert.rejects(api.reserve(req));await assert.rejects(api.reserve(request()));
  const consume=createHostedConsumeRequest({...result,...options}),ack=await api.consume(consume);
  assert.deepEqual(verifyHostedConsumeResponse({request:consume,response:ack,...options}),{admitted:true});
  await assert.rejects(api.consume(consume));
  assert.throws(()=>verifyHostedConsumeResponse({request:createHostedConsumeRequest({...result,...options}),response:ack,...options}));
  assert.deepEqual(counts(),{reserved:true,started:true,claimed:true,issues:1});
});
test('cross-domain, malformed, stale and unauthorized requests fail before effects',async()=>{
  const {api,counts}=setup(),req=request();
  const bad=JSON.parse(req.raw);bad.username=[username];
  const raw=JSON.stringify(bad);
  for(const item of [{raw,mac:wire.computeMac(secret,'hosted-reserve',raw)},
    {raw:req.raw,mac:wire.computeMac(secret,'client',req.raw)},
    createHostedReserveRequest({grant,username,appClientId,secret,now:Date.now()-31000})])
    await assert.rejects(api.reserve(item));
  assert.throws(()=>createHostedReserveRequest({grant:{...grant,verifiedUser:false},username,appClientId,secret}));
  assert.deepEqual(counts(),{reserved:false,started:false,claimed:false,issues:0});
});
test('withdrawal after durable reserve stops before starting or issuing',async()=>{
  const {api,counts}=setup({withdraw:true});
  await assert.rejects(api.reserve(request()));
  assert.deepEqual(counts(),{reserved:true,started:false,claimed:false,issues:0});
});

test('response digest remains bound to the admitted request across awaited effects',async()=>{
  const original=request(),mutable={...original};
  let consume;
  const {api}=setup({onReserve(){mutable.raw='changed after reserve';},onConsume(){consume.raw='changed after consume';}});
  const response=await api.reserve(mutable);
  const result=verifyHostedReserveResponse({request:original,response,...options});
  const initial=createHostedConsumeRequest({...result,...options});consume={...initial};
  const ack=await api.consume(consume);
  assert.deepEqual(verifyHostedConsumeResponse({request:initial,response:ack,...options}),{admitted:true});
});
