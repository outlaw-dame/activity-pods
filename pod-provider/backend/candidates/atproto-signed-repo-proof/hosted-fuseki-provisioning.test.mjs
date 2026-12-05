import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { makeHostedDatasetProvisioner, isPrivateFusekiAddress } from './hosted-fuseki-provisioning.mjs';
import { signScopedDatasetClaim } from './dataset-claim-codec.mjs';

const origin='https://provider.up.railway.app';
const keys=crypto.generateKeyPairSync('ed25519');
const dataset='claimtest-abcdefgh';
function ticket() {
  const now=Date.now(), id=crypto.randomUUID();
  return signScopedDatasetClaim({version:1,issuer:origin+'/provider',
    audience:'urn:activitypods:dataset-admin:v1',dataset,ownerWebid:origin+'/'+dataset,
    reservationId:id,nonce:id,issuedAtMs:now,expiresAtMs:now+60000},keys.privateKey,origin);
}
function setup({initial='not_found',loseAck=false}={}) {
  let present=initial, admitted=false, revoked=false, posts=0, reads=0;
  const config={credentials:{claimIssuerPublicKey:keys.publicKey},
    authorization:{origins:{provider:origin},expiresAt:Math.floor(Date.now()/1000)+300},
    assertCurrent(){if(revoked)throw Error('withdrawn');}};
  const authority={async consume(){if(admitted)return 'reconcile_required';admitted=true;return 'admitted';},
    async assertClaimCurrent(){return admitted&&!revoked;}};
  const request=async ({dataset:name,assembler,assertClaimCurrent})=>{
    assert.equal(name,dataset);
    await assertClaimCurrent();
    if(assembler===undefined){reads++;return present;}
    posts++; assert.equal(assembler,'secure '+dataset);
    present='present_active';
    if(loseAck)throw Error('lost ACK');
    return 'acknowledged';
  };
  const open=()=>makeHostedDatasetProvisioner({config,authority,request,template:'secure {dataset}',closeAuthority:async()=>{}});
  return {open,counts:()=>({posts,reads}),revoke:()=>{revoked=true;}};
}
test('only first durable admission can dispatch, replay across process instances only observes',async()=>{
  const s=setup(),t=ticket(),a=s.open(),b=s.open();
  const results=await Promise.all([a.provision(t),b.provision(t)]);
  assert(results.every(x=>x.outcome==='reconcile_required'));
  assert.equal(s.counts().posts,1);
  await a.close();await b.close();
  assert.deepEqual(await s.open().provision(t),{outcome:'reconcile_required',observation:'present_active'});
  assert.equal(s.counts().posts,1);
});
test('lost create acknowledgment cannot be retried or converted to account success',async()=>{
  const s=setup({loseAck:true}),t=ticket();
  await assert.rejects(s.open().provision(t),{code:'HOSTED_DATASET_RECONCILIATION_REQUIRED'});
  assert.deepEqual(await s.open().provision(t),{outcome:'reconcile_required',observation:'present_active'});
  assert.equal(s.counts().posts,1);
});
test('preexisting active or inactive datasets never adopted, forged and withdrawn claims never dispatch',async()=>{
  for(const initial of ['present_active','present_inactive']){
    const s=setup({initial}),t=ticket();
    assert.deepEqual(await s.open().provision(t),{outcome:'reconcile_required',observation:initial});
    await assert.rejects(s.open().provision({...t,signature:'A'.repeat(86)}));
    s.revoke();
    await assert.rejects(s.open().provision(t));
    assert.equal(s.counts().posts,0);
  }
});
test('private destination address classification denies loopback, mapped, link-local and public addresses',()=>{
  for(const ip of ['10.1.2.3','172.16.0.1','192.168.1.2','fd12::1','fc00::1'])assert.equal(isPrivateFusekiAddress(ip),true);
  for(const ip of ['127.0.0.1','::1','::ffff:10.1.2.3','169.254.169.254','fe80::1','172.32.0.1','8.8.8.8','0.0.0.0','::'])assert.equal(isPrivateFusekiAddress(ip),false);
});
