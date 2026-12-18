import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {signScopedDatasetClaim,verifyScopedDatasetClaim} from './dataset-claim-codec.mjs';
import {verifyDatasetNativeRecordBinding} from './dataset-native-record-binding.mjs';

const sha=value=>crypto.createHash('sha256').update(value).digest('hex');
const now=1_800_000_000_000,issued=now-120000,committed=issued+1000;
const origin='https://paper-provider.up.railway.app',dataset='claimtest-abcdefgh';
const issuer=crypto.generateKeyPairSync('ed25519'),witness=crypto.generateKeyPairSync('ed25519');
const reservationId=crypto.randomUUID();
const ticket=signScopedDatasetClaim({version:1,issuer:origin+'/provider',
  audience:'urn:activitypods:dataset-admin:v1',dataset,ownerWebid:origin+'/'+dataset,
  reservationId,nonce:reservationId,issuedAtMs:issued,expiresAtMs:issued+60000},
issuer.privateKey,origin,issued);
const fields={v:1,kind:'paper.dataset.creation.v1',providerOrigin:origin,dataset,
  ownerWebid:origin+'/'+dataset,reservationId,
  ticketSha256:verifyScopedDatasetClaim(ticket,issuer.publicKey,origin,issued).sha256.toString('hex'),
  assemblerSha256:'a'.repeat(64),storageServiceId:crypto.randomUUID(),
  storageGenerationId:crypto.randomUUID(),storageEventId:crypto.randomUUID(),
  storageEventSha256:'b'.repeat(64),committedAtMs:committed};
const nativeFields=[1,'paper.dataset.native-creation.v1',origin,dataset,fields.ownerWebid,
  reservationId,fields.ticketSha256,fields.assemblerSha256,fields.storageServiceId,
  fields.storageGenerationId,fields.storageEventId,committed];
function fixture(record=Buffer.from(JSON.stringify(nativeFields)),changes={}){
  const receipt={...fields,storageEventSha256:sha(record),...changes};
  const material=Buffer.concat([Buffer.from('paper:dataset-creation-evidence:v1\0'),
    Buffer.from(JSON.stringify(Object.keys(fields).map(k=>receipt[k])))]);
  const rawReceipt=JSON.stringify({receipt,
    signature:crypto.sign(null,material,witness.privateKey).toString('base64url')});
  return {nativeRecord:record,rawReceipt,ticket,issuerPublicKey:issuer.publicKey,
    witnessPublicKey:witness.publicKey,now,expectedStorageEventSha256:sha(record),
    expected:{providerOrigin:origin,assemblerSha256:receipt.assemblerSha256,
      storageServiceId:receipt.storageServiceId,storageGenerationId:receipt.storageGenerationId,
      witnessKeySha256:sha(witness.publicKey.export({type:'spki',format:'der'})),
      receiptSha256:sha(rawReceipt)}};
}
const refused={code:'DATASET_NATIVE_RECORD_BINDING_REFUSED'};

test('exact synthetic historical record binds to independent event pin and receipt without authority',()=>{
  const input=fixture(),result=verifyDatasetNativeRecordBinding(input);
  assert.equal(result.outcome,'historical_native_record_binding_verified');
  assert.equal(result.storageEventSha256,input.expectedStorageEventSha256);
  assert.equal(result.reservationId,reservationId);
  assert.equal(result.storageCommitIndependentlyObserved,false);
  assert.equal(result.canonicalCompletionAuthorized,false);
  assert.equal(result.releaseAccepted,false);
  assert(Object.isFrozen(result));
});

test('every native record field must agree even when witness signs the altered bytes digest',()=>{
  for(let i=0;i<nativeFields.length;i++){
    const changed=[...nativeFields];
    changed[i]=typeof changed[i]==='number'?changed[i]+1:changed[i]+'x';
    assert.throws(()=>verifyDatasetNativeRecordBinding(fixture(Buffer.from(JSON.stringify(changed)))),refused);
  }
});

test('noncanonical, oversized, empty and non-buffer native records are refused',()=>{
  for(const record of [Buffer.from(JSON.stringify(nativeFields)+'\n'),
    Buffer.from(JSON.stringify([...nativeFields,'extra'])),Buffer.alloc(4097),Buffer.alloc(0),
    Buffer.concat([Buffer.from(JSON.stringify(nativeFields)),Buffer.from([0xff])])]){
    assert.throws(()=>verifyDatasetNativeRecordBinding(fixture(record)),refused);
  }
  assert.throws(()=>verifyDatasetNativeRecordBinding({...fixture(),nativeRecord:'not bytes'}),refused);
});

test('receipt event pin, independent raw pin, signature, generation and expired ticket are required',()=>{
  const input=fixture();
  for(const change of [{expectedStorageEventSha256:'0'.repeat(64)},
    {expectedStorageEventSha256:undefined},{nativeRecord:Buffer.from('another event')},
    {rawReceipt:input.rawReceipt+' '},{witnessPublicKey:issuer.publicKey},
    {expected:{...input.expected,storageGenerationId:crypto.randomUUID()}},{now:committed}]){
    assert.throws(()=>verifyDatasetNativeRecordBinding({...input,...change}),refused);
  }
  assert.throws(()=>verifyDatasetNativeRecordBinding(fixture(input.nativeRecord,
    {storageEventSha256:'0'.repeat(64)})),refused);
});
