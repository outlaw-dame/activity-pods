import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {signScopedDatasetClaim,verifyScopedDatasetClaim} from './dataset-claim-codec.mjs';
import {verifyDatasetCreationReceipt} from './dataset-creation-evidence.mjs';
const origin='https://paper-provider.up.railway.app',now=Date.now(),issued=now-600000,committed=issued+1000;
const issuer=crypto.generateKeyPairSync('ed25519'),witness=crypto.generateKeyPairSync('ed25519');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const id=crypto.randomUUID(),dataset='claimtest-abcdefgh';
const ticket=signScopedDatasetClaim({version:1,issuer:origin+'/provider',audience:'urn:activitypods:dataset-admin:v1',
  dataset,ownerWebid:origin+'/'+dataset,reservationId:id,nonce:id,issuedAtMs:issued,expiresAtMs:issued+60000},issuer.privateKey,origin,issued);
const receipt={v:1,kind:'paper.dataset.creation.v1',providerOrigin:origin,dataset,ownerWebid:origin+'/'+dataset,reservationId:id,
  ticketSha256:verifyScopedDatasetClaim(ticket,issuer.publicKey,origin,issued).sha256.toString('hex'),assemblerSha256:'a'.repeat(64),
  storageServiceId:crypto.randomUUID(),storageGenerationId:crypto.randomUUID(),storageEventId:crypto.randomUUID(),
  storageEventSha256:'b'.repeat(64),committedAtMs:committed};
const expected={providerOrigin:origin,assemblerSha256:receipt.assemblerSha256,storageServiceId:receipt.storageServiceId,
  storageGenerationId:receipt.storageGenerationId,witnessKeySha256:sha(witness.publicKey.export({type:'spki',format:'der'}))};
function signed(value,key=witness.privateKey){
  const bytes=Buffer.concat([Buffer.from('paper:dataset-creation-evidence:v1\0'),Buffer.from(JSON.stringify(Object.keys(receipt).map(k=>value[k])))]);
  return JSON.stringify({receipt:value,signature:crypto.sign(null,bytes,key).toString('base64url')});
}
function verify(raw,changes={}){
  return verifyDatasetCreationReceipt({raw,ticket,issuerPublicKey:issuer.publicKey,witnessPublicKey:witness.publicKey,
    now,expected:{...expected,receiptSha256:sha(raw)},...changes});
}
const denied={code:'DATASET_CREATION_EVIDENCE_REFUSED'};
test('historical receipt matches exact claim, independent key and storage generation without renewing provisioning authority',()=>{
  assert.throws(()=>verifyScopedDatasetClaim(ticket,issuer.publicKey,origin,now));
  const raw=signed(receipt),result=verify(raw);
  assert.deepEqual(result,{outcome:'historical_receipt_verified',receiptSha256:sha(raw),reservationId:id,
    storageGenerationId:receipt.storageGenerationId,storageEventSha256:receipt.storageEventSha256});
  assert(Object.isFrozen(result));
  assert.equal(result.created,undefined);assert.equal(result.completed,undefined);
});
test('receipt signed by wrong or same issuer, unqualified digest, wrong dataset or storage generation refuses',()=>{
  const raw=signed(receipt);
  assert.throws(()=>verify(signed(receipt,issuer.privateKey)),denied);
  const same=signed(receipt,issuer.privateKey);
  assert.throws(()=>verify(same,{witnessPublicKey:issuer.publicKey,expected:{...expected,
    receiptSha256:sha(same),witnessKeySha256:sha(issuer.publicKey.export({type:'spki',format:'der'}))}}),denied);
  assert.throws(()=>verify(raw,{expected:{...expected,receiptSha256:'0'.repeat(64)}}),denied);
  for(const update of [{dataset:'claimtest-otherdata'},{ownerWebid:origin+'/other'},
    {reservationId:crypto.randomUUID()},{ticketSha256:'0'.repeat(64)},{assemblerSha256:'0'.repeat(64)},
    {storageGenerationId:crypto.randomUUID()},{storageServiceId:crypto.randomUUID()},
    {providerOrigin:'https://other.up.railway.app'},{committedAtMs:issued-1},{committedAtMs:issued+60000},
    {committedAtMs:now+1},{kind:'created'},{extra:true}])assert.throws(()=>verify(signed({...receipt,...update})),denied);
});
test('malformed, duplicate/alternate JSON, overlarge input and a different signed claim cannot be adopted',()=>{
  const raw=signed(receipt);
  for(const invalid of [raw+'\n',raw.replace('"v":1','"v":1,"v":1'),raw+' '.repeat(5000),
    JSON.stringify({receipt,signature:'A'.repeat(86)}),JSON.stringify({receipt,signature:null})])
    assert.throws(()=>verify(invalid),denied);
  const another=crypto.randomUUID();
  const other=signScopedDatasetClaim({...ticket.claim,reservationId:another,nonce:another},issuer.privateKey,origin,issued);
  assert.throws(()=>verify(raw,{ticket:other}),denied);
});
