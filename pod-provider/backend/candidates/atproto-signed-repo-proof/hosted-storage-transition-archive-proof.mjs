/** Disposable transport fixture. Cryptography and SQL row are real;
 * S3 responses and independent operator roles are simulated. */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {pinStorageTransition,verifyStorageTransitionReceipt} from './storage-transition-receipt.mjs';
import {inspectPortableStorageTransitionReceipt,inspectPortableS3ObjectLock} from '../oauth-portable-s3-custody-readonly.mjs';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const keyPin=k=>sha(k.export({type:'spki',format:'der'}));
export async function proveStorageTransitionArchive(winner){
  const [providerOrigin,storageServiceId,previousGenerationId,checkpoint,candidateGenerationId,operationId,proposal]=winner;
  const witness=crypto.generateKeyPairSync('ed25519'),operator=crypto.generateKeyPairSync('ed25519');
  const now=Date.now();
  const base={providerOrigin,storageServiceId,previousGenerationId,previousCheckpointSha256:checkpoint.toString('hex'),
    candidateGenerationId,operationId,proposalSha256:proposal.toString('hex'),
    operatorKeySha256:keyPin(operator.publicKey),witnessKeySha256:keyPin(witness.publicKey)};
  const record=[1,'paper.storage.transition-reserved.v1',...Object.values(base),now];
  const encode=(r,key=witness.privateKey)=>Buffer.from(JSON.stringify({receipt:r,
    signature:crypto.sign(null,Buffer.concat([Buffer.from('paper:storage-transition-reservation:v1\0'),Buffer.from(JSON.stringify(r))]),key).toString('base64url')}));
  const raw=encode(record),expected={...base,receiptSha256:sha(raw)};
  const {key}=pinStorageTransition(expected,witness.publicKey);
  const verify=(bytes=raw,pins=expected)=>verifyStorageTransitionReceipt({raw:bytes,expected:pins,witnessPublicKey:witness.publicKey,now});
  assert.equal(verify().generationActivated,false);
  // Valid signatures cannot substitute any independently pinned field.
  for(let i=2;i<=10;i++){
    const altered=[...record];altered[i]='substituted';
    const signed=encode(altered);
    assert.throws(()=>verify(signed,{...expected,receiptSha256:sha(signed)}));
  }
  const future=encode([...record.slice(0,11),now+1]);
  assert.throws(()=>verify(future,{...expected,receiptSha256:sha(future)}));
  const wrong=encode(record,operator.privateKey);
  assert.throws(()=>verify(wrong,{...expected,receiptSha256:sha(wrong)}));
  assert.throws(()=>verify(raw,{...expected,operatorKeySha256:expected.witnessKeySha256}));
  assert.throws(()=>verify(Buffer.concat([raw,Buffer.from('\n')])));
  assert.equal(pinStorageTransition({...expected,operationId:crypto.randomUUID()},witness.publicKey).key,key);
  const names=['GetBucketVersioningCommand','GetObjectLockConfigurationCommand','ListObjectVersionsCommand','HeadObjectCommand','GetObjectRetentionCommand','GetObjectCommand'];
  const commands=Object.fromEntries(names.map(name=>[name,class{constructor(input){this.input=input;this.name=name;}}]));
  const versionId='disposable-version-1',until=new Date(now+450*86400000);
  let fault='',headCalls=0;
  const reader={async send(c,{abortSignal}){
    assert.equal(abortSignal.aborted,false);
    assert.equal(c.input.Bucket,'paper-worm-disposable');
    if(c.name==='GetBucketVersioningCommand')return {Status:'Enabled'};
    if(c.name==='GetObjectLockConfigurationCommand')return {ObjectLockConfiguration:{ObjectLockEnabled:'Enabled',Rule:{DefaultRetention:{Mode:'COMPLIANCE',Days:450}}}};
    if(c.name==='ListObjectVersionsCommand'){
      assert.equal(c.input.Prefix,key);
      const v={Key:key,VersionId:versionId,IsLatest:true,Size:raw.length};
      return {IsTruncated:false,Versions:fault==='fork'?[v,{...v,VersionId:'other',IsLatest:false}]:[v],
        DeleteMarkers:fault==='deleted'?[{Key:key,VersionId:'delete'}]:[]};
    }
    assert.equal(c.input.Key,key);
    if(c.name==='HeadObjectCommand'){
      headCalls++;
      return {VersionId:fault==='changed'&&headCalls===2?'other':versionId,ContentLength:raw.length};
    }
    assert.equal(c.input.VersionId,versionId);
    if(c.name==='GetObjectRetentionCommand')return {Retention:{Mode:fault==='governance'?'GOVERNANCE':'COMPLIANCE',RetainUntilDate:until}};
    if(c.name==='GetObjectCommand')return {VersionId:versionId,ContentLength:raw.length,
      Body:fault==='tamper'?Buffer.alloc(raw.length,1):Buffer.from(raw)};
    throw Error('Unexpected archive command');
  }};
  const options={expected,witnessPublicKey:witness.publicKey,versionId,provider:'storj',endpoint:'https://gateway.storjshare.io/',
    reader,commands,bucket:'paper-worm-disposable',clock:()=>now};
  const bound=await inspectPortableStorageTransitionReceipt(options);
  assert.equal(bound.receiptVerified,true);
  assert.equal(bound.evidence.operationId,operationId);
  assert.equal(bound.evidence.previousCheckpointSha256,checkpoint.toString('hex'));
  assert.equal(bound.latestHeadVerified,false);
  assert.equal(bound.evidence.independentHighWaterVerified,false);
  for(const f of ['fork','deleted','changed','governance','tamper']){
    fault=f;headCalls=0;await assert.rejects(inspectPortableStorageTransitionReceipt(options));
  }
  // Existing OAuth path may never interpret this namespace.
  await assert.rejects(inspectPortableS3ObjectLock({...options,sample:{key,versionId,sha256:sha(raw)}}));
  console.log('STORAGE_TRANSITION_ARCHIVE realSqlReservation=true actualEd25519=true exactVersion=true alternateProposalRefused=true forkRefused=true deleteMarkerRefused=true changedVersionRefused=true governanceRefused=true tamperRefused=true syntheticS3=true independentHighWater=false generationActivated=false');
}
