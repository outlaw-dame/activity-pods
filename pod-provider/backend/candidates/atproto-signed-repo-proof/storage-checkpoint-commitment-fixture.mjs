/** Test-only simulated independent retention, with real fourth-key Ed25519.
 * The caller supplies actual readback; no claim of live WORM or independence.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {Buffer} from 'node:buffer';
import {storageCheckpointProvisionInput} from '../../../independent-authority/storage-transition-checkpoint-provisioning.mjs';
import {pinStorageCheckpointCommitment,storageCheckpointCommitmentBody,STORAGE_CHECKPOINT_COMMITMENT_DOMAIN} from './storage-checkpoint-commitment.mjs';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
export async function makeDisposableCheckpointCommitment({readCheckpoint,checkpointBytes,subject,options,observationTime=null,unpublished=false}){
  assert.equal(process.env.NODE_ENV,'test');
  assert.equal(process.env.PAPER_HOSTED_RESERVATION_TLS_FIXTURE,'confirmed');
  const retained=await readCheckpoint(subject);assert.deepEqual(retained,checkpointBytes);
  const signer=crypto.generateKeyPairSync('ed25519'),commitmentPublicKey=signer.publicKey;
  const commitmentKeySha256=sha(commitmentPublicKey.export({type:'spki',format:'der'}));
  const {authorityKeySha256,notBeforeMs,expiresAtMs,grantSignature,expected}=options;
  const input=storageCheckpointProvisionInput({checkpointBytes:retained,authorityKeySha256,notBeforeMs,expiresAtMs});
  assert.equal(crypto.verify(null,input,options.operatorPublicKey,grantSignature),true);
  const pins={...subject,checkpointSha256:sha(retained),approvalSha256:sha(Buffer.concat([input,grantSignature])),
    operatorKeySha256:expected.operatorKeySha256,witnessKeySha256:expected.witnessKeySha256,
    authorityKeySha256,commitmentKeySha256,notBeforeMs,expiresAtMs};
  const {key}=pinStorageCheckpointCommitment(pins,commitmentPublicKey);
  const observedAtMs=observationTime??Date.now();
  const body=storageCheckpointCommitmentBody({expected:pins,commitmentPublicKey,observedAtMs});
  const raw=Buffer.from(JSON.stringify({commitment:JSON.parse(body.toString('utf8')),
    signature:crypto.sign(null,Buffer.concat([Buffer.from(STORAGE_CHECKPOINT_COMMITMENT_DOMAIN),body]),signer.privateKey).toString('base64url')}));
  const commitmentSha256=sha(raw),versionId='independent-commitment-version',bucket='paper-checkpoint-commitment-fixture';
  let fault='',calls=0,puts=0,putFault='',published=!unpublished;
  const names=['GetBucketVersioningCommand','GetObjectLockConfigurationCommand','ListObjectVersionsCommand','HeadObjectCommand','GetObjectRetentionCommand','GetObjectCommand','PutObjectCommand'];
  const commands=Object.fromEntries(names.map(name=>[name,class{constructor(input){this.input=input;this.name=name;}}]));
  const reader={config:{maxAttempts:async()=>1},async send(c,{abortSignal}){
    calls++;assert.equal(abortSignal.aborted,false);assert.equal(c.input.Bucket,bucket);
    if(c.name==='GetBucketVersioningCommand')return {Status:'Enabled'};
    if(c.name==='GetObjectLockConfigurationCommand')return {ObjectLockConfiguration:{ObjectLockEnabled:'Enabled',Rule:{DefaultRetention:{Mode:'COMPLIANCE',Days:450}}}};
    if(c.name==='ListObjectVersionsCommand'){
      assert.equal(c.input.Prefix,key);const v={Key:key,VersionId:versionId,IsLatest:true,Size:raw.length};
      return {IsTruncated:false,Versions:!published||fault==='missing'?[]:fault==='fork'?[v,{...v,VersionId:'other',IsLatest:false}]:[v],
        DeleteMarkers:fault==='deleted'?[{Key:key,VersionId:'delete'}]:[]};
    }
    assert.equal(c.input.Key,key);
    if(c.name==='HeadObjectCommand')return {VersionId:fault==='rewound'?'old':versionId,ContentLength:raw.length};
    assert.equal(c.input.VersionId,versionId);
    if(c.name==='GetObjectRetentionCommand')return {Retention:{Mode:fault==='governance'?'GOVERNANCE':'COMPLIANCE',RetainUntilDate:new Date(observedAtMs+450*86400000)}};
    if(c.name==='GetObjectCommand')return {VersionId:versionId,ContentLength:raw.length,Body:fault==='tampered'?Buffer.alloc(raw.length,1):Buffer.from(raw)};
    throw Error('Unexpected commitment command');
  }};
  const writer={config:{maxAttempts:async()=>1},async send(c,{abortSignal}){
    assert.equal(abortSignal.aborted,false);assert.equal(c.name,'PutObjectCommand');
    assert.equal(c.input.Bucket,bucket);assert.equal(c.input.Key,key);assert.equal(c.input.IfNoneMatch,'*');
    assert.deepEqual(c.input.Body,raw);puts++;
    if(published)throw Error('fixture conditional conflict');
    if(putFault==='missing')throw Error('fixture lost before put');
    published=true;
    if(putFault==='lost-ack')throw Error('fixture lost after put');
    return {VersionId:versionId};
  }};
  const config=Object.freeze({commitmentPublicKey,commitmentKeySha256,commitmentSha256,
    commitmentArchive:Object.freeze({provider:'storj',endpoint:'https://gateway.storjshare.io/',bucket,versionId,reader,commands})});
  return Object.freeze({config,key,raw:Buffer.from(raw),writer,setPutFault(v){putFault=v;},getPuts(){return puts;},setFault(v){fault=v;},getCalls(){return calls;}});
}
