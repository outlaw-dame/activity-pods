/** NONACTIVATED S3 Object Lock consumed-claim adapter.
 * Uses actual S3 command contracts; provider custody/conditional-write must
 * be separately qualified. A lost acknowledgement never grants a write.
 */
import crypto from 'node:crypto';
import {Buffer} from 'node:buffer';
import {createDisposableCheckpointAttemptJournal} from './storage-checkpoint-attempt-journal.mjs';
import {pinCheckpointClaimSubject,pinStorageCheckpointClaim} from '../backend/candidates/atproto-signed-repo-proof/storage-checkpoint-claim-codec.mjs';
import {inspectPortableS3ObjectLock,inspectPortableStorageCheckpointClaim,validatePortableS3Endpoint} from '../backend/candidates/oauth-portable-s3-custody-readonly.mjs';
const fail=()=>{throw Object.assign(Error('Immutable checkpoint claim refused'),{code:'STORAGE_CHECKPOINT_IMMUTABLE_CLAIM_REFUSED'});};
const gate=fixtureOnly=>{if(fixtureOnly!==true||process.env.NODE_ENV!=='test'||process.env.PAPER_HOSTED_RESERVATION_TLS_FIXTURE!=='confirmed')fail();};
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const validVersion=v=>typeof v==='string'&&v!=='null'&&v.length>0&&Buffer.byteLength(v)<=512&&[...v].every(c=>c.codePointAt(0)>32&&c.codePointAt(0)!==127);
function pin(k){
  if(!(k instanceof crypto.KeyObject)||k.type!=='public'||k.asymmetricKeyType!=='ed25519')fail();
  return sha(k.export({type:'spki',format:'der'}));
}
export function storageCheckpointClaimAuthorizationInput({subject,kind,bytes,provider,endpoint,bucket,operatorKeySha256,notBeforeMs,expiresAtMs}){
  const p=pinStorageCheckpointClaim({subject,kind,bytes});
  return Buffer.concat([Buffer.from('paper:storage-checkpoint-claim-archive:v1\0'),
    Buffer.from(JSON.stringify([1,p.key,p.sha256,provider,endpoint,bucket,operatorKeySha256,notBeforeMs,expiresAtMs]))]);
}
// A recovery pin cannot be substituted independently of the original archive authorization.
export function storageCheckpointClaimRecoveryInput({authorizationInput,authorizationSignature,retainedVersionId}){
  if(!Buffer.isBuffer(authorizationInput)||!Buffer.isBuffer(authorizationSignature)||authorizationSignature.length!==64||!validVersion(retainedVersionId))fail();
  return Buffer.concat([Buffer.from('paper:storage-checkpoint-claim-recovery:v1\0'),
    Buffer.from(JSON.stringify([1,sha(Buffer.concat([authorizationInput,authorizationSignature])),retainedVersionId]))]);
}
async function bounded(action,signal,ms){
  const deadline=globalThis.AbortSignal.timeout(ms);
  const combined=signal===undefined?deadline:globalThis.AbortSignal.any([signal,deadline]);
  if(combined.aborted)fail();
  let abort;
  try{
    const result=await Promise.race([Promise.resolve().then(()=>{if(combined.aborted)fail();return action(combined);}),
      new Promise((_,reject)=>{abort=()=>reject(Error('claim deadline'));combined.addEventListener('abort',abort,{once:true});})]);
    if(combined.aborted)fail();
    return result;
  }finally{if(abort)combined.removeEventListener('abort',abort);}
}
export function createDisposableImmutableCheckpointClaim({subject,kind,expectedBytes,operatorPublicKey,operatorKeySha256,
  authorizationSignature,notBeforeMs,expiresAtMs,provider,endpoint,approvedEndpoint=null,bucket,
  reader,writer=null,commands,retainedVersionId=null,recoverySignature=null,attemptJournal=null,fixtureOnly=false}={}){
  gate(fixtureOnly);
  const bytes=Buffer.isBuffer(expectedBytes)?Buffer.from(expectedBytes):null;
  const p=pinStorageCheckpointClaim({subject,kind,bytes});
  validatePortableS3Endpoint(provider,endpoint,approvedEndpoint);
  if(pin(operatorPublicKey)!==operatorKeySha256||!Buffer.isBuffer(authorizationSignature)||authorizationSignature.length!==64||
     !Number.isSafeInteger(notBeforeMs)||!Number.isSafeInteger(expiresAtMs)||notBeforeMs<=0||
     expiresAtMs<=notBeforeMs||expiresAtMs-notBeforeMs>300000||
     typeof bucket!=='string'||!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/u.test(bucket)||
     typeof reader?.send!=='function'||(writer!==null&&(writer===reader||typeof writer.send!=='function'||retainedVersionId!==null))||
     (writer===null?(!validVersion(retainedVersionId)||!Buffer.isBuffer(recoverySignature)||recoverySignature.length!==64||attemptJournal!==null):recoverySignature!==null||!attemptJournal)||
     ['GetBucketVersioningCommand','GetObjectLockConfigurationCommand','ListObjectVersionsCommand','HeadObjectCommand',
       'GetObjectRetentionCommand','GetObjectCommand',...(writer===null?[]:['PutObjectCommand'])].some(n=>typeof commands?.[n]!=='function'))fail();
  const signature=Buffer.from(authorizationSignature);
  const input=storageCheckpointClaimAuthorizationInput({subject:p.subject,kind,bytes,provider,endpoint,bucket,
    operatorKeySha256,notBeforeMs,expiresAtMs});
  if(!crypto.verify(null,input,operatorPublicKey,signature))fail();
  if(writer===null&&!crypto.verify(null,storageCheckpointClaimRecoveryInput({authorizationInput:input,
    authorizationSignature:signature,retainedVersionId}),operatorPublicKey,Buffer.from(recoverySignature)))fail();
  const journal=writer===null?null:createDisposableCheckpointAttemptJournal({key:p.key,
    authorizationSha256:sha(Buffer.concat([input,signature])),operatorPublicKey,
    directory:attemptJournal.directory,device:attemptJournal.device,inode:attemptJournal.inode,signature:attemptJournal.signature});
  const base=Object.freeze({provider,endpoint,approvedEndpoint,bucket,reader,commands});
  let observedVersion=retainedVersionId,attempted=false,writeBlocked=false;
  function admit(s,signal,writing=false){
    gate(fixtureOnly);
    const fixed=pinCheckpointClaimSubject(s),now=Date.now();
    if(fixed.providerOrigin!==p.subject.providerOrigin||fixed.storageServiceId!==p.subject.storageServiceId||
       signal?.aborted||now<notBeforeMs||(writing&&now>=expiresAtMs)||
       !crypto.verify(null,input,operatorPublicKey,signature))fail();
  }
  async function one(client,signal){
    if(typeof client?.config?.maxAttempts!=='function'||await bounded(()=>client.config.maxAttempts(),signal,1000)!==1)fail();
  }
  async function manifest(signal){
    const list=await bounded(s=>reader.send(new commands.ListObjectVersionsCommand({
      Bucket:bucket,Prefix:p.key,MaxKeys:10}),{abortSignal:s}),signal,1200);
    if(list?.IsTruncated!==false||!Array.isArray(list.Versions)||list.Versions.length>1||
       !Array.isArray(list.DeleteMarkers??[])||(list.DeleteMarkers??[]).length!==0||
       !Array.isArray(list.CommonPrefixes??[])||(list.CommonPrefixes??[]).length!==0)fail();
    if(list.Versions.length===0)return null;
    const v=list.Versions[0];
    if(v?.Key!==p.key||v.IsLatest!==true||!validVersion(v.VersionId)||v.Size!==bytes.length)fail();
    return v.VersionId;
  }
  async function inspect(s,signal){
    admit(s,signal);await one(reader,signal);
    const version=await manifest(signal);
    if(version===null){
      if(observedVersion!==null)fail();
      const policy=await inspectPortableS3ObjectLock({...base,abortSignal:signal});
      if(policy.configurationObserved!==true||policy.releaseAccepted!==false||await manifest(signal)!==null)fail();
      admit(s,signal);
      if(observedVersion!==null)fail();
      return null;
    }
    if(observedVersion!==null&&observedVersion!==version)fail();
    const proof=await inspectPortableStorageCheckpointClaim({...base,subject:p.subject,kind,bytes,
      versionId:version,abortSignal:signal});
    if(proof.receiptVerified!==true||proof.versionId!==version||proof.payloadSha256!==p.sha256||
       proof.evidence?.key!==p.key||proof.releaseAccepted!==false||await manifest(signal)!==version)fail();
    admit(s,signal);
    if(observedVersion!==null&&observedVersion!==version)fail();
    observedVersion=version;
    return version;
  }
  async function read(s,signal){
    // Reject foreign subjects before changing local state. A failure of a
    // validly scoped remote read is ambiguous; never turn it into a later
    // write opportunity on this instance. Historical reads may still recover.
    try{admit(s,signal);}catch{fail();}
    try{return await inspect(s,signal)===null?null:Buffer.from(bytes);}
    catch{writeBlocked=true;fail();}
  }
  async function consumeIfAbsent(s,value,signal){
    try{
      admit(s,signal,true);
      if(writer===null||attempted||writeBlocked||observedVersion!==null||!Buffer.isBuffer(value)||!bytes.equals(value))fail();
      // Reserve the attempt before asynchronous work; never reset it.
      attempted=true;
      if(await inspect(s,signal)!==null)return Object.freeze({created:false});
      await one(writer,signal);admit(s,signal,true);
      if(writeBlocked||observedVersion!==null)fail();
      // Durable one-shot admission happens before the S3 transport. Any
      // failure or ambiguous fsync leaves the slot unusable, never reset.
      if(journal.consume()!==true)fail();
      admit(s,signal,true);
      const ack=await bounded(abortSignal=>{
        admit(s,abortSignal,true);
        if(writeBlocked||observedVersion!==null)fail();
        return writer.send(new commands.PutObjectCommand({Bucket:bucket,Key:p.key,Body:Buffer.from(bytes),
          IfNoneMatch:'*',ContentType:'application/octet-stream',ContentMD5:crypto.createHash('md5').update(bytes).digest('base64')}),
          {abortSignal});
      },signal,1200);
      // A 409/412, timeout, missing ACK or malformed success is NOT a win.
      if(![200,201].includes(ack?.$metadata?.httpStatusCode)||!validVersion(ack.VersionId))fail();
      if(await inspect(s,signal)!==ack.VersionId)fail();
      admit(s,signal,true);
      return Object.freeze({created:true,versionId:ack.VersionId});
    }catch{fail();}
  }
  // Read-only pinned recovery has no mutation method, including after expiry.
  return Object.freeze(writer===null?{read}:{read,consumeIfAbsent});
}
