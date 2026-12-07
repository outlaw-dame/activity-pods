/** NONACTIVATED one-shot commitment publisher. Separate operator approval,
 * fourth-key signed exact bytes, independently consumed publication claim.
 * No signer, credential acquisition or production authority in this module.
 */
import crypto from 'node:crypto';
import {Buffer} from 'node:buffer';
import {setTimeout,clearTimeout} from 'node:timers';
import {storageCheckpointClaimBytes} from '../backend/candidates/atproto-signed-repo-proof/storage-checkpoint-claim-codec.mjs';
import {pinStorageTransition} from '../backend/candidates/atproto-signed-repo-proof/storage-transition-receipt.mjs';
import {pinStorageCheckpointCommitment,verifyStorageCheckpointCommitment} from '../backend/candidates/atproto-signed-repo-proof/storage-checkpoint-commitment.mjs';
import {inspectPortableS3ObjectLock,inspectPortableStorageTransitionReceipt,inspectPortableStorageCheckpointCommitment} from '../backend/candidates/oauth-portable-s3-custody-readonly.mjs';
import {storageCheckpointProvisionInput,storageCheckpointInitializationClaimBytes} from './storage-transition-checkpoint-provisioning.mjs';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const fail=()=>{throw Object.assign(Error('Storage checkpoint publication refused'),{code:'STORAGE_CHECKPOINT_PUBLICATION_REFUSED'});};
const gate=fixtureOnly=>{if(fixtureOnly!==true||process.env.NODE_ENV!=='test'||process.env.PAPER_HOSTED_RESERVATION_TLS_FIXTURE!=='confirmed')fail();};
function pin(k){
  if(!(k instanceof crypto.KeyObject)||k.type!=='public'||k.asymmetricKeyType!=='ed25519')fail();
  return sha(k.export({type:'spki',format:'der'}));
}
async function limited(action,ms){
  const controller=new globalThis.AbortController();let timer;
  try{return await Promise.race([Promise.resolve().then(()=>action(controller.signal)),
    new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('publication deadline')),ms);})]);}
  finally{clearTimeout(timer);controller.abort();}
}
export function storageCheckpointPublicationInput({key,commitmentSha256,provider,endpoint,bucket,
  notBeforeMs,expiresAtMs}){
  return Buffer.concat([Buffer.from('paper:storage-checkpoint-publication:v1\0'),
    Buffer.from(JSON.stringify([1,key,commitmentSha256,provider,endpoint,bucket,notBeforeMs,expiresAtMs]))]);
}
export async function publishDisposableStorageCheckpointCommitment({expected,witnessPublicKey,operatorPublicKey,
  authorityPublicKey,authorityKeySha256,grantSignature,notBeforeMs,expiresAtMs,versionId,provider,endpoint,bucket,
  approvedEndpoint=null,reader,commands,readCheckpoint,initializationClaim,publicationClaim,
  commitmentPublicKey,commitmentKeySha256,commitmentBytes,publicationSignature,publicationArchive,fixtureOnly=false}={}){
  try{
    gate(fixtureOnly);
    const p=pinStorageTransition(expected,witnessPublicKey).expected;
    if(pin(operatorPublicKey)!==p.operatorKeySha256||pin(authorityPublicKey)!==authorityKeySha256||
       pin(commitmentPublicKey)!==commitmentKeySha256||
       new Set([p.operatorKeySha256,p.witnessKeySha256,authorityKeySha256,commitmentKeySha256]).size!==4||
       ![versionId,provider,endpoint,bucket].every(v=>typeof v==='string'&&v.length>0&&Buffer.byteLength(v)<=512)||
       versionId==='null'||!Buffer.isBuffer(grantSignature)||grantSignature.length!==64||
       !Buffer.isBuffer(publicationSignature)||publicationSignature.length!==64||
       !Buffer.isBuffer(commitmentBytes)||commitmentBytes.length<32||commitmentBytes.length>4096||
       !Number.isSafeInteger(notBeforeMs)||!Number.isSafeInteger(expiresAtMs)||
       notBeforeMs<=0||expiresAtMs<=notBeforeMs||expiresAtMs-notBeforeMs>300000||
       typeof readCheckpoint!=='function'||typeof initializationClaim?.read!=='function'||
       typeof publicationClaim?.read!=='function'||typeof publicationClaim?.consumeIfAbsent!=='function'||
       initializationClaim===publicationClaim||initializationClaim.read===publicationClaim.read||
       !publicationArchive||publicationArchive.reader===reader||publicationArchive.writer===reader||
       publicationArchive.reader===publicationArchive.writer||
       typeof publicationArchive.reader?.send!=='function'||typeof publicationArchive.writer?.send!=='function')fail();
    const a=Object.freeze({provider:publicationArchive.provider,endpoint:publicationArchive.endpoint,
      approvedEndpoint:publicationArchive.approvedEndpoint??null,bucket:publicationArchive.bucket,
      reader:publicationArchive.reader,commands:publicationArchive.commands});
    const writer=publicationArchive.writer;
    if(typeof a.commands?.PutObjectCommand!=='function')fail();
    const bytes=Buffer.from(JSON.stringify({expected:p,versionId,provider,endpoint,bucket,authorityKeySha256}));
    const raw=Buffer.from(commitmentBytes),approval=Buffer.from(grantSignature),publishSig=Buffer.from(publicationSignature);
    const grantInput=storageCheckpointProvisionInput({checkpointBytes:bytes,authorityKeySha256,notBeforeMs,expiresAtMs});
    const subject=Object.freeze({providerOrigin:p.providerOrigin,storageServiceId:p.storageServiceId});
    const approvalSha256=sha(Buffer.concat([grantInput,approval]));
    const initBytes=storageCheckpointInitializationClaimBytes({subject,checkpointBytes:bytes,grantInput,grantSignature:approval});
    const pins=Object.freeze({...subject,checkpointSha256:sha(bytes),approvalSha256,
      operatorKeySha256:p.operatorKeySha256,witnessKeySha256:p.witnessKeySha256,
      authorityKeySha256,commitmentKeySha256,notBeforeMs,expiresAtMs});
    const {key}=pinStorageCheckpointCommitment(pins,commitmentPublicKey);
    const commitmentSha256=sha(raw);
    const publicationInput=storageCheckpointPublicationInput({key,commitmentSha256,provider:a.provider,
      endpoint:a.endpoint,bucket:a.bucket,notBeforeMs,expiresAtMs});
    const claimBytes=storageCheckpointClaimBytes({subject,kind:'publication',payloadSha256:commitmentSha256,
      approvalSha256:sha(Buffer.concat([publicationInput,publishSig]))});
    const started=Date.now(),elapsed=process.hrtime.bigint();
    const admit=()=>{
      gate(fixtureOnly);
      const now=Date.now();
      if(now<started||now<notBeforeMs||now>=expiresAtMs||
         now-started>=24000||process.hrtime.bigint()-elapsed>=24000000000n||
         !crypto.verify(null,grantInput,operatorPublicKey,approval)||
         !crypto.verify(null,publicationInput,operatorPublicKey,publishSig))fail();
    };
    const verify=()=>verifyStorageCheckpointCommitment({raw,expected:pins,commitmentPublicKey});
    const read=async()=>{
      const [row,init]=await Promise.all([limited(signal=>readCheckpoint(subject,signal),1500),
        limited(signal=>initializationClaim.read(subject,signal),1500)]);
      admit();
      if(!Buffer.isBuffer(row)||!bytes.equals(row)||!Buffer.isBuffer(init)||!initBytes.equals(init))fail();
    };
    const readClaim=async()=>{
      const value=await limited(signal=>publicationClaim.read(subject,signal),1500);
      admit();
      if(value===null)return null;
      if(!Buffer.isBuffer(value)||!claimBytes.equals(value))fail();
      return true;
    };
    const inspectReceipt=async()=>{
      const result=await limited(()=>inspectPortableStorageTransitionReceipt({expected:p,witnessPublicKey,
        versionId,provider,endpoint,bucket,approvedEndpoint,reader,commands}),5000);
      admit();
      if(result.receiptVerified!==true||result.versionId!==versionId||result.payloadSha256!==p.receiptSha256||
         result.evidence.operationId!==p.operationId||result.evidence.observedAtMs>verify().observedAtMs)fail();
    };
    const manifest=async()=>{
      const list=await limited(signal=>a.reader.send(new a.commands.ListObjectVersionsCommand({
        Bucket:a.bucket,Prefix:key,MaxKeys:10}),{abortSignal:signal}),2000);
      admit();
      if(list?.IsTruncated!==false||!Array.isArray(list.Versions)||list.Versions.length>1||
         !Array.isArray(list.DeleteMarkers??[])||(list.DeleteMarkers??[]).length||
         !Array.isArray(list.CommonPrefixes??[])||(list.CommonPrefixes??[]).length)fail();
      if(list.Versions.length===0)return null;
      const v=list.Versions[0];
      if(v.Key!==key||v.IsLatest!==true||typeof v.VersionId!=='string'||!v.VersionId||
         v.VersionId==='null'||Buffer.byteLength(v.VersionId)>512||v.Size!==raw.length)fail();
      return v.VersionId;
    };
    const inspect=async(version)=>{
      const result=await limited(()=>inspectPortableStorageCheckpointCommitment({...a,expected:pins,
        commitmentPublicKey,commitmentSha256,versionId:version}),5000);
      admit();
      if(result.receiptVerified!==true||result.versionId!==version||result.payloadSha256!==commitmentSha256||
         result.evidence.commitmentSignatureVerified!==true)fail();
    };
    admit();verify();
    for(const client of [a.reader,writer]){
      if(typeof client.config?.maxAttempts!=='function'||await limited(()=>client.config.maxAttempts(),1000)!==1)fail();
    }
    admit();
    const policy=await limited(()=>inspectPortableS3ObjectLock(a),5000);
    admit();
    if(policy.configurationObserved!==true||policy.releaseAccepted!==false)fail();
    await read();await inspectReceipt();
    let version=await manifest();const consumed=await readClaim();let attemptedPut=false,ack;
    if(version===null){
      if(consumed!==null)fail();
      const claim=await limited(signal=>publicationClaim.consumeIfAbsent(subject,Buffer.from(claimBytes),signal),1500);
      admit();
      if(claim?.created!==true||await readClaim()!==true||await manifest()!==null)fail();
      await read();
      if(await readClaim()!==true)fail();
      if(await limited(()=>writer.config.maxAttempts(),1000)!==1)fail();
      admit();
      attemptedPut=true;
      try{
        ack=await limited(signal=>writer.send(new a.commands.PutObjectCommand({Bucket:a.bucket,Key:key,
          Body:Buffer.from(raw),IfNoneMatch:'*',ContentType:'application/octet-stream'}),{abortSignal:signal}),3000);
      }catch{/* ambiguous write, no retry; exact version readback only */}
      admit();
      version=await manifest();
      if(version===null||(ack?.VersionId!==undefined&&ack.VersionId!==version))fail();
    }else if(consumed!==true)fail();
    await inspect(version);
    await read();await inspectReceipt();
    if(await readClaim()!==true||await manifest()!==version)fail();
    await read();admit();
    return Object.freeze({attemptedPut,commitmentSha256,versionId:version,commitmentMatched:true,
      independentCustodyVerified:false,conditionalCreateOnlyVerified:false,independentHighWaterVerified:false,
      generationActivated:false,releaseAccepted:false});
  }catch{fail();}
}
