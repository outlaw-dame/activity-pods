/** NONACTIVATED signed, externally pinned first-checkpoint recovery.
 * Only read-only claim adapters and an exact immutable commitment are
 * admitted. No signing, repair, grant issuance or activation API.
 */
import crypto from 'node:crypto';
import {Buffer} from 'node:buffer';
import releaseMode from '../backend/utils/paper-release-mode.mts';
import {pinStorageTransition} from '../backend/candidates/atproto-signed-repo-proof/storage-transition-receipt.mjs';
import {pinCheckpointClaimSubject,pinStorageCheckpointClaim,storageCheckpointClaimBytes} from '../backend/candidates/atproto-signed-repo-proof/storage-checkpoint-claim-codec.mjs';
import {pinStorageCheckpointCommitment} from '../backend/candidates/atproto-signed-repo-proof/storage-checkpoint-commitment.mjs';
import {inspectPortableStorageCheckpointCommitment,validatePortableS3Endpoint} from '../backend/candidates/oauth-portable-s3-custody-readonly.mjs';
import {storageCheckpointProvisionInput,storageCheckpointInitializationClaimBytes} from './storage-transition-checkpoint-provisioning.mjs';
import {storageCheckpointPublicationInput} from './storage-checkpoint-commitment-publication.mjs';
import {createDisposableImmutableCheckpointClaim,storageCheckpointClaimAuthorizationInput} from './storage-checkpoint-immutable-claim.mjs';
export const STORAGE_CHECKPOINT_RECOVERY_MANIFEST_DOMAIN='paper:storage-checkpoint-recovery-manifest:v1\0';
const DOMAIN=Buffer.from(STORAGE_CHECKPOINT_RECOVERY_MANIFEST_DOMAIN);
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const HEX=/^[a-f0-9]{64}$/u;
const validVersion=v=>typeof v==='string'&&v!=='null'&&v.length>0&&Buffer.byteLength(v)<=512&&[...v].every(c=>c.codePointAt(0)>32&&c.codePointAt(0)!==127);
const fail=()=>{throw Object.assign(Error('Storage checkpoint recovery refused'),{code:'STORAGE_CHECKPOINT_RECOVERY_REFUSED'});};
const gate=fixtureOnly=>{if(fixtureOnly!==true||process.env.NODE_ENV!=='test'||process.env.PAPER_HOSTED_RESERVATION_TLS_FIXTURE!=='confirmed')fail();};
function pin(k){
  if(!(k instanceof crypto.KeyObject)||k.type!=='public'||k.asymmetricKeyType!=='ed25519')fail();
  return sha(k.export({type:'spki',format:'der'}));
}
function signature(b){if(!Buffer.isBuffer(b)||b.length!==64)fail();return Buffer.from(b);}
function archive(a){
  if(!a||a.writer!=null||typeof a.reader?.send!=='function'||!validVersion(a.versionId)||
     typeof a.bucket!=='string'||!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/u.test(a.bucket))fail();
  validatePortableS3Endpoint(a.provider,a.endpoint,a.approvedEndpoint??null);
  return Object.freeze({provider:a.provider,endpoint:a.endpoint,approvedEndpoint:a.approvedEndpoint??null,
    bucket:a.bucket,versionId:a.versionId,reader:a.reader,commands:a.commands});
}
function prepare({subject,checkpointBytes,witnessPublicKey,operatorPublicKey,grantSignature,notBeforeMs,expiresAtMs,
  commitmentPublicKey,commitmentSha256,commitmentArchive,publicationSignature,
  initialization,publication,recoveryPublicKey,recoveryKeySha256,fixtureOnly=false}={}){
  gate(fixtureOnly);
  const p=pinCheckpointClaimSubject(subject);
  if(!Buffer.isBuffer(checkpointBytes)||checkpointBytes.length<32||checkpointBytes.length>4096||
     typeof commitmentSha256!=='string'||!HEX.test(commitmentSha256)||commitmentSha256==='0'.repeat(64)||
     !Number.isSafeInteger(notBeforeMs)||!Number.isSafeInteger(expiresAtMs)||notBeforeMs<=0||
     expiresAtMs<=notBeforeMs||expiresAtMs-notBeforeMs>300000||Date.now()<notBeforeMs)fail();
  const bytes=Buffer.from(checkpointBytes),record=JSON.parse(bytes.toString('utf8'));
  if(!bytes.equals(Buffer.from(JSON.stringify(record)))||
     Object.keys(record).join(',')!=='expected,versionId,provider,endpoint,bucket,authorityKeySha256')fail();
  const {expected}=pinStorageTransition(record.expected,witnessPublicKey);
  const operatorKeySha256=pin(operatorPublicKey),commitmentKeySha256=pin(commitmentPublicKey);
  if(expected.providerOrigin!==p.providerOrigin||expected.storageServiceId!==p.storageServiceId||
     expected.operatorKeySha256!==operatorKeySha256||pin(recoveryPublicKey)!==recoveryKeySha256||
     typeof record.authorityKeySha256!=='string'||!HEX.test(record.authorityKeySha256)||
     new Set([operatorKeySha256,expected.witnessKeySha256,record.authorityKeySha256,commitmentKeySha256,recoveryKeySha256]).size!==5)fail();
  const approval=signature(grantSignature);
  const input=storageCheckpointProvisionInput({checkpointBytes:bytes,authorityKeySha256:record.authorityKeySha256,notBeforeMs,expiresAtMs});
  if(!crypto.verify(null,input,operatorPublicKey,approval))fail();
  const approvalSha256=sha(Buffer.concat([input,approval]));
  const c=archive(commitmentArchive);
  const commitmentExpected=Object.freeze({...p,checkpointSha256:sha(bytes),approvalSha256,
    operatorKeySha256,witnessKeySha256:expected.witnessKeySha256,authorityKeySha256:record.authorityKeySha256,
    commitmentKeySha256,notBeforeMs,expiresAtMs});
  const {key}=pinStorageCheckpointCommitment(commitmentExpected,commitmentPublicKey);
  const publicationInput=storageCheckpointPublicationInput({key,commitmentSha256,provider:c.provider,
    endpoint:c.endpoint,bucket:c.bucket,notBeforeMs,expiresAtMs});
  const publicationApproval=signature(publicationSignature);
  if(!crypto.verify(null,publicationInput,operatorPublicKey,publicationApproval))fail();
  const initBytes=storageCheckpointInitializationClaimBytes({subject:p,checkpointBytes:bytes,grantInput:input,grantSignature:approval});
  const pubBytes=storageCheckpointClaimBytes({subject:p,kind:'publication',payloadSha256:commitmentSha256,
    approvalSha256:sha(Buffer.concat([publicationInput,publicationApproval]))});
  function claim(a,kind,expectedBytes){
    if(!a||a.writer!=null||a.attemptJournal!=null||!validVersion(a.retainedVersionId)||
       a.kind!==kind||!Buffer.isBuffer(a.expectedBytes)||!expectedBytes.equals(a.expectedBytes)||
       a.operatorKeySha256!==operatorKeySha256||pin(a.operatorPublicKey)!==operatorKeySha256||
       a.notBeforeMs!==notBeforeMs||a.expiresAtMs!==expiresAtMs)fail();
    const s=pinCheckpointClaimSubject(a.subject);
    if(s.providerOrigin!==p.providerOrigin||s.storageServiceId!==p.storageServiceId)fail();
    const pinning=pinStorageCheckpointClaim({subject:p,kind,bytes:expectedBytes});
    const auth=signature(a.authorizationSignature),recovery=signature(a.recoverySignature);
    const authInput=storageCheckpointClaimAuthorizationInput({subject:p,kind,bytes:expectedBytes,
      provider:a.provider,endpoint:a.endpoint,bucket:a.bucket,operatorKeySha256,notBeforeMs,expiresAtMs});
    const reader=createDisposableImmutableCheckpointClaim({subject:p,kind,expectedBytes,operatorPublicKey,operatorKeySha256,
      authorizationSignature:auth,notBeforeMs,expiresAtMs,provider:a.provider,endpoint:a.endpoint,
      approvedEndpoint:a.approvedEndpoint??null,bucket:a.bucket,reader:a.reader,commands:a.commands,
      retainedVersionId:a.retainedVersionId,recoverySignature:recovery,fixtureOnly:true});
    const fields=[kind,pinning.key,pinning.sha256,sha(Buffer.concat([authInput,auth])),sha(recovery),a.retainedVersionId];
    return {reader,fields,expectedBytes};
  }
  const i=claim(initialization,'initialization',initBytes),u=claim(publication,'publication',pubBytes);
  if(initialization.reader===publication.reader||[initialization.reader,publication.reader].includes(c.reader))fail();
  const body=Buffer.from(JSON.stringify([1,'paper.storage.checkpoint-recovery-manifest.v1',p.providerOrigin,p.storageServiceId,
    sha(bytes),approvalSha256,operatorKeySha256,expected.witnessKeySha256,record.authorityKeySha256,
    commitmentKeySha256,recoveryKeySha256,commitmentSha256,c.provider,c.endpoint,c.bucket,c.versionId,i.fields,u.fields]));
  return {p,bytes,body,i,u,c,commitmentExpected,commitmentPublicKey,commitmentSha256,recoveryPublicKey};
}
export function storageCheckpointRecoveryManifestInput(options){
  try{return Buffer.concat([DOMAIN,prepare(options).body]);}catch{fail();}
}
export function createDisposablePinnedCheckpointRecovery({manifestFile,manifestSha256,readCheckpoint,...options}={}){
  try{
    const p=prepare(options);
    if(typeof readCheckpoint!=='function'||typeof manifestFile!=='string'||!manifestFile.startsWith('/')||
       typeof manifestSha256!=='string'||!HEX.test(manifestSha256)||manifestSha256==='0'.repeat(64))fail();
    const admit=()=>{
      gate(options.fixtureOnly);
      const raw=Buffer.from(releaseMode.readOwnerOnlyFile(manifestFile),'utf8');
      if(raw.length>8192||sha(raw)!==manifestSha256)fail();
      const e=JSON.parse(raw.toString('utf8'));
      if(!e||Object.keys(e).join(',')!=='payload,signature'||!raw.equals(Buffer.from(JSON.stringify(e)))||
         e.payload!==p.body.toString('base64url')||typeof e.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/u.test(e.signature))fail();
      const sig=Buffer.from(e.signature,'base64url');
      if(sig.length!==64||sig.toString('base64url')!==e.signature||
         !crypto.verify(null,Buffer.concat([DOMAIN,p.body]),p.recoveryPublicKey,sig))fail();
    };
    admit();
    const verify=async(subject,signal)=>{
      try{
        const s=pinCheckpointClaimSubject(subject);
        if(s.providerOrigin!==p.p.providerOrigin||s.storageServiceId!==p.p.storageServiceId||signal?.aborted)fail();
        const deadline=globalThis.AbortSignal.timeout(10000);
        const boundedSignal=signal===undefined?deadline:globalThis.AbortSignal.any([deadline,signal]);
        let abort;
        const checked=async()=>{
          if(boundedSignal.aborted)fail();
          admit();
          const read=async()=>{
            const row=await readCheckpoint(p.p,boundedSignal);
            if(boundedSignal.aborted||!Buffer.isBuffer(row)||!p.bytes.equals(row))fail();
          };
          await read();
          const results=await Promise.allSettled([p.i.reader.read(p.p,boundedSignal),p.u.reader.read(p.p,boundedSignal),
            inspectPortableStorageCheckpointCommitment({...p.c,expected:p.commitmentExpected,commitmentPublicKey:p.commitmentPublicKey,
              commitmentSha256:p.commitmentSha256,abortSignal:boundedSignal})]);
          if(results.some(v=>v.status!=='fulfilled'))fail();
          const [i,u,c]=results.map(v=>v.value);
          if(!Buffer.isBuffer(i)||!p.i.expectedBytes.equals(i)||!Buffer.isBuffer(u)||!p.u.expectedBytes.equals(u)||
             c.receiptVerified!==true||c.versionId!==p.c.versionId||c.payloadSha256!==p.commitmentSha256||
             c.evidence.commitmentSignatureVerified!==true)fail();
          await read();admit();if(boundedSignal.aborted)fail();
          return Object.freeze({manifestSha256,checkpointSha256:sha(p.bytes),commitmentSha256:p.commitmentSha256,
            commitmentObservedAtMs:c.evidence.observedAtMs,checkpointMatched:true,claimsMatched:true,commitmentMatched:true,
            independentCustodyVerified:false,independentHighWaterVerified:false,generationActivated:false,releaseAccepted:false});
        };
        try{
          const cancellation=new Promise((_,reject)=>{
            abort=()=>reject(Error('recovery deadline'));
            boundedSignal.addEventListener('abort',abort,{once:true});
            if(boundedSignal.aborted)abort();
          });
          const result=await Promise.race([cancellation,Promise.resolve().then(checked)]);
          if(boundedSignal.aborted)fail();
          return result;
        }finally{if(abort)boundedSignal.removeEventListener('abort',abort);}
      }catch{fail();}
    };
    return Object.freeze({verify,releaseAccepted:false});
  }catch{fail();}
}
