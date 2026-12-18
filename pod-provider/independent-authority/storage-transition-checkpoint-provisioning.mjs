/** NONACTIVATED one-shot provisioning boundary. Not a challenge responder.
 * An injected independent store must implement atomic create-if-absent;
 * this candidate cannot certify that store's custody or rollback resistance.
 */
import crypto from 'node:crypto';
import {Buffer} from 'node:buffer';
import {setTimeout,clearTimeout} from 'node:timers';
import {storageCheckpointClaimBytes} from '../backend/candidates/atproto-signed-repo-proof/storage-checkpoint-claim-codec.mjs';
import {pinStorageTransition} from '../backend/candidates/atproto-signed-repo-proof/storage-transition-receipt.mjs';
import {inspectPortableStorageTransitionReceipt} from '../backend/candidates/oauth-portable-s3-custody-readonly.mjs';

const DOMAIN=Buffer.from('paper:storage-checkpoint-provision:v1\0');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const fail=()=>{throw Object.assign(Error('Storage checkpoint provisioning refused'),{code:'STORAGE_CHECKPOINT_PROVISION_REFUSED'});};
const pin=k=>{
  if(!(k instanceof crypto.KeyObject)||k.type!=='public'||k.asymmetricKeyType!=='ed25519')fail();
  return sha(k.export({type:'spki',format:'der'}));
};
const gate=fixtureOnly=>{
  if(fixtureOnly!==true||process.env.NODE_ENV!=='test'||
    process.env.PAPER_HOSTED_RESERVATION_TLS_FIXTURE!=='confirmed')fail();
};
async function limited(action,ms){
  const controller=new globalThis.AbortController();let timer;
  try{return await Promise.race([Promise.resolve().then(()=>action(controller.signal)),
    new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('provision deadline')),ms);})]);}
  finally{clearTimeout(timer);controller.abort();}
}
// The operator signs exactly these bytes, separate from receipt and
// challenge domains. No private key or grant issuer in this module.
export function storageCheckpointProvisionInput({checkpointBytes,authorityKeySha256,notBeforeMs,expiresAtMs}){
  return Buffer.concat([DOMAIN,Buffer.from(JSON.stringify([1,sha(checkpointBytes),
    authorityKeySha256,notBeforeMs,expiresAtMs]))]);
}

// Shared exact marker encoding; no storage or authorization side effects.
export function storageCheckpointInitializationClaimBytes({subject,checkpointBytes,grantInput,grantSignature}){
  return storageCheckpointClaimBytes({subject,kind:'initialization',payloadSha256:sha(checkpointBytes),
    approvalSha256:sha(Buffer.concat([grantInput,grantSignature]))});
}

export async function provisionDisposableStorageCheckpoint({expected,witnessPublicKey,operatorPublicKey,
  authorityPublicKey,authorityKeySha256,versionId,provider,endpoint,bucket,approvedEndpoint=null,
  reader,commands,checkpointStore,initializationClaim,grantSignature,notBeforeMs,expiresAtMs,fixtureOnly=false}={}){
  try{
    gate(fixtureOnly);
    const pinned=pinStorageTransition(expected,witnessPublicKey).expected;
    if(pin(operatorPublicKey)!==pinned.operatorKeySha256||
       pin(authorityPublicKey)!==authorityKeySha256||
       [pinned.operatorKeySha256,pinned.witnessKeySha256].includes(authorityKeySha256)||
       ![versionId,provider,endpoint,bucket].every(v=>typeof v==='string'&&v.length>0&&Buffer.byteLength(v)<=512)||
       versionId==='null'||typeof checkpointStore?.read!=='function'||
       typeof checkpointStore?.createIfAbsent!=='function'||
       checkpointStore.read===checkpointStore.createIfAbsent||
       !initializationClaim||initializationClaim===checkpointStore||
       typeof initializationClaim.read!=='function'||typeof initializationClaim.consumeIfAbsent!=='function'||
       initializationClaim.read===checkpointStore.read||initializationClaim.consumeIfAbsent===checkpointStore.createIfAbsent||
       !Buffer.isBuffer(grantSignature)||grantSignature.length!==64||
       !Number.isSafeInteger(notBeforeMs)||!Number.isSafeInteger(expiresAtMs)||
       notBeforeMs<=0||expiresAtMs<=notBeforeMs||expiresAtMs-notBeforeMs>300000)fail();
    const bytes=Buffer.from(JSON.stringify({expected:pinned,versionId,provider,endpoint,bucket,authorityKeySha256}));
    if(bytes.length>4096)fail();
    const signature=Buffer.from(grantSignature);
    const input=storageCheckpointProvisionInput({checkpointBytes:bytes,authorityKeySha256,notBeforeMs,expiresAtMs});
    const started=Date.now(),elapsed=process.hrtime.bigint();
    const admit=()=>{
      gate(fixtureOnly);
      const now=Date.now();
      if(now<started||now<notBeforeMs||now>=expiresAtMs||
         now-started>12000||process.hrtime.bigint()-elapsed>12000000000n||
         !crypto.verify(null,input,operatorPublicKey,signature))fail();
    };
    const subject=Object.freeze({providerOrigin:pinned.providerOrigin,storageServiceId:pinned.storageServiceId});
    const claimBytes=storageCheckpointInitializationClaimBytes({subject,checkpointBytes:bytes,grantInput:input,grantSignature:signature});
    const readClaim=async()=>{
      const value=await limited(signal=>initializationClaim.read(subject,signal),1500);
      admit();
      if(value===null)return null;
      if(!Buffer.isBuffer(value)||!claimBytes.equals(value))fail();
      return true;
    };
    const read=async()=>{
      const value=await limited(signal=>checkpointStore.read(subject,signal),1500);
      admit();
      if(value===null)return null;
      if(!Buffer.isBuffer(value)||value.length!==bytes.length||!bytes.equals(value))fail();
      return true;
    };
    const inspect=async()=>{
      const result=await limited(()=>inspectPortableStorageTransitionReceipt({expected:pinned,witnessPublicKey,
        versionId,provider,endpoint,bucket,approvedEndpoint,reader,commands}),5000);
      admit();
      if(result.receiptVerified!==true||result.versionId!==versionId||
         result.payloadSha256!==pinned.receiptSha256||result.evidence.operationId!==pinned.operationId)fail();
    };
    admit();
    await inspect();
    const existing=await read();
    const consumed=await readClaim();
    let attemptedCreate=false;
    if(existing===null){
      // An absent database row with a consumed claim is ambiguous loss or
      // rollback, NOT genesis. Never repair it automatically. A lost claim
      // ACK is not permission to write, even if its bytes can be read back.
      if(consumed!==null)fail();
      admit();
      const claim=await limited(signal=>initializationClaim.consumeIfAbsent(subject,Buffer.from(claimBytes),signal),1500);
      admit();
      if(claim?.created!==true||await readClaim()!==true||await read()!==null)fail();
      admit();
      attemptedCreate=true;
      try{
        await limited(signal=>checkpointStore.createIfAbsent(subject,Buffer.from(bytes),signal),1500);
      }catch{
        // Lost ACK or conflict is ambiguous. Do not retry or overwrite.
        // Only exact independent readback can reconcile the outcome.
      }
    }else if(consumed!==true)fail();
    if(await read()!==true||await readClaim()!==true)fail();
    await inspect();
    if(await readClaim()!==true||await read()!==true)fail();
    admit();
    return Object.freeze({checkpointMatched:true,attemptedCreate,checkpointSha256:sha(bytes),initializationClaimMatched:true,
      independentCustodyVerified:false,nonrewindableStoreVerified:false,
      writerFenceEnforced:false,generationActivated:false,canonicalCompletionAuthorized:false,releaseAccepted:false});
  }catch{fail();}
}
