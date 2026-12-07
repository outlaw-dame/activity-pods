/** NONACTIVATED first-transition current authority.
 * The checkpoint store is separately provisioned. This responder never
 * seeds, repairs, advances or rewrites it from an incoming challenge.
 */
import crypto from 'node:crypto';
import {Buffer} from 'node:buffer';
import {setTimeout,clearTimeout} from 'node:timers';
import {pinStorageTransition,storageTransitionCurrentBody,STORAGE_TRANSITION_CURRENT_DOMAIN} from '../backend/candidates/atproto-signed-repo-proof/storage-transition-receipt.mjs';
import {inspectPortableStorageTransitionReceipt} from '../backend/candidates/oauth-portable-s3-custody-readonly.mjs';
import {createDisposablePinnedCheckpointRecovery} from './storage-checkpoint-recovery-manifest.mjs';
import {storageCheckpointProvisionInput} from './storage-transition-checkpoint-provisioning.mjs';
const DOMAIN=Buffer.from(STORAGE_TRANSITION_CURRENT_DOMAIN);
const fail=()=>{throw Object.assign(Error('Storage checkpoint authority refused'),{code:'STORAGE_CHECKPOINT_AUTHORITY_REFUSED'});};
const gate=()=>{if(process.env.NODE_ENV!=='test'||process.env.PAPER_HOSTED_RESERVATION_TLS_FIXTURE!=='confirmed')fail();};
const pin=k=>{
  if(!(k instanceof crypto.KeyObject)||k.type!=='public'||k.asymmetricKeyType!=='ed25519')fail();
  return crypto.createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
};
async function limited(action,ms){
  const controller=new globalThis.AbortController();let timer;
  try{return await Promise.race([Promise.resolve().then(()=>action(controller.signal)),
    new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('authority deadline')),ms);})]);}
  finally{clearTimeout(timer);controller.abort();}
}
export function createDisposableStorageCheckpointAuthority({providerOrigin,storageServiceId,
  readCheckpoint,signBytes,authorityPublicKey,authorityKeySha256,witnessPublicKey,
  operatorPublicKey,grantSignature,notBeforeMs,expiresAtMs,
  commitmentPublicKey,commitmentKeySha256,commitmentSha256,commitmentArchive,recoveryManifest,
  provider,endpoint,bucket,reader,commands,approvedEndpoint=null,fixtureOnly=false}={}){
  gate();
  if(fixtureOnly!==true||typeof readCheckpoint!=='function'||typeof signBytes!=='function'||
    pin(authorityPublicKey)!==authorityKeySha256||pin(witnessPublicKey)===authorityKeySha256||
    [authorityKeySha256,pin(witnessPublicKey)].includes(pin(operatorPublicKey))||
    pin(commitmentPublicKey)!==commitmentKeySha256||
    [authorityKeySha256,pin(witnessPublicKey),pin(operatorPublicKey)].includes(commitmentKeySha256)||
    typeof commitmentSha256!=='string'||!/^[a-f0-9]{64}$/u.test(commitmentSha256)||commitmentSha256==='0'.repeat(64)||
    !commitmentArchive||typeof commitmentArchive.reader?.send!=='function'||commitmentArchive.reader===reader||
    !recoveryManifest||typeof recoveryManifest.manifestSha256!=='string'||!/^[a-f0-9]{64}$/u.test(recoveryManifest.manifestSha256)||
    recoveryManifest.manifestSha256==='0'.repeat(64)||typeof recoveryManifest.manifestFile!=='string'||
    pin(recoveryManifest.recoveryPublicKey)!==recoveryManifest.recoveryKeySha256||
    [authorityKeySha256,commitmentKeySha256,pin(witnessPublicKey),pin(operatorPublicKey)].includes(recoveryManifest.recoveryKeySha256)||
    !Buffer.isBuffer(grantSignature)||grantSignature.length!==64||
    !Number.isSafeInteger(notBeforeMs)||!Number.isSafeInteger(expiresAtMs)||
    notBeforeMs<=0||expiresAtMs<=notBeforeMs||expiresAtMs-notBeforeMs>300000||
    typeof providerOrigin!=='string'||!/^https:\/\/[a-z0-9.-]+\/provider$/u.test(providerOrigin)||
    typeof storageServiceId!=='string'||!/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u.test(storageServiceId)||
    ![provider,endpoint,bucket].every(v=>typeof v==='string'&&v.length>0&&Buffer.byteLength(v)<=512))fail();
  // The approval comes from independent operator configuration, not the
  // writable checkpoint row or the incoming challenge. Snapshot the bytes.
  const operatorKeySha256=pin(operatorPublicKey),approval=Buffer.from(grantSignature);
  const retainedArchive=Object.freeze({provider:commitmentArchive.provider,endpoint:commitmentArchive.endpoint,
    approvedEndpoint:commitmentArchive.approvedEndpoint??null,bucket:commitmentArchive.bucket,
    versionId:commitmentArchive.versionId,reader:commitmentArchive.reader,commands:commitmentArchive.commands});
  const digest=b=>crypto.createHash('sha256').update(b).digest('hex');
  // Snapshot signed configuration, never accept a recovery callback or a
  // manifest pin from the challenge. SDK clients are independently injected.
  const copy=b=>Buffer.isBuffer(b)?Buffer.from(b):b;
  const claim=a=>Object.freeze({...a,subject:Object.freeze({...a?.subject}),expectedBytes:copy(a?.expectedBytes),
    authorizationSignature:copy(a?.authorizationSignature),recoverySignature:copy(a?.recoverySignature)});
  const recoveryConfig=Object.freeze({manifestFile:recoveryManifest.manifestFile,manifestSha256:recoveryManifest.manifestSha256,
    recoveryPublicKey:recoveryManifest.recoveryPublicKey,recoveryKeySha256:recoveryManifest.recoveryKeySha256,
    publicationSignature:copy(recoveryManifest.publicationSignature),initialization:claim(recoveryManifest.initialization),publication:claim(recoveryManifest.publication)});
  const recoveryManifestSha256=recoveryConfig.manifestSha256;
  const subject=Object.freeze({providerOrigin,storageServiceId});
  let inFlight=false;
  async function read(signal){
    if(signal.aborted)fail();
    const raw=await limited(local=>{
      const combined=globalThis.AbortSignal.any([local,signal]);
      if(combined.aborted)fail();
      return readCheckpoint(subject,combined);
    },1500);
    if(signal.aborted)fail();
    if(!Buffer.isBuffer(raw)||raw.length<32||raw.length>4096)fail();
    const bytes=Buffer.from(raw),record=JSON.parse(bytes.toString('utf8'));
    if(!Buffer.from(JSON.stringify(record)).equals(bytes)||Object.keys(record).join(',')!=='expected,versionId,provider,endpoint,bucket,authorityKeySha256'||
       record.authorityKeySha256!==authorityKeySha256||
       record.provider!==provider||record.endpoint!==endpoint||record.bucket!==bucket||
       typeof record.versionId!=='string'||!record.versionId.length||record.versionId==='null'||Buffer.byteLength(record.versionId)>512)fail();
    const {expected,key}=pinStorageTransition(record.expected,witnessPublicKey);
    if(expected.providerOrigin!==providerOrigin||expected.storageServiceId!==storageServiceId||
      [expected.operatorKeySha256,expected.witnessKeySha256].includes(authorityKeySha256)||
      expected.operatorKeySha256!==operatorKeySha256||Date.now()<notBeforeMs||
      !crypto.verify(null,storageCheckpointProvisionInput({checkpointBytes:bytes,authorityKeySha256,
        notBeforeMs,expiresAtMs}),operatorPublicKey,approval))fail();
    // Historical approval is evidence of an approved exact value, not
    // proof of commit time or permission to create after grant expiry.
    return {bytes,expected,key,versionId:record.versionId};
  }
  async function inspect(c,signal){
    const result=await inspectPortableStorageTransitionReceipt({expected:c.expected,witnessPublicKey,versionId:c.versionId,
      provider,endpoint,bucket,reader,commands,approvedEndpoint,abortSignal:signal});
    if(result.receiptVerified!==true||result.versionId!==c.versionId||result.payloadSha256!==c.expected.receiptSha256||
      result.evidence.operationId!==c.expected.operationId||
      !Number.isSafeInteger(result.evidence.observedAtMs)||result.evidence.observedAtMs>=expiresAtMs)fail();
    return result.evidence.observedAtMs;
  }
  async function inspectBoth(c,recovery,signal){
    // A rejected receipt must not abandon an in-flight private DB read.
    // Both operations have the same bounded cancellation scope.
    const results=await Promise.allSettled([inspect(c,signal),recovery.verify(subject,signal)]);
    if(results.some(v=>v.status!=='fulfilled'))fail();
    const [receiptAt,verified]=results.map(v=>v.value);
    if(verified.manifestSha256!==recoveryManifestSha256||verified.checkpointSha256!==digest(c.bytes)||
       verified.commitmentSha256!==commitmentSha256||verified.checkpointMatched!==true||
       verified.claimsMatched!==true||verified.commitmentMatched!==true||verified.releaseAccepted!==false||
       !Number.isSafeInteger(verified.commitmentObservedAtMs)||verified.commitmentObservedAtMs<receiptAt)fail();
  }
  async function respond(challenge,signal){
    let ownsSlot=false;
    try{
      gate();
      if(!challenge||Object.getPrototypeOf(challenge)!==Object.prototype||
         Reflect.ownKeys(challenge).length!==4)fail();
      const snapshot=Object.fromEntries(['kind','providerOrigin','storageServiceId','nonce'].map(k=>{
        const d=Object.getOwnPropertyDescriptor(challenge,k);
        if(!d||!d.enumerable||!Object.hasOwn(d,'value')||typeof d.value!=='string')fail();
        return [k,d.value];
      }));
      if(snapshot.kind!=='paper.storage.transition-current.challenge.v3'||
         snapshot.providerOrigin!==providerOrigin||snapshot.storageServiceId!==storageServiceId||
         !/^[A-Za-z0-9_-]{43}$/u.test(snapshot.nonce)||Buffer.from(snapshot.nonce,'base64url').toString('base64url')!==snapshot.nonce)fail();
      const started=Date.now(),elapsed=process.hrtime.bigint();
      const deadline=globalThis.AbortSignal.timeout(5000);
      const boundedSignal=signal===undefined?deadline:globalThis.AbortSignal.any([deadline,signal]);
      const admit=()=>{
        gate();
        const now=Date.now();
        if(boundedSignal.aborted||now<started||now-started>=5000||process.hrtime.bigint()-elapsed>=5000000000n)fail();
      };
      admit();
      // One private session, one active challenge. A competing request
      // must not queue unbounded work or disturb the admitted request.
      if(inFlight)fail();
      inFlight=true;ownsSlot=true;
      const c=await read(boundedSignal);
      const recovery=createDisposablePinnedCheckpointRecovery({...recoveryConfig,subject,checkpointBytes:c.bytes,
        witnessPublicKey,operatorPublicKey,grantSignature:approval,notBeforeMs,expiresAtMs,
        commitmentPublicKey,commitmentSha256,commitmentArchive:retainedArchive,readCheckpoint,fixtureOnly:true});
      await inspectBoth(c,recovery,boundedSignal);
      if(!c.bytes.equals((await read(boundedSignal)).bytes))fail();
      admit();
      const issuedAtMs=Date.now();
      if(issuedAtMs<started)fail();
      const body=storageTransitionCurrentBody({expected:c.expected,key:c.key,versionId:c.versionId,
        provider,endpoint,bucket,nonce:snapshot.nonce,issuedAtMs,commitmentSha256,recoveryManifestSha256});
      const input=Buffer.concat([DOMAIN,body]);
      admit();
      const signed=await limited(signal=>{admit();return signBytes(Buffer.from(input),globalThis.AbortSignal.any([signal,boundedSignal]));},1500);
      if(!Buffer.isBuffer(signed)||signed.length!==64)fail();
      const signature=Buffer.from(signed);
      if(!crypto.verify(null,input,authorityPublicKey,signature))fail();
      await inspectBoth(c,recovery,boundedSignal);
      if(!c.bytes.equals((await read(boundedSignal)).bytes)||Date.now()<issuedAtMs)fail();
      admit();
      return Object.freeze({body,signature,releaseAccepted:false});
    }catch{fail();}
    finally{if(ownsSlot)inFlight=false;}
  }
  return Object.freeze({respond,releaseAccepted:false});
}
