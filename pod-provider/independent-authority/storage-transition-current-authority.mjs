/** NONACTIVATED first-transition current authority.
 * The checkpoint store is separately provisioned. This responder never
 * seeds, repairs, advances or rewrites it from an incoming challenge.
 */
import crypto from 'node:crypto';
import {Buffer} from 'node:buffer';
import {setTimeout,clearTimeout} from 'node:timers';
import {pinStorageTransition,storageTransitionCurrentBody,STORAGE_TRANSITION_CURRENT_DOMAIN} from '../backend/candidates/atproto-signed-repo-proof/storage-transition-receipt.mjs';
import {inspectPortableStorageTransitionReceipt,inspectPortableStorageCheckpointCommitment} from '../backend/candidates/oauth-portable-s3-custody-readonly.mjs';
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
  commitmentPublicKey,commitmentKeySha256,commitmentSha256,commitmentArchive,
  provider,endpoint,bucket,reader,commands,approvedEndpoint=null,fixtureOnly=false}={}){
  gate();
  if(fixtureOnly!==true||typeof readCheckpoint!=='function'||typeof signBytes!=='function'||
    pin(authorityPublicKey)!==authorityKeySha256||pin(witnessPublicKey)===authorityKeySha256||
    [authorityKeySha256,pin(witnessPublicKey)].includes(pin(operatorPublicKey))||
    pin(commitmentPublicKey)!==commitmentKeySha256||
    [authorityKeySha256,pin(witnessPublicKey),pin(operatorPublicKey)].includes(commitmentKeySha256)||
    typeof commitmentSha256!=='string'||!/^[a-f0-9]{64}$/u.test(commitmentSha256)||commitmentSha256==='0'.repeat(64)||
    !commitmentArchive||typeof commitmentArchive.reader?.send!=='function'||commitmentArchive.reader===reader||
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
  const subject=Object.freeze({providerOrigin,storageServiceId});
  async function read(){
    const raw=await limited(signal=>readCheckpoint(subject,signal),1500);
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
    const input=storageCheckpointProvisionInput({checkpointBytes:bytes,authorityKeySha256,notBeforeMs,expiresAtMs});
    const commitmentExpected=Object.freeze({providerOrigin,storageServiceId,checkpointSha256:digest(bytes),
      approvalSha256:digest(Buffer.concat([input,approval])),operatorKeySha256,witnessKeySha256:expected.witnessKeySha256,
      authorityKeySha256,commitmentKeySha256,notBeforeMs,expiresAtMs});
    return {bytes,expected,key,versionId:record.versionId,commitmentExpected};
  }
  async function inspect(c){
    const result=await inspectPortableStorageTransitionReceipt({expected:c.expected,witnessPublicKey,versionId:c.versionId,
      provider,endpoint,bucket,reader,commands,approvedEndpoint});
    if(result.receiptVerified!==true||result.versionId!==c.versionId||result.payloadSha256!==c.expected.receiptSha256||
      result.evidence.operationId!==c.expected.operationId||
      !Number.isSafeInteger(result.evidence.observedAtMs)||result.evidence.observedAtMs>=expiresAtMs)fail();
    return result.evidence.observedAtMs;
  }
  async function inspectCommitment(c){
    const result=await inspectPortableStorageCheckpointCommitment({...retainedArchive,expected:c.commitmentExpected,
      commitmentPublicKey,commitmentSha256});
    if(result.receiptVerified!==true||result.payloadSha256!==commitmentSha256||
       result.versionId!==retainedArchive.versionId||result.evidence.commitmentSignatureVerified!==true||
       result.evidence.checkpointSha256!==c.commitmentExpected.checkpointSha256||
       result.evidence.approvalSha256!==c.commitmentExpected.approvalSha256)fail();
    return result.evidence.observedAtMs;
  }
  async function inspectBoth(c){
    const [receiptAt,commitmentAt]=await Promise.all([inspect(c),inspectCommitment(c)]);
    if(!Number.isSafeInteger(commitmentAt)||commitmentAt<receiptAt)fail();
  }
  async function respond(challenge){
    try{
      gate();
      if(!challenge||Object.getPrototypeOf(challenge)!==Object.prototype||
         Reflect.ownKeys(challenge).length!==4)fail();
      const snapshot=Object.fromEntries(['kind','providerOrigin','storageServiceId','nonce'].map(k=>{
        const d=Object.getOwnPropertyDescriptor(challenge,k);
        if(!d||!d.enumerable||!Object.hasOwn(d,'value')||typeof d.value!=='string')fail();
        return [k,d.value];
      }));
      if(snapshot.kind!=='paper.storage.transition-current.challenge.v2'||
         snapshot.providerOrigin!==providerOrigin||snapshot.storageServiceId!==storageServiceId||
         !/^[A-Za-z0-9_-]{43}$/u.test(snapshot.nonce)||Buffer.from(snapshot.nonce,'base64url').toString('base64url')!==snapshot.nonce)fail();
      const started=Date.now(),elapsed=process.hrtime.bigint();
      const admit=()=>{
        gate();
        const now=Date.now();
        if(now<started||now-started>=12000||process.hrtime.bigint()-elapsed>=12000000000n)fail();
      };
      const c=await read();
      await inspectBoth(c);
      if(!c.bytes.equals((await read()).bytes))fail();
      admit();
      const issuedAtMs=Date.now();
      if(issuedAtMs<started)fail();
      const body=storageTransitionCurrentBody({expected:c.expected,key:c.key,versionId:c.versionId,
        provider,endpoint,bucket,nonce:snapshot.nonce,issuedAtMs,commitmentSha256});
      const input=Buffer.concat([DOMAIN,body]);
      admit();
      const signed=await limited(signal=>{admit();return signBytes(Buffer.from(input),signal);},1500);
      if(!Buffer.isBuffer(signed)||signed.length!==64)fail();
      const signature=Buffer.from(signed);
      if(!crypto.verify(null,input,authorityPublicKey,signature))fail();
      await inspectBoth(c);
      if(!c.bytes.equals((await read()).bytes)||Date.now()<issuedAtMs||
        Date.now()-started>12000||process.hrtime.bigint()-elapsed>12000000000n)fail();
      admit();
      return Object.freeze({body,signature,releaseAccepted:false});
    }catch{fail();}
  }
  return Object.freeze({respond,releaseAccepted:false});
}
