/** NONACTIVATED first-transition receipt. No generation or writer admission. */
import crypto from 'node:crypto';
const DOMAIN=Buffer.from('paper:storage-transition-reservation:v1\0');
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[0-9a-f]{12}$/u;
const HEX=/^[a-f0-9]{64}$/u;
const fields=['providerOrigin','storageServiceId','previousGenerationId','previousCheckpointSha256',
  'candidateGenerationId','operationId','proposalSha256'];
const pins=[...fields,'operatorKeySha256','witnessKeySha256','receiptSha256'];
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
function deny(){throw Object.assign(Error('Storage transition receipt refused'),{code:'STORAGE_TRANSITION_RECEIPT_REFUSED'});}
const hash=v=>typeof v==='string'&&HEX.test(v)&&v!=='0'.repeat(64);
export function pinStorageTransition(expected,witnessPublicKey){
  if(!expected||Object.getPrototypeOf(expected)!==Object.prototype||
     Reflect.ownKeys(expected).length!==pins.length)deny();
  const entries=pins.map(k=>{
    const d=Object.getOwnPropertyDescriptor(expected,k);
    if(!d||!d.enumerable||!Object.hasOwn(d,'value')||typeof d.value!=='string')deny();
    return [k,d.value];
  });
  const p=Object.freeze(Object.fromEntries(entries));
  if(p.providerOrigin.length>256||!/^https:\/\/[a-z0-9.-]+\/provider$/u.test(p.providerOrigin)||
     !['storageServiceId','previousGenerationId','candidateGenerationId','operationId'].every(k=>UUID.test(p[k]))||
     new Set([p.storageServiceId,p.previousGenerationId,p.candidateGenerationId,p.operationId]).size!==4||
     !['previousCheckpointSha256','proposalSha256','operatorKeySha256','witnessKeySha256','receiptSha256'].every(k=>hash(p[k]))||
     p.previousCheckpointSha256===p.proposalSha256||p.operatorKeySha256===p.witnessKeySha256||
     !(witnessPublicKey instanceof crypto.KeyObject)||witnessPublicKey.type!=='public'||
     witnessPublicKey.asymmetricKeyType!=='ed25519'||
     sha(witnessPublicKey.export({type:'spki',format:'der'}))!==p.witnessKeySha256)deny();
  // One fixed first-transition key per service, not per proposal. An
  // alternative operation cannot obtain another key under this scheme.
  const scope=sha(Buffer.concat([Buffer.from('paper:storage-transition:provider:v1\0'),Buffer.from(p.providerOrigin)]));
  return Object.freeze({expected:p,key:'paper/storage-witness/transition/v1/'+scope+'/'+p.storageServiceId});
}
export function verifyStorageTransitionReceipt({raw,expected,witnessPublicKey,now=Date.now()}={}){
  try{
    const p=pinStorageTransition(expected,witnessPublicKey).expected;
    if(!Buffer.isBuffer(raw)||raw.length<32||raw.length>4096||sha(raw)!==p.receiptSha256||
       !Number.isSafeInteger(now)||now<=0)deny();
    const text=raw.toString('utf8'),e=JSON.parse(text);
    if(!Buffer.from(JSON.stringify(e)).equals(raw)||Object.keys(e).join(',')!=='receipt,signature'||
       !Array.isArray(e.receipt)||e.receipt.length!==12||
       typeof e.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/u.test(e.signature))deny();
    const r=e.receipt,sig=Buffer.from(e.signature,'base64url'),at=r[11];
    const exact=[1,'paper.storage.transition-reserved.v1',...fields.map(k=>p[k]),p.operatorKeySha256,p.witnessKeySha256,at];
    if(!Number.isSafeInteger(at)||at<=0||at>now||JSON.stringify(r)!==JSON.stringify(exact)||
       sig.length!==64||sig.toString('base64url')!==e.signature||
       !crypto.verify(null,Buffer.concat([DOMAIN,Buffer.from(JSON.stringify(r))]),witnessPublicKey,sig))deny();
    return Object.freeze({outcome:'historical_transition_reservation_verified',...p,observedAtMs:at,
      independentHighWaterVerified:false,operatorIndependenceVerified:false,
      writerFenceEnforced:false,generationActivated:false,canonicalCompletionAuthorized:false});
  }catch{deny();}
}

/** Shared canonical first-transition challenge response. Scope is validated
 * by pinStorageTransition before use. Not an authorization or a signer. */
export const STORAGE_TRANSITION_CURRENT_DOMAIN='paper:storage-transition-current-checkpoint:v3\0';
export function storageTransitionCurrentBody({expected,key,versionId,provider,endpoint,bucket,nonce,issuedAtMs,commitmentSha256,recoveryManifestSha256}){
  if(!hash(commitmentSha256)||!hash(recoveryManifestSha256))deny();
  return Buffer.from(JSON.stringify([3,'paper.storage.transition-current.v3','1','reserved',
    ...fields.map(k=>expected[k]),expected.operatorKeySha256,expected.witnessKeySha256,expected.receiptSha256,
    key,versionId,provider,endpoint,bucket,nonce,issuedAtMs,commitmentSha256,recoveryManifestSha256]));
}
