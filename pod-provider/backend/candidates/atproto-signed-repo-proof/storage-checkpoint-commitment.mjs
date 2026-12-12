/** NONACTIVATED first-checkpoint commitment codec. No storage writes or signer. */
import crypto from 'node:crypto';
import {Buffer} from 'node:buffer';
export const STORAGE_CHECKPOINT_COMMITMENT_DOMAIN='paper:storage-checkpoint-commitment:v1\0';
const DOMAIN=Buffer.from(STORAGE_CHECKPOINT_COMMITMENT_DOMAIN);
const HEX=/^[a-f0-9]{64}$/u,UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const names=['providerOrigin','storageServiceId','checkpointSha256','approvalSha256','operatorKeySha256',
  'witnessKeySha256','authorityKeySha256','commitmentKeySha256','notBeforeMs','expiresAtMs'];
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const fail=()=>{throw Object.assign(Error('Storage checkpoint commitment refused'),{code:'STORAGE_CHECKPOINT_COMMITMENT_REFUSED'});};
export function pinStorageCheckpointCommitment(expected,commitmentPublicKey){
  if(!expected||Object.getPrototypeOf(expected)!==Object.prototype||Reflect.ownKeys(expected).length!==names.length)fail();
  const p=Object.freeze(Object.fromEntries(names.map(k=>{
    const d=Object.getOwnPropertyDescriptor(expected,k);
    if(!d||!d.enumerable||!Object.hasOwn(d,'value'))fail();
    return [k,d.value];
  })));
  if(typeof p.providerOrigin!=='string'||p.providerOrigin.length>256||!/^https:\/\/[a-z0-9.-]+\/provider$/u.test(p.providerOrigin)||
     typeof p.storageServiceId!=='string'||!UUID.test(p.storageServiceId)||
     !names.slice(2,8).every(k=>typeof p[k]==='string'&&HEX.test(p[k])&&p[k]!=='0'.repeat(64))||
     new Set(names.slice(4,8).map(k=>p[k])).size!==4||
     !Number.isSafeInteger(p.notBeforeMs)||!Number.isSafeInteger(p.expiresAtMs)||p.notBeforeMs<=0||
     p.expiresAtMs<=p.notBeforeMs||p.expiresAtMs-p.notBeforeMs>300000||
     !(commitmentPublicKey instanceof crypto.KeyObject)||commitmentPublicKey.type!=='public'||
     commitmentPublicKey.asymmetricKeyType!=='ed25519'||
     sha(commitmentPublicKey.export({type:'spki',format:'der'}))!==p.commitmentKeySha256)fail();
  const scope=sha(Buffer.concat([Buffer.from('paper:storage-checkpoint-commitment:provider:v1\0'),Buffer.from(p.providerOrigin)]));
  return Object.freeze({expected:p,key:'paper/storage-witness/checkpoint-commitment/v1/'+scope+'/'+p.storageServiceId});
}
export function storageCheckpointCommitmentBody({expected,commitmentPublicKey,observedAtMs}){
  const {expected:p}=pinStorageCheckpointCommitment(expected,commitmentPublicKey);
  if(!Number.isSafeInteger(observedAtMs)||observedAtMs<p.notBeforeMs||observedAtMs>=p.expiresAtMs)fail();
  return Buffer.from(JSON.stringify([1,'paper.storage.checkpoint-committed.v1',...names.map(k=>p[k]),observedAtMs]));
}
export function verifyStorageCheckpointCommitment({raw,expected,commitmentPublicKey,now=Date.now()}={}){
  try{
    if(!Buffer.isBuffer(raw)||raw.length<32||raw.length>4096||!Number.isSafeInteger(now)||now<=0)fail();
    const bytes=Buffer.from(raw),e=JSON.parse(bytes.toString('utf8'));
    if(!e||Object.keys(e).join(',')!=='commitment,signature'||!Buffer.from(JSON.stringify(e)).equals(bytes)||
       !Array.isArray(e.commitment)||e.commitment.length!==13||typeof e.signature!=='string'||
       !/^[A-Za-z0-9_-]{86}$/u.test(e.signature))fail();
    const {expected:p}=pinStorageCheckpointCommitment(expected,commitmentPublicKey);
    const observedAtMs=e.commitment[12],body=storageCheckpointCommitmentBody({expected:p,commitmentPublicKey,observedAtMs});
    const signature=Buffer.from(e.signature,'base64url');
    if(observedAtMs>now||!body.equals(Buffer.from(JSON.stringify(e.commitment)))||
       signature.length!==64||signature.toString('base64url')!==e.signature||
       !crypto.verify(null,Buffer.concat([DOMAIN,body]),commitmentPublicKey,signature))fail();
    return Object.freeze({commitmentSignatureVerified:true,observedAtMs,checkpointSha256:p.checkpointSha256,
      approvalSha256:p.approvalSha256,independentHighWaterVerified:false,releaseAccepted:false});
  }catch{fail();}
}
