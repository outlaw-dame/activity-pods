/** Fixed subject and exact bytes for the two consumed checkpoint claim types. */
import crypto from 'node:crypto';
import {Buffer} from 'node:buffer';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[0-9a-f]{12}$/u;
const HEX=/^[a-f0-9]{64}$/u;
const fail=()=>{throw Object.assign(Error('Checkpoint claim refused'),{code:'STORAGE_CHECKPOINT_CLAIM_REFUSED'});};
export function pinCheckpointClaimSubject(subject){
  if(!subject||Object.getPrototypeOf(subject)!==Object.prototype||Reflect.ownKeys(subject).length!==2)fail();
  const entries=['providerOrigin','storageServiceId'].map(k=>{
    const d=Object.getOwnPropertyDescriptor(subject,k);
    if(!d||!d.enumerable||!Object.hasOwn(d,'value')||typeof d.value!=='string')fail();
    return [k,d.value];
  });
  const p=Object.freeze(Object.fromEntries(entries));
  if(p.providerOrigin.length>256||!/^https:\/\/[a-z0-9.-]+\/provider$/u.test(p.providerOrigin)||!UUID.test(p.storageServiceId))fail();
  return p;
}
export function storageCheckpointClaimBytes({subject,kind,payloadSha256,approvalSha256}){
  const p=pinCheckpointClaimSubject(subject);
  if(!['initialization','publication'].includes(kind)||
     ![payloadSha256,approvalSha256].every(v=>typeof v==='string'&&HEX.test(v)&&v!=='0'.repeat(64)))fail();
  return Buffer.from(JSON.stringify([1,'paper.storage.checkpoint-'+kind+'-consumed.v1',
    p.providerOrigin,p.storageServiceId,payloadSha256,approvalSha256]));
}
export function pinStorageCheckpointClaim({subject,kind,bytes}){
  const p=pinCheckpointClaimSubject(subject);
  if(!Buffer.isBuffer(bytes)||bytes.length<32||bytes.length>1024)fail();
  const raw=Buffer.from(bytes);let r;
  try{r=JSON.parse(raw.toString('utf8'));}catch{fail();}
  if(!Array.isArray(r)||r.length!==6||!raw.equals(storageCheckpointClaimBytes({subject:p,kind,payloadSha256:r[4],approvalSha256:r[5]})))fail();
  const scope=sha(Buffer.concat([Buffer.from('paper:storage-checkpoint-claim:provider:v1\0'),Buffer.from(p.providerOrigin)]));
  return Object.freeze({subject:p,kind,key:'paper/storage-witness/checkpoint-claim/v1/'+scope+'/'+p.storageServiceId+'/'+kind,sha256:sha(raw)});
}
