/** Operator-only candidate; no writer admission, mutation or local fallback. */
import crypto from 'node:crypto';
import {pinStorageTransition,storageTransitionCurrentBody,STORAGE_TRANSITION_CURRENT_DOMAIN} from './storage-transition-receipt.mjs';
import {inspectPortableStorageTransitionReceipt} from '../oauth-portable-s3-custody-readonly.mjs';
const DOMAIN=Buffer.from(STORAGE_TRANSITION_CURRENT_DOMAIN);
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
function deny(){throw Object.assign(Error('Storage transition current checkpoint refused'),{code:'STORAGE_TRANSITION_CURRENT_REFUSED'});}
const keyPin=k=>{
  if(!(k instanceof crypto.KeyObject)||k.type!=='public'||k.asymmetricKeyType!=='ed25519')deny();
  return sha(k.export({type:'spki',format:'der'}));
};
const rowFields=['provider_id','storage_service_id','previous_generation_id','previous_checkpoint_sha256',
  'candidate_generation_id','operation_id','proposal_sha256'];
const query=`SELECT t.provider_id,t.storage_service_id,t.previous_generation_id,t.previous_checkpoint_sha256,
  t.candidate_generation_id,t.operation_id,t.proposal_sha256
  FROM paper_account_reservation_proof.storage_generation_transition_reservations t
  JOIN paper_account_reservation_proof.storage_generation_baselines b
    ON b.provider_id=t.provider_id AND b.storage_service_id=t.storage_service_id
    AND b.generation_id=t.previous_generation_id AND b.checkpoint_sha256=t.previous_checkpoint_sha256
  WHERE t.storage_service_id=$1 LIMIT 2`;
async function bounded(action,ms){
  const controller=new AbortController();let timer;
  try{return await Promise.race([Promise.resolve().then(()=>action(controller.signal)),
    new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('checkpoint deadline')),ms);})]);}
  finally{clearTimeout(timer);controller.abort();}
}
export async function reconcileStorageTransitionCurrent({client,archive,authorityPublicKey,
  authorityKeySha256,commitmentSha256,recoveryManifestSha256,requestCheckpoint}={}){
  try{
    // Explicit test-only gate until external custody and deployment qualify.
    if(process.env.NODE_ENV!=='test'||process.env.PAPER_HOSTED_RESERVATION_TLS_FIXTURE!=='confirmed')deny();
    const {expected:p,key}=pinStorageTransition(archive.expected,archive.witnessPublicKey);
    const version=archive.versionId;
    if(typeof version!=='string'||!version.length||version==='null'||Buffer.byteLength(version)>512||
       typeof requestCheckpoint!=='function'||keyPin(authorityPublicKey)!==authorityKeySha256||
       typeof commitmentSha256!=='string'||!/^[a-f0-9]{64}$/u.test(commitmentSha256)||commitmentSha256==='0'.repeat(64)||
       typeof recoveryManifestSha256!=='string'||!/^[a-f0-9]{64}$/u.test(recoveryManifestSha256)||recoveryManifestSha256==='0'.repeat(64)||
       [p.operatorKeySha256,p.witnessKeySha256].includes(authorityKeySha256))deny();
    const scope=Object.freeze({...archive,expected:p,versionId:version});
    const archiveIdentity=[scope.provider,scope.endpoint,scope.bucket];
    if(!archiveIdentity.every(v=>typeof v==='string'&&v.length>0&&Buffer.byteLength(v)<=512))deny();
    const exact=[p.providerOrigin,p.storageServiceId,p.previousGenerationId,p.previousCheckpointSha256,
      p.candidateGenerationId,p.operationId,p.proposalSha256];
    const read=async()=>{
      const result=await bounded(()=>client.query({text:query,values:[p.storageServiceId],query_timeout:2500}),3000);
      if(result.rows.length!==1)deny();
      const row=result.rows[0];
      const values=rowFields.map((k,i)=>{
        if(i===3||i===6){if(!Buffer.isBuffer(row[k])||row[k].length!==32)deny();return row[k].toString('hex');}
        return row[k];
      });
      if(JSON.stringify(values)!==JSON.stringify(exact))deny();
    };
    await read();
    const retained=await inspectPortableStorageTransitionReceipt(scope);
    if(retained.receiptVerified!==true||retained.versionId!==version||
       retained.payloadSha256!==p.receiptSha256||retained.evidence.operationId!==p.operationId)deny();
    // The authority must consult its own separately retained current state,
    // never sign a proposed checkpoint supplied by the caller. Only send a
    // subject and fresh nonce; compare the returned pins locally.
    const nonce=crypto.randomBytes(32).toString('base64url'),started=Date.now(),elapsed=process.hrtime.bigint();
    const challenge=Object.freeze({kind:'paper.storage.transition-current.challenge.v3',
      providerOrigin:p.providerOrigin,storageServiceId:p.storageServiceId,nonce});
    const reply=await bounded(signal=>requestCheckpoint(challenge,signal),5000);
    if(!reply||!Buffer.isBuffer(reply.body)||reply.body.length>4096||reply.body.length<32||
       !Buffer.isBuffer(reply.signature)||reply.signature.length!==64)deny();
    const body=Buffer.from(reply.body),signature=Buffer.from(reply.signature);
    const r=JSON.parse(body.toString('utf8'));
    if(!Buffer.from(JSON.stringify(r)).equals(body)||!Array.isArray(r)||r.length!==23)deny();
    const issued=r[20],canonical=storageTransitionCurrentBody({expected:p,key,versionId:version,
      provider:archiveIdentity[0],endpoint:archiveIdentity[1],bucket:archiveIdentity[2],nonce,issuedAtMs:issued,commitmentSha256,recoveryManifestSha256});
    if(!Number.isSafeInteger(issued)||issued<started||issued>Date.now()||
       !body.equals(canonical)||
       !crypto.verify(null,Buffer.concat([DOMAIN,body]),authorityPublicKey,signature))deny();
    await read();
    const now=Date.now();
    if(process.env.NODE_ENV!=='test'||process.env.PAPER_HOSTED_RESERVATION_TLS_FIXTURE!=='confirmed')deny();
    if(now<issued||now-started>15000||process.hrtime.bigint()-elapsed>15000000000n)deny();
    return Object.freeze({outcome:'current_transition_checkpoint_matched',operationId:p.operationId,
      receiptSha256:p.receiptSha256,versionId:version,commitmentSha256,recoveryManifestSha256,challengeResponseVerified:true,
      localReservationMatched:true,independentHighWaterVerified:false,writerFenceEnforced:false,
      generationActivated:false,canonicalCompletionAuthorized:false});
  }catch{deny();}
}
