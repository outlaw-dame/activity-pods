/** Nonactivated local event verification. No independent witness signature,
 * archive admission, canonical completion or native commit certification.
 */
import crypto from 'node:crypto';
import {verifyScopedDatasetClaimMaterial} from './dataset-claim-codec.mjs';
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const HEX=/^[a-f0-9]{64}$/u;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
function deny(){throw Object.assign(Error('Local native creation event refused'),{code:'DATASET_LOCAL_EVENT_REFUSED'});}
function parse(raw,n,max=4096){
  if(!Buffer.isBuffer(raw)||raw.length<1||raw.length>max)deny();
  const bytes=Buffer.from(raw),value=JSON.parse(bytes.toString('utf8'));
  if(!Array.isArray(value)||value.length!==n||!bytes.equals(Buffer.from(JSON.stringify(value))))deny();
  return {bytes,value};
}
const match=(v,p)=>typeof v==='string'&&p.test(v);
export function verifyNativeLocalEvent({event,seal,registration,ticket,issuerPublicKey,expected,now=Date.now()}={}){
  try{
    if(!Number.isSafeInteger(now)||now<=0||!expected||
       !match(expected.storageServiceId,UUID)||!match(expected.storageGenerationId,UUID)||
       expected.storageServiceId===expected.storageGenerationId||!match(expected.assemblerSha256,HEX))deny();
    const e=parse(event,12),z=parse(seal,4),r=parse(registration,10);
    const observed=e.value[10],after=z.value[3];
    if(!Number.isSafeInteger(observed)||!Number.isSafeInteger(after)||observed<=0||after<observed||after>now||
       observed<ticket.claim.issuedAtMs||after>=ticket.claim.expiresAtMs||!match(e.value[9],UUID))deny();
    const {proof}=verifyScopedDatasetClaimMaterial(ticket,issuerPublicKey,expected.providerOrigin,observed);
    if(ticket.claim.nonce!==proof.reservationId)deny();
    const {storageServiceId,storageGenerationId,assemblerSha256,providerOrigin}=expected;
    const ticketHash=proof.sha256.toString('hex');
    const expectedRegistration=[1,'paper.dataset.local-registration.v1',storageServiceId,storageGenerationId,
      proof.dataset,proof.reservationId,ticketHash,assemblerSha256,r.value[8],r.value[9]];
    if(!match(r.value[8],HEX)||!match(r.value[9],HEX)||
       !r.bytes.equals(Buffer.from(JSON.stringify(expectedRegistration))))deny();
    const expectedEvent=[1,'paper.dataset.local-creation-event.v1',providerOrigin,proof.dataset,
      proof.reservationId,ticketHash,assemblerSha256,storageServiceId,storageGenerationId,
      e.value[9],observed,sha(r.bytes)];
    if(!e.bytes.equals(Buffer.from(JSON.stringify(expectedEvent)))||
       !z.bytes.equals(Buffer.from(JSON.stringify([1,'paper.dataset.local-event-seal.v1',sha(e.bytes),after]))))deny();
    return Object.freeze({outcome:'local_creation_event_verified',reservationId:proof.reservationId,
      dataset:proof.dataset,storageEventId:e.value[9],localEventSha256:sha(e.bytes),localSealSha256:sha(z.bytes),
      observedAtMs:observed,afterEventForceAtMs:after,storageCommitIndependentlyObserved:false,
      canonicalCompletionAuthorized:false,releaseAccepted:false});
  }catch{deny();}
}
