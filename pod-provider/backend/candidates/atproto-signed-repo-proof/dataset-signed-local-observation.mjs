/** Signed observation of LOCAL evidence, not a creation receipt.
 * No signing authority, network access, storage mutation or completion.
 * The caller must supply current operator-authorized scope. A key pin
 * authenticates a signer, not independent custody or physical durability.
 */
import crypto from 'node:crypto';
import {verifyExpiredScopedDatasetClaim} from './dataset-claim-codec.mjs';
import {verifyNativeLocalEvent} from './dataset-native-local-event.mjs';
const DOMAIN=Buffer.from('paper:dataset-local-observation:v1\0');
const HEX=/^[a-f0-9]{64}$/u;
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
function deny(){throw Object.assign(Error('Signed local observation refused'),{code:'DATASET_LOCAL_OBSERVATION_REFUSED'});}
function keyPin(key){
  if(!(key instanceof crypto.KeyObject)||key.type!=='public'||key.asymmetricKeyType!=='ed25519')deny();
  return sha(key.export({type:'spki',format:'der'}));
}
function exactBytes(raw,max){
  if(!Buffer.isBuffer(raw)||raw.length<1||raw.length>max)deny();
  return Buffer.from(raw);
}
function b64(s,max){
  if(typeof s!=='string'||s.length>Math.ceil(max*4/3)||!/^[A-Za-z0-9_-]+$/u.test(s))deny();
  const b=Buffer.from(s,'base64url');
  if(!b.length||b.length>max||b.toString('base64url')!==s)deny();
  return b;
}
export function verifySignedLocalObservation({raw,ticket,issuerPublicKey,observerPublicKey,authorization,now=Date.now()}={}){
  try{
    const a=authorization;
    if(!a||a.mode!=='hosted-dataset-local-observation'||a.v!==1||!Number.isSafeInteger(now)||
       !Number.isSafeInteger(a.notBefore)||!Number.isSafeInteger(a.expiresAt)||
       a.notBefore<=0||a.expiresAt<=a.notBefore||a.expiresAt>Math.floor(Number.MAX_SAFE_INTEGER/1000)||
       a.expiresAt-a.notBefore>900||now<a.notBefore*1000||now>=a.expiresAt*1000||
       ![a.observationAuthorizationSha256,a.reconcilerBaseSha256,a.ticketSha256,a.challenge,a.assemblerSha256,a.observerKeySha256,a.claimIssuerKeySha256]
         .every(x=>typeof x==='string'&&HEX.test(x))||
       ![a.reservationId,a.storageServiceId,a.storageGenerationId,a.snapshotId].every(x=>typeof x==='string'&&UUID.test(x))||
       new Set([a.reservationId,a.storageServiceId,a.storageGenerationId,a.snapshotId]).size!==4)deny();
    const issuerPin=keyPin(issuerPublicKey),observerPin=keyPin(observerPublicKey);
    if(issuerPin!==a.claimIssuerKeySha256||observerPin!==a.observerKeySha256||issuerPin===observerPin)deny();
    const proof=verifyExpiredScopedDatasetClaim(ticket,issuerPublicKey,a.providerOrigin,now);
    if(proof.reservationId!==a.reservationId||proof.sha256.toString('hex')!==a.ticketSha256)deny();
    const bytes=exactBytes(raw,20000),envelope=JSON.parse(bytes.toString('utf8'));
    if(!envelope||Object.getPrototypeOf(envelope)!==Object.prototype||
       Object.keys(envelope).length!==5||!['observation','signature','event','seal','registration'].every(k=>Object.hasOwn(envelope,k))||
       !bytes.equals(Buffer.from(JSON.stringify(envelope))))deny();
    const e=b64(envelope.event,4096),z=b64(envelope.seal,4096),r=b64(envelope.registration,4096);
    const fields=envelope.observation;
    if(!Array.isArray(fields)||fields.length!==18)deny();
    const observed=fields[17];
    if(!Number.isSafeInteger(observed)||observed<ticket.claim.expiresAtMs||
       observed<a.notBefore*1000||observed>=a.expiresAt*1000||observed>now)deny();
    const local=verifyNativeLocalEvent({event:e,seal:z,registration:r,ticket,issuerPublicKey,expected:a,now:observed});
    const expected=[1,'paper.dataset.local-observation.v1',a.reconcilerBaseSha256,a.providerOrigin,
      proof.dataset,a.reservationId,a.ticketSha256,a.assemblerSha256,a.storageServiceId,a.storageGenerationId,
      a.snapshotId,a.challenge,observerPin,sha(e),sha(z),sha(r),a.observationAuthorizationSha256,observed];
    if(JSON.stringify(fields)!==JSON.stringify(expected))deny();
    const sig=b64(envelope.signature,64);
    if(sig.length!==64||!crypto.verify(null,Buffer.concat([DOMAIN,Buffer.from(JSON.stringify(expected))]),observerPublicKey,sig))deny();
    return Object.freeze({...local,outcome:'signed_local_observation_verified',observationSha256:sha(bytes),
      snapshotId:a.snapshotId,challenge:a.challenge,observerKeySha256:observerPin,observerObservedAtMs:observed,
      observationAuthorizationSha256:a.observationAuthorizationSha256,
      independentCustodyCertified:false,storageCommitIndependentlyObserved:false,
      canonicalCompletionAuthorized:false,releaseAccepted:false});
  }catch{deny();}
}
