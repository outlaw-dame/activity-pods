/** Nonactivated verification of independently witnessed dataset creation.
 * A valid signature and archive digest are necessary, not sufficient, for
 * production certification. This pure codec neither observes Jena, writes
 * receipts, changes the SQL ledger nor authorizes canonical completion.
 */
import crypto from 'node:crypto';
import {verifyScopedDatasetClaim} from './dataset-claim-codec.mjs';

const DOMAIN=Buffer.from('paper:dataset-creation-evidence:v1\0','utf8');
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const HEX=/^[0-9a-f]{64}$/u;
const FIELDS=Object.freeze(['v','kind','providerOrigin','dataset','ownerWebid','reservationId',
  'ticketSha256','assemblerSha256','storageServiceId','storageGenerationId','storageEventId',
  'storageEventSha256','committedAtMs']);
const EXPECTED=Object.freeze(['providerOrigin','assemblerSha256','storageServiceId','storageGenerationId',
  'witnessKeySha256','receiptSha256']);
function deny(){
  throw Object.assign(Error('Independent dataset creation evidence refused'),{code:'DATASET_CREATION_EVIDENCE_REFUSED'});
}
function exact(value,fields){
  return value!==null&&typeof value==='object'&&Object.getPrototypeOf(value)===Object.prototype&&
    Object.keys(value).length===fields.length&&fields.every(k=>Object.hasOwn(value,k));
}
const matches=(value,pattern)=>typeof value==='string'&&pattern.test(value);
const digest=value=>crypto.createHash('sha256').update(value).digest('hex');
function keyDigest(key){
  if(!(key instanceof crypto.KeyObject)||key.type!=='public'||key.asymmetricKeyType!=='ed25519')deny();
  return digest(key.export({type:'spki',format:'der'}));
}
/**
 * expected is obtained from independently admitted deployment and immutable
 * exact-version readback, never from a signup request or storage response.
 * In particular receiptSha256 MUST be the out-of-band independently
 * qualified digest, not a digest computed from this same untrusted reply.
 * Storage generation identifies an independently observed data-store
 * generation; restoring/cloning a store must not reuse that identity.
 */
export function verifyDatasetCreationReceipt({raw,ticket,issuerPublicKey,witnessPublicKey,expected,now=Date.now()}={}){
  try{
    if(typeof raw!=='string'||Buffer.byteLength(raw,'utf8')>4096||
       !exact(expected,EXPECTED)||!Number.isSafeInteger(now)||now<=0||
       !matches(expected.assemblerSha256,HEX)||!matches(expected.storageServiceId,UUID)||
       !matches(expected.storageGenerationId,UUID)||!matches(expected.witnessKeySha256,HEX)||
       !matches(expected.receiptSha256,HEX)||digest(raw)!==expected.receiptSha256)deny();
    const witnessDigest=keyDigest(witnessPublicKey);
    if(witnessDigest!==expected.witnessKeySha256||witnessDigest===keyDigest(issuerPublicKey))deny();
    const envelope=JSON.parse(raw);
    if(!exact(envelope,['receipt','signature'])||JSON.stringify(envelope)!==raw||
       !exact(envelope.receipt,FIELDS)||!matches(envelope.signature,/^[A-Za-z0-9_-]{86}$/u))deny();
    const r=envelope.receipt;
    if(r.v!==1||r.kind!=='paper.dataset.creation.v1'||r.providerOrigin!==expected.providerOrigin||
       r.assemblerSha256!==expected.assemblerSha256||r.storageServiceId!==expected.storageServiceId||
       r.storageGenerationId!==expected.storageGenerationId||!matches(r.storageEventId,UUID)||
       !matches(r.storageEventSha256,HEX)||!matches(r.ticketSha256,HEX)||
       !Number.isSafeInteger(r.committedAtMs)||r.committedAtMs<=0||r.committedAtMs>now)deny();
    const sig=Buffer.from(envelope.signature,'base64url');
    const signed=Buffer.concat([DOMAIN,Buffer.from(JSON.stringify(FIELDS.map(k=>r[k])),'utf8')]);
    if(sig.length!==64||sig.toString('base64url')!==envelope.signature||
       !crypto.verify(null,signed,witnessPublicKey,sig))deny();
    // Historical verification at the independently signed commit instant
    // ONLY. This never turns an expired provisioning claim back into a
    // live capability, and never substitutes for the current SQL permit.
    const claim=verifyScopedDatasetClaim(ticket,issuerPublicKey,expected.providerOrigin,r.committedAtMs);
    if(ticket.claim.nonce!==claim.reservationId||r.committedAtMs<ticket.claim.issuedAtMs||
       r.reservationId!==claim.reservationId||r.dataset!==claim.dataset||r.ownerWebid!==claim.ownerWebid||
       r.ticketSha256!==claim.sha256.toString('hex'))deny();
    return Object.freeze({outcome:'historical_receipt_verified',receiptSha256:expected.receiptSha256,
      reservationId:claim.reservationId,storageGenerationId:r.storageGenerationId,storageEventSha256:r.storageEventSha256});
  }catch{deny();}
}
