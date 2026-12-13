/** Nonactivated provider/coordinator application protocol. No listener,
 * endpoint, transport or public signup registration. A provider must
 * authenticate the actual app and user before constructing a request.
 */
import crypto from 'node:crypto';
import wire from '../../services/utils/atproto-account-coordinator-client.mts';
import { digest, exact, matches, makeEnvelopeCodec } from './hosted-rpc-codec.mjs';
import { verifyScopedDatasetClaim } from './dataset-claim-codec.mjs';

const HASH=/^[a-f0-9]{64}$/u;
const USERNAME=/^claimtest-[a-z0-9]{8,24}$/u;
const KEY=/^[A-Za-z0-9._:-]{8,128}$/u;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const ADMISSION=['appScope','username','idempotencyKey','requestFingerprint','reservationId'];
const CONSUME=['version',...ADMISSION,'ticket','issuedAtMs','nonce'];
function refuse(){
  const error=Error('Hosted account coordination requires reconciliation');
  error.code='HOSTED_COORDINATOR_RECONCILIATION_REQUIRED';throw error;
}
const {decode,envelope}=makeEnvelopeCodec(refuse);
function admissionValid(a){
  return exact(a,ADMISSION)&&matches(a.appScope,HASH)&&matches(a.username,USERNAME)&&
    matches(a.idempotencyKey,KEY)&&matches(a.requestFingerprint,HASH)&&matches(a.reservationId,UUID);
}
function validateReserve(m,now){
  if(!m||!matches(m.appScope,HASH)||!matches(m.username,USERNAME)||
     !matches(m.idempotencyKey,KEY)||!matches(m.requestFingerprint,HASH)||!Number.isSafeInteger(now))refuse();
  wire.validateMessage(m,now);
  return m;
}
function bindTicket(ticket,a,publicKey,providerOrigin,now){
  const p=verifyScopedDatasetClaim(ticket,publicKey,providerOrigin,now);
  if(p.dataset!==a.username||p.reservationId!==a.reservationId||
     ticket.claim.nonce!==a.reservationId)refuse();
  return Object.freeze({claim:Object.freeze({...ticket.claim}),signature:ticket.signature});
}
function validateConsume(m,publicKey,providerOrigin,now){
  if(!exact(m,CONSUME)||m.version!==1||!Number.isSafeInteger(now)||!Number.isSafeInteger(m.issuedAtMs)||
     Math.abs(now-m.issuedAtMs)>30000||!matches(m.nonce,UUID))refuse();
  const a=Object.fromEntries(ADMISSION.map(k=>[k,m[k]]));
  if(!admissionValid(a))refuse();
  bindTicket(m.ticket,a,publicKey,providerOrigin,now);
  return m;
}
export function createHostedReserveRequest({grant,username,appClientId,secret,now=Date.now()}={}){
  if(!grant||grant.allowed!==true||grant.approvedApp!==true||grant.verifiedUser!==true||
     grant.capabilityId!=='provider.account.provisioning'||grant.appClientId!==appClientId||
     grant.username!==username)refuse();
  const message=validateReserve({version:1,appScope:wire.appScopeForClientId(appClientId),username,
    idempotencyKey:grant.idempotencyKey,requestFingerprint:grant.requestFingerprint,
    dailyLimit:grant.dailyLimit,issuedAtMs:now,nonce:crypto.randomUUID()},now);
  return envelope(message,secret,'hosted-reserve');
}
export function verifyHostedReserveResponse({request,response,secret,publicKey,providerOrigin,now=Date.now()}={}){
  const m=validateReserve(decode(request,secret,'hosted-reserve'),now);
  const value=decode(response,secret,'hosted-reserve-response');
  if(!exact(value,['ticket','admission','requestSha256','nonce'])||value.requestSha256!==digest(request.raw)||
     value.nonce!==m.nonce||!admissionValid(value.admission)||
     ADMISSION.slice(0,4).some(k=>value.admission[k]!==m[k]))refuse();
  const ticket=bindTicket(value.ticket,value.admission,publicKey,providerOrigin,now);
  return Object.freeze({ticket,admission:Object.freeze({...value.admission})});
}
export function createHostedConsumeRequest({ticket,admission,secret,publicKey,providerOrigin,now=Date.now()}={}){
  if(!admissionValid(admission))refuse();
  return envelope(validateConsume({version:1,...admission,ticket,issuedAtMs:now,nonce:crypto.randomUUID()},
    publicKey,providerOrigin,now),secret,'hosted-consume');
}
export function verifyHostedConsumeResponse({request,response,secret,publicKey,providerOrigin,now=Date.now()}={}){
  const m=validateConsume(decode(request,secret,'hosted-consume'),publicKey,providerOrigin,now);
  const value=decode(response,secret,'hosted-consume-response');
  if(!exact(value,['admitted','requestSha256','reservationId','nonce'])||value.admitted!==true||
     value.requestSha256!==digest(request.raw)||value.reservationId!==m.reservationId||value.nonce!==m.nonce)refuse();
  return Object.freeze({admitted:true});
}
// Internal composition only: authority and issue are service-owned capabilities,
// never request parameters. Existing SQL fences are the replay protection.
export function makeHostedCoordinatorProtocol({secret,publicKey,providerOrigin,authority,issue,admit,canonicalAdmission}={}){
  wire.parseSecret(secret);
  // The legacy observation-only fixture may omit canonicalAdmission. The
  // integrated schema independently refuses an unfenced claim/lease. Only
  // a service-owned instance of the existing journal admission may bind it.
  if(canonicalAdmission!==undefined&&typeof canonicalAdmission?.admit!=='function')refuse();
  const bindCanonical=canonicalAdmission?.admit?.bind(canonicalAdmission);
  return Object.freeze({
    async reserve(request){
      admit();
      const m=validateReserve(decode(request,secret,'hosted-reserve'),Date.now());
      const requestSha256=digest(request.raw);
      const first=await authority.reserve({appClientId:m.appScope,username:m.username,
        idempotencyKey:m.idempotencyKey,requestFingerprint:m.requestFingerprint,dailyLimit:m.dailyLimit});
      admit();validateReserve(m,Date.now());
      if(first?.outcome!=='reserved'||!matches(first.reservationId,UUID)||!matches(first.fenceToken,UUID))refuse();
      const fence={appClientId:m.appScope,idempotencyKey:m.idempotencyKey,
        reservationId:first.reservationId,fenceToken:first.fenceToken};
      if(await authority.startSideEffects(fence)!==true)refuse();
      admit();validateReserve(m,Date.now());
      const admission={appScope:m.appScope,username:m.username,idempotencyKey:m.idempotencyKey,
        requestFingerprint:m.requestFingerprint,reservationId:first.reservationId};
      // The issuer's canonical lease check requires the v4 journal to be
      // bound and fenced BEFORE it can sign the first dataset ticket.
      // Do not defer this until provider consume or create a second account.
      if(bindCanonical){
        const linked=await bindCanonical(Object.freeze({...admission}));
        admit();validateReserve(m,Date.now());
        if(!matches(linked?.accountId,UUID)||!matches(linked?.operationId,UUID))refuse();
      }
      const issued=await issue(fence,m.username);
      admit();validateReserve(m,Date.now());
      const ticket=bindTicket(issued,admission,publicKey,providerOrigin,Date.now());
      return envelope({ticket,admission,requestSha256,nonce:m.nonce},secret,'hosted-reserve-response');
    },
    async consume(request){
      admit();
      const m=validateConsume(decode(request,secret,'hosted-consume'),publicKey,providerOrigin,Date.now());
      const requestSha256=digest(request.raw);
      const claimed=await authority.claimSignup({appClientId:m.appScope,username:m.username,
        idempotencyKey:m.idempotencyKey,requestFingerprint:m.requestFingerprint,reservationId:m.reservationId});
      admit();validateConsume(m,publicKey,providerOrigin,Date.now());
      if(claimed!==true)refuse();
      return envelope({admitted:true,requestSha256,reservationId:m.reservationId,nonce:m.nonce},
        secret,'hosted-consume-response');
    }
  });
}
