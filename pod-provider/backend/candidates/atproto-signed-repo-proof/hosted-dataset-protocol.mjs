/** Nonactivated application-level dataset administration protocol.
 * Only a trusted service may construct the request. The existing one-use
 * PostgreSQL claim and pinned storage adapter remain the mutation authority.
 * No listener, raw credentials, caller-selected endpoint or account success.
 */
import crypto from 'node:crypto';
import wire from '../../services/utils/atproto-account-coordinator-client.mts';
import {digest,exact,matches,makeEnvelopeCodec} from './hosted-rpc-codec.mjs';
import {verifyScopedDatasetClaim} from './dataset-claim-codec.mjs';

const REQUEST=['version','ticket','issuedAtMs','nonce'];
const RESPONSE=['outcome','observation','reservationId','ticketSha256','requestSha256','nonce'];
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const OBSERVATIONS=Object.freeze(['not_found','present_active','present_inactive']);
const MAX_AGE_MS=30000;
function refuse(){
  const error=Error('Hosted dataset administration requires reconciliation');
  error.code='HOSTED_DATASET_RPC_RECONCILIATION_REQUIRED';throw error;
}
const {decode,envelope}=makeEnvelopeCodec(refuse);
function verify(message,publicKey,providerOrigin,now){
  if(!exact(message,REQUEST)||message.version!==1||
     !Number.isSafeInteger(now)||!Number.isSafeInteger(message.issuedAtMs)||
     Math.abs(now-message.issuedAtMs)>MAX_AGE_MS||!matches(message.nonce,UUID))refuse();
  const proof=verifyScopedDatasetClaim(message.ticket,publicKey,providerOrigin,now);
  if(message.ticket.claim.nonce!==proof.reservationId)refuse();
  return proof;
}
export function createHostedDatasetRequest({ticket,secret,publicKey,providerOrigin,now=Date.now()}={}){
  const message={version:1,ticket,issuedAtMs:now,nonce:crypto.randomUUID()};
  verify(message,publicKey,providerOrigin,now);
  return envelope(message,secret,'hosted-dataset-provision');
}
export function verifyHostedDatasetResponse({request,response,secret,publicKey,providerOrigin,now=Date.now()}={}){
  const message=decode(request,secret,'hosted-dataset-provision');
  const proof=verify(message,publicKey,providerOrigin,now);
  const value=decode(response,secret,'hosted-dataset-provision-response');
  if(!exact(value,RESPONSE)||value.outcome!=='reconcile_required'||
     !OBSERVATIONS.includes(value.observation)||value.reservationId!==proof.reservationId||
     value.ticketSha256!==proof.sha256.toString('hex')||
     value.requestSha256!==digest(request.raw)||value.nonce!==message.nonce)refuse();
  // Return only nonauthorizing observation, never fixture 'created' semantics.
  return Object.freeze({outcome:value.outcome,observation:value.observation});
}
export function makeHostedDatasetProtocol({secret,publicKey,providerOrigin,provisioner,admit}={}){
  wire.parseSecret(secret);
  if(typeof provisioner?.provision!=='function'||typeof admit!=='function')refuse();
  let active=0;
  return async function handleRequest(request){
    if(active>=4)refuse();
    active++;
    try{
      admit();
      const message=decode(request,secret,'hosted-dataset-provision');
      const proof=verify(message,publicKey,providerOrigin,Date.now());
      const requestSha256=digest(request.raw);
      const ticket=Object.freeze({claim:Object.freeze({...message.ticket.claim}),signature:message.ticket.signature});
      const result=await provisioner.provision(ticket);
      admit();
      verify(message,publicKey,providerOrigin,Date.now());
      if(!exact(result,['outcome','observation'])||result.outcome!=='reconcile_required'||
         !OBSERVATIONS.includes(result.observation))refuse();
      return envelope({outcome:result.outcome,observation:result.observation,
        reservationId:proof.reservationId,ticketSha256:proof.sha256.toString('hex'),
        requestSha256,nonce:message.nonce},secret,'hosted-dataset-provision-response');
    }catch{throw Object.assign(Error('Hosted dataset administration requires reconciliation'),
      {code:'HOSTED_DATASET_RPC_RECONCILIATION_REQUIRED'});}
    finally{active--;}
  };
}
