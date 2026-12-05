/**
 * Transport-neutral authenticated issuer protocol. No listener or network
 * destination is created here. The isolated issuer uses a fixed signing
 * authority; coordinator requests cannot supply signing keys or timestamps
 * for the ticket itself.
 */
import crypto from 'node:crypto';
import wire from '../../services/utils/atproto-account-coordinator-client.js';
import { verifyScopedDatasetClaim } from './dataset-claim-codec.mjs';

const REQUEST = ['version','fence','dataset','issuedAtMs','nonce'];
const FENCE = ['appClientId','idempotencyKey','reservationId','fenceToken'];
const RESPONSE = ['ticket','requestSha256','nonce'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const HASH = /^[a-f0-9]{64}$/u;
const KEY = /^[A-Za-z0-9._:-]{8,128}$/u;
const DATASET = /^claimtest-[a-z0-9]{8,24}$/u;
const digest = raw => crypto.createHash('sha256').update(raw,'utf8').digest('hex');

function refuse() {
  const error = new Error('Hosted claim issuer request refused');
  error.code = 'HOSTED_CLAIM_ISSUER_DENIED';
  throw error;
}
function exact(value, keys) {
  return value !== null && typeof value === 'object' &&
    Object.getPrototypeOf(value) === Object.prototype &&
    Object.keys(value).length === keys.length &&
    keys.every((key,index)=>Object.keys(value)[index]===key);
}
function matches(value, pattern) {
  return typeof value === 'string' && pattern.test(value);
}
function decode(envelope, secret, domain) {
  if (!exact(envelope,['raw','mac']) || typeof envelope.raw !== 'string' ||
      Buffer.byteLength(envelope.raw,'utf8') > 2048 ||
      !wire.verifyMac(secret,domain,envelope.raw,envelope.mac)) refuse();
  let value;
  try { value=JSON.parse(envelope.raw); } catch { refuse(); }
  // Reject duplicate keys, alternate encodings and unreviewed fields.
  if (JSON.stringify(value)!==envelope.raw) refuse();
  return value;
}
function validateRequest(message, now) {
  if (!exact(message,REQUEST) || message.version!==1 ||
      !exact(message.fence,FENCE) ||
      !matches(message.fence.appClientId,HASH) ||
      !matches(message.fence.idempotencyKey,KEY) ||
      !matches(message.fence.reservationId,UUID) ||
      !matches(message.fence.fenceToken,UUID) ||
      !matches(message.dataset,DATASET) ||
      !Number.isSafeInteger(now) || !Number.isSafeInteger(message.issuedAtMs) ||
      Math.abs(now-message.issuedAtMs)>30000 || !matches(message.nonce,UUID)) refuse();
  return message;
}
function envelope(value,secret,domain) {
  const raw=JSON.stringify(value);
  if (Buffer.byteLength(raw,'utf8')>2048) refuse();
  return Object.freeze({raw,mac:wire.computeMac(secret,domain,raw)});
}
export function createHostedIssuerRequest({fence,dataset,secret,now=Date.now()}={}) {
  return envelope(validateRequest({version:1,fence,dataset,
    issuedAtMs:now,nonce:crypto.randomUUID()},now),secret,'hosted-issuer');
}

// This function verifies both the service MAC and the actual Ed25519 ticket.
// A response for an earlier request cannot authorize a later request, even
// when both refer to the same deterministic reservation ticket.
export function verifyHostedIssuerResponse({request,response,secret,publicKey,providerOrigin,now=Date.now()}={}) {
  const sent=validateRequest(decode(request,secret,'hosted-issuer'),now);
  const value=decode(response,secret,'hosted-issuer-response');
  if (!exact(value,RESPONSE) || value.requestSha256!==digest(request.raw) ||
      value.nonce!==sent.nonce) refuse();
  const verified=verifyScopedDatasetClaim(value.ticket,publicKey,providerOrigin,now);
  if (verified.dataset!==sent.dataset ||
      verified.reservationId!==sent.fence.reservationId ||
      value.ticket.claim.nonce!==sent.fence.reservationId) refuse();
  return Object.freeze({claim:Object.freeze({...value.ticket.claim}),signature:value.ticket.signature});
}

// Internal composition boundary. Admission and the signing operation are
// supplied only by the role-isolated factory, not by a network caller.
export function makeHostedIssuerProtocol({secret,admit,issue}={}) {
  wire.parseSecret(secret);
  return async function handleRequest(request) {
    admit();
    const message=validateRequest(decode(request,secret,'hosted-issuer'),Date.now());
    const requestSha256=digest(request.raw);
    const ticket=await issue(message.fence,message.dataset);
    admit();
    validateRequest(message,Date.now());
    return envelope({ticket,requestSha256,nonce:message.nonce},secret,'hosted-issuer-response');
  };
}
