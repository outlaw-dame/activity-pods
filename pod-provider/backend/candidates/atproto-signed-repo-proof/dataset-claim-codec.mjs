/** Pure ticket codec: no credential loading, SQL authority, or runtime admission. */
import crypto from 'node:crypto';

const AUDIENCE='urn:activitypods:dataset-admin:v1';
const DOMAIN=Buffer.from('activitypods:dataset-admin:claim:v1\0','utf8');
const DATASET=/^claimtest-[a-z0-9]{8,24}$/u;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const KEYS=Object.freeze([
  'version','issuer','audience','dataset','ownerWebid',
  'reservationId','nonce','issuedAtMs','expiresAtMs'
]);
function fail(code='DATASET_ADMIN_CLAIM_REFUSED',httpStatus=403){
  const error=new Error('Pre-account dataset provisioning refused');
  error.code=code;error.httpStatus=httpStatus;throw error;
}
function object(x,keys){
  if(!x||typeof x!=='object'||Array.isArray(x)||
     Object.getPrototypeOf(x)!==Object.prototype||
     Object.keys(x).length!==keys.length||
     keys.some(k=>!Object.hasOwn(x,k)))fail();
}
function canonical(c,now,providerOrigin){
  let url;
  try { url = new URL(providerOrigin); } catch { fail(); }
  if (url.protocol !== 'https:' || url.origin !== providerOrigin || !Number.isSafeInteger(now)) fail();
  object(c,KEYS);
  if(c.version!==1||c.issuer!==providerOrigin+'/provider'||c.audience!==AUDIENCE||
     typeof c.dataset!=='string'||!DATASET.test(c.dataset)||
     c.ownerWebid!==providerOrigin+'/'+c.dataset||
     typeof c.reservationId!=='string'||!UUID.test(c.reservationId)||
     typeof c.nonce!=='string'||!UUID.test(c.nonce)||
     !Number.isSafeInteger(c.issuedAtMs)||
     !Number.isSafeInteger(c.expiresAtMs)||
     c.expiresAtMs-c.issuedAtMs<1000||
     c.expiresAtMs-c.issuedAtMs>120000||
     c.issuedAtMs-now>30000||now-c.issuedAtMs>120000||
     now>=c.expiresAtMs)fail();
  // Deterministic field ordering; signed bytes do not depend on JSON
  // property order, whitespace, escaping choices or duplicate JSON keys.
  return Buffer.concat([DOMAIN,Buffer.from(
    JSON.stringify(KEYS.map(k=>c[k])),'utf8')]);
}
export function signScopedDatasetClaim(claim,privateKey,providerOrigin,now=Date.now()){
  if (!(privateKey instanceof crypto.KeyObject) || privateKey.type !== 'private' ||
      privateKey.asymmetricKeyType !== 'ed25519') fail('DATASET_ADMIN_SIGNER_NOT_RELEASED');
  const bytes=canonical(claim,now,providerOrigin);
  const signature=crypto.sign(null,bytes,privateKey).toString('base64url');
  return Object.freeze({claim:Object.freeze({...claim}),signature});
}
export function verifyScopedDatasetClaim(ticket,publicKey,providerOrigin,now=Date.now()){
  if (!(publicKey instanceof crypto.KeyObject) || publicKey.type !== 'public' ||
      publicKey.asymmetricKeyType !== 'ed25519') fail('DATASET_ADMIN_ISSUER_INVALID');
  object(ticket,['claim','signature']);
  const bytes=canonical(ticket.claim,now,providerOrigin);
  if(typeof ticket.signature!=='string'||
     !/^[A-Za-z0-9_-]{86}$/u.test(ticket.signature))fail();
  const sig=Buffer.from(ticket.signature,'base64url');
  if(sig.length!==64||sig.toString('base64url')!==ticket.signature||
     !crypto.verify(null,bytes,publicKey,sig))fail('DATASET_ADMIN_SIGNATURE_INVALID');
  return Object.freeze({
    dataset:ticket.claim.dataset,ownerWebid:ticket.claim.ownerWebid,
    reservationId:ticket.claim.reservationId,
    sha256:crypto.createHash('sha256').update(bytes).update(sig).digest()
  });
}

// Historical signature verification ONLY. No mutation path may use this
// helper as a replacement for live verification; SQL independently checks
// expiry, the exact permit and the original pending claim.
export function verifyExpiredScopedDatasetClaim(ticket,publicKey,providerOrigin,now=Date.now()){
  object(ticket,['claim','signature']);
  object(ticket.claim,KEYS);
  const expiry=ticket.claim.expiresAtMs;
  if(!Number.isSafeInteger(now)||!Number.isSafeInteger(expiry)||expiry<=0||now<expiry)fail();
  const proof=verifyScopedDatasetClaim(ticket,publicKey,providerOrigin,expiry-1);
  if(ticket.claim.nonce!==proof.reservationId)fail();
  return proof;
}
