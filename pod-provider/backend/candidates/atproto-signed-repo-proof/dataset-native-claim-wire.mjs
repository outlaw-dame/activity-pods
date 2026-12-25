/** Nonactivated canonical wire encoder. No HTTP dispatch, SQL or storage authority. */
import crypto from 'node:crypto';
import {verifyScopedDatasetClaimMaterial} from './dataset-claim-codec.mjs';
const sha=value=>crypto.createHash('sha256').update(value).digest('hex');
function deny(){throw Object.assign(Error('Native dataset claim wire refused'),{code:'DATASET_NATIVE_CLAIM_WIRE_REFUSED'});}
export function encodeNativeDatasetClaim({ticket,issuerPublicKey,providerOrigin,issuerKeySha256,
  template,templateSha256,now=Date.now()}={}){
  try{
    if(typeof providerOrigin!=='string'||
       !/^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.up\.railway\.app$/u.test(providerOrigin)||
       !(issuerPublicKey instanceof crypto.KeyObject)||issuerPublicKey.type!=='public'||
       issuerPublicKey.asymmetricKeyType!=='ed25519'||
       sha(issuerPublicKey.export({type:'spki',format:'der'}))!==issuerKeySha256||
       typeof template!=='string'||Buffer.byteLength(template)>16384||!template.includes('{dataset}')||
       sha(template)!==templateSha256||Buffer.from(template).toString('utf8')!==template)deny();
    const material=verifyScopedDatasetClaimMaterial(ticket,issuerPublicKey,providerOrigin,now);
    if(ticket.claim.nonce!==material.proof.reservationId||ticket.claim.issuedAtMs>now||
       material.payload.length>2048)deny();
    const body=template.replaceAll('{dataset}',material.proof.dataset);
    if(Buffer.byteLength(body)>16384)deny();
    return Object.freeze({dataset:material.proof.dataset,ticketSha256:material.proof.sha256.toString('hex'),
      assemblerSha256:sha(body),body,headers:Object.freeze({
        'x-paper-claim-payload':material.payload.toString('base64url'),
        'x-paper-claim-signature':material.signature.toString('base64url'),
        'content-type':'text/turtle','content-length':String(Buffer.byteLength(body))
      })});
  }catch{deny();}
}
