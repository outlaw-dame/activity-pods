/** Nonactivated provider-owned continuation. The HTTP signup fuse stays
 * closed; only a service-owned, scoped SQL connection may call this code.
 * Use the same authenticated request preparation as the original signup.
 * A historical dataset receipt is not an authentication credential.
 */
import crypto from 'node:crypto';
import {createRequire} from 'node:module';
import coordinator from '../../services/utils/atproto-account-coordinator-client.js';
import signup from '../../services/utils/atproto-account-coordinated-signup.js';
import mode from '../../utils/paper-release-mode.js';
const require=createRequire(import.meta.url);
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const HEX=/^[a-f0-9]{64}$/u;
const KEY=/^[A-Za-z0-9._:-]{8,128}$/u;
const USER=/^claimtest-[a-z0-9]{8,24}$/u;
const match=(v,p)=>typeof v==='string'&&p.test(v);
function deny(){throw Object.assign(Error('Hosted native account requires reconciliation'),{code:'HOSTED_NATIVE_ACCOUNT_RECONCILIATION_REQUIRED',retryable:false});}
function exact(value,keys){return value&&Object.getPrototypeOf(value)===Object.prototype&&Object.keys(value).length===keys.length&&keys.every(k=>Object.hasOwn(value,k));}
function scopeHash(provider,app,key){return crypto.createHash('sha256').update('activitypods:account-reservation:key:v1\0')
  .update(provider).update('\0').update(app).update('\0').update(key).digest();}
function validateGrant(g,app,username){
  if(g?.allowed!==true||g.approvedApp!==true||g.verifiedUser!==true||
     g.capabilityId!=='provider.account.provisioning'||g.appClientId!==app||
     g.username!==username||!match(g.idempotencyKey,KEY)||!match(g.requestFingerprint,HEX))deny();
  return [g.idempotencyKey,g.requestFingerprint];
}
// Reuse the lock-selected bcrypt used by the actual SemApps auth package,
// not a second credential format or new dependency. Never truncate a
// password silently; bcrypt accepts at most 72 UTF-8 bytes.
export async function hashNativeSignupPassword(password){
  if(typeof password!=='string'||password.length<8||Buffer.byteLength(password,'utf8')>72||password.includes('\0'))deny();
  const bcrypt=createRequire(require.resolve('@semapps/auth'))('bcrypt');
  const hashed=await bcrypt.hash(password,10);
  if(!/^\$2[aby]\$10\$[./A-Za-z0-9]{53}$/u.test(hashed))deny();
  return hashed;
}
// Service-owned fixed SQL capability. No arbitrary SQL, exposed raw pool,
// raw credential result, historical ticket consumption or retry.
export function makeHostedNativeAccountWriter({query,admit,providerOrigin,appClientId}={}){
  if(typeof query!=='function'||typeof admit!=='function')deny();
  const origin=new URL(providerOrigin),app=new URL(appClientId);
  if(origin.protocol!=='https:'||origin.origin!==providerOrigin||app.protocol!=='https:'||
     app.href!==appClientId||app.username||app.password||app.hash)deny();
  const provider=providerOrigin+'/provider',appScope=coordinator.appScopeForClientId(appClientId);
  return Object.freeze({async create({grant,settlement,username,email,hashedPassword}={}){
    try{
      admit();
      if(!match(username,USER)||typeof email!=='string'||email.length>254||
         email!==email.trim()||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/u.test(email)||
         !match(hashedPassword,/^\$2[aby]\$(10|11|12|13|14)\$[./A-Za-z0-9]{53}$/u)||
         !exact(settlement,['reservationId','receiptSha256','qualificationSha256'])||
         !match(settlement.reservationId,UUID)||!match(settlement.receiptSha256,HEX)||!match(settlement.qualificationSha256,HEX))deny();
      const [key,fp]=validateGrant(grant,appClientId,username);
      const result=await query('SELECT paper_account_reservation_proof.hosted_create_native_account($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS id',
        [provider,appScope,scopeHash(provider,appScope,key),Buffer.from(fp,'hex'),settlement.reservationId,
          Buffer.from(settlement.receiptSha256,'hex'),Buffer.from(settlement.qualificationSha256,'hex'),
          username,email,hashedPassword]);
      admit();
      if(result.rowCount!==1||!match(result.rows[0]?.id,UUID))deny();
      return Object.freeze({outcome:'native_account_reserved',accountUri:'urn:AuthAccount:'+result.rows[0].id,
        reservationId:settlement.reservationId});
    }catch{deny();}
  }});
}
// The provider prepares the exact normalized account snapshot and
// authenticates a freshly supplied challenge at each asynchronous boundary.
// The settlement must come from the service's trusted reconciliation
// lookup, NOT an HTTP request. This is not registered as a Moleculer action.
export function makeHostedNativeAccountContinuation({writer,admit}={}){
  if(typeof writer?.create!=='function'||typeof admit!=='function')deny();
  return async function continueSignup({ctx,api,settlement}={}){
    try{
      if(!mode.isHostedStaging())deny();
      admit();
      const trustedSettlement=structuredClone(settlement);
      const {accountParams,appClientId,authorize}=signup.prepareCoordinatedSignupGrant({ctx,api});
      const {username,email,password}=accountParams;
      const initial=validateGrant(await authorize(),appClientId,username);
      admit();
      const hashedPassword=await hashNativeSignupPassword(password);
      admit();
      const grant=await authorize();
      if(JSON.stringify(validateGrant(grant,appClientId,username))!==JSON.stringify(initial))deny();
      admit();
      const result=await writer.create({grant,settlement:trustedSettlement,username,email,hashedPassword});
      admit();
      if(JSON.stringify(validateGrant(await authorize(),appClientId,username))!==JSON.stringify(initial))deny();
      admit();
      return result;
    }catch{deny();}
  };
}
