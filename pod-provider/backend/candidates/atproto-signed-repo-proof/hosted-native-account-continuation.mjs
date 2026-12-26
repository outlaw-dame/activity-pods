/** Nonactivated provider-owned continuation. The HTTP signup fuse stays
 * closed; only a service-owned, scoped SQL connection may call this code.
 * Use the same authenticated request preparation as the original signup.
 * A historical dataset receipt is not an authentication credential.
 */
import crypto from 'node:crypto';
import {createRequire} from 'node:module';
import coordinator from '../../services/utils/atproto-account-coordinator-client.mts';
import signup from '../../services/utils/atproto-account-coordinated-signup.mts';
import mode from '../../utils/paper-release-mode.mts';
import identity from '../../services/utils/signup-identity-provisioning.mts';
import {openHostedNativePodData} from './hosted-native-pod-data.mjs';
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
  function boundArgs({grant,settlement,username,email}={}){
    admit();
    if(!match(username,USER)||typeof email!=='string'||email.length>254||
       email!==email.trim()||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/u.test(email)||
       !exact(settlement,['reservationId','receiptSha256','qualificationSha256'])||
       !match(settlement.reservationId,UUID)||!match(settlement.receiptSha256,HEX)||!match(settlement.qualificationSha256,HEX))deny();
    const [key,fp]=validateGrant(grant,appClientId,username);
    return [provider,appScope,scopeHash(provider,appScope,key),Buffer.from(fp,'hex'),settlement.reservationId,
      Buffer.from(settlement.receiptSha256,'hex'),Buffer.from(settlement.qualificationSha256,'hex'),username,email];
  }
  function outcome(result,reservationId){
    admit();
    if(result.rowCount!==1||!match(result.rows[0]?.id,UUID))deny();
    return Object.freeze({outcome:'native_account_reserved',accountUri:'urn:AuthAccount:'+result.rows[0].id,reservationId});
  }
  return Object.freeze({async create(input){
    try{
      const args=boundArgs(input);
      if(!match(input.hashedPassword,/^\$2[aby]\$(10|11|12|13|14)\$[./A-Za-z0-9]{53}$/u))deny();
      const result=await query('SELECT paper_account_reservation_proof.hosted_create_native_account($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS id',
        [...args,input.hashedPassword]);
      return outcome(result,args[4]);
    }catch{deny();}
  },async recover(input){
    try{
      const args=boundArgs(input);
      const result=await query('SELECT paper_account_reservation_proof.hosted_recover_native_account($1,$2,$3,$4,$5,$6,$7,$8,$9) AS id',args);
      return outcome(result,args[4]);
    }catch{deny();}
  }});
}
// The provider prepares the exact normalized account snapshot and
// authenticates a freshly supplied challenge at each asynchronous boundary.
// The settlement must come from the service's trusted reconciliation
// lookup, NOT an HTTP request. This is not registered as a Moleculer action.
export function makeHostedNativeAccountContinuation({writer,admit,recoveryOnly=false}={}){
  if(typeof writer?.[recoveryOnly?'recover':'create']!=='function'||typeof admit!=='function')deny();
  return async function continueSignup({ctx,api,settlement}={}){
    try{
      if(!mode.isHostedStaging())deny();
      admit();
      const trustedSettlement=structuredClone(settlement);
      const {accountParams,appClientId,authorize}=signup.prepareCoordinatedSignupGrant({ctx,api});
      const {username,email,password}=accountParams;
      const initial=validateGrant(await authorize(),appClientId,username);
      admit();
      // Recovery is explicitly selected by the trusted provider, never a
      // fallback after an uncertain create or a client-controlled flag.
      // Original request HMAC already binds the password; no bcrypt readback.
      const hashedPassword=recoveryOnly?undefined:await hashNativeSignupPassword(password);
      admit();
      const grant=await authorize();
      if(JSON.stringify(validateGrant(grant,appClientId,username))!==JSON.stringify(initial))deny();
      admit();
      const result=recoveryOnly
        ? await writer.recover({grant,settlement:trustedSettlement,username,email})
        : await writer.create({grant,settlement:trustedSettlement,username,email,hashedPassword});
      admit();
      if(JSON.stringify(validateGrant(await authorize(),appClientId,username))!==JSON.stringify(initial))deny();
      admit();
      return result;
    }catch{deny();}
  };
}

// One-shot scope is private to this process, never an RPC parameter or
// reusable browser token. Every SQL function independently rechecks scope.
export function makeHostedNativeIdentityWriter({query,admit,providerOrigin,appClientId}={}){
  if(typeof query!=='function'||typeof admit!=='function')deny();
  const origin=new URL(providerOrigin),app=new URL(appClientId);
  if(origin.protocol!=='https:'||origin.origin!==providerOrigin||app.protocol!=='https:'||
     app.href!==appClientId||app.username||app.password||app.hash)deny();
  const provider=providerOrigin+'/provider',appScope=coordinator.appScopeForClientId(appClientId);
  return Object.freeze({async lookupPendingOwner(input={}){
    try{
      admit();
      const {webId,username,reservationId,operationId,tokenHash,origin}=input;
      if(!match(username,USER)||webId!==providerOrigin+'/'+username)deny();
      const pre=exact(input,['webId','username','reservationId'])&&match(reservationId,UUID);
      const consent=exact(input,['webId','username','operationId','tokenHash','origin'])&&match(operationId,UUID)&&
        Buffer.isBuffer(tokenHash)&&tokenHash.length===32&&typeof origin==='string'&&new URL(origin).origin===origin&&
        new URL(origin).protocol==='https:';
      if(!pre&&!consent)deny();
      const result=await query('SELECT * FROM paper_account_reservation_proof.hosted_pending_enrollment_owner($1,$2,$3,$4,$5,$6,$7,$8,$9)',
        [provider,appScope,appClientId,pre?reservationId:null,consent?operationId:null,
          consent?Buffer.from(tokenHash):null,consent?origin:null,webId,username]);
      admit();
      const row=result.rows[0];
      if(result.rowCount!==1||!match(row?.reservation_id,UUID)||row.webid!==webId||row.username!==username||
        (pre&&row.reservation_id!==reservationId))deny();
      return Object.freeze({signupReservationId:row.reservation_id,webId,username});
    }catch{deny();}
  },async openRegistrationStorage(input={}){
    try{
      admit();
      const {webId,username,reservationId,operationId,tokenHash,origin}=input;
      if(!exact(input,['webId','username','reservationId','operationId','tokenHash','origin'])||
        !match(username,USER)||webId!==providerOrigin+'/'+username||!match(reservationId,UUID)||
        !match(operationId,UUID)||!Buffer.isBuffer(tokenHash)||tokenHash.length!==32||
        typeof origin!=='string'||new URL(origin).origin!==origin||origin!==app.origin)deny();
      const args=[provider,appScope,appClientId,reservationId,operationId,Buffer.from(tokenHash),origin,webId,username];
      let closed=false;
      const currentStorage=async(scope={})=>{
        admit();
        if(closed||!exact(scope,['reservationId','ownerWebId','storageServiceId','storageGenerationId'])||
           scope.reservationId!==reservationId||scope.ownerWebId!==webId||!match(scope.storageServiceId,UUID)||
           !match(scope.storageGenerationId,UUID)||scope.storageServiceId===scope.storageGenerationId)deny();
        const result=await query('SELECT paper_account_reservation_proof.hosted_native_registration_storage_current($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) AS ok',
          [...args,scope.storageServiceId,scope.storageGenerationId]);
        admit();if(closed||result.rowCount!==1||result.rows[0]?.ok!==true)deny();return true;
      };
      return Object.freeze({reservationId,expectedWebId:webId,accountData:Object.freeze({username}),
        currentStorage,close(){closed=true;}});
    }catch{deny();}
  },async bindAndBeginEnrollment(input={}){
    try{
      admit();
      const {reservationId,webId,username,did,handle,pds,rootCid,rev,enrollment}=input;
      if(!exact(input,['reservationId','webId','username','did','handle','pds','rootCid','rev','enrollment'])||
        !match(reservationId,UUID)||!match(username,USER)||webId!==providerOrigin+'/'+username||
        !match(did,/^did:plc:[a-z2-7]{24}$/u)||typeof handle!=='string'||handle.length>244||
        !/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/u.test(handle)||
        pds!==providerOrigin||!match(rootCid,/^bafy[a-z2-7]{1,124}$/u)||
        !match(rev,/^[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}$/u)||
        !exact(enrollment,['tokenHash','csrfHash','origin','returnUri','requirements']))deny();
      const {tokenHash,csrfHash,origin,returnUri,requirements}=enrollment;
      if(!Buffer.isBuffer(tokenHash)||tokenHash.length!==32||!Buffer.isBuffer(csrfHash)||csrfHash.length!==32||
        ![providerOrigin,app.origin].includes(origin)||typeof returnUri!=='string'||returnUri.length>2048||
        new URL(returnUri).origin!==app.origin||new URL(returnUri).href!==returnUri||
        new URL(returnUri).username||new URL(returnUri).password||new URL(returnUri).hash||
        !requirements||Object.getPrototypeOf(requirements)!==Object.prototype)deny();
      const encoded=JSON.stringify(requirements);
      if(Buffer.byteLength(encoded)>32768)deny();
      const result=await query('SELECT paper_account_reservation_proof.hosted_bind_and_begin_enrollment($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) AS ok',
        [provider,appScope,appClientId,reservationId,webId,username,did,handle,pds,rootCid,rev,
          Buffer.from(tokenHash),Buffer.from(csrfHash),origin,returnUri,encoded]);
      admit();
      if(result.rowCount!==1||result.rows[0]?.ok!==true)deny();
      return true;
    }catch{deny();}
  },async claim({grant,native}={}){
    try{
      admit();
      if(!exact(native,['outcome','accountUri','reservationId'])||native.outcome!=='native_account_reserved'||
        !match(native.reservationId,UUID)||typeof native.accountUri!=='string'||
        !native.accountUri.startsWith('urn:AuthAccount:')||!match(native.accountUri.slice(16),UUID)||
        !match(grant?.username,USER))deny();
      const username=grant.username,expectedWebId=providerOrigin+'/'+username;
      const [key,fp]=validateGrant(grant,appClientId,username);
      const args=[provider,appScope,scopeHash(provider,appScope,key),Buffer.from(fp,'hex'),
        native.reservationId,native.accountUri.slice(16)];
      const result=await query('SELECT * FROM paper_account_reservation_proof.hosted_claim_native_identity($1,$2,$3,$4,$5,$6)',args);
      admit();
      const row=result.rows[0];
      if(result.rowCount!==1||row.username!==username||row.expected_webid!==expectedWebId||
         typeof row.email!=='string'||row.email.length>254)deny();
      const accountData=Object.freeze({'@id':native.accountUri,username,email:row.email});
      let attached=false;
      return Object.freeze({accountData,expectedWebId,reservationId:args[4],
        async currentStorage({reservationId,ownerWebId,storageServiceId,storageGenerationId}={}){
          admit();
          if(reservationId!==args[4]||ownerWebId!==expectedWebId||!match(storageServiceId,UUID)||
             !match(storageGenerationId,UUID)||storageServiceId===storageGenerationId)deny();
          const res=await query('SELECT paper_account_reservation_proof.hosted_native_identity_storage_current($1,$2,$3,$4,$5,$6,$7,$8) AS ok',
            [...args,storageServiceId,storageGenerationId]);
          admit();if(res.rowCount!==1||res.rows[0]?.ok!==true)deny();return true;
        },
        async current(){
          admit();
          const res=await query('SELECT paper_account_reservation_proof.hosted_native_identity_current($1,$2,$3,$4,$5,$6) AS ok',args);
          admit();if(res.rowCount!==1||res.rows[0]?.ok!==true)deny();
        },
        async attachWebId({accountUri,webId}={}){
          admit();if(attached||accountUri!==accountData['@id']||webId!==expectedWebId)deny();
          // Fence before dispatch, not after ACK. No retry on ambiguity.
          attached=true;
          const res=await query('SELECT paper_account_reservation_proof.hosted_attach_native_webid($1,$2,$3,$4,$5,$6,$7) AS ok',[...args,webId]);
          admit();if(res.rowCount!==1||res.rows[0]?.ok!==true)deny();
          return Object.freeze({...accountData,webId});
        }
      });
    }catch{deny();}
  }});
}

/** A service-local identity composition owns ALL nested native service
 * dispatch, including settings-dataset policy and awaited registration
 * listeners. This adapter is not the composition itself and exposes no
 * broker/RPC API. A missing composition must never select ordinary signup.
 */
export async function withHostedNativeIdentityScope({claim,storage,compose,checkpoint},run){
  let scope,closed=false;
  try{
    if(typeof compose!=='function'||typeof checkpoint!=='function'||typeof run!=='function'||
       typeof storage?.assertCurrent!=='function'||typeof storage.close!=='function'||
       !match(claim?.reservationId,UUID)||!match(claim?.accountData?.username,USER)||
       storage.settings?.mainDataset!==claim.accountData.username||
       typeof claim.expectedWebId!=='string')deny();
    const {username,email}=claim.accountData,owner=claim.expectedWebId;
    if(new URL(owner).pathname!=='/'+username)deny();
    const current=async()=>{
      if(closed)deny();await checkpoint();await storage.assertCurrent();if(closed)deny();
    };
    await current();
    scope=await compose(Object.freeze({reservationId:claim.reservationId,ownerWebId:owner,dataset:username,storage}));
    if(typeof scope?.call!=='function'||typeof scope?.emit!=='function'||typeof scope?.close!=='function')deny();
    await current();
    const allowed=new Set(['webid.createWebId','keys.container.waitForContainerCreation',
      'activitypub-provisioning.provisionForAccount','atproto-provisioning.provisionForAccount','auth.awaitBootstrapComplete']);
    const isolated=Object.freeze({
      meta:{skipObjectsWatcher:true},
      async call(action,params,opts){
        if(!allowed.has(action)||!params||typeof params!=='object'||Object.hasOwn(params,'dataset'))deny();
        if(action==='webid.createWebId'){
          if(params.nick!==username||opts?.meta?.isSignup!==true)deny();
        }else if(params.webId!==owner)deny();
        if(action.endsWith('provisionForAccount')&&params.canonicalAccountId!==owner)deny();
        if(action==='atproto-provisioning.provisionForAccount'&&params.activityPubActorId!==owner)deny();
        await current();
        // Never propagate browser metadata, caller timeouts, retries, node
        // selectors, or a transferable claim through Moleculer messages.
        const result=await scope.call(action,params,{
          timeout:action==='auth.awaitBootstrapComplete'?120000:30000,retries:0,
          meta:{skipObjectsWatcher:true,...(action==='webid.createWebId'?{isSignup:true}:{})}});
        await current();return result;
      },
      async emit(name,payload,opts){
        if(name!=='auth.registered'||payload?.webId!==owner||
           payload.accountData?.webId!==owner||payload.accountData?.username!==username||
           payload.profileData?.nick!==username||payload.profileData?.email!==email||
           opts?.meta?.dataset!==null||opts?.meta?.webId!==null)deny();
        await current();
        // The composition must execute/drain the native handlers locally.
        // A generic broker broadcast or a queue ACK is not sufficient.
        await scope.emit(name,payload,{meta:{webId:null,dataset:null}});
        await current();
      }
    });
    const result=await run(isolated,current);
    await current();return result;
  }finally{
    closed=true;
    // Revoke the transport first, then dispose/drain the local scope. Never
    // retry or undo ambiguous mutations; leave the SQL claim for reconciliation.
    try{await storage?.close?.();}finally{await scope?.close?.();}
  }
}

// Called only by an explicitly composed provider-local runtime, not by
// auth.signup, the public API, or Moleculer message parameters. Reuse the
// actual auth service methods/settings and original post-account sequence.
export function makeHostedIdentityContinuation({writer,admit,authService,composeNativeIdentity}={}){
  if(typeof writer?.claim!=='function'||typeof admit!=='function'||
     typeof authService?.pickWebIdData!=='function'||typeof authService?._waitForKeyContainerWithTimeout!=='function'||
     typeof authService?.broker?.call!=='function'||typeof composeNativeIdentity!=='function')deny();
  let active=0;
  return async function continueIdentity({ctx,api,native}={}){
    if(active>=4)deny();
    active++;
    try{
      if(!mode.isHostedStaging())deny();
      admit();
      const nativeSnapshot=structuredClone(native);
      const {accountParams,appClientId,authorize}=signup.prepareCoordinatedSignupGrant({ctx,api});
      const {username,email,profile}=accountParams;
      // Restrict profile fields to the same supported inputs as accounts.create.
      if(!match(username,USER)||typeof email!=='string'||!profile||
         typeof profile.displayName!=='string'||profile.displayName.length>256||
         !Object.keys(profile).every(k=>['displayName','summary'].includes(k))||
         (profile.summary!==undefined&&(typeof profile.summary!=='string'||profile.summary.length>4096))||
         !authService.settings?.atproto?.autoProvisionOnSignup||authService.settings.atproto.didMethod!=='plc')deny();
      const initial=await authorize();
      const original=JSON.stringify(validateGrant(initial,appClientId,username));
      const reauthorize=async()=>{
        if(!mode.isHostedStaging())deny();
        admit();
        const current=await authorize();
        if(JSON.stringify(validateGrant(current,appClientId,username))!==original||
          ['solid','activitypub','atproto'].some(p=>current.requestedProtocols?.[p]!==true))deny();
        admit();
        return current;
      };
      // Moderation is a pre-claim policy check, not a native Pod write.
      // Every post-claim identity action uses only the scoped composition.
      await authService.broker.call('username-moderation.assertSafe',{username,flow:'signup',email},
        {meta:{},timeout:5000,retries:0});
      const grant=await reauthorize();
      const claimed=await writer.claim({grant,native:nativeSnapshot});
      if(claimed.accountData.username!==username||claimed.accountData.email!==email)deny();
      const storage=openHostedNativePodData({claim:claimed});
      const checkpoint=async()=>{await reauthorize();admit();};
      const result=await withHostedNativeIdentityScope({claim:claimed,storage,compose:composeNativeIdentity,checkpoint},
        (isolated,current)=>identity.provisionSignupIdentity.call(authService,isolated,{
          accountData:claimed.accountData,username,rest:{name:profile.displayName,...(profile.summary?{summary:profile.summary}:{})},
          coordinated:true,expectedWebId:claimed.expectedWebId,attachWebId:claimed.attachWebId,checkpoint:current
        }));
      return Object.freeze({outcome:'identity_provisioned_pending_consent',reservationId:nativeSnapshot.reservationId,
        webId:result.webId,activityPubActorId:result.activityPubActorId,activityPubHandle:result.activityPubHandle,
        atprotoDid:result.atprotoDid,atprotoHandle:result.atprotoHandle,atprotoPdsUrl:result.atprotoPdsUrl,
        atprotoRepoInitialized:result.atprotoRepoInitialized});
    }catch{deny();}
    finally{active--;}
  };
}
