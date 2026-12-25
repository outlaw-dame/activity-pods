/** Nonactivated service-local precompletion orchestration. The caller must
 * obtain a fresh provider-authenticated grant through a trusted callback.
 * No HTTP route, browser enrollment, account creation or completion.
 */
import wire from '../../services/utils/atproto-account-coordinator-client.mts';
const USERNAME=/^claimtest-[a-z0-9]{8,24}$/u;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const HEX=/^[a-f0-9]{64}$/u;
const KEY=/^[A-Za-z0-9._:-]{8,128}$/u;
const OBSERVATIONS=['not_found','present_active','present_inactive'];
function deny(){throw Object.assign(Error('Hosted precompletion requires reconciliation'),{code:'HOSTED_PRECOMPLETION_RECONCILIATION_REQUIRED'});}
export function assertDistinctPeerLinks(a,b){
  if(a?.channel!=='coordinator'||b?.channel!=='dataset'||a.projectId!==b.projectId||
     a.environmentId!==b.environmentId||a.providerOrigin!==b.providerOrigin||
     a.provider.serviceId!==b.provider.serviceId||a.provider.domain!==b.provider.domain||
     a.provider.baseSha256!==b.provider.baseSha256||a.claimIssuerKeySha256!==b.claimIssuerKeySha256||
     a.helper.serviceId===b.helper.serviceId||a.helper.domain===b.helper.domain||a.macSha256===b.macSha256)deny();
  const pins=[a.caSha256,b.caSha256,a.provider.certSha256,a.helper.certSha256,b.provider.certSha256,b.helper.certSha256];
  if(pins.some(pin=>typeof pin!=='string'||!HEX.test(pin))||new Set(pins).size!==pins.length)deny();
}
function grantBinding(grant,username,appClientId){
  if(grant?.allowed!==true||grant.approvedApp!==true||grant.verifiedUser!==true||
     grant.capabilityId!=='provider.account.provisioning'||grant.appClientId!==appClientId||
     grant.username!==username||typeof grant.idempotencyKey!=='string'||!KEY.test(grant.idempotencyKey)||
     typeof grant.requestFingerprint!=='string'||!HEX.test(grant.requestFingerprint)||
     !Number.isInteger(grant.dailyLimit)||grant.dailyLimit<1||grant.dailyLimit>100000||
     ['solid','activitypub','atproto'].some(protocol=>grant.requestedProtocols?.[protocol]!==true))deny();
  // Only minimal protocol authority crosses to the peer, not a password,
  // email, challenge, bearer, profile or other request metadata.
  return Object.freeze({allowed:true,approvedApp:true,verifiedUser:true,capabilityId:grant.capabilityId,
    appClientId,username,idempotencyKey:grant.idempotencyKey,requestFingerprint:grant.requestFingerprint,dailyLimit:grant.dailyLimit});
}
export function makeHostedProviderPrecompletion({coordinator,dataset,admit}={}){
  if(typeof coordinator?.reserve!=='function'||typeof coordinator?.consume!=='function'||
     typeof coordinator?.close!=='function'||typeof dataset?.provision!=='function'||
     typeof dataset?.close!=='function'||typeof admit!=='function')deny();
  let active=0,closed=false;
  const current=()=>{if(closed)deny();admit();};
  return Object.freeze({
    async prepare({username,appClientId,authorize}={}){
      if(closed||active>=4||typeof username!=='string'||!USERNAME.test(username)||
         typeof authorize!=='function')deny();
      active++;
      try{
        current();
        const appScope=wire.appScopeForClientId(appClientId);
        const first=grantBinding(await authorize(),username,appClientId);
        current();
        const snapshot=JSON.stringify(first);
        const recheck=async()=>{
          current();
          const next=grantBinding(await authorize(),username,appClientId);
          current();
          if(JSON.stringify(next)!==snapshot)deny();
        };
        const receipt=await coordinator.reserve({grant:first,username,appClientId});
        current();
        const a=receipt?.admission,ticket=receipt?.ticket;
        if(a?.appScope!==appScope||a.username!==username||a.idempotencyKey!==first.idempotencyKey||
           a.requestFingerprint!==first.requestFingerprint||typeof a.reservationId!=='string'||!UUID.test(a.reservationId)||
           ticket?.claim?.reservationId!==a.reservationId||ticket.claim.dataset!==username)deny();
        // No new idempotency key or automatic retry after possible dispatch.
        await recheck();
        const claimed=await coordinator.consume(receipt);
        current();
        if(claimed?.admitted!==true)deny();
        await recheck();
        const observation=await dataset.provision(ticket);
        current();
        if(observation?.outcome!=='reconcile_required'||!OBSERVATIONS.includes(observation.observation))deny();
        await recheck();
        // Internal observation only; not a WebID/DID, consent, 201, token or
        // permission to invoke unified-account.create.
        return Object.freeze({outcome:'reconcile_required',observation:observation.observation,
          reservationId:a.reservationId});
      }catch{deny();}
      finally{active--;}
    },
    close(){if(closed)return;closed=true;try{coordinator.close();}finally{dataset.close();}}
  });
}
