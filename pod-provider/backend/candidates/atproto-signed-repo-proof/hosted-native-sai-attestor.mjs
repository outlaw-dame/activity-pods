/** Nonactivated independent SAI attestation runtime. No ordinary broker,
 * raw pool, browser RPC, or fixture credential reader. The separately
 * scoped, read-only native storage composition is a required dependency.
 */
import crypto from 'node:crypto';
import {loadHostedProviderRoleConfig} from './hosted-provider-role-config.mjs';
import {openHostedNativeSql} from './account-reservation-authority.mjs';
import {hostedSpecialRightsEvidenceScope,queryHostedNativeSaiEvidence,verifyHostedNativeSaiEvidence} from './native-sai-pg-consent-attestor.mjs';
import manifest from '../hosted-sai-manifest.js';
import coordinator from '../../services/utils/atproto-account-coordinator-client.js';
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const USER=/^claimtest-[a-z0-9]{8,24}$/u;
const PREPARE='SELECT paper_account_reservation_proof.hosted_prepare_native_sai($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS ok';
const COMMIT='SELECT paper_account_reservation_proof.hosted_commit_native_sai($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS ok';
function deny(){throw Object.assign(Error('Hosted native SAI evidence requires reconciliation'),{code:'HOSTED_SAI_ATTESTATION_REFUSED',retryable:false});}
export function loadHostedSaiAttestorConfig(){
  return loadHostedProviderRoleConfig({filenameKey:'PAPER_SAI_ATTESTOR_CONFIG_FILE',
    roles:{'sai-attestor':{login:'paper_atproto_consent_attestor_login',field:'postgresDsn'}}});
}
export async function openHostedSaiAttestor({readNativeSai}={}){
  if(typeof readNativeSai!=='function')deny();
  const config=loadHostedSaiAttestorConfig(),provider=config.authorization.origins.provider,
    app=config.appClientId,appScope=coordinator.appScopeForClientId(app);
  let closed=false,connection,active=0;
  const admit=()=>{if(closed)deny();config.assertCurrent();};
  try{
    connection=await openHostedNativeSql({authorization:config.authorization,assertCurrent:admit,
      postgres:config.settings['sai-attestor']},'sai-attestor');
    return Object.freeze({
      async attest(input={}){
        if(active>=2||!input||Object.getPrototypeOf(input)!==Object.prototype||
          Object.keys(input).sort().join()!=='acceptedAccessNeeds,acceptedSpecialRights,approval,dataset,operationId,ownerWebId,reservationId'||
          typeof input.dataset!=='string'||!USER.test(input.dataset)||input.ownerWebId!==provider+'/'+input.dataset||
          !UUID.test(input.reservationId||'')||!UUID.test(input.operationId||''))deny();
        active++;
        try{
          admit();
          const {dataset,ownerWebId,reservationId,operationId}=input;
          const snapshot=manifest.assertHostedGroupApproval(input.approval,{appUri:app,
            acceptedAccessNeeds:input.acceptedAccessNeeds,acceptedSpecialRights:input.acceptedSpecialRights});
          const evidenceScope=hostedSpecialRightsEvidenceScope({owner:ownerWebId,approval:snapshot,
            acceptedAccessNeeds:[],acceptedSpecialRights:snapshot.requirements.required});
          const request=Object.freeze({dataset,ownerWebId,reservationId,operationId,
            query:queryHostedNativeSaiEvidence(evidenceScope)});
          const inspect=async()=>{
            admit();
            const rows=await readNativeSai(request);
            admit();
            return verifyHostedNativeSaiEvidence(rows,evidenceScope);
          };
          const before=await inspect();
          const args=Object.freeze([provider+'/provider',appScope,app,reservationId,operationId,ownerWebId,
            before.registration,before.grant,JSON.stringify(snapshot.manifest),Buffer.from(before.digest)]);
          // SQL preflight is non-mutating. Both native reads must agree
          // before the final, transactional activation + confirmation.
          const first=await connection.query(PREPARE,args);
          if(first.rowCount!==1||first.rows[0]?.ok!==true)deny();
          const after=await inspect();
          if(before.registration!==after.registration||before.grant!==after.grant||
            !crypto.timingSafeEqual(before.digest,after.digest))deny();
          const final=await connection.query(COMMIT,args);
          admit();
          if(final.rowCount!==1||final.rows[0]?.ok!==true)deny();
          return Object.freeze({registrationUri:after.registration,grantUri:after.grant,
            evidenceSha256:after.digest.toString('hex'),status:'evidence_only',productionReady:false});
        }catch{deny();}finally{active--;}
      },
      async close(){if(!closed){closed=true;await connection.close();}}
    });
  }catch{closed=true;await connection?.close();deny();}
}
