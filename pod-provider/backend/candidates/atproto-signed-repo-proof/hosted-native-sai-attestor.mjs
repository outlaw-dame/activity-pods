/** Nonactivated independent SAI attestation runtime. No ordinary broker,
 * raw pool, browser RPC, or fixture credential reader. The separately
 * scoped, read-only native storage composition is a required dependency.
 */
import crypto from 'node:crypto';
import {loadHostedProviderRoleConfig} from './hosted-provider-role-config.mjs';
import {openHostedNativeSql} from './account-reservation-authority.mjs';
import {openHostedNativeSaiReader} from './hosted-native-sai-reader.mjs';
import {hostedSpecialRightsEvidenceScope,queryHostedNativeSaiEvidence,verifyHostedNativeSaiEvidence} from './native-sai-pg-consent-attestor.mjs';
import manifest from '../hosted-sai-manifest.js';
import coordinator from '../../services/utils/atproto-account-coordinator-client.mts';
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const USER=/^claimtest-[a-z0-9]{8,24}$/u;
const READ_SCOPE='SELECT * FROM paper_account_reservation_proof.hosted_read_native_sai_scope($1,$2,$3,$4,$5,$6,$7)';
const PREPARE='SELECT paper_account_reservation_proof.hosted_prepare_native_sai($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) AS ok';
const COMMIT='SELECT paper_account_reservation_proof.hosted_commit_native_sai($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) AS ok';
function deny(){throw Object.assign(Error('Hosted native SAI evidence requires reconciliation'),{code:'HOSTED_SAI_ATTESTATION_REFUSED',retryable:false});}
export function loadHostedSaiAttestorConfig(){
  return loadHostedProviderRoleConfig({filenameKey:'PAPER_SAI_ATTESTOR_CONFIG_FILE',
    roles:{'sai-attestor':{login:'paper_atproto_consent_attestor_login',field:'postgresDsn'}}});
}
// Runtime callers cannot replace the evidence reader with a callback.
export async function openHostedSaiAttestor(...args){
  if(args.length!==0)deny();
  const config=loadHostedSaiAttestorConfig();
  const reader=openHostedNativeSaiReader({appClientId:config.appClientId});
  try{return await openAttestor(config,reader.readNativeSai,reader.close);}
  catch(error){await reader.close();throw error;}
}
// Fault injection is only for the isolated integration harness. Do not
// install this composition as a runtime service or expose it over RPC.
export async function openHostedSaiAttestorForProof({fixtureOnly,readNativeSai}={}){
  if(fixtureOnly!==true||typeof readNativeSai!=='function')deny();
  return openAttestor(loadHostedSaiAttestorConfig(),readNativeSai,async()=>{});
}
async function openAttestor(config,readNativeSai,closeReader){
  const provider=config.authorization.origins.provider,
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
          const manifestBytes=JSON.stringify(snapshot.manifest);
          const scopeArgs=Object.freeze([provider+'/provider',appScope,app,reservationId,operationId,ownerWebId,manifestBytes]);
          const readScope=async()=>{
            admit();
            const result=await connection.query(READ_SCOPE,scopeArgs);
            admit();
            const row=result.rows[0];
            if(result.rowCount!==1||typeof row?.registration_uri!=='string'||
              !row.registration_uri.startsWith(ownerWebId+'/')||
              !UUID.test(row.storage_service_id||'')||!UUID.test(row.storage_generation_id||'')||
              row.storage_service_id===row.storage_generation_id)deny();
            return Object.freeze({registrationUri:row.registration_uri,storageServiceId:row.storage_service_id,
              storageGenerationId:row.storage_generation_id});
          };
          const original=await readScope();
          const query=queryHostedNativeSaiEvidence(evidenceScope);
          const inspect=async()=>{
            // A callback retained from the first read must never become
            // valid again when a second read starts.
            let activeRead=true;
            const current=async()=>{
              if(!activeRead)deny();
              const next=await readScope();
              if(!activeRead||next.registrationUri!==original.registrationUri||
                next.storageServiceId!==original.storageServiceId||
                next.storageGenerationId!==original.storageGenerationId)deny();
              return true;
            };
            const request=Object.freeze({dataset,ownerWebId,reservationId,operationId,...original,
              assertCurrent:current,query});
            try{
              await current();
              const rows=await readNativeSai(request);
              await current();
              const evidence=verifyHostedNativeSaiEvidence(rows,evidenceScope);
              if(evidence.registration!==original.registrationUri)deny();
              return evidence;
            }finally{activeRead=false;}
          };
          const before=await inspect();
          const args=Object.freeze([provider+'/provider',appScope,app,reservationId,operationId,ownerWebId,
            before.registration,before.grant,manifestBytes,Buffer.from(before.digest),original.storageServiceId,original.storageGenerationId]);
          // SQL preflight is non-mutating. Both native reads must agree
          // before the final, transactional activation + confirmation.
          const first=await connection.query(PREPARE,args);
          if(first.rowCount!==1||first.rows[0]?.ok!==true)deny();
          const after=await inspect();
          if(before.registration!==after.registration||before.grant!==after.grant||
            !crypto.timingSafeEqual(before.digest,after.digest))deny();
          // Re-admit immediately before final CAS. The SQL transaction still
          // owns activation; this read admission is not an atomic cross-store fence.
          const last=await readScope();
          if(last.registrationUri!==original.registrationUri||last.storageServiceId!==original.storageServiceId||
            last.storageGenerationId!==original.storageGenerationId)deny();
          const final=await connection.query(COMMIT,args);
          admit();
          if(final.rowCount!==1||final.rows[0]?.ok!==true)deny();
          return Object.freeze({registrationUri:after.registration,grantUri:after.grant,
            evidenceSha256:after.digest.toString('hex'),status:'evidence_only',productionReady:false});
        }catch{deny();}finally{active--;}
      },
      async close(){if(!closed){closed=true;try{await closeReader();}finally{await connection.close();}}}
    });
  }catch{closed=true;await connection?.close();deny();}
}
