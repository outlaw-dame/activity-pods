/** Read-only operator composition. No observer signing key or storage credentials.
 * The supplied envelope is untrusted until checked against current operator
 * authorization, the original SQL-retained ticket and the observer public key.
 */
import helper from '../../utils/paper-hosted-helper-config.js';
import mode from '../../utils/paper-release-mode.js';
import {openHostedDatasetReconciliationReader} from './account-reservation-authority.mjs';
import {verifySignedLocalObservation} from './dataset-signed-local-observation.mjs';
function deny(){throw Object.assign(Error('Hosted local observation refused'),{code:'HOSTED_LOCAL_OBSERVATION_REFUSED'});}
export async function observeHostedLocalEvidence({authorizationFile,raw,observerPublicKey}={}){
  let sql;
  try{
    if(typeof authorizationFile!=='string'||!Buffer.isBuffer(raw)||raw.length<1||raw.length>20000)deny();
    const bytes=Buffer.from(raw),baseFile=process.env.PAPER_HELPER_AUTHORIZATION_FILE;
    const config=helper.loadHostedHelperConfig('dataset-reconciler');
    const baseText=mode.readOwnerOnlyFile(baseFile),observationText=mode.readOwnerOnlyFile(authorizationFile);
    const admit=()=>{
      config.assertCurrent();
      if(process.env.PAPER_HELPER_AUTHORIZATION_FILE!==baseFile||
        mode.readOwnerOnlyFile(baseFile)!==baseText||mode.readOwnerOnlyFile(authorizationFile)!==observationText)deny();
      return mode.hostedLocalObservationAuthorization(observationText,baseText);
    };
    admit();
    sql=await openHostedDatasetReconciliationReader();
    admit();
    const ticket=await sql.recoverExpiredClaim();
    const pending=async()=>{
      admit();
      if((await sql.observeExpiredClaim(ticket)).outcome!=='pending_claim_observed')deny();
      return admit();
    };
    const authorization=await pending();
    const result=verifySignedLocalObservation({raw:bytes,ticket,issuerPublicKey:config.credentials.claimIssuerPublicKey,
      observerPublicKey,authorization});
    await pending();
    await sql.close();sql=undefined;
    admit();
    return Object.freeze({...result,sqlPendingPermitVerified:true,operatorObservationAuthorizationVerified:true});
  }catch{deny();}
  finally{try{await sql?.close();}catch{deny();}}
}
