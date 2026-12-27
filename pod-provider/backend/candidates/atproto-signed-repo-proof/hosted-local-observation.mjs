/** Read-only operator composition. No observer signing key or storage credentials.
 * The supplied envelope is untrusted until checked against current operator
 * authorization, the original SQL-retained ticket and the observer public key.
 */
import helper from '../../utils/paper-hosted-helper-config.mts';
import mode from '../../utils/paper-release-mode.mts';
import {openHostedDatasetReconciliationReader} from './account-reservation-authority.mjs';
import {verifySignedLocalObservation} from './dataset-signed-local-observation.mjs';
import {verifySignedSnapshotAcquisition} from './dataset-signed-snapshot-acquisition.mjs';
function deny(){throw Object.assign(Error('Hosted local observation refused'),{code:'HOSTED_LOCAL_OBSERVATION_REFUSED'});}
async function observe({authorizationFile,raw,observerPublicKey,acquisition}={}){
  let sql;
  try{
    if(typeof authorizationFile!=='string'||!Buffer.isBuffer(raw)||raw.length<1||raw.length>20000)deny();
    const bytes=Buffer.from(raw),baseFile=process.env.PAPER_HELPER_AUTHORIZATION_FILE;
    let acquisitionText,manifest,statement,acquirerPublicKey,acquisitionFile;
    if(acquisition!==undefined){
      ({authorizationFile:acquisitionFile,acquirerPublicKey}=acquisition);
      if(typeof acquisitionFile!=='string'||!Buffer.isBuffer(acquisition.manifest)||
         acquisition.manifest.length<1||acquisition.manifest.length>65536||
         !Buffer.isBuffer(acquisition.statement)||acquisition.statement.length<1||acquisition.statement.length>4096)deny();
      manifest=Buffer.from(acquisition.manifest);statement=Buffer.from(acquisition.statement);
      acquisitionText=mode.readOwnerOnlyFile(acquisitionFile);
    }
    const config=helper.loadHostedHelperConfig('dataset-reconciler');
    const baseText=mode.readOwnerOnlyFile(baseFile),observationText=mode.readOwnerOnlyFile(authorizationFile);
    const admit=()=>{
      config.assertCurrent();
      if(process.env.PAPER_HELPER_AUTHORIZATION_FILE!==baseFile||
        mode.readOwnerOnlyFile(baseFile)!==baseText||mode.readOwnerOnlyFile(authorizationFile)!==observationText)deny();
      if(acquisition!==undefined){
        if(mode.readOwnerOnlyFile(acquisitionFile)!==acquisitionText)deny();
        return mode.hostedSnapshotAcquisitionAuthorization(acquisitionText,observationText,baseText);
      }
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
    const result=acquisition===undefined?
      verifySignedLocalObservation({raw:bytes,ticket,issuerPublicKey:config.credentials.claimIssuerPublicKey,
        observerPublicKey,authorization}):
      verifySignedSnapshotAcquisition({baseText,observationText,acquisitionText,manifest,statement,
        rawObservation:bytes,ticket,issuerPublicKey:config.credentials.claimIssuerPublicKey,observerPublicKey,acquirerPublicKey});
    await pending();
    await sql.close();sql=undefined;
    admit();
    return Object.freeze({...result,sqlPendingPermitVerified:true,operatorObservationAuthorizationVerified:true});
  }catch{deny();}
  finally{try{await sql?.close();}catch{deny();}}
}

export async function observeHostedLocalEvidence({authorizationFile,raw,observerPublicKey}={}){
  return observe({authorizationFile,raw,observerPublicKey});
}
export async function observeHostedSnapshotEvidence({authorizationFile,raw,observerPublicKey,
  acquisitionAuthorizationFile,manifest,statement,acquirerPublicKey}={}){
  return observe({authorizationFile,raw,observerPublicKey,acquisition:{
    authorizationFile:acquisitionAuthorizationFile,manifest,statement,acquirerPublicKey}});
}
