/** Nonactivated operator-only composition. No listener, supplied ticket,
 * storage administration, account completion or general S3 client API.
 * The injected read-only archive transport still requires independent
 * live IAM, endpoint and custody qualification.
 */
import helper from '../../utils/paper-hosted-helper-config.js';
import {openHostedDatasetReconciliationReader} from './account-reservation-authority.mjs';
import {inspectAuthorizedDatasetCreationReceipt} from '../oauth-portable-s3-custody-readonly.mjs';
function deny(){throw Object.assign(Error('Hosted archive reconciliation refused'),{code:'HOSTED_ARCHIVE_RECONCILIATION_REFUSED'});}
function discard(value){try{value?.Body?.destroy?.();}catch{/* no credential or remote detail */}}
export async function observeHostedArchivedClaim({authorizationFile,witnessPublicKey,reader,commands}={}){
  let sql;
  try{
    if(typeof authorizationFile!=='string'||!reader||typeof reader.send!=='function')deny();
    const baseFile=process.env.PAPER_HELPER_AUTHORIZATION_FILE;
    const config=helper.loadHostedHelperConfig('dataset-reconciler');
    config.assertCurrent();
    sql=await openHostedDatasetReconciliationReader();
    config.assertCurrent();
    const ticket=await sql.recoverExpiredClaim();
    const pending=async()=>{
      config.assertCurrent();
      if((await sql.observeExpiredClaim(ticket)).outcome!=='pending_claim_observed')deny();
      config.assertCurrent();
    };
    await pending();
    const guardedReader=Object.freeze({async send(command,options){
      // The read-only SQL permit and exact signed config are revalidated
      // on both sides of every archive SDK operation. No SQL transaction
      // is held across remote IO; withdrawal cannot undo an already sent
      // read, but prevents subsequent requests and successful observation.
      await pending();
      if(options?.abortSignal?.aborted!==false)deny();
      const value=await reader.send(command,options);
      try{
        await pending();
        if(options.abortSignal.aborted)deny();
      }catch(error){discard(value);throw error;}
      return value;
    }});
    const result=await inspectAuthorizedDatasetCreationReceipt({authorizationFile,baseFile,ticket,
      issuerPublicKey:config.credentials.claimIssuerPublicKey,witnessPublicKey,reader:guardedReader,commands});
    await pending();
    return Object.freeze({...result,sqlPendingPermitVerified:true});
  }catch{deny();}
  finally{try{await sql?.close();}catch{deny();}}
}
