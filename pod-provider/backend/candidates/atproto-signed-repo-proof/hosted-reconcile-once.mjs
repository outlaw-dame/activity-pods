/** One-shot operator-only SQL observation. No HTTP endpoint or storage IO. */
import {openHostedDatasetReconciliationReader} from './account-reservation-authority.mjs';
let reader;
try{
  if(process.argv.length!==2)throw Error('Reconciler arguments refused');
  reader=await openHostedDatasetReconciliationReader();
  const ticket=await reader.recoverExpiredClaim();
  const result=await reader.observeExpiredClaim(ticket);
  if(result.outcome!=='pending_claim_observed')throw Error('Observation refused');
  process.stdout.write('Historical pending claim observed; no completion authorized\n');
}catch{
  process.stderr.write('Hosted reconciliation observation refused\n');
  process.exitCode=1;
}finally{
  try{await reader?.close();}catch{process.exitCode=1;}
}
