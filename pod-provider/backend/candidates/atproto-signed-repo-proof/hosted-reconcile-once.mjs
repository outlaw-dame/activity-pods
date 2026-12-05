/** One-shot operator-only SQL observation. No HTTP endpoint or storage IO. */
import mode from '../../utils/paper-release-mode.js';
import {openHostedDatasetReconciliationReader} from './account-reservation-authority.mjs';
let reader;
try{
  if(process.argv.length!==3)throw Error('Ticket file required');
  const ticket=JSON.parse(mode.readOwnerOnlyFile(process.argv[2]));
  reader=await openHostedDatasetReconciliationReader();
  const result=await reader.observeExpiredClaim(ticket);
  if(result.outcome!=='pending_claim_observed')throw Error('Observation refused');
  process.stdout.write('Historical pending claim observed; no completion authorized\n');
}catch{
  process.stderr.write('Hosted reconciliation observation refused\n');
  process.exitCode=1;
}finally{
  try{await reader?.close();}catch{process.exitCode=1;}
}
