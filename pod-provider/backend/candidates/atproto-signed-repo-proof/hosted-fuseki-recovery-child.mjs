/** Disposable subprocess fixture only. No network listener or shipped service. */
import { openHostedDatasetProvisioner } from './account-reservation-authority.mjs';
import mode from '../../utils/paper-release-mode.mts';

if (!process.send || process.argv.length!==3) throw Error('Disposable IPC proof required');
// Public synthetic trust key only. No operator private key in the child.
mode._resetForTests({trustedKeys:[process.argv[2]]});
let service, busy=false;
try {
  service=await openHostedDatasetProvisioner();
  process.on('disconnect',()=>{void service.close();});
  process.on('message',async message=>{
    if(busy || message?.type!=='provision') return;
    busy=true;
    try {
      const value=await service.provision(message.ticket);
      process.send?.({type:'result',ok:true,value});
    } catch(error) {
      process.send?.({type:'result',ok:false,code:error?.code==='HOSTED_DATASET_RECONCILIATION_REQUIRED'
        ? error.code:'PROOF_REQUEST_REFUSED'});
    } finally {busy=false;}
  });
  process.send({type:'ready',ok:true});
} catch {
  process.send({type:'ready',ok:false});
  process.disconnect();
  process.exitCode=1;
}
