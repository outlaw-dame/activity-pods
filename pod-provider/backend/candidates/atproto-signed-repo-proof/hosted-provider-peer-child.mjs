/** Disposable isolated provider process for the real mTLS proof only. */
import mode from '../../utils/paper-release-mode.mts';
import {openHostedProviderCoordinatorClient,openHostedProviderDatasetClient} from './hosted-provider-https.mjs';
if(!process.send||process.argv.length!==4)throw Error('Disposable IPC proof required');
mode._resetForTests({trustedKeys:[process.argv[2]]});
let client,busy=false;
try{
  const channel=process.argv[3];
  if(channel==='coordinator')client=openHostedProviderCoordinatorClient();
  else if(channel==='dataset')client=openHostedProviderDatasetClient();
  else throw Error('Unexpected channel');
  process.on('disconnect',()=>client.close());
  process.on('message',async message=>{
    if(busy||!['reserve','consume','provision'].includes(message?.operation))return;
    busy=true;
    try{
      const value=await client[message.operation](message.input);
      process.send?.({type:'result',ok:true,value});
    }catch{process.send?.({type:'result',ok:false});}
    finally{busy=false;}
  });
  process.send({type:'ready',ok:true});
}catch{process.send({type:'ready',ok:false});process.disconnect();process.exitCode=1;}
