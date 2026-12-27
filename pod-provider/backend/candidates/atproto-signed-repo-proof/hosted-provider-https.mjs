/** Nonactivated ordinary-provider RPC clients. No helper config, SQL pool,
 * signing private key, storage administrator or caller-provided destination.
 */
import peerChannel from '../../utils/paper-hosted-peer-channel.mts';
import {makeHostedPeerClient} from './hosted-peer-https.mjs';
import {createHostedReserveRequest,verifyHostedReserveResponse,createHostedConsumeRequest,
  verifyHostedConsumeResponse} from './hosted-coordinator-protocol.mjs';
import {createHostedDatasetRequest,verifyHostedDatasetResponse} from './hosted-dataset-protocol.mjs';
import {makeHostedProviderPrecompletion,assertDistinctPeerLinks} from './hosted-provider-precompletion.mjs';
function open(channel,link=peerChannel.loadHostedPeerChannel(channel,'provider')){
  const client=makeHostedPeerClient(channel,link.transport);
  const options=Object.freeze({secret:link.macKey,publicKey:link.publicKey,providerOrigin:link.providerOrigin});
  return {link,client,options};
}
export function openHostedProviderCoordinatorClient(){
  return coordinatorClient(open('coordinator'));
}
function coordinatorClient({link,client,options}){
  return Object.freeze({
    async reserve({grant,username,appClientId}={}){
      link.assertCurrent();
      const request=createHostedReserveRequest({grant,username,appClientId,...options});
      const response=await client.request('reserve',request);
      link.assertCurrent();
      return verifyHostedReserveResponse({request,response,...options});
    },
    async consume({ticket,admission}={}){
      link.assertCurrent();
      const request=createHostedConsumeRequest({ticket,admission,...options});
      const response=await client.request('consume',request);
      link.assertCurrent();
      return verifyHostedConsumeResponse({request,response,...options});
    },
    close:client.close
  });
}
export function openHostedProviderDatasetClient(){
  return datasetClient(open('dataset'));
}
function datasetClient({link,client,options}){
  return Object.freeze({
    async provision(ticket){
      link.assertCurrent();
      const request=createHostedDatasetRequest({ticket,...options});
      const response=await client.request('provision',request);
      link.assertCurrent();
      return verifyHostedDatasetResponse({request,response,...options});
    },
    close:client.close
  });
}

// Both independently signed links must belong to the exact same provider
// snapshot and issuer but have disjoint credentials and helper identities.
// No network request happens until BOTH channels are admitted.
export function openHostedProviderPrecompletionClient(){
  const coordinatorLink=peerChannel.loadHostedPeerChannel('coordinator','provider');
  const datasetLink=peerChannel.loadHostedPeerChannel('dataset','provider');
  const admit=()=>{
    coordinatorLink.assertCurrent();datasetLink.assertCurrent();
    assertDistinctPeerLinks(coordinatorLink.authorization,datasetLink.authorization);
  };
  admit();
  // Recheck the full pair at the transport's pre-transmission TLS boundary,
  // not only around awaits in the outer orchestration. A later withdrawal
  // cannot undo a request already dispatched.
  const guard=link=>Object.freeze({...link,assertCurrent:admit,
    transport:Object.freeze({...link.transport,assertCurrent:admit})});
  const coordinator=coordinatorClient(open('coordinator',guard(coordinatorLink)));
  try{
    const dataset=datasetClient(open('dataset',guard(datasetLink)));
    try{return makeHostedProviderPrecompletion({coordinator,dataset,admit});}
    catch(error){dataset.close();throw error;}
  }catch(error){coordinator.close();throw error;}
}
