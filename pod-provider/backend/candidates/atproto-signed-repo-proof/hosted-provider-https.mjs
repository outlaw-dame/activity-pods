/** Nonactivated ordinary-provider RPC clients. No helper config, SQL pool,
 * signing private key, storage administrator or caller-provided destination.
 */
import peerChannel from '../../utils/paper-hosted-peer-channel.js';
import {makeHostedPeerClient} from './hosted-peer-https.mjs';
import {createHostedReserveRequest,verifyHostedReserveResponse,createHostedConsumeRequest,
  verifyHostedConsumeResponse} from './hosted-coordinator-protocol.mjs';
import {createHostedDatasetRequest,verifyHostedDatasetResponse} from './hosted-dataset-protocol.mjs';
function open(channel){
  const link=peerChannel.loadHostedPeerChannel(channel,'provider');
  const client=makeHostedPeerClient(channel,link.transport);
  const options=Object.freeze({secret:link.macKey,publicKey:link.publicKey,providerOrigin:link.providerOrigin});
  return {link,client,options};
}
export function openHostedProviderCoordinatorClient(){
  const {link,client,options}=open('coordinator');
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
  const {link,client,options}=open('dataset');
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
