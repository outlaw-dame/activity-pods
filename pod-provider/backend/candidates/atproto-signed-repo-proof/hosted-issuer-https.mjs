/** Nonactivated coordinator-to-issuer wrapper. */
import configLoader from '../../utils/paper-hosted-helper-config.mts';
import transportLoader from '../../utils/paper-hosted-helper-transport.mts';
import { createHostedIssuerRequest, verifyHostedIssuerResponse } from './hosted-claim-issuer-protocol.mjs';
import {listenHostedPeer,makeHostedPeerClient} from './hosted-peer-https.mjs';
function unavailable(){
  return Object.assign(Error('Hosted issuer transport unavailable'),{code:'HOSTED_ISSUER_TRANSPORT_UNAVAILABLE'});
}
export async function listenHostedIssuer(transport,authority){
  try{return await listenHostedPeer('issuer',transport,{issue:request=>authority.handleRequest(request)});}
  catch{throw unavailable();}
}
// Only the coordinator's signed role can make an issuer request. No arbitrary
// destinations, redirects, caller-provided MAC key, or automatic retries.
export function openHostedIssuerClient() {
  const config = configLoader.loadHostedHelperConfig('coordinator');
  return makeHostedIssuerClient(config);
}

// Service-local composition with one verified configuration snapshot.
export function makeHostedIssuerClient(config, transport = transportLoader.loadHostedHelperTransport(config)) {
  if (config.authorization.role !== 'coordinator' || transport.role !== 'coordinator') throw unavailable();
  config.assertCurrent();
  transport.assertCurrent();
  const client=makeHostedPeerClient('issuer',transport);
  return Object.freeze({
    async issue(fence,dataset) {
      try {
        config.assertCurrent();
        const request = createHostedIssuerRequest({
          fence,dataset,secret:config.credentials.issuerMacKey
        });
        const response = await client.request('issue',request);
        transport.assertCurrent();
        return verifyHostedIssuerResponse({request,response,
          secret:config.credentials.issuerMacKey,publicKey:config.credentials.claimIssuerPublicKey,
          providerOrigin:config.authorization.origins.provider});
      } catch { throw unavailable(); }
    },
    close() { client.close(); }
  });
}
