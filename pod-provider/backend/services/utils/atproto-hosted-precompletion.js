'use strict';
// Process-local candidate, deliberately not registered as a Moleculer action
// or HTTP route until the independent creation/completion boundary exists.
const {isHostedStaging}=require('../../utils/paper-release-mode');
const {prepareCoordinatedSignupGrant}=require('./atproto-account-coordinated-signup');
function deny(){throw Object.assign(Error('Hosted precompletion unavailable'),{code:'HOSTED_PRECOMPLETION_UNAVAILABLE'});}
async function openHostedAccountPrecompletion(){
  if(!isHostedStaging())deny();
  const {openHostedProviderPrecompletionClient}=await import('../../candidates/atproto-signed-repo-proof/hosted-provider-https.mjs');
  if(!isHostedStaging())deny();
  const client=openHostedProviderPrecompletionClient();
  return Object.freeze({
    async prepare(ctx,api){
      if(!isHostedStaging()||ctx?.params?.browserSignupTransaction!==undefined)deny();
      const {accountParams,appClientId,authorize}=prepareCoordinatedSignupGrant({ctx,api});
      return client.prepare({username:accountParams.username,appClientId,authorize});
    },
    close:client.close
  });
}
module.exports={openHostedAccountPrecompletion};
