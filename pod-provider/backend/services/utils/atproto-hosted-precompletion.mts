// Process-local candidate, deliberately not registered as a Moleculer action
// or HTTP route until the independent creation/completion boundary exists.
import paperReleaseMode from '../../utils/paper-release-mode.mts';
import {prepareCoordinatedSignupGrant} from './atproto-account-coordinated-signup.mts';
import type {SignupContext,UnifiedAccountApi} from './atproto-account-coordinated-signup.mts';

const {isHostedStaging}=paperReleaseMode;

/** The precompletion client of candidates/atproto-signed-repo-proof/hosted-provider-https.mjs. */
interface PrecompletionClient {
  prepare: (input: { username: unknown; appClientId: unknown; authorize: () => Promise<unknown> }) => Promise<unknown>;
  close: () => unknown;
}

function deny(): never{throw Object.assign(Error('Hosted precompletion unavailable'),{code:'HOSTED_PRECOMPLETION_UNAVAILABLE'});}
export async function openHostedAccountPrecompletion(){
  if(!isHostedStaging())deny();
  const {openHostedProviderPrecompletionClient}=await import('../../candidates/atproto-signed-repo-proof/hosted-provider-https.mjs') as {
    openHostedProviderPrecompletionClient: () => PrecompletionClient;
  };
  if(!isHostedStaging())deny();
  const client=openHostedProviderPrecompletionClient();
  return Object.freeze({
    async prepare(ctx: SignupContext,api: UnifiedAccountApi){
      if(!isHostedStaging()||ctx?.params?.browserSignupTransaction!==undefined)deny();
      const {accountParams,appClientId,authorize}=prepareCoordinatedSignupGrant({ctx,api});
      return client.prepare({username:accountParams.username,appClientId,authorize});
    },
    close:client.close
  });
}
