// The dataset ticket issuer and coordinator share one trust scope. SemApps
// pod-provider mode constructs the owner's WebID directly below BASE_URL.
// The provider origin is the fixed test origin in test mode and the signed
// hosted-staging authorization's provider origin in hosted staging.
import paperDeploymentScope from '../../utils/paper-deployment-scope.js';

// utils/paper-deployment-scope.js is still CommonJS; deploymentScope refuses (throws) rather than return nothing.
const { deploymentScope } = paperDeploymentScope as unknown as { deploymentScope: () => { providerOrigin: string } };

export function ownerWebId(username: unknown): string {
  if (typeof username !== 'string' || !/^[a-z][a-z0-9_-]{1,31}$/u.test(username)) {
    throw new Error('Invalid disposable owner username');
  }
  return deploymentScope().providerOrigin + '/' + username;
}
