'use strict';

// The dataset ticket issuer and coordinator share one trust scope. SemApps
// pod-provider mode constructs the owner's WebID directly below BASE_URL.
// The provider origin is the fixed test origin in test mode and the signed
// hosted-staging authorization's provider origin in hosted staging.
const { deploymentScope } = require('../../utils/paper-deployment-scope');

function ownerWebId(username) {
  if (typeof username !== 'string' || !/^[a-z][a-z0-9_-]{1,31}$/u.test(username)) {
    throw new Error('Invalid disposable owner username');
  }
  return deploymentScope().providerOrigin + '/' + username;
}
module.exports = { ownerWebId };
