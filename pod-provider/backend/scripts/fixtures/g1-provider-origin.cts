'use strict';
// This helper is only consumed by disposable CI scripts, not application routes.
function providerOrigin(env = process.env) {
  const host = env.G1_E2E_PROVIDER_HOST || 'paper-e2e.test';
  if (host !== 'paper-e2e.test' && host !== 'paper-e2e-secondary.test') {
    throw Error('Unrecognized disposable provider fixture');
  }
  return 'https://' + host + ':3443';
}
module.exports = { providerOrigin };
