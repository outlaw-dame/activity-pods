'use strict';
// Mounted as a service ONLY by the disposable G1 compose override. This
// file is outside production service globs and must never be loaded in a
// deployed cell. There is no mutation, privileged identity or dataset
// override: the real gateway must authenticate the incoming credential.
const { Errors } = require('moleculer');
function assertDisposable() {
  const primary = process.env.SEMAPPS_HOME_URL === 'https://paper-e2e.test:3443/' && !process.env.APODS_SAI_SECOND_PROVIDER_DISPOSABLE;
  const secondary = process.env.SEMAPPS_HOME_URL === 'https://paper-e2e-secondary.test:3443/' && process.env.APODS_SAI_SECOND_PROVIDER_DISPOSABLE === 'confirmed';
  if (process.env.NODE_ENV !== 'test' ||
      process.env.APODS_ATPROTO_TEST_STORAGE_DISPOSABLE !== 'confirmed' ||
      process.env.APODS_SAI_NATIVE_MEMBERSHIP_PROBE !== 'confirmed' ||
      (!primary && !secondary)) {
    throw Error('Disposable native membership probe refused');
  }
}
assertDisposable();
module.exports = {
  name: 'sai-native-membership-probe',
  dependencies: ['api', 'data-registrations', 'registry-set', 'data-registry'],
  async started() {
    assertDisposable();
    await this.broker.call('api.addRoute', { route: {
      name: 'disposable-sai-native-membership',
      path: '/.disposable-sai-membership',
      mappingPolicy: 'restrict', authorization: true, authentication: false,
      bodyParsers: { json: true },
      aliases: { 'POST /': 'sai-native-membership-probe.resolve' }
    } });
  },
  actions: {
    resolve: {
      params: { $$strict: true, shapeTreeUri: { type: 'string', max: 2048 },
        resourceUri: { type: 'string', max: 2048 } },
      async handler(ctx) {
        assertDisposable();
        ctx.meta.$responseHeaders = { 'Cache-Control': 'no-store', Vary: 'Authorization, DPoP' };
        try {
          return await ctx.call('data-registrations.prepareResourceMutationEvidence', {
            shapeTreeUri: ctx.params.shapeTreeUri, resourceUri: ctx.params.resourceUri,
            authorizations: []
          });
        } catch (error) {
          if (['SAI_SCOPE_REFUSED', 'SAI_DATA_REGISTRATION_SCOPE_REFUSED'].includes(error?.code)) {
            throw new Errors.MoleculerError('Native membership refused', 403, 'SAI_MEMBERSHIP_REFUSED');
          }
          throw error;
        }
      }
    }
  }
};
