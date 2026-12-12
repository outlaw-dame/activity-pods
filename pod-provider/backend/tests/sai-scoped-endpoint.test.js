const { nativeScopedEndpointEnabled, mutateNativeScopedResource } = require('../services/utils/sai-scoped-endpoint.mts');
const env = { NODE_ENV: 'test', APODS_ATPROTO_TEST_STORAGE_DISPOSABLE: 'confirmed',
  APODS_SAI_SCOPED_ENDPOINT_DISPOSABLE: 'confirmed', SEMAPPS_HOME_URL: 'https://paper-e2e.test:3443/' };
test('only the exact disposable origin and test markers can enable the scoped endpoint', () => {
  expect(nativeScopedEndpointEnabled(env)).toBe(true);
  for (const patch of [{NODE_ENV:'production'}, {SEMAPPS_HOME_URL:'https://paper.social/'},
    {APODS_ATPROTO_TEST_STORAGE_DISPOSABLE:undefined}, {APODS_SAI_SCOPED_ENDPOINT_DISPOSABLE:'true'}]) {
    expect(nativeScopedEndpointEnabled({...env,...patch})).toBe(false);
  }
});
test('direct broker invocation fails closed outside the disposable environment', async () => {
  const ctx = { params: {}, meta: {}, call: jest.fn() };
  await expect(mutateNativeScopedResource(ctx, false)).rejects.toMatchObject({code:403});
  expect(ctx.call).not.toHaveBeenCalled();
});
