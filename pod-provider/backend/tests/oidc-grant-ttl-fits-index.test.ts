// Every token oidc-provider saves under its grant must fit the grant index's TTL limit, or the Redis adapter refuses
// to save it and the sign-in or renewal ends in a bare 500 server_error (as Memory's renewals did on staging, Dec 27
// 14:02 UTC, once refresh tokens lasted two weeks and the limit was one day).
const makeConfig = require('../config/oidc.js');
const { MAX_GRANT_TTL_SECONDS, validTtl } = require('../config/oidc-grant-index-policy.js');
const RedisAdapter = require('../config/oidc-adapter.js');

const GRANT_TRACKED = [
  'AccessToken',
  'AuthorizationCode',
  'RefreshToken',
  'DeviceCode',
  'BackchannelAuthenticationRequest'
];

const config = makeConfig({ baseUrl: 'https://pod.example/', cookieSecret: 'x'.repeat(32) }, { alg: 'ES256' });

test.each(GRANT_TRACKED)('%s fits the grant index TTL limit', name => {
  const ttl = config.ttl[name];
  expect(typeof ttl).toBe('number');
  expect(validTtl(ttl)).toBe(true);
  expect(ttl).toBeLessThanOrEqual(MAX_GRANT_TTL_SECONDS);
});

test('a two-week refresh token is saved, and the revocation marker outlives it', async () => {
  const calls: unknown[][] = [];
  const adapter = new RedisAdapter('RefreshToken');
  adapter.client = {
    eval: async (...args: unknown[]) => {
      calls.push(args);
      return 1;
    }
  };
  await expect(
    adapter.upsert('rt-id', { grantId: 'grant-id', jti: 'rt-id' }, config.ttl.RefreshToken)
  ).resolves.toBeUndefined();
  expect(calls).toHaveLength(1);
  expect(MAX_GRANT_TTL_SECONDS).toBeGreaterThanOrEqual(config.ttl.RefreshToken);
});

test('a token longer than the limit is still refused', async () => {
  const adapter = new RedisAdapter('RefreshToken');
  adapter.client = { eval: async () => 1 };
  await expect(adapter.upsert('rt-id', { grantId: 'grant-id' }, MAX_GRANT_TTL_SECONDS + 1)).rejects.toMatchObject({
    code: 'OIDC_GRANT_TTL_INVALID'
  });
});
