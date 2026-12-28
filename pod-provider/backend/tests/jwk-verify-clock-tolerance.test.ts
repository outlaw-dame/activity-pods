/**
 * The Pod checks every app's ID token with jwk.verifyToken. Apps that renew get one-hour ID tokens and renew when
 * they think the hour is up, so a token a few seconds past its expiry, from a request sent in its last second or a
 * server clock running slow, must still count; one clearly past it must not.
 */
const { generateKeyPair, exportJWK, SignJWT } = require('jose');

const { JwkService, TOKEN_CLOCK_TOLERANCE_SECONDS } = require('../services/core/jwk.mts');

async function setup() {
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const publicJwk = { ...(await exportJWK(publicKey)), alg: 'ES256' };
  const self = { settings: { alg: 'ES256' }, publicJwk };
  const verify = (token: string) => JwkService.actions.verifyToken.call(self, { params: { token } });
  const sign = (expiredSecondsAgo: number) => {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({ webid: 'https://pod.example/alice' })
      .setProtectedHeader({ alg: 'ES256' })
      .setIssuedAt(now - 3600 - expiredSecondsAgo)
      .setExpirationTime(now - expiredSecondsAgo)
      .sign(privateKey);
  };
  return { verify, sign };
}

test('matches the provider clock tolerance', () => {
  const config = require('../config/oidc.js');
  const { clockTolerance } = config({ baseUrl: 'https://pod.example/', cookieSecret: 'x'.repeat(32) }, { alg: 'ES256' });
  expect(TOKEN_CLOCK_TOLERANCE_SECONDS).toBe(clockTolerance);
});

test('an ID token just past its expiry still counts; one well past it does not', async () => {
  const { verify, sign } = await setup();
  // Before: jwtVerify had no tolerance, so a token one second past its hour was refused.
  expect(await verify(await sign(5))).toMatchObject({ webid: 'https://pod.example/alice' });
  expect(await verify(await sign(TOKEN_CLOCK_TOLERANCE_SECONDS - 10))).toMatchObject({ webid: 'https://pod.example/alice' });
  expect(await verify(await sign(TOKEN_CLOCK_TOLERANCE_SECONDS + 10))).toBeUndefined();
  expect(await verify(await sign(3600))).toBeUndefined();
});

test('a token signed with another key is refused', async () => {
  const { verify } = await setup();
  const { privateKey } = await generateKeyPair('ES256');
  const token = await new SignJWT({}).setProtectedHeader({ alg: 'ES256' }).setExpirationTime('1h').sign(privateKey);
  expect(await verify(token)).toBeUndefined();
});
