// A stream request reaches the Pod through the sidecar, which forwards the request's DPoP proof, method and public
// address; solid-oidc.verifyForwardedDpop checks that proof against the app token's key before the stream opens
// (services/internal-streaming-principal-api.service.mts).
const crypto = require('node:crypto');
const { generateKeyPair, exportJWK, calculateJwkThumbprint, SignJWT } = require('jose');
jest.mock('../config/config', () => ({
  BASE_URL: 'https://pod.example/',
  FRONTEND_URL: 'https://pod.example',
  REDIS_OIDC_PROVIDER_URL: 'redis://127.0.0.1:6379',
  COOKIE_SECRET: 'test-only-solid-oidc-cookie-signing-key'
}));
const { SolidOidcService } = require('../services/solid/solid-oidc.mts');
const { streamProofOrigins } = require('../utils/solid-dpop-policy.mts');

const STREAM = 'https://sidecar.example/streaming/control';
const token = 'an-already-signature-verified-solid-id-token';

afterEach(() => {
  delete process.env.APODS_STREAMING_PUBLIC_ORIGINS;
});

async function setup() {
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const jwk = await exportJWK(publicKey);
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    iss: 'https://pod.example/',
    webid: 'https://pod.example/alice',
    azp: 'https://memory.example/app',
    aud: ['https://memory.example/app', 'solid'],
    cnf: { jkt: await calculateJwkThumbprint(jwk) },
    iat: now - 10,
    exp: now + 600
  };
  const proof = (overrides: Record<string, unknown> = {}) =>
    new SignJWT({
      htm: 'POST',
      htu: STREAM,
      jti: crypto.randomBytes(20).toString('base64url'),
      iat: now,
      ath: crypto.createHash('sha256').update(token, 'ascii').digest('base64url'),
      ...overrides
    })
      .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk })
      .sign(privateKey);
  const seen = new Set<string>();
  const self = {
    settings: { baseUrl: 'https://pod.example/' },
    dpopRedis: {
      set: async (key: string) => {
        if (seen.has(key)) return null;
        seen.add(key);
        return 'OK';
      }
    }
  };
  const verify = (params: Record<string, unknown>) =>
    SolidOidcService.actions.verifyForwardedDpop.handler.call(self, {
      params: { token, method: 'POST', url: STREAM, ...params },
      call: async (action: string) => (action === 'jwk.verifyToken' ? payload : undefined)
    });
  return { proof, verify };
}

test("stream origins are the Pod's own and the https ones configured", () => {
  process.env.APODS_STREAMING_PUBLIC_ORIGINS =
    'https://sidecar.example/x, http://plain.example, nonsense, https://u:p@a.example';
  expect([...streamProofOrigins('https://pod.example/')]).toEqual(['https://pod.example', 'https://sidecar.example']);
});

test('a proof for the stream request, from the bound key, passes once', async () => {
  process.env.APODS_STREAMING_PUBLIC_ORIGINS = 'https://sidecar.example';
  const { proof, verify } = await setup();
  const good = await proof();
  expect(await verify({ proof: good })).toBe(true);
  // The same proof again is a replay.
  expect(await verify({ proof: good })).toBe(false);
});

test('a proof is refused for an address not configured, another method or address, a query, or another token', async () => {
  const { proof, verify } = await setup();
  // The sidecar's origin is not configured: refused, however good the proof.
  expect(await verify({ proof: await proof() })).toBe(false);
  process.env.APODS_STREAMING_PUBLIC_ORIGINS = 'https://sidecar.example';
  expect(await verify({ proof: await proof({ htm: 'GET' }) })).toBe(false);
  expect(await verify({ proof: await proof({ htu: 'https://sidecar.example/streaming/stream' }) })).toBe(false);
  expect(await verify({ proof: await proof(), url: STREAM + '?x=1' })).toBe(false);
  expect(await verify({ proof: await proof(), token: 'another-token' })).toBe(false);
  expect(await verify({ proof: 'not-a-jwt' })).toBe(false);
  expect(await verify({ proof: await proof(), url: 'not a url' })).toBe(false);
});
