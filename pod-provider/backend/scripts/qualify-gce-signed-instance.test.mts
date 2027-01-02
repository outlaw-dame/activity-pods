import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateKeyPair, exportJWK, SignJWT, createLocalJWKSet } from 'jose';
import type { JWTHeaderParameters } from 'jose';
import { instanceAudience, verifySignedInstance } from './qualify-gce-signed-instance.mts';
const { publicKey, privateKey } = await generateKeyPair('RS256');
const jwk = await exportJWK(publicKey);
const keys = createLocalJWKSet({ keys: [{ ...jwk, kid: 'fixture', alg: 'RS256', use: 'sig' }] });
const now = Date.now(),
  sec = Math.floor(now / 1000);
const pins = {
  project: 'paper-disposable',
  projectNumber: '739419398126',
  zone: 'us-central1-a',
  instance: 'observer',
  instanceId: '18446744073709551610',
  serviceAccountId: '107517467455664443765',
  challenge: 'a'.repeat(64),
  authorizationSha256: 'b'.repeat(64),
  notBefore: sec - 10
};
const payload = {
  iss: 'https://accounts.google.com',
  aud: instanceAudience(pins.challenge, pins.authorizationSha256),
  sub: pins.serviceAccountId,
  azp: pins.serviceAccountId,
  email_verified: true,
  iat: sec - 5,
  exp: sec + 3595,
  google: {
    compute_engine: {
      project_id: pins.project,
      project_number: 739419398126,
      zone: pins.zone,
      instance_name: pins.instance,
      instance_id: pins.instanceId,
      instance_creation_timestamp: sec - 100
    }
  }
};
const signed = (changes = {}, header: JWTHeaderParameters = { alg: 'RS256', kid: 'fixture' }, key = privateKey) =>
  new SignJWT({ ...payload, ...changes }).setProtectedHeader(header).sign(key);
const verify = (token: string, p = pins, keyResolver = keys) =>
  verifySignedInstance({ token, pins: p, now, keyResolver });
test('verifies actual RSA signature and exact fresh acquisition audience and provider identity', async () => {
  const result = await verify(await signed());
  assert.equal(result.providerInstanceIdentityVerified, true);
  assert.equal(result.providerVolumeIdentityVerified, false);
  assert.equal(result.canonicalCompletionAuthorized, false);
  assert.equal(result.independentCustodyCertified, false);
  assert.match(result.tokenSha256, /^[a-f0-9]{64}$/u);
});
test('rejects wrong challenge, grant, issuer, service account and timestamps', async () => {
  const token = await signed();
  for (const p of [
    { challenge: 'c'.repeat(64) },
    { authorizationSha256: 'c'.repeat(64) },
    { serviceAccountId: '1' },
    { notBefore: sec - 4 },
    { notBefore: sec - 121 }
  ]) {
    await assert.rejects(verify(token, { ...pins, ...p }));
  }
  for (const change of [
    { iss: 'https://example.invalid' },
    { azp: '1' },
    { sub: '1' },
    { email_verified: false },
    { iat: sec + 1 },
    { iat: sec - 121 },
    { exp: sec - 1 },
    { exp: sec + 3601 },
    { aud: [payload.aud, 'another'] }
  ])
    await assert.rejects(verify(await signed(change)));
});
test('rejects incomplete or substituted provider claims and lossy numeric IDs', async () => {
  for (const change of [
    { instance_id: '1' },
    { instance_id: Number(pins.instanceId) },
    { project_id: 'other' },
    { project_number: 739419398127 },
    { project_number: 9007199254740992 },
    { zone: 'us-west1-a' },
    { instance_name: 'other' },
    { instance_creation_timestamp: sec + 1 }
  ]) {
    await assert.rejects(
      verify(await signed({ google: { compute_engine: { ...payload.google.compute_engine, ...change } } }))
    );
  }
  await assert.rejects(verify(await signed({ google: undefined })));
});
test('rejects unknown or untrusted keys, injected key URLs and tampering', async () => {
  const other = await generateKeyPair('RS256');
  await assert.rejects(verify(await signed({}, { alg: 'RS256', kid: 'fixture' }, other.privateKey)));
  await assert.rejects(verify(await signed({}, { alg: 'RS256', kid: 'unknown' })));
  await assert.rejects(verify(await signed({}, { alg: 'RS256', kid: 'fixture', jku: 'https://example.invalid/keys' })));
  const parts = (await signed()).split('.');
  const modified = Buffer.from(JSON.stringify({ ...payload, sub: 'wrong' })).toString('base64url');
  await assert.rejects(verify([parts[0], modified, parts[2]].join('.')));
  await assert.rejects(verify('a'.repeat(16385)));
});
