// Issues Solid-OIDC ID tokens through a real oidc-provider token endpoint, for
// tests/patch-oidc-provider-solid-token.test.js. Run as a separate Node process because oidc-provider is
// ES-module-only and Jest cannot import it without --experimental-vm-modules.
//
//   node oidc-provider-solid-token-issue.mjs <oidc-provider package root> <dpop|nodpop>
//
// The provider uses master's config/oidc.js with its built-in memory adapter and one static public client.
// A grant and an authorization code are saved directly (the login interaction is not under test), then the
// code is exchanged at /token, with a DPoP proof in the dpop scenario, and the refresh token is used once.
// Prints one JSON line: the issuer, its public signing key, the DPoP key pair and both token responses.
import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { generateKeyPair, exportJWK, SignJWT, calculateJwkThumbprint } from 'jose';

const [root, scenario] = process.argv.slice(2);
if (!root || !['dpop', 'nodpop'].includes(scenario)) throw new Error('usage: <oidc-provider root> <dpop|nodpop>');

const require = createRequire(import.meta.url);
const backend = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const baseConfig = require(path.join(backend, 'config', 'oidc.js'));
const { default: Provider } = await import(pathToFileURL(path.join(root, 'lib', 'index.js')).href);

const signing = await generateKeyPair('ES256', { extractable: true });
const publicJwk = { ...(await exportJWK(signing.publicKey)), alg: 'ES256', use: 'sig', kid: 'test-signing' };
const privateJwk = { ...(await exportJWK(signing.privateKey)), alg: 'ES256', use: 'sig', kid: 'test-signing' };
const dpopPair = await generateKeyPair('ES256', { extractable: true });
const dpopPublicJwk = await exportJWK(dpopPair.publicKey);
const dpopPrivateJwk = await exportJWK(dpopPair.privateKey);

const server = http.createServer();
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const issuer = `http://127.0.0.1:${server.address().port}`;
const clientId = 'https://app.example/client.jsonld';
const redirectUri = 'https://app.example/callback';
const webId = 'https://pod.example/alice/profile/card#me';

const config = baseConfig(
  { baseUrl: issuer, frontendUrl: 'https://pod.example', cookieSecret: crypto.randomBytes(32).toString('hex') },
  privateJwk
);
config.clients = [{
  client_id: clientId,
  token_endpoint_auth_method: 'none',
  redirect_uris: [redirectUri],
  grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code']
}];
const provider = new Provider(issuer, config);
server.on('request', provider.callback());

async function proof() {
  return new SignJWT({ htm: 'POST', htu: `${issuer}/token`, jti: crypto.randomUUID() })
    .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: dpopPublicJwk })
    .setIssuedAt()
    .sign(dpopPair.privateKey);
}

async function token(params) {
  const headers = { 'content-type': 'application/x-www-form-urlencoded' };
  if (scenario === 'dpop') headers.dpop = await proof();
  const response = await fetch(`${issuer}/token`, {
    method: 'POST', headers, body: new URLSearchParams({ client_id: clientId, ...params })
  });
  return { status: response.status, body: await response.json() };
}

try {
  const scope = 'openid offline_access webid';
  const grant = new provider.Grant({ clientId, accountId: webId });
  grant.addOIDCScope(scope);
  const grantId = await grant.save();
  const client = await provider.Client.find(clientId);
  const verifier = crypto.randomBytes(32).toString('base64url');
  const code = await new provider.AuthorizationCode({
    accountId: webId,
    client,
    grantId,
    redirectUri,
    scope,
    authTime: Math.floor(Date.now() / 1000),
    codeChallenge: crypto.createHash('sha256').update(verifier).digest('base64url'),
    codeChallengeMethod: 'S256'
  }).save();

  const authorizationCode = await token({
    grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: verifier
  });
  const refresh = authorizationCode.body.refresh_token
    ? await token({ grant_type: 'refresh_token', refresh_token: authorizationCode.body.refresh_token })
    : null;

  process.stdout.write(JSON.stringify({
    issuer,
    clientId,
    webId,
    publicJwk,
    dpopPublicJwk,
    dpopPrivateJwk,
    dpopThumbprint: await calculateJwkThumbprint(dpopPublicJwk),
    authorizationCode,
    refresh
  }) + '\n');
} finally {
  server.close();
}
