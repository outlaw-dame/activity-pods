// Issues Solid-OIDC ID tokens through a real oidc-provider token endpoint, for
// tests/patch-oidc-provider-solid-token.test.ts. Run as a separate Node process because oidc-provider is
// ES-module-only and Jest cannot import it without --experimental-vm-modules.
//
//   node oidc-provider-solid-token-issue.mjs <oidc-provider package root> <dpop|nodpop|plan JSON>
//
// The provider uses master's config/oidc.js with its built-in memory adapter and one static client (public,
// or confidential with client_secret_post). A grant and an authorization code are saved directly (the login
// interaction is not under test), then the steps run in order against /token:
// - { grant: 'code', dpop } exchanges the (one) authorization code;
// - { grant: 'refresh', dpop } uses the refresh token of the latest step that returned one.
// A plan's `unboundRefresh: true` lets a public client get a refresh token from a code exchange without DPoP, as
// one issued before config/oidc.js required DPoP for that, which can still be in use.
// A step's `enforce` (true/false) sets APODS_SOLID_OIDC_DPOP_ENFORCE_ENABLED for that request; omitted, the
// variable stays as the parent set it. "dpop" and "nodpop" are the plans
// [code, refresh] with and without DPoP proofs.
// Prints one JSON line: the issuer, its public signing key, the DPoP key pair and every token response
// (`steps`; `authorizationCode` and `refresh` are the first code and refresh responses).
import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { generateKeyPair, exportJWK, SignJWT, calculateJwkThumbprint } from 'jose';

const ENFORCE_ENV = 'APODS_SOLID_OIDC_DPOP_ENFORCE_ENABLED';
const [root, scenario] = process.argv.slice(2);
if (!root || !scenario) throw new Error('usage: <oidc-provider root> <dpop|nodpop|plan JSON>');
const plan = ['dpop', 'nodpop'].includes(scenario)
  ? { steps: [{ grant: 'code', dpop: scenario === 'dpop' }, { grant: 'refresh', dpop: scenario === 'dpop' }] }
  : JSON.parse(scenario);
const confidential = plan.client === 'confidential';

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
const clientSecret = crypto.randomBytes(32).toString('base64url');

const config = baseConfig(
  { baseUrl: issuer, frontendUrl: 'https://pod.example', cookieSecret: crypto.randomBytes(32).toString('hex') },
  privateJwk
);
config.clients = [{
  client_id: clientId,
  ...(confidential
    ? { token_endpoint_auth_method: 'client_secret_post', client_secret: clientSecret }
    : { token_endpoint_auth_method: 'none' }),
  redirect_uris: [redirectUri],
  grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code']
}];
if (plan.unboundRefresh) {
  config.issueRefreshToken = async (ctx, client, code) =>
    client.grantTypeAllowed('refresh_token') && code.scopes.has('offline_access');
}
const provider = new Provider(issuer, config);
server.on('request', provider.callback());

async function proof() {
  return new SignJWT({ htm: 'POST', htu: `${issuer}/token`, jti: crypto.randomUUID() })
    .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: dpopPublicJwk })
    .setIssuedAt()
    .sign(dpopPair.privateKey);
}

async function token(params, { dpop, enforce }) {
  if (enforce === true) process.env[ENFORCE_ENV] = 'true';
  else if (enforce === false) delete process.env[ENFORCE_ENV];
  const headers = { 'content-type': 'application/x-www-form-urlencoded' };
  if (dpop) headers.dpop = await proof();
  const credentials = confidential ? { client_secret: clientSecret } : {};
  const response = await fetch(`${issuer}/token`, {
    method: 'POST', headers, body: new URLSearchParams({ client_id: clientId, ...credentials, ...params })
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

  const steps = [];
  let refreshToken;
  for (const step of plan.steps) {
    let response = null;
    if (step.grant === 'code') {
      response = await token(
        { grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: verifier }, step
      );
    } else if (step.grant === 'refresh') {
      if (refreshToken) response = await token({ grant_type: 'refresh_token', refresh_token: refreshToken }, step);
    } else {
      throw new Error(`unknown step ${JSON.stringify(step)}`);
    }
    if (response?.body.refresh_token) refreshToken = response.body.refresh_token;
    steps.push(response);
  }
  const first = grantType => steps[plan.steps.findIndex(step => step.grant === grantType)] ?? null;
  const authorizationCode = first('code');
  const refresh = first('refresh');

  process.stdout.write(JSON.stringify({
    issuer,
    clientId,
    webId,
    publicJwk,
    dpopPublicJwk,
    dpopPrivateJwk,
    dpopThumbprint: await calculateJwkThumbprint(dpopPublicJwk),
    authorizationCode,
    refresh,
    steps
  }) + '\n');
} finally {
  server.close();
}
