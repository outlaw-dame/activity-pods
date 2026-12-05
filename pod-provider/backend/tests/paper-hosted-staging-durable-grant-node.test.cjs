'use strict';

// This is a real verification token test, not a Boolean grant fixture. All
// authorities in this suite are synthetic and stay in a disposable test process.
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const mode = require('../utils/paper-release-mode');
const provider = require('../services/provider-capabilities.service');

const savedEnv = { ...process.env };
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'paper-hosted-grant-'));
const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
const spki = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const project = '93161ec9-89dc-49a2-82a4-45220f357245';
const environment = 'ec8fdfe3-31f3-4a77-8ef7-f9c7caa847df';
const origins = {
  provider: 'https://paper-provider-staging.up.railway.app',
  frontend: 'https://paper-frontend-staging.up.railway.app',
  callback: 'https://paper-callback-staging.up.railway.app',
  plc: 'https://paper-plc-staging.up.railway.app'
};
const appClientId = origins.callback + '/app';
const bearer = 'bounded-staging-app-bearer';
const verificationKey = crypto.randomBytes(32);
const fingerprint = crypto.randomBytes(32).toString('hex');
const username = 'claimtest-abcdefgh';

function setEnvironment(values) {
  for (const key of Object.keys(process.env)) delete process.env[key];
  Object.assign(process.env, { PATH: savedEnv.PATH }, values);
  mode._resetForTests({ trustedKeys: [spki] });
}
function hosted() {
  const now = Math.floor(Date.now() / 1000);
  const payload = Buffer.from(JSON.stringify({
    v: 1, mode: 'hosted-staging',
    railwayProjectId: project, railwayEnvironmentId: environment,
    origins, postgres: { host: 'postgres.railway.internal', database: 'paper' },
    fuseki: 'http://fuseki.railway.internal:3030',
    notBefore: now - 60, expiresAt: now + 3600
  }));
  const file = path.join(dir, 'signed-authorization.json');
  fs.writeFileSync(file, JSON.stringify({
    payload: payload.toString('base64url'),
    signature: crypto.sign(null, payload, privateKey).toString('base64url')
  }), { mode: 0o600 });
  setEnvironment({
    NODE_ENV: 'production', PAPER_RELEASE_MODE: 'hosted-staging',
    PAPER_STAGING_AUTHORIZATION_FILE: file,
    RAILWAY_PROJECT_ID: project, RAILWAY_ENVIRONMENT_ID: environment,
    SEMAPPS_HOME_URL: origins.provider + '/',
    SEMAPPS_FRONTEND_URL: origins.frontend + '/',
    APODS_ATPROTO_PLC_DIRECTORY_URL: origins.plc,
    APODS_ACCOUNT_VERIFICATION_HMAC_KEY: verificationKey.toString('base64url')
  });
  return file;
}
function input() {
  return {
    appClientId,
    authorization: 'Bearer ' + bearer,
    origin: origins.frontend,
    redirectUri: origins.callback + '/return',
    username,
    email: 'staging-owner@example.test',
    idempotencyKey: 'bounded-idempotency-0001',
    requestFingerprint: fingerprint,
    requestedProtocols: { solid: true, activitypub: true, atproto: true }
  };
}
function signedChallenge(scope, overrides = {}) {
  const now = Date.now();
  const payload = {
    version: 1,
    purpose: 'activitypods:new-account:v1',
    appClientId: scope.appClientId,
    username: scope.username,
    email: scope.email,
    origin: scope.origin,
    redirectUri: scope.redirectUri,
    idempotencyKey: scope.idempotencyKey,
    requestFingerprint: scope.requestFingerprint,
    issuedAtMs: now - 1000,
    expiresAtMs: now + 60000,
    nonce: crypto.randomUUID(),
    ...overrides
  };
  const bytes = Buffer.from(JSON.stringify(payload), 'utf8');
  const segment = bytes.toString('base64url');
  const mac = crypto.createHmac('sha256', verificationKey)
    .update('activitypods:durable-user-verification:v1\0', 'utf8')
    .update(segment, 'utf8').digest('base64url');
  return segment + '.' + mac;
}
function service(settings = {}) {
  const app = {
    clientId: appClientId,
    bearerTokens: [bearer],
    allowedOrigins: [origins.frontend],
    allowedRedirectUris: [origins.callback + '/return'],
    verificationTokens: [],
    allowUnsigned: false,
    allowAtproto: true
  };
  return Object.assign({
    settings: {
      ...provider.settings,
      accountProvisioningEnabled: true,
      atprotoEnabled: true,
      requiresApprovedApps: true,
      requireBearerToken: true,
      requiresUserVerification: true,
      allowTrustedVerification: false,
      approvedApps: [app],
      ...settings
    }
  }, provider.methods);
}
function authorize(overrides = {}, challengeOverrides = {}, settings = {}) {
  const scope = { ...input(), ...overrides };
  if (!scope.verification) {
    scope.verification = {
      method: 'provider-signed',
      challengeToken: signedChallenge(input(), challengeOverrides)
    };
  }
  return service(settings).authorizeDurableAccountProvisioning(scope);
}
after(() => {
  setEnvironment(savedEnv);
  mode._resetForTests();
  fs.rmSync(dir, { recursive: true, force: true });
});

test('normal production cannot authorize durable signup even with a valid signed challenge', () => {
  setEnvironment({
    NODE_ENV: 'production',
    APODS_ACCOUNT_VERIFICATION_HMAC_KEY: verificationKey.toString('base64url')
  });
  assert.equal(authorize().reasonCode, 'durable_account_coordinator_not_released');
});

test('signed, deployment-bound hosted staging admits only a fully scoped durable signup grant', () => {
  hosted();
  const decision = authorize();
  assert.equal(decision.allowed, true);
  assert.equal(decision.verifiedUser, true);
  assert.equal(decision.approvedApp, true);
  assert.equal(decision.appClientId, appClientId);
  assert.equal(decision.idempotencyKey, input().idempotencyKey);
  assert.equal(decision.requestFingerprint, fingerprint);
  assert.deepEqual(decision.requestedProtocols, input().requestedProtocols);
});

test('signed hosted staging still rejects wrong users, origins, apps, scopes, replays and insecure verification', () => {
  hosted();
  const reject = (result, code) => {
    assert.equal(result.allowed, false);
    assert.equal(result.reasonCode, code);
  };
  reject(authorize({ username: 'claimtest-different' }), 'user_verification_required');
  reject(authorize({ origin: 'https://other-origin.up.railway.app' }), 'unauthorized_app');
  reject(authorize({ redirectUri: origins.callback + '/other' }), 'unauthorized_app');
  reject(authorize({ authorization: 'Bearer wrong-app' }), 'unauthorized_app');
  reject(authorize({ idempotencyKey: 'different-request-id' }), 'user_verification_required');
  reject(authorize({ requestFingerprint: crypto.randomBytes(32).toString('hex') }),
    'user_verification_required');
  reject(authorize({ requestedProtocols: { solid: true, activitypub: true, atproto: false } }),
    'protocol_disabled');
  reject(authorize({ verification: { verified: true, method: 'trusted' } }),
    'user_verification_required');
  reject(authorize({}, { purpose: 'different-purpose' }), 'user_verification_required');
  reject(authorize({}, { expiresAtMs: Date.now() - 1 }), 'user_verification_required');
  reject(authorize({}, {}, { allowTrustedVerification: true }),
    'durable_account_policy_unsafe');
});

test('removing hosted authorization closes the durable grant check immediately', () => {
  const file = hosted();
  assert.equal(authorize().allowed, true);
  fs.unlinkSync(file);
  assert.equal(authorize().reasonCode, 'durable_account_coordinator_not_released');
});

test('privileged ordinary provider or wrong Railway environment cannot issue a durable grant', () => {
  hosted();
  process.env.SEMAPPS_JENA_PASSWORD = 'invalid-provider-admin';
  assert.equal(authorize().reasonCode, 'durable_account_coordinator_not_released');
  delete process.env.SEMAPPS_JENA_PASSWORD;
  process.env.RAILWAY_ENVIRONMENT_ID = crypto.randomUUID();
  assert.equal(authorize().reasonCode, 'durable_account_coordinator_not_released');
});
