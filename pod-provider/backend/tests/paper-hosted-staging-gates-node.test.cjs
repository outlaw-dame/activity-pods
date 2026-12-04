'use strict';

// The in-process signup gates open only for a verified, unexpired
// hosted-staging authorization, and stay closed in production otherwise.
const { test, beforeEach, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const mode = require('../utils/paper-release-mode');
const { makeBrowserSignupTransaction } = require('../candidates/browser-signup-transaction');
const { createProviderEnrollmentHandoff } = require('../candidates/provider-enrollment-handoff');
const { createDisposableJournalBoundConsentIssuer } = require('../candidates/journal-bound-consent-issuer');
const { createCandidate } = require('../candidates/postgres-account-lifecycle');
const unifiedAccountApi = require('../services/unified-account-api.service');

const PROJECT = '93161ec9-89dc-49a2-82a4-45220f357245';
const ENVIRONMENT = 'ec8fdfe3-31f3-4a77-8ef7-f9c7caa847df';
const origins = {
  provider: 'https://paper-provider-staging.up.railway.app',
  frontend: 'https://paper-frontend-staging.up.railway.app',
  callback: 'https://paper-callback-staging.up.railway.app',
  plc: 'https://paper-plc-staging.up.railway.app'
};
const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
const spki = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'paper-hosted-gates-'));
const savedEnv = { ...process.env };

function writeAuthorization(lifetimeSeconds) {
  const now = Math.floor(Date.now() / 1000);
  const bytes = Buffer.from(JSON.stringify({
    v: 1, mode: 'hosted-staging', railwayProjectId: PROJECT, railwayEnvironmentId: ENVIRONMENT,
    origins, postgres: { host: 'postgres.railway.internal', database: 'paper' },
    fuseki: 'http://fuseki.railway.internal:3030',
    notBefore: now - 120, expiresAt: now + lifetimeSeconds
  }));
  const file = path.join(directory, crypto.randomUUID() + '.json');
  fs.writeFileSync(file, JSON.stringify({ payload: bytes.toString('base64url'),
    signature: crypto.sign(null, bytes, privateKey).toString('base64url') }), { mode: 0o600 });
  return file;
}

function setEnv(values) {
  for (const key of Object.keys(process.env)) delete process.env[key];
  Object.assign(process.env, { PATH: savedEnv.PATH }, values);
  mode._resetForTests({ trustedKeys: [spki] });
}
const production = () => setEnv({ NODE_ENV: 'production' });
const hosted = (extra = {}, lifetimeSeconds = 3600) => setEnv({
  NODE_ENV: 'production', PAPER_RELEASE_MODE: 'hosted-staging',
  PAPER_STAGING_AUTHORIZATION_FILE: writeAuthorization(lifetimeSeconds),
  RAILWAY_PROJECT_ID: PROJECT, RAILWAY_ENVIRONMENT_ID: ENVIRONMENT,
  SEMAPPS_HOME_URL: origins.provider + '/', SEMAPPS_FRONTEND_URL: origins.frontend + '/',
  APODS_ATPROTO_PLC_DIRECTORY_URL: origins.plc, ...extra
});

const fakePool = { query() {}, connect() {} };
const transaction = () => makeBrowserSignupTransaction({
  pool: fakePool, encryptionKey: crypto.randomBytes(32), providerId: origins.provider,
  appClientId: origins.callback + '/app', browserOrigin: origins.provider, returnUri: origins.callback + '/return'
});
const handoff = () => createProviderEnrollmentHandoff({
  broker: {}, handoffPool: fakePool, lifecycle: {}, issue() {},
  providerId: origins.provider, appClientId: origins.callback + '/app', returnUri: origins.callback + '/return'
});
const issuer = () => createDisposableJournalBoundConsentIssuer({
  pool: fakePool, providerId: origins.provider, browserOrigin: origins.provider, fixtureOnly: true
});
async function unifiedCreate() {
  try {
    await unifiedAccountApi.actions.create.call({ logger: console }, { params: {}, meta: {} });
    return 'returned';
  } catch (error) { return error.type || error.code || error.message; }
}
async function sealEvidence() {
  try {
    await createCandidate({ pool: fakePool, fixtureOnly: true }).sealSignupEvidence({});
    return 'returned';
  } catch (error) { return error.code || error.message; }
}

beforeEach(() => production());
after(() => { setEnv(savedEnv); mode._resetForTests(); fs.rmSync(directory, { recursive: true, force: true }); });

test('production without hosted staging keeps every gate closed', async () => {
  assert.throws(transaction, /Signup transaction unavailable/);
  assert.throws(handoff, /Enrollment handoff is unavailable/);
  assert.throws(issuer, error => error.code === 'OWNER_CONSENT_ISSUER_NOT_RELEASED');
  assert.equal(await sealEvidence(), 'ACCOUNT_SIGNUP_EVIDENCE_NOT_RELEASED');
  assert.equal(await unifiedCreate(), 'UNIFIED_ACCOUNT_RELEASE_GATE_CLOSED');
});

test('a verified hosted-staging authorization opens the in-process gates', async () => {
  hosted();
  assert.equal(mode.releaseMode(), 'hosted-staging');
  assert.equal(typeof transaction().bindVerified, 'function');
  assert.equal(typeof handoff(), 'function');
  assert.equal(typeof issuer().reserve, 'function');
  // The evidence gate opens; the real signed-repo evidence check still runs.
  assert.notEqual(await sealEvidence(), 'ACCOUNT_SIGNUP_EVIDENCE_NOT_RELEASED');
  // The 503 fuse opens, and the request reaches the coordinator, which is
  // still closed until the hosted runtime wires its private services.
  assert.equal(await unifiedCreate(), 'ACCOUNT_COORDINATOR_NOT_RELEASED');
});

test('the consent issuer still requires its explicit opt-in under hosted staging', () => {
  hosted();
  assert.throws(() => createDisposableJournalBoundConsentIssuer({
    pool: fakePool, providerId: origins.provider, browserOrigin: origins.provider
  }), error => error.code === 'OWNER_CONSENT_ISSUER_NOT_RELEASED');
});

for (const [name, apply] of [
  ['an expired authorization', () => hosted({}, -1)],
  ['a test fuse beside hosted staging', () => hosted({ PAPER_ACCOUNTS_DISPOSABLE: 'confirmed' })],
  ['a different Railway environment', () => hosted({ RAILWAY_ENVIRONMENT_ID: '00000000-0000-0000-0000-000000000000' })],
  ['a provider URL outside the authorization', () => hosted({ SEMAPPS_HOME_URL: 'https://paper.example.org/' })],
  ['an untrusted signing key', () => { hosted(); mode._resetForTests({ trustedKeys: [] }); }]
]) {
  test(`${name} keeps every gate closed`, async () => {
    apply();
    assert.equal(mode.releaseMode(), 'closed');
    assert.throws(transaction, /Signup transaction unavailable/);
    assert.throws(handoff, /Enrollment handoff is unavailable/);
    assert.throws(issuer, error => error.code === 'OWNER_CONSENT_ISSUER_NOT_RELEASED');
    assert.equal(await sealEvidence(), 'ACCOUNT_SIGNUP_EVIDENCE_NOT_RELEASED');
    assert.equal(await unifiedCreate(), 'UNIFIED_ACCOUNT_RELEASE_GATE_CLOSED');
  });
}
