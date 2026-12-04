'use strict';

const { test, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const mode = require('../utils/paper-release-mode');

const PROJECT = '93161ec9-89dc-49a2-82a4-45220f357245';
const ENVIRONMENT = 'ec8fdfe3-31f3-4a77-8ef7-f9c7caa847df';
const origins = {
  provider: 'https://paper-provider-staging.up.railway.app',
  frontend: 'https://paper-frontend-staging.up.railway.app',
  callback: 'https://paper-callback-staging.up.railway.app',
  plc: 'https://paper-plc-staging.up.railway.app'
};
const NOW = 1_800_000_000;

function keypair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  return { privateKey, spki: publicKey.export({ type: 'spki', format: 'der' }).toString('base64') };
}
const signer = keypair();

function payload(overrides = {}) {
  return {
    v: 1, mode: 'hosted-staging', railwayProjectId: PROJECT, railwayEnvironmentId: ENVIRONMENT,
    origins: { ...origins }, postgres: { host: 'postgres.railway.internal', database: 'paper' },
    notBefore: NOW - 60, expiresAt: NOW + 3 * 86400, ...overrides
  };
}
function sign(body, key = signer.privateKey) {
  const bytes = Buffer.from(JSON.stringify(body));
  return JSON.stringify({ payload: bytes.toString('base64url'),
    signature: crypto.sign(null, bytes, key).toString('base64url') });
}
function env(overrides = {}) {
  return {
    NODE_ENV: 'production', PAPER_RELEASE_MODE: 'hosted-staging',
    RAILWAY_PROJECT_ID: PROJECT, RAILWAY_ENVIRONMENT_ID: ENVIRONMENT,
    SEMAPPS_HOME_URL: origins.provider + '/', SEMAPPS_FRONTEND_URL: origins.frontend + '/',
    APODS_ATPROTO_PLC_DIRECTORY_URL: origins.plc, ...overrides
  };
}
function verify(text, options = {}) {
  return mode.verifyHostedStagingAuthorization(text, {
    env: env(), trustedKeys: [signer.spki], now: () => NOW * 1000, ...options
  });
}
function refused(fn) {
  assert.throws(fn, error => error.code === 'HOSTED_STAGING_AUTHORIZATION_REFUSED' &&
    error.message === 'Hosted staging authorization refused');
}

beforeEach(() => mode._resetForTests());

test('a valid authorization is accepted and frozen', () => {
  const result = verify(sign(payload()));
  assert.equal(result.mode, 'hosted-staging');
  assert.deepEqual(result.origins, origins);
  assert.equal(result.postgres.host, 'postgres.railway.internal');
  assert.ok(Object.isFrozen(result) && Object.isFrozen(result.origins));
});

test('source ships with no trusted key, so no deployment can enable hosted staging', () => {
  assert.equal(mode.TRUSTED_STAGING_AUTHORIZATION_KEYS.length, 0);
  refused(() => mode.verifyHostedStagingAuthorization(sign(payload()), { env: env(), now: () => NOW * 1000 }));
});

test('signature, key and envelope tampering are refused', () => {
  const good = JSON.parse(sign(payload()));
  refused(() => verify(sign(payload(), keypair().privateKey)));
  refused(() => verify(sign(payload()), { trustedKeys: [keypair().spki] }));
  const altered = Buffer.from(JSON.stringify({ ...payload(), expiresAt: NOW + 7 * 86400 })).toString('base64url');
  refused(() => verify(JSON.stringify({ ...good, payload: altered })));
  refused(() => verify(JSON.stringify({ ...good, extra: 1 })));
  refused(() => verify(JSON.stringify({ payload: good.payload, signature: good.signature + 'A' })));
  refused(() => verify(JSON.stringify({ payload: good.payload + '=', signature: good.signature })));
  refused(() => verify('not json'));
  // A non-Ed25519 trusted key never verifies.
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey
    .export({ type: 'spki', format: 'der' }).toString('base64');
  refused(() => verify(sign(payload()), { trustedKeys: [rsa] }));
});

test('the environment must be production hosted-staging with no test fuses', () => {
  const text = sign(payload());
  refused(() => verify(text, { env: env({ NODE_ENV: 'test' }) }));
  refused(() => verify(text, { env: env({ NODE_ENV: undefined }) }));
  refused(() => verify(text, { env: env({ PAPER_RELEASE_MODE: 'closed' }) }));
  refused(() => verify(text, { env: env({ PAPER_ACCOUNTS_DISPOSABLE: 'confirmed' }) }));
  refused(() => verify(text, { env: env({ ANYTHING_DISPOSABLE: '' }) }));
});

test('the authorization is bound to one Railway project and environment', () => {
  const text = sign(payload());
  refused(() => verify(text, { env: env({ RAILWAY_ENVIRONMENT_ID: '00000000-0000-0000-0000-000000000000' }) }));
  refused(() => verify(text, { env: env({ RAILWAY_PROJECT_ID: undefined }) }));
  refused(() => verify(sign(payload({ railwayProjectId: 'production' })),
    { env: env({ RAILWAY_PROJECT_ID: 'production' }) }));
});

test('origins must be exact Railway staging HTTPS origins matching the provider configuration', () => {
  const withOrigin = (name, value) => sign(payload({ origins: { ...origins, [name]: value } }));
  for (const value of [
    'http://paper-provider-staging.up.railway.app',
    'https://paper.example.org',
    'https://up.railway.app',
    'https://.up.railway.app',
    'https://paper-provider-staging.up.railway.app/',
    'https://paper-provider-staging.up.railway.app:8443',
    'https://user@paper-provider-staging.up.railway.app',
    'https://paper-provider-staging.up.railway.app.evil.example'
  ]) refused(() => verify(withOrigin('callback', value)));
  refused(() => verify(withOrigin('plc', 'https://plc.directory')));
  refused(() => verify(sign(payload({ origins: { ...origins, pds: origins.provider } }))));
  refused(() => verify(sign(payload()), { env: env({ SEMAPPS_HOME_URL: 'https://paper.example.org/' }) }));
  refused(() => verify(sign(payload()), { env: env({ SEMAPPS_FRONTEND_URL: undefined }) }));
  refused(() => verify(sign(payload()), { env: env({ APODS_ATPROTO_PLC_DIRECTORY_URL: undefined }) }));
  refused(() => verify(sign(payload()), { env: env({ APODS_ATPROTO_PLC_DIRECTORY_URL: 'https://plc.directory' }) }));
  refused(() => verify(sign(payload()), { env: env({ ATPROTO_PLC_DIRECTORY_URL: 'https://plc.directory' }) }));
  assert.ok(verify(sign(payload()), { env: env({ APODS_ATPROTO_PLC_DIRECTORY_URL: origins.plc + '/' }) }));
});

test('PostgreSQL must be on the Railway private network with a plain database name', () => {
  for (const postgres of [
    { host: 'postgres.up.railway.app', database: 'paper' },
    { host: 'db.example.org', database: 'paper' },
    { host: '127.0.0.1', database: 'paper' },
    { host: 'postgres.railway.internal', database: 'paper; drop' },
    { host: 'postgres.railway.internal' },
    { host: 'postgres.railway.internal', database: 'paper', port: 5432 }
  ]) refused(() => verify(sign(payload({ postgres }))));
});

test('lifetime is at most seven days and enforced against the clock', () => {
  refused(() => verify(sign(payload({ notBefore: NOW, expiresAt: NOW + 7 * 86400 + 1 }))));
  refused(() => verify(sign(payload({ expiresAt: NOW }))));
  refused(() => verify(sign(payload({ notBefore: NOW + 3600 }))));
  refused(() => verify(sign(payload({ expiresAt: NOW - 60 - 1, notBefore: NOW - 3600 }))));
  refused(() => verify(sign(payload({ expiresAt: String(NOW + 60) }))));
  assert.ok(verify(sign(payload({ notBefore: NOW + 30 }))));
});

test('payload must carry exactly the expected fields', () => {
  refused(() => verify(sign({ ...payload(), admin: true })));
  refused(() => verify(sign(payload({ v: 2 }))));
  refused(() => verify(sign(payload({ mode: 'production' }))));
});

function writeAuthorization(text, perms = 0o600) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'paper-staging-auth-'));
  const file = path.join(directory, 'authorization.json');
  fs.writeFileSync(file, text, { mode: perms });
  fs.chmodSync(file, perms);
  return file;
}

test('the cached authorization closes the moment it expires', () => {
  let clock = NOW * 1000;
  mode._resetForTests({ trustedKeys: [signer.spki] });
  const file = writeAuthorization(sign(payload({ expiresAt: NOW + 120 })));
  const e = env({ PAPER_STAGING_AUTHORIZATION_FILE: file });
  assert.equal(mode.hostedStagingAuthorization({ env: e, now: () => clock }).mode, 'hosted-staging');
  assert.equal(mode.isHostedStaging({ env: e, now: () => clock }), true);
  clock = (NOW + 120) * 1000;
  refused(() => mode.hostedStagingAuthorization({ env: e, now: () => clock }));
  assert.equal(mode.isHostedStaging({ env: e, now: () => clock }), false);
});

test('the authorization file must be owner-only, regular and not a symlink', () => {
  mode._resetForTests({ trustedKeys: [signer.spki] });
  const text = sign(payload());
  const readable = writeAuthorization(text, 0o644);
  refused(() => mode.hostedStagingAuthorization({
    env: env({ PAPER_STAGING_AUTHORIZATION_FILE: readable }), now: () => NOW * 1000 }));
  const target = writeAuthorization(text);
  const link = target + '.link';
  fs.symlinkSync(target, link);
  refused(() => mode.hostedStagingAuthorization({
    env: env({ PAPER_STAGING_AUTHORIZATION_FILE: link }), now: () => NOW * 1000 }));
  refused(() => mode.hostedStagingAuthorization({
    env: env({ PAPER_STAGING_AUTHORIZATION_FILE: 'relative.json' }), now: () => NOW * 1000 }));
  refused(() => mode.hostedStagingAuthorization({
    env: env({ PAPER_STAGING_AUTHORIZATION_FILE: undefined }), now: () => NOW * 1000 }));
});

test('release mode: closed by default, test mode unchanged, unknown modes refuse', () => {
  assert.equal(mode.releaseMode({ NODE_ENV: 'production' }), 'closed');
  assert.equal(mode.releaseMode({}), 'closed');
  assert.equal(mode.releaseMode({ NODE_ENV: 'test' }), 'test-disposable');
  assert.equal(mode.hostedStagingAuthorization({ env: { NODE_ENV: 'production' } }), null);
  refused(() => mode.hostedStagingAuthorization({ env: { PAPER_RELEASE_MODE: 'open' } }));
  // Requesting hosted staging without a valid file is closed, not test.
  assert.equal(mode.releaseMode(env({ PAPER_STAGING_AUTHORIZATION_FILE: '/nonexistent' })), 'closed');
});

test('operator script signs an authorization the provider verifier accepts', () => {
  const script = path.join(__dirname, '..', 'scripts', 'sign-staging-authorization.cjs');
  const pem = signer.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const output = execFileSync(process.execPath, [script, 'sign',
    '--project', PROJECT, '--environment', ENVIRONMENT,
    '--provider', origins.provider, '--frontend', origins.frontend, '--callback', origins.callback,
    '--plc', origins.plc, '--pg-host', 'postgres.railway.internal', '--pg-database', 'paper', '--days', '2'
  ], { input: pem, stdio: ['pipe', 'pipe', 'pipe'] }).toString();
  const result = mode.verifyHostedStagingAuthorization(output, { env: env(), trustedKeys: [signer.spki] });
  assert.equal(result.expiresAt - result.notBefore, 2 * 86400);
  assert.throws(() => execFileSync(process.execPath, [script, 'sign',
    '--project', PROJECT, '--environment', ENVIRONMENT,
    '--provider', origins.provider, '--frontend', origins.frontend, '--callback', origins.callback,
    '--plc', 'https://plc.directory', '--pg-host', 'postgres.railway.internal', '--pg-database', 'paper'
  ], { input: pem, stdio: ['pipe', 'pipe', 'pipe'] }));
});
