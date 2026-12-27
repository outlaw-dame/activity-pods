'use strict';

// Hosted-staging handles live under the signed staging handle domain (APODS_ATPROTO_HANDLE_DOMAIN, pinned by the
// staging authorization's origins.handleDomain). The provider mints handles only under it, and its
// /.well-known/atproto-did answers each one by the Host header the owner's wildcard DNS *.<domain> sends it.
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');
const mode = require('../utils/paper-release-mode.mts').default;

// config/config.js reads the whole provider environment; the well-known service needs only BASE_URL.
{
  const filename = require.resolve('../config/config.js');
  const stub = new Module(filename);
  Object.assign(stub, { filename, loaded: true, exports: { BASE_URL: 'https://paper-provider-staging.up.railway.app/' } });
  require.cache[filename] = stub;
}
const { AtprotoProvisioningService: provisioning } = require('../services/core/atproto-provisioning.mts');

const DOMAIN = 'staging.paper.example.org';
const PROJECT = '93161ec9-89dc-49a2-82a4-45220f357245';
const ENVIRONMENT = 'ec8fdfe3-31f3-4a77-8ef7-f9c7caa847df';
const origins = {
  provider: 'https://paper-provider-staging.up.railway.app',
  frontend: 'https://paper-frontend-staging.up.railway.app',
  callback: 'https://paper-callback-staging.up.railway.app',
  plc: 'https://plc.directory',
  handleDomain: DOMAIN
};
const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'paper-handle-domain-'));
const savedEnv = { ...process.env };

function setEnv(values) {
  for (const key of Object.keys(process.env)) delete process.env[key];
  Object.assign(process.env, { PATH: savedEnv.PATH }, values);
  mode._resetForTests({ trustedKeys: [publicKey.export({ type: 'spki', format: 'der' }).toString('base64')] });
}
function hostedProvider(extra = {}) {
  const now = Math.floor(Date.now() / 1000);
  const bytes = Buffer.from(JSON.stringify({
    v: 1, mode: 'hosted-staging', railwayProjectId: PROJECT, railwayEnvironmentId: ENVIRONMENT, origins,
    postgres: { host: 'postgres.railway.internal', database: 'paper' }, fuseki: 'http://fuseki.railway.internal:3030',
    notBefore: now - 60, expiresAt: now + 600
  }));
  const file = path.join(directory, crypto.randomUUID() + '.json');
  fs.writeFileSync(file, JSON.stringify({ payload: bytes.toString('base64url'),
    signature: crypto.sign(null, bytes, privateKey).toString('base64url') }), { mode: 0o600 });
  setEnv({
    NODE_ENV: 'production', PAPER_RELEASE_MODE: 'hosted-staging', PAPER_STAGING_AUTHORIZATION_FILE: file,
    RAILWAY_PROJECT_ID: PROJECT, RAILWAY_ENVIRONMENT_ID: ENVIRONMENT,
    SEMAPPS_HOME_URL: origins.provider + '/', SEMAPPS_FRONTEND_URL: origins.frontend + '/',
    APODS_ATPROTO_HANDLE_DOMAIN: DOMAIN, ...extra
  });
}
after(() => {
  setEnv(savedEnv);
  mode._resetForTests();
  fs.rmSync(directory, { recursive: true, force: true });
});

function service(settings = {}) {
  return { ...provisioning.methods, settings: { ...provisioning.settings, handleDomain: DOMAIN,
    allowMockAtprotoIdentity: false, ...settings } };
}

test('hosted staging mints handles only as one label under the signed staging handle domain', async () => {
  hostedProvider();
  assert.equal(mode.isHostedStagingProvider(), true);
  const svc = service();
  assert.equal(await svc.resolveHandle({ usernameHint: 'Alice', canonicalAccountId: origins.provider + '/alice',
    webId: origins.provider + '/alice' }), `alice.${DOMAIN}`);
  assert.doesNotThrow(() => svc._assertHandleSafeForEnvironment(`bob.${DOMAIN}`));
  for (const handle of ['alice.bsky.social', 'alice.example.org', `alice.other.${DOMAIN}`, `x.${DOMAIN}.evil.org`,
    DOMAIN, 'alice.paper.example.org', `alice${DOMAIN}`]) {
    assert.throws(() => svc._assertHandleSafeForEnvironment(handle), e => e.type === 'ATPROTO_HANDLE_OUTSIDE_STAGING_DOMAIN',
      handle);
  }
  // A caller-supplied full hostname outside the domain is refused, not minted.
  await assert.rejects(svc.resolveHandle({ usernameHint: 'alice.bsky.social', canonicalAccountId: 'x', webId: 'x' }),
    e => e.type === 'ATPROTO_HANDLE_OUTSIDE_STAGING_DOMAIN');
});

test('the staging handle rule holds when the authorization lapses after the release lock admitted provisioning', async t => {
  hostedProvider();
  // The release lock read the authorization and admitted this provisioning; it then lapses before the handle check.
  t.mock.method(mode, 'isHostedStagingProvider', () => false);
  const svc = service();
  for (const handle of ['alice.bsky.social', 'alice.example.org', `alice.other.${DOMAIN}`]) {
    assert.throws(() => svc._assertHandleSafeForEnvironment(handle), e => e.type === 'ATPROTO_HANDLE_OUTSIDE_STAGING_DOMAIN',
      handle);
  }
  await assert.rejects(svc.resolveHandle({ usernameHint: 'alice.bsky.social', canonicalAccountId: 'x', webId: 'x' }),
    e => e.type === 'ATPROTO_HANDLE_OUTSIDE_STAGING_DOMAIN');
  assert.doesNotThrow(() => svc._assertHandleSafeForEnvironment(`bob.${DOMAIN}`));
});

test('outside hosted staging the handle rules are unchanged', () => {
  setEnv({ NODE_ENV: 'test' });
  const svc = service({ handleDomain: 'pods.example.org' });
  assert.doesNotThrow(() => svc._assertHandleSafeForEnvironment('alice.bsky.social'));
  setEnv({ NODE_ENV: 'production' });
  assert.doesNotThrow(() => svc._assertHandleSafeForEnvironment('alice.pods.example.org'));
  assert.throws(() => svc._assertHandleSafeForEnvironment('alice.pods.test'), e => e.type === 'ATPROTO_HANDLE_RESERVED_TLD');
});

test('/.well-known/atproto-did answers a staging handle by its Host header', async () => {
  hostedProvider();
  const { AtprotoWellKnownService: wellKnown } = await import('../services/core/atproto-well-known.service.mts');
  const did = 'did:plc:abcdefghijklmnopqrstuvwx';
  const svc = { ...wellKnown.methods, settings: { ...wellKnown.settings } };
  const lookups = [];
  const resolve = async headers => {
    const ctx = {
      meta: { headers },
      async call(action, params) {
        lookups.push([action, params]);
        return params.atprotoHandle === `alice.${DOMAIN}` ? { atprotoDid: did } : null;
      }
    };
    const body = await wellKnown.actions.resolveHandle.call(svc, ctx);
    return { body, headers: ctx.meta.$responseHeaders };
  };
  for (const host of [`alice.${DOMAIN}`, `Alice.${DOMAIN.toUpperCase()}`, `alice.${DOMAIN}:443`]) {
    const answer = await resolve({ host });
    assert.equal(answer.body, did);
    assert.equal(answer.headers['Content-Type'], 'text/plain; charset=utf-8');
  }
  assert.deepEqual(lookups[0], ['internal-identity-projection.getByHandle', { atprotoHandle: `alice.${DOMAIN}` }]);
  await assert.rejects(resolve({ host: `nobody.${DOMAIN}` }), e => e.code === 404);
  // Reserved TLDs are never answered in production, so a .test staging domain could not work.
  await assert.rejects(resolve({ host: 'alice.staging.paper.test' }), e => e.type === 'ATPROTO_HANDLE_RESERVED_TLD');
});
