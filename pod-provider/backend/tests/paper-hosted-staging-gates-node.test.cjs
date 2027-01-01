'use strict';

// The in-process signup gates open only for a verified, unexpired
// hosted-staging authorization, and stay closed in production otherwise.
const { test, beforeEach, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');
const mode = require('../utils/paper-release-mode.mts').default;
const { makeBrowserSignupTransaction } = require('../candidates/browser-signup-transaction');
const { createProviderEnrollmentHandoff } = require('../candidates/provider-enrollment-handoff');
const { createDisposableJournalBoundConsentIssuer } = require('../candidates/journal-bound-consent-issuer');
const { createCandidate } = require('../candidates/postgres-account-lifecycle');
const { UnifiedAccountApiService: unifiedAccountApi } = require('../services/unified-account-api.service.mts');
const coordinatorClient = require('../services/utils/atproto-account-coordinator-client.mts');
const datasetDelegation = require('../services/utils/atproto-dataset-admin-delegation.mts');
const { ownerWebId } = require('../services/utils/disposable-provider-identity.mts');
const scope = require('../utils/paper-deployment-scope.mts').default;
const {
  AtprotoProvisioningService: atprotoProvisioning, atprotoProvisioningReleased
} = require('../services/core/atproto-provisioning.mts');

// The ordinary provider's /auth/signup action and NodeInfo, with a fixed
// configuration in place of config/config.js (which reads the whole provider env).
for (const [file, exports] of [
  ['../config/config.js', {
    BASE_URL: 'https://paper-provider-staging.up.railway.app/', FRONTEND_URL: 'https://paper-frontend-staging.up.railway.app/',
    AUTH_ACCOUNTS_DATASET: 'settings', AUTH_RESERVED_USER_NAMES: [], FROM_NAME: 'Paper', FROM_EMAIL: 'noreply@example.invalid'
  }],
  ['../config/transport.js', {}]
]) {
  const filename = require.resolve(file);
  const stub = new Module(filename);
  Object.assign(stub, { filename, loaded: true, exports });
  require.cache[filename] = stub;
}
const { AuthService: authService } = require('../services/core/auth.mts');

const PROJECT = '93161ec9-89dc-49a2-82a4-45220f357245';
const ENVIRONMENT = 'ec8fdfe3-31f3-4a77-8ef7-f9c7caa847df';
const origins = {
  provider: 'https://paper-provider-staging.up.railway.app',
  frontend: 'https://paper-frontend-staging.up.railway.app',
  callback: 'https://paper-callback-staging.up.railway.app',
  plc: 'https://paper-plc-staging.up.railway.app'
};
// The ordinary provider's own document: the public PLC directory and its signed handle domain.
const HANDLE_DOMAIN = 'staging.paper.example.org';
const providerOrigins = { ...origins, plc: 'https://plc.directory', handleDomain: HANDLE_DOMAIN };
const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
const spki = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'paper-hosted-gates-'));
const savedEnv = { ...process.env };

function writeAuthorization(lifetimeSeconds, documentOrigins = origins) {
  const now = Math.floor(Date.now() / 1000);
  const bytes = Buffer.from(JSON.stringify({
    v: 1, mode: 'hosted-staging', railwayProjectId: PROJECT, railwayEnvironmentId: ENVIRONMENT,
    origins: documentOrigins, postgres: { host: 'postgres.railway.internal', database: 'paper' },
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
// The ordinary provider on hosted staging: public PLC directory, signed handle domain.
const hostedProvider = (extra = {}, lifetimeSeconds = 3600) => setEnv({
  NODE_ENV: 'production', PAPER_RELEASE_MODE: 'hosted-staging',
  PAPER_STAGING_AUTHORIZATION_FILE: writeAuthorization(lifetimeSeconds, providerOrigins),
  RAILWAY_PROJECT_ID: PROJECT, RAILWAY_ENVIRONMENT_ID: ENVIRONMENT,
  SEMAPPS_HOME_URL: origins.provider + '/', SEMAPPS_FRONTEND_URL: origins.frontend + '/',
  APODS_ATPROTO_PLC_DIRECTORY_URL: 'https://plc.directory', APODS_ATPROTO_HANDLE_DOMAIN: HANDLE_DOMAIN, ...extra
});

const fakePool = { query() {}, connect() {} };
const transaction = () => makeBrowserSignupTransaction({
  pool: fakePool, encryptionKey: crypto.randomBytes(32), providerId: origins.provider,
  appClientId: origins.callback + '/app', browserOrigin: origins.provider, returnUri: origins.callback + '/return'
});
const handoff = (lookupPendingOwner, issueHosted) => createProviderEnrollmentHandoff({
  lookupPendingOwner, issueHosted,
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

// The ATProto provisioning release lock, exercised through the real handlers: a refused
// call dispatches nothing; an admitted one reaches its first identity lookup.
const owner = origins.provider + '/alice';
const did = 'did:plc:abcdefghijklmnopqrstuvwx';
function provisioningService(calls) {
  const repoNode = { name: 'atproto-repo', nodeID: 'repo-0', available: true,
    metadata: { atprotoRepo: { shardId: '0', ranges: '00-ff' } } };
  return { ...atprotoProvisioning.methods, settings: { ...atprotoProvisioning.settings },
    broker: { registry: { getServiceList: () => [repoNode] } },
    logger: { info() {}, warn() {} }, calls };
}
function recordingCtx(calls, answers = {}) {
  return {
    async call(action, params, opts) {
      calls.push({ action, params, nodeID: opts?.nodeID });
      if (Object.hasOwn(answers, action)) return answers[action];
      throw Object.assign(new Error('stop after ' + action), { type: 'TEST_STOP' });
    }
  };
}
async function atprotoLock() {
  const calls = [];
  const svc = provisioningService(calls);
  const params = { canonicalAccountId: owner, webId: owner, didMethod: 'plc' };
  const outcome = async fn => { try { await fn(); return 'returned'; } catch (e) { return e.type; } };
  return {
    released: atprotoProvisioningReleased(),
    verifiedRepoFixture: svc._requiresVerifiedManagedRepo(),
    provision: await outcome(() => atprotoProvisioning.actions.provisionForAccount.handler.call(svc,
      { ...recordingCtx(calls), params })),
    repo: await outcome(() => svc.initializeRepoState(recordingCtx(calls, {
      'atproto-repo.createRepo': { cid: 'bafyreigenesis', rev: '3lgenesisrev22' },
      'identitybindings.upsertRepoBootstrap': {}
    }), { canonicalAccountId: owner, did, handle: 'alice.pods.example.org' })),
    verify: await outcome(() => svc.verifyProvisionedState(recordingCtx(calls),
      { canonicalAccountId: owner, binding: {}, didMethod: 'plc' })),
    calls
  };
}
const LOCKED = 'ATPROTO_PDS_REPOSITORY_NOT_READY';

// The ordinary /auth/signup action: 'open' when it passes the release gate and
// reaches its first RPC (username moderation, or on hosted staging the
// invitation lookup), else the refusal type.
async function authSignup(params = { invitationCode: 'a'.repeat(40) }) {
  const calls = [];
  const ctx = {
    params: { username: 'alice', email: 'alice@example.invalid', password: 'DisposableOnlyPassword123', birthDate: '1990-05-17', ...params },
    meta: {},
    async call(action) { calls.push(action); throw Object.assign(new Error('stop'), { type: 'TEST_STOP' }); },
    emit() { calls.push('emit'); }
  };
  try {
    await authService.actions.signup.call({ logger: { info() {}, warn() {}, error() {} } }, ctx);
    return 'returned';
  } catch (error) {
    if (error.type === 'TEST_STOP') return calls[0] === 'username-moderation.assertSafe' && calls.length === 1 ? 'open' : calls.join();
    // On hosted staging the first RPC is the invitation lookup; its failure is reported as the store being unavailable.
    if (error.type === 'SIGNUP_INVITATION_UNAVAILABLE') {
      return calls.length === 1 && calls[0] === 'user-settings-api.resolveInvitationForSignup' ? 'open' : calls.join();
    }
    assert.deepEqual(calls, []);
    return error.type;
  }
}
// NodeInfo's openRegistrations, read through a real broker so the service's
// own hook (re-checked per request) is what answers.
async function nodeinfoOpenRegistrations() {
  const { ServiceBroker } = require('moleculer');
  const { default: nodeinfo } = await import('../services/nodeinfo.mts');
  const broker = new ServiceBroker({ logger: false });
  broker.createService({ name: 'api', actions: { addRoute() {} } });
  broker.createService({ mixins: [nodeinfo], actions: { getUsersCount: () => ({ total: 0 }) } });
  await broker.start();
  try { return (await broker.call('nodeinfo.getSchema')).openRegistrations; } finally { await broker.stop(); }
}
// The ordinary provider's own triplestore admin login, on the signed Fuseki.
const PROVIDER_TRIPLESTORE = {
  SEMAPPS_SPARQL_ENDPOINT: 'http://fuseki.railway.internal:3030/', SEMAPPS_JENA_PASSWORD: 'provider-admin-password'
};

beforeEach(() => production());
after(() => { setEnv(savedEnv); mode._resetForTests(); fs.rmSync(directory, { recursive: true, force: true }); });

test('production without hosted staging keeps the ATProto provisioning lock closed', async () => {
  const lock = await atprotoLock();
  assert.equal(lock.released, false);
  assert.equal(lock.verifiedRepoFixture, true);
  assert.deepEqual([lock.provision, lock.repo, lock.verify], [LOCKED, LOCKED, LOCKED]);
  assert.deepEqual(lock.calls, []);
});

test('a verified hosted-staging authorization opens the ATProto provisioning lock on the real repository', async () => {
  hostedProvider();
  const lock = await atprotoLock();
  assert.equal(lock.released, true);
  // The disposable managed-repository fixture is not used; the per-Pod repository service is.
  assert.equal(lock.verifiedRepoFixture, false);
  assert.equal(lock.provision, 'TEST_STOP');
  assert.equal(lock.repo, 'returned');
  assert.notEqual(lock.verify, LOCKED);
  assert.deepEqual(lock.calls.slice(0, 3).map(c => [c.action, c.nodeID]), [
    ['identitybindings.getByCanonicalAccountId', undefined],
    ['atproto-repo.createRepo', 'repo-0'],
    ['identitybindings.upsertRepoBootstrap', undefined]
  ]);
  assert.deepEqual(lock.calls[1].params, { did, canonicalAccountId: owner, handle: 'alice.pods.example.org' });
  assert.equal(lock.calls[2].params.repoInitialized, true);
});

test('production without hosted staging keeps every gate closed', async () => {
  assert.equal(await authSignup(), LOCKED);
  assert.equal(await nodeinfoOpenRegistrations(), false);
  for (const extra of [{}, PROVIDER_TRIPLESTORE]) {
    setEnv({ NODE_ENV: 'production', ...extra });
    assert.equal(mode.providerSignupReleased(), false);
    assert.equal(await authSignup(), LOCKED);
  }
  production();
  assert.throws(transaction, /Signup transaction unavailable/);
  assert.throws(handoff, /Enrollment handoff is unavailable/);
  assert.throws(issuer, error => error.code === 'OWNER_CONSENT_ISSUER_NOT_RELEASED');
  assert.equal(await sealEvidence(), 'ACCOUNT_SIGNUP_EVIDENCE_NOT_RELEASED');
  assert.equal(await unifiedCreate(), 'UNIFIED_ACCOUNT_RELEASE_GATE_CLOSED');
});

test('a verified hosted-staging authorization opens the in-process gates', async () => {
  hosted();
  assert.equal(mode.releaseMode(), 'hosted-staging');
  // A candidate document (Railway PLC, no handle domain) is not an ordinary-provider document.
  assert.equal(mode.isHostedStagingProvider(), false);
  assert.equal(typeof transaction().bindVerified, 'function');
  const forbidden = async () => { throw new Error('must not dispatch at construction'); };
  assert.throws(handoff, /Hosted pending-owner lookup and atomic issuer required/);
  assert.throws(() => handoff(forbidden), /Hosted pending-owner lookup and atomic issuer required/);
  assert.equal(typeof handoff(forbidden, forbidden), 'function');
  assert.equal(typeof issuer().reserve, 'function');
  // The evidence gate opens; the real signed-repo evidence check still runs.
  assert.notEqual(await sealEvidence(), 'ACCOUNT_SIGNUP_EVIDENCE_NOT_RELEASED');
  // Signed hosted admission is not authority to use fixture loopback RPCs.
  // Keep signup stopped until authenticated hosted transport is wired.
  assert.equal(await unifiedCreate(), 'ACCOUNT_COORDINATOR_NOT_RELEASED');
  assert.throws(() => coordinatorClient.assertDisposable(),
    error => error.code === 'ACCOUNT_COORDINATOR_NOT_RELEASED');
  assert.throws(() => datasetDelegation.assertDisposableProvider(),
    error => error.code === 'DATASET_ADMIN_DELEGATION_NOT_RELEASED');
});

test('hosted staging moves only the dependencies named in the authorization', () => {
  hosted();
  const current = scope.deploymentScope();
  assert.equal(current.mode, 'hosted-staging');
  assert.equal(current.providerOrigin, origins.provider);
  assert.equal(current.fusekiOrigin, 'http://fuseki.railway.internal:3030');
  assert.equal(current.plcOrigin, origins.plc);
  assert.deepEqual({ ...current.postgres },
    { host: 'postgres.railway.internal', port: '5432', database: 'paper', tls: true });
  assert.equal(ownerWebId('claimtest-abcdefgh'), origins.provider + '/claimtest-abcdefgh');
  assert.ok(scope.isScopedPostgresUrl('postgres://paper_account_worker_login:x@postgres.railway.internal:5432/paper',
    'paper_account_worker_login'));
  assert.ok(!scope.isScopedPostgresUrl('postgres://paper_account_worker_login:x@127.0.0.1:5548/atproto_signed_repo_proof_test',
    'paper_account_worker_login'));
  assert.ok(!scope.isScopedPostgresUrl('postgres://other_login:x@postgres.railway.internal:5432/paper',
    'paper_account_worker_login'));
  // FUSEKI_ISOLATION_URL in the environment cannot redirect hosted staging.
  hosted({ FUSEKI_ISOLATION_URL: 'http://evil.railway.internal:3030' });
  assert.equal(scope.deploymentScope().fusekiOrigin, 'http://fuseki.railway.internal:3030');
});

test('hosted signup must not initialize an administrator with public fixture credentials', async () => {
  hosted();
  const { createDisposableDatasetAdmin } = await import(
    '../candidates/atproto-signed-repo-proof/dataset-admin-claim-service.mjs'
  );
  let dbCalls = 0;
  const neverUseDb = {
    connect() { dbCalls += 1; throw new Error('unexpected SQL connection'); },
    query() { dbCalls += 1; throw new Error('unexpected SQL query'); }
  };
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
  await assert.rejects(createDisposableDatasetAdmin({
    pool: neverUseDb,
    origin: 'http://fuseki.railway.internal:3030',
    adminUsername: 'fixture-provisioner',
    adminPassword: 'fixture-admin-only',
    podDataPassword: 'fixture-ordinary-only',
    publicKeyPem
  }), error => error.code === 'DATASET_ADMIN_CONFIG_UNSAFE');
  assert.equal(dbCalls, 0, 'public fixture credentials must be rejected before SQL admission');
});

test('hosted authorization never admits disposable network or SQL entrypoints', async () => {
  hosted();
  const fixture = await import('../candidates/atproto-signed-repo-proof/dataset-admin-claim-service.mjs');
  let calls = 0;
  const forbidden = () => { calls++; throw new Error('unexpected fixture side effect'); };
  await assert.rejects(coordinatorClient.reserveCoordinatedDataset({ fetchImpl: forbidden }),
    error => error.code === 'ACCOUNT_COORDINATOR_NOT_RELEASED');
  await assert.rejects(coordinatorClient.consumeCoordinatedSignup({ fetchImpl: forbidden }),
    error => error.code === 'ACCOUNT_COORDINATOR_NOT_RELEASED');
  await assert.rejects(datasetDelegation.createDelegatedDisposableDataset({ fetchImpl: forbidden }),
    error => error.code === 'DATASET_ADMIN_DELEGATION_NOT_RELEASED');
  await assert.rejects(fixture.assertRestrictedDatasetAdminLogin({ query: forbidden }),
    error => error.code === 'DATASET_ADMIN_SQL_NOT_RELEASED');
  assert.throws(() => fixture.verifyDisposableDatasetClaim({}, publicKey),
    error => error.code === 'DATASET_ADMIN_NOT_RELEASED');
  assert.throws(() => fixture.makeDisposableDatasetAdminHttpServer({ admin: { provision: forbidden } }),
    error => error.code === 'DATASET_ADMIN_SERVER_NOT_RELEASED');
  assert.equal(calls, 0, 'hosted mode must refuse before any network or SQL effect');
});

test('privileged dataset-admin HTTP listener can never bind a public interface', async () => {
  setEnv({
    NODE_ENV: 'test',
    ATPROTO_FUSEKI_ISOLATION_DISPOSABLE: 'confirmed',
    ATPROTO_REPO_PROOF_DISPOSABLE: 'confirmed',
    FUSEKI_ISOLATION_URL: 'http://127.0.0.1:3041'
  });
  const { makeDisposableDatasetAdminHttpServer } = await import(
    '../candidates/atproto-signed-repo-proof/dataset-admin-claim-service.mjs'
  );
  const server = makeDisposableDatasetAdminHttpServer({
    admin: { provision() { throw new Error('No real administration in this test'); } }
  });
  // Node binds all interfaces when listen() omits the hostname. None of
  // these malformed or public configurations may open a privileged listener.
  for (const args of [
    [3042], [3042, undefined], [3042, '0.0.0.0'], [3042, '::'],
    [3042, 'localhost'], [3042, '::1'], [3043, '127.0.0.1'],
    [{ port: 3042, host: '0.0.0.0' }],
    [3042, '127.0.0.1', null],
    [3042, '127.0.0.1', () => {}, 'extra']
  ]) {
    assert.throws(() => server.listen(...args),
      error => error.code === 'DATASET_ADMIN_BIND_UNSAFE');
    assert.equal(server.listening, false);
  }
  // A fixture server constructed before a mode change must not bind later.
  hosted();
  assert.throws(() => server.listen(3042, '127.0.0.1'),
    error => error.code === 'DATASET_ADMIN_SERVER_NOT_RELEASED');
  assert.equal(server.listening, false);
  // The dedicated fixture child exercises a real fixed loopback bind and
  // PostgreSQL/Fuseki readback; this test has no external dependencies.
});

test('disposable coordinator and dataset client both reject inherited triplestore credentials', () => {
  const safeFixture = {
    NODE_ENV: 'test',
    APODS_ACCOUNT_COORDINATOR_DISPOSABLE: 'confirmed',
    APODS_ACCOUNT_RESERVATION_DISPOSABLE: 'confirmed',
    ATPROTO_REPO_PROOF_DISPOSABLE: 'confirmed',
    APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE: 'confirmed',
    ATPROTO_FUSEKI_ISOLATION_DISPOSABLE: 'confirmed',
    FUSEKI_ISOLATION_URL: 'http://127.0.0.1:3041'
  };
  setEnv(safeFixture);
  assert.doesNotThrow(() => coordinatorClient.assertDisposable());
  assert.doesNotThrow(() => datasetDelegation.assertDisposableProvider());

  setEnv({ ...safeFixture, SEMAPPS_TRIPLESTORE_PASSWORD: 'privileged-only' });
  assert.throws(() => coordinatorClient.assertDisposable(),
    error => error.code === 'ACCOUNT_COORDINATOR_NOT_RELEASED');
  assert.throws(() => datasetDelegation.assertDisposableProvider(),
    error => error.code === 'DATASET_ADMIN_DELEGATION_PRIVILEGE_LEAK');
});

test('test mode keeps the fixed local scope; production has none', () => {
  setEnv({ NODE_ENV: 'test' });
  assert.equal(scope.deploymentScope(), scope.FIXTURE_SCOPE);
  assert.equal(ownerWebId('claimtest-abcdefgh'), 'https://paper.example.org/claimtest-abcdefgh');
  production();
  assert.throws(() => scope.deploymentScope(), error => error.code === 'DEPLOYMENT_SCOPE_UNAVAILABLE');
  assert.throws(() => ownerWebId('claimtest-abcdefgh'));
});

test('the ordinary provider with its own triplestore login opens only /auth/signup, NodeInfo and the ATProto lock', async () => {
  for (const extra of [
    PROVIDER_TRIPLESTORE,
    { SEMAPPS_TRIPLESTORE_URL: 'http://fuseki.railway.internal:3030', SEMAPPS_TRIPLESTORE_PASSWORD: 'provider-admin-password' },
    // With the Oxigraph mirror beside it on the private network.
    { ...PROVIDER_TRIPLESTORE, SEMAPPS_TRIPLESTORE_MIRROR_URL: 'http://oxigraph.railway.internal:3030/',
      SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD: 'mirror-admin-password' }
  ]) {
    hostedProvider(extra);
    assert.equal(mode.isHostedStagingProvider(), true);
    assert.equal(mode.providerSignupReleased(), true);
    assert.equal(await authSignup(), 'open');
    // Signup there is invitation-only: no code, no call at all.
    assert.equal(await authSignup({}), 'SIGNUP_INVITATION_REQUIRED');
    assert.equal(await nodeinfoOpenRegistrations(), true);
    const lock = await atprotoLock();
    assert.equal(lock.released, true);
    assert.equal(lock.verifiedRepoFixture, false);
    assert.equal(lock.repo, 'returned');
    assert.deepEqual(lock.calls.slice(0, 2).map(c => c.action),
      ['identitybindings.getByCanonicalAccountId', 'atproto-repo.createRepo']);
    // The candidate paths still read "hosted staging" as "no storage credential here".
    assert.equal(mode.isHostedStaging(), false);
    assert.equal(mode.releaseMode(), 'closed');
    assert.throws(transaction, /Signup transaction unavailable/);
    assert.throws(handoff, /Enrollment handoff is unavailable/);
    assert.throws(issuer, error => error.code === 'OWNER_CONSENT_ISSUER_NOT_RELEASED');
    assert.equal(await sealEvidence(), 'ACCOUNT_SIGNUP_EVIDENCE_NOT_RELEASED');
    assert.equal(await unifiedCreate(), 'UNIFIED_ACCOUNT_RELEASE_GATE_CLOSED');
    assert.throws(() => coordinatorClient.assertDisposable(), error => error.code === 'ACCOUNT_COORDINATOR_NOT_RELEASED');
    assert.throws(() => datasetDelegation.assertDisposableProvider(),
      error => error.code === 'DATASET_ADMIN_DELEGATION_NOT_RELEASED');
    assert.throws(() => scope.deploymentScope(), error => error.code === 'DEPLOYMENT_SCOPE_UNAVAILABLE');
  }
});

test('privileged ordinary-provider environment cannot activate partial hosted signup', async () => {
  for (const extra of [
    // The triplestore password without the signed Fuseki as its store.
    { SEMAPPS_JENA_PASSWORD: 'unexpected-admin-credential' },
    { SEMAPPS_TRIPLESTORE_PASSWORD: 'unexpected-triplestore-credential' },
    { ...PROVIDER_TRIPLESTORE, SEMAPPS_SPARQL_ENDPOINT: 'http://other.railway.internal:3030/' },
    // Any other privileged credential, also beside the allowed triplestore login.
    { ACCOUNT_ISSUER_SIGNING_PEM_B64: 'unexpected-signing-material' },
    { ...PROVIDER_TRIPLESTORE, ACCOUNT_ISSUER_SIGNING_PEM_B64: 'unexpected-signing-material' },
    { ...PROVIDER_TRIPLESTORE, SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD: 'unexpected-mirror-credential' },
    // The mirror anywhere but another private Railway service.
    { ...PROVIDER_TRIPLESTORE, SEMAPPS_TRIPLESTORE_MIRROR_URL: 'https://oxigraph.example.org/',
      SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD: 'mirror-admin-password' },
    { ...PROVIDER_TRIPLESTORE, PGPASSWORD: 'unexpected-database-credential' },
    // Any PLC directory but the public one, and a handle domain other than the signed one.
    { ...PROVIDER_TRIPLESTORE, APODS_ATPROTO_PLC_DIRECTORY_URL: origins.plc },
    { ...PROVIDER_TRIPLESTORE, ATPROTO_PLC_DIRECTORY_URL: 'http://127.0.0.1:2582' },
    { ...PROVIDER_TRIPLESTORE, APODS_ATPROTO_HANDLE_DOMAIN: undefined },
    { ...PROVIDER_TRIPLESTORE, APODS_ATPROTO_HANDLE_DOMAIN: 'pods.example.test' }
  ]) {
    hostedProvider(extra);
    assert.equal(mode.releaseMode(), 'closed');
    assert.equal(mode.isHostedStagingProvider(), false);
    assert.equal(await authSignup(), LOCKED);
    assert.equal(await nodeinfoOpenRegistrations(), false);
    const lock = await atprotoLock();
    assert.deepEqual([lock.released, lock.provision, lock.repo, lock.calls.length], [false, LOCKED, LOCKED, 0]);
    assert.throws(transaction, /Signup transaction unavailable/);
    assert.throws(handoff, /Enrollment handoff is unavailable/);
    assert.throws(issuer,
      error => error.code === 'OWNER_CONSENT_ISSUER_NOT_RELEASED');
    assert.equal(await sealEvidence(), 'ACCOUNT_SIGNUP_EVIDENCE_NOT_RELEASED');
    assert.equal(await unifiedCreate(), 'UNIFIED_ACCOUNT_RELEASE_GATE_CLOSED');
    assert.throws(() => coordinatorClient.assertDisposable(),
      error => error.code === 'ACCOUNT_COORDINATOR_NOT_RELEASED');
    assert.throws(() => datasetDelegation.assertDisposableProvider(),
      error => error.code === 'DATASET_ADMIN_DELEGATION_NOT_RELEASED');
  }
});

test('the consent issuer still requires its explicit opt-in under hosted staging', () => {
  hosted();
  assert.throws(() => createDisposableJournalBoundConsentIssuer({
    pool: fakePool, providerId: origins.provider, browserOrigin: origins.provider
  }), error => error.code === 'OWNER_CONSENT_ISSUER_NOT_RELEASED');
});

for (const [name, apply] of [
  ['an expired authorization', (extra, write) => write(extra, -1)],
  ['a test fuse beside hosted staging', (extra, write) => write({ ...extra, PAPER_ACCOUNTS_DISPOSABLE: 'confirmed' })],
  ['a different Railway environment', (extra, write) => write({ ...extra, RAILWAY_ENVIRONMENT_ID: '00000000-0000-0000-0000-000000000000' })],
  ['a provider URL outside the authorization', (extra, write) => write({ ...extra, SEMAPPS_HOME_URL: 'https://paper.example.org/' })],
  ['an untrusted signing key', (extra, write) => { write(extra); mode._resetForTests({ trustedKeys: [] }); }]
]) for (const [credential, extra, write] of [['', {}, hosted], [' with the provider triplestore login', PROVIDER_TRIPLESTORE, hostedProvider]]) {
  test(`${name}${credential} keeps every gate closed`, async () => {
    apply(extra, write);
    assert.equal(mode.releaseMode(), 'closed');
    assert.equal(mode.isHostedStagingProvider(), false);
    assert.equal(await authSignup(), LOCKED);
    assert.equal(await nodeinfoOpenRegistrations(), false);
    const lock = await atprotoLock();
    assert.deepEqual([lock.released, lock.provision, lock.repo, lock.calls.length], [false, LOCKED, LOCKED, 0]);
    assert.throws(transaction, /Signup transaction unavailable/);
    assert.throws(handoff, /Enrollment handoff is unavailable/);
    assert.throws(issuer, error => error.code === 'OWNER_CONSENT_ISSUER_NOT_RELEASED');
    assert.equal(await sealEvidence(), 'ACCOUNT_SIGNUP_EVIDENCE_NOT_RELEASED');
    assert.equal(await unifiedCreate(), 'UNIFIED_ACCOUNT_RELEASE_GATE_CLOSED');
    assert.throws(() => coordinatorClient.assertDisposable(), error => error.code === 'ACCOUNT_COORDINATOR_NOT_RELEASED');
    assert.throws(() => datasetDelegation.assertDisposableProvider(),
      error => error.code === 'DATASET_ADMIN_DELEGATION_NOT_RELEASED');
    assert.throws(() => scope.deploymentScope(), error => error.code === 'DEPLOYMENT_SCOPE_UNAVAILABLE');
  });
}

test('hosted staging is a production mode: another NODE_ENV never verifies it', () => {
  // Outside production /auth/signup keeps its development and test behaviour;
  // the hosted-staging checks themselves still refuse.
  for (const [extra, write] of [[{}, hosted], [PROVIDER_TRIPLESTORE, hostedProvider]]) {
    write({ ...extra, NODE_ENV: 'staging' });
    assert.equal(mode.isHostedStagingProvider(), false);
    assert.equal(mode.isHostedStaging(), false);
  }
});
