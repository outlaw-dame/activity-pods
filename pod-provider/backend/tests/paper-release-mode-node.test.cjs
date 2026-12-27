'use strict';

const { test, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const mode = require('../utils/paper-release-mode.mts').default;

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
    fuseki: 'http://fuseki.railway.internal:3030',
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

test('provider CA authorization is versioned, signed and strictly typed', () => {
  const pin = 'a'.repeat(64);
  const result = verify(sign(payload({ v: 2, postgresCaSha256: pin })));
  assert.equal(result.postgresCaSha256, pin);
  assert.equal(verify(sign(payload())).postgresCaSha256, undefined);
  for (const invalid of [null, [pin], pin.toUpperCase(), 'bad']) {
    refused(() => verify(sign(payload({ v: 2, postgresCaSha256: invalid }))));
  }
  refused(() => verify(sign(payload({ postgresCaSha256: pin }))));
  refused(() => verify(sign(payload({ v: 3, postgresCaSha256: pin }))));
  refused(() => verify(sign(payload()), { env: env({ NODE_TLS_REJECT_UNAUTHORIZED: '0' }) }));
});

test('provider PostgreSQL TLS refuses policy-only, mismatched, missing and exposed CA files', () => {
  const scope = require('../utils/paper-deployment-scope.mts').default;
  const { pinnedPostgresTls } = require('../utils/paper-postgres-tls.mts');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'paper-provider-ca-'));
  const caFile = path.join(dir, 'ca.pem');
  const authFile = path.join(dir, 'authorization.json');
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', path.join(dir, 'ca.key'), '-out', caFile, '-days', '1',
      '-subj', '/CN=Disposable provider CA',
      '-addext', 'basicConstraints=critical,CA:TRUE'], { stdio: 'ignore' });
    fs.chmodSync(caFile, 0o600);
    const pem = fs.readFileSync(caFile, 'utf8');
    const cert = new crypto.X509Certificate(pem);
    const pin = crypto.createHash('sha256').update(cert.raw).digest('hex');
    const seconds = Math.floor(Date.now() / 1000);
    const current = { notBefore: seconds - 1, expiresAt: seconds + 300 };
    const write = value => fs.writeFileSync(authFile, sign(payload(value)), { mode: 0o600 });
    const configured = env({ PAPER_STAGING_AUTHORIZATION_FILE: authFile,
      PAPER_PROVIDER_POSTGRES_CA_FILE: caFile });
    const denied = fn => assert.throws(fn, e => e.code === 'DEPLOYMENT_SCOPE_UNAVAILABLE');
    mode._resetForTests({ trustedKeys: [signer.spki] });
    write(current);
    denied(() => scope.postgresTls(configured));
    write({ ...current, v: 2, postgresCaSha256: pin });
    const tls = scope.postgresTls(configured);
    assert.equal(tls.rejectUnauthorized, true);
    assert.equal(tls.ca.trim(), pem.trim());
    assert.ok(Object.isFrozen(tls));
    assert.equal(tls.checkServerIdentity, undefined);
    assert.throws(() => pinnedPostgresTls(pem + pem, pin));
    assert.throws(() => pinnedPostgresTls(pem, pin, Date.parse(cert.validTo)));
    denied(() => scope.postgresTls({ ...configured, PAPER_PROVIDER_POSTGRES_CA_FILE: undefined }));
    denied(() => scope.postgresTls({ ...configured, NODE_TLS_REJECT_UNAUTHORIZED: '0' }));
    fs.chmodSync(caFile, 0o644);
    denied(() => scope.postgresTls(configured));
    fs.chmodSync(caFile, 0o600);
    const link = path.join(dir, 'link.pem');
    fs.symlinkSync(caFile, link);
    denied(() => scope.postgresTls({ ...configured, PAPER_PROVIDER_POSTGRES_CA_FILE: link }));
    write({ ...current, v: 2, postgresCaSha256: 'b'.repeat(64) });
    denied(() => scope.postgresTls(configured));
    write({ ...current, v: 2, postgresCaSha256: pin });
    fs.unlinkSync(authFile);
    denied(() => scope.postgresTls(configured));
    assert.equal(scope.postgresTls({ NODE_ENV: 'test' }), false);
    denied(() => scope.postgresTls({ NODE_ENV: 'production' }));
  } finally {
    mode._resetForTests();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('only the reviewed operator key is trusted by default', () => {
  assert.deepEqual(mode.TRUSTED_STAGING_AUTHORIZATION_KEYS.map(mode.stagingKeyFingerprint),
    ['sha256:d29b8ec9c8f23da813ce8f8af2fd9c93a6b7c2a8769a13d6fa5a055248d76051']);
  assert.ok(Object.isFrozen(mode.TRUSTED_STAGING_AUTHORIZATION_KEYS));
  for (const spki of mode.TRUSTED_STAGING_AUTHORIZATION_KEYS) {
    const key = crypto.createPublicKey({ key: Buffer.from(spki, 'base64'), format: 'der', type: 'spki' });
    assert.equal(key.asymmetricKeyType, 'ed25519');
  }
  // A key generated by anyone else is refused by the default trust list.
  refused(() => mode.verifyHostedStagingAuthorization(sign(payload()), { env: env(), now: () => NOW * 1000 }));
  refused(() => mode.verifyHostedStagingAuthorization(sign(payload()),
    { env: env(), trustedKeys: [], now: () => NOW * 1000 }));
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

test('hosted provider authorization refuses inherited administrator or issuer credentials', () => {
  const signed = sign(payload());
  for (const key of [
    ...require('../utils/triplestore-config.mts').TRIPLESTORE_PASSWORD_ENV,
    'SEMAPPS_TRIPLESTORE_MIRROR_URL',
    'ATPROTO_REPO_PROOF_DSN', 'PGPASSWORD', 'PGUSER',
    'DATASET_ADMIN_AGENT_DSN', 'DATASET_ADMIN_FUSEKI_PASSWORD',
    'PAPER_NATIVE_SAI_READ_PASSWORD',
    'DATASET_ADMIN_SIGNER_PRIVATE_KEY', 'ACCOUNT_COORDINATOR_WORKER_DSN',
    'ACCOUNT_COORDINATOR_ISSUER_KEY', 'ACCOUNT_ISSUER_DSN',
    'ACCOUNT_ISSUER_SIGNING_PEM_B64'
  ]) {
    refused(() => verify(signed, { env: env({ [key]: 'privileged-secret' }) }));
  }
  // Empty unused fields do not grant a credential; the independent
  // credentialed worker will use a separate role-specific admission.
  assert.equal(verify(signed, { env: env({ SEMAPPS_JENA_PASSWORD: '' }) }).mode,
    'hosted-staging');
});

// The ordinary provider holds its own primary triplestore admin password; the
// provider check allows exactly that credential, bound to the signed Fuseki.
const FUSEKI = 'http://fuseki.railway.internal:3030';
// It registers its identities in the public PLC directory and its handles
// live under the signed handle domain.
const PUBLIC_PLC = 'https://plc.directory';
const HANDLE_DOMAIN = 'staging.paper.example.org';
const providerOriginsValue = { ...origins, plc: PUBLIC_PLC, handleDomain: HANDLE_DOMAIN };
const providerPayload = (overrides = {}) => payload({ origins: { ...providerOriginsValue }, ...overrides });
const providerEnv = (overrides = {}) => env({
  SEMAPPS_SPARQL_ENDPOINT: FUSEKI + '/', SEMAPPS_JENA_PASSWORD: 'provider-admin-password',
  APODS_ATPROTO_PLC_DIRECTORY_URL: PUBLIC_PLC, APODS_ATPROTO_HANDLE_DOMAIN: HANDLE_DOMAIN, ...overrides
});
const NO_PROVIDER_CREDENTIAL = { SEMAPPS_SPARQL_ENDPOINT: undefined, SEMAPPS_JENA_PASSWORD: undefined };
function verifyProvider(text, options = {}) {
  return mode.verifyHostedStagingProviderAuthorization(text, {
    env: providerEnv(), trustedKeys: [signer.spki], now: () => NOW * 1000, ...options
  });
}

test('the provider check accepts a verified authorization with the provider triplestore password', () => {
  const signed = sign(providerPayload());
  const result = verifyProvider(signed);
  assert.equal(result.mode, 'hosted-staging');
  assert.equal(result.fuseki, FUSEKI);
  assert.ok(Object.isFrozen(result));
  // Either name of the setting, with either URL name, pointing at the signed Fuseki.
  for (const overrides of [
    { SEMAPPS_JENA_PASSWORD: undefined, SEMAPPS_TRIPLESTORE_PASSWORD: 'provider-admin-password' },
    { SEMAPPS_SPARQL_ENDPOINT: undefined, SEMAPPS_TRIPLESTORE_URL: FUSEKI },
    { SEMAPPS_TRIPLESTORE_URL: FUSEKI + '/', SEMAPPS_TRIPLESTORE_PASSWORD: 'provider-admin-password' }
  ]) assert.equal(verifyProvider(signed, { env: providerEnv(overrides) }).mode, 'hosted-staging');
  // Without the credential the provider check passes too.
  assert.deepEqual(verifyProvider(signed, { env: providerEnv(NO_PROVIDER_CREDENTIAL) }).origins, providerOriginsValue);
  // The plain check, which other code reads as "no storage credential", refuses a provider document,
  // and the provider check refuses a candidate document (Railway PLC, no handle domain).
  refused(() => verify(signed, { env: providerEnv(NO_PROVIDER_CREDENTIAL) }));
  for (const name of ['SEMAPPS_JENA_PASSWORD', 'SEMAPPS_TRIPLESTORE_PASSWORD']) {
    refused(() => verify(signed, { env: providerEnv({ SEMAPPS_JENA_PASSWORD: undefined, [name]: 'x' }) }));
  }
  refused(() => verifyProvider(sign(payload())));
  refused(() => verifyProvider(sign(payload()), { env: providerEnv({ APODS_ATPROTO_PLC_DIRECTORY_URL: origins.plc }) }));
});

test('the ordinary provider uses the public PLC directory and refuses any other PLC origin', () => {
  const signed = sign(providerPayload());
  // The environment may leave the directory unset (its default is the public directory) or name it exactly.
  for (const overrides of [
    {}, { APODS_ATPROTO_PLC_DIRECTORY_URL: undefined }, { APODS_ATPROTO_PLC_DIRECTORY_URL: PUBLIC_PLC + '/' },
    { ATPROTO_PLC_DIRECTORY_URL: PUBLIC_PLC }, { APODS_ATPROTO_PLC_DIRECTORY_URL: undefined, ATPROTO_PLC_DIRECTORY_URL: PUBLIC_PLC }
  ]) assert.equal(verifyProvider(signed, { env: providerEnv(overrides) }).origins.plc, PUBLIC_PLC);
  // Any other PLC origin in the environment refuses.
  for (const value of [
    origins.plc, 'http://plc.directory', 'https://plc.directory:443', 'https://PLC.directory', 'https://plc.directory.evil.example',
    'https://evil.plc.directory', 'http://127.0.0.1:2582', 'http://localhost:2582', 'https://plc.example.org', ''
  ]) {
    refused(() => verifyProvider(signed, { env: providerEnv({ APODS_ATPROTO_PLC_DIRECTORY_URL: value }) }));
    refused(() => verifyProvider(signed, { env: providerEnv({ ATPROTO_PLC_DIRECTORY_URL: value }) }));
  }
  // Any other PLC origin in the signed document refuses, even when the environment names it.
  for (const value of [origins.plc, 'http://plc.directory', 'https://plc.directory/', 'https://plc.example.org', undefined]) {
    const text = sign(providerPayload({ origins: { ...providerOriginsValue, plc: value } }));
    refused(() => verifyProvider(text));
    if (value) refused(() => verifyProvider(text, { env: providerEnv({ APODS_ATPROTO_PLC_DIRECTORY_URL: value }) }));
  }
});

test('the ordinary provider requires the signed staging handle domain', () => {
  const withDomain = value => sign(providerPayload({ origins: { ...providerOriginsValue, handleDomain: value } }));
  for (const value of ['staging.paper.example.org', 'h.paper-staging.co.uk', 'pods.staging.activitypods.org']) {
    assert.equal(verifyProvider(withDomain(value), { env: providerEnv({ APODS_ATPROTO_HANDLE_DOMAIN: value }) })
      .origins.handleDomain, value);
    assert.equal(mode.stagingHandleDomain(value), true);
  }
  for (const value of [
    // Reserved and special-use TLDs.
    'staging.paper.test', 'staging.paper.example', 'staging.paper.invalid', 'staging.paper.localhost', 'staging.paper.local',
    'staging.paper.internal', 'staging.paper.alt', 'staging.paper.onion', 'x.in-addr.arpa',
    // Not a subdomain, not a DNS name, not normalized.
    'example.org', 'org', '', '.staging.paper.example.org', 'staging.paper.example.org.', 'Staging.paper.example.org',
    'staging..paper.example.org', '-staging.paper.example.org', 'staging-.paper.example.org', 'staging.paper.example.1org',
    'staging_paper.example.org', 'staging.paper.example.org:443', '*.staging.paper.example.org', 'a'.repeat(64) + '.example.org',
    `${'a'.repeat(60)}.${'b'.repeat(60)}.${'c'.repeat(60)}.${'d'.repeat(20)}.example.org`,
    // Names the public network or Railway owns.
    'users.bsky.social', 'x.bsky.app', 'x.plc.directory', 'paper.up.railway.app', 'x.railway.app', 'x.railway.internal',
    // Not a string.
    null, 42, ['staging.paper.example.org'], { domain: 'staging.paper.example.org' }
  ]) {
    assert.equal(mode.stagingHandleDomain(value), false, String(value));
    refused(() => verifyProvider(withDomain(value), { env: providerEnv({ APODS_ATPROTO_HANDLE_DOMAIN: value }) }));
  }
  // The environment must name exactly the signed domain.
  const signed = sign(providerPayload());
  for (const value of [undefined, '', 'other.paper.example.org', 'paper.example.org', 'sub.' + HANDLE_DOMAIN,
    HANDLE_DOMAIN + '.', HANDLE_DOMAIN.toUpperCase(), ' ' + HANDLE_DOMAIN]) {
    refused(() => verifyProvider(signed, { env: providerEnv({ APODS_ATPROTO_HANDLE_DOMAIN: value }) }));
  }
  // A document without a handle domain, or with an extra origin, is not a provider document.
  const { handleDomain: _omitted, ...withoutDomain } = providerOriginsValue;
  refused(() => verifyProvider(sign(providerPayload({ origins: withoutDomain }))));
  refused(() => verifyProvider(sign(providerPayload({ origins: { ...providerOriginsValue, pds: origins.provider } }))));
});

test('the provider triplestore password must go to the signed Fuseki', () => {
  const signed = sign(providerPayload());
  for (const overrides of [
    { SEMAPPS_SPARQL_ENDPOINT: undefined },
    { SEMAPPS_SPARQL_ENDPOINT: '' },
    { SEMAPPS_SPARQL_ENDPOINT: 'http://other.railway.internal:3030/' },
    { SEMAPPS_SPARQL_ENDPOINT: 'http://fuseki.railway.internal:3031/' },
    { SEMAPPS_SPARQL_ENDPOINT: 'https://fuseki.railway.internal:3030/' },
    { SEMAPPS_SPARQL_ENDPOINT: 'http://admin:pw@fuseki.railway.internal:3030/' },
    { SEMAPPS_SPARQL_ENDPOINT: FUSEKI + '/other/' },
    { SEMAPPS_SPARQL_ENDPOINT: FUSEKI + '/?x=1' },
    { SEMAPPS_SPARQL_ENDPOINT: 'not a url' },
    { SEMAPPS_TRIPLESTORE_URL: 'http://other.railway.internal:3030/' }
  ]) refused(() => verifyProvider(signed, { env: providerEnv(overrides) }));
});

// The ordinary provider may keep the Oxigraph mirror, which copies every Pod it creates.
const MIRROR = { SEMAPPS_TRIPLESTORE_MIRROR_URL: 'http://oxigraph.railway.internal:3030/',
  SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD: 'mirror-admin-password' };
test('the provider check allows the mirror only as another private Railway store beside its own login', () => {
  const signed = sign(providerPayload());
  assert.equal(verifyProvider(signed, { env: providerEnv(MIRROR) }).mode, 'hosted-staging');
  assert.equal(verifyProvider(signed, { env: providerEnv({ ...MIRROR,
    SEMAPPS_TRIPLESTORE_MIRROR_URL: 'http://oxigraph.railway.internal:3030' }) }).mode, 'hosted-staging');
  assert.equal(verifyProvider(signed, { env: providerEnv({ ...MIRROR, SEMAPPS_TRIPLESTORE_MIRROR_USER: 'admin' }) }).mode,
    'hosted-staging');
  for (const overrides of [
    // One of the pair alone.
    { SEMAPPS_TRIPLESTORE_MIRROR_URL: undefined }, { SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD: undefined },
    { SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD: '' },
    // Anything but a plain private Railway service URL, or the signed Fuseki itself.
    { SEMAPPS_TRIPLESTORE_MIRROR_URL: 'https://oxigraph.railway.internal:3030/' },
    { SEMAPPS_TRIPLESTORE_MIRROR_URL: 'http://oxigraph.railway.internal/' },
    { SEMAPPS_TRIPLESTORE_MIRROR_URL: 'http://oxigraph.example.org:3030/' },
    { SEMAPPS_TRIPLESTORE_MIRROR_URL: 'http://oxigraph-staging.up.railway.app:3030/' },
    { SEMAPPS_TRIPLESTORE_MIRROR_URL: 'http://admin:pw@oxigraph.railway.internal:3030/' },
    { SEMAPPS_TRIPLESTORE_MIRROR_URL: 'http://oxigraph.railway.internal:3030/ds/' },
    { SEMAPPS_TRIPLESTORE_MIRROR_URL: 'http://oxigraph.railway.internal:3030/?x=1' },
    { SEMAPPS_TRIPLESTORE_MIRROR_URL: 'http://oxigraph.railway.internal:3030/#x' },
    { SEMAPPS_TRIPLESTORE_MIRROR_URL: FUSEKI + '/' },
    { SEMAPPS_TRIPLESTORE_MIRROR_URL: 'not a url' },
    // Without the provider's own authorized triplestore login.
    NO_PROVIDER_CREDENTIAL,
    { SEMAPPS_SPARQL_ENDPOINT: 'http://other.railway.internal:3030/' }
  ]) refused(() => verifyProvider(signed, { env: providerEnv({ ...MIRROR, ...overrides }) }));
  // Other privileged variables still refuse beside the mirror.
  refused(() => verifyProvider(signed, { env: providerEnv({ ...MIRROR, PGPASSWORD: 'x' }) }));
  // The candidate (native) check never takes the exception.
  refused(() => verify(sign(payload()), { env: env(MIRROR) }));
  refused(() => verify(signed, { env: providerEnv(MIRROR) }));
});

test('the provider check keeps every other hosted-staging refusal', () => {
  const signed = sign(providerPayload());
  // Other privileged variables still refuse beside the allowed password; a lone mirror variable too.
  for (const key of [
    'SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD', 'SEMAPPS_TRIPLESTORE_MIRROR_URL',
    'PAPER_NATIVE_SAI_READ_PASSWORD', 'ATPROTO_REPO_PROOF_DSN', 'PGPASSWORD', 'PGUSER',
    'DATASET_ADMIN_AGENT_DSN', 'DATASET_ADMIN_FUSEKI_PASSWORD', 'DATASET_ADMIN_SIGNER_PRIVATE_KEY',
    'ACCOUNT_COORDINATOR_WORKER_DSN', 'ACCOUNT_COORDINATOR_ISSUER_KEY', 'ACCOUNT_ISSUER_DSN',
    'ACCOUNT_ISSUER_SIGNING_PEM_B64'
  ]) refused(() => verifyProvider(signed, { env: providerEnv({ [key]: 'privileged-secret' }) }));
  for (const overrides of [
    { NODE_ENV: 'test' }, { NODE_ENV: undefined }, { NODE_ENV: 'development' },
    { PAPER_RELEASE_MODE: 'closed' }, { PAPER_RELEASE_MODE: undefined },
    { PAPER_ACCOUNTS_DISPOSABLE: 'confirmed' }, { ANYTHING_DISPOSABLE: '' },
    { PAPER_HELPER_AUTHORIZATION_FILE: '/x' }, { PAPER_HOSTED_PEER_CHANNEL_FILE: '/x' },
    { RAILWAY_ENVIRONMENT_ID: '00000000-0000-0000-0000-000000000000' }, { RAILWAY_PROJECT_ID: undefined },
    { SEMAPPS_HOME_URL: 'https://paper.example.org/' }, { SEMAPPS_FRONTEND_URL: undefined },
    { APODS_ATPROTO_PLC_DIRECTORY_URL: origins.plc }, { ATPROTO_PLC_DIRECTORY_URL: origins.plc },
    { APODS_ATPROTO_HANDLE_DOMAIN: undefined }, { NODE_TLS_REJECT_UNAUTHORIZED: '0' }
  ]) refused(() => verifyProvider(signed, { env: providerEnv(overrides) }));
  // Signature, trust, expiry and payload checks.
  refused(() => verifyProvider(sign(providerPayload(), keypair().privateKey)));
  refused(() => verifyProvider(signed, { trustedKeys: [] }));
  refused(() => mode.verifyHostedStagingProviderAuthorization(signed, { env: providerEnv(), now: () => NOW * 1000 }));
  refused(() => verifyProvider(sign(providerPayload({ expiresAt: NOW }))));
  refused(() => verifyProvider(sign(providerPayload({ notBefore: NOW + 3600 }))));
  refused(() => verifyProvider(sign(providerPayload({ notBefore: NOW, expiresAt: NOW + 7 * 86400 + 1 }))));
  refused(() => verifyProvider(sign({ ...providerPayload(), admin: true })));
  refused(() => verifyProvider(sign(providerPayload({ mode: 'production' }))));
  refused(() => verifyProvider(sign(providerPayload({ fuseki: 'http://fuseki.railway.internal' }))));
  refused(() => verifyProvider(sign(providerPayload({ origins: { ...providerOriginsValue, callback: 'https://paper.example.org' } }))));
});

test('the provider check re-reads its file and opens provider signup only while it verifies', () => {
  let clock = NOW * 1000;
  const now = () => clock;
  mode._resetForTests({ trustedKeys: [signer.spki] });
  const file = writeAuthorization(sign(providerPayload({ expiresAt: NOW + 120 })));
  const e = providerEnv({ PAPER_STAGING_AUTHORIZATION_FILE: file });
  try {
    assert.equal(mode.hostedStagingProviderAuthorization({ env: e, now }).mode, 'hosted-staging');
    assert.equal(mode.isHostedStagingProvider({ env: e, now }), true);
    assert.equal(mode.providerSignupReleased({ env: e, now }), true);
    // The provider credential never makes the plain check pass.
    assert.equal(mode.isHostedStaging({ env: e, now }), false);
    assert.equal(mode.releaseMode(e), 'closed');
    fs.chmodSync(file, 0o644);
    assert.equal(mode.isHostedStagingProvider({ env: e, now }), false);
    fs.chmodSync(file, 0o600);
    assert.equal(mode.isHostedStagingProvider({ env: { ...e, RAILWAY_ENVIRONMENT_ID: crypto.randomUUID() }, now }), false);
    assert.equal(mode.isHostedStagingProvider({ env: { ...e, PAPER_ACCOUNTS_DISPOSABLE: 'confirmed' }, now }), false);
    assert.equal(mode.isHostedStagingProvider({ env: { ...e, NODE_ENV: 'test' }, now }), false);
    clock = (NOW + 120) * 1000;
    refused(() => mode.hostedStagingProviderAuthorization({ env: e, now }));
    assert.equal(mode.isHostedStagingProvider({ env: e, now }), false);
    assert.equal(mode.providerSignupReleased({ env: e, now }), false);
  } finally {
    fs.rmSync(path.dirname(file), { recursive: true, force: true });
    mode._resetForTests();
  }
  // Closed in every other production configuration; open outside production.
  assert.equal(mode.providerSignupReleased({ env: { NODE_ENV: 'production' } }), false);
  assert.equal(mode.providerSignupReleased({ env: providerEnv({ PAPER_STAGING_AUTHORIZATION_FILE: '/nonexistent' }) }), false);
  assert.equal(mode.hostedStagingProviderAuthorization({ env: { NODE_ENV: 'production' } }), null);
  refused(() => mode.hostedStagingProviderAuthorization({ env: { PAPER_RELEASE_MODE: 'open' } }));
  assert.equal(mode.providerSignupReleased({ env: { NODE_ENV: 'test' } }), true);
  assert.equal(mode.providerSignupReleased({ env: {} }), true);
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

test('Fuseki must be an explicit-port private Railway URL', () => {
  for (const fuseki of [
    'http://fuseki.railway.internal', 'https://fuseki.up.railway.app', 'http://127.0.0.1:3041',
    'http://fuseki.railway.internal:3030/', 'http://admin:pw@fuseki.railway.internal:3030',
    'http://fuseki.railway.internal.evil.example:3030', undefined
  ]) refused(() => verify(sign(payload({ fuseki }))));
  assert.equal(verify(sign(payload())).fuseki, 'http://fuseki.railway.internal:3030');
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

test('the signed authorization closes the moment it expires', () => {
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

test('a previously accepted staging authorization is revoked by file deletion or replacement', () => {
  mode._resetForTests({ trustedKeys: [signer.spki] });
  const valid = sign(payload());
  const file = writeAuthorization(valid);
  const currentEnv = env({ PAPER_STAGING_AUTHORIZATION_FILE: file });
  const now = () => NOW * 1000;
  const authorize = () => mode.hostedStagingAuthorization({ env: currentEnv, now });

  try {
    assert.equal(authorize().mode, 'hosted-staging');

    // Operational revocation must take effect without a process restart.
    fs.unlinkSync(file);
    refused(authorize);
    assert.equal(mode.isHostedStaging({ env: currentEnv, now }), false);

    fs.writeFileSync(file, valid, { mode: 0o600 });
    assert.equal(authorize().mode, 'hosted-staging');

    // An otherwise valid signed replacement for another provider may not
    // inherit the previous decision or bypass the environment binding.
    const otherProvider = sign(payload({ origins: {
      ...origins, provider: 'https://different-provider.up.railway.app'
    } }));
    fs.writeFileSync(file, otherProvider, { mode: 0o600 });
    refused(authorize);
    assert.equal(mode.isHostedStaging({ env: currentEnv, now }), false);

    fs.writeFileSync(file, valid, { mode: 0o600 });
    assert.equal(authorize().mode, 'hosted-staging');

    // Neither changed deployment identity nor adding a disposable test fuse
    // can reuse a previously verified decision.
    refused(() => mode.hostedStagingAuthorization({
      env: { ...currentEnv, RAILWAY_ENVIRONMENT_ID: crypto.randomUUID() }, now
    }));
    refused(() => mode.hostedStagingAuthorization({
      env: { ...currentEnv, PAPER_ACCOUNTS_DISPOSABLE: 'confirmed' }, now
    }));

    fs.chmodSync(file, 0o644);
    refused(authorize);
    fs.chmodSync(file, 0o600);
    assert.equal(authorize().mode, 'hosted-staging');
  } finally {
    fs.rmSync(path.dirname(file), { recursive: true, force: true });
  }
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

test('operator script signs an ordinary-provider authorization for the public PLC directory and the handle domain', () => {
  const script = path.join(__dirname, '..', 'scripts', 'sign-staging-authorization.cjs');
  const pem = signer.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const common = ['--project', PROJECT, '--environment', ENVIRONMENT,
    '--provider', origins.provider, '--frontend', origins.frontend, '--callback', origins.callback,
    '--pg-host', 'postgres.railway.internal', '--pg-database', 'paper', '--fuseki', 'http://fuseki.railway.internal:3030'];
  const run = extra => execFileSync(process.execPath, [script, 'sign', ...common, ...extra],
    { input: pem, stdio: ['pipe', 'pipe', 'pipe'] }).toString();
  for (const extra of [['--handle-domain', HANDLE_DOMAIN], ['--handle-domain', HANDLE_DOMAIN, '--plc', PUBLIC_PLC]]) {
    const result = mode.verifyHostedStagingProviderAuthorization(run(extra),
      { env: providerEnv(), trustedKeys: [signer.spki] });
    assert.deepEqual({ ...result.origins }, providerOriginsValue);
    // A provider document is never a candidate document.
    refused(() => mode.verifyHostedStagingAuthorization(run(extra), { env: providerEnv(NO_PROVIDER_CREDENTIAL),
      trustedKeys: [signer.spki] }));
  }
  assert.equal(mode.verifyHostedStagingProviderAuthorization(run(['--handle-domain', HANDLE_DOMAIN,
    '--pg-ca-sha256', 'c'.repeat(64)]), { env: providerEnv(), trustedKeys: [signer.spki] }).postgresCaSha256, 'c'.repeat(64));
  // Any other PLC origin, a missing or reserved handle domain, and candidate-only arguments are refused.
  for (const extra of [
    ['--handle-domain', HANDLE_DOMAIN, '--plc', origins.plc], ['--handle-domain', HANDLE_DOMAIN, '--plc', 'https://plc.directory/'],
    [], ['--plc', PUBLIC_PLC], ['--handle-domain', 'staging.paper.test'], ['--handle-domain', 'example.org'],
    ['--handle-domain', 'paper.up.railway.app']
  ]) assert.throws(() => run(extra));
});

test('operator script signs a candidate authorization the candidate verifier accepts', () => {
  const script = path.join(__dirname, '..', 'scripts', 'sign-staging-authorization.cjs');
  const pem = signer.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const output = execFileSync(process.execPath, [script, 'sign-candidate',
    '--project', PROJECT, '--environment', ENVIRONMENT,
    '--provider', origins.provider, '--frontend', origins.frontend, '--callback', origins.callback,
    '--plc', origins.plc, '--pg-host', 'postgres.railway.internal', '--pg-database', 'paper',
    '--fuseki', 'http://fuseki.railway.internal:3030', '--days', '2'
  ], { input: pem, stdio: ['pipe', 'pipe', 'pipe'] }).toString();
  const result = mode.verifyHostedStagingAuthorization(output, { env: env(), trustedKeys: [signer.spki] });
  assert.equal(result.expiresAt - result.notBefore, 2 * 86400);
  const pinnedOutput = execFileSync(process.execPath, [script, 'sign-candidate',
    '--project', PROJECT, '--environment', ENVIRONMENT,
    '--provider', origins.provider, '--frontend', origins.frontend, '--callback', origins.callback,
    '--plc', origins.plc, '--pg-host', 'postgres.railway.internal', '--pg-database', 'paper',
    '--fuseki', 'http://fuseki.railway.internal:3030', '--pg-ca-sha256', 'c'.repeat(64)
  ], { input: pem, stdio: ['pipe', 'pipe', 'pipe'] }).toString();
  assert.equal(mode.verifyHostedStagingAuthorization(pinnedOutput,
    { env: env(), trustedKeys: [signer.spki] }).postgresCaSha256, 'c'.repeat(64));
  for (const extra of [['--plc', 'https://plc.directory'], ['--plc', origins.plc, '--handle-domain', HANDLE_DOMAIN]]) {
    assert.throws(() => execFileSync(process.execPath, [script, 'sign-candidate',
      '--project', PROJECT, '--environment', ENVIRONMENT,
      '--provider', origins.provider, '--frontend', origins.frontend, '--callback', origins.callback,
      ...extra, '--pg-host', 'postgres.railway.internal', '--pg-database', 'paper',
      '--fuseki', 'http://fuseki.railway.internal:3030'
    ], { input: pem, stdio: ['pipe', 'pipe', 'pipe'] }));
  }
});


const SERVICE = '0db27130-3985-4e4e-905a-46ed587d201a';
const PRIVATE_DOMAIN = 'paper-coordinator.railway.internal';
const DIGEST = 'a'.repeat(64);
function helperPayload(role = 'coordinator', overrides = {}) {
  return payload({
    mode: 'hosted-staging-helper', role, railwayServiceId: SERVICE,
    privateDomain: PRIVATE_DOMAIN, postgresCaSha256: DIGEST,
    claimIssuerKeySha256: DIGEST, ...overrides
  });
}
function helperEnv(overrides = {}) {
  return {
    NODE_ENV: 'production', PAPER_RELEASE_MODE: 'hosted-staging-helper',
    RAILWAY_PROJECT_ID: PROJECT, RAILWAY_ENVIRONMENT_ID: ENVIRONMENT,
    RAILWAY_SERVICE_ID: SERVICE, RAILWAY_PRIVATE_DOMAIN: PRIVATE_DOMAIN,
    ...overrides
  };
}
function verifyHelper(text, role = 'coordinator', options = {}) {
  return mode.verifyHostedHelperAuthorization(text, role, {
    env: helperEnv(), trustedKeys: [signer.spki], now: () => NOW * 1000, ...options
  });
}

test('hosted helpers are admitted only for their separately signed role and service', () => {
  for (const role of ['coordinator', 'issuer', 'dataset-admin']) {
    const signed = sign(helperPayload(role));
    const result = verifyHelper(signed, role);
    assert.equal(result.role, role);
    assert.equal(result.railwayServiceId, SERVICE);
    assert.equal(result.privateDomain, PRIVATE_DOMAIN);
    assert.ok(Object.isFrozen(result) && Object.isFrozen(result.postgres));
    for (const other of ['coordinator', 'issuer', 'dataset-admin'].filter(x => x !== role)) {
      refused(() => verifyHelper(signed, other));
    }
    refused(() => verify(signed));
  }
  refused(() => verifyHelper(sign(payload())));
  for (const key of ['PAPER_HELPER_CONFIG_FILE', 'PAPER_HELPER_AUTHORIZATION_FILE']) {
    refused(() => verify(sign(payload()), { env: env({ [key]: '/helper.json' }) }));
  }
  refused(() => verifyHelper(sign(helperPayload()), 'provider'));
  const signed = sign(helperPayload());
  for (const changed of [
    { RAILWAY_PROJECT_ID: crypto.randomUUID() },
    { RAILWAY_ENVIRONMENT_ID: crypto.randomUUID() },
    { RAILWAY_SERVICE_ID: crypto.randomUUID() },
    { RAILWAY_PRIVATE_DOMAIN: 'different.railway.internal' },
    { RAILWAY_PUBLIC_DOMAIN: 'public.up.railway.app' },
    { PAPER_STAGING_AUTHORIZATION_FILE: '/provider.json' },
    { PAPER_ACCOUNTS_DISPOSABLE: 'confirmed' },
    { NODE_OPTIONS: '--require /tmp/injected.js' },
    { PGPASSWORD: 'secret' },
    { DATABASE_URL: 'unexpected' },
    { UNKNOWN_SECRET: '' },
    { SEMAPPS_JENA_PASSWORD: 'unexpected' },
    { ACCOUNT_ISSUER_SIGNING_PEM_B64: 'unexpected' }
  ]) refused(() => verifyHelper(signed, 'coordinator', { env: helperEnv(changed) }));
  for (const changed of [
    { privateDomain: 'public.up.railway.app' },
    { privateDomain: 'postgres.railway.internal' },
    { privateDomain: 'fuseki.railway.internal' },
    { postgresCaSha256: [DIGEST] },
    { claimIssuerKeySha256: 'invalid' },
    { expiresAt: NOW },
    { extra: true }
  ]) refused(() => verifyHelper(sign(helperPayload('coordinator', changed)), 'coordinator', {
    env: helperEnv({ RAILWAY_PRIVATE_DOMAIN: changed.privateDomain || PRIVATE_DOMAIN })
  }));
});

test('network helper requires the signed pair of distinct private peer identities', () => {
  const transport = {
    coordinatorDomain: PRIVATE_DOMAIN, issuerDomain: 'paper-issuer.railway.internal',
    coordinatorCertSha256: 'a'.repeat(64), issuerCertSha256: 'b'.repeat(64), caSha256: 'c'.repeat(64)
  };
  const signed = sign(helperPayload('coordinator', { v: 2, transport }));
  const result = verifyHelper(signed);
  assert.deepEqual(result.transport, transport);
  assert.ok(Object.isFrozen(result.transport));
  const issuerEnv = helperEnv({ RAILWAY_PRIVATE_DOMAIN: transport.issuerDomain });
  assert.equal(verifyHelper(sign(helperPayload('issuer', {
    v: 2, privateDomain: transport.issuerDomain, transport
  })), 'issuer', { env: issuerEnv }).role, 'issuer');
  refused(() => verifyHelper(sign(helperPayload('dataset-admin', { v: 2, transport })), 'dataset-admin'));
  refused(() => verifyHelper(sign(helperPayload('coordinator', { transport }))));
  refused(() => verifyHelper(sign(helperPayload('coordinator', { v: 2 }))));
  for (const invalid of [
    { issuerDomain: PRIVATE_DOMAIN },
    { issuerDomain: 'issuer.up.railway.app' },
    { issuerDomain: 'postgres.railway.internal' },
    { coordinatorDomain: 'different.railway.internal' },
    { issuerCertSha256: transport.coordinatorCertSha256 },
    { caSha256: [transport.caSha256] },
    { issuerCertSha256: 'invalid' },
    { extra: true }
  ]) refused(() => verifyHelper(sign(helperPayload('coordinator', {
    v: 2, transport: { ...transport, ...invalid }
  }))));
  refused(() => verifyHelper(sign(helperPayload()), 'coordinator',
    { env: helperEnv({ PAPER_HELPER_TRANSPORT_FILE: '/transport.json' }) }));
  refused(() => verify(sign(payload()),
    { env: env({ PAPER_HELPER_TRANSPORT_FILE: '/transport.json' }) }));
});

test('offline signer can issue a role-specific authorization without accepting it as provider scope', () => {
  const script = path.join(__dirname, '..', 'scripts', 'sign-staging-authorization.cjs');
  const pem = signer.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const args = [script, 'sign-helper',
    '--project', PROJECT, '--environment', ENVIRONMENT,
    '--provider', origins.provider, '--frontend', origins.frontend, '--callback', origins.callback,
    '--plc', origins.plc, '--pg-host', 'postgres.railway.internal', '--pg-database', 'paper',
    '--fuseki', 'http://fuseki.railway.internal:3030', '--days', '1',
    '--role', 'coordinator', '--service', SERVICE, '--private-domain', PRIVATE_DOMAIN,
    '--pg-ca-sha256', DIGEST, '--claim-key-sha256', DIGEST];
  const output = execFileSync(process.execPath, args, { input: pem, stdio: ['pipe', 'pipe', 'pipe'] }).toString();
  assert.equal(verifyHelper(output, 'coordinator', { now: Date.now }).role, 'coordinator');
  refused(() => verify(output, { now: Date.now }));
});

test('isolated helper config pins database TLS and claim keys, rejects scope drift and secret mixing', () => {
  const { loadHostedHelperConfig } = require('../utils/paper-hosted-helper-config.mts');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'paper-helper-config-'));
  const authPath = path.join(dir, 'auth.json');
  const configPath = path.join(dir, 'config.json');
  const caPath = path.join(dir, 'ca.pem');
  const caKeyPath = path.join(dir, 'ca-key.pem');
  const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
  const reject = fn => assert.throws(fn, e => e.code === 'HOSTED_HELPER_CONFIG_REFUSED' &&
    e.message === 'Hosted helper configuration refused');
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', caKeyPath, '-out', caPath, '-days', '1', '-subj', '/CN=Ephemeral test CA',
      '-addext', 'basicConstraints=critical,CA:TRUE'], { stdio: 'ignore' });
    const ca = fs.readFileSync(caPath, 'utf8');
    const claim = crypto.generateKeyPairSync('ed25519');
    const publicPem = claim.publicKey.export({ type: 'spki', format: 'pem' });
    const privatePem = claim.privateKey.export({ type: 'pkcs8', format: 'pem' });
    const pin = hash(claim.publicKey.export({ type: 'spki', format: 'der' }));
    const caPin = hash(new crypto.X509Certificate(ca).raw);
    const mac = () => crypto.randomBytes(32).toString('base64url');
    const write = (filename, value) => {
      fs.writeFileSync(filename, value, { mode: 0o600 });
      fs.chmodSync(filename, 0o600);
    };
    const env = helperEnv({ PAPER_HELPER_AUTHORIZATION_FILE: authPath, PAPER_HELPER_CONFIG_FILE: configPath });
    mode._resetForTests({ trustedKeys: [signer.spki] });
    const seconds = Math.floor(Date.now() / 1000);
    const signedRole = role => sign(helperPayload(role, { notBefore: seconds - 1,
      expiresAt: seconds + 300, postgresCaSha256: caPin, claimIssuerKeySha256: pin }));
    const base = login => ({
      postgresDsn: 'postgres://' + login + ':' + mac() + '@postgres.railway.internal:5432/paper',
      postgresCaPem: ca
    });
    const configs = {
      coordinator: { ...base('paper_account_hosted_coordinator_login'), providerMacKey: mac(),
        issuerMacKey: mac(), claimIssuerPublicKeyPem: publicPem },
      issuer: { ...base('paper_account_hosted_issuer_login'), issuerMacKey: mac(), claimSigningPrivateKeyPem: privatePem },
      'dataset-admin': { ...base('paper_dataset_hosted_admin_login'), claimIssuerPublicKeyPem: publicPem,
        fusekiAdminUsername: 'staging-provisioner', fusekiAdminPassword: mac(), podDataPassword: mac() }
    };
    for (const role of Object.keys(configs)) {
      write(authPath, signedRole(role));
      write(configPath, JSON.stringify(configs[role]));
      const admitted = loadHostedHelperConfig(role, { env });
      assert.equal(admitted.assertCurrent(), true);
      assert.equal(admitted.postgres.ssl.rejectUnauthorized, true);
      assert.equal(admitted.postgres.host, 'postgres.railway.internal');
      assert.equal(admitted.postgres.database, 'paper');
      assert.ok(Object.isFrozen(admitted.postgres.ssl));
      for (const other of Object.keys(configs).filter(x => x !== role)) {
        write(configPath, JSON.stringify(configs[other]));
        reject(() => loadHostedHelperConfig(role, { env }));
        reject(admitted.assertCurrent);
      }
      write(configPath, JSON.stringify(configs[role]));
      assert.equal(admitted.assertCurrent(), true);
      for (const changed of [
        { postgresDsn: configs[role].postgresDsn + '?sslmode=disable' },
        { postgresDsn: configs[role].postgresDsn.replace('postgres.railway.internal', 'evil.example') },
        { postgresDsn: configs[role].postgresDsn.replace(':5432/paper', ':5432/other') },
        { postgresCaPem: ca + ca },
        { arbitrarySecret: 'unexpected' }
      ]) {
        write(configPath, JSON.stringify({ ...configs[role], ...changed }));
        reject(() => loadHostedHelperConfig(role, { env }));
      }
      write(configPath, JSON.stringify(configs[role]));
      fs.chmodSync(configPath, 0o644);
      reject(admitted.assertCurrent);
      reject(() => loadHostedHelperConfig(role, { env }));
      fs.chmodSync(configPath, 0o600);
      fs.unlinkSync(authPath);
      reject(admitted.assertCurrent);
    }
    write(authPath, signedRole('coordinator'));
    const coordinator = configs.coordinator;
    for (const changed of [
      { providerMacKey: coordinator.issuerMacKey },
      { providerMacKey: decodeURIComponent(new URL(coordinator.postgresDsn).password) },
      { issuerMacKey: decodeURIComponent(new URL(coordinator.postgresDsn).password) },
      { claimIssuerPublicKeyPem: privatePem },
      { claimIssuerPublicKeyPem: crypto.generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }) }
    ]) {
      write(configPath, JSON.stringify({ ...coordinator, ...changed }));
      reject(() => loadHostedHelperConfig('coordinator', { env }));
    }
    write(configPath, JSON.stringify(coordinator));
    write(authPath, sign(helperPayload('coordinator', { notBefore: seconds - 1,
      expiresAt: seconds + 300, postgresCaSha256: DIGEST, claimIssuerKeySha256: pin })));
    reject(() => loadHostedHelperConfig('coordinator', { env }));
    write(authPath, signedRole('issuer'));
    write(configPath, JSON.stringify({ ...configs.issuer,
      issuerMacKey: decodeURIComponent(new URL(configs.issuer.postgresDsn).password) }));
    reject(() => loadHostedHelperConfig('issuer', { env }));
    write(authPath, signedRole('dataset-admin'));
    for (const password of ['fixture-admin-only', mac() + '\n', mac() + '\x00', mac() + '\x7f']) {
      write(configPath, JSON.stringify({ ...configs['dataset-admin'], fusekiAdminPassword: password }));
      reject(() => loadHostedHelperConfig('dataset-admin', { env }));
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('signed V3 Fuseki identity is HTTPS-only and exclusively dataset-admin scoped', () => {
  const policy = { caSha256: 'b'.repeat(64), certSha256: 'c'.repeat(64) };
  const storage = { v: 3, fuseki: 'https://fuseki.railway.internal:3443', fusekiTls: policy };
  const result = verifyHelper(sign(helperPayload('dataset-admin', storage)), 'dataset-admin');
  assert.equal(result.fuseki, storage.fuseki);
  assert.deepEqual(result.fusekiTls, policy);
  assert.ok(Object.isFrozen(result.fusekiTls));
  for (const role of ['coordinator', 'issuer'])
    refused(() => verifyHelper(sign(helperPayload(role, storage)), role));
  refused(() => verify(sign(helperPayload('dataset-admin', storage))));
  for (const fuseki of [
    'http://fuseki.railway.internal:3030', 'https://fuseki.railway.internal',
    'https://fuseki.railway.internal:3443/path', 'https://fuseki.railway.internal:3443/?q=1',
    'https://user@fuseki.railway.internal:3443', 'https://external.example:3443',
    'https://postgres.railway.internal:3443', 'https://' + PRIVATE_DOMAIN + ':3443'
  ]) refused(() => verifyHelper(sign(helperPayload('dataset-admin', { ...storage, fuseki })), 'dataset-admin'));
  for (const fusekiTls of [
    { ...policy, certSha256: policy.caSha256 }, { ...policy, certSha256: 'bad' },
    { ...policy, extra: true }, { caSha256: policy.caSha256 }
  ]) refused(() => verifyHelper(sign(helperPayload('dataset-admin', { ...storage, fusekiTls })), 'dataset-admin'));
  refused(() => verifyHelper(sign(helperPayload('dataset-admin', { ...storage, v: 1 })), 'dataset-admin'));
  refused(() => verifyHelper(sign(helperPayload('dataset-admin', { ...storage, v: 2 })), 'dataset-admin'));
  assert.equal(verifyHelper(sign(helperPayload('dataset-admin')), 'dataset-admin').fusekiTls, undefined);
});

test('offline signer emits only a valid role-specific Fuseki HTTPS authorization', () => {
  const script = path.join(__dirname, '..', 'scripts', 'sign-staging-authorization.cjs');
  const pem = signer.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const args = [script, 'sign-helper', '--project', PROJECT, '--environment', ENVIRONMENT,
    '--provider', origins.provider, '--frontend', origins.frontend, '--callback', origins.callback,
    '--plc', origins.plc, '--pg-host', 'postgres.railway.internal', '--pg-database', 'paper',
    '--fuseki', 'https://fuseki.railway.internal:3443', '--role', 'dataset-admin',
    '--service', SERVICE, '--private-domain', PRIVATE_DOMAIN,
    '--pg-ca-sha256', DIGEST, '--claim-key-sha256', DIGEST,
    '--fuseki-ca-sha256', 'b'.repeat(64), '--fuseki-cert-sha256', 'c'.repeat(64)];
  const run = values => execFileSync(process.execPath, values, {
    input: pem, stdio: ['pipe', 'pipe', 'pipe']
  }).toString();
  const result = verifyHelper(run(args), 'dataset-admin', { now: Date.now });
  assert.equal(result.fusekiTls.certSha256, 'c'.repeat(64));
  assert.throws(() => run(args.slice(0, -2)));
  assert.throws(() => run(args.map(x => x === 'dataset-admin' ? 'issuer' : x)));
  assert.throws(() => run(args.map(x => x === 'https://fuseki.railway.internal:3443'
    ? 'http://fuseki.railway.internal:3030' : x)));
});

test('Fuseki transport enforces real TLS hostname and leaf pin, refuses stale CA admission', async () => {
  const tls = require('node:tls');
  const { once } = require('node:events');
  const { loadHostedFusekiTransport } = require('../utils/paper-hosted-helper-transport.mts');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'paper-fuseki-tls-'));
  const file = name => path.join(dir, name);
  const domain = 'fuseki.railway.internal';
  const hash = pem => crypto.createHash('sha256').update(new crypto.X509Certificate(pem).raw).digest('hex');
  const run = args => execFileSync('openssl', args, { stdio: 'ignore' });
  const certPair = (name, host, serial) => {
    run(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + host,
      '-keyout', file(name + '.key'), '-out', file(name + '.csr')]);
    fs.writeFileSync(file(name + '.ext'), 'basicConstraints=critical,CA:FALSE\n' +
      'subjectAltName=DNS:' + host + '\nextendedKeyUsage=serverAuth\n');
    run(['x509', '-req', '-in', file(name + '.csr'), '-CA', file('ca.pem'),
      '-CAkey', file('ca.key'), '-set_serial', String(serial), '-days', '1',
      '-extfile', file(name + '.ext'), '-out', file(name + '.pem')]);
    return { key: fs.readFileSync(file(name + '.key')), cert: fs.readFileSync(file(name + '.pem')) };
  };
  let active = true;
  try {
    run(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
      '-subj', '/CN=Ephemeral Fuseki CA', '-addext', 'basicConstraints=critical,CA:TRUE',
      '-keyout', file('ca.key'), '-out', file('ca.pem')]);
    const ca = fs.readFileSync(file('ca.pem'), 'utf8');
    fs.chmodSync(file('ca.pem'), 0o600);
    const expected = certPair('expected', domain, 1);
    const alternative = certPair('alternative', domain, 2);
    const wrongHost = certPair('wrong', 'other.railway.internal', 3);
    const authorization = verifyHelper(sign(helperPayload('dataset-admin', {
      v: 3, fuseki: 'https://' + domain + ':3443',
      fusekiTls: { caSha256: hash(ca), certSha256: hash(expected.cert) }
    })), 'dataset-admin');
    const config = { authorization, assertCurrent() { if (!active) throw Error('withdrawn'); } };
    const storageEnv = { PAPER_HELPER_TRANSPORT_FILE: file('ca.pem') };
    const transport = loadHostedFusekiTransport(config, storageEnv);
    assert.equal(transport.origin, 'https://' + domain + ':3443');
    assert.equal(transport.tls.rejectUnauthorized, true);
    assert.equal(transport.tls.servername, domain);
    assert.ok(Object.isFrozen(transport.tls));
    const connect = async (pair, clientTransport = transport) => {
      const server = tls.createServer(pair, socket => socket.end());
      server.on('tlsClientError', () => {});
      server.listen(0, '127.0.0.1');
      await once(server, 'listening');
      let socket;
      try {
        await new Promise((resolve, reject) => {
          socket = tls.connect({ host: '127.0.0.1', port: server.address().port,
            ...clientTransport.tls }, () => {
            try {
              assert.equal(socket.authorized, true);
              clientTransport.assertPeer(socket.getPeerCertificate());
              resolve();
            } catch (error) { reject(error); }
          });
          socket.once('error', reject);
          socket.setTimeout(3000, () => socket.destroy(Error('TLS proof timeout')));
        });
      } finally {
        socket?.destroy();
        await new Promise(resolve => server.close(resolve));
      }
    };
    await connect(expected);
    await assert.rejects(connect(alternative));
    const wrongPinConfig = { ...config, authorization: { ...authorization,
      fusekiTls: { ...authorization.fusekiTls, certSha256: hash(wrongHost.cert) } } };
    await assert.rejects(connect(wrongHost, loadHostedFusekiTransport(wrongPinConfig, storageEnv)));
    const reject = fn => assert.throws(fn, error => error.code === 'HOSTED_HELPER_TRANSPORT_REFUSED');
    reject(() => loadHostedFusekiTransport({ ...config, authorization: { ...authorization,
      role: 'coordinator' } }, storageEnv));
    reject(() => loadHostedFusekiTransport({ ...config, authorization: { ...authorization,
      fuseki: 'http://' + domain + ':3030' } }, storageEnv));
    fs.chmodSync(file('ca.pem'), 0o644);
    reject(transport.assertCurrent);
    reject(() => loadHostedFusekiTransport(config, storageEnv));
    fs.chmodSync(file('ca.pem'), 0o600);
    fs.writeFileSync(file('ca.pem'), ca + ca);
    reject(transport.assertCurrent);
    reject(() => loadHostedFusekiTransport(config, storageEnv));
    fs.writeFileSync(file('ca.pem'), ca);
    transport.assertCurrent();
    active = false;
    reject(transport.assertCurrent);
    await assert.rejects(connect(expected));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
