'use strict';

/**
 * Single source of truth for the hosted staging signup mode.
 *
 * Three modes exist:
 *  - closed            production default; unified signup returns 503.
 *  - test-disposable   NODE_ENV=test with the existing *_DISPOSABLE fuses. Each
 *                      gate keeps checking its own flags exactly as before;
 *                      this module does not change that path.
 *  - hosted-staging    NODE_ENV=production on a disposable hosted deployment,
 *                      opened only by a short-lived Ed25519-signed staging
 *                      authorization that names the exact Railway project,
 *                      environment, origins and database.
 *
 * Fixture paths that fabricate evidence (synthetic repo bootstrap, fixture
 * attestations) never consult this module, so they stay unreachable in
 * hosted-staging.
 *
 * Every failure is fail-closed and reported with one generic error; the
 * reason never includes file contents, keys or environment values.
 */

const fs = require('node:fs');
const crypto = require('node:crypto');

// Ed25519 public keys allowed to sign staging authorizations, as base64
// SPKI DER. Adding or removing a key is a reviewed source change; each key's
// SHA-256 fingerprint is also recorded in the federation repository's
// deploy/paper-staging/lock.json. The private key is held offline by the
// staging operator (age-encrypted) and never stored in CI, GitHub or Railway.
const TRUSTED_STAGING_AUTHORIZATION_KEYS = Object.freeze([
  // Paper staging operator key, generated 2026-12-03.
  // sha256:d29b8ec9c8f23da813ce8f8af2fd9c93a6b7c2a8769a13d6fa5a055248d76051
  'MCowBQYDK2VwAyEAOVcGXzAyDz4mhnvMOGWH6xmk9BBk0nqE3nSF3jjL/gk='
]);

// Hosted staging may only use Railway-generated public domains and Railway
// private networking. Production uses neither, so a leaked authorization
// cannot be pointed at production names.
const PUBLIC_HOST_SUFFIX = '.up.railway.app';
const PRIVATE_HOST_SUFFIX = '.railway.internal';
const FORBIDDEN_HOSTS = Object.freeze(['plc.directory', 'bsky.social', 'bsky.app', 'bsky.network']);

// A hosted provider is NOT an administrator or claim issuer. These names
// identify privileges that belong only in independently restricted workers.
// Checking them once here prevents partial signup gates from opening before
// downstream coordinator/delegation code has a chance to reject the process.
// Do not infer safety from empty values: an empty credential cannot work, but
// a nonempty privileged credential is an immediate release refusal.
const HOSTED_PROVIDER_PRIVILEGED_ENV = Object.freeze([
  'SEMAPPS_JENA_PASSWORD',
  'SEMAPPS_TRIPLESTORE_PASSWORD',
  'ATPROTO_REPO_PROOF_DSN',
  'PGPASSWORD',
  'PGUSER',
  'DATASET_ADMIN_AGENT_DSN',
  'DATASET_ADMIN_FUSEKI_PASSWORD',
  'DATASET_ADMIN_SIGNER_PRIVATE_KEY',
  'ACCOUNT_COORDINATOR_WORKER_DSN',
  'ACCOUNT_COORDINATOR_ISSUER_KEY',
  'ACCOUNT_ISSUER_DSN',
  'ACCOUNT_ISSUER_SIGNING_PEM_B64'
]);

const MAX_LIFETIME_SECONDS = 7 * 24 * 60 * 60;
const CLOCK_SKEW_SECONDS = 60;
const MAX_FILE_BYTES = 8192;
const ORIGIN_KEYS = Object.freeze(['provider', 'frontend', 'callback', 'plc']);
const PAYLOAD_KEYS = Object.freeze([
  'v', 'mode', 'railwayProjectId', 'railwayEnvironmentId', 'origins', 'postgres', 'fuseki', 'notBefore', 'expiresAt'
]);

class HostedStagingRefused extends Error {
  constructor() {
    super('Hosted staging authorization refused');
    this.code = 'HOSTED_STAGING_AUTHORIZATION_REFUSED';
  }
}
function refuse() { throw new HostedStagingRefused(); }

function exactKeys(value, keys) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

function railwayId(value) {
  return typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value);
}

function stagingOrigin(value) {
  if (typeof value !== 'string' || value.length > 253 + 8) return false;
  let url;
  try { url = new URL(value); } catch { return false; }
  const host = url.hostname;
  return url.protocol === 'https:' && url.origin === value && !url.port &&
    host.endsWith(PUBLIC_HOST_SUFFIX) && host.length > PUBLIC_HOST_SUFFIX.length &&
    !FORBIDDEN_HOSTS.some(name => host === name || host.endsWith('.' + name));
}

// Private Railway services are reached over Railway's encrypted private
// network by plain HTTP with an explicit port, e.g. http://fuseki.railway.internal:3030
function privateServiceUrl(value, protocol = 'http:') {
  if (typeof value !== 'string' || value.length > 200) return false;
  let url;
  try { url = new URL(value); } catch { return false; }
  return url.protocol === protocol && url.origin === value && url.port !== '' &&
    /^[a-z0-9-]{1,63}\.railway\.internal$/.test(url.hostname);
}

function canonicalBase64url(value, length) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value || (length && bytes.length !== length)) return null;
  return bytes;
}

function readOwnerOnlyFile(filename) {
  if (typeof filename !== 'string' || !filename.startsWith('/')) refuse();
  let fd;
  try {
    fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  } catch { refuse(); }
  const buffer = Buffer.alloc(MAX_FILE_BYTES + 1);
  try {
    const stat = fs.fstatSync(fd);
    // Owner-only and owned by the runtime user, like the local runtime's
    // private configuration. Group or world access refuses.
    if (!stat.isFile() || stat.uid !== process.getuid() || (stat.mode & 0o077) ||
        stat.size < 2 || stat.size > MAX_FILE_BYTES) refuse();
    const length = fs.readSync(fd, buffer, 0, buffer.length, 0);
    if (length !== stat.size) refuse();
    return buffer.subarray(0, length).toString('utf8');
  } finally {
    buffer.fill(0);
    fs.closeSync(fd);
  }
}

// Distinct signed role documents use exactly the same envelope, time and
// deployment checks. A provider authorization is never a helper capability.
function verifySignedPayload(text, trustedKeys) {
  if (typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > MAX_FILE_BYTES ||
      !Array.isArray(trustedKeys) || trustedKeys.length === 0) refuse();

  const envelope = JSON.parse(text);
  if (!exactKeys(envelope, ['payload', 'signature'])) refuse();
  const payloadBytes = canonicalBase64url(envelope.payload);
  const signature = canonicalBase64url(envelope.signature, 64);
  if (!payloadBytes || payloadBytes.length > 4096 || !signature) refuse();

  const verified = trustedKeys.some(spki => {
    try {
      const key = crypto.createPublicKey({ key: Buffer.from(spki, 'base64'), format: 'der', type: 'spki' });
      return key.asymmetricKeyType === 'ed25519' && crypto.verify(null, payloadBytes, key, signature);
    } catch { return false; }
  });
  if (!verified) refuse();

  return JSON.parse(payloadBytes.toString('utf8'));
}

function verifyDeploymentPayload(payload, env, now, fusekiProtocol = 'http:') {
  if (!railwayId(payload.railwayProjectId) || !railwayId(payload.railwayEnvironmentId) ||
      env.RAILWAY_PROJECT_ID !== payload.railwayProjectId ||
      env.RAILWAY_ENVIRONMENT_ID !== payload.railwayEnvironmentId) refuse();

  if (!exactKeys(payload.origins, ORIGIN_KEYS) ||
      !ORIGIN_KEYS.every(name => stagingOrigin(payload.origins[name]))) refuse();

  if (!exactKeys(payload.postgres, ['host', 'database']) ||
      typeof payload.postgres.host !== 'string' ||
      !/^[a-z0-9-]{1,63}\.railway\.internal$/.test(payload.postgres.host) ||
      !payload.postgres.host.endsWith(PRIVATE_HOST_SUFFIX) ||
      typeof payload.postgres.database !== 'string' ||
      !/^[a-z_][a-z0-9_]{0,62}$/.test(payload.postgres.database)) refuse();

  if (!privateServiceUrl(payload.fuseki, fusekiProtocol)) refuse();

  const { notBefore, expiresAt } = payload;
  const nowSeconds = Math.floor(now() / 1000);
  if (!Number.isSafeInteger(notBefore) || !Number.isSafeInteger(expiresAt) ||
      expiresAt <= notBefore || expiresAt - notBefore > MAX_LIFETIME_SECONDS ||
      nowSeconds + CLOCK_SKEW_SECONDS < notBefore || nowSeconds >= expiresAt) refuse();
}

const HELPER_ROLES = Object.freeze(['coordinator', 'issuer', 'dataset-admin']);
const HELPER_PAYLOAD_KEYS = Object.freeze([...PAYLOAD_KEYS,
  'role', 'railwayServiceId', 'privateDomain', 'postgresCaSha256', 'claimIssuerKeySha256']);
// Network-capable helper authorizations bind both ends of the one allowed
// coordinator-to-issuer channel. V1 remains service-local only.
const TRANSPORT_KEYS = Object.freeze([
  'coordinatorDomain', 'issuerDomain', 'coordinatorCertSha256', 'issuerCertSha256', 'caSha256'
]);
function privateDomain(value) {
  return typeof value === 'string' && /^[a-z0-9-]{1,63}\.railway\.internal$/.test(value);
}
function digestHex(value) {
  return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
}
function verifyHelperTransport(payload) {
  const transport = payload.transport;
  if (!['coordinator', 'issuer'].includes(payload.role) ||
      !exactKeys(transport, TRANSPORT_KEYS) ||
      !privateDomain(transport.coordinatorDomain) || !privateDomain(transport.issuerDomain) ||
      transport.coordinatorDomain === transport.issuerDomain ||
      transport[payload.role + 'Domain'] !== payload.privateDomain ||
      [transport.coordinatorDomain, transport.issuerDomain].some(
        domain => domain === payload.postgres.host || domain === new URL(payload.fuseki).hostname) ||
      !digestHex(transport.caSha256) || !digestHex(transport.coordinatorCertSha256) ||
      !digestHex(transport.issuerCertSha256) ||
      transport.coordinatorCertSha256 === transport.issuerCertSha256) refuse();
}
// V3 is a dataset-admin-only storage identity. It does not authorize a
// coordinator/admin RPC listener or extend the legacy HTTP origin.
function verifyFusekiTransport(payload) {
  const trust = payload.fusekiTls;
  if (payload.role !== 'dataset-admin' || !exactKeys(trust, ['caSha256', 'certSha256']) ||
      !digestHex(trust.caSha256) || !digestHex(trust.certSha256) ||
      trust.caSha256 === trust.certSha256 ||
      new URL(payload.fuseki).hostname === payload.postgres.host) refuse();
}
const HELPER_ENV_KEYS = Object.freeze([
  'NODE_ENV', 'PAPER_RELEASE_MODE', 'PAPER_HELPER_AUTHORIZATION_FILE', 'PAPER_HELPER_CONFIG_FILE',
  'PAPER_HELPER_TRANSPORT_FILE',
  'RAILWAY_PROJECT_ID', 'RAILWAY_ENVIRONMENT_ID', 'RAILWAY_SERVICE_ID', 'RAILWAY_PRIVATE_DOMAIN'
]);

/**
 * Nonactivated helper admission contract. Each executable must supply its
 * fixed expected role, never a role chosen by the environment or a request.
 * Railway metadata is a deployment binding, not workload attestation.
 * An explicit launcher allowlist and separately injected owner-only config
 * are required; no ambient DB, provider, issuer or admin secrets enter
 * this process. The deployment must still prove independent service custody.
 */
function verifyHostedHelperAuthorization(text, expectedRole, {
  env = process.env, trustedKeys = TRUSTED_STAGING_AUTHORIZATION_KEYS, now = () => Date.now()
} = {}) {
  try {
    if (!HELPER_ROLES.includes(expectedRole) || env.NODE_ENV !== 'production' ||
        env.PAPER_RELEASE_MODE !== 'hosted-staging-helper' ||
        Object.keys(env).some(name => !HELPER_ENV_KEYS.includes(name))) refuse();
    const payload = verifySignedPayload(text, trustedKeys);
    const network = payload.v === 2;
    const storage = payload.v === 3;
    const extraKeys = network ? ['transport'] : storage ? ['fusekiTls'] : [];
    if ((!network && !storage && payload.v !== 1) ||
        !exactKeys(payload, [...HELPER_PAYLOAD_KEYS, ...extraKeys]) ||
        payload.mode !== 'hosted-staging-helper' || payload.role !== expectedRole ||
        (!network && !storage && env.PAPER_HELPER_TRANSPORT_FILE !== undefined)) refuse();
    verifyDeploymentPayload(payload, env, now, storage ? 'https:' : 'http:');
    if (!railwayId(payload.railwayServiceId) || payload.railwayServiceId !== env.RAILWAY_SERVICE_ID ||
        typeof payload.privateDomain !== 'string' ||
        !/^[a-z0-9-]{1,63}\.railway\.internal$/.test(payload.privateDomain) ||
        payload.privateDomain !== env.RAILWAY_PRIVATE_DOMAIN ||
        payload.privateDomain === payload.postgres.host ||
        payload.privateDomain === new URL(payload.fuseki).hostname ||
        typeof payload.postgresCaSha256 !== 'string' ||
        !/^[a-f0-9]{64}$/.test(payload.postgresCaSha256) ||
        typeof payload.claimIssuerKeySha256 !== 'string' ||
        !/^[a-f0-9]{64}$/.test(payload.claimIssuerKeySha256)) refuse();
    if (network) verifyHelperTransport(payload);
    if (storage) verifyFusekiTransport(payload);
    return Object.freeze({
      mode: payload.mode, role: payload.role,
      ...(network ? { transport: Object.freeze({ ...payload.transport }) } : {}),
      ...(storage ? { fusekiTls: Object.freeze({ ...payload.fusekiTls }) } : {}),
      railwayProjectId: payload.railwayProjectId, railwayEnvironmentId: payload.railwayEnvironmentId,
      railwayServiceId: payload.railwayServiceId, privateDomain: payload.privateDomain,
      origins: Object.freeze({ ...payload.origins }),
      postgres: Object.freeze({ ...payload.postgres }), fuseki: payload.fuseki,
      postgresCaSha256: payload.postgresCaSha256, claimIssuerKeySha256: payload.claimIssuerKeySha256,
      notBefore: payload.notBefore, expiresAt: payload.expiresAt
    });
  } catch (error) {
    if (error instanceof HostedStagingRefused) throw error;
    refuse();
  }
}

// Do not cache helper authorization, even across requests in the same process.
function hostedHelperAuthorization(expectedRole, { env = process.env, now = () => Date.now() } = {}) {
  const text = readOwnerOnlyFile(env.PAPER_HELPER_AUTHORIZATION_FILE);
  return verifyHostedHelperAuthorization(text, expectedRole, {
    env, now, trustedKeys: testTrustedKeys || TRUSTED_STAGING_AUTHORIZATION_KEYS
  });
}

/**
 * Verify an authorization document against the environment. Returns a frozen
 * description of the hosted deployment, or throws HostedStagingRefused.
 * `trustedKeys` and `now` exist for tests; production callers use defaults.
 */
function verifyHostedStagingAuthorization(text, {
  env = process.env, trustedKeys = TRUSTED_STAGING_AUTHORIZATION_KEYS, now = () => Date.now()
} = {}) {
  try {
    if (env.NODE_ENV !== 'production' || env.PAPER_RELEASE_MODE !== 'hosted-staging') refuse();
    // Never mix the test fuses with hosted staging.
    if (Object.keys(env).some(name => name.endsWith('_DISPOSABLE') ||
        name === 'PAPER_HELPER_AUTHORIZATION_FILE' || name === 'PAPER_HELPER_CONFIG_FILE' ||
        name === 'PAPER_HELPER_TRANSPORT_FILE')) refuse();
    if (HOSTED_PROVIDER_PRIVILEGED_ENV.some(name =>
      typeof env[name] === 'string' && env[name].length > 0)) refuse();
    const payload = verifySignedPayload(text, trustedKeys);
    // V1 remains a policy-only staging document. V2 additionally authorizes
    // the exact PostgreSQL CA; the legacy document cannot open a DB transport.
    const pinned = payload.v === 2;
    if ((!pinned && payload.v !== 1) || payload.mode !== 'hosted-staging' ||
        !exactKeys(payload, pinned ? [...PAYLOAD_KEYS, 'postgresCaSha256'] : PAYLOAD_KEYS) ||
        (pinned && (typeof payload.postgresCaSha256 !== 'string' ||
          !/^[a-f0-9]{64}$/.test(payload.postgresCaSha256)))) refuse();
    if (env.NODE_TLS_REJECT_UNAUTHORIZED === '0') refuse();
    verifyDeploymentPayload(payload, env, now);
    const { provider, frontend, plc } = payload.origins;
    if (env.SEMAPPS_HOME_URL !== provider + '/' || env.SEMAPPS_FRONTEND_URL !== frontend + '/') refuse();
    for (const name of ['APODS_ATPROTO_PLC_DIRECTORY_URL', 'ATPROTO_PLC_DIRECTORY_URL']) {
      if (env[name] !== undefined && env[name] !== plc && env[name] !== plc + '/') refuse();
    }
    if (env.APODS_ATPROTO_PLC_DIRECTORY_URL === undefined) refuse();

    return Object.freeze({
      mode: 'hosted-staging',
      railwayProjectId: payload.railwayProjectId,
      railwayEnvironmentId: payload.railwayEnvironmentId,
      origins: Object.freeze({ ...payload.origins }),
      postgres: Object.freeze({ ...payload.postgres }),
      ...(pinned ? { postgresCaSha256: payload.postgresCaSha256 } : {}),
      fuseki: payload.fuseki,
      notBefore: payload.notBefore,
      expiresAt: payload.expiresAt
    });
  } catch (error) {
    if (error instanceof HostedStagingRefused) throw error;
    refuse();
  }
}

let testTrustedKeys;

/**
 * Returns the verified hosted-staging authorization, or null when the
 * deployment is not in hosted-staging mode. Removal/replacement of the signed
 * owner-only file must revoke staging admission immediately; never cache a
 * previously valid authorization across requests.
 *
 * Re-check signature, deployment binding, and expiry on each admission.
 * The bounded local file read and Ed25519 check only run on this opt-in
 * staging path; invalid/missing files fail closed.
 */
function hostedStagingAuthorization({ env = process.env, now = () => Date.now() } = {}) {
  if (env.PAPER_RELEASE_MODE === undefined) return null;
  if (env.PAPER_RELEASE_MODE !== 'hosted-staging') refuse();
  const text = readOwnerOnlyFile(env.PAPER_STAGING_AUTHORIZATION_FILE);
  return verifyHostedStagingAuthorization(text, {
    env, now, trustedKeys: testTrustedKeys || TRUSTED_STAGING_AUTHORIZATION_KEYS
  });
}
/** True only for a verified, unexpired hosted-staging deployment. Never throws. */
function isHostedStaging(options) {
  try { return hostedStagingAuthorization(options) !== null; } catch { return false; }
}

function releaseMode(env = process.env) {
  if (isHostedStaging({ env })) return 'hosted-staging';
  if (env.NODE_ENV === 'test') return 'test-disposable';
  return 'closed';
}

function stagingKeyFingerprint(spkiBase64) {
  return 'sha256:' + crypto.createHash('sha256').update(Buffer.from(spkiBase64, 'base64')).digest('hex');
}

module.exports = {
  TRUSTED_STAGING_AUTHORIZATION_KEYS,
  HostedStagingRefused,
  verifyHostedStagingAuthorization,
  verifyHostedHelperAuthorization,
  hostedHelperAuthorization,
  readOwnerOnlyFile,
  hostedStagingAuthorization,
  isHostedStaging,
  releaseMode,
  stagingKeyFingerprint,
  // Test-only: optionally trusts a
  // throwaway key generated inside the test process. Code running in the same
  // process is already trusted; nothing outside the process can reach this.
  _resetForTests({ trustedKeys } = {}) {
    testTrustedKeys = trustedKeys ? Object.freeze([...trustedKeys]) : undefined;
  }
};
