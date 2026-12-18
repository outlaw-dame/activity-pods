'use strict';

// Nonactivated service-local configuration for isolated hosted helpers.
// Credentials are never accepted via URLs supplied by a caller or ambient
// environment variables. The signed service authorization pins both the
// PostgreSQL trust anchor and the dataset claim issuer public key.
const crypto = require('node:crypto');
const { pinnedPostgresTls } = require('./paper-postgres-tls');
const { hostedHelperAuthorization, readOwnerOnlyFile } = require('./paper-release-mode');

const ROLE_CONFIG = Object.freeze({
  coordinator: Object.freeze({
    login: 'paper_account_hosted_coordinator_login',
    fields: ['providerMacKey', 'issuerMacKey', 'claimIssuerPublicKeyPem']
  }),
  issuer: Object.freeze({
    login: 'paper_account_hosted_issuer_login',
    fields: ['issuerMacKey', 'claimSigningPrivateKeyPem']
  }),
  'dataset-reconciler': Object.freeze({
    login: 'paper_dataset_reconcile_login',
    fields: ['claimIssuerPublicKeyPem']
  }),
  'dataset-admin': Object.freeze({
    login: 'paper_dataset_hosted_admin_login',
    fields: ['claimIssuerPublicKeyPem', 'fusekiAdminUsername', 'fusekiAdminPassword', 'podDataPassword']
  })
});
const COMMON = ['postgresDsn', 'postgresCaPem'];

function refuse() {
  const error = new Error('Hosted helper configuration refused');
  error.code = 'HOSTED_HELPER_CONFIG_REFUSED';
  throw error;
}
function sha256(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}
function exact(value, fields) {
  return value && Object.getPrototypeOf(value) === Object.prototype &&
    Object.keys(value).length === fields.length && fields.every(key => Object.hasOwn(value, key));
}
function macKey(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value)) refuse();
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.length !== 32 || bytes.toString('base64url') !== value) refuse();
  return value;
}
function secret(value) {
  if (typeof value !== 'string' || value.length < 24 || value.length > 256) refuse();
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 32 || code === 127) refuse();
  }
  return value;
}
function claimKey(pem, isPrivate, digest) {
  if (typeof pem !== 'string' || pem.length > 2048) refuse();
  const label = isPrivate ? 'PRIVATE KEY' : 'PUBLIC KEY';
  if (!pem.startsWith('-----BEGIN ' + label + '-----\n') ||
      !pem.trimEnd().endsWith('-----END ' + label + '-----') ||
      (pem.match(/-----BEGIN /g) || []).length !== 1) refuse();
  const key = isPrivate ? crypto.createPrivateKey(pem) : crypto.createPublicKey(pem);
  const publicKey = isPrivate ? crypto.createPublicKey(key) : key;
  if (key.asymmetricKeyType !== 'ed25519' ||
      sha256(publicKey.export({ type: 'spki', format: 'der' })) !== digest) refuse();
  return key;
}
function postgresConfig(config, authorization, login, now) {
  if (typeof config.postgresDsn !== 'string' || config.postgresDsn.length > 2048 ||
      typeof config.postgresCaPem !== 'string' || config.postgresCaPem.length > 4096) refuse();
  const url = new URL(config.postgresDsn);
  if (!['postgres:', 'postgresql:'].includes(url.protocol) ||
      url.hostname !== authorization.postgres.host || url.port !== '5432' ||
      url.pathname !== '/' + authorization.postgres.database || url.username !== login ||
      url.search || url.hash) refuse();
  const password = secret(decodeURIComponent(url.password));
  const ssl = pinnedPostgresTls(config.postgresCaPem, authorization.postgresCaSha256, now);
  // Construct explicit node-postgres options. No connection-string query
  // option can disable TLS verification or redirect connections.
  return Object.freeze({
    host: url.hostname, port: 5432, database: authorization.postgres.database,
    user: login, password,
    ssl,
    max: 2, connectionTimeoutMillis: 2500, statement_timeout: 4000,
    query_timeout: 5000, idleTimeoutMillis: 5000, allowExitOnIdle: true
  });
}

/**
 * Load only the credentials for a literal role in a service entrypoint.
 * assertCurrent must run before privileged admissions, including after
 * awaited work and before irreversible side effects. File removal,
 * replacement or scope changes require a restart with fresh admission.
 * This helper does not create a pool, start a listener, or enable signup.
 */
function loadHostedHelperConfig(role, { env = process.env, now = () => Date.now() } = {}) {
  try {
    if (!Object.hasOwn(ROLE_CONFIG, role)) refuse();
    const authorization = hostedHelperAuthorization(role, { env, now });
    const raw = readOwnerOnlyFile(env.PAPER_HELPER_CONFIG_FILE);
    const config = JSON.parse(raw);
    const policy = ROLE_CONFIG[role];
    const canonicalEnabled=role==='coordinator'&&Object.hasOwn(config,'canonicalSignup');
    if (!exact(config, [...COMMON, ...policy.fields,...(canonicalEnabled?['canonicalSignup']:[])])) refuse();
    const postgres = postgresConfig(config, authorization, policy.login, now());
    let credentials;
    if (role === 'coordinator') {
      const providerMacKey = macKey(config.providerMacKey);
      const issuerMacKey = macKey(config.issuerMacKey);
      if (providerMacKey === issuerMacKey || providerMacKey === postgres.password ||
          issuerMacKey === postgres.password) refuse();
      credentials = { providerMacKey, issuerMacKey,
        claimIssuerPublicKey: claimKey(config.claimIssuerPublicKeyPem, false, authorization.claimIssuerKeySha256) };
      if(canonicalEnabled){
        const c=config.canonicalSignup;
        if(!exact(c,['appClientId','hmacKey','hmacKeyVersion'])||
           typeof c.appClientId!=='string'||c.appClientId.length>256||
           !Number.isInteger(c.hmacKeyVersion)||c.hmacKeyVersion<1||c.hmacKeyVersion>255)refuse();
        const app=new URL(c.appClientId);
        if(app.protocol!=='https:'||app.href!==c.appClientId||app.username||app.password||app.hash)refuse();
        const hmacKey=macKey(c.hmacKey);
        if([providerMacKey,issuerMacKey,postgres.password].includes(hmacKey))refuse();
        credentials.canonicalSignup=Object.freeze({appClientId:c.appClientId,hmacKey,hmacKeyVersion:c.hmacKeyVersion});
      }
    } else if (role === 'issuer') {
      const issuerMacKey = macKey(config.issuerMacKey);
      if (issuerMacKey === postgres.password) refuse();
      credentials = { issuerMacKey,
        claimSigningPrivateKey: claimKey(config.claimSigningPrivateKeyPem, true, authorization.claimIssuerKeySha256) };
    } else if (role === 'dataset-reconciler') {
      credentials = { claimIssuerPublicKey: claimKey(config.claimIssuerPublicKeyPem, false, authorization.claimIssuerKeySha256) };
    } else {
      if (typeof config.fusekiAdminUsername !== 'string' ||
          !/^[a-z][a-z0-9_-]{2,63}$/.test(config.fusekiAdminUsername) ||
          ['admin', 'fixture-provisioner'].includes(config.fusekiAdminUsername)) refuse();
      const fusekiAdminPassword = secret(config.fusekiAdminPassword);
      const podDataPassword = secret(config.podDataPassword);
      if (fusekiAdminPassword === podDataPassword || fusekiAdminPassword === postgres.password ||
          podDataPassword === postgres.password) refuse();
      credentials = { fusekiAdminUsername: config.fusekiAdminUsername, fusekiAdminPassword, podDataPassword,
        claimIssuerPublicKey: claimKey(config.claimIssuerPublicKeyPem, false, authorization.claimIssuerKeySha256) };
    }
    const configDigest = sha256(raw);
    const admissionSnapshot = JSON.stringify(authorization);
    const assertCurrent = () => {
      try {
        if (JSON.stringify(hostedHelperAuthorization(role, { env, now })) !== admissionSnapshot ||
            sha256(readOwnerOnlyFile(env.PAPER_HELPER_CONFIG_FILE)) !== configDigest) refuse();
      } catch { refuse(); }
      return true;
    };
    assertCurrent();
    return Object.freeze({ authorization, postgres, credentials: Object.freeze(credentials), assertCurrent });
  } catch { refuse(); }
}

module.exports = { loadHostedHelperConfig };
