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
 * Two checks read the hosted-staging authorization. isHostedStaging() also
 * requires that the process holds no storage or issuer credential; the
 * candidate paths rely on that. isHostedStagingProvider() is the same check
 * for the ordinary provider, which holds its own triplestore admin password
 * (bound to the signed Fuseki), registers its identities in the public PLC
 * directory and names its signed handle domain; it opens invitation-only
 * /auth/signup, NodeInfo openRegistrations, the ATProto provisioning lock and
 * the operator-only staging DID retirement, nothing else.
 *
 * Fixture paths that fabricate evidence (synthetic repo bootstrap, fixture
 * attestations) never consult this module, so they stay unreachable in
 * hosted-staging.
 *
 * Every failure is fail-closed and reported with one generic error; the
 * reason never includes file contents, keys or environment values.
 */

import fs from 'node:fs';
import crypto from 'node:crypto';

type Env = NodeJS.ProcessEnv;
/** Options of the verify* functions; `trustedKeys` and `now` exist for tests. */
export interface VerifyOptions {
  env?: Env;
  trustedKeys?: readonly string[];
  now?: () => number;
}
/** Options of the functions that read the owner-only file themselves. */
export interface ReadOptions {
  env?: Env;
  now?: () => number;
}
/** A dataset-reconciler authorization's scope (verifyHostedHelperAuthorization, V4). */
interface Reconciliation {
  appScope: string;
  reservationId: string;
  ticketSha256: string;
}
/** The fields a peer link reads from either base document: a provider's or a helper's authorization. */
interface BaseAuthorization {
  railwayProjectId: string;
  railwayEnvironmentId: string;
  railwayServiceId?: string;
  origins: Readonly<Record<string, string>>;
  postgres: Readonly<{ host: string; database: string }>;
  postgresCaSha256?: string;
  fuseki: string;
  claimIssuerKeySha256?: string;
  transport?: Readonly<Record<string, string>>;
  fusekiTls?: Readonly<Record<string, string>>;
  notBefore: number;
  expiresAt: number;
}

// Ed25519 public keys allowed to sign staging authorizations, as base64
// SPKI DER. Adding or removing a key is a reviewed source change; each key's
// SHA-256 fingerprint is also recorded in the federation repository's
// deploy/paper-staging/lock.json. The private key is held offline by the
// staging operator (age-encrypted) and never stored in CI, GitHub or Railway.
export const TRUSTED_STAGING_AUTHORIZATION_KEYS: readonly string[] = Object.freeze([
  // Paper staging operator key, generated 2026-12-03.
  // sha256:d29b8ec9c8f23da813ce8f8af2fd9c93a6b7c2a8769a13d6fa5a055248d76051
  'MCowBQYDK2VwAyEAOVcGXzAyDz4mhnvMOGWH6xmk9BBk0nqE3nSF3jjL/gk='
]);

// Hosted staging may only use Railway-generated public domains and Railway
// private networking. Production uses neither, so a leaked authorization
// cannot be pointed at production names.
const PUBLIC_HOST_SUFFIX = '.up.railway.app';
const PRIVATE_HOST_SUFFIX = '.railway.internal';
const FORBIDDEN_HOSTS: readonly string[] = Object.freeze(['plc.directory', 'bsky.social', 'bsky.app', 'bsky.network']);

// The ordinary provider on hosted staging registers its did:plc identities in
// the public PLC directory and nowhere else: its signed authorization names
// exactly this origin as origins.plc, and APODS_ATPROTO_PLC_DIRECTORY_URL (and
// ATPROTO_PLC_DIRECTORY_URL) are unset or exactly this origin. Any other PLC
// origin, a Railway-hosted PLC included, refuses the provider authorization.
// The candidate and helper documents keep their own Railway PLC origin rule;
// they never submit for the ordinary provider.
export const HOSTED_STAGING_PLC_DIRECTORY = 'https://plc.directory';

// Its handles live under one signed DNS name (origins.handleDomain), which
// APODS_ATPROTO_HANDLE_DOMAIN must equal. Reserved and special-use TLDs (the
// ATProto handle specification's list) and names the public network owns are
// refused, as are Railway's own suffixes, where no wildcard DNS can be set.
const RESERVED_HANDLE_TLDS: readonly string[] = Object.freeze([
  'alt', 'arpa', 'example', 'internal', 'invalid', 'local', 'localhost', 'onion', 'test'
]);
const FORBIDDEN_HANDLE_SUFFIXES: readonly string[] = Object.freeze([
  ...FORBIDDEN_HOSTS, 'up.railway.app', 'railway.app', 'railway.internal'
]);
const PROVIDER_ORIGIN_KEYS: readonly string[] = Object.freeze(['provider', 'frontend', 'callback', 'plc', 'handleDomain']);

// A hosted provider is NOT an administrator or claim issuer. These names
// identify privileges that belong only in independently restricted workers.
// Checking them once here prevents partial signup gates from opening before
// downstream coordinator/delegation code has a chance to reject the process.
// Do not infer safety from empty values: an empty credential cannot work, but
// a nonempty privileged credential is an immediate release refusal.
const HOSTED_PROVIDER_PRIVILEGED_ENV: readonly string[] = Object.freeze([
  'SEMAPPS_JENA_PASSWORD',
  'SEMAPPS_TRIPLESTORE_PASSWORD',
  'SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD',
  // Storage-launcher credential must never enter the provider process.
  'PAPER_NATIVE_SAI_READ_PASSWORD',
  // The isolated creation path is outside the ordinary provider mirror
  // hook. A mirror must not be enabled without separately qualified
  // generation/creation evidence and a reviewed dual-store contract.
  'SEMAPPS_TRIPLESTORE_MIRROR_URL',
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

// The one exception, and only for the ordinary provider on hosted staging
// (isHostedStagingProvider, never isHostedStaging): the provider's own primary
// triplestore admin password. The normal backend needs it to create each
// Pod's dataset (dataset-provisioning.ensureSecureDataset) and for SemApps
// writes. Both names are aliases of one setting (utils/triplestore-config.mts).
// The mirror's password and URL are the next exception, below. When the password is present,
// the primary triplestore URL must be the Fuseki named in the signed
// authorization, so the credential can only go to that deployment's store.
const PROVIDER_TRIPLESTORE_ADMIN_ENV: readonly string[] = Object.freeze(['SEMAPPS_JENA_PASSWORD', 'SEMAPPS_TRIPLESTORE_PASSWORD']);
const PROVIDER_TRIPLESTORE_URL_ENV: readonly string[] = Object.freeze(['SEMAPPS_TRIPLESTORE_URL', 'SEMAPPS_SPARQL_ENDPOINT']);

// The second exception, also only for the ordinary provider on hosted staging: the
// Oxigraph mirror (mixins/triplestore-mirror.mts) that copies every Pod while Pods
// move off Fuseki. The ordinary provider creates Pods through ensureSecureDataset,
// which the mirror hooks (a new Pod is mirrored from its first write); the isolated
// native creation path, which it does not hook, stays refused because isHostedStaging
// never takes this exception. Both variables are allowed together and only when the
// mirror is another private Railway service (http, *.railway.internal, a port, path
// "/", nothing else) and not the signed Fuseki, beside an authorized triplestore login.
const PROVIDER_MIRROR_ENV: readonly string[] = Object.freeze(['SEMAPPS_TRIPLESTORE_MIRROR_URL', 'SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD']);

const MAX_LIFETIME_SECONDS = 7 * 24 * 60 * 60;
const CLOCK_SKEW_SECONDS = 60;
const MAX_FILE_BYTES = 8192;
const ORIGIN_KEYS: readonly string[] = Object.freeze(['provider', 'frontend', 'callback', 'plc']);
const PAYLOAD_KEYS: readonly string[] = Object.freeze([
  'v', 'mode', 'railwayProjectId', 'railwayEnvironmentId', 'origins', 'postgres', 'fuseki', 'notBefore', 'expiresAt'
]);

export class HostedStagingRefused extends Error {
  declare code: string;
  constructor() {
    super('Hosted staging authorization refused');
    this.code = 'HOSTED_STAGING_AUTHORIZATION_REFUSED';
  }
}
function refuse(): never { throw new HostedStagingRefused(); }

function exactKeys(value: unknown, keys: readonly string[]): boolean {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value as object, key));
}

function railwayId(value: unknown): boolean {
  return typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value);
}

function stagingOrigin(value: unknown): boolean {
  if (typeof value !== 'string' || value.length > 253 + 8) return false;
  let url: URL;
  try { url = new URL(value); } catch { return false; }
  const host = url.hostname;
  return url.protocol === 'https:' && url.origin === value && !url.port &&
    host.endsWith(PUBLIC_HOST_SUFFIX) && host.length > PUBLIC_HOST_SUFFIX.length &&
    !FORBIDDEN_HOSTS.some(name => host === name || host.endsWith('.' + name));
}

/**
 * A hosted-staging handle domain: a lowercase DNS name of at least three
 * labels (a subdomain, so the owner can point *.<domain> at the provider),
 * each label 1-63 characters of [a-z0-9-] without a leading or trailing
 * hyphen, at most 200 characters so a handle under it stays within the
 * 244-character ATProto limit, a TLD that does not start with a digit and
 * is not reserved, and no name the public network or Railway owns.
 */
export function stagingHandleDomain(value: unknown): boolean {
  if (typeof value !== 'string' || value.length < 5 || value.length > 200) return false;
  const labels = value.split('.');
  if (labels.length < 3 || !labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return false;
  const tld = labels[labels.length - 1] as string;
  if (/^[0-9]/.test(tld) || RESERVED_HANDLE_TLDS.includes(tld)) return false;
  return !FORBIDDEN_HANDLE_SUFFIXES.some(name => value === name || value.endsWith('.' + name));
}

// The ordinary provider's origins: the three Railway staging origins, the
// public PLC directory and the signed handle domain.
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- a verified payload's origins, parsed JSON
function providerOrigins(origins: any): boolean {
  return exactKeys(origins, PROVIDER_ORIGIN_KEYS) &&
    ['provider', 'frontend', 'callback'].every(name => stagingOrigin(origins[name])) &&
    origins.plc === HOSTED_STAGING_PLC_DIRECTORY && stagingHandleDomain(origins.handleDomain);
}

// Private Railway services are reached over Railway's encrypted private
// network by plain HTTP with an explicit port, e.g. http://fuseki.railway.internal:3030
function privateServiceUrl(value: unknown, protocol = 'http:'): boolean {
  if (typeof value !== 'string' || value.length > 200) return false;
  let url: URL;
  try { url = new URL(value); } catch { return false; }
  return url.protocol === protocol && url.origin === value && url.port !== '' &&
    /^[a-z0-9-]{1,63}\.railway\.internal$/.test(url.hostname);
}

function canonicalBase64url(value: unknown, length?: number): Buffer | null {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value || (length && bytes.length !== length)) return null;
  return bytes;
}

export function readOwnerOnlyFile(filename: unknown): string {
  if (typeof filename !== 'string' || !filename.startsWith('/')) refuse();
  let fd: number;
  try {
    fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  } catch { refuse(); }
  const buffer = Buffer.alloc(MAX_FILE_BYTES + 1);
  try {
    const stat = fs.fstatSync(fd);
    // Owner-only and owned by the runtime user, like the local runtime's
    // private configuration. Group or world access refuses.
    if (!stat.isFile() || stat.uid !== (process.getuid as () => number)() || (stat.mode & 0o077) ||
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
function verifySignedPayload(text: unknown, trustedKeys: readonly string[] | undefined) {
  if (typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > MAX_FILE_BYTES ||
      !Array.isArray(trustedKeys) || trustedKeys.length === 0) refuse();

  const envelope = JSON.parse(text);
  if (!exactKeys(envelope, ['payload', 'signature'])) refuse();
  const payloadBytes = canonicalBase64url(envelope.payload);
  const signature = canonicalBase64url(envelope.signature, 64);
  if (!payloadBytes || payloadBytes.length > 4096 || !signature) refuse();

  const verified = (trustedKeys as readonly string[]).some(spki => {
    try {
      const key = crypto.createPublicKey({ key: Buffer.from(spki, 'base64'), format: 'der', type: 'spki' });
      return key.asymmetricKeyType === 'ed25519' && crypto.verify(null, payloadBytes, key, signature);
    } catch { return false; }
  });
  if (!verified) refuse();

  return JSON.parse(payloadBytes.toString('utf8'));
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- a verified payload, parsed JSON
function verifyDeploymentPayload(payload: any, env: Env, now: () => number, fusekiProtocol = 'http:', ordinaryProvider = false): void {
  if (!railwayId(payload.railwayProjectId) || !railwayId(payload.railwayEnvironmentId) ||
      env.RAILWAY_PROJECT_ID !== payload.railwayProjectId ||
      env.RAILWAY_ENVIRONMENT_ID !== payload.railwayEnvironmentId) refuse();

  if (ordinaryProvider ? !providerOrigins(payload.origins) :
    (!exactKeys(payload.origins, ORIGIN_KEYS) ||
      !ORIGIN_KEYS.every(name => stagingOrigin(payload.origins[name])))) refuse();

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

const HELPER_ROLES: readonly string[] = Object.freeze(['coordinator', 'issuer', 'dataset-admin', 'dataset-reconciler']);
const HELPER_PAYLOAD_KEYS: readonly string[] = Object.freeze([...PAYLOAD_KEYS,
  'role', 'railwayServiceId', 'privateDomain', 'postgresCaSha256', 'claimIssuerKeySha256']);
// Network-capable helper authorizations bind both ends of the one allowed
// coordinator-to-issuer channel. V1 remains service-local only.
const TRANSPORT_KEYS: readonly string[] = Object.freeze([
  'coordinatorDomain', 'issuerDomain', 'coordinatorCertSha256', 'issuerCertSha256', 'caSha256'
]);
function privateDomain(value: unknown): boolean {
  return typeof value === 'string' && /^[a-z0-9-]{1,63}\.railway\.internal$/.test(value);
}
function digestHex(value: unknown): boolean {
  return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
}
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- a verified payload, parsed JSON
function verifyHelperTransport(payload: any): void {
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
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- a verified payload, parsed JSON
function verifyFusekiTransport(payload: any): void {
  const trust = payload.fusekiTls;
  if (payload.role !== 'dataset-admin' || !exactKeys(trust, ['caSha256', 'certSha256']) ||
      !digestHex(trust.caSha256) || !digestHex(trust.certSha256) ||
      trust.caSha256 === trust.certSha256 ||
      new URL(payload.fuseki).hostname === payload.postgres.host) refuse();
}
const HELPER_ENV_KEYS: readonly string[] = Object.freeze([
  'NODE_ENV', 'PAPER_RELEASE_MODE', 'PAPER_HELPER_AUTHORIZATION_FILE', 'PAPER_HELPER_CONFIG_FILE',
  'PAPER_HELPER_TRANSPORT_FILE', 'PAPER_HOSTED_PEER_CHANNEL_FILE',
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
export function verifyHostedHelperAuthorization(text: unknown, expectedRole: string, {
  env = process.env, trustedKeys = TRUSTED_STAGING_AUTHORIZATION_KEYS, now = () => Date.now()
}: VerifyOptions = {}) {
  try {
    if (!HELPER_ROLES.includes(expectedRole) || env.NODE_ENV !== 'production' ||
        env.PAPER_RELEASE_MODE !== 'hosted-staging-helper' ||
        Object.keys(env).some(name => !HELPER_ENV_KEYS.includes(name)) ||
        (env.PAPER_HOSTED_PEER_CHANNEL_FILE !== undefined && ['issuer','dataset-reconciler'].includes(expectedRole))) refuse();
    const payload = verifySignedPayload(text, trustedKeys);
    const network = payload.v === 2;
    const native = payload.v === 5;
    const storage = payload.v === 3 || native;
    const recovery = payload.v === 4;
    const extraKeys = network ? ['transport'] : native ? ['fusekiTls','nativeStorage'] :
      storage ? ['fusekiTls'] : recovery ? ['reconciliation'] : [];
    if ((!network && !storage && !recovery && payload.v !== 1) ||
        recovery !== (expectedRole === 'dataset-reconciler') ||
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
    if (native) {
      const n = payload.nativeStorage;
      const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
      if (!exactKeys(n,['serviceId','generationId','templateSha256']) ||
          ![n.serviceId,n.generationId].every(id => typeof id === 'string' && uuid.test(id)) ||
          n.serviceId === n.generationId || [n.serviceId,n.generationId].includes(payload.railwayServiceId) ||
          !digestHex(n.templateSha256) || Math.floor(now()/1000) < payload.notBefore) refuse();
    }
    if (recovery) {
      const scope = payload.reconciliation;
      if (payload.expiresAt - payload.notBefore > 900 || Math.floor(now()/1000) < payload.notBefore ||
          !exactKeys(scope, ['appScope', 'reservationId', 'ticketSha256']) ||
          !digestHex(scope.appScope) || !railwayId(scope.reservationId) || !digestHex(scope.ticketSha256)) refuse();
    }
    return Object.freeze({
      mode: payload.mode, role: payload.role,
      ...(network ? { transport: Object.freeze({ ...payload.transport }) } : {}),
      ...(storage ? { fusekiTls: Object.freeze({ ...payload.fusekiTls }) } : {}),
      ...(native ? { nativeStorage: Object.freeze({ ...payload.nativeStorage }) } : {}),
      ...(recovery ? { reconciliation: Object.freeze({ ...payload.reconciliation }) } : {}),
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

// A separate exact-version observation authorization, linked to a current
// V4 reconciliation document. This does not grant storage or SQL writes,
// qualify a storage-native event, or authorize completion.
export function verifyHostedArchiveAuthorization(text: unknown,baseText: string,{
  env=process.env,trustedKeys=TRUSTED_STAGING_AUTHORIZATION_KEYS,now=()=>Date.now()
}: VerifyOptions={}){
  try{
    const base=verifyHostedHelperAuthorization(baseText,'dataset-reconciler',{env,trustedKeys,now});
    const payload=verifySignedPayload(text,trustedKeys);
    const fields=['v','mode','reconcilerBaseSha256','reservationId','ticketSha256',
      'storageServiceId','storageGenerationId','assemblerSha256','witnessKeySha256',
      'receiptSha256','storageEventSha256','archive','notBefore','expiresAt'];
    if(!exactKeys(payload,fields)||payload.v!==1||payload.mode!=='hosted-dataset-archive-observation'||
       payload.reconcilerBaseSha256!==crypto.createHash('sha256').update(baseText,'utf8').digest('hex')||
       payload.reservationId!==(base.reconciliation as Reconciliation).reservationId||
       payload.ticketSha256!==(base.reconciliation as Reconciliation).ticketSha256)refuse();
    for(const name of ['assemblerSha256','witnessKeySha256','receiptSha256','storageEventSha256'])
      if(!digestHex(payload[name]))refuse();
    for(const name of ['reservationId','storageServiceId','storageGenerationId'])
      if(!railwayId(payload[name])||!/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(payload[name]))refuse();
    if(payload.storageServiceId===base.railwayServiceId||payload.storageGenerationId===payload.storageServiceId||
       payload.witnessKeySha256===base.claimIssuerKeySha256||
       trustedKeys.some(key=>stagingKeyFingerprint(key)==='sha256:'+payload.witnessKeySha256))refuse();
    const a=payload.archive;
    if(!exactKeys(a,['provider','endpoint','bucket','versionId','minRetentionDays','minRemainingDays'])||
       !['storj','backblaze-b2','custom-s3'].includes(a.provider)||
       typeof a.endpoint!=='string'||a.endpoint.length>256||
       typeof a.bucket!=='string'||!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(a.bucket)||
       typeof a.versionId!=='string'||a.versionId.length<1||a.versionId.length>512||a.versionId==='null'||
       Array.from(a.versionId as string).some(c=>(c.codePointAt(0) as number)<=32||c.codePointAt(0)===127)||
       !Number.isSafeInteger(a.minRetentionDays)||a.minRetentionDays<365||a.minRetentionDays>3000||
       !Number.isSafeInteger(a.minRemainingDays)||a.minRemainingDays<1||a.minRemainingDays>a.minRetentionDays)refuse();
    const url=new URL(a.endpoint);
    if(url.href!==a.endpoint||url.protocol!=='https:'||url.username||url.password||url.port||
       url.pathname!=='/'||url.search||url.hash)refuse();
    const seconds=Math.floor(now()/1000);
    if(!Number.isSafeInteger(payload.notBefore)||!Number.isSafeInteger(payload.expiresAt)||
       payload.notBefore<base.notBefore||payload.expiresAt>base.expiresAt||
       payload.notBefore>seconds||payload.expiresAt<=seconds||payload.expiresAt-payload.notBefore>900)refuse();
    return Object.freeze({...payload,archive:Object.freeze({...a}),providerOrigin:base.origins.provider,
      claimIssuerKeySha256:base.claimIssuerKeySha256});
  }catch{refuse();}
}
export function hostedArchiveAuthorization(text: unknown,baseText: string,{env=process.env,now=()=>Date.now()}: ReadOptions={}){
  return verifyHostedArchiveAuthorization(text,baseText,{env,now,
    trustedKeys:testTrustedKeys||TRUSTED_STAGING_AUTHORIZATION_KEYS});
}

// Separate scoped observation authorization. This pins an observer identity,
// not proof of independently administered custody or physical commit.
export function verifyHostedLocalObservationAuthorization(text: unknown,baseText: string,{
  env=process.env,trustedKeys=TRUSTED_STAGING_AUTHORIZATION_KEYS,now=()=>Date.now()
}: VerifyOptions={}){
  try{
    const base=verifyHostedHelperAuthorization(baseText,'dataset-reconciler',{env,trustedKeys,now});
    const p=verifySignedPayload(text,trustedKeys);
    const envelope=JSON.parse(text as string);
    if(JSON.stringify(envelope)!==text||Buffer.from(JSON.stringify(p)).toString('base64url')!==envelope.payload)refuse();
    if(!exactKeys(p,['v','mode','reconcilerBaseSha256','reservationId','ticketSha256',
      'storageServiceId','storageGenerationId','snapshotId','challenge','assemblerSha256',
      'observerKeySha256','notBefore','expiresAt'])||
      p.v!==1||p.mode!=='hosted-dataset-local-observation'||
      p.reconcilerBaseSha256!==crypto.createHash('sha256').update(baseText,'utf8').digest('hex')||
      p.reservationId!==(base.reconciliation as Reconciliation).reservationId||p.ticketSha256!==(base.reconciliation as Reconciliation).ticketSha256)refuse();
    const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
    const identities=[p.storageServiceId,p.storageGenerationId,p.snapshotId,p.reservationId];
    if(!identities.every(id=>typeof id==='string'&&uuid.test(id))||
      new Set([...identities,base.railwayServiceId]).size!==5)refuse();
    for(const key of ['challenge','assemblerSha256','observerKeySha256'])
      if(!digestHex(p[key]))refuse();
    if(p.observerKeySha256===base.claimIssuerKeySha256||
       trustedKeys.some(k=>stagingKeyFingerprint(k)==='sha256:'+p.observerKeySha256))refuse();
    const seconds=Math.floor(now()/1000);
    if(!Number.isSafeInteger(p.notBefore)||!Number.isSafeInteger(p.expiresAt)||
       p.notBefore<base.notBefore||p.expiresAt>base.expiresAt||p.notBefore>seconds||
       p.expiresAt<=seconds||p.expiresAt-p.notBefore>900)refuse();
    return Object.freeze({...p,providerOrigin:base.origins.provider,claimIssuerKeySha256:base.claimIssuerKeySha256,
      observationAuthorizationSha256:crypto.createHash('sha256').update(text as string,'utf8').digest('hex')});
  }catch{refuse();}
}
export function hostedLocalObservationAuthorization(text: unknown,baseText: string,{env=process.env,now=()=>Date.now()}: ReadOptions={}){
  return verifyHostedLocalObservationAuthorization(text,baseText,{env,now,
    trustedKeys:testTrustedKeys||TRUSTED_STAGING_AUTHORIZATION_KEYS});
}

// Separate operator grant for a scoped snapshot acquisition statement.
// Volume identity is an operator pin, not a provider-authenticated fact.
export function verifyHostedSnapshotAcquisitionAuthorization(text: unknown,observationText: unknown,baseText: string,{
  env=process.env,trustedKeys=TRUSTED_STAGING_AUTHORIZATION_KEYS,now=()=>Date.now()
}: VerifyOptions={}){
  try{
    const observation=verifyHostedLocalObservationAuthorization(observationText,baseText,{env,trustedKeys,now});
    const p=verifySignedPayload(text,trustedKeys),envelope=JSON.parse(text as string);
    if(JSON.stringify(envelope)!==text||Buffer.from(JSON.stringify(p)).toString('base64url')!==envelope.payload||
       !exactKeys(p,['v','mode','observationAuthorizationSha256','sourceVolumeIdentitySha256',
         'destinationIdentitySha256','acquirerKeySha256','notBefore','expiresAt'])||
       p.v!==1||p.mode!=='hosted-dataset-snapshot-acquisition'||
       p.observationAuthorizationSha256!==observation.observationAuthorizationSha256||
       !['sourceVolumeIdentitySha256','destinationIdentitySha256','acquirerKeySha256'].every(k=>digestHex(p[k]))||
       p.sourceVolumeIdentitySha256===p.destinationIdentitySha256||
       p.acquirerKeySha256===observation.observerKeySha256||p.acquirerKeySha256===observation.claimIssuerKeySha256||
       trustedKeys.some(k=>stagingKeyFingerprint(k)==='sha256:'+p.acquirerKeySha256))refuse();
    const seconds=Math.floor(now()/1000);
    if(!Number.isSafeInteger(p.notBefore)||!Number.isSafeInteger(p.expiresAt)||
       p.notBefore<observation.notBefore||p.expiresAt>observation.expiresAt||
       p.notBefore<=0||p.expiresAt<=p.notBefore||seconds<p.notBefore||seconds>=p.expiresAt)refuse();
    return Object.freeze({...p,acquisitionAuthorizationSha256:crypto.createHash('sha256').update(text as string,'utf8').digest('hex'),
      observation});
  }catch{refuse();}
}
export function hostedSnapshotAcquisitionAuthorization(text: unknown,observationText: unknown,baseText: string,{env=process.env,now=()=>Date.now()}: ReadOptions={}){
  return verifyHostedSnapshotAcquisitionAuthorization(text,observationText,baseText,{env,now,
    trustedKeys:testTrustedKeys||TRUSTED_STAGING_AUTHORIZATION_KEYS});
}

// Do not cache helper authorization, even across requests in the same process.
export function hostedHelperAuthorization(expectedRole: string, { env = process.env, now = () => Date.now() }: ReadOptions = {}) {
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
export function verifyHostedStagingAuthorization(text: unknown, options: VerifyOptions = {}) {
  return verifyHostedStaging(text, options, false);
}

/**
 * The same verification for the ordinary ActivityPods provider process, with
 * these differences:
 *  - the provider's own primary triplestore admin password
 *    (PROVIDER_TRIPLESTORE_ADMIN_ENV) may be present, provided the primary
 *    triplestore URL is the signed authorization's Fuseki;
 *  - origins.plc must be exactly the public PLC directory
 *    (HOSTED_STAGING_PLC_DIRECTORY), and APODS_ATPROTO_PLC_DIRECTORY_URL and
 *    ATPROTO_PLC_DIRECTORY_URL must be unset or exactly that origin;
 *  - origins carries handleDomain, a hosted-staging handle domain
 *    (stagingHandleDomain) that APODS_ATPROTO_HANDLE_DOMAIN must equal.
 * Every other refusal of verifyHostedStagingAuthorization applies unchanged.
 * A document for the candidate paths (Railway PLC, no handle domain) is not a
 * provider document, and the reverse.
 */
export function verifyHostedStagingProviderAuthorization(text: unknown, options: VerifyOptions = {}) {
  return verifyHostedStaging(text, options, true);
}

function hasValue(env: Env, name: string): boolean {
  return typeof env[name] === 'string' && env[name].length > 0;
}

function providerTriplestoreIsAuthorized(env: Env, fuseki: unknown): boolean {
  const configured = PROVIDER_TRIPLESTORE_URL_ENV.filter(name => hasValue(env, name));
  return configured.length > 0 && configured.every(name => {
    let url: URL;
    try { url = new URL(env[name] as string); } catch { return false; }
    return url.origin === fuseki && url.pathname === '/' && !url.username && !url.password &&
      !url.search && !url.hash;
  });
}

function providerMirrorIsAllowed(env: Env, fuseki: unknown): boolean {
  if (!PROVIDER_MIRROR_ENV.every(name => hasValue(env, name))) return false;
  let url: URL;
  try { url = new URL(env.SEMAPPS_TRIPLESTORE_MIRROR_URL as string); } catch { return false; }
  return url.pathname === '/' && !url.username && !url.password && !url.search && !url.hash &&
    privateServiceUrl(url.origin) && url.origin !== fuseki;
}

function verifyHostedStaging(text: unknown, {
  env = process.env, trustedKeys = TRUSTED_STAGING_AUTHORIZATION_KEYS, now = () => Date.now()
}: VerifyOptions = {}, providerTriplestore: boolean) {
  try {
    if (env.NODE_ENV !== 'production' || env.PAPER_RELEASE_MODE !== 'hosted-staging') refuse();
    // Never mix the test fuses with hosted staging.
    if (Object.keys(env).some(name => name.endsWith('_DISPOSABLE') ||
        name === 'PAPER_HELPER_AUTHORIZATION_FILE' || name === 'PAPER_HELPER_CONFIG_FILE' ||
        name === 'PAPER_HELPER_TRANSPORT_FILE' || name === 'PAPER_HOSTED_PEER_CHANNEL_FILE')) refuse();
    const triplestoreCredential = providerTriplestore &&
      PROVIDER_TRIPLESTORE_ADMIN_ENV.some(name => hasValue(env, name));
    const mirrorConfigured = providerTriplestore && PROVIDER_MIRROR_ENV.some(name => hasValue(env, name));
    if (HOSTED_PROVIDER_PRIVILEGED_ENV.some(name => hasValue(env, name) &&
      !(providerTriplestore && (PROVIDER_TRIPLESTORE_ADMIN_ENV.includes(name) || PROVIDER_MIRROR_ENV.includes(name)))))
      refuse();
    const payload = verifySignedPayload(text, trustedKeys);
    // V1 remains a policy-only staging document. V2 additionally authorizes
    // the exact PostgreSQL CA; the legacy document cannot open a DB transport.
    const pinned = payload.v === 2;
    if ((!pinned && payload.v !== 1) || payload.mode !== 'hosted-staging' ||
        !exactKeys(payload, pinned ? [...PAYLOAD_KEYS, 'postgresCaSha256'] : PAYLOAD_KEYS) ||
        (pinned && (typeof payload.postgresCaSha256 !== 'string' ||
          !/^[a-f0-9]{64}$/.test(payload.postgresCaSha256)))) refuse();
    if (env.NODE_TLS_REJECT_UNAUTHORIZED === '0') refuse();
    verifyDeploymentPayload(payload, env, now, 'http:', providerTriplestore);
    const { provider, frontend, plc } = payload.origins;
    if (env.SEMAPPS_HOME_URL !== provider + '/' || env.SEMAPPS_FRONTEND_URL !== frontend + '/') refuse();
    for (const name of ['APODS_ATPROTO_PLC_DIRECTORY_URL', 'ATPROTO_PLC_DIRECTORY_URL']) {
      if (env[name] !== undefined && env[name] !== plc && env[name] !== plc + '/') refuse();
    }
    if (providerTriplestore) {
      // The ordinary provider: the public PLC directory (unset means its
      // default, which is that directory) and the signed handle domain.
      if (env.APODS_ATPROTO_HANDLE_DOMAIN !== payload.origins.handleDomain) refuse();
    } else if (env.APODS_ATPROTO_PLC_DIRECTORY_URL === undefined) refuse();
    if (triplestoreCredential && !providerTriplestoreIsAuthorized(env, payload.fuseki)) refuse();
    if (mirrorConfigured && !(triplestoreCredential && providerMirrorIsAllowed(env, payload.fuseki))) refuse();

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

// Independent, signed link authorization. It never substitutes for either
// endpoint's existing release authorization; the exact base document is
// hashed, so replacing that document requires a freshly signed link.
const PEER_CHANNELS: Readonly<Record<string, string>>=Object.freeze({coordinator:'coordinator',dataset:'dataset-admin'});
export function peerChannelFile(channel: string,role: string,env: Env=process.env){
  if(!Object.hasOwn(PEER_CHANNELS,channel))refuse();
  if(role==='provider')return env[channel==='coordinator'?'PAPER_PROVIDER_COORDINATOR_CHANNEL_FILE':'PAPER_PROVIDER_DATASET_CHANNEL_FILE'];
  if(role!==PEER_CHANNELS[channel])refuse();
  return env.PAPER_HOSTED_PEER_CHANNEL_FILE;
}
export function verifyHostedPeerAuthorization(text: unknown,baseText: string,channel: string,role: string,{
  env=process.env,trustedKeys=TRUSTED_STAGING_AUTHORIZATION_KEYS,now=()=>Date.now()
}: VerifyOptions={}){
  try{
    if(!Object.hasOwn(PEER_CHANNELS,channel)||
       (role!=='provider'&&role!==PEER_CHANNELS[channel]))refuse();
    // Either document, read through the fields both may carry.
    const base=(role==='provider'?verifyHostedStagingAuthorization(baseText,{env,trustedKeys,now}):
      verifyHostedHelperAuthorization(baseText,role,{env,trustedKeys,now})) as BaseAuthorization;
    // Older policy-only documents cannot be promoted to a network role.
    if(!base.postgresCaSha256||(role==='coordinator'&&!base.transport)||
       (role==='dataset-admin'&&!base.fusekiTls))refuse();
    const link=verifySignedPayload(text,trustedKeys);
    if(!exactKeys(link,['v','mode','channel','projectId','environmentId','providerOrigin',
      'provider','helper','caSha256','claimIssuerKeySha256','macSha256','notBefore','expiresAt'])||
       link.v!==1||link.mode!=='hosted-staging-peer'||link.channel!==channel||
       link.projectId!==base.railwayProjectId||link.environmentId!==base.railwayEnvironmentId||
       link.providerOrigin!==base.origins.provider)refuse();
    for(const [endpoint,expected] of [[link.provider,'provider'],[link.helper,PEER_CHANNELS[channel]]]){
      if(!exactKeys(endpoint,['role','serviceId','domain','certSha256','baseSha256'])||endpoint.role!==expected||
         !railwayId(endpoint.serviceId)||!privateDomain(endpoint.domain)||!digestHex(endpoint.certSha256)||
         !digestHex(endpoint.baseSha256)||endpoint.domain===base.postgres.host||
         endpoint.domain===new URL(base.fuseki).hostname)refuse();
    }
    if(link.provider.serviceId===link.helper.serviceId||link.provider.domain===link.helper.domain||
       link.provider.certSha256===link.helper.certSha256||
       !digestHex(link.caSha256)||!digestHex(link.claimIssuerKeySha256)||!digestHex(link.macSha256)||
       [link.provider.certSha256,link.helper.certSha256,base.postgresCaSha256,
         base.transport?.caSha256,base.fusekiTls?.caSha256].includes(link.caSha256)||
       (base.claimIssuerKeySha256&&base.claimIssuerKeySha256!==link.claimIssuerKeySha256))refuse();
    const own=role==='provider'?link.provider:link.helper;
    const peer=role==='provider'?link.helper:link.provider;
    if(own.serviceId!==env.RAILWAY_SERVICE_ID||own.domain!==env.RAILWAY_PRIVATE_DOMAIN||
       own.baseSha256!==crypto.createHash('sha256').update(baseText,'utf8').digest('hex'))refuse();
    // Do not reuse the issuer or storage leaf for another privilege boundary.
    const otherPins=[base.transport?.coordinatorCertSha256,base.transport?.issuerCertSha256,base.fusekiTls?.certSha256];
    if(otherPins.includes(own.certSha256)||otherPins.includes(peer.certSha256)||
       peer.domain===base.transport?.issuerDomain)refuse();
    const seconds=Math.floor(now()/1000);
    if(!Number.isSafeInteger(link.notBefore)||!Number.isSafeInteger(link.expiresAt)||
       link.notBefore<base.notBefore||link.expiresAt>base.expiresAt||link.expiresAt-link.notBefore>MAX_LIFETIME_SECONDS||
       link.notBefore>seconds||link.expiresAt<=seconds)refuse();
    return Object.freeze({...link,provider:Object.freeze({...link.provider}),helper:Object.freeze({...link.helper})});
  }catch{refuse();}
}
export function hostedPeerAuthorization(text: unknown,channel: string,role: string,{env=process.env,now=()=>Date.now()}: ReadOptions={}){
  const base=readOwnerOnlyFile(role==='provider'?env.PAPER_STAGING_AUTHORIZATION_FILE:env.PAPER_HELPER_AUTHORIZATION_FILE);
  return verifyHostedPeerAuthorization(text,base,channel,role,{env,now,trustedKeys:testTrustedKeys||TRUSTED_STAGING_AUTHORIZATION_KEYS});
}

// A separate, operator-signed protected RDF endpoint grant bound to the
// exact provider deployment. Neither the ordinary Pod password nor a
// dataset-admin/helper authorization can admit this storage channel.
function verifyHostedStorageRoleAuthorization(text: unknown,baseText: string,role: string,{
  env=process.env,trustedKeys=TRUSTED_STAGING_AUTHORIZATION_KEYS,now=()=>Date.now()
}: VerifyOptions={}){
  try{
    if(!['projector','attestor','native-pod-data','native-sai-reader'].includes(role))refuse();
    const reader=role==='native-sai-reader',native=role==='native-pod-data'||reader;
    const base=verifyHostedStagingAuthorization(baseText,{env,trustedKeys,now});
    const p=verifySignedPayload(text,trustedKeys);
    if(!base.postgresCaSha256||!exactKeys(p,['v','mode','role','providerBaseSha256',
      'storageOrigin','storageServiceId','storageGenerationId','caSha256','certSha256',
      'credentialSha256','notBefore','expiresAt',...(reader?['appUri']:[])])||
      p.v!==1||p.mode!==(reader?'hosted-native-sai-reader':native?'hosted-native-pod-data':'hosted-protected-rdf')||p.role!==role||
      p.providerBaseSha256!==crypto.createHash('sha256').update(baseText,'utf8').digest('hex')||
      !privateServiceUrl(p.storageOrigin,'https:')||
      (native?new URL(p.storageOrigin).hostname!==new URL(base.fuseki).hostname:
        new URL(p.storageOrigin).hostname===new URL(base.fuseki).hostname)||
      new URL(p.storageOrigin).hostname===base.postgres.host||
      !railwayId(p.storageServiceId)||!railwayId(p.storageGenerationId)||
      p.storageServiceId===p.storageGenerationId||
      !['caSha256','certSha256','credentialSha256'].every(k=>digestHex(p[k]))||
      new Set([base.postgresCaSha256,p.caSha256,p.certSha256,p.credentialSha256]).size!==4)refuse();
    if(reader){
      if(typeof p.appUri!=='string'||p.appUri.length>256)refuse();
      const app=new URL(p.appUri);
      if(app.href!==p.appUri||app.origin!==base.origins.callback||app.username||app.password||app.search||app.hash)refuse();
    }
    const seconds=Math.floor(now()/1000);
    if(!Number.isSafeInteger(p.notBefore)||!Number.isSafeInteger(p.expiresAt)||
       p.notBefore<base.notBefore||p.expiresAt>base.expiresAt||p.notBefore>seconds||
       p.expiresAt<=seconds||p.expiresAt-p.notBefore>MAX_LIFETIME_SECONDS)refuse();
    return Object.freeze({...p,providerOrigin:base.origins.provider});
  }catch{refuse();}
}
export function verifyHostedProtectedRdfAuthorization(text: unknown,baseText: string,role: string,options?: VerifyOptions){
  if(!['projector','attestor'].includes(role))refuse();
  return verifyHostedStorageRoleAuthorization(text,baseText,role,options);
}
export function hostedNativePodAuthorization(text: unknown,baseText: string,{env=process.env,now=()=>Date.now()}: ReadOptions={}){
  return verifyHostedStorageRoleAuthorization(text,baseText,'native-pod-data',{env,now,
    trustedKeys:testTrustedKeys||TRUSTED_STAGING_AUTHORIZATION_KEYS});
}
export function hostedNativeSaiReaderAuthorization(text: unknown,baseText: string,{env=process.env,now=()=>Date.now()}: ReadOptions={}){
  return verifyHostedStorageRoleAuthorization(text,baseText,'native-sai-reader',{env,now,
    trustedKeys:testTrustedKeys||TRUSTED_STAGING_AUTHORIZATION_KEYS});
}
export function hostedProtectedRdfAuthorization(text: unknown,baseText: string,role: string,{env=process.env,now=()=>Date.now()}: ReadOptions={}){
  return verifyHostedProtectedRdfAuthorization(text,baseText,role,{env,now,
    trustedKeys:testTrustedKeys||TRUSTED_STAGING_AUTHORIZATION_KEYS});
}

let testTrustedKeys: readonly string[] | undefined;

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
export function hostedStagingAuthorization({ env = process.env, now = () => Date.now() }: ReadOptions = {}) {
  if (env.PAPER_RELEASE_MODE === undefined) return null;
  if (env.PAPER_RELEASE_MODE !== 'hosted-staging') refuse();
  const text = readOwnerOnlyFile(env.PAPER_STAGING_AUTHORIZATION_FILE);
  return verifyHostedStagingAuthorization(text, {
    env, now, trustedKeys: testTrustedKeys || TRUSTED_STAGING_AUTHORIZATION_KEYS
  });
}
/** True only for a verified, unexpired hosted-staging deployment. Never throws. */
export function isHostedStaging(options?: ReadOptions): boolean {
  try { return hostedStagingAuthorization(options) !== null; } catch { return false; }
}

/**
 * hostedStagingAuthorization for the ordinary provider process, which holds
 * its own triplestore admin password (verifyHostedStagingProviderAuthorization).
 * Re-read and re-verified on every call, like hostedStagingAuthorization.
 */
export function hostedStagingProviderAuthorization({ env = process.env, now = () => Date.now() }: ReadOptions = {}) {
  if (env.PAPER_RELEASE_MODE === undefined) return null;
  if (env.PAPER_RELEASE_MODE !== 'hosted-staging') refuse();
  const text = readOwnerOnlyFile(env.PAPER_STAGING_AUTHORIZATION_FILE);
  return verifyHostedStagingProviderAuthorization(text, {
    env, now, trustedKeys: testTrustedKeys || TRUSTED_STAGING_AUTHORIZATION_KEYS
  });
}
/**
 * True only for the ordinary provider on a verified, unexpired hosted-staging
 * deployment. This is what opens /auth/signup, NodeInfo openRegistrations and
 * the ATProto provisioning lock. It never implies isHostedStaging(), which
 * still means "no storage credential in this process" for the candidate
 * paths. Never throws.
 */
export function isHostedStagingProvider(options?: ReadOptions): boolean {
  try { return hostedStagingProviderAuthorization(options) !== null; } catch { return false; }
}

/**
 * Whether the ordinary provider takes new accounts at /auth/signup: always
 * outside production (development and tests), and in production only on a
 * verified hosted-staging provider. Every other production deployment is closed.
 */
export function providerSignupReleased({ env = process.env, now }: ReadOptions = {}): boolean {
  if (env.NODE_ENV !== 'production') return true;
  return isHostedStagingProvider({ env, ...(now ? { now } : {}) });
}

export function releaseMode(env: Env = process.env): 'hosted-staging' | 'test-disposable' | 'closed' {
  if (isHostedStaging({ env })) return 'hosted-staging';
  if (env.NODE_ENV === 'test') return 'test-disposable';
  return 'closed';
}

export function stagingKeyFingerprint(spkiBase64: string): string {
  return 'sha256:' + crypto.createHash('sha256').update(Buffer.from(spkiBase64, 'base64')).digest('hex');
}

// Test-only: optionally trusts a
// throwaway key generated inside the test process. Code running in the same
// process is already trusted; nothing outside the process can reach this.
export function _resetForTests({ trustedKeys }: { trustedKeys?: readonly string[] } = {}): void {
  testTrustedKeys = trustedKeys ? Object.freeze([...trustedKeys]) : undefined;
}

// The candidate proofs and the hosted images import this module whole (import mode from ...): the same functions as
// the named exports above, in the order module.exports listed them.
export default {
  TRUSTED_STAGING_AUTHORIZATION_KEYS,
  HOSTED_STAGING_PLC_DIRECTORY,
  stagingHandleDomain,
  HostedStagingRefused,
  verifyHostedStagingAuthorization,
  verifyHostedStagingProviderAuthorization,
  verifyHostedHelperAuthorization,
  verifyHostedPeerAuthorization,
  verifyHostedProtectedRdfAuthorization,
  hostedProtectedRdfAuthorization,
  hostedNativePodAuthorization,
  hostedNativeSaiReaderAuthorization,
  verifyHostedArchiveAuthorization,
  hostedArchiveAuthorization,
  verifyHostedLocalObservationAuthorization,
  hostedLocalObservationAuthorization,
  verifyHostedSnapshotAcquisitionAuthorization,
  hostedSnapshotAcquisitionAuthorization,
  hostedPeerAuthorization,
  peerChannelFile,
  hostedHelperAuthorization,
  readOwnerOnlyFile,
  hostedStagingAuthorization,
  isHostedStaging,
  hostedStagingProviderAuthorization,
  isHostedStagingProvider,
  providerSignupReleased,
  releaseMode,
  stagingKeyFingerprint,
  _resetForTests
};
