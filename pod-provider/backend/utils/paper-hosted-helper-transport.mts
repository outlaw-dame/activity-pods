import crypto from 'node:crypto';
import tls from 'node:tls';
import { readOwnerOnlyFile } from './paper-release-mode.mts';
import { pinnedPostgresTls } from './paper-postgres-tls.mts';

/** A role's admitted configuration (utils/paper-hosted-helper-config.mts), in the parts read here. */
export interface AdmittedHelperConfig {
  assertCurrent: () => unknown;
  authorization: {
    role: string;
    fuseki?: string;
    transport?: Readonly<Record<string, string>>;
    fusekiTls?: Readonly<Record<string, string>>;
  };
}
/** Certificate, key and CA PEMs of one private mTLS link. */
export interface MutualTlsFiles {
  caPem?: unknown;
  certPem?: unknown;
  keyPem?: unknown;
}
export interface MutualTlsPins {
  caPin: unknown;
  domain: string;
  localPin: unknown;
  peerDomain: string;
  peerPin: unknown;
}
/** A TLS peer certificate as Node hands it to checkServerIdentity. */
type PeerCertificate = { raw?: Buffer } | null | undefined;

function refuse(): never {
  const e = new Error('Hosted helper transport configuration refused') as Error & { code?: string };
  e.code = 'HOSTED_HELPER_TRANSPORT_REFUSED';
  throw e;
}
const hash = (value: crypto.BinaryLike) => crypto.createHash('sha256').update(value).digest('hex');
function exactCertificate(pem: unknown): crypto.X509Certificate {
  if (typeof pem !== 'string' || Buffer.byteLength(pem) > 4096) refuse();
  const cert = new crypto.X509Certificate(pem);
  if (pem.trim() !== cert.toString().trim()) refuse();
  return cert;
}
function currentCertificate(cert: crypto.X509Certificate): boolean {
  const now = Date.now();
  return now >= Date.parse(cert.validFrom) && now < Date.parse(cert.validTo);
}
function matchIdentity(cert: crypto.X509Certificate, domain: string, pin: unknown): boolean {
  return currentCertificate(cert) && !cert.ca && hash(cert.raw) === pin &&
    cert.checkHost(domain, { subject: 'never', wildcards: false }) === domain;
}

// One certificate/key validation implementation for all private mTLS links.
export function validateMutualTls(value: MutualTlsFiles,{caPin,domain,localPin,peerDomain,peerPin}: MutualTlsPins){
    const ca = pinnedPostgresTls(value.caPem, caPin).ca;
    const cert = exactCertificate(value.certPem);
    if (typeof value.keyPem !== 'string' || Buffer.byteLength(value.keyPem) > 2048 ||
        !value.keyPem.startsWith('-----BEGIN PRIVATE KEY-----\n') ||
        !value.keyPem.trimEnd().endsWith('-----END PRIVATE KEY-----') ||
        (value.keyPem.match(/-----BEGIN /g) || []).length !== 1) refuse();
    const key = crypto.createPrivateKey(value.keyPem);
    if (!cert.checkPrivateKey(key) || !cert.verify(new crypto.X509Certificate(ca).publicKey) ||
        !matchIdentity(cert, domain, localPin)) refuse();

  const caCert=new crypto.X509Certificate(ca);
  const assertCertificatesCurrent=()=>{
    if(!currentCertificate(cert)||!currentCertificate(caCert))refuse();
  };
  const assertPeer=(peer: PeerCertificate)=>{
    try{
      if(!peer?.raw)refuse();
      const leaf=new crypto.X509Certificate(peer.raw);
      if(!matchIdentity(leaf,peerDomain,peerPin)||!leaf.verify(caCert.publicKey))refuse();
    }catch{refuse();}
  };
  assertCertificatesCurrent();
  return Object.freeze({tls:Object.freeze({ca,cert:cert.toString(),key:value.keyPem,minVersion:'TLSv1.2',rejectUnauthorized:true}),
    assertCertificatesCurrent,assertPeer});
}

// This consumes the very same role admission snapshot as the SQL authority.
// The separately mounted transport file must contain no other service key.
export function loadHostedHelperTransport(config: AdmittedHelperConfig, env: NodeJS.ProcessEnv = process.env) {
  try {
    config.assertCurrent();
    const { role, transport } = config.authorization;
    if (!transport || !['issuer', 'coordinator'].includes(role)) refuse();
    const peerRole = role === 'issuer' ? 'coordinator' : 'issuer';
    const filename = env.PAPER_HELPER_TRANSPORT_FILE;
    const raw = readOwnerOnlyFile(filename);
    const value = JSON.parse(raw);
    const fields = ['caPem', 'certPem', 'keyPem'];
    if (!value || Object.getPrototypeOf(value) !== Object.prototype ||
        Object.keys(value).length !== fields.length ||
        !fields.every(k => Object.hasOwn(value, k))) refuse();
    const mutual=validateMutualTls(value,{caPin:transport.caSha256,
      domain:transport[role+'Domain'] as string,localPin:transport[role+'CertSha256'],
      peerDomain:transport[peerRole+'Domain'] as string,peerPin:transport[peerRole+'CertSha256']});
    const snapshot = hash(raw);
    const assertCurrent = () => {
      try {
        config.assertCurrent();
        if (env.PAPER_HELPER_TRANSPORT_FILE !== filename ||
            hash(readOwnerOnlyFile(filename)) !== snapshot) refuse();
        mutual.assertCertificatesCurrent();
      } catch { refuse(); }
    };
    assertCurrent();
    return Object.freeze({
      role, domain: transport[role + 'Domain'], peerDomain: transport[peerRole + 'Domain'],
      tls:mutual.tls,assertCurrent,assertPeer:mutual.assertPeer
    });
  } catch { refuse(); }
}
// The signed V3 storage origin and trust anchor are separate from the
// coordinator/issuer peer credentials. No HTTP fallback, ambient trust,
// alternate CA bundle or caller-supplied origin is admitted here.
function loadPinnedPrivateStorageTransport(config: AdmittedHelperConfig, env: NodeJS.ProcessEnv, filenameKey: string) {
  try {
    config.assertCurrent();
    const { role, fuseki, fusekiTls } = config.authorization;
    if (!['dataset-admin','projector','attestor','native-pod-data','native-sai-reader'].includes(role) || !fusekiTls) refuse();
    const url = new URL(fuseki as string);
    if (url.protocol !== 'https:' || url.origin !== fuseki || !url.port ||
        !/^[a-z0-9-]{1,63}\.railway\.internal$/.test(url.hostname)) refuse();
    const filename = env[filenameKey];
    const raw = readOwnerOnlyFile(filename);
    const ca = pinnedPostgresTls(raw, fusekiTls.caSha256).ca;
    const caCert = new crypto.X509Certificate(ca);
    const snapshot = hash(raw);
    const assertCurrent = () => {
      try {
        config.assertCurrent();
        if (env[filenameKey] !== filename ||
            hash(readOwnerOnlyFile(filename)) !== snapshot || !currentCertificate(caCert)) refuse();
      } catch { refuse(); }
    };
    const assertPeer = (peer: PeerCertificate) => {
      try {
        if (!peer?.raw) refuse();
        const cert = new crypto.X509Certificate(peer.raw);
        if (!matchIdentity(cert, url.hostname, fusekiTls.certSha256) ||
            !cert.verify(caCert.publicKey)) refuse();
      } catch { refuse(); }
    };
    const checkServerIdentity = (hostname: string, peer: tls.PeerCertificate) => {
      try {
        assertCurrent();
        if (hostname !== url.hostname) refuse();
        const error = tls.checkServerIdentity(url.hostname, peer);
        if (error) return error;
        assertPeer(peer);
        return undefined;
      } catch (error) { return error; }
    };
    assertCurrent();
    return Object.freeze({
      origin: fuseki, domain: url.hostname, port: Number(url.port),
      tls: Object.freeze({ ca, minVersion: 'TLSv1.2', servername: url.hostname,
        rejectUnauthorized: true, checkServerIdentity }),
      assertCurrent, assertPeer
    });
  } catch { refuse(); }
}

export function loadHostedFusekiTransport(config: AdmittedHelperConfig | null | undefined, env: NodeJS.ProcessEnv = process.env) {
  if(config?.authorization?.role!=='dataset-admin')refuse();
  return loadPinnedPrivateStorageTransport(config as AdmittedHelperConfig,env,'PAPER_HELPER_TRANSPORT_FILE');
}
export function loadHostedProtectedRdfTransport(config: AdmittedHelperConfig | null | undefined, env: NodeJS.ProcessEnv = process.env) {
  if(!['projector','attestor'].includes(config?.authorization?.role as string))refuse();
  return loadPinnedPrivateStorageTransport(config as AdmittedHelperConfig,env,'PAPER_PROTECTED_RDF_CA_FILE');
}

export function loadHostedNativePodTransport(config: AdmittedHelperConfig | null | undefined, env: NodeJS.ProcessEnv = process.env) {
  if(config?.authorization?.role!=='native-pod-data')refuse();
  return loadPinnedPrivateStorageTransport(config as AdmittedHelperConfig,env,'PAPER_NATIVE_POD_CA_FILE');
}

export function loadHostedNativeSaiReaderTransport(config: AdmittedHelperConfig | null | undefined, env: NodeJS.ProcessEnv = process.env) {
  if(config?.authorization?.role!=='native-sai-reader')refuse();
  return loadPinnedPrivateStorageTransport(config as AdmittedHelperConfig,env,'PAPER_NATIVE_SAI_READER_CA_FILE');
}

// The candidate proofs import this module whole (import transportLoader from ...), as they did the CommonJS module.
export default { loadHostedNativeSaiReaderTransport, loadHostedNativePodTransport, loadHostedHelperTransport, loadHostedFusekiTransport, loadHostedProtectedRdfTransport, validateMutualTls };
