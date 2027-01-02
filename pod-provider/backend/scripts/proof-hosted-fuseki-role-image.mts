// Disposable actual container acceptance. Never uses operator secrets.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import https from 'node:https';
import tls from 'node:tls';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
import transportLoader from '../utils/paper-hosted-helper-transport.mts';
import {
  makeHostedFusekiRequest,
  makeHostedDatasetProvisioner
} from '../candidates/atproto-signed-repo-proof/hosted-fuseki-provisioning.mjs';
import {
  signScopedDatasetClaim,
  recoverExpiredScopedDatasetClaim
} from '../candidates/atproto-signed-repo-proof/dataset-claim-codec.mjs';
import { verifySignedSnapshotAcquisition } from '../candidates/atproto-signed-repo-proof/dataset-signed-snapshot-acquisition.mjs';
import releaseMode from '../utils/paper-release-mode.mts';
import { encodeNativeDatasetClaim } from '../candidates/atproto-signed-repo-proof/dataset-native-claim-wire.mjs';
import { verifyNativeLocalEvent } from '../candidates/atproto-signed-repo-proof/dataset-native-local-event.mjs';
import { verifySignedLocalObservation } from '../candidates/atproto-signed-repo-proof/dataset-signed-local-observation.mjs';
import { fixtureSignedLocalObservation } from '../candidates/atproto-signed-repo-proof/dataset-local-observation-fixture.mjs';

type KeyObject = import('node:crypto').KeyObject;

/** A dataset-admin claim, in the canonical field order of dataset-claim-codec.mjs. */
interface DatasetClaim {
  version: number;
  issuer: string;
  audience: string;
  dataset: string;
  ownerWebid: string;
  reservationId: string;
  nonce: string;
  issuedAtMs: number;
  expiresAtMs: number;
}
/** The same claim as the signed JSON array of its fields. */
type ClaimFields = [number, string, string, string, string, string, string, number, number];
interface SignedDatasetClaim {
  claim: DatasetClaim;
  signature: string;
}
/** The gate's creation intent record: [1, kind, service, generation, ticket sha, assembler sha, payload, signature]. */
type NativeIntent = [number, string, string, string, string, string, string, string];
/** The local creation event and its seal, as the inspector prints them. */
type LocalCreationEvent = [
  number,
  string,
  string,
  string,
  string,
  string,
  string,
  string,
  string,
  string,
  number,
  string
];
type LocalEventSeal = [number, string, string, number];
interface NativeWireHeaders {
  [name: string]: string;
  'x-paper-claim-payload': string;
  'x-paper-claim-signature': string;
  'content-type': string;
  'content-length': string;
}
/** What encodeNativeDatasetClaim returns. */
interface NativeWire {
  dataset: string;
  ticketSha256: string;
  assemblerSha256: string;
  body: string;
  headers: NativeWireHeaders;
}
/** A signed native creation request with its ticket and the storage scope headers. */
interface NativeDatasetRequest extends NativeWire {
  ticket: SignedDatasetClaim;
  headers: NativeWireHeaders & { 'x-paper-storage-service': string; 'x-paper-storage-generation': string };
}
interface ProofRequestOptions {
  credential?: string | undefined;
  method?: string;
  type?: string;
  body?: string;
  principal?: string;
  tlsOverrides?: import('node:https').RequestOptions;
  extraHeaders?: Record<string, string | string[]>;
  /** Only for postNative: the route to post to. */
  route?: string;
}
interface ProofResponse {
  status: number;
  body: string;
}
/** hosted-fuseki-provisioning.mjs's storage request, as this proof calls it. */
interface StorageInput {
  dataset: string;
  assembler?: string;
  ticket?: SignedDatasetClaim;
  assertClaimCurrent: () => Promise<boolean>;
}
type FusekiStorage = (input: StorageInput) => Promise<string>;
type MakeHostedFusekiRequest = (options: {
  config: unknown;
  transport: unknown;
  lookup: () => Promise<{ address: string; family: number }[]>;
  template: string;
}) => FusekiStorage;
interface DatasetProvisioner {
  provision(ticket: SignedDatasetClaim): Promise<{ outcome: string; observation?: string }>;
  close(): Promise<void>;
}
type MakeHostedDatasetProvisioner = (options: {
  config: unknown;
  authority: { consume(): Promise<string>; assertClaimCurrent(): Promise<boolean> };
  template: string;
  closeAuthority: () => Promise<void>;
  request: FusekiStorage;
}) => DatasetProvisioner;
type EncodeNativeDatasetClaim = (options: {
  ticket: SignedDatasetClaim;
  issuerPublicKey: KeyObject;
  providerOrigin: string;
  issuerKeySha256: string;
  template: string;
  templateSha256: string;
  now?: number;
}) => NativeWire;
type RecoverExpiredScopedDatasetClaim = (
  payload: Buffer,
  signature: Buffer,
  publicKey: KeyObject,
  providerOrigin: string,
  now?: number
) => { ticket: SignedDatasetClaim };
/** The authorization a local observation is signed under (dataset-signed-local-observation.mjs). */
interface LocalObservationAuthorization {
  v: number;
  mode: string;
  providerOrigin: string;
  reservationId: string;
  ticketSha256: string;
  reconcilerBaseSha256: string;
  storageServiceId: string;
  storageGenerationId: string;
  snapshotId: string;
  challenge: string;
  assemblerSha256: string;
  observationAuthorizationSha256: string;
  observerKeySha256: string;
  claimIssuerKeySha256?: string;
  notBefore: number;
  expiresAt: number;
}
interface LocalEventExpectation {
  providerOrigin: string;
  storageServiceId: string;
  storageGenerationId: string;
  assemblerSha256: string;
}
interface NativeLocalEventInput {
  event: Buffer;
  seal: Buffer;
  registration: Buffer;
  ticket: SignedDatasetClaim;
  issuerPublicKey: KeyObject;
  expected: LocalEventExpectation;
  now?: number;
}
interface SignedLocalObservationInput {
  raw: Buffer;
  ticket: SignedDatasetClaim;
  issuerPublicKey: KeyObject;
  observerPublicKey: KeyObject;
  authorization: LocalObservationAuthorization;
  now?: number;
}
/** What the local-event verifiers return, as far as this proof checks it. */
interface LocalEventVerification {
  localEventSha256: string;
  storageCommitIndependentlyObserved?: boolean;
  independentCustodyCertified?: boolean;
  canonicalCompletionAuthorized: boolean;
}
type VerifyNativeLocalEvent = (input: NativeLocalEventInput) => LocalEventVerification;
type VerifySignedLocalObservation = (input: SignedLocalObservationInput) => LocalEventVerification;
type VerifySignedSnapshotAcquisition = (input: {
  baseText: string;
  observationText: string;
  acquisitionText: string;
  manifest: Buffer;
  statement: Buffer;
  rawObservation: Buffer;
  ticket: SignedDatasetClaim;
  issuerPublicKey: KeyObject;
  observerPublicKey: KeyObject;
  acquirerPublicKey: KeyObject;
  env: NodeJS.ProcessEnv;
}) => { snapshotManifestSha256: string; canonicalCompletionAuthorized: boolean; independentCustodyCertified: boolean };
/** The acquisition statement fields: [1, kind, grant, observation, snapshot, challenge, source, destination, acquirer, manifest, ticket, captured at, acquired at]. */
type AcquisitionFields = [
  number,
  string,
  string,
  string,
  string,
  string,
  string,
  string,
  string,
  string,
  string,
  number,
  number
];
/** What authorized-snapshot-execution.mjs's executeAuthorizedSnapshot prints. */
interface AuthorizedSnapshotResult {
  snapshotId: string;
  acquisitionAuthorizationSha256: string;
  providerVolumeIdentityVerified: boolean;
  canonicalCompletionAuthorized: boolean;
  manifestSha256: string;
  captureAttestation: { capture: unknown[] };
}
/** What its executeAuthorizedReadback prints. */
interface AuthorizedReadbackResult {
  statement: { acquisition: AcquisitionFields; signature: string };
  independentCustodyCertified: boolean;
  canonicalCompletionAuthorized: boolean;
}
const native = process.env.PAPER_NATIVE_GATE_PROOF === 'confirmed';
const image = native ? 'paper-fuseki-hosted-native:ci' : 'paper-fuseki-hosted:ci',
  name = 'paper-hosted-role-proof',
  volume = 'paper-hosted-role-volume';
const admin = crypto.randomBytes(32).toString('hex'),
  data = crypto.randomBytes(32).toString('hex');
const generation = crypto.randomUUID(),
  dataset = 'claimtest-' + crypto.randomBytes(6).toString('hex');
const domain = 'paper-fuseki.railway.internal';
const tlsPassword = crypto.randomBytes(32).toString('hex');
const tlsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'paper-fuseki-tls-'));
const file = (n: string): string => path.join(tlsDir, n);
const openssl = (...args: string[]) =>
  execFileSync('openssl', args, {
    stdio: 'ignore',
    timeout: 15000,
    env: { ...process.env, PAPER_FIXTURE_P12_PASSWORD: tlsPassword }
  });
openssl(
  'req',
  '-x509',
  '-newkey',
  'rsa:2048',
  '-nodes',
  '-days',
  '1',
  '-keyout',
  file('ca.key'),
  '-out',
  file('ca.pem'),
  '-subj',
  '/CN=Disposable Fuseki TLS CA',
  '-addext',
  'basicConstraints=critical,CA:TRUE',
  '-addext',
  'keyUsage=critical,keyCertSign,cRLSign'
);
openssl(
  'req',
  '-new',
  '-newkey',
  'rsa:2048',
  '-nodes',
  '-keyout',
  file('server.key'),
  '-out',
  file('server.csr'),
  '-subj',
  '/CN=' + domain
);
fs.writeFileSync(
  file('server.ext'),
  'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:' + domain + '\nextendedKeyUsage=serverAuth\n'
);
openssl(
  'x509',
  '-req',
  '-in',
  file('server.csr'),
  '-CA',
  file('ca.pem'),
  '-CAkey',
  file('ca.key'),
  '-set_serial',
  '1',
  '-days',
  '1',
  '-extfile',
  file('server.ext'),
  '-out',
  file('server.pem')
);
openssl(
  'pkcs12',
  '-export',
  '-inkey',
  file('server.key'),
  '-in',
  file('server.pem'),
  '-certfile',
  file('ca.pem'),
  '-out',
  file('server.p12'),
  '-passout',
  'env:PAPER_FIXTURE_P12_PASSWORD'
);
const ca = fs.readFileSync(file('ca.pem')),
  cert = fs.readFileSync(file('server.pem'));
const pin = crypto.createHash('sha256').update(new crypto.X509Certificate(cert).raw).digest('hex');
const bundle = fs.readFileSync(file('server.p12')).toString('base64');
fs.unlinkSync(file('ca.key'));
fs.unlinkSync(file('server.key'));
fs.chmodSync(file('ca.pem'), 0o600);
const { default: template }: { default: string } = await import(
  '@semapps/triplestore/dist/templates/secure-dataset.ttl.js'
);
const issuer = crypto.generateKeyPairSync('ed25519');
const spki = issuer.publicKey.export({ type: 'spki', format: 'der' });
const sha = (bytes: import('node:crypto').BinaryLike): string =>
  crypto.createHash('sha256').update(bytes).digest('hex');
const providerOrigin = 'https://paper-provider.up.railway.app',
  service = crypto.randomUUID();
const freshDataset = () => 'claimtest-' + crypto.randomBytes(6).toString('hex');
function nativeWire(
  ds: string,
  {
    issuedAtMs = Date.now() - 1000,
    nonce,
    signer = issuer.privateKey
  }: { issuedAtMs?: number; nonce?: string; signer?: KeyObject } = {}
): NativeDatasetRequest {
  const reservationId = crypto.randomUUID();
  const claim: DatasetClaim = {
    version: 1,
    issuer: providerOrigin + '/provider',
    audience: 'urn:activitypods:dataset-admin:v1',
    dataset: ds,
    ownerWebid: providerOrigin + '/' + ds,
    reservationId,
    nonce: nonce ?? reservationId,
    issuedAtMs,
    expiresAtMs: issuedAtMs + 120000
  };
  const ticket: SignedDatasetClaim = signScopedDatasetClaim(claim, signer, providerOrigin, issuedAtMs);
  const wire = (encodeNativeDatasetClaim as EncodeNativeDatasetClaim)({
    ticket,
    issuerPublicKey: crypto.createPublicKey(signer),
    providerOrigin,
    issuerKeySha256: sha(crypto.createPublicKey(signer).export({ type: 'spki', format: 'der' })),
    template,
    templateSha256: sha(template),
    now: issuedAtMs
  });
  return {
    ...wire,
    ticket,
    headers: { ...wire.headers, 'x-paper-storage-service': service, 'x-paper-storage-generation': generation }
  };
}
const docker = (...args: string[]): string =>
  execFileSync('docker', args, { encoding: 'utf8', timeout: 30000, stdio: ['ignore', 'pipe', 'pipe'] }).trim();
const remove = () => {
  try {
    docker('rm', '-f', name);
  } catch {
    /* disposable cleanup */
  }
};
const baseEnv = {
  PAPER_FUSEKI_MODE: 'hosted-rehearsal',
  PAPER_FUSEKI_GENERATION_ID: generation,
  PAPER_FUSEKI_PROVISIONER_PASSWORD: admin,
  PAPER_FUSEKI_DATA_PASSWORD: data,
  PAPER_FUSEKI_TLS_PASSWORD: tlsPassword,
  PAPER_FUSEKI_TLS_PKCS12_B64: bundle,
  ...(native
    ? {
        PAPER_NATIVE_GATE_MODE: 'hosted-native-claim-candidate',
        PAPER_NATIVE_STORAGE_SERVICE_ID: service,
        PAPER_NATIVE_PROVIDER_ORIGIN: providerOrigin,
        PAPER_NATIVE_ISSUER_SPKI_B64: spki.toString('base64'),
        PAPER_NATIVE_ISSUER_SHA256: sha(spki),
        PAPER_NATIVE_TEMPLATE_B64: Buffer.from(template).toString('base64'),
        PAPER_NATIVE_TEMPLATE_SHA256: sha(template)
      }
    : {})
};
function start(
  overrides: Record<string, string> = {},
  selectedImage: string = image,
  containerName: string = name,
  extraArgs: string[] = []
): void {
  const env = { ...baseEnv, ...overrides };
  docker(
    'run',
    '-d',
    '--name',
    containerName,
    '--network',
    'bridge',
    '-p',
    '127.0.0.1::3443',
    '--mount',
    'type=volume,src=' + volume + ',dst=/fuseki,volume-nocopy',
    '--tmpfs',
    '/dev/shm:rw,nosuid,nodev,noexec,size=1m,mode=1777',
    '--memory',
    '1536m',
    '--pids-limit',
    '512',
    ...extraArgs,
    ...Object.entries(env).flatMap(([k, v]) => ['-e', k + '=' + v]),
    selectedImage
  );
}
async function ready() {
  const port = docker('port', name, '3443/tcp').split(':').pop();
  const url = 'https://127.0.0.1:' + port;
  for (let i = 0; i < 60; i++) {
    try {
      if ((await req(url, '/$/ping')).status === 200) return url;
    } catch {
      /* bounded readiness retry */
    }
    if (docker('inspect', '-f', '{{.State.Running}}', name) !== 'true') throw Error('Storage stopped before ready');
    await sleep(500);
  }
  throw Error('Storage readiness deadline');
}
const basic = (u: string, p: string): string => 'Basic ' + Buffer.from(u + ':' + p).toString('base64');
async function req(
  url: string,
  route: string,
  { credential, method = 'GET', type, body, principal, tlsOverrides = {}, extraHeaders = {} }: ProofRequestOptions = {}
): Promise<ProofResponse> {
  const target = new URL(url);
  return new Promise<ProofResponse>((resolve, reject) => {
    const request = https.request(
      {
        host: target.hostname,
        port: Number(target.port),
        path: route,
        method,
        agent: false,
        ca,
        servername: domain,
        minVersion: 'TLSv1.2',
        rejectUnauthorized: true,
        checkServerIdentity(host, peer) {
          const error = tls.checkServerIdentity(domain, peer);
          if (error) return error;
          if (host !== domain || crypto.createHash('sha256').update(peer.raw).digest('hex') !== pin)
            return Error('Pinned peer mismatch');
        },
        ...tlsOverrides,
        headers: {
          ...(credential ? { authorization: credential } : {}),
          ...(type ? { 'content-type': type } : {}),
          ...(principal ? { 'X-SemappsUser': principal } : {}),
          accept: 'application/sparql-results+json, application/json',
          ...(native ? { 'x-paper-storage-service': service, 'x-paper-storage-generation': generation } : {}),
          ...extraHeaders
        }
      },
      res => {
        const parts: Buffer[] = [];
        let size = 0;
        res.on('data', chunk => {
          size += chunk.length;
          if (size > 16384) {
            request.destroy(Error('Oversized proof response'));
            return;
          }
          parts.push(chunk);
        });
        res.once('error', reject);
        res.once('end', () => resolve({ status: res.statusCode!, body: Buffer.concat(parts).toString('utf8') }));
      }
    );
    request.once('error', reject);
    request.setTimeout(5000, () => request.destroy(Error('Proof request deadline')));
    request.end(body);
  });
}
const a = basic('hosted-provisioner', admin),
  d = basic('admin', data);
const denied = (r: ProofResponse) => assert([401, 403, 404].includes(r.status), 'Expected access denial: ' + r.status);
const rejected = (r: ProofResponse) =>
  assert([400, 401, 403, 404, 405, 415].includes(r.status), 'Expected native refusal: ' + r.status);
const postNative = (url: string, wire: NativeWire, options: ProofRequestOptions = {}) =>
  req(url, options.route ?? '/$/datasets', {
    credential: a,
    method: 'POST',
    body: wire.body,
    extraHeaders: wire.headers,
    ...options
  });
const nativeJournal = () =>
  docker('exec', name, 'ls', '-1', '/fuseki/native-intent').split('\n').filter(Boolean).sort();
const nativeConfig = (ds: string): string => '/fuseki/configuration/' + ds + '.ttl';
function assertAbsent(p: string): void {
  docker('exec', name, 'sh', '-ec', 'test ! -e "$1" && test ! -L "$1"', 'check', p);
}
async function nativeAcceptance(
  url: string,
  storage: FusekiStorage,
  assertClaimCurrent: () => Promise<boolean>
): Promise<NativeDatasetRequest> {
  const before = nativeJournal();
  rejected(
    await req(url, '/$/datasets/' + dataset, {
      credential: a,
      extraHeaders: { 'x-paper-storage-generation': crypto.randomUUID() }
    })
  );
  await assert.rejects(storage({ dataset, assembler: template.replaceAll('{dataset}', dataset), assertClaimCurrent }));
  const wire = nativeWire(dataset);
  for (const opts of [
    { credential: d },
    { credential: undefined },
    { route: '/$/datasets?dbName=' + dataset },
    { route: '/$/datasets/' },
    { extraHeaders: { ...wire.headers, 'x-paper-claim-signature': 'A'.repeat(86) } },
    {
      extraHeaders: {
        ...wire.headers,
        'x-paper-claim-signature': [wire.headers['x-paper-claim-signature'], wire.headers['x-paper-claim-signature']]
      }
    },
    { extraHeaders: { ...wire.headers, 'content-type': 'application/x-www-form-urlencoded' } },
    { extraHeaders: { ...wire.headers, 'content-encoding': 'gzip' } },
    { extraHeaders: { ...wire.headers, 'x-paper-storage-service': crypto.randomUUID() } },
    { extraHeaders: { ...wire.headers, 'x-paper-storage-generation': crypto.randomUUID() } },
    {
      body: wire.body + ' ',
      extraHeaders: { ...wire.headers, 'content-length': String(Buffer.byteLength(wire.body) + 1) }
    }
  ])
    rejected(await postNative(url, wire, opts));
  rejected(await postNative(url, nativeWire(freshDataset(), { issuedAtMs: Date.now() - 180000 })));
  rejected(
    await postNative(url, nativeWire(freshDataset(), { signer: crypto.generateKeyPairSync('ed25519').privateKey }))
  );
  assert.deepEqual(nativeJournal(), before);
  assertAbsent(nativeConfig(dataset));
  for (const suffix of ['', 'Acl', 'Mirror']) {
    const ds = freshDataset(),
      physical = '/fuseki/databases/' + ds + suffix;
    docker('exec', name, 'mkdir', physical);
    docker('exec', name, 'sh', '-ec', 'printf sentinel > "$1/sentinel"', 'check', physical);
    rejected(await postNative(url, nativeWire(ds)));
    assert.equal(docker('exec', name, 'cat', physical + '/sentinel'), 'sentinel');
    assertAbsent(nativeConfig(ds));
  }
  const results = await Promise.all(Array.from({ length: 3 }, () => postNative(url, wire)));
  assert.equal(
    results.filter(x => [200, 201, 204].includes(x.status)).length,
    1,
    'Expected exactly one accepted creation: ' + results.map(x => x.status).join(',')
  );
  results.filter(x => ![200, 201, 204].includes(x.status)).forEach(rejected);
  assert.equal(await storage({ dataset, assertClaimCurrent }), 'present_active');
  assert.equal(docker('exec', name, 'stat', '-c', '%a', nativeConfig(dataset)), '600');
  const stable = nativeJournal();
  rejected(await postNative(url, wire));
  assert.deepEqual(nativeJournal(), stable);
  for (const route of [
    '/$/datasets',
    '/$/server',
    '/$/status',
    '/$/stats',
    '/$/backup',
    '/$/compact',
    '/%24/datasets',
    '/'
  ]) {
    rejected(await req(url, route, { credential: a }));
  }
  for (const method of ['POST', 'DELETE', 'PUT', 'PATCH']) {
    rejected(await req(url, '/$/datasets/' + dataset, { credential: a, method }));
  }
  assert.equal(await storage({ dataset, assertClaimCurrent }), 'present_active');
  return wire;
}
// All mutations below are against the disposable stopped CI volume only.
function volumeCommand(script: string, ...args: string[]): string {
  return docker(
    'run',
    '--rm',
    '--network',
    'none',
    '--mount',
    'type=volume,src=' + volume + ',dst=/fuseki,volume-nocopy',
    '--entrypoint',
    '/bin/sh',
    image,
    '-ec',
    script,
    'proof',
    ...args
  );
}
function inspectEvent(
  ds: string,
  reservation: string,
  { readOnly = true, extraEnv = {} }: { readOnly?: boolean; extraEnv?: Record<string, string> } = {}
): string {
  return docker(
    'run',
    '--rm',
    '--network',
    'none',
    '--read-only',
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    '--tmpfs',
    '/tmp:rw,nosuid,nodev,size=16m',
    '--mount',
    'type=volume,src=' + volume + ',dst=/fuseki,' + (readOnly ? 'readonly,' : '') + 'volume-nocopy',
    ...Object.entries({
      ...Object.fromEntries(
        Object.entries(baseEnv).filter(([k]) => k.startsWith('PAPER_NATIVE_') || k === 'PAPER_FUSEKI_GENERATION_ID')
      ),
      ...extraEnv
    }).flatMap(([k, v]) => ['-e', k + '=' + v]),
    '--entrypoint',
    '/bin/sh',
    image,
    '/opt/paper/hosted-native-gate-inspect.sh',
    ds,
    reservation
  );
}
function proveSnapshotCapture(reservation: string, expectedIntent: NativeIntent): void {
  const dest = 'paper-snapshot-' + crypto.randomBytes(8).toString('hex'),
    snapshot = crypto.randomUUID();
  const mounts = (readOnly = false) => [
    '--mount',
    'type=volume,src=' + dest + ',dst=/snapshot,' + (readOnly ? 'readonly,' : '') + 'volume-nocopy'
  ];
  const sandbox = [
    'run',
    '--rm',
    '--network',
    'none',
    '--read-only',
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    '--tmpfs',
    '/tmp:rw,nosuid,nodev,size=16m'
  ];
  const sourceEnv = Object.entries(baseEnv)
    .filter(([k]) => k.startsWith('PAPER_NATIVE_') || k === 'PAPER_FUSEKI_GENERATION_ID')
    .flatMap(([k, v]) => ['-e', k + '=' + v]);
  const capture = (id = snapshot, sourceVolume = volume, readOnly = true, targetArgs = mounts(), claim = reservation) =>
    docker(
      ...sandbox,
      '--mount',
      'type=volume,src=' + sourceVolume + ',dst=/fuseki,' + (readOnly ? 'readonly,' : '') + 'volume-nocopy',
      ...targetArgs,
      ...sourceEnv,
      '--entrypoint',
      '/bin/sh',
      image,
      '/opt/paper/hosted-native-gate-inspect.sh',
      dataset,
      claim,
      id
    );
  const verify = (hash: string, id = snapshot, readOnly = true) =>
    docker(
      ...sandbox,
      ...mounts(readOnly),
      '--entrypoint',
      '/bin/sh',
      image,
      '/opt/paper/hosted-native-snapshot-verify.sh',
      id,
      hash
    );
  const change = (script: string, ...args: string[]) =>
    docker(
      'run',
      '--rm',
      '--network',
      'none',
      ...mounts(),
      '--entrypoint',
      '/bin/sh',
      image,
      '-ec',
      script,
      'snapshot-fixture',
      ...args
    );
  try {
    docker('volume', 'create', dest);
    change('chmod 700 /snapshot');
    assert.throws(() => capture(crypto.randomUUID(), volume, false));
    assert.throws(() => capture(crypto.randomUUID(), volume, true, mounts(), crypto.randomUUID()));
    assert.throws(() =>
      capture(crypto.randomUUID(), volume, true, [
        '--mount',
        'type=volume,src=' + volume + ',dst=/snapshot,volume-nocopy'
      ])
    );
    assert.equal(change('find /snapshot -mindepth 1 -maxdepth 1 | wc -l'), '0');
    assert.equal(
      docker(
        ...sandbox,
        '--mount',
        'type=volume,src=' + volume + ',dst=/fuseki,readonly,volume-nocopy',
        '--tmpfs',
        '/snapshot:rw,nosuid,nodev,size=1m,mode=0700',
        ...sourceEnv,
        '--entrypoint',
        '/bin/sh',
        image,
        '-ec',
        'rc=0; /bin/sh /opt/paper/hosted-native-gate-inspect.sh "$1" "$2" "$3" >/dev/null 2>/tmp/refusal || rc=$?; test "$rc" = 65; grep -qx "Scoped snapshot destination capacity insufficient" /tmp/refusal; test -z "$(ls -A /snapshot)"; echo capacity-refused',
        'fixture',
        dataset,
        reservation,
        crypto.randomUUID()
      ),
      'capacity-refused'
    );
    const output = capture()
      .split('\n')
      .find(l => l.startsWith('PAPER_SCOPED_SNAPSHOT '));
    assert(output);
    const hash = output.split(' ')[1]!;
    assert.match(hash, /^[a-f0-9]{64}$/u);
    assert.equal(verify(hash), 'PAPER_SCOPED_SNAPSHOT_VERIFIED ' + hash);
    assert.throws(() => capture());
    assert.throws(() => verify('0'.repeat(64)));
    assert.throws(() => verify(hash, snapshot, false));
    const manifest = change('cat "$1"', '/snapshot/' + snapshot + '/manifest.tsv') + '\n';
    assert.equal(sha(manifest), hash);
    const lines = manifest.split('\n');
    assert.equal(lines[0], 'paper.dataset.scoped-snapshot.v1');
    assert.deepEqual(lines[1]!.split('\t'), [
      snapshot,
      service,
      generation,
      dataset,
      reservation,
      expectedIntent[4],
      expectedIntent[5]
    ]);
    assert(lines.some(l => l.startsWith('databases/' + dataset + '/Data-0001/SPO.dat\t')));
    assert(lines.some(l => l.startsWith('native-intent/event-' + reservation + '\t')));
    assert(
      lines
        .slice(2, -1)
        .every(
          l =>
            l.startsWith('native-intent/') ||
            l.startsWith('configuration/' + dataset + '.ttl\t') ||
            new RegExp('^databases/' + dataset + '(?:Acl|Mirror)?/').test(l)
        )
    );
    const component = '/snapshot/' + snapshot + '/databases/' + dataset + '/Data-0001/SPO.dat';
    const backup = '/snapshot/fixture-backup';
    change('cp "$1" "$2"; printf x >> "$1"', component, backup);
    assert.throws(() => verify(hash));
    change('cat "$2" > "$1"; rm "$2"', component, backup);
    assert.equal(verify(hash), 'PAPER_SCOPED_SNAPSHOT_VERIFIED ' + hash);
    // Change a byte without changing the file's length; the digest, not
    // only the manifest length check, must detect the alteration.
    change(
      'cp "$1" "$2"; byte=$(od -An -tu1 -N1 "$1" | tr -d " "); if test "$byte" = 0; then printf "\\001"; else printf "\\000"; fi | dd of="$1" bs=1 count=1 conv=notrunc 2>/dev/null; test "$(wc -c < "$1")" = "$(wc -c < "$2")"',
      component,
      backup
    );
    assert.throws(() => verify(hash));
    change('cat "$2" > "$1"; rm "$2"', component, backup);
    assert.equal(verify(hash), 'PAPER_SCOPED_SNAPSHOT_VERIFIED ' + hash);
    change('mv "$1" "$2"', component, backup);
    assert.throws(() => verify(hash));
    change('mv "$2" "$1"', component, backup);
    const extra = '/snapshot/' + snapshot + '/unexpected';
    change('touch "$1"', extra);
    assert.throws(() => verify(hash));
    change('rm "$1"', extra);
    // A new digest of an internally inconsistent manifest must not make
    // altered generation or configuration bytes into scoped evidence.
    const root = '/snapshot/' + snapshot,
      mp = root + '/manifest.tsv',
      gp = root + '/native-intent/generation';
    const original = change('cat "$1"', gp) + '\n',
      badGeneration = service + '\n' + crypto.randomUUID() + '\n';
    const rewritten = manifest
      .split('\n')
      .map(l =>
        l.startsWith('native-intent/generation\t')
          ? ['native-intent/generation', Buffer.byteLength(badGeneration), sha(badGeneration)].join('\t')
          : l
      )
      .join('\n');
    change('printf "%s" "$2" > "$1"; printf "%s" "$4" > "$3"', gp, badGeneration, mp, rewritten);
    assert.throws(() => verify(sha(rewritten)));
    change('printf "%s" "$2" > "$1"; printf "%s" "$4" > "$3"', gp, original, mp, manifest);
    assert.equal(verify(hash), 'PAPER_SCOPED_SNAPSHOT_VERIFIED ' + hash);
    assert.equal(verify(hash), 'PAPER_SCOPED_SNAPSHOT_VERIFIED ' + hash);
    console.log(
      'NATIVE_SCOPED_SNAPSHOT actualJena=true stoppedSource=true scopedCopy=true separateDestination=true exactContentReadback=true replayRefused=true tamperRefused=true sameLengthTamperRefused=true rehashedWrongGenerationRefused=true missingFileRefused=true extraFileRefused=true sourceAliasRefused=true capacityRefusedBeforeAllocation=true independentCustody=false physicalCommitProvenance=false'
    );
  } finally {
    try {
      docker('volume', 'rm', dest);
    } catch {
      /* disposable cleanup */
    }
  }
}
async function proveAuthorizedCapture(intent: NativeIntent, fields: ClaimFields): Promise<void> {
  if (process.env.PAPER_AUTHORIZED_SNAPSHOT_PROOF !== 'confirmed') return;
  const image = 'paper-authorized-snapshot:ci',
    tag = crypto.randomBytes(6).toString('hex');
  const dest = 'paper-authorized-dest-' + tag,
    input = 'paper-authorized-input-' + tag,
    keys = 'paper-authorized-keys-' + tag;
  const encrypted = process.env.PAPER_ENCRYPTED_SNAPSHOT_DIR,
    receipt = process.env.PAPER_ENCRYPTED_SNAPSHOT_RECEIPT;
  if (encrypted !== undefined || receipt !== undefined) {
    assert.equal(process.env.GITHUB_ACTIONS, 'true');
    assert.equal(process.env.PAPER_ENCRYPTED_SNAPSHOT_REHEARSAL, 'confirmed');
    assert(encrypted && receipt && path.isAbsolute(encrypted) && path.isAbsolute(receipt));
    assert.equal(fs.realpathSync(encrypted), encrypted);
    assert(!fs.existsSync(receipt));
  }
  const disposableVolumes = encrypted ? [input, keys] : [dest, input, keys];
  const snapshot = crypto.randomUUID(),
    operator = crypto.generateKeyPairSync('ed25519'),
    observer = crypto.generateKeyPairSync('ed25519'),
    acquirer = crypto.generateKeyPairSync('ed25519');
  const keyPin = (k: KeyObject): string => sha(k.export({ type: 'spki', format: 'der' }));
  const sign = (p: unknown): string => {
    const b = Buffer.from(JSON.stringify(p));
    return JSON.stringify({
      payload: b.toString('base64url'),
      signature: crypto.sign(null, b, operator.privateKey).toString('base64url')
    });
  };
  const sandbox = [
    'run',
    '--rm',
    '--network',
    'none',
    '--read-only',
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    '--tmpfs',
    '/tmp:rw,nosuid,nodev,size=16m'
  ];
  const mount = (v: string, p: string, ro = true): string[] =>
    v === dest && encrypted
      ? ['--mount', 'type=bind,src=' + encrypted + ',dst=' + p + (ro ? ',readonly' : '')]
      : ['--mount', 'type=volume,src=' + v + ',dst=' + p + ',' + (ro ? 'readonly,' : '') + 'volume-nocopy'];
  const source = mount(volume, '/fuseki'),
    target = mount(dest, '/snapshot', false);
  const change = (v: string, script: string, ...args: string[]) =>
    docker(
      'run',
      '--rm',
      '--network',
      'none',
      ...mount(v, '/private', false),
      '--entrypoint',
      '/bin/sh',
      image,
      '-ec',
      script,
      'fixture',
      ...args
    );
  const put = (v: string, n: string, b: string | Buffer) =>
    change(
      v,
      'umask 077; chmod 700 /private; printf %s "$2" | base64 -d > "/private/$1"',
      '' + n,
      Buffer.from(b).toString('base64')
    );
  const runtime = '/app/backend/candidates/atproto-signed-repo-proof/authorized-snapshot-execution.mjs';
  const modePath = '/app/backend/utils/paper-release-mode.mts';
  const trust = operator.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const run = (fixture = false, sourceArgs = source, keyArgs = mount(keys, '/keys')) =>
    docker(
      ...sandbox,
      ...sourceArgs,
      ...target,
      ...mount(input, '/input'),
      ...keyArgs,
      ...(fixture
        ? [
            '--entrypoint',
            '/usr/bin/env',
            image,
            '-i',
            'NODE_ENV=production',
            'LD_LIBRARY_PATH=/opt/paper/node-lib',
            '/usr/local/bin/node',
            '--input-type=module',
            '-e',
            'import mode from ' +
              JSON.stringify(modePath) +
              ';mode._resetForTests({trustedKeys:[process.argv[1]]});process.execArgv=[];' +
              'const {executeAuthorizedSnapshot}=await import(' +
              JSON.stringify(runtime) +
              ');console.log(JSON.stringify(executeAuthorizedSnapshot()));',
            trust
          ]
        : [image])
    );
  try {
    for (const v of disposableVolumes) {
      docker('volume', 'create', v);
      change(v, 'chmod 700 /private');
    }
    if (encrypted) change(dest, 'test "$(stat -c %a /private)" = 700');
    const identities: [string, string] = JSON.parse(
      docker(
        ...sandbox,
        ...source,
        ...target,
        '--entrypoint',
        '/usr/bin/env',
        image,
        '-i',
        'LD_LIBRARY_PATH=/opt/paper/node-lib',
        '/usr/local/bin/node',
        '--input-type=module',
        '-e',
        'import {localMountIdentity as id} from ' +
          JSON.stringify(runtime) +
          ';console.log(JSON.stringify([id("/fuseki"),id("/snapshot")]))'
      )
    );
    // Wait for actual original ticket expiry. No injected clock.
    const remaining = fields[8] - Date.now();
    assert(remaining < 120000);
    if (remaining >= 0) await sleep(remaining + 50);
    const seconds = Math.floor(Date.now() / 1000),
      r = fields[5];
    const base = {
      v: 4,
      mode: 'hosted-staging-helper',
      role: 'dataset-reconciler',
      railwayProjectId: crypto.randomUUID(),
      railwayEnvironmentId: crypto.randomUUID(),
      railwayServiceId: crypto.randomUUID(),
      privateDomain: 'reconcile.railway.internal',
      origins: {
        provider: providerOrigin,
        frontend: 'https://paper-front.up.railway.app',
        callback: 'https://paper-callback.up.railway.app',
        plc: 'https://paper-plc.up.railway.app'
      },
      postgres: { host: 'postgres.railway.internal', database: 'paper' },
      fuseki: 'http://fuseki.railway.internal:3030',
      postgresCaSha256: sha('ca'),
      claimIssuerKeySha256: keyPin(issuer.publicKey),
      notBefore: seconds - 5,
      expiresAt: seconds + 300,
      reconciliation: { appScope: sha('app'), reservationId: r, ticketSha256: intent[4] }
    };
    const baseText = sign(base),
      observation = {
        v: 1,
        mode: 'hosted-dataset-local-observation',
        reconcilerBaseSha256: sha(baseText),
        reservationId: r,
        ticketSha256: intent[4],
        storageServiceId: service,
        storageGenerationId: generation,
        snapshotId: snapshot,
        challenge: crypto.randomBytes(32).toString('hex'),
        assemblerSha256: intent[5],
        observerKeySha256: keyPin(observer.publicKey),
        notBefore: seconds - 4,
        expiresAt: seconds + 240
      };
    const observationText = sign(observation),
      grant = {
        v: 1,
        mode: 'hosted-dataset-snapshot-acquisition',
        observationAuthorizationSha256: sha(observationText),
        sourceVolumeIdentitySha256: identities[0],
        destinationIdentitySha256: identities[1],
        acquirerKeySha256: keyPin(acquirer.publicKey),
        notBefore: seconds - 3,
        expiresAt: seconds + 180
      };
    const grantText = sign(grant);
    for (const [n, b] of Object.entries({
      'base.json': baseText,
      'observation.json': observationText,
      'acquisition.json': grantText,
      'ticket.payload': Buffer.from(intent[6], 'base64url'),
      'ticket.signature': Buffer.from(intent[7], 'base64url'),
      'issuer.pem': issuer.publicKey.export({ type: 'spki', format: 'pem' }),
      'template.ttl': template
    }))
      put(input, n, b);
    const key = acquirer.privateKey.export({ type: 'pkcs8', format: 'pem' });
    put(keys, 'acquirer.pem', key);
    assert.throws(() => run()); // source-pinned trust must refuse disposable operator
    put(input, 'acquisition.json', sign({ ...grant, sourceVolumeIdentitySha256: sha('wrong mount') }));
    assert.throws(() => run(true));
    put(input, 'acquisition.json', grantText);
    put(keys, 'acquirer.pem', observer.privateKey.export({ type: 'pkcs8', format: 'pem' }));
    assert.throws(() => run(true));
    put(keys, 'acquirer.pem', key);
    assert.throws(() => run(true, mount(volume, '/fuseki', false)));
    assert.throws(() => run(true, source, mount(input, '/keys')));
    assert.throws(() => run(true, source, mount(dest, '/keys')));
    assert.equal(change(dest, 'find /private -mindepth 1 -maxdepth 1 | wc -l'), '0');
    const result: AuthorizedSnapshotResult = JSON.parse(run(true));
    assert.equal(result.snapshotId, snapshot);
    assert.equal(result.acquisitionAuthorizationSha256, sha(grantText));
    assert.equal(result.providerVolumeIdentityVerified, false);
    assert.equal(result.canonicalCompletionAuthorized, false);
    assert.equal(
      docker(
        ...sandbox,
        ...mount(dest, '/snapshot'),
        '--entrypoint',
        '/bin/sh',
        image,
        '/opt/paper/hosted-native-snapshot-verify.sh',
        snapshot,
        result.manifestSha256
      ),
      'PAPER_SCOPED_SNAPSHOT_VERIFIED ' + result.manifestSha256
    );
    assert.throws(() => run(true));
    const capture = JSON.stringify(result.captureAttestation);
    put(input, 'capture.json', capture);
    const readback = (fixture = true, extra: string[] = [], readOnly = true) =>
      docker(
        ...sandbox,
        ...extra,
        ...mount(dest, '/snapshot', readOnly),
        ...mount(input, '/input'),
        ...mount(keys, '/keys'),
        ...(fixture
          ? [
              '--entrypoint',
              '/usr/bin/env',
              image,
              '-i',
              'NODE_ENV=production',
              'LD_LIBRARY_PATH=/opt/paper/node-lib',
              '/usr/local/bin/node',
              '--input-type=module',
              '-e',
              'import mode from ' +
                JSON.stringify(modePath) +
                ';mode._resetForTests({trustedKeys:[process.argv[1]]});process.execArgv=[];' +
                'const {executeAuthorizedReadback}=await import(' +
                JSON.stringify(runtime) +
                ');console.log(JSON.stringify(executeAuthorizedReadback()));',
              trust
            ]
          : [image, 'readback'])
      );
    assert.throws(() => readback(false));
    assert.throws(() => readback(true, source));
    assert.throws(() => readback(true, [], false));
    const holder = 'paper-readback-lock-' + tag;
    try {
      docker(
        'run',
        '-d',
        '--name',
        holder,
        '--network',
        'none',
        ...mount(dest, '/snapshot', false),
        '--entrypoint',
        '/bin/sh',
        image,
        '-ec',
        'exec 8</snapshot; flock -n 8; echo held; exec sleep 120'
      );
      let held = false;
      for (let i = 0; i < 20; i++) {
        if (docker('logs', holder) === 'held') {
          held = true;
          break;
        }
        await sleep(100);
      }
      assert(held);
      assert.throws(() => readback());
    } finally {
      try {
        docker('rm', '-f', holder);
      } catch {
        /* fixture cleanup */
      }
    }
    const forged: AuthorizedSnapshotResult['captureAttestation'] = JSON.parse(capture);
    forged.capture[9] = '0'.repeat(64);
    put(input, 'capture.json', JSON.stringify(forged));
    assert.throws(() => readback());
    put(input, 'capture.json', capture);
    const component = snapshot + '/databases/' + dataset + '/Data-0001/SPO.dat';
    change(dest, 'cp "/private/$1" /private/backup; printf x >> "/private/$1"', component);
    assert.throws(() => readback());
    change(dest, 'cat /private/backup > "/private/$1"; rm /private/backup', component);
    const signed: AuthorizedReadbackResult = JSON.parse(readback());
    const statement = signed.statement,
      expected = [
        1,
        'paper.dataset.snapshot-acquisition.v1',
        sha(grantText),
        sha(observationText),
        snapshot,
        observation.challenge,
        identities[0],
        identities[1],
        keyPin(acquirer.publicKey),
        result.manifestSha256,
        intent[4]
      ];
    assert.deepEqual(statement.acquisition.slice(0, 11), expected);
    assert.equal(statement.acquisition[11], result.captureAttestation.capture[11]);
    assert(
      statement.acquisition[12] >= statement.acquisition[11] && statement.acquisition[12] < grant.expiresAt * 1000
    );
    assert(
      crypto.verify(
        null,
        Buffer.concat([
          Buffer.from('paper:dataset-snapshot-acquisition:v1\0'),
          Buffer.from(JSON.stringify(statement.acquisition))
        ]),
        acquirer.publicKey,
        Buffer.from(statement.signature, 'base64url')
      )
    );
    assert.equal(signed.independentCustodyCertified, false);
    assert.equal(signed.canonicalCompletionAuthorized, false);
    // Cross the existing verifier boundary with the actual copied records.
    // Disposable observer signature only; not separately administered custody.
    const readFile = (n: string): Buffer =>
      Buffer.from(change(dest, 'base64 < "/private/$1" | tr -d "\\n"', snapshot + '/' + n), 'base64');
    const manifest = readFile('manifest.tsv'),
      event = readFile('native-intent/event-' + r),
      seal = readFile('native-intent/sealed-' + r),
      registration = readFile('native-intent/registered-' + r);
    const { ticket } = (recoverExpiredScopedDatasetClaim as unknown as RecoverExpiredScopedDatasetClaim)(
      Buffer.from(intent[6], 'base64url'),
      Buffer.from(intent[7], 'base64url'),
      issuer.publicKey,
      providerOrigin
    );
    const rawObservation = fixtureSignedLocalObservation({
      event,
      seal,
      registration,
      ticket,
      authorization: { ...observation, providerOrigin, observationAuthorizationSha256: sha(observationText) },
      observerPrivateKey: observer.privateKey,
      observedAtMs: Date.now()
    });
    const env = {
      NODE_ENV: 'production',
      PAPER_RELEASE_MODE: 'hosted-staging-helper',
      RAILWAY_PROJECT_ID: base.railwayProjectId,
      RAILWAY_ENVIRONMENT_ID: base.railwayEnvironmentId,
      RAILWAY_SERVICE_ID: base.railwayServiceId,
      RAILWAY_PRIVATE_DOMAIN: base.privateDomain
    };
    releaseMode._resetForTests({ trustedKeys: [trust] });
    try {
      const verified = (verifySignedSnapshotAcquisition as VerifySignedSnapshotAcquisition)({
        baseText,
        observationText,
        acquisitionText: grantText,
        manifest,
        statement: Buffer.from(JSON.stringify(statement)),
        rawObservation,
        ticket,
        issuerPublicKey: issuer.publicKey,
        observerPublicKey: observer.publicKey,
        acquirerPublicKey: acquirer.publicKey,
        env
      });
      assert.equal(verified.snapshotManifestSha256, result.manifestSha256);
      assert.equal(verified.canonicalCompletionAuthorized, false);
      assert.equal(verified.independentCustodyCertified, false);
    } finally {
      releaseMode._resetForTests();
    }
    if (encrypted)
      fs.writeFileSync(receipt!, snapshot + ' ' + result.manifestSha256 + '\n', { flag: 'wx', mode: 0o600 });
    console.log(
      'SIGNED_NATIVE_READBACK actualJena=true actualExpiredTicket=true sourceMountDenied=true writableDestinationDenied=true tamperedCaptureDenied=true tamperedSnapshotDenied=true activeDestinationWriterDenied=true exactAcquisitionSignature=true existingVerifierAccepted=true independentCustody=false'
    );
    console.log(
      'AUTHORIZED_NATIVE_SNAPSHOT actualJena=true actualExpiredTicket=true defaultTrustRefused=true wrongMountRefused=true wrongKeyRefused=true overlappingPrivateMountsRefused=true writableSourceRefused=true noPreAdmissionSideEffects=true signedGrantBeforeCopy=true readbackPassed=true replayRefused=true providerIdentityVerified=false'
    );
  } finally {
    for (const v of disposableVolumes)
      try {
        docker('volume', 'rm', v);
      } catch {
        /* disposable cleanup */
      }
  }
}
async function proveRestartRefusal(replacement: string, nativeTicket: NativeDatasetRequest): Promise<void> {
  const intent: NativeIntent = JSON.parse(volumeCommand('cat "$1"', '/fuseki/native-intent/dataset-' + dataset));
  const payload = Buffer.from(intent[6], 'base64url').toString('utf8');
  const fields: ClaimFields = JSON.parse(payload.slice(payload.indexOf('[')));
  const id = 'registered-' + fields[5];
  assert.match(id, /^registered-[a-f0-9-]{36}$/u);
  const registered = '/fuseki/native-intent/' + id;
  const eventPath = '/fuseki/native-intent/event-' + fields[5],
    sealPath = '/fuseki/native-intent/sealed-' + fields[5];
  const config = nativeConfig(dataset),
    physical = '/fuseki/databases/' + dataset;
  const slot = '/fuseki/native-intent/dataset-' + dataset;
  proveSnapshotCapture(fields[5], intent);
  await proveAuthorizedCapture(intent, fields);
  function refusedMissing(file: string): void {
    const saved = file + '.proof-hidden';
    volumeCommand('mv "$1" "$2"', file, saved);
    try {
      start({ PAPER_FUSEKI_DATA_PASSWORD: replacement });
      assert.equal(docker('wait', name), '64');
      remove();
      volumeCommand('test ! -e "$1" && test ! -L "$1"', file);
    } finally {
      remove();
      volumeCommand('mv "$2" "$1"', file, saved);
    }
  }
  // An isolated reader with no provisioning/data/TLS secrets and a read-only
  // mount verifies exact local evidence without running Jena's server.
  const inspect = (reservation = fields[5]) => inspectEvent(dataset, reservation);
  assert.throws(() => inspectEvent(dataset, fields[5], { readOnly: false }));
  assert.throws(() =>
    inspectEvent(dataset, fields[5], { extraEnv: { PAPER_FUSEKI_DATA_PASSWORD: 'fixture-forbidden' } })
  );
  const output = inspect()
    .split('\n')
    .find(l => l.startsWith('PAPER_LOCAL_EVENT '));
  assert(output);
  const [eventB64, sealB64, registrationB64] = output.split(' ').slice(1) as [string, string, string];
  assert.equal(output.split(' ').length, 4);
  const event = Buffer.from(eventB64, 'base64'),
    seal = Buffer.from(sealB64, 'base64');
  assert.equal(event.toString(), volumeCommand('cat "$1"', eventPath));
  assert.equal(seal.toString(), volumeCommand('cat "$1"', sealPath));
  // JSON.parse reads a Buffer as its UTF-8 text.
  const e: LocalCreationEvent = JSON.parse(event as unknown as string),
    z: LocalEventSeal = JSON.parse(seal as unknown as string);
  assert.deepEqual(e.slice(0, 9), [
    1,
    'paper.dataset.local-creation-event.v1',
    providerOrigin,
    dataset,
    fields[5],
    intent[4],
    intent[5],
    service,
    generation
  ]);
  assert.match(e[9], /^[a-f0-9-]{36}$/u);
  assert(e[10] >= fields[7] && e[10] < fields[8]);
  assert.equal(e[11], sha(volumeCommand('cat "$1"', registered)));
  assert.deepEqual(z.slice(0, 3), [1, 'paper.dataset.local-event-seal.v1', sha(event)]);
  assert(z[3] >= e[10] && z[3] < fields[8]);
  const registration = Buffer.from(registrationB64, 'base64');
  assert.equal(registration.toString(), volumeCommand('cat "$1"', registered));
  const expected: LocalEventExpectation = {
    providerOrigin,
    storageServiceId: service,
    storageGenerationId: generation,
    assemblerSha256: nativeTicket.assemblerSha256
  };
  const verifyEvent = (overrides: Partial<NativeLocalEventInput> = {}) =>
    (verifyNativeLocalEvent as VerifyNativeLocalEvent)({
      event,
      seal,
      registration,
      ticket: nativeTicket.ticket,
      issuerPublicKey: issuer.publicKey,
      expected,
      ...overrides
    });
  const verified = verifyEvent({ now: fields[8] + 1 }); // historical verification without waiting for expiry
  assert.equal(verified.localEventSha256, sha(event));
  assert.equal(verified.storageCommitIndependentlyObserved, false);
  assert.equal(verified.canonicalCompletionAuthorized, false);
  // Disposable clock projection exercises the historical verifier on actual
  // Jena bytes without waiting for this fresh fixture's original lease.
  const observer = crypto.generateKeyPairSync('ed25519');
  const observedAtMs = fields[8] + 1;
  const authorization: LocalObservationAuthorization = {
    v: 1,
    mode: 'hosted-dataset-local-observation',
    ...expected,
    reservationId: fields[5],
    ticketSha256: intent[4],
    reconcilerBaseSha256: sha('disposable base'),
    snapshotId: crypto.randomUUID(),
    challenge: crypto.randomBytes(32).toString('hex'),
    observationAuthorizationSha256: sha('disposable exact observation authorization'),
    observerKeySha256: sha(observer.publicKey.export({ type: 'spki', format: 'der' })),
    claimIssuerKeySha256: sha(issuer.publicKey.export({ type: 'spki', format: 'der' })),
    notBefore: Math.floor(observedAtMs / 1000),
    expiresAt: Math.floor(observedAtMs / 1000) + 120
  };
  const raw = fixtureSignedLocalObservation({
    event,
    seal,
    registration,
    ticket: nativeTicket.ticket,
    authorization,
    observerPrivateKey: observer.privateKey,
    observedAtMs
  });
  const verifySigned = (overrides: Partial<SignedLocalObservationInput> = {}) =>
    (verifySignedLocalObservation as VerifySignedLocalObservation)({
      raw,
      ticket: nativeTicket.ticket,
      issuerPublicKey: issuer.publicKey,
      observerPublicKey: observer.publicKey,
      authorization,
      now: observedAtMs,
      ...overrides
    });
  const signed = verifySigned();
  assert.equal(signed.localEventSha256, sha(event));
  assert.equal(signed.independentCustodyCertified, false);
  assert.equal(signed.canonicalCompletionAuthorized, false);
  assert.throws(() =>
    verifySigned({ authorization: { ...authorization, challenge: crypto.randomBytes(32).toString('hex') } })
  );
  assert.throws(() => verifySigned({ authorization: { ...authorization, snapshotId: crypto.randomUUID() } }));
  assert.throws(() => verifySigned({ observerPublicKey: issuer.publicKey }));
  assert.throws(() =>
    verifySigned({ authorization: { ...authorization, observationAuthorizationSha256: sha('reissued scope') } })
  );
  assert.throws(() => verifySigned({ now: fields[8] - 1 }));
  console.log(
    'NATIVE_SIGNED_LOCAL_OBSERVATION actualJenaBytes=true disposableObserverKey=true projectedHistoricalTime=true exactChallenge=true exactSnapshot=true independentCustody=false canonicalCompletion=false'
  );

  assert.throws(() => verifyEvent({ expected: { ...expected, storageGenerationId: crypto.randomUUID() } }));
  assert.throws(() => verifyEvent({ now: e[10] - 1 }));
  assert.throws(() => verifyEvent({ seal: Buffer.from(JSON.stringify([1, z[1], sha(event), fields[8]])) }));
  assert.throws(() => verifyEvent({ event: Buffer.concat([event, Buffer.from('\n')]) }));
  assert.throws(() =>
    verifyEvent({
      registration: Buffer.from(
        JSON.stringify([...JSON.parse(registration as unknown as string).slice(0, 9), '0'.repeat(64)])
      )
    })
  );
  assert.throws(() => inspect(crypto.randomUUID()));
  refusedMissing(eventPath);
  refusedMissing(sealPath);
  const savedSeal = '/fuseki/native-intent/proof-original-seal';
  volumeCommand('mv "$1" "$2"; printf "[1]" > "$1"; chmod 600 "$1"', sealPath, savedSeal);
  try {
    assert.throws(() => inspect());
    start({ PAPER_FUSEKI_DATA_PASSWORD: replacement });
    assert.equal(docker('wait', name), '64');
  } finally {
    remove();
    volumeCommand('rm "$1"; mv "$2" "$1"', sealPath, savedSeal);
  }
  assert.equal(
    inspect()
      .split('\n')
      .find(l => l.startsWith('PAPER_LOCAL_EVENT ')),
    output
  );
  console.log(
    'NATIVE_LOCAL_EVENT actualJena=true scopedReadOnlyProcess=true writableMountDenied=true credentialsDenied=true liveWriterDenied=true exactClaimBinding=true eventAndSealVerified=true missingEventDenied=true missingSealDenied=true tamperedSealDenied=true independentCommitProvenance=false productionReleased=false'
  );
  refusedMissing(registered);
  refusedMissing(slot);
  refusedMissing('/fuseki/native-intent/layout-' + fields[5]);
  // Both outward records disappear, but the retained layout/staged record
  // still proves ambiguity; do not start with a silently forgotten dataset.
  const hiddenReg = '/fuseki/native-intent/proof-hidden-registration';
  const hiddenCfg = '/fuseki/native-intent/proof-hidden-config';
  volumeCommand('mv "$1" "$2"; mv "$3" "$4"', registered, hiddenReg, config, hiddenCfg);
  try {
    start({ PAPER_FUSEKI_DATA_PASSWORD: replacement });
    assert.equal(docker('wait', name), '64');
    remove();
    volumeCommand('test ! -e "$1" && test ! -e "$2"', registered, config);
  } finally {
    remove();
    volumeCommand('mv "$2" "$1"; mv "$4" "$3"', registered, hiddenReg, config, hiddenCfg);
  }
  // An additional hard link to a private journal record violates custody.
  const alias = '/fuseki/native-intent/proof-alias';
  volumeCommand('ln "$1" "$2"', registered, alias);
  try {
    start({ PAPER_FUSEKI_DATA_PASSWORD: replacement });
    assert.equal(docker('wait', name), '64');
  } finally {
    remove();
    volumeCommand('rm "$1"', alias);
  }
  volumeCommand('ln "$1" "$2"', slot, alias);
  try {
    start({ PAPER_FUSEKI_DATA_PASSWORD: replacement });
    assert.equal(docker('wait', name), '64');
  } finally {
    remove();
    volumeCommand('rm "$1"', alias);
  }
  volumeCommand('ln "$1" "$2"', config, alias);
  try {
    start({ PAPER_FUSEKI_DATA_PASSWORD: replacement });
    assert.equal(docker('wait', name), '64');
  } finally {
    remove();
    volumeCommand('rm "$1"', alias);
  }
  // Missing entire config (not a rename into the scanned config directory).
  const hidden = '/fuseki/native-intent/proof-hidden-config';
  volumeCommand('mv "$1" "$2"', config, hidden);
  try {
    start({ PAPER_FUSEKI_DATA_PASSWORD: replacement });
    assert.equal(docker('wait', name), '64');
    remove();
    volumeCommand('test ! -e "$1"', config);
  } finally {
    remove();
    volumeCommand('mv "$2" "$1"', config, hidden);
  }
  // Missing or replaced internal component: nonempty directory is not enough.
  const component = physical + '/Data-0001/SPO.dat';
  const missing = '/fuseki/native-intent/proof-hidden-component';
  volumeCommand('mv "$1" "$2"', component, missing);
  try {
    start({ PAPER_FUSEKI_DATA_PASSWORD: replacement });
    assert.equal(docker('wait', name), '64');
    remove();
    volumeCommand('test ! -e "$1"', component);
  } finally {
    remove();
    volumeCommand('mv "$2" "$1"', component, missing);
  }
  const copy = '/fuseki/native-intent/proof-original-component';
  volumeCommand('mv "$1" "$2"; cp "$2" "$1"; chmod 600 "$1"', component, copy);
  try {
    start({ PAPER_FUSEKI_DATA_PASSWORD: replacement });
    assert.equal(docker('wait', name), '64');
    remove();
  } finally {
    remove();
    volumeCommand('rm "$1"; mv "$2" "$1"', component, copy);
  }
  // In-place truncation retains the inode. Test an initialized B+tree
  // state file rather than a journal which can legitimately be empty.
  const state = physical + '/Data-0001/SPO.bpt';
  const stateBackup = '/fuseki/native-intent/proof-state-backup';
  volumeCommand('cp "$1" "$2"; : > "$1"', state, stateBackup);
  try {
    start({ PAPER_FUSEKI_DATA_PASSWORD: replacement });
    assert.equal(docker('wait', name), '64');
    remove();
    volumeCommand('test ! -s "$1"', state);
  } finally {
    remove();
    volumeCommand('cat "$2" > "$1"; rm "$2"', state, stateBackup);
  }
  const next = physical + '/Data-0002';
  volumeCommand('mkdir "$1"', next);
  try {
    start({ PAPER_FUSEKI_DATA_PASSWORD: replacement });
    assert.equal(docker('wait', name), '64');
  } finally {
    remove();
    volumeCommand('rmdir "$1"', next);
  }
  for (const suffix of ['', 'Acl', 'Mirror']) {
    if (
      suffix === 'Mirror' &&
      volumeCommand('if test -d "$1"; then echo present; else echo absent; fi', physical + suffix) === 'absent'
    )
      continue;
    refusedMissing(physical + suffix);
  }
  const saved = config + '.proof-original';
  volumeCommand('mv "$1" "$2"; cp "$2" "$1"; chmod 600 "$1"', config, saved);
  try {
    start({ PAPER_FUSEKI_DATA_PASSWORD: replacement });
    assert.equal(docker('wait', name), '64');
  } finally {
    remove();
    volumeCommand('rm "$1"; mv "$2" "$1"', config, saved);
  }
  // A newly built broad-admin image cannot reopen the native journal volume.
  start({ PAPER_FUSEKI_DATA_PASSWORD: replacement, PAPER_NATIVE_GATE_MODE: '' }, 'paper-fuseki-hosted:ci');
  assert.equal(docker('wait', name), '64');
  remove();
  start({ PAPER_FUSEKI_DATA_PASSWORD: replacement });
  const url = await ready();
  await verify(url, basic('admin', replacement));
  assert.equal((await req(url, '/$/datasets/' + dataset, { credential: a })).status, 200);
  console.log(
    'NATIVE_RESTART_GUARD realJena=true missingRegistrationDenied=true missingIntentDenied=true missingPhysicalPathsDenied=true copiedConfigDenied=true legacyVolumeRefused=true missingConfigDenied=true missingInternalComponentDenied=true replacedInternalComponentDenied=true unapprovedCompactionDenied=true missingConfigAndRegistrationDenied=true journalAliasesDenied=true truncatedIndexStateDenied=true concurrentVolumeLauncherDenied=true restoredOriginalState=true nativeCommitProvenance=false productionReleased=false'
  );
  remove();
}
const marker = '<urn:paper:isolated:' + crypto.randomUUID() + '> <urn:paper:proof> true';
const query = (url: string, credential: string, principal: string): Promise<ProofResponse> =>
  req(url, '/' + dataset + '/query', {
    credential,
    principal,
    method: 'POST',
    type: 'application/sparql-query',
    body: 'ASK WHERE { ' + marker + ' }'
  });
async function verify(url: string, credential: string = d): Promise<void> {
  assert.equal((await req(url, '/$/ping')).status, 200);
  for (const path of [
    '/$/status',
    '/$/datasets',
    '/$/datasets/' + dataset,
    '/$/server',
    '/$/stats',
    '/%24/datasets',
    '/$/datasets/' + dataset + '/',
    '/' + dataset,
    '/' + dataset + '/data',
    '/' + dataset + '/get',
    '/settings/query',
    '/protected-proof/query'
  ]) {
    denied(await req(url, path, { credential }));
  }
  denied(
    await req(url, '/$/datasets', {
      credential,
      method: 'POST',
      type: 'text/turtle',
      body: template.replaceAll('{dataset}', dataset)
    })
  );
  denied(await req(url, '/$/datasets/' + dataset, { credential, method: 'DELETE' }));
  denied(
    await req(url, '/' + dataset + '/query', { method: 'POST', type: 'application/sparql-query', body: 'ASK {}' })
  );
  const sys = await query(url, credential, 'system'),
    anon = await query(url, credential, 'anon');
  assert.equal(sys.status, 200);
  assert.equal(JSON.parse(sys.body).boolean, true);
  assert.equal(anon.status, 200);
  assert.equal(JSON.parse(anon.body).boolean, false);
}
async function proveMountRefusal() {
  // No generation or journal exists yet. Both current launcher modes must
  // respect a held lock before writing anything to the volume.
  const holder = name + '-lock-holder';
  try {
    docker(
      'run',
      '-d',
      '--name',
      holder,
      '--network',
      'none',
      '--mount',
      'type=volume,src=' + volume + ',dst=/fuseki,volume-nocopy',
      '--entrypoint',
      '/bin/sh',
      image,
      '-ec',
      'exec 9</fuseki; flock -n 9; echo held; exec sleep 120'
    );
    let locked = false;
    for (let i = 0; i < 20; i++) {
      if (docker('logs', holder) === 'held') {
        locked = true;
        break;
      }
      await sleep(100);
    }
    assert(locked, 'Disposable mount lock holder failed');
    const modes: [Record<string, string>, string][] = native
      ? [
          [{}, image],
          [{ PAPER_NATIVE_GATE_MODE: '' }, 'paper-fuseki-hosted:ci']
        ]
      : [[{}, image]];
    for (const [overrides, selectedImage] of modes) {
      try {
        start(overrides, selectedImage);
        assert.equal(docker('wait', name), '64');
      } finally {
        remove();
      }
    }
  } finally {
    try {
      docker('rm', '-f', holder);
    } catch {
      /* cleanup */
    }
  }
  volumeCommand('test -z "$(find /fuseki -mindepth 1 -maxdepth 1 -print -quit)"');
  try {
    start({}, image, name, ['--tmpfs', '/fuseki/databases:rw,nosuid,nodev,size=1m']);
    assert.equal(docker('wait', name), '64');
  } finally {
    remove();
  }
  // The container runtime may create an empty mountpoint before the
  // entrypoint runs. Remove only that empty disposable fixture directory.
  volumeCommand(
    'test ! -e /fuseki/.paper-hosted-rehearsal-generation && test ! -e /fuseki/native-intent; if test -d /fuseki/databases; then rmdir /fuseki/databases; fi; test -z "$(find /fuseki -mindepth 1 -maxdepth 1 -print -quit)"'
  );
  console.log('HOSTED_MOUNT_BOUNDARY freshLockRefused=true nestedMountRefused=true noInitializationSideEffects=true');
}
const relocationSource = process.env.PAPER_REATTACH_SOURCE_DIR;
const relocationReceipt = process.env.PAPER_REATTACH_SOURCE_RECEIPT;
if (relocationSource !== undefined || relocationReceipt !== undefined) {
  assert(
    native &&
      process.env.GITHUB_ACTIONS === 'true' &&
      process.env.RUNNER_ENVIRONMENT === 'github-hosted' &&
      process.env.PAPER_ENCRYPTED_SNAPSHOT_REHEARSAL === 'confirmed'
  );
  assert(
    relocationSource && relocationReceipt && path.isAbsolute(relocationSource) && path.isAbsolute(relocationReceipt)
  );
  assert.equal(fs.realpathSync(relocationSource), relocationSource);
  assert(!fs.existsSync(relocationReceipt));
}
let createdRelocationVolume = false;
try {
  if (relocationSource) {
    // Bind a fresh externally prepared disposable filesystem, preserving
    // the actual native source inode layout across a block reattachment.
    assert(!docker('volume', 'ls', '-q').split('\n').includes(volume));
    docker(
      'volume',
      'create',
      '--driver',
      'local',
      '--opt',
      'type=none',
      '--opt',
      'o=bind',
      '--opt',
      'device=' + relocationSource,
      volume
    );
    createdRelocationVolume = true;
    const v: { Options: Record<string, string> } = JSON.parse(docker('volume', 'inspect', volume))[0];
    assert.equal(v.Options.device, relocationSource);
    assert.equal(v.Options.o, 'bind');
    assert.equal(v.Options.type, 'none');
  } else docker('volume', 'create', volume);
  await proveMountRefusal();
  start();
  let url = await ready();
  await assert.rejects(req(url, '/$/ping', { tlsOverrides: { ca: undefined } }));
  await assert.rejects(req(url, '/$/ping', { tlsOverrides: { servername: 'wrong.railway.internal' } }));
  await assert.rejects(
    req(url, '/$/ping', { tlsOverrides: { checkServerIdentity: () => Error('Wrong certificate pin') } })
  );
  await assert.rejects(fetch(url.replace('https:', 'http:') + '/$/ping', { signal: AbortSignal.timeout(2000) }));
  // There is no additional plaintext listener, even inside the container.
  assert.throws(() => docker('exec', name, 'wget', '-q', '-T', '2', '-O', '/dev/null', 'http://127.0.0.1:3030/$/ping'));
  assert.equal(docker('exec', name, 'stat', '-c', '%a', '/dev/shm/paper-fuseki/server.p12'), '600');
  // Reuse the existing real storage transport and private resolver in the
  // actual native TLS proof. Only the outer signed config and private DNS
  // are synthetic fixture inputs; no replacement TLS or HTTP client.
  const address = docker('inspect', '-f', '{{(index .NetworkSettings.Networks "bridge").IPAddress}}', name);
  const config = {
    authorization: {
      role: 'dataset-admin',
      fuseki: 'https://' + domain + ':3443',
      fusekiTls: {
        caSha256: crypto.createHash('sha256').update(new crypto.X509Certificate(ca).raw).digest('hex'),
        certSha256: pin
      },
      ...(native
        ? {
            origins: { provider: providerOrigin },
            expiresAt: Math.floor(Date.now() / 1000) + 300,
            claimIssuerKeySha256: sha(spki),
            nativeStorage: { serviceId: service, generationId: generation, templateSha256: sha(template) }
          }
        : {})
    },
    credentials: {
      fusekiAdminUsername: 'hosted-provisioner',
      fusekiAdminPassword: admin,
      ...(native ? { claimIssuerPublicKey: issuer.publicKey } : {})
    },
    assertCurrent() {
      return true;
    }
  };
  const transport = transportLoader.loadHostedFusekiTransport(config, { PAPER_HELPER_TRANSPORT_FILE: file('ca.pem') });
  const lookup = async () => [{ address, family: 4 }];
  const storage = (makeHostedFusekiRequest as MakeHostedFusekiRequest)({ config, transport, lookup, template });
  const assertClaimCurrent = async () => true;
  assert.equal(await storage({ dataset, assertClaimCurrent }), 'not_found');
  let nativeTicket!: NativeDatasetRequest;
  if (native) {
    nativeTicket = await nativeAcceptance(url, storage, assertClaimCurrent);
    // Reuse actual transport and orchestrator with synthetic SQL seam here.
    // Separate PG18 workflow qualifies the real SQL authority.
    const ds = freshDataset(),
      w = nativeWire(ds);
    let consumed = false,
      posts = 0,
      current = true;
    const authority = {
      async consume() {
        if (consumed) return 'reconcile_required';
        consumed = true;
        return 'admitted';
      },
      async assertClaimCurrent() {
        return current && consumed;
      }
    };
    const open = () =>
      (makeHostedDatasetProvisioner as MakeHostedDatasetProvisioner)({
        config,
        authority,
        template,
        closeAuthority: async () => {
          /* the synthetic authority holds nothing to close */
        },
        request: async input => {
          if (input.assembler !== undefined) posts++;
          return storage(input);
        }
      });
    const first = open(),
      second = open();
    const results = await Promise.all([first.provision(w.ticket), second.provision(w.ticket)]);
    assert(results.every(r => r.outcome === 'reconcile_required'));
    assert.equal(posts, 1);
    assert.deepEqual(await open().provision(w.ticket), {
      outcome: 'reconcile_required',
      observation: 'present_active'
    });
    current = false;
    await assert.rejects(open().provision(w.ticket));
    assert.equal(posts, 1);
    await first.close();
    await second.close();
    console.log(
      'NATIVE_TRANSPORT_ORCHESTRATION actualJena=true signedWire=true syntheticSql=true oneDispatch=true replayReadOnly=true'
    );
  } else {
    // A legacy server may ignore unknown request headers. Require positive
    // native protocol response identity before a V5 orchestrator can POST.
    const nativeConfig = {
      ...config,
      authorization: {
        ...config.authorization,
        origins: { provider: providerOrigin },
        expiresAt: Math.floor(Date.now() / 1000) + 300,
        claimIssuerKeySha256: sha(spki),
        nativeStorage: { serviceId: service, generationId: generation, templateSha256: sha(template) }
      },
      credentials: { ...config.credentials, claimIssuerPublicKey: issuer.publicKey }
    };
    const attempted = (makeHostedFusekiRequest as MakeHostedFusekiRequest)({
      config: nativeConfig,
      transport,
      lookup,
      template
    });
    let posts = 0;
    const candidate = (makeHostedDatasetProvisioner as MakeHostedDatasetProvisioner)({
      config: nativeConfig,
      template,
      authority: {
        async consume() {
          return 'admitted';
        },
        async assertClaimCurrent() {
          return true;
        }
      },
      closeAuthority: async () => {
        /* the synthetic authority holds nothing to close */
      },
      request: async input => {
        if (input.assembler !== undefined) posts++;
        return attempted(input);
      }
    });
    await assert.rejects(candidate.provision(nativeWire(dataset).ticket));
    assert.equal(posts, 0);
    assert.equal(await storage({ dataset, assertClaimCurrent }), 'not_found');
    await candidate.close();
    assert.equal(
      await storage({ dataset, assembler: template.replaceAll('{dataset}', dataset), assertClaimCurrent }),
      'acknowledged'
    );
    assert.equal(await storage({ dataset, assertClaimCurrent }), 'present_active');
  }
  const wrong = {
    ...config,
    authorization: {
      ...config.authorization,
      fusekiTls: { ...config.authorization.fusekiTls, certSha256: '0'.repeat(64) }
    }
  };
  const wrongTransport = transportLoader.loadHostedFusekiTransport(wrong, {
    PAPER_HELPER_TRANSPORT_FILE: file('ca.pem')
  });
  await assert.rejects(
    (makeHostedFusekiRequest as MakeHostedFusekiRequest)({
      config: wrong,
      transport: wrongTransport,
      lookup,
      template
    })({
      dataset,
      assertClaimCurrent
    })
  );
  const write = await req(url, '/' + dataset + '/update', {
    credential: d,
    method: 'POST',
    type: 'application/sparql-update',
    principal: 'system',
    body: 'INSERT DATA { ' + marker + ' }'
  });
  assert([200, 204].includes(write.status));
  await verify(url);
  assert.equal((await req(url, '/$/datasets/' + dataset, { credential: a })).status, 200);
  // Secret file is on tmpfs, not a regular persistent volume file.
  assert.equal(docker('exec', name, 'readlink', '/fuseki/shiro.ini'), '/dev/shm/paper-fuseki/shiro.ini');
  assert.equal(docker('exec', name, 'stat', '-c', '%a', '/dev/shm/paper-fuseki/shiro.ini'), '600');
  remove();
  const replacement = crypto.randomBytes(32).toString('hex');
  start({ PAPER_FUSEKI_DATA_PASSWORD: replacement });
  url = await ready();
  denied(await query(url, d, 'system'));
  await verify(url, basic('admin', replacement));
  if (native) {
    const rival = name + '-rival';
    try {
      start({ PAPER_FUSEKI_DATA_PASSWORD: replacement }, image, rival);
      assert.equal(docker('wait', rival), '64', 'Concurrent native launcher must refuse mounted volume');
      await verify(url, basic('admin', replacement));
      assert.throws(() => inspectEvent(dataset, nativeTicket.ticket.claim.reservationId));
    } finally {
      try {
        docker('rm', '-f', rival);
      } catch {
        /* cleanup */
      }
    }
    const stable = nativeJournal();
    rejected(await postNative(url, nativeTicket));
    assert.deepEqual(nativeJournal(), stable);
    assert.equal((await req(url, '/$/datasets/' + dataset, { credential: a })).status, 200);
    console.log(
      'NATIVE_JENA_GATE realJena=true signedClaimRequired=true preexistingPathsDenied=true concurrentReplayDenied=true restartReplayDenied=true broadAdminDenied=true storageNativeCreationProvenance=false productionReleased=false'
    );
  }
  remove();
  if (native) await proveRestartRefusal(replacement, nativeTicket);
  for (const overrides of [
    { PAPER_FUSEKI_GENERATION_ID: crypto.randomUUID() },
    { PAPER_FUSEKI_PROVISIONER_PASSWORD: data },
    { ADMIN_PASSWORD: admin },
    { PAPER_FUSEKI_DATA_PASSWORD: 'bad, admins' },
    { PAPER_FUSEKI_TLS_PKCS12_B64: 'invalid' },
    { PAPER_FUSEKI_TLS_PASSWORD: data },
    { JVM_ARGS: '-Xmx64m' },
    { JAVA_TOOL_OPTIONS: '-Dtest=true' }
  ] as Record<string, string>[]) {
    start(overrides);
    assert.equal(docker('wait', name), '64');
    remove();
  }
  if (relocationSource) {
    const reservation = nativeTicket.ticket.claim.reservationId;
    const exact = inspectEvent(dataset, reservation);
    assert(exact.startsWith('PAPER_LOCAL_EVENT '));
    const layout = Buffer.from(
      volumeCommand('base64 < "$1" | tr -d "\\n"', '/fuseki/native-intent/layout-' + reservation),
      'base64'
    );
    const receipt = {
      dataset,
      reservation,
      layoutSha256: sha(layout),
      environment: Object.fromEntries(
        Object.entries(baseEnv).filter(([k]) => k.startsWith('PAPER_NATIVE_') || k === 'PAPER_FUSEKI_GENERATION_ID')
      )
    };
    // These are fixture public keys, template and identifiers, never TLS
    // or data/provisioning credentials. No artifacts are uploaded.
    fs.writeFileSync(relocationReceipt!, JSON.stringify(receipt) + '\n', { flag: 'wx', mode: 0o600 });
  }
  if (!native)
    console.log(
      'HOSTED_FUSEKI_ROLE_IMAGE realJena=true separateAdminData=true ordinaryAdminDenied=true persistentRestart=true credentialRotation=true generationMismatchDenied=true nativeTls=true actualHostedTransport=true hostnameAndPinDenied=true plaintextDenied=true storageNativeCreationProvenance=false productionReleased=false'
    );
} finally {
  remove();
  if (relocationSource) {
    if (createdRelocationVolume) docker('volume', 'rm', volume);
  } else
    try {
      docker('volume', 'rm', volume);
    } catch {
      /* runner cleanup */
    }
  fs.rmSync(tlsDir, { recursive: true, force: true });
}
