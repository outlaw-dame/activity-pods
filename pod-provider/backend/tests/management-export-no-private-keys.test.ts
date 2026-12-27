// management.exportAccount must never put a private key or another secret in the zip it builds and serves.
//
// The Pod and settings datasets are real Oxigraph stores standing in for the triplestore, so the export's own SPARQL
// queries run against them. They hold what a Pod holds: an RSA key (ActivityPub) and a secp256k1 key (ATProto) as
// keys.mts creates them in the `/key` container, with their public copies in `/public-key`, an Ed25519 Multikey, MLS
// KeyPackage private keys, and the account record with its password hash.
//
// management.mts loads two ES modules with import() as soon as it is loaded, which Jest cannot do without
// --experimental-vm-modules, so the real file runs in a child Node process (with only moleculer-bull, which needs
// Redis, stood in for), as in management-export-archive-error.test.ts. The child writes the zip it got; the test reads
// every entry of it.
const { spawnSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');

const BACKEND_DIR = path.resolve(__dirname, '..');

const RUNNER = String.raw`
import { register, createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import fs from 'node:fs';
import path from 'node:path';

const [backendDir, workDir, scenario] = process.argv.slice(2);
const backendRequire = createRequire(path.join(backendDir, 'package.json'));
const example = backendRequire('dotenv-flow').parse(path.join(backendDir, '.env.example'));
for (const [key, value] of Object.entries(example)) if (process.env[key] === undefined) process.env[key] = value;

const stubs = { 'moleculer-bull': 'data:text/javascript,' + encodeURIComponent('export default () => ({});') };
register(
  'data:text/javascript,' +
    encodeURIComponent(
      'const stubs = ' + JSON.stringify(stubs) + ';\n' +
      'export async function resolve(specifier, context, next) {\n' +
      '  if (Object.hasOwn(stubs, specifier)) return { url: stubs[specifier], shortCircuit: true };\n' +
      '  return next(specifier, context);\n' +
      '}'
    )
);

const oxigraph = backendRequire('oxigraph');
const dataModel = backendRequire('@rdfjs/data-model');
const factory = dataModel.default || dataModel;
const fixture = JSON.parse(fs.readFileSync(path.join(workDir, 'fixture.json'), 'utf8'));

const term = t => {
  if (t.termType === 'NamedNode') return oxigraph.namedNode(t.value);
  if (t.termType === 'BlankNode') return oxigraph.blankNode(t.value);
  if (t.termType === 'DefaultGraph') return oxigraph.defaultGraph();
  return t.language
    ? oxigraph.literal(t.value, t.language)
    : oxigraph.literal(t.value, oxigraph.namedNode(t.datatype || 'http://www.w3.org/2001/XMLSchema#string'));
};
const stores = {};
for (const [dataset, quads] of Object.entries(fixture.datasets)) {
  const store = new oxigraph.Store();
  for (const [s, p, o, g] of quads) store.add(oxigraph.quad(term(s), term(p), term(o), term(g)));
  stores[dataset] = store;
}
// Answer like triplestore.query with JSON: one object of RDF/JS terms per row, an unbound variable left out.
const rdfjs = t => {
  if (t.termType === 'NamedNode') return factory.namedNode(t.value);
  if (t.termType === 'BlankNode') return factory.blankNode(t.value);
  return factory.literal(t.value, t.language || factory.namedNode(t.datatype.value));
};
const queries = [];
const runQuery = ({ dataset, query }) => {
  queries.push(dataset);
  const store = stores[dataset];
  if (!store) throw new Error('unexpected dataset ' + dataset);
  return store.query(query).map(row => Object.fromEntries([...row.entries()].map(([k, v]) => [k, rdfjs(v)])));
};

const { ManagementService } = await import(pathToFileURL(path.join(backendDir, 'services/management.mts')).href);
// Let the module's own import() of readable-stream and @rdfjs/formats finish.
await import(pathToFileURL(backendRequire.resolve('@rdfjs/formats')).href);
await new Promise(resolve => setTimeout(resolve, 200));

const exportDir = path.join(workDir, 'exports');
const calls = [];
const svc = {
  ...ManagementService.methods,
  settings: { ...ManagementService.settings, settingsDataset: 'settings', exportDir },
  logger: { error: () => undefined, warn: () => undefined },
  broker: {
    registry: { hasService: () => true },
    call: async (action, params) => {
      calls.push(action);
      if (action === 'triplestore.query') return runQuery(params);
      if (action === 'ldp.getBasePath') return '/';
      if (action === 'api.addRoute') return undefined;
      throw new Error('unexpected broker call ' + action);
    }
  },
  createJob: () => undefined
};
const ctx = {
  params: { username: 'alice', withBackups: true, withSettings: true },
  meta: { webId: fixture.webId },
  call: async (action, params) => {
    calls.push(action);
    if (action === 'auth.account.findByUsername') return { webId: fixture.webId };
    if (action === 'solid-storage.getUrl') return fixture.webId.replace(/\/[^/]*$/, '/alice/data');
    if (action === 'backup.listBackupsForDataset') return [path.join(workDir, 'alice_2026-01-01_04-00-00.nq.gz')];
    throw new Error('unexpected call ' + action);
  }
};

if (scenario === 'restart') await ManagementService.started.call(svc);
process.chdir(workDir);
const zip = await ManagementService.actions.exportAccount.handler.call(svc, ctx);
fs.writeFileSync(path.join(workDir, 'out.zip'), zip);
process.stdout.write(JSON.stringify({ ok: true, queries, calls, exports: fs.readdirSync(exportDir) }) + '\n');
`;

/** The entries of a zip file, as { name: Buffer }, read from its central directory. */
function readZip(buf: Buffer): Record<string, Buffer> {
  let eocd = buf.length - 22;
  while (eocd >= 0 && buf.readUInt32LE(eocd) !== 0x06054b50) eocd -= 1;
  if (eocd < 0) throw new Error('not a zip file');
  const count = buf.readUInt16LE(eocd + 10);
  let offset = buf.readUInt32LE(eocd + 16);
  const entries: Record<string, Buffer> = {};
  for (let i = 0; i < count; i += 1) {
    if (buf.readUInt32LE(offset) !== 0x02014b50) throw new Error('bad central directory');
    const method = buf.readUInt16LE(offset + 10);
    const compressedSize = buf.readUInt32LE(offset + 20);
    const nameLength = buf.readUInt16LE(offset + 28);
    const extraLength = buf.readUInt16LE(offset + 30);
    const commentLength = buf.readUInt16LE(offset + 32);
    const localOffset = buf.readUInt32LE(offset + 42);
    const name = buf.subarray(offset + 46, offset + 46 + nameLength).toString('utf8');
    const dataStart = localOffset + 30 + buf.readUInt16LE(localOffset + 26) + buf.readUInt16LE(localOffset + 28);
    const data = buf.subarray(dataStart, dataStart + compressedSize);
    entries[name] = method === 8 ? zlib.inflateRawSync(data) : Buffer.from(data);
    offset += 46 + nameLength + extraLength + commentLength;
  }
  return entries;
}

/** An RDF/JS term, as the runner hands it to Oxigraph. */
interface Term {
  termType: string;
  value: string;
  datatype?: string | undefined;
}

const iri = (value: string): Term => ({ termType: 'NamedNode', value });
const lit = (value: string, datatype?: string): Term => ({ termType: 'Literal', value, datatype });
const DEFAULT: Term = { termType: 'DefaultGraph', value: '' };
const SEC = 'https://w3id.org/security#';
const MLS = 'https://purl.archive.org/socialweb/mls#';
const SEMAPPS = 'http://semapps.org/ns/core#';
const RDF_TYPE = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type';
const SEE_ALSO = 'http://www.w3.org/2000/01/rdf-schema#seeAlso';
const BASE = 'http://localhost:3000';
const WEBID = `${BASE}/alice`;

/** A line of the key's base64 body: present in the output if and only if the key is. */
// String() as includes() would: a PEM always has this line, so it never reads 'undefined'.
const pemLine = (pem: string) => String(pem.split('\n')[2]);

function makeFixture() {
  const rsa = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  const secp = crypto.generateKeyPairSync('ec', {
    namedCurve: 'secp256k1',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  const random = () => crypto.randomBytes(24).toString('hex');
  const secrets = {
    'RSA private key': pemLine(rsa.privateKey),
    'secp256k1 private key': pemLine(secp.privateKey),
    'Ed25519 secret key': `z${random()}`,
    'MLS init private key': random(),
    'MLS HPKE private key': random(),
    'MLS signature private key': random(),
    'password hash': `$2b$10$${random()}`,
    'reset password token': random()
  };
  const publics = {
    'RSA public key': pemLine(rsa.publicKey),
    'secp256k1 public key': pemLine(secp.publicKey),
    'Ed25519 public key': `z${random()}`
  };
  const rsaKey = iri(`${WEBID}/key/rsa`);
  const atKey = iri(`${WEBID}/key/atproto`);
  const atGraph = iri(`${WEBID}/key/atproto`);
  const edKey = iri(`${WEBID}/key/ed25519`);
  const mlsGraph = iri(`${WEBID}#mls-key-packages`);
  const mlsNode = iri(`${WEBID}#kp1`);
  const blankKey: Term = { termType: 'BlankNode', value: 'k' };
  const q = (s: Term, p: string, o: Term, g: Term = DEFAULT) => [s, iri(p), o, g];
  const pod = [
    // RSA key, as keys.createKeyForActor stores it, and its public copy.
    q(rsaKey, RDF_TYPE, iri('https://www.w3.org/ns/auth/rsa#RSAKey')),
    q(rsaKey, `${SEC}owner`, iri(WEBID)),
    q(rsaKey, `${SEC}publicKeyPem`, lit(rsa.publicKey)),
    q(rsaKey, `${SEC}privateKeyPem`, lit(rsa.privateKey)),
    q(rsaKey, SEE_ALSO, iri(`${WEBID}/public-key/rsa`)),
    q(iri(`${WEBID}/public-key/rsa`), `${SEC}publicKeyPem`, lit(rsa.publicKey)),
    // secp256k1 ATProto key, in a named graph.
    q(atKey, RDF_TYPE, iri('urn:secp256k1-key'), atGraph),
    q(atKey, `${SEC}publicKeyPem`, lit(secp.publicKey), atGraph),
    q(atKey, `${SEC}privateKeyPem`, lit(secp.privateKey), atGraph),
    // Ed25519 Multikey.
    q(edKey, RDF_TYPE, iri(`${SEC}Multikey`)),
    q(edKey, `${SEC}publicKeyMultibase`, lit(publics['Ed25519 public key'], `${SEC}multibase`)),
    q(edKey, `${SEC}secretKeyMultibase`, lit(secrets['Ed25519 secret key'], `${SEC}multibase`)),
    // MLS KeyPackage private keys, as mls.keys stores them.
    q(mlsNode, RDF_TYPE, iri(`${MLS}KeyPackage`), mlsGraph),
    q(mlsNode, `${MLS}initPrivateKey`, lit(secrets['MLS init private key']), mlsGraph),
    q(mlsNode, `${MLS}hpkePrivateKey`, lit(secrets['MLS HPKE private key']), mlsGraph),
    q(mlsNode, `${MLS}signaturePrivateKey`, lit(secrets['MLS signature private key']), mlsGraph),
    // A blank-node key under another vocabulary, and a PEM private key inside a JSON literal of another predicate.
    q(blankKey, 'http://example.org/ns#privateKey', lit(rsa.privateKey)),
    q(
      iri(`${WEBID}/data/misc/1`),
      'http://example.org/ns#dump',
      lit(JSON.stringify({ k: secp.privateKey }), 'http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON')
    ),
    // Ordinary data, which the export keeps.
    q(
      iri(`${WEBID}/data/as/note/1`),
      'https://www.w3.org/ns/activitystreams#content',
      lit('Hello from the export test')
    )
  ];
  const account = iri('urn:AuthAccount:alice');
  const settings = [
    q(account, RDF_TYPE, iri(`${SEMAPPS}AuthAccount`)),
    q(account, `${SEMAPPS}webId`, lit(WEBID)),
    q(account, `${SEMAPPS}username`, lit('alice')),
    q(account, `${SEMAPPS}hashedPassword`, lit(secrets['password hash'])),
    q(account, `${SEMAPPS}resetPasswordToken`, lit(secrets['reset password token']))
  ];
  return { webId: WEBID, datasets: { alice: pod, settings }, secrets, publics, rsaPrivatePem: rsa.privateKey };
}

describe('management.exportAccount: no private keys or secrets', () => {
  let workDir: string;
  let fixture: ReturnType<typeof makeFixture>;
  beforeEach(() => {
    workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'management-export-keys-test-'));
    fs.mkdirSync(path.join(workDir, 'exports'));
    fs.mkdirSync(path.join(workDir, 'uploads/alice/data/files'), { recursive: true });
    fs.writeFileSync(path.join(workDir, 'uploads/alice/data/files/photo.txt'), 'an uploaded file');
    fixture = makeFixture();
    fs.writeFileSync(path.join(workDir, 'fixture.json'), JSON.stringify(fixture));
    // A store backup is a raw copy of the dataset, private keys included.
    fs.writeFileSync(path.join(workDir, 'alice_2026-01-01_04-00-00.nq.gz'), zlib.gzipSync(fixture.rsaPrivatePem));
  });
  afterEach(() => fs.rmSync(workDir, { recursive: true, force: true }));

  function exportZip(scenario: string) {
    const runnerPath = path.join(workDir, 'runner.mjs');
    fs.writeFileSync(runnerPath, RUNNER);
    const child = spawnSync(process.execPath, [runnerPath, BACKEND_DIR, workDir, scenario], {
      cwd: BACKEND_DIR,
      encoding: 'utf8',
      timeout: 60_000,
      env: { ...process.env, NODE_ENV: 'test' }
    });
    const line = child.stdout.trim().split('\n').pop();
    let report = null;
    try {
      report = JSON.parse(line);
    } catch {
      // no report: the child failed
    }
    if (!report) throw new Error(`export runner failed: ${child.stderr.split('\n').slice(0, 15).join('\n')}`);
    return { report, entries: readZip(fs.readFileSync(path.join(workDir, 'out.zip'))) };
  }

  /** Names (never values) of the secrets found in any entry of the zip. */
  function leaks(entries: Record<string, Buffer>) {
    const found: string[] = [];
    for (const [name, data] of Object.entries(entries)) {
      const text = data.toString('utf8');
      for (const [label, value] of Object.entries(fixture.secrets))
        if (text.includes(value)) found.push(`${label} in ${name}`);
      if (text.includes('PRIVATE KEY')) found.push(`a PEM private key header in ${name}`);
    }
    return found;
  }

  test('the zip holds the public keys and ordinary data, and no private key or secret in any entry', () => {
    const { report, entries } = exportZip('export');
    expect(leaks(entries)).toEqual([]);
    expect(Object.keys(entries).sort()).toEqual([
      `non-rdf/${encodeURIComponent('http://localhost:3000/alice/data/files/photo.txt')}`,
      'rdf.nq'
    ]);
    const nq = entries['rdf.nq']!.toString('utf8');
    for (const [label, value] of Object.entries(fixture.publics))
      expect([label, nq.includes(value)]).toEqual([label, true]);
    expect(nq).toContain('Hello from the export test');
    expect(nq).toContain(`<${WEBID}/key/rsa> <${SEC}owner> <${WEBID}>`);
    expect(nq).toContain(`<${MLS}KeyPackage> <${WEBID}#mls-key-packages>`);
    expect(nq).toContain(`<${SEMAPPS}username> "alice" <http://semapps.org/ns/core#settings>`);
    expect(report.queries).toEqual(['alice', 'settings']);
    expect(report.calls).not.toContain('backup.listBackupsForDataset');
  }, 90_000);

  test('an export cached before a restart is not served after it', () => {
    const stale = `alice_${new Date(Date.now() - 1000).toISOString().replace(/:/g, '-')}.zip`;
    fs.writeFileSync(path.join(workDir, 'exports', stale), fixture.rsaPrivatePem);
    const { report, entries } = exportZip('restart');
    expect(report.exports).not.toContain(stale);
    expect(Object.keys(entries)).toContain('rdf.nq');
    expect(leaks(entries)).toEqual([]);
  }, 90_000);
});
