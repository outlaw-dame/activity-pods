'use strict';
// Synthetic keys only. Persist only public key material, canonical bytes and signatures.
// Run with --network none in the actual backend runtime.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { createRequire } = require('node:module');
const path = require('node:path');
const [mode, fixtureDir] = process.argv.slice(2);
assert.ok(['baseline', 'candidate', 'backward'].includes(mode));
assert.ok(fixtureDir);
const expected = mode === 'candidate' ? '1.4.4' : '0.10.0';
const vc = createRequire(require.resolve('vc-js/package.json'));
const signatureManifest = vc.resolve('jsonld-signatures/package.json');
const signatures = createRequire(signatureManifest);
const cryptoManifest = signatures.resolve('crypto-ld/package.json');
const crypto = createRequire(cryptoManifest);
const legacyJsonld = createRequire(vc.resolve('jsonld/package.json'));
const canonize = createRequire(legacyJsonld.resolve('rdf-canonize/package.json'));
assert.equal(signatures('./package.json').version, '5.2.0');
assert.equal(crypto('./package.json').version, '3.9.0');
assert.equal(canonize('./package.json').version, '1.2.0');
for (const req of [signatures, crypto, canonize]) {
  assert.equal(req('node-forge/package.json').version, expected);
}
const { RSAKeyPair } = signatures('crypto-ld');
const forge = crypto('node-forge');
const RsaSignature2018 = signatures('./lib/suites/RsaSignature2018');
const doc = {
  '@context': { label: 'urn:papel:label', link: { '@id': 'urn:papel:link', '@type': '@id' } },
  '@id': 'urn:papel:fixture', label: 'Synthetic credential fixture',
  link: { label: 'Blank-node canonicalization' }
};
// Persisted RDF lexical values must remain verifiable, even where the old
// RDFa serializer emitted a namespace prefix without its declaration.
const historicalXml = '<p:label id="fixture">Papel &amp; data</p:label>';
const validXml = '<p:label id="fixture" xmlns:p="urn:papel:xml">Papel &amp; data</p:label>';
const xmlType = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#XMLLiteral';
const withXml = value => ({ ...doc, label: { '@value': value, '@type': xmlType } });
const documents = [
  { document: doc, tampered: { ...doc, label: 'Modified fixture' } },
  { document: withXml(historicalXml), tampered: withXml(validXml) },
  { document: withXml(validXml), tampered: withXml(historicalXml) }
];
const proofOptions = {
  '@context': { created: 'http://purl.org/dc/terms/created' },
  created: '2026-01-01T00:00:00Z'
};
const denyNetwork = async url => { throw Error('Unexpected remote document: ' + url); };
const keyId = 'urn:papel:fixture-key';
async function verifyRecord(record, {document, tampered: changedDocument}) {
  const key = new RSAKeyPair({ id: keyId, publicKeyPem: record.publicKeyPem });
  assert.equal(key.fingerprint(), record.fingerprint);
  assert.equal(key.verifyFingerprint(record.fingerprint).valid, true);
  const suite = new RsaSignature2018({ key });
  const verifyData = await suite.createVerifyData({ document, proof: record.proof, documentLoader: denyNetwork });
  assert.equal(Buffer.from(verifyData).toString('hex'), record.verifyData);
  assert.equal(await suite.verifySignature({ verifyData, proof: record.proof, verificationMethod: key.publicNode() }), true);
  const tampered = await suite.createVerifyData({
    document: changedDocument, proof: record.proof, documentLoader: denyNetwork
  });
  assert.equal(await suite.verifySignature({ verifyData: tampered, proof: record.proof, verificationMethod: key.publicNode() }), false);
}
async function createKey() {
  const key = await RSAKeyPair.generate({ id: keyId, passphrase: 'synthetic-proof-only' });
  const exported = await key.export();
  assert.match(exported.privateKeyPem, /ENCRYPTED/);
  const decrypted = forge.pki.decryptRsaPrivateKey(exported.privateKeyPem, 'synthetic-proof-only');
  assert.ok(decrypted);
  assert.equal(decrypted.n.toString(16), forge.pki.publicKeyFromPem(key.publicKeyPem).n.toString(16));
  return key;
}
async function createRecord(key, document) {
  const suite = new RsaSignature2018({ key });
  const proof = structuredClone(proofOptions);
  const verifyData = await suite.createVerifyData({ document, proof, documentLoader: denyNetwork });
  await suite.sign({ verifyData, proof });
  return { publicKeyPem: key.publicKeyPem, fingerprint: key.fingerprint(),
    verifyData: Buffer.from(verifyData).toString('hex'), proof };
}
async function main() {
  const read = name => JSON.parse(fs.readFileSync(path.join(fixtureDir, name + '.json'), 'utf8'));
  if (mode !== 'baseline') {
    const records = read(mode === 'candidate' ? 'baseline' : 'candidate');
    assert.equal(records.length, documents.length);
    for (let i = 0; i < documents.length; i++) await verifyRecord(records[i], documents[i]);
  }
  if (mode !== 'backward') {
    const key = await createKey();
    const records = [];
    for (const fixture of documents) {
      const record = await createRecord(key, fixture.document);
      await verifyRecord(record, fixture);
      records.push(record);
    }
    // Public material only; never persist a private key or passphrase.
    fs.writeFileSync(path.join(fixtureDir, mode + '.json'), JSON.stringify(records), { mode: 0o644 });
  }
  console.log(mode + ': verified legacy RSA key generation/import, fingerprint, encrypted export, linked-data canonicalization, detached JWS, historical XML lexical values and tamper rejection');
}
const timeout = setTimeout(() => { console.error('cryptography proof deadline exceeded'); process.exit(1); }, 30000);
main().catch(e => { console.error(e); process.exitCode = 1; }).finally(() => clearTimeout(timeout));
