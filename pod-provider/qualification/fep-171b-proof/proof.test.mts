/* The isolated package is installed by its own locked fixture workflow;
 * the repository-wide lint job does not populate this package's node_modules. */
/* eslint import-x/no-unresolved: ["error", {"commonjs":true,"amd":true,"ignore":["^@digitalbazaar/(data-integrity|ed25519-multikey|eddsa-jcs-2022-cryptosuite)$","^@fedify/(fedify/sig|vocab|vocab-runtime)$","^jsonld-signatures$","^base58-universal$"]}] */
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { test } from 'node:test';
import * as base58 from 'base58-universal';
import * as Multi from '@digitalbazaar/ed25519-multikey';
import { DataIntegrityProof } from '@digitalbazaar/data-integrity';
import { createSignCryptosuite, createVerifyCryptosuite } from '@digitalbazaar/eddsa-jcs-2022-cryptosuite';
import jsigs from 'jsonld-signatures';
import { verifyObject } from '@fedify/fedify/sig';
import { Add, Create } from '@fedify/vocab';
import { getDocumentLoader } from '@fedify/vocab-runtime';

const AS = 'https://www.w3.org/ns/activitystreams';
const DI = 'https://w3id.org/security/data-integrity/v2';
const DID = 'https://www.w3.org/ns/did/v1';
const MK = 'https://w3id.org/security/multikey/v1';
const PUBLIC = AS + '#Public';
const OWNER = 'https://owner.example/alice';
const AUTHOR = 'https://author.example/bob';
const ROOT = OWNER + '/posts/root';
const HISTORY = ROOT + '/context/history';
const CREATE_ID = AUTHOR + '/activities/create';
const POST = AUTHOR + '/posts/reply';
const ADD_ID = OWNER + '/activities/add';
const permittedContexts = new Set([AS, DI, DID, MK, 'https://w3id.org/security/v1', 'https://w3id.org/security/v2']);
const base = getDocumentLoader({ allowPrivateAddress: false });
// Fedify 2.4.7 preloads these standard contexts. Unknown URLs are refused, never fetched.
const contextLoader = async (url) => {
  if (!permittedContexts.has(url)) throw new Error('unexpected fixture context');
  return base(url);
};

// The pinned multikey implementation imports mismatched pairs and slices
// multicodec headers without checking them. This fixture is a staged guard,
// not a production signer. It uses only ephemeral synthetic key material.
function strictMultibase(value, header, lengths) {
  if (typeof value !== 'string' || value.length > 128 || value[0] !== 'z') {
    throw new Error('invalid multibase');
  }
  let bytes;
  try {
    bytes = base58.decode(value.slice(1));
    if (base58.encode(bytes) !== value.slice(1)) throw new Error('noncanonical');
  } catch {
    // Never include a key value or lower-level key parser error in diagnostics.
    throw new Error('invalid multibase');
  }
  if (bytes[0] !== header[0] || bytes[1] !== header[1]) throw new Error('wrong multicodec');
  if (!lengths.includes(bytes.length - 2)) throw new Error('wrong key length');
  return bytes.subarray(2);
}

async function proveStrictFixturePair(publicKeyMultibase, secretKeyMultibase) {
  const publicBytes = strictMultibase(publicKeyMultibase, [0xed, 0x01], [32]);
  const secretBytes = strictMultibase(secretKeyMultibase, [0x80, 0x26], [32, 64]);
  if (secretBytes.length === 64 && !Buffer.from(secretBytes.subarray(32)).equals(Buffer.from(publicBytes))) {
    throw new Error('legacy public half mismatch');
  }
  const id = `${AUTHOR}/public-key/strict-fixture`;
  const published = { '@context': MK, type: 'Multikey', controller: AUTHOR, id, publicKeyMultibase };
  const data = new globalThis.TextEncoder().encode('disposable independent key-pair verification');
  let verified;
  try {
    const signer = await Multi.from({ ...published, secretKeyMultibase });
    const verifier = await Multi.from(published);
    const signature = await signer.signer().sign({ data });
    verified = await verifier.verifier().verify({ data, signature });
  } catch {
    throw new Error('key pair verification failed');
  }
  if (!verified) throw new Error('key pair verification failed');
  return true;
}

const encoded = bytes => `z${base58.encode(bytes)}`;

async function setup() {
  const documents = new Map();
  const actorKey = async (actor) => {
    // Use the exact crypto package pinned by SemApps 1.3.6; imitate only the
    // published key record shape. This is NOT a Pod/KeysService integration proof.
    const keyId = actor + '/public-key/ed25519';
    const generated = await Multi.generate();
    const storage = { ...(await generated.export({ publicKey: true, secretKey: true })),
      owner: actor, controller: actor, 'rdfs:seeAlso': keyId };
    await proveStrictFixturePair(storage.publicKeyMultibase, storage.secretKeyMultibase);
    const key = await Multi.from({ '@context': MK, type: 'Multikey',
      id: storage['rdfs:seeAlso'], controller: storage.controller,
      publicKeyMultibase: storage.publicKeyMultibase, secretKeyMultibase: storage.secretKeyMultibase });
    const publicKey = await key.export({ publicKey: true, includeContext: true });
    assert.equal(publicKey.id, keyId);
    assert.equal(publicKey.controller, actor);
    assert.equal('secretKeyMultibase' in publicKey, false);
    documents.set(keyId, publicKey);
    documents.set(actor, { '@context': [AS, DID, MK], type: 'Person', id: actor,
      inbox: actor + '/inbox', outbox: actor + '/outbox', assertionMethod: [publicKey] });
    return key;
  };
  const ownerKey = await actorKey(OWNER);
  const authorKey = await actorKey(AUTHOR);
  const loader = async (url) => {
    const doc = documents.get(url);
    return doc ? { documentUrl: url, contextUrl: null, document: globalThis.structuredClone(doc) } : contextLoader(url);
  };
  const sign = (value, key) =>
    jsigs.sign(globalThis.structuredClone(value), { suite: new DataIntegrityProof({ signer: key.signer(), cryptosuite: createSignCryptosuite() }),
      purpose: new jsigs.purposes.AssertionProofPurpose(), documentLoader: loader });
  const dbVerify = (value) =>
    jsigs.verify(value, { suite: new DataIntegrityProof({ cryptosuite: createVerifyCryptosuite() }),
      purpose: new jsigs.purposes.AssertionProofPurpose(), documentLoader: loader });
  const options = { documentLoader: loader, contextLoader };
  const inner = { '@context': [AS, DI], id: CREATE_ID, type: 'Create', actor: AUTHOR,
    context: HISTORY, to: [PUBLIC], object: { id: POST, type: 'Note', attributedTo: AUTHOR,
      inReplyTo: ROOT, content: 'Disposable public reply.', to: [PUBLIC] } };
  const wrap = (signed, target = HISTORY) => ({
    '@context': [AS, DI], id: ADD_ID, type: 'Add', actor: OWNER, to: [PUBLIC],
    target: { id: target, type: 'OrderedCollection', attributedTo: OWNER }, object: signed
  });
  return { documents, ownerKey, authorKey, sign, dbVerify, options, inner, wrap };
}

// A proof authenticates bytes, not the application's expected membership.
// This fixture checks an explicit expected canonical identity and scope; a real
// production binding must derive these from the Pod/recipient and root ACL.
function assertExpectedPlacement(wrapper) {
  assert.equal(wrapper.id, ADD_ID);
  assert.equal(wrapper.actor, OWNER);
  assert.equal(wrapper.type, 'Add');
  assert.deepEqual(wrapper.target, { id: HISTORY, type: 'OrderedCollection', attributedTo: OWNER });
  assert.deepEqual(wrapper.to, [PUBLIC]);
  assert.ok(wrapper.object && typeof wrapper.object === 'object');
  const inner = wrapper.object;
  assert.equal(inner.id, CREATE_ID);
  assert.equal(inner.actor, AUTHOR);
  assert.equal(inner.type, 'Create');
  assert.equal(inner.context, HISTORY);
  assert.deepEqual(inner.to, [PUBLIC]);
  assert.ok(inner.object && typeof inner.object === 'object');
  const post = inner.object;
  assert.equal(post.id, POST);
  assert.equal(post.attributedTo, AUTHOR);
  assert.equal(post.inReplyTo, ROOT);
  assert.deepEqual(post.to, [PUBLIC]);
}

test('canonical Create and owner Add independently verify across Digital Bazaar and pinned Fedify', async () => {
  const f = await setup();
  const signedInner = await f.sign(f.inner, f.authorKey);
  const signedOuter = await f.sign(f.wrap(signedInner), f.ownerKey);
  assert.deepEqual(signedOuter.object, signedInner);
  assert.equal(signedInner.proof.cryptosuite, 'eddsa-jcs-2022');
  assert.equal(signedOuter.proof.cryptosuite, 'eddsa-jcs-2022');
  assert.equal((await f.dbVerify(signedInner)).verified, true);
  assert.equal((await f.dbVerify(signedOuter)).verified, true);
  assert.equal((await verifyObject(Create, signedInner, f.options))?.id?.href, CREATE_ID);
  assert.equal((await verifyObject(Add, signedOuter, f.options))?.id?.href, ADD_ID);
  assertExpectedPlacement(signedOuter);
  assert.equal(JSON.stringify(signedOuter).includes('secretKeyMultibase'), false);
});

test('tampered inner fails even when the conversation owner signs a valid outer Add', async () => {
  const f = await setup();
  const signed = await f.sign(f.inner, f.authorKey);
  const tampered = globalThis.structuredClone(signed);
  tampered.object.content = 'Changed by the owner.';
  assert.equal((await f.dbVerify(tampered)).verified, false);
  assert.equal(await verifyObject(Create, tampered, f.options), null);
  const malicious = await f.sign(f.wrap(tampered), f.ownerKey);
  assert.equal((await f.dbVerify(malicious)).verified, true);
  assert.equal((await verifyObject(Add, malicious, f.options))?.id?.href, ADD_ID);
  // This is why the inner proof must be verified separately using the original map.
  assert.equal(await verifyObject(Create, malicious.object, f.options), null);
});

test('wrong key controller cannot speak as the author; removed assertion method fails', async () => {
  const f = await setup();
  const forged = await f.sign(f.inner, f.ownerKey);
  assert.equal((await f.dbVerify(forged)).verified, true);
  assert.equal(await verifyObject(Create, forged, f.options), null);
  const valid = await f.sign(f.inner, f.authorKey);
  const actor = f.documents.get(AUTHOR);
  assert.ok(actor);
  f.documents.set(AUTHOR, { ...actor, assertionMethod: [] });
  // The receiving Fedify verifier checks the current actor's published attachment.
  // Digital Bazaar's generic assertion verifier alone is not a live
  // ActivityPub authorization decision (it accepted this revoked fixture).
  assert.deepEqual(f.documents.get(AUTHOR)?.assertionMethod, []);
  assert.equal(await verifyObject(Create, valid, f.options), null);
});

test('valid signatures never substitute for exact target, root or canonical inner identity', async () => {
  const f = await setup();
  const signed = await f.sign(f.inner, f.authorKey);
  const wrongTarget = await f.sign(f.wrap(signed, OWNER + '/posts/another/context/history'), f.ownerKey);
  assert.equal((await verifyObject(Add, wrongTarget, f.options))?.id?.href, ADD_ID);
  assert.throws(() => assertExpectedPlacement(wrongTarget));
  const differentActivity = await f.sign({ ...f.inner, id: AUTHOR + '/activities/another' }, f.authorKey);
  assert.equal((await verifyObject(Create, differentActivity, f.options))?.id?.href, AUTHOR + '/activities/another');
  const wrongId = await f.sign(f.wrap(differentActivity), f.ownerKey);
  assert.throws(() => assertExpectedPlacement(wrongId));
  const differentRoot = await f.sign({ ...f.inner, object: { ...f.inner.object, inReplyTo: OWNER + '/posts/another' } }, f.authorKey);
  assert.equal((await verifyObject(Create, differentRoot, f.options))?.id?.href, CREATE_ID);
  const wrongRoot = await f.sign(f.wrap(differentRoot), f.ownerKey);
  assert.throws(() => assertExpectedPlacement(wrongRoot));
});

// W3C Data Integrity EdDSA Cryptosuites v1.0, Appendix B.3 examples 30-38.
// https://www.w3.org/TR/vc-di-eddsa/#representation-eddsa-jcs-2022
// Public conformance vector only: no private key or generated account data.
test('matches the W3C Appendix B.3 JCS hash and verifies its published Ed25519 signature', async () => {
  const publicKeyMultibase = 'z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2';
  const document = {
    '@context': ['https://www.w3.org/ns/credentials/v2', 'https://www.w3.org/ns/credentials/examples/v2'],
    id: 'urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33',
    type: ['VerifiableCredential', 'AlumniCredential'],
    name: 'Alumni Credential',
    description: 'A minimum viable example of an Alumni Credential.',
    issuer: 'https://vc.example/issuers/5678',
    validFrom: '2023-01-01T00:00:00Z',
    credentialSubject: { id: 'did:example:abcdefgh', alumniOf: 'The School of Examples' }
  };
  const controller = `did:key:${publicKeyMultibase}`;
  const id = `${controller}#${publicKeyMultibase}`;
  const proof = { type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022',
    created: '2023-02-24T23:36:38Z', verificationMethod: id, proofPurpose: 'assertionMethod',
    '@context': document['@context'] };
  const expected = '66ab154f5c2890a140cb8388a22a160454f80575f6eae09e5a097cabe539a1db59b7cb6251b8991add1ce0bc83107e3db9dbbab5bd2c28f687db1a03abc92f19';
  const signature = Buffer.from('407cd12654b33d718ecbb99179a1506daaa849450bf3fc523cce3e1c96f8b80351da3f253d725c6f00b07c9e5448d50b3ef78012b9ab54255116d069c6dd2808', 'hex');
  const key = await Multi.from({ '@context': MK, type: 'Multikey', controller, id, publicKeyMultibase });
  for (const suite of [createSignCryptosuite(), createVerifyCryptosuite()]) {
    const data = await suite.createVerifyData({ cryptosuite: suite, document: globalThis.structuredClone(document),
      proof: globalThis.structuredClone(proof) });
    assert.equal(Buffer.from(data).toString('hex'), expected);
    assert.equal(await key.verifier().verify({ data, signature }), true);
    const changed = await suite.createVerifyData({ cryptosuite: suite,
      document: { ...globalThis.structuredClone(document), name: 'Changed fixture' },
      proof: globalThis.structuredClone(proof) });
    assert.equal(await key.verifier().verify({ data: changed, signature }), false);
  }
});

test('strict Ed25519 guard accepts the actual SemApps legacy 64-byte secret and canonical 32-byte seed', async () => {
  const key = await Multi.generate();
  const legacy = await key.export({ publicKey: true, secretKey: true });
  const canonical = await key.export({ publicKey: true, secretKey: true, canonicalize: true });
  assert.equal(strictMultibase(legacy.publicKeyMultibase, [0xed, 0x01], [32]).length, 32);
  assert.equal(strictMultibase(legacy.secretKeyMultibase, [0x80, 0x26], [32, 64]).length, 64);
  assert.equal(strictMultibase(canonical.secretKeyMultibase, [0x80, 0x26], [32, 64]).length, 32);
  assert.equal(await proveStrictFixturePair(legacy.publicKeyMultibase, legacy.secretKeyMultibase), true);
  assert.equal(await proveStrictFixturePair(canonical.publicKeyMultibase, canonical.secretKeyMultibase), true);
});

test('strict Ed25519 guard rejects alternate codecs, wrong lengths and noncanonical encodings', async () => {
  const key = await Multi.generate();
  const material = await key.export({ publicKey: true, secretKey: true, canonicalize: true });
  const pub = base58.decode(material.publicKeyMultibase.slice(1));
  const priv = base58.decode(material.secretKeyMultibase.slice(1));
  const otherPublicCodec = pub.slice(); otherPublicCodec[0] = 0xec; // X25519, not Ed25519
  const otherPrivateCodec = priv.slice(); otherPrivateCodec[0] = 0x81;
  await assert.rejects(proveStrictFixturePair(encoded(otherPublicCodec), material.secretKeyMultibase), /wrong multicodec/);
  await assert.rejects(proveStrictFixturePair(material.publicKeyMultibase, encoded(otherPrivateCodec)), /wrong multicodec/);
  await assert.rejects(proveStrictFixturePair(encoded(pub.subarray(0, -1)), material.secretKeyMultibase), /wrong key length/);
  await assert.rejects(proveStrictFixturePair(material.publicKeyMultibase, encoded(priv.subarray(0, -1))), /wrong key length/);
  // Same numerical multicodec encoded using an overlong varint, instead of its canonical header.
  const overlong = Uint8Array.from([0xed, 0x81, 0x00, ...pub.subarray(2)]);
  await assert.rejects(proveStrictFixturePair(encoded(overlong), material.secretKeyMultibase), /wrong multicodec/);
  await assert.rejects(proveStrictFixturePair(`${material.publicKeyMultibase} `, material.secretKeyMultibase), /invalid multibase/);
});

test('strict Ed25519 guard independently rejects mismatched seeds and legacy trailing public halves', async () => {
  const a = await Multi.generate();
  const b = await Multi.generate();
  const legacyA = await a.export({ publicKey: true, secretKey: true });
  const canonicalB = await b.export({ publicKey: true, secretKey: true, canonicalize: true });
  await assert.rejects(proveStrictFixturePair(legacyA.publicKeyMultibase, canonicalB.secretKeyMultibase),
    /key pair verification failed/);
  const corruptSuffix = base58.decode(legacyA.secretKeyMultibase.slice(1));
  corruptSuffix[corruptSuffix.length - 1] = (corruptSuffix[corruptSuffix.length - 1] + 1) % 256;
  await assert.rejects(proveStrictFixturePair(legacyA.publicKeyMultibase, encoded(corruptSuffix)),
    /legacy public half mismatch/);
  // Suffix matches A, but the seed is B. Format checks alone cannot catch this.
  const legacyMixed = base58.decode(legacyA.secretKeyMultibase.slice(1));
  const seedB = base58.decode(canonicalB.secretKeyMultibase.slice(1));
  legacyMixed.set(seedB.subarray(2), 2);
  await assert.rejects(proveStrictFixturePair(legacyA.publicKeyMultibase, encoded(legacyMixed)),
    /key pair verification failed/);
});
