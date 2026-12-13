// RsaSignature2017 for activities published through relays: signs what Mastodon verifies, refuses private or
// non-relayable activities, and never loads a context from wherever an activity points.
const crypto = require('crypto');
const {
  createContextLoader,
  ldSignableRefusalReason,
  signRsaSignature2017,
  verifyRsaSignature2017,
  isLdSigningEnabled
} = require('../lib/ld-signature.mts');

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });

const ALICE = 'https://pod.example/alice';
const KEY_ID = `${ALICE}#main-key`;
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';

function createNote(overrides = {}) {
  return {
    '@context': ['https://www.w3.org/ns/activitystreams', 'https://w3id.org/security/v1'],
    id: `${ALICE}/activities/1`,
    type: 'Create',
    actor: ALICE,
    to: [PUBLIC],
    cc: [`${ALICE}/followers`],
    object: {
      id: `${ALICE}/notes/1`,
      type: 'Note',
      attributedTo: ALICE,
      content: '<p>Hello relays</p>',
      to: [PUBLIC],
      cc: [`${ALICE}/followers`],
      published: '2026-12-13T00:00:00Z'
    },
    ...overrides
  };
}

describe('RsaSignature2017', () => {
  const loader = createContextLoader();

  test('signs a public Create so that the signature verifies with the actor key', async () => {
    const signed = await signRsaSignature2017(createNote(), {
      keyId: KEY_ID,
      privateKeyPem,
      documentLoader: loader,
      now: new Date('2026-12-13T00:00:00.123Z')
    });
    expect(signed.signature).toMatchObject({
      type: 'RsaSignature2017',
      creator: KEY_ID,
      created: '2026-12-13T00:00:00Z'
    });
    expect(typeof signed.signature.signatureValue).toBe('string');
    await expect(verifyRsaSignature2017(signed, publicKeyPem, loader)).resolves.toBe(true);
  });

  test('a changed post no longer verifies', async () => {
    const signed = await signRsaSignature2017(createNote(), { keyId: KEY_ID, privateKeyPem, documentLoader: loader });
    const tampered = { ...signed, object: { ...signed.object, content: '<p>Something else</p>' } };
    await expect(verifyRsaSignature2017(tampered, publicKeyPem, loader)).resolves.toBe(false);
  });

  test('another key does not verify it', async () => {
    const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({
      type: 'spki',
      format: 'pem'
    });
    const signed = await signRsaSignature2017(createNote(), { keyId: KEY_ID, privateKeyPem, documentLoader: loader });
    await expect(verifyRsaSignature2017(signed, other, loader)).resolves.toBe(false);
  });

  test('a context the signer may not load is refused, not fetched', async () => {
    const fallback = jest.fn();
    const strict = createContextLoader({ allowed: ['https://pod.example/.well-known/context.jsonld'], fallback });
    const note = createNote({ '@context': ['https://www.w3.org/ns/activitystreams', 'http://169.254.169.254/ctx'] });
    await expect(
      signRsaSignature2017(note, { keyId: KEY_ID, privateKeyPem, documentLoader: strict })
    ).rejects.toMatchObject({ code: 'UNSUPPORTED_CONTEXT' });
    expect(fallback).not.toHaveBeenCalled();
  });

  test("the provider's own context is loaded through the fallback", async () => {
    const own = 'https://pod.example/.well-known/context.jsonld';
    const fallback = jest.fn(async () => ({ '@context': { apods: 'http://activitypods.org/ns/core#' } }));
    const withOwn = createContextLoader({ allowed: [own], fallback });
    const note = createNote({ '@context': ['https://www.w3.org/ns/activitystreams', own] });
    const signed = await signRsaSignature2017(note, { keyId: KEY_ID, privateKeyPem, documentLoader: withOwn });
    expect(fallback).toHaveBeenCalledWith(own);
    await expect(verifyRsaSignature2017(signed, publicKeyPem, withOwn)).resolves.toBe(true);
  });

  test('an oversized activity is not signed', async () => {
    const note = createNote();
    note.object.content = 'x'.repeat(300 * 1024);
    await expect(
      signRsaSignature2017(note, { keyId: KEY_ID, privateKeyPem, documentLoader: loader })
    ).rejects.toMatchObject({ code: 'TOO_LARGE' });
  });
});

describe('ldSignableRefusalReason', () => {
  test('allows public Create, Update, Delete and Announce', () => {
    for (const type of ['Create', 'Update', 'Delete', 'Announce']) {
      expect(ldSignableRefusalReason(createNote({ type }))).toBeNull();
    }
  });

  test('refuses followers-only and direct activities', () => {
    expect(ldSignableRefusalReason(createNote({ to: [`${ALICE}/followers`], cc: [] }))).toMatch(/public/);
    expect(ldSignableRefusalReason(createNote({ to: ['https://remote.example/users/bob'], cc: [] }))).toMatch(
      /public/
    );
  });

  test('refuses other activity types and already signed activities', () => {
    expect(ldSignableRefusalReason(createNote({ type: 'Follow' }))).toMatch(/only Create/);
    expect(ldSignableRefusalReason(createNote({ signature: { type: 'RsaSignature2017' } }))).toMatch(/already/);
  });

  test('is on unless switched off', () => {
    expect(isLdSigningEnabled({})).toBe(true);
    expect(isLdSigningEnabled({ APDM_RELAY_LD_SIGNATURES: 'false' })).toBe(false);
  });
});
