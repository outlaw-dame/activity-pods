'use strict';

const { generateKeyPairSync, createHash, sign: cryptoSign, constants } = require('crypto');
const patch = require('../scripts/patch-semapps-rfc9421-signatures');
const remoteFederation = require('../scripts/patch-semapps-activitypub-remote-federation');
const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch');
const { pristine, patchedChain, loadPatchedModule } = require('./support/apdm-semapps-1.3.6');

const rsa = () =>
  generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });

describe('RFC 9421 signature patch', () => {
  test('applies after remote federation, once, as a valid module, and refuses a file it does not know', () => {
    const before = patchedChain({ until: 'remoteFederation:httpSignatures' }).httpSignatures;
    const result = patch.patchSignature(before);
    expect(result.changed).toBe(true);
    expect(() => assertModuleSyntax(result.source)).not.toThrow();
    expect(patch.patchSignature(result.source)).toEqual({ source: result.source, changed: false });
    // It hooks in only at lines SemApps itself wrote, so remote federation still finds its own patch whole.
    expect(remoteFederation.patchSignature(result.source)).toEqual({ source: result.source, changed: false });
    const unknown = pristine('httpSignatures').replace('const { parseRequest, verifySignature } = httpSignature;', '');
    expect(() => patch.patchSignature(unknown)).toThrow(/refusing to patch/u);
    expect(() => patch.patchSignature(result.source.replace(patch.REPLACEMENTS[2][1], ''))).toThrow(/drifted/u);
    expect(remoteFederation.MARKER).not.toBe(patch.MARKER);
  });
});

describe('patched SemApps verification of RFC 9421 signatures', () => {
  const signer = rsa();
  const stranger = rsa();
  const MASTODON = 'https://mastodon.example/users/carol';
  const KEY_ID = `${MASTODON}#main-key`;
  const INBOX = 'https://pods.example/alice/inbox';
  const BODY = '{"type":"Create","actor":"https://mastodon.example/users/carol"}';
  const keys = [{ id: KEY_ID, owner: MASTODON, publicKeyPem: signer.publicKey }];
  let service;

  beforeAll(() => {
    service = loadPatchedModule('httpSignatures', patchedChain().httpSignatures);
  });
  afterEach(() => {
    delete process.env[patch.ENV];
  });

  const digestOf = (body, hash = 'sha256', label = 'sha-256') =>
    `${label}=:${createHash(hash).update(body).digest('base64')}:`;

  // Signs the way Mastodon 4.7 does by default, unless told otherwise.
  function signed({
    method = 'POST',
    target = INBOX,
    components = ['@method', '@target-uri', 'content-digest'],
    extraHeaders = {},
    created = Math.floor(Date.now() / 1000),
    params,
    alg = 'rsa-v1_5-sha256',
    privateKey = signer.privateKey,
    label = 'sig1',
    body = BODY,
    tamper = base => base
  } = {}) {
    const url = new URL(target);
    const headers = { host: url.host, ...extraHeaders };
    if (method === 'POST') headers['content-digest'] = digestOf(body);
    const value = name => {
      if (name === '@method') return method;
      if (name === '@target-uri') return url.href;
      if (name === '@authority') return url.host;
      if (name === '@path') return url.pathname;
      return headers[name];
    };
    const paramText =
      params ?? `;created=${created};keyid="${KEY_ID}"${alg ? `;alg="${alg}"` : ''}`;
    const signatureParams = `(${components.map(name => `"${name}"`).join(' ')})${paramText}`;
    const base = tamper(
      [...components.map(name => `"${name}": ${value(name)}`), `"@signature-params": ${signatureParams}`].join('\n')
    );
    const signature =
      alg === 'rsa-pss-sha512'
        ? cryptoSign('sha512', Buffer.from(base), { key: privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 64 })
        : cryptoSign('sha256', Buffer.from(base), { key: privateKey, padding: constants.RSA_PKCS1_PADDING });
    return {
      ...headers,
      'signature-input': `${label}=${signatureParams}`,
      signature: `${label}=:${signature.toString('base64')}:`
    };
  }

  function verify(headers, { url = INBOX, path, method = 'POST', publicKeys = keys } = {}) {
    return service.actions.verifyHttpSignature.handler.call(service, {
      params: { url, path, method, headers },
      call: async action => {
        if (action === 'keys.getRemotePublicKeys') return publicKeys;
        if (action === 'auth.account.findByUsername') return null;
        throw new Error(`unexpected ${action}`);
      }
    });
  }

  const digestOk = (headers, body = BODY) =>
    service.actions.verifyDigest.handler.call(
      { buildDigest: service.methods.buildDigest },
      { params: { body, headers } }
    );

  test('accepts a delivery signed the way Mastodon 4.7 signs, and names the key controller', async () => {
    expect(await verify(signed())).toMatchObject({ isValid: true, actorUri: MASTODON });
    expect(await digestOk(signed())).toBe(true);
  });

  test('accepts no alg (rsa-v1_5-sha256 assumed), rsa-pss-sha512, and the components Fedify signs', async () => {
    expect((await verify(signed({ alg: null }))).isValid).toBe(true);
    expect((await verify(signed({ alg: 'rsa-pss-sha512' }))).isValid).toBe(true);
    const date = new Date().toUTCString();
    const fedify = signed({
      components: ['@method', '@target-uri', '@authority', 'host', 'date', 'content-digest'],
      extraHeaders: { date }
    });
    expect((await verify(fedify)).isValid).toBe(true);
  });

  test('accepts a signed GET for a Pod document with no body or digest, building the URI from the host', async () => {
    const headers = signed({ method: 'GET', target: 'https://pods.example/alice', components: ['@method', '@target-uri'] });
    expect(await verify(headers, { url: undefined, path: '/alice', method: 'GET' })).toMatchObject({
      isValid: true,
      actorUri: MASTODON
    });
  });

  test('refuses another key, another address, another method or a changed signed header', async () => {
    expect((await verify(signed({ privateKey: stranger.privateKey }))).isValid).toBe(false);
    expect((await verify(signed(), { url: 'https://pods.example/bob/inbox' })).isValid).toBe(false);
    expect((await verify(signed(), { method: 'PUT' })).isValid).toBe(false);
    const changed = signed();
    changed['content-digest'] = digestOf('{"type":"Delete"}');
    expect((await verify(changed)).isValid).toBe(false);
    expect((await verify(signed({ tamper: base => `${base} ` }))).isValid).toBe(false);
  });

  test('refuses a signature that leaves out @method, @target-uri, or content-digest on a body', async () => {
    for (const components of [
      ['@target-uri', 'content-digest'],
      ['@method', 'content-digest'],
      ['@method', '@target-uri'],
      ['@method', '@authority', '@path', 'content-digest']
    ]) {
      expect((await verify(signed({ components }))).isValid).toBe(false);
    }
  });

  test('refuses a missing, stale or future created time, and an expired signature', async () => {
    const now = Math.floor(Date.now() / 1000);
    expect((await verify(signed({ params: `;keyid="${KEY_ID}"` }))).isValid).toBe(false);
    expect((await verify(signed({ created: now - 600 }))).isValid).toBe(false);
    expect((await verify(signed({ created: now + 600 }))).isValid).toBe(false);
    expect((await verify(signed({ params: `;created=${now};expires=${now - 600};keyid="${KEY_ID}"` }))).isValid).toBe(false);
    expect((await verify(signed({ params: `;created=${now};expires=${now + 60};keyid="${KEY_ID}"` }))).isValid).toBe(true);
  });

  test('refuses what it cannot check rather than guessing: other algorithms, component parameters, unknown components', async () => {
    expect((await verify(signed({ alg: 'ed25519' }))).isValid).toBe(false);
    expect((await verify(signed({ alg: 'hmac-sha256' }))).isValid).toBe(false);
    const sf = signed();
    sf['signature-input'] = sf['signature-input'].replace('"content-digest"', '"content-digest";sf');
    expect((await verify(sf)).isValid).toBe(false);
    expect(
      (await verify(signed({ components: ['@method', '@target-uri', '@status', 'content-digest'] }))).isValid
    ).toBe(false);
    expect(
      (await verify(signed({ components: ['@method', '@target-uri', 'x-missing', 'content-digest'] }))).isValid
    ).toBe(false);
    expect(
      (await verify(signed({ components: ['@method', '@method', '@target-uri', 'content-digest'] }))).isValid
    ).toBe(false);
  });

  test('refuses two signatures, a label with no signature, a missing keyid and malformed headers', async () => {
    const two = signed();
    two['signature-input'] += `, sig2=${two['signature-input'].slice('sig1='.length)}`;
    two.signature += `, sig2=${two.signature.slice('sig1='.length)}`;
    expect((await verify(two)).isValid).toBe(false);
    const mismatch = signed();
    mismatch.signature = mismatch.signature.replace(/^sig1=/u, 'other=');
    expect((await verify(mismatch)).isValid).toBe(false);
    const now = Math.floor(Date.now() / 1000);
    expect((await verify(signed({ params: `;created=${now}` }))).isValid).toBe(false);
    for (const bad of ['sig1=("@method"', 'sig1=("@method")\n;keyid="x"', 'sig1="@method"', '', '=']) {
      const malformed = signed();
      malformed['signature-input'] = bad;
      expect(await verify(malformed)).toEqual({ isValid: false });
    }
  });

  test('a key whose controller is on another server than the keyid is not the signer', async () => {
    const elsewhere = [{ id: KEY_ID, owner: 'https://elsewhere.example/users/carol', publicKeyPem: signer.publicKey }];
    expect((await verify(signed(), { publicKeys: elsewhere })).isValid).toBe(false);
  });

  test('with the kill switch off, RFC 9421 is refused as before', async () => {
    process.env[patch.ENV] = 'false';
    expect((await verify(signed())).isValid).toBe(false);
  });

  test('Content-Digest must be the body’s: sha-256 or sha-512, at least one checked', async () => {
    const headers = name => ({ 'content-digest': name });
    expect(await digestOk(headers(digestOf(BODY)))).toBe(true);
    expect(await digestOk(headers(digestOf(BODY, 'sha512', 'sha-512')))).toBe(true);
    expect(await digestOk(headers(`${digestOf(BODY)}, ${digestOf(BODY, 'sha512', 'sha-512')}`))).toBe(true);
    expect(await digestOk(headers(digestOf('{"type":"Delete"}')))).toBe(false);
    expect(await digestOk(headers(`${digestOf(BODY)}, ${digestOf('x', 'sha512', 'sha-512')}`))).toBe(false);
    expect(await digestOk(headers('md5=:AAAA:'))).toBe(false);
    expect(await digestOk(headers('sha-256=not-bytes'))).toBe(false);
    // A legacy Digest is still checked as before, alongside.
    const legacy = `SHA-256=${createHash('sha256').update(BODY).digest('base64')}`;
    expect(await digestOk({ digest: legacy, 'content-digest': digestOf(BODY) })).toBe(true);
    expect(await digestOk({ digest: 'SHA-256=AAAA', 'content-digest': digestOf(BODY) })).toBe(false);
    expect(await digestOk({})).toBe(true);
  });
});
