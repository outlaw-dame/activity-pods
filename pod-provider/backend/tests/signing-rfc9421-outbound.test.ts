'use strict';

// The internal signing API signs a request RFC 9421 when the sidecar asks for it, and the Pod's own RFC 9421
// verifier (patched SemApps, the one other Pods run) accepts what it signs, body digest included.
const { generateKeyPairSync } = require('crypto');
const signingSchema = require('../services/signing.service.mts').SigningService;
const { RFC9421_OUTBOUND_ENV } = require('../services/signing.service.mts');
const { patchedChain, loadPatchedModule } = require('./support/apdm-semapps-1.3.6');

const ACTOR = 'https://pods.example/alice';
const KEY_ID = `${ACTOR}#main-key`;
const INBOX = 'https://mastodon.example/users/carol/inbox';
const BODY = '{"type":"Create","actor":"https://pods.example/alice","id":"https://pods.example/alice/a/1"}';

const { publicKey, privateKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});

const signer = { settings: signingSchema.settings, ...signingSchema.methods };

/** A request the sidecar asks the signing API to sign. */
interface SignRequest {
  requestId: string;
  actorUri: string;
  method: string;
  profile: string;
  target: { host: string; path: string; query: string; scheme?: string };
  [field: string]: unknown;
}

/** The patched SemApps httpSignatures service, as far as these tests call it. */
interface PatchedHttpSignatures {
  actions: {
    verifyHttpSignature: { handler: (this: unknown, ctx: unknown) => Promise<{ isValid: boolean; actorUri?: string }> };
    verifyDigest: { handler: (this: unknown, ctx: unknown) => Promise<boolean> };
  };
  methods: { buildDigest: unknown };
}

function request(overrides: { url?: string; method?: string; extra?: Record<string, unknown> } = {}): SignRequest {
  const url = new URL(overrides.url || INBOX);
  const method = overrides.method || 'POST';
  return {
    requestId: 'r1',
    actorUri: ACTOR,
    method,
    profile: method === 'POST' ? 'ap_post_v1' : 'ap_get_v1',
    target: { host: url.host, path: url.pathname, query: url.search },
    ...(method === 'POST' ? { body: { bytes: BODY, encoding: 'utf8' }, digest: { mode: 'server_compute' } } : {}),
    ...overrides.extra
  };
}

const sign = (r: SignRequest, keyId = KEY_ID) => signer._signOne({}, ACTOR, keyId, privateKey, r);

let verifier: PatchedHttpSignatures;
beforeAll(() => {
  verifier = loadPatchedModule('httpSignatures', patchedChain().httpSignatures);
});
afterEach(() => {
  delete process.env[RFC9421_OUTBOUND_ENV];
});

function wireHeaders(result: { outHeaders: Record<string, string> }, url: string) {
  const headers: Record<string, string> = { host: new URL(url).host };
  for (const [name, value] of Object.entries(result.outHeaders)) headers[name.toLowerCase()] = value;
  return headers;
}

function verify(
  headers: Record<string, string>,
  { url = INBOX, method = 'POST' }: { url?: string; method?: string } = {}
) {
  return verifier.actions.verifyHttpSignature.handler.call(verifier, {
    params: { url, method, headers },
    call: async (action: string) => {
      if (action === 'keys.getRemotePublicKeys') return [{ id: KEY_ID, owner: ACTOR, publicKeyPem: publicKey }];
      if (action === 'auth.account.findByUsername') return null;
      throw new Error(`unexpected ${action}`);
    }
  });
}

const digestOk = (headers: Record<string, string>, body = BODY) =>
  verifier.actions.verifyDigest.handler.call(
    { buildDigest: verifier.methods.buildDigest },
    { params: { body, headers } }
  );

describe('RFC 9421 outbound signing', () => {
  test('signs a POST as sig1 over @method, @target-uri and content-digest; the Pod verifier accepts it', async () => {
    const result = await sign(request({ extra: { signatureFormat: 'rfc9421' } }));
    expect(result).toMatchObject({ ok: true, signatureFormat: 'rfc9421' });
    const created = Math.floor(Date.parse(result.outHeaders.Date) / 1000);
    expect(result.outHeaders['Signature-Input']).toBe(
      `sig1=("@method" "@target-uri" "content-digest");created=${created};keyid="${KEY_ID}";alg="rsa-v1_5-sha256"`
    );
    expect(result.outHeaders.Signature).toMatch(/^sig1=:[A-Za-z0-9+/]+=*:$/u);
    expect(result.outHeaders['Content-Digest']).toMatch(/^sha-256=:[A-Za-z0-9+/]+=*:$/u);
    expect(result.outHeaders.Digest).toBe(`SHA-256=${result.meta.bodySha256Base64}`);
    expect(result.meta).toMatchObject({ keyId: KEY_ID, algorithm: 'rsa-v1_5-sha256', signatureFormat: 'rfc9421' });

    const headers = wireHeaders(result, INBOX);
    expect(await verify(headers)).toMatchObject({ isValid: true, actorUri: ACTOR });
    expect(await digestOk(headers)).toBe(true);
    // The signature binds the address, the method and the body.
    expect((await verify(headers, { url: 'https://mastodon.example/users/dave/inbox' })).isValid).toBe(false);
    expect((await verify(headers, { method: 'PUT' })).isValid).toBe(false);
    expect(await digestOk(headers, '{"type":"Delete"}')).toBe(false);
  });

  test('signs a GET over @method and @target-uri, query included, with no digest', async () => {
    const url = 'https://mastodon.example/users/carol/outbox?page=true';
    const result = await sign(request({ url, method: 'GET', extra: { signatureFormat: 'rfc9421' } }));
    expect(result.outHeaders['Signature-Input']).toMatch(/^sig1=\("@method" "@target-uri"\);created=/u);
    expect(result.outHeaders['Content-Digest']).toBeUndefined();
    expect(result.outHeaders.Digest).toBeUndefined();
    expect(await verify(wireHeaders(result, url), { url, method: 'GET' })).toMatchObject({ isValid: true });
  });

  test('a request that names no format is signed draft-cavage exactly as before', async () => {
    for (const extra of [{}, { signatureFormat: 'cavage' }]) {
      const result = await sign(request({ extra }));
      expect(result).toMatchObject({ ok: true, signatureFormat: 'cavage' });
      expect(Object.keys(result.outHeaders).sort()).toEqual(['Date', 'Digest', 'Signature']);
      const cavage = `keyId="${KEY_ID}",algorithm="rsa-sha256",headers="(request-target) host date digest",signature="`;
      expect(result.outHeaders.Signature.startsWith(cavage)).toBe(true);
      expect(await verify(wireHeaders(result, INBOX))).toMatchObject({ isValid: true, actorUri: ACTOR });
    }
  });

  test(`with ${RFC9421_OUTBOUND_ENV}=false an rfc9421 request is signed draft-cavage and says so`, async () => {
    process.env[RFC9421_OUTBOUND_ENV] = 'false';
    const result = await sign(request({ extra: { signatureFormat: 'rfc9421' } }));
    expect(result).toMatchObject({ ok: true, signatureFormat: 'cavage' });
    expect(result.outHeaders['Signature-Input']).toBeUndefined();
  });

  test('refuses an unknown format, a bad scheme, and a keyid it cannot quote', async () => {
    expect(await sign(request({ extra: { signatureFormat: 'hs2019' } }))).toMatchObject({
      ok: false,
      error: { code: 'INVALID_INPUT', retryable: false }
    });
    const ftp = request({ extra: { signatureFormat: 'rfc9421' } });
    ftp.target.scheme = 'ftp';
    expect(await sign(ftp)).toMatchObject({ ok: false, error: { code: 'INVALID_INPUT' } });
    expect(await sign(request({ extra: { signatureFormat: 'rfc9421' } }), `${ACTOR}#"key"`)).toMatchObject({
      ok: false,
      error: { code: 'KEY_UNAVAILABLE' }
    });
  });

  test('signs an http target when the caller names that scheme, and a non-default port', async () => {
    const url = 'http://localhost:8080/inbox';
    const r = request({ url, extra: { signatureFormat: 'rfc9421' } });
    r.target.scheme = 'http';
    const result = await sign(r);
    expect(result.ok).toBe(true);
    expect(await verify(wireHeaders(result, url), { url })).toMatchObject({ isValid: true });
  });

  test('the batch action keeps the local-actor check in front of RFC 9421 signing', async () => {
    const service = {
      ...signer,
      _auth: () => undefined,
      _validateLocalActor: async () => ({
        ok: false,
        error: 'ACTOR_NOT_LOCAL',
        message: 'not local',
        retryable: false
      }),
      _signOne: jest.fn()
    };
    const out = await signingSchema.actions.signHttpRequestsBatch.handler.call(service, {
      params: { requests: [request({ extra: { signatureFormat: 'rfc9421' } })] },
      meta: {}
    });
    expect(out.results[0]).toMatchObject({ ok: false, error: { code: 'ACTOR_NOT_LOCAL' } });
    expect(service._signOne).not.toHaveBeenCalled();
  });
});
