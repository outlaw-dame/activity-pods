'use strict';

const {
  SignerKeyCacheMiddleware,
  createSignerKeyCache,
  signatureKeyId
} = require('../middlewares/signer-key-cache.mts');

const RSA = 'https://www.w3.org/ns/auth/rsa#RSAKey';
const ACTOR = 'https://castopod.example/@podcast';
const KEY = {
  id: `${ACTOR}#main-key`,
  owner: ACTOR,
  publicKeyPem: '-----BEGIN PUBLIC KEY-----\nA\n-----END PUBLIC KEY-----'
};
const NEW_KEY = { ...KEY, publicKeyPem: '-----BEGIN PUBLIC KEY-----\nB\n-----END PUBLIC KEY-----' };
const signed = {
  signature: `keyId="${ACTOR}#main-key",algorithm="rsa-sha256",headers="(request-target)",signature="x"`
};

// The keys the fake keys.getRemotePublicKeys action resolves with.
interface RemoteKey {
  id: string;
  owner: string;
  publicKeyPem: string;
}

function setup({ now }: { now?: () => number } = {}) {
  let clock = 0;
  const cache = createSignerKeyCache({ now: now || (() => clock) });
  const middleware = SignerKeyCacheMiddleware({ cache });
  const fetchKeys = jest.fn<Promise<RemoteKey[] | false>, [ctx: unknown]>(async () => [KEY]);
  const getKeys = middleware.localAction((ctx: unknown) => fetchKeys(ctx), { name: 'keys.getRemotePublicKeys' });
  return { cache, middleware, fetchKeys, getKeys, tick: (ms: number) => (clock += ms) };
}

afterEach(() => {
  delete process.env.APDM_SIGNER_KEY_CACHE;
  delete process.env.APDM_SIGNER_KEY_CACHE_TTL_MS;
});

describe('the keys of remote signers are kept for a while', () => {
  test('a second request from the same signer needs no fetch, until the keys expire', async () => {
    const { fetchKeys, getKeys, tick } = setup();
    expect(await getKeys({ params: { webId: ACTOR, keyType: RSA } })).toEqual([KEY]);
    expect(await getKeys({ params: { webId: ACTOR, keyType: RSA } })).toEqual([KEY]);
    expect(fetchKeys).toHaveBeenCalledTimes(1);
    tick(30 * 60 * 1000);
    await getKeys({ params: { webId: ACTOR, keyType: RSA } });
    expect(fetchKeys).toHaveBeenCalledTimes(2);
  });

  test('a failed or empty fetch is not kept, and each key type is kept apart', async () => {
    const { fetchKeys, getKeys } = setup();
    fetchKeys.mockResolvedValueOnce(false).mockResolvedValueOnce([]);
    expect(await getKeys({ params: { webId: ACTOR, keyType: RSA } })).toBe(false);
    expect(await getKeys({ params: { webId: ACTOR, keyType: RSA } })).toEqual([]);
    await getKeys({ params: { webId: ACTOR, keyType: RSA } });
    await getKeys({ params: { webId: ACTOR, keyType: null } });
    expect(fetchKeys).toHaveBeenCalledTimes(4);
  });

  test('the kill switch fetches every time', async () => {
    process.env.APDM_SIGNER_KEY_CACHE = 'false';
    const { fetchKeys, getKeys } = setup();
    await getKeys({ params: { webId: ACTOR, keyType: RSA } });
    await getKeys({ params: { webId: ACTOR, keyType: RSA } });
    expect(fetchKeys).toHaveBeenCalledTimes(2);
  });
});

describe('a remote actor the Pod fetched fills the cache (Castopod follow)', () => {
  test('its inline keys are kept, so the first delivery from it needs no fetch', async () => {
    const { middleware, fetchKeys, getKeys } = setup();
    const actorGet = middleware.localAction(async () => ({ id: ACTOR, type: 'Person', publicKey: KEY }), {
      name: 'activitypub.actor.get'
    });
    await actorGet({ params: { actorUri: ACTOR } });
    expect(await getKeys({ params: { webId: ACTOR, keyType: RSA } })).toEqual([KEY]);
    expect(fetchKeys).not.toHaveBeenCalled();
  });

  test('a document under another id, a key named only by its id, or one with no owner fills nothing', async () => {
    const { middleware, cache } = setup();
    for (const actor of [
      { id: 'https://elsewhere.example/actor', publicKey: KEY },
      { id: ACTOR, publicKey: `${ACTOR}#main-key` },
      { id: ACTOR, publicKey: { id: KEY.id, publicKeyPem: KEY.publicKeyPem } },
      { id: ACTOR },
      false
    ]) {
      await middleware.localAction(async () => actor, { name: 'activitypub.actor.get' })({
        params: { actorUri: ACTOR }
      });
    }
    expect(cache.size()).toBe(0);
  });
});

describe('a key the signer rotated', () => {
  test('a signature that fails with kept keys is checked again with fresh ones', async () => {
    const { middleware, fetchKeys, getKeys } = setup();
    await getKeys({ params: { webId: ACTOR, keyType: RSA } });
    fetchKeys.mockResolvedValue([NEW_KEY]);
    const verify = middleware.localAction(
      // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the handler's context parameter, unused by this fake
      async (ctx: unknown) => {
        const keys = await getKeys({ params: { webId: ACTOR, keyType: RSA } });
        return { isValid: keys[0] === NEW_KEY, actorUri: ACTOR };
      },
      { name: 'signature.verifyHttpSignature' }
    );
    expect(await verify({ params: { headers: signed } })).toEqual({ isValid: true, actorUri: ACTOR });
    expect(fetchKeys).toHaveBeenCalledTimes(2);
  });

  test('a failure with no kept keys, or with no keyId, is not retried', async () => {
    const { middleware } = setup();
    const inner = jest.fn(async () => ({ isValid: false }));
    const verify = middleware.localAction(inner, { name: 'signature.verifyHttpSignature' });
    expect(await verify({ params: { headers: signed } })).toEqual({ isValid: false });
    expect(await verify({ params: { headers: {} } })).toEqual({ isValid: false });
    expect(inner).toHaveBeenCalledTimes(2);
  });
});

test('reads the keyId from a Signature or an Authorization header', () => {
  expect(signatureKeyId(signed)).toBe(`${ACTOR}#main-key`);
  expect(signatureKeyId({ Authorization: `Signature keyId="${ACTOR}/main-key",signature="x"` })).toBe(
    `${ACTOR}/main-key`
  );
  expect(signatureKeyId({ authorization: 'Bearer token' })).toBeNull();
  expect(signatureKeyId(null)).toBeNull();
  // RFC 9421 carries the key in Signature-Input; its Signature header has no keyId.
  expect(
    signatureKeyId({
      'Signature-Input': `sig1=("@method" "@target-uri" "content-digest");created=1;keyid="${ACTOR}#main-key"`,
      Signature: 'sig1=:AAAA:'
    })
  ).toBe(`${ACTOR}#main-key`);
  expect(signatureKeyId({ 'signature-input': 'sig1=("@method");created=1', signature: 'sig1=:AAAA:' })).toBeNull();
});

test('other actions pass through untouched', () => {
  const next = () => undefined;
  expect(SignerKeyCacheMiddleware().localAction(next, { name: 'ldp.resource.get' })).toBe(next);
});
