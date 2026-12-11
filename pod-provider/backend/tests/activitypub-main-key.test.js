'use strict';

const { mainKeyIdFor, presentMainKey } = require('../utils/activitypub-main-key.mts');
const { ActorMainKeyMiddleware } = require('../middlewares/actor-main-key.mts');

const ACTOR = 'https://pods.example/alice';
const PEM = '-----BEGIN PUBLIC KEY-----\nAAA\n-----END PUBLIC KEY-----\n';

function actor(overrides = {}) {
  return {
    '@context': ['https://www.w3.org/ns/activitystreams', 'https://w3id.org/security/v1'],
    id: ACTOR,
    type: 'Person',
    inbox: `${ACTOR}/inbox`,
    publicKey: { id: `${ACTOR}/keys/main`, owner: ACTOR, publicKeyPem: PEM },
    ...overrides
  };
}

describe('Mastodon-style actor key presentation', () => {
  test('signs with <actor>#main-key, and only for a plain http(s) actor URI', () => {
    expect(mainKeyIdFor(ACTOR)).toBe(`${ACTOR}#main-key`);
    expect(mainKeyIdFor(`${ACTOR}#me`)).toBeNull();
    expect(mainKeyIdFor('did:plc:abc')).toBeNull();
    expect(mainKeyIdFor('https://user:pw@pods.example/alice')).toBeNull();
    expect(mainKeyIdFor(undefined)).toBeNull();
  });

  test('presents the one attached key at <actor>#main-key with the same PEM and owner', () => {
    const presented = presentMainKey(actor());
    expect(presented.publicKey).toEqual({ id: `${ACTOR}#main-key`, owner: ACTOR, publicKeyPem: PEM });
    expect(presented.inbox).toBe(`${ACTOR}/inbox`);
    // the input is not mutated
    expect(actor().publicKey.id).toBe(`${ACTOR}/keys/main`);
  });

  test('accepts an @id-keyed key and an object owner', () => {
    const presented = presentMainKey(
      actor({ publicKey: { '@id': `${ACTOR}/keys/main`, owner: { id: ACTOR }, publicKeyPem: PEM } })
    );
    expect(presented.publicKey).toEqual({ id: `${ACTOR}#main-key`, owner: ACTOR, publicKeyPem: PEM });
  });

  test.each([
    ['a non-actor', { type: 'Note' }],
    ['a key owned by someone else', { publicKey: { id: 'https://pods.example/bob/keys/main', owner: 'https://pods.example/bob', publicKeyPem: PEM } }],
    ['a key without a PEM', { publicKey: { id: `${ACTOR}/keys/main`, owner: ACTOR } }],
    ['a key given only by reference', { publicKey: `${ACTOR}/keys/main` }],
    ['two keys', { publicKey: [{ id: `${ACTOR}/keys/a`, owner: ACTOR, publicKeyPem: PEM }, { id: `${ACTOR}/keys/b`, owner: ACTOR, publicKeyPem: PEM }] }],
    ['no key', { publicKey: undefined }],
    ['an actor id with a fragment', { id: `${ACTOR}#me`, publicKey: { id: 'k', owner: `${ACTOR}#me`, publicKeyPem: PEM } }]
  ])('leaves %s unchanged', (_label, overrides) => {
    const input = actor(overrides);
    expect(presentMainKey(input)).toBe(input);
  });

  test('middleware rewrites only what an HTTP route returns', async () => {
    const middleware = ActorMainKeyMiddleware();
    const wrapped = middleware.localAction(async () => actor(), { name: 'ldp.api.get' });
    const httpCtx = { meta: { originalHeaders: { accept: 'application/activity+json' } }, parentCtx: {} };

    expect((await wrapped(httpCtx)).publicKey.id).toBe(`${ACTOR}#main-key`);
    // nested below another action (webid.get inside ldp.api.get, keys.*, the signer)
    expect((await wrapped({ ...httpCtx, parentCtx: { action: { name: 'ldp.api.get' } } })).publicKey.id).toBe(
      `${ACTOR}/keys/main`
    );
    // internal broker calls with no HTTP request behind them
    expect((await wrapped({ meta: {}, parentCtx: {} })).publicKey.id).toBe(`${ACTOR}/keys/main`);
    expect((await wrapped({})).publicKey.id).toBe(`${ACTOR}/keys/main`);
  });

  test('middleware also rewrites a JSON string result and leaves other strings and files alone', async () => {
    const middleware = ActorMainKeyMiddleware();
    const httpCtx = { meta: { originalHeaders: {} }, parentCtx: {} };
    const asString = middleware.localAction(async () => JSON.stringify(actor()), { name: 'ldp.api.get' });
    expect(JSON.parse(await asString(httpCtx)).publicKey.id).toBe(`${ACTOR}#main-key`);

    const turtle = '<https://pods.example/alice> a <https://www.w3.org/ns/activitystreams#Person> .';
    expect(await middleware.localAction(async () => turtle, { name: 'ldp.api.get' })(httpCtx)).toBe(turtle);

    const file = Buffer.from('x');
    expect(await middleware.localAction(async () => file, { name: 'ldp.api.get' })(httpCtx)).toBe(file);
  });
});
