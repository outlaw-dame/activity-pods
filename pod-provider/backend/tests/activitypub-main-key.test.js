'use strict';

const { mainKeyIdFor, presentActivityStreamsActor, presentMainKey } = require('../utils/activitypub-main-key.mts');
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
  test('marks a presented actor read as varying by Accept, keeping other Vary values', async () => {
    const middleware = ActorMainKeyMiddleware();
    const get = middleware.localAction(async () => JSON.stringify(actor()), { name: 'ldp.api.get' });
    const ctx = { meta: { $responseHeaders: { Vary: 'Origin' } } };
    await get(ctx);
    expect(ctx.meta.$responseHeaders.Vary).toBe('Origin, Accept');
    await get(ctx);
    expect(ctx.meta.$responseHeaders.Vary).toBe('Origin, Accept');
    const turtleCtx = { meta: {} };
    await middleware.localAction(async () => '<a> <b> <c> .', { name: 'ldp.api.get' })(turtleCtx);
    expect(turtleCtx.meta.$responseHeaders).toBeUndefined();
  });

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
    [
      'a key owned by someone else',
      { publicKey: { id: 'https://pods.example/bob/keys/main', owner: 'https://pods.example/bob', publicKeyPem: PEM } }
    ],
    ['a key without a PEM', { publicKey: { id: `${ACTOR}/keys/main`, owner: ACTOR } }],
    ['a key given only by reference', { publicKey: `${ACTOR}/keys/main` }],
    [
      'two keys',
      {
        publicKey: [
          { id: `${ACTOR}/keys/a`, owner: ACTOR, publicKeyPem: PEM },
          { id: `${ACTOR}/keys/b`, owner: ACTOR, publicKeyPem: PEM }
        ]
      }
    ],
    ['no key', { publicKey: undefined }],
    [
      'an actor id with a fragment',
      { id: `${ACTOR}#me`, publicKey: { id: 'k', owner: `${ACTOR}#me`, publicKeyPem: PEM } }
    ]
  ])('leaves %s unchanged', (_label, overrides) => {
    const input = actor(overrides);
    expect(presentMainKey(input)).toBe(input);
  });

  test('middleware rewrites only the HTTP read of a resource', async () => {
    const middleware = ActorMainKeyMiddleware();
    const next = jest.fn(async () => actor());
    expect(middleware.localAction(next, { name: 'webid.get' })).toBe(next);
    expect(middleware.localAction(next, { name: 'activitypub.actor.get' })).toBe(next);

    const httpGet = middleware.localAction(next, { name: 'ldp.api.get' });
    expect((await httpGet({})).publicKey.id).toBe(`${ACTOR}#main-key`);
  });

  test('middleware rewrites the JSON string an activity+json read returns, and leaves other strings and files alone', async () => {
    const middleware = ActorMainKeyMiddleware();
    const asString = middleware.localAction(async () => JSON.stringify(actor()), { name: 'ldp.api.get' });
    expect(JSON.parse(await asString({})).publicKey.id).toBe(`${ACTOR}#main-key`);

    const turtle = '<https://pods.example/alice> a <https://www.w3.org/ns/activitystreams#Person> .';
    expect(await middleware.localAction(async () => turtle, { name: 'ldp.api.get' })({})).toBe(turtle);

    const note = JSON.stringify({ id: 'https://pods.example/alice/data/1', type: 'Note' });
    expect(await middleware.localAction(async () => note, { name: 'ldp.api.get' })({})).toBe(note);

    const file = Buffer.from('x');
    expect(await middleware.localAction(async () => file, { name: 'ldp.api.get' })({})).toBe(file);
  });

  test('an ActivityStreams read gives the actor one ActivityStreams type and the security context; a plain JSON-LD read keeps its typing', async () => {
    const middleware = ActorMainKeyMiddleware();
    const semappsActor = () =>
      actor({ '@context': ['https://www.w3.org/ns/activitystreams'], type: ['Person', 'foaf:Person'] });

    const asString = middleware.localAction(async () => JSON.stringify(semappsActor()), { name: 'ldp.api.get' });
    const presented = JSON.parse(await asString({}));
    expect(presented.type).toBe('Person');
    expect(presented['@context']).toEqual(['https://www.w3.org/ns/activitystreams', 'https://w3id.org/security/v1']);
    expect(presented.publicKey.id).toBe(`${ACTOR}#main-key`);

    const asObject = middleware.localAction(async () => semappsActor(), { name: 'ldp.api.get' });
    expect(
      (
        await asObject({
          meta: { headers: { accept: 'application/ld+json' }, originalHeaders: { accept: 'application/ld+json' } }
        })
      ).type
    ).toEqual(['Person', 'foaf:Person']);
    expect((await asObject({})).type).toEqual(['Person', 'foaf:Person']);
    for (const accept of [
      'application/activity+json',
      'application/ld+json; profile="https://www.w3.org/ns/activitystreams"',
      'application/activity+json, application/ld+json'
    ]) {
      // SemApps has already narrowed meta.headers.accept to application/ld+json; the original is kept.
      const presentedObject = await asObject({
        meta: { headers: { accept: 'application/ld+json' }, originalHeaders: { accept } }
      });
      expect(presentedObject.type).toBe('Person');
      expect(presentedObject['@context']).toContain('https://w3id.org/security/v1');
      expect(presentedObject.publicKey.id).toBe(`${ACTOR}#main-key`);
    }
  });

  test('ActivityStreams presentation needs exactly one actor type', () => {
    expect(presentActivityStreamsActor(actor({ type: ['as:Person', 'foaf:Person'] })).type).toBe('Person');
    const twoTypes = actor({ type: ['Person', 'Service'] });
    expect(presentActivityStreamsActor(twoTypes)).toBe(twoTypes);
    const note = { id: `${ACTOR}/data/1`, type: ['Note'], '@context': 'https://www.w3.org/ns/activitystreams' };
    expect(presentActivityStreamsActor(note)).toBe(note);
    // Already plain: returned unchanged.
    const plain = actor();
    expect(presentActivityStreamsActor(plain)).toBe(plain);
  });
});

describe('Saving an actor document read over HTTP', () => {
  const MAIN_KEY = `${ACTOR}#main-key`;
  const STORED_KEY = `${ACTOR}/public-key/abc`;

  function writeCtx(resource, { stored, keyPairs = [] } = {}) {
    const calls = [];
    return {
      params: { resource, contentType: 'application/ld+json', webId: ACTOR },
      meta: { dataset: 'alice' },
      calls,
      async call(action, params) {
        calls.push(action);
        if (action === 'ldp.resource.get') return stored;
        if (action === 'keys.getByType') return keyPairs;
        throw new Error(`unexpected ${action}`);
      }
    };
  }

  async function put(ctx) {
    const middleware = ActorMainKeyMiddleware({ logger: { warn: () => {} } });
    let written;
    await middleware.localAction(
      async c => {
        written = c.params;
      },
      { name: 'ldp.resource.put' }
    )(ctx);
    return written;
  }

  test('puts the stored key reference back in place of the presented <actor>#main-key', async () => {
    const presented = presentMainKey(actor({ publicKey: { id: STORED_KEY, owner: ACTOR, publicKeyPem: PEM } }));
    expect(presented.publicKey.id).toBe(MAIN_KEY);
    const ctx = writeCtx(
      { ...presented, icon: 'https://pods.example/alice/data/pic' },
      {
        stored: actor({ publicKey: STORED_KEY })
      }
    );
    const written = await put(ctx);
    expect(written.resource.publicKey).toEqual({ '@id': STORED_KEY });
    expect(written.resource.icon).toBe('https://pods.example/alice/data/pic');
    expect(ctx.calls).toEqual(['ldp.resource.get']);
  });

  test('repairs a document already saved with <actor>#main-key from the actor key pair', async () => {
    const ctx = writeCtx(actor({ publicKey: { id: MAIN_KEY, owner: ACTOR, publicKeyPem: PEM } }), {
      stored: actor({ publicKey: MAIN_KEY }),
      keyPairs: [{ id: `${ACTOR}/key/1`, 'rdfs:seeAlso': STORED_KEY, controller: ACTOR }]
    });
    const written = await put(ctx);
    expect(written.resource.publicKey).toEqual({ '@id': STORED_KEY });
    expect(ctx.calls).toEqual(['ldp.resource.get', 'keys.getByType']);
  });

  test('handles the sec:publicKey and full-IRI forms, and a JSON body string', async () => {
    const ctx = writeCtx(
      { '@id': ACTOR, '@type': 'Person', 'https://w3id.org/security#publicKey': { '@id': MAIN_KEY } },
      { stored: { '@id': ACTOR, 'sec:publicKey': { '@id': STORED_KEY } } }
    );
    const written = await put(ctx);
    expect(written.resource['https://w3id.org/security#publicKey']).toEqual({ '@id': STORED_KEY });

    const bodyCtx = writeCtx(undefined, { stored: actor({ publicKey: STORED_KEY }) });
    bodyCtx.params = { body: JSON.stringify(actor({ publicKey: MAIN_KEY })), contentType: 'application/ld+json' };
    const writtenBody = await put(bodyCtx);
    expect(JSON.parse(writtenBody.body).publicKey).toEqual({ '@id': STORED_KEY });
  });

  test('leaves other writes alone without reading anything', async () => {
    for (const resource of [
      actor({ publicKey: STORED_KEY }),
      { id: 'https://pods.example/alice/data/note', type: 'Note', content: 'hi' },
      actor({ publicKey: { id: 'https://pods.example/bob#main-key' } })
    ]) {
      const ctx = writeCtx(resource);
      const written = await put(ctx);
      expect(written.resource).toBe(resource);
      expect(ctx.calls).toEqual([]);
    }
    const turtle = writeCtx(undefined);
    turtle.params = { body: '<a> <b> <c> .', contentType: 'text/turtle' };
    expect((await put(turtle)).body).toBe('<a> <b> <c> .');
  });

  test('drops the bogus reference rather than writing it when no key can be found', async () => {
    const ctx = writeCtx(actor({ publicKey: MAIN_KEY }), { stored: actor({ publicKey: MAIN_KEY }), keyPairs: [] });
    const written = await put(ctx);
    expect(written.resource).not.toHaveProperty('publicKey');
  });
});
