'use strict';

const { mainKeyIdFor, presentActivityStreamsActor, presentMainKey } = require('../utils/activitypub-main-key.mts');
const { ActorMainKeyMiddleware } = require('../middlewares/actor-main-key.mts');

const ACTOR = 'https://pods.example/alice';
const PEM = '-----BEGIN PUBLIC KEY-----\nAAA\n-----END PUBLIC KEY-----\n';

// An actor key pair as keys.getByType returns it.
interface KeyPair {
  id: string;
  'rdfs:seeAlso': string;
  controller: string;
}

// A triple of the WebID repair patch, as RDF/JS terms.
interface PatchQuad {
  subject: { value: string };
  predicate: { value: string };
  object: { value: string };
}

function actor(overrides: Record<string, unknown> = {}) {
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
    const turtleCtx: { meta: { $responseHeaders?: Record<string, string> } } = { meta: {} };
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
    expect(middleware.localAction(next, { name: 'activitypub.actor.get' })).toBe(next);
    // webid.get is wrapped only to repair a broken store; internal callers still see SemApps' own key.
    const stored = actor();
    expect(await middleware.localAction(async () => stored, { name: 'webid.get' })({})).toBe(stored);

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

  test('ActivityStreams presentation lists the Ed25519 key with the one type Multikey (FEP-521a)', () => {
    const key = {
      id: `${ACTOR}/data/ed25519`,
      type: ['urn:ed25519-key', 'sec:Multikey', 'sec:VerificationMethod'],
      controller: ACTOR,
      owner: ACTOR,
      publicKeyMultibase: 'z6MkgKvKzzgZ5Jj7YWxASxTnLDFfqUM8d2KVfg4CCzGRJUt6'
    };
    const presented = presentActivityStreamsActor(actor({ '@context': ['https://a.example'], assertionMethod: key }));
    expect(presented.assertionMethod).toEqual([{ ...key, type: 'Multikey' }]);
    expect(presented['@context']).toEqual([
      'https://a.example',
      'https://w3id.org/security/v1',
      { Multikey: 'https://w3id.org/security#Multikey' }
    ]);
    // Already in that form: left alone, and so is its context.
    const again = presentActivityStreamsActor(presented);
    expect(again.assertionMethod).toBe(presented.assertionMethod);
    expect(again['@context']).toBe(presented['@context']);
    // A link or another kind of key keeps its form, in a list.
    const link = presentActivityStreamsActor(actor({ '@context': ['https://a.example'], assertionMethod: key.id }));
    expect(link.assertionMethod).toEqual([key.id]);
    expect(link['@context']).toEqual(['https://a.example', 'https://w3id.org/security/v1']);
    const other = { id: `${ACTOR}#other`, type: ['sec:JsonWebKey'] };
    expect(presentActivityStreamsActor(actor({ assertionMethod: [other, key] })).assertionMethod).toEqual([
      other,
      { ...key, type: 'Multikey' }
    ]);
    expect(presentActivityStreamsActor(actor())).not.toHaveProperty('assertionMethod');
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

  // The params the middleware hands on to ldp.resource.put; resource is a JSON-LD document.
  interface WriteParams {
    resource?: any;
    body?: string;
    contentType: string;
    webId?: string;
  }
  interface WriteContext {
    params: WriteParams;
    meta: { dataset: string };
    calls: string[];
    call(action: string, params: unknown): Promise<unknown>;
  }

  function writeCtx(
    resource: unknown,
    { stored, keyPairs = [] }: { stored?: unknown; keyPairs?: KeyPair[] } = {}
  ): WriteContext {
    const calls: string[] = [];
    return {
      params: { resource, contentType: 'application/ld+json', webId: ACTOR },
      meta: { dataset: 'alice' },
      calls,
      async call(action: string) {
        calls.push(action);
        if (action === 'ldp.resource.get') return stored;
        if (action === 'keys.getByType') return keyPairs;
        throw new Error(`unexpected ${action}`);
      }
    };
  }

  async function put(ctx: WriteContext): Promise<WriteParams> {
    const middleware = ActorMainKeyMiddleware({ logger: { warn: () => {} } });
    let written: WriteParams | undefined;
    await middleware.localAction(
      async (c: WriteContext) => {
        written = c.params;
      },
      { name: 'ldp.resource.put' }
    )(ctx);
    // Every caller reads the written params straight away.
    return written!;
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
    expect(JSON.parse(writtenBody.body!).publicKey).toEqual({ '@id': STORED_KEY });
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

describe('Repairing a stored WebID that names <actor>#main-key', () => {
  const MAIN_KEY = `${ACTOR}#main-key`;
  const STORED_KEY = `${ACTOR}/public-key/abc`;
  const KEY_PAIRS = [{ id: `${ACTOR}/key/1`, 'rdfs:seeAlso': STORED_KEY, controller: ACTOR }];

  function readCtx({ stored, keyPairs = KEY_PAIRS }: { stored?: unknown; keyPairs?: KeyPair[] } = {}) {
    // Moleculer ctx stub: params are whatever the middleware sends.
    const calls: { action: string; params: any }[] = [];
    return {
      params: { resourceUri: ACTOR },
      meta: {},
      calls,
      async call(action: string, params: any) {
        calls.push({ action, params });
        if (action === 'ldp.resource.get') return stored;
        if (action === 'keys.getByType') return keyPairs;
        if (action === 'ldp.resource.patch') return undefined;
        throw new Error(`unexpected ${action}`);
      }
    };
  }

  const read = (doc: unknown, ctx: ReturnType<typeof readCtx>) =>
    ActorMainKeyMiddleware({ logger: { warn: () => {} } }).localAction(async () => doc, { name: 'webid.get' })(ctx);

  test('swaps the stored <actor>#main-key triple for the key pair reference', async () => {
    const doc = actor({ publicKey: { id: MAIN_KEY } });
    const ctx = readCtx({ stored: doc });
    const result = await read(doc, ctx);
    expect(result.publicKey).toEqual({ id: STORED_KEY });
    const patch = ctx.calls.find(call => call.action === 'ldp.resource.patch')!.params;
    expect(patch.resourceUri).toBe(ACTOR);
    expect(patch.webId).toBe('system');
    expect(patch.triplesToRemove.map((q: PatchQuad) => q.object.value)).toEqual([MAIN_KEY]);
    expect(patch.triplesToAdd.map((q: PatchQuad) => [q.subject.value, q.predicate.value, q.object.value])).toEqual([
      [ACTOR, 'https://w3id.org/security#publicKey', STORED_KEY]
    ]);
  });

  test('keeps the shape of a bare string reference', async () => {
    const doc = actor({ publicKey: MAIN_KEY });
    const result = await read(doc, readCtx({ stored: doc }));
    expect(result.publicKey).toBe(STORED_KEY);
  });

  test('leaves a healthy WebID alone with no calls', async () => {
    const doc = actor({ publicKey: { id: STORED_KEY } });
    const ctx = readCtx({ stored: doc });
    expect(await read(doc, ctx)).toBe(doc);
    expect(ctx.calls).toEqual([]);
  });

  test('returns the read unchanged when no key pair is found or the repair fails', async () => {
    const doc = actor({ publicKey: { id: MAIN_KEY } });
    const noKeys = readCtx({ stored: doc, keyPairs: [] });
    expect(await read(doc, noKeys)).toBe(doc);
    expect(noKeys.calls.some(call => call.action === 'ldp.resource.patch')).toBe(false);

    const failing = readCtx({ stored: doc });
    failing.call = async action => {
      if (action === 'ldp.resource.get') return doc;
      if (action === 'keys.getByType') return KEY_PAIRS;
      throw new Error('triplestore down');
    };
    expect(await read(doc, failing)).toBe(doc);
  });
});

describe('Fragments of a Pod document are local to that Pod', () => {
  const { LocalFragmentMiddleware, withoutFragment } = require('../middlewares/local-fragment.mts');
  const isRemote = async (resourceUri: string) => {
    let seen: unknown;
    await LocalFragmentMiddleware().localAction(
      async (ctx: { params: { resourceUri: string } }) => {
        seen = ctx.params.resourceUri;
      },
      { name: 'ldp.remote.isRemote' }
    )({ params: { resourceUri, dataset: 'alice' } });
    return seen;
  };

  test('checks the document URI, not the fragment', async () => {
    expect(withoutFragment(`${ACTOR}#main-key`)).toBe(ACTOR);
    expect(await isRemote(`${ACTOR}#main-key`)).toBe(ACTOR);
    expect(await isRemote('https://remote.example/users/bob#main-key')).toBe('https://remote.example/users/bob');
    expect(await isRemote(`${ACTOR}/data/post`)).toBe(`${ACTOR}/data/post`);
  });

  test('does not wrap other actions', () => {
    const next = () => {};
    expect(LocalFragmentMiddleware().localAction(next, { name: 'ldp.remote.get' })).toBe(next);
  });
});
