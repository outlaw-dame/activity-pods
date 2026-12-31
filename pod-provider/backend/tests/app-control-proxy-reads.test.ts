// The Pod proxy signs reads as the Pod owner, so a remote server answers it with what only the owner may
// see: followers-only posts, direct messages. Every content node in the answer must be of a type the app
// may read; content carried by an activity or a collection that the app may not read is left as its id.
const AS = 'https://www.w3.org/ns/activitystreams#';
jest.mock('@semapps/activitypub', () => ({
  FULL_ACTIVITY_TYPES: {
    CREATE: 'https://www.w3.org/ns/activitystreams#Create',
    ANNOUNCE: 'https://www.w3.org/ns/activitystreams#Announce',
    FOLLOW: 'https://www.w3.org/ns/activitystreams#Follow',
    UPDATE: 'https://www.w3.org/ns/activitystreams#Update',
    DELETE: 'https://www.w3.org/ns/activitystreams#Delete'
  },
  FULL_ACTOR_TYPES: { PERSON: 'https://www.w3.org/ns/activitystreams#Person' }
}));
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value == null ? [] : ([] as unknown[]).concat(value)),
  hasType: (value: { type?: unknown }, type: string) => ([] as unknown[]).concat(value.type).includes(type),
  getParentContainerUri: (uri: string) => uri.slice(0, uri.lastIndexOf('/')),
  getWebIdFromUri: (uri: string) => uri
}));
const { AppControlMiddleware } = require('../middlewares/app-control.mts');

const baseUrl = 'https://provider.example/';
const app = 'https://app.example/client';
const NOTE = AS + 'Note';
const IMAGE = AS + 'Image';
const QUESTION = AS + 'Question';
const CREATE = AS + 'Create';
const ANNOUNCE = AS + 'Announce';
const PAGE = AS + 'OrderedCollectionPage';
const grant = {
  'interop:scopeOfAuthorization': 'interop:All',
  'interop:accessMode': ['acl:Read'],
  'apods:grantedTypes': [NOTE]
};
const FORBIDDEN = { code: 403 };

type ServiceCall = [name: string, args: any];
const read = (answer: unknown, options: Record<string, unknown> = {}) => {
  const middleware = AppControlMiddleware({ baseUrl, assertSafeTarget: async () => [], ...options });
  const ctx = {
    meta: { webId: app } as Record<string, unknown>,
    params: { username: 'alice', id: 'https://remote.example/thing', method: 'GET' } as Record<string, unknown>,
    call: jest.fn<Promise<unknown>, ServiceCall>(async (name, args) => {
      if (name === 'app-registrations.isRegistered') return true;
      if (name === 'data-authorizations.getForApp') return [grant];
      if (name === 'jsonld.parser.expandTypes') {
        // Resolves a term through the contexts in order, the last definition winning, as JSON-LD does.
        const contexts = ([] as unknown[]).concat(args.context ?? []) as Record<string, unknown>[];
        const resolve = (term: string) =>
          contexts.reduce<string>((found, c) => {
            const def = c && typeof c === 'object' ? c[term] : undefined;
            if (typeof def === 'string') return def;
            if (def && typeof def === 'object' && typeof (def as { '@id'?: unknown })['@id'] === 'string')
              return (def as { '@id': string })['@id'];
            return found;
          }, term);
        return ([] as string[]).concat(args.types ?? []).map(resolve);
      }
      throw Error('Unexpected service call ' + name);
    })
  };
  const next = jest.fn(async () => answer);
  return { ctx, next, promise: middleware.localAction(next, { name: 'signature.proxy.api_query' })(ctx) };
};

describe('reads through the proxy', () => {
  test('returns content of a granted type', async () => {
    await expect(read({ id: 'https://remote.example/n/1', type: NOTE }).promise).resolves.toEqual({
      id: 'https://remote.example/n/1',
      type: NOTE
    });
  });

  test('refuses content of a type the app was not granted', async () => {
    await expect(read({ id: 'https://remote.example/i/1', type: IMAGE }).promise).rejects.toMatchObject(FORBIDDEN);
  });

  test.each([
    ['an untyped object', { id: 'https://remote.example/x' }],
    ['a text answer', 'private text'],
    ['a JSON array', [{ type: NOTE }]]
  ])('refuses %s', async (_label, answer) => {
    await expect(read(answer).promise).rejects.toMatchObject(FORBIDDEN);
  });

  test('passes an empty answer (HEAD, 204) through', async () => {
    await expect(read('').promise).resolves.toBe('');
  });

  test('returns an actor', async () => {
    await expect(read({ type: AS + 'Person', name: 'Bob' }).promise).resolves.toEqual({
      type: AS + 'Person',
      name: 'Bob'
    });
  });

  test('keeps an activity whose object the app may read', async () => {
    const doc = { type: CREATE, object: { id: 'https://remote.example/n/1', type: NOTE, content: 'hi' } };
    await expect(read(doc).promise).resolves.toEqual(doc);
  });

  test('leaves only the id of an object the app may not read (a direct message in a poll, an image)', async () => {
    const result = await read({
      type: CREATE,
      object: { id: 'https://remote.example/q/1', type: QUESTION, name: 'secret' }
    }).promise;
    expect(result).toEqual({ type: CREATE, object: 'https://remote.example/q/1' });
  });

  test('removes an object the app may not read that has no id', async () => {
    await expect(read({ type: CREATE, object: { type: QUESTION, name: 'secret' } }).promise).resolves.toEqual({
      type: CREATE
    });
  });

  test('checks every item of a collection page, through boosts', async () => {
    const result = await read({
      type: PAGE,
      orderedItems: [
        { type: CREATE, object: { id: 'https://remote.example/n/1', type: NOTE } },
        { type: CREATE, object: { id: 'https://remote.example/q/1', type: QUESTION, name: 'secret' } },
        'https://remote.example/activities/3',
        { type: ANNOUNCE, object: { type: CREATE, object: { id: 'https://remote.example/i/1', type: IMAGE } } },
        { id: 'https://remote.example/i/2', type: IMAGE },
        { type: IMAGE }
      ]
    }).promise;
    expect(result).toEqual({
      type: PAGE,
      orderedItems: [
        { type: CREATE, object: { id: 'https://remote.example/n/1', type: NOTE } },
        { type: CREATE, object: 'https://remote.example/q/1' },
        'https://remote.example/activities/3',
        { type: ANNOUNCE, object: { type: CREATE, object: 'https://remote.example/i/1' } },
        'https://remote.example/i/2'
      ]
    });
  });

  test("checks a collection's embedded first page", async () => {
    const result = await read({
      type: AS + 'OrderedCollection',
      first: { type: PAGE, orderedItems: [{ id: 'https://remote.example/i/1', type: IMAGE }] }
    }).promise;
    expect(result).toEqual({
      type: AS + 'OrderedCollection',
      first: { type: PAGE, orderedItems: ['https://remote.example/i/1'] }
    });
  });

  test('checks the carried object of a node that is both content and an activity', async () => {
    const result = await read({ type: [NOTE, CREATE], object: { id: 'https://remote.example/i/1', type: IMAGE } })
      .promise;
    expect(result).toEqual({ type: [NOTE, CREATE], object: 'https://remote.example/i/1' });
  });

  test('keeps the granted nodes of a @graph and drops the others', async () => {
    const result = await read({ '@graph': [{ type: NOTE, id: 'a' }, { type: IMAGE, id: 'b' }, { id: 'c' }] }).promise;
    expect(result).toEqual({ '@graph': [{ type: NOTE, id: 'a' }, { id: 'c' }] });
  });

  test.each([
    ['only refused nodes', [{ type: IMAGE, id: 'b' }]],
    ['only untyped nodes', [{ id: 'c' }]]
  ])('refuses a @graph with %s', async (_label, graph) => {
    await expect(read({ '@graph': graph }).promise).rejects.toMatchObject(FORBIDDEN);
  });

  test("reads an embedded node in its own context, which overrides the document's", async () => {
    const doc = {
      '@context': [{ Post: IMAGE }],
      type: CREATE,
      object: { '@context': { Post: NOTE }, id: 'https://remote.example/n/1', type: 'Post' }
    };
    await expect(read(JSON.parse(JSON.stringify(doc))).promise).resolves.toEqual(doc);
  });

  test('does not reuse an expansion from another context', async () => {
    const result = await read({
      '@context': [{ Post: IMAGE }],
      type: PAGE,
      orderedItems: [
        { '@context': { Post: NOTE }, id: 'https://remote.example/n/1', type: 'Post' },
        { id: 'https://remote.example/i/1', type: 'Post' }
      ]
    }).promise;
    expect((result as { orderedItems: unknown[] }).orderedItems).toEqual([
      { '@context': { Post: NOTE }, id: 'https://remote.example/n/1', type: 'Post' },
      'https://remote.example/i/1'
    ]);
  });

  test('leaves an untyped node with content as its id, and keeps a bare reference', async () => {
    const result = await read({
      type: PAGE,
      orderedItems: [
        { type: CREATE, object: { id: 'https://remote.example/dm/1', content: 'private message' } },
        { id: 'https://remote.example/n/2' },
        { content: 'no id at all' }
      ]
    }).promise;
    expect(result).toEqual({
      type: PAGE,
      orderedItems: [{ type: CREATE, object: 'https://remote.example/dm/1' }, { id: 'https://remote.example/n/2' }]
    });
  });

  test('drops untyped nodes with content from a @graph', async () => {
    const result = await read({
      '@graph': [{ type: NOTE, id: 'a' }, { id: 'b', content: 'private' }, { id: 'c' }]
    }).promise;
    expect(result).toEqual({ '@graph': [{ type: NOTE, id: 'a' }, { id: 'c' }] });
  });

  test('past the depth limit, carried content is left as its id', async () => {
    let doc: Record<string, unknown> = { id: 'https://remote.example/i/1', type: IMAGE, url: 'secret.png' };
    for (let i = 0; i < 7; i++) doc = { type: ANNOUNCE, object: doc };
    const result = JSON.stringify(await read(doc).promise);
    expect(result).not.toContain('secret.png');
    // The boost at the limit has no id of its own, so it is removed.
    expect(result).not.toContain('https://remote.example/i/1');
  });

  test('past the depth limit, granted content is left as its id too', async () => {
    let doc: Record<string, unknown> = { id: 'https://remote.example/n/1', type: NOTE, content: 'deep' };
    for (let i = 0; i < 7; i++) doc = { type: ANNOUNCE, object: doc };
    const result = JSON.stringify(await read(doc).promise);
    expect(result).not.toContain('deep');
  });

  test('checks pages embedded under next, prev, last and current, and any other property', async () => {
    const image = (n: number) => ({ id: 'https://remote.example/i/' + n, type: IMAGE, url: 'secret.png' });
    const result = await read({
      type: PAGE,
      orderedItems: [],
      next: { type: PAGE, orderedItems: [image(1)] },
      prev: { type: PAGE, orderedItems: [image(2)] },
      last: { type: PAGE, orderedItems: [image(3)] },
      current: { type: PAGE, orderedItems: [image(4)] },
      partOf: { type: AS + 'OrderedCollection', first: { type: PAGE, items: [image(5)] } }
    }).promise;
    expect(JSON.stringify(result)).not.toContain('secret.png');
    expect(result).toMatchObject({ next: { orderedItems: ['https://remote.example/i/1'] } });
  });

  test("checks an activity's target, origin and result too", async () => {
    const result = await read({
      type: CREATE,
      object: 'https://remote.example/n/1',
      target: { id: 'https://remote.example/i/1', type: IMAGE },
      result: { type: QUESTION, name: 'secret' }
    }).promise;
    expect(result).toEqual({
      type: CREATE,
      object: 'https://remote.example/n/1',
      target: 'https://remote.example/i/1'
    });
  });

  test('keeps an actor whole, icon and keys included', async () => {
    const actor = {
      type: AS + 'Person',
      icon: { type: IMAGE, url: 'avatar.png' },
      publicKey: { id: 'https://remote.example/users/bob#main-key', publicKeyPem: 'PEM' }
    };
    await expect(read(JSON.parse(JSON.stringify(actor))).promise).resolves.toEqual(actor);
  });

  test('returns a @graph without the properties of its enclosing node', async () => {
    const result = await read({
      '@context': 'https://www.w3.org/ns/activitystreams',
      id: 'https://remote.example/doc',
      type: IMAGE,
      content: 'private',
      '@graph': [{ type: NOTE, id: 'a' }]
    }).promise;
    expect(result).toEqual({
      '@context': 'https://www.w3.org/ns/activitystreams',
      id: 'https://remote.example/doc',
      '@graph': [{ type: NOTE, id: 'a' }]
    });
  });

  test('leaves null and plain values of a frame as they are', async () => {
    const doc = {
      type: CREATE,
      object: null,
      published: '2026-12-28T00:00:00Z',
      to: ['https://remote.example/followers']
    };
    await expect(read({ ...doc }).promise).resolves.toEqual(doc);
    await expect(read({ type: AS + 'OrderedCollection', first: null, totalItems: 3 }).promise).resolves.toEqual({
      type: AS + 'OrderedCollection',
      first: null,
      totalItems: 3
    });
  });

  test('keeps JSON-LD literals, language maps and lists of a frame', async () => {
    const doc = {
      type: CREATE,
      published: [{ '@value': '2026-12-28T00:00:00Z', '@type': 'http://www.w3.org/2001/XMLSchema#dateTime' }],
      summaryMap: { en: 'hello', 'pt-BR': 'olá' },
      object: { '@list': ['https://remote.example/n/1', { id: 'https://remote.example/i/1', type: IMAGE }] }
    };
    await expect(read(doc).promise).resolves.toEqual({
      type: CREATE,
      published: [{ '@value': '2026-12-28T00:00:00Z', '@type': 'http://www.w3.org/2001/XMLSchema#dateTime' }],
      summaryMap: { en: 'hello', 'pt-BR': 'olá' },
      object: { '@list': ['https://remote.example/n/1', 'https://remote.example/i/1'] }
    });
  });

  test('does not take a node with content for a language map', async () => {
    const result = await read({ type: CREATE, object: { content: 'private', en: 'text' } }).promise;
    expect(result).toEqual({ type: CREATE });
  });

  test('takes a language map only under contentMap, nameMap or summaryMap', async () => {
    const result = await read({
      type: CREATE,
      object: { url: 'https://remote.example/private.png' },
      target: { tag: 'private' },
      nameMap: { en: 'kept' }
    }).promise;
    expect(result).toEqual({ type: CREATE, nameMap: { en: 'kept' } });
  });

  test('a node that is both an activity and ungranted content needs the content grant', async () => {
    await expect(read({ type: [CREATE, IMAGE], url: 'private.png' }).promise).rejects.toMatchObject(FORBIDDEN);
    const result = await read({
      type: PAGE,
      orderedItems: [{ id: 'https://remote.example/x/1', type: [CREATE, IMAGE], url: 'private.png' }]
    }).promise;
    expect(result).toEqual({ type: PAGE, orderedItems: ['https://remote.example/x/1'] });
  });

  test("keeps a granted note whole, its attachments included, as the Pod's own reads do", async () => {
    const note = {
      id: 'https://remote.example/n/1',
      type: NOTE,
      attachment: [{ type: IMAGE, url: 'photo.png' }],
      tag: [{ type: AS + 'Mention', href: 'https://remote.example/users/bob' }]
    };
    const doc = { type: CREATE, object: note };
    await expect(read(JSON.parse(JSON.stringify(doc))).promise).resolves.toEqual(doc);
  });

  test('keeps an expanded node a node reference when it is reduced', async () => {
    const result = await read({
      '@type': [CREATE],
      [AS + 'object']: [{ '@id': 'https://remote.example/i/1', '@type': [IMAGE], [AS + 'url']: 'private.png' }],
      [AS + 'target']: [{ '@id': 'https://remote.example/x', [AS + 'content']: 'private' }]
    }).promise;
    expect(result).toEqual({
      '@type': [CREATE],
      [AS + 'object']: [{ '@id': 'https://remote.example/i/1' }],
      [AS + 'target']: [{ '@id': 'https://remote.example/x' }]
    });
  });

  test('reads an embedded node in the scoped context of the property that holds it', async () => {
    const result = await read({
      '@context': [{ Post: NOTE, object: { '@id': AS + 'object', '@context': { Post: IMAGE } } }],
      type: CREATE,
      object: { id: 'https://remote.example/i/1', type: 'Post', url: 'private.png' }
    }).promise;
    expect(result).toMatchObject({ object: 'https://remote.example/i/1' });
  });

  test("reads a node's own properties in its type's scoped context", async () => {
    const result = await read({
      '@context': [{ Post: NOTE, Wrap: { '@id': CREATE, '@context': { Post: IMAGE } } }],
      type: 'Wrap',
      object: { id: 'https://remote.example/i/1', type: 'Post', url: 'private.png' }
    }).promise;
    expect(result).toMatchObject({ object: 'https://remote.example/i/1' });
  });

  test('refuses an answer too large to check', async () => {
    const orderedItems = Array.from({ length: 2001 }, (_, i) => ({ type: NOTE, id: 'n' + i }));
    await expect(read({ type: PAGE, orderedItems }).promise).rejects.toMatchObject(FORBIDDEN);
  });

  test('expands each set of types once', async () => {
    const f = read({
      type: PAGE,
      orderedItems: Array.from({ length: 20 }, (_, i) => ({ type: CREATE, object: { type: NOTE, id: 'n' + i } }))
    });
    await f.promise;
    const expansions = f.ctx.call.mock.calls.filter(([name]) => name === 'jsonld.parser.expandTypes');
    // The app's allowed types, then the page, Create and Note.
    expect(expansions).toHaveLength(4);
  });

  test("with the checks turned off, only the answer's own type is checked (escape hatch)", async () => {
    const doc = { type: CREATE, object: { id: 'https://remote.example/q/1', type: QUESTION } };
    await expect(read(doc, { proxyReadChecks: false }).promise).resolves.toEqual(doc);
  });
});
