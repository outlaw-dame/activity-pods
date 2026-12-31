// The Pod proxy signs reads as the Pod owner, so a remote server answers it with what only the owner may
// see: followers-only posts, direct messages. Every content node in the answer must be of a type the app
// may read; content carried by an activity or a collection that the app may not read is left as its id.
// The answer is read through the real JSON-LD processor, as any consumer would read it.
const jsonld = require('jsonld');
const AS_CONTEXT_DOCUMENT = require('../config/context-as.json');

const AS_URL = 'https://www.w3.org/ns/activitystreams';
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

async function documentLoader(url: string) {
  if (url === AS_URL) return { contextUrl: null, documentUrl: url, document: AS_CONTEXT_DOCUMENT };
  throw new Error(`No network in tests: ${url}`);
}

const baseUrl = 'https://provider.example/';
const app = 'https://app.example/client';
const NOTE = AS + 'Note';
const grant = {
  'interop:scopeOfAuthorization': 'interop:All',
  'interop:accessMode': ['acl:Read'],
  'apods:grantedTypes': [NOTE]
};
const FORBIDDEN = { code: 403 };
const N1 = 'https://remote.example/n/1';
const I1 = 'https://remote.example/i/1';

type ServiceCall = [name: string, args: any];
const read = (answer: unknown, options: Record<string, unknown> = {}) => {
  const middleware = AppControlMiddleware({ baseUrl, assertSafeTarget: async () => [], ...options });
  const ctx = {
    meta: { webId: app } as Record<string, unknown>,
    params: { username: 'alice', id: 'https://remote.example/thing', method: 'GET' } as Record<string, unknown>,
    call: jest.fn<Promise<unknown>, ServiceCall>(async (name, args) => {
      if (name === 'app-registrations.isRegistered') return true;
      if (name === 'data-authorizations.getForApp') return [grant];
      if (name === 'jsonld.parser.expandTypes') return [].concat(args.types ?? []);
      if (name === 'jsonld.context.get') return AS_URL;
      if (name === 'jsonld.parser.expand') return jsonld.expand(args.input, { documentLoader });
      if (name === 'jsonld.parser.compact') return jsonld.compact(args.input, args.context, { documentLoader });
      throw Error('Unexpected service call ' + name);
    })
  };
  const next = jest.fn(async () => answer);
  return { ctx, next, promise: middleware.localAction(next, { name: 'signature.proxy.api_query' })(ctx) };
};
const as = (doc: Record<string, unknown>) => ({ '@context': AS_URL, ...doc });
const text = async (answer: unknown) => JSON.stringify(await read(answer).promise);

describe('reads through the proxy', () => {
  test('returns content of a granted type', async () => {
    await expect(read(as({ id: N1, type: 'Note', content: 'hi' })).promise).resolves.toEqual(
      as({ id: N1, type: 'Note', content: 'hi' })
    );
  });

  test('refuses content of a type the app was not granted', async () => {
    await expect(read(as({ id: I1, type: 'Image' })).promise).rejects.toMatchObject(FORBIDDEN);
  });

  test.each([
    ['an untyped object', as({ id: 'https://remote.example/x', content: 'private' })],
    ['a text answer', 'private text'],
    ['a JSON array', [as({ type: 'Note' })]]
  ])('refuses %s', async (_label, answer) => {
    await expect(read(answer).promise).rejects.toMatchObject(FORBIDDEN);
  });

  test('passes an empty answer (HEAD, 204) through', async () => {
    await expect(read('').promise).resolves.toBe('');
  });

  test('returns an actor whole, icon and key included', async () => {
    const actor = as({
      id: 'https://remote.example/users/bob',
      type: 'Person',
      icon: { type: 'Image', url: 'https://remote.example/avatar.png' }
    });
    await expect(read(actor).promise).resolves.toEqual(actor);
  });

  test("keeps a granted note whole, attachments and tags included, as the Pod's own reads do", async () => {
    const doc = as({
      type: 'Create',
      object: {
        id: N1,
        type: 'Note',
        attachment: { type: 'Image', url: 'https://remote.example/photo.png' },
        tag: { type: 'Mention', href: 'https://remote.example/users/bob' }
      }
    });
    await expect(read(doc).promise).resolves.toEqual(doc);
  });

  test('leaves only the id of an object the app may not read, and removes one with no id', async () => {
    await expect(
      read(as({ type: 'Create', object: { id: 'https://remote.example/q/1', type: 'Question', name: 'secret' } }))
        .promise
    ).resolves.toEqual(as({ type: 'Create', object: 'https://remote.example/q/1' }));
    await expect(read(as({ type: 'Create', object: { type: 'Question', name: 'secret' } })).promise).resolves.toEqual(
      as({ type: 'Create' })
    );
  });

  test('checks every item of a collection page, through boosts', async () => {
    const result = await text(
      as({
        type: 'OrderedCollectionPage',
        orderedItems: [
          { type: 'Create', object: { id: N1, type: 'Note' } },
          { type: 'Create', object: { id: 'https://remote.example/q/1', type: 'Question', name: 'secret-q' } },
          { type: 'Announce', object: { type: 'Create', object: { id: I1, type: 'Image', url: 'secret.png' } } }
        ]
      })
    );
    expect(result).toContain(N1);
    expect(result).toContain('https://remote.example/q/1');
    expect(result).toContain(I1);
    expect(result).not.toContain('secret-q');
    expect(result).not.toContain('secret.png');
  });

  test('checks pages under next, prev, last, current and partOf, and an activity target and result', async () => {
    const image = (n: number) => ({ id: 'https://remote.example/i/' + n, type: 'Image', url: 'secret.png' });
    const result = await text(
      as({
        type: 'OrderedCollectionPage',
        next: { type: 'OrderedCollectionPage', orderedItems: [image(1)] },
        prev: { type: 'OrderedCollectionPage', orderedItems: [image(2)] },
        last: { type: 'OrderedCollectionPage', orderedItems: [image(3)] },
        current: { type: 'OrderedCollectionPage', orderedItems: [image(4)] },
        partOf: { type: 'OrderedCollection', first: { type: 'CollectionPage', items: [image(5)] } }
      })
    );
    expect(result).not.toContain('secret.png');
    expect(await text(as({ type: 'Create', target: image(6), result: { type: 'Question', name: 'x' } }))).not.toContain(
      'secret.png'
    );
  });

  test('a node that is both an activity and ungranted content needs the content grant', async () => {
    await expect(read(as({ type: ['Create', 'Image'], url: 'https://x/private.png' })).promise).rejects.toMatchObject(
      FORBIDDEN
    );
    const result = await text(
      as({ type: 'Create', object: { id: I1, type: ['Create', 'Image'], url: 'https://x/private.png' } })
    );
    expect(result).not.toContain('private.png');
  });

  test('leaves an untyped node with content as its id, and keeps a bare reference', async () => {
    const result = await text(
      as({ type: 'Create', object: { id: 'https://remote.example/dm/1', content: 'private message' }, target: N1 })
    );
    expect(result).toContain('https://remote.example/dm/1');
    expect(result).not.toContain('private message');
    expect(result).toContain(N1);
  });

  test('past the depth limit, carried content is left as a reference', async () => {
    let doc: Record<string, unknown> = { id: N1, type: 'Note', content: 'deep' };
    for (let i = 0; i < 7; i++) doc = { type: 'Announce', object: doc };
    expect(await text(as(doc))).not.toContain('deep');
  });

  test('keeps literals and language text of a frame', async () => {
    const doc = as({
      type: 'Create',
      published: '2026-12-28T00:00:00Z',
      summaryMap: { en: 'hello', 'pt-br': 'olá' },
      object: N1
    });
    await expect(read(doc).promise).resolves.toEqual(doc);
  });

  test('keeps the granted nodes of a @graph, without the properties of its enclosing node', async () => {
    const result = await read({
      '@context': AS_URL,
      id: 'https://remote.example/doc',
      content: 'private',
      '@graph': [
        { id: N1, type: 'Note' },
        { id: I1, type: 'Image' }
      ]
    }).promise;
    expect(JSON.stringify(result)).not.toContain('private');
    expect(JSON.stringify(result)).not.toContain(I1);
    expect(JSON.stringify(result)).toContain(N1);
    await expect(read({ '@context': AS_URL, '@graph': [{ id: I1, type: 'Image' }] }).promise).rejects.toMatchObject(
      FORBIDDEN
    );
  });

  describe('reads each node as the JSON-LD processor does', () => {
    test("an embedded context overrides the document's", async () => {
      const doc = {
        '@context': [AS_URL, { Post: AS + 'Image' }],
        type: 'Create',
        object: { '@context': { Post: AS + 'Note' }, id: N1, type: 'Post' }
      };
      expect(await text(doc)).toContain('"Post"');
    });

    test('a property-scoped context applies to what the property holds', async () => {
      const result = await text({
        '@context': [
          AS_URL,
          { Post: AS + 'Note', object: { '@id': AS + 'object', '@context': { Post: AS + 'Image' } } }
        ],
        type: 'Create',
        object: { id: I1, type: 'Post', url: 'https://x/private.png' }
      });
      expect(result).not.toContain('private.png');
    });

    test('a null context resets what the document defined', async () => {
      await expect(
        read({
          '@context': [AS_URL, { Post: AS + 'Note' }],
          type: 'Create',
          object: { '@context': null, '@id': N1, '@type': 'Post', [AS + 'content']: 'private' }
        }).promise
      ).resolves.not.toMatchObject({ object: { content: 'private' } });
      expect(
        await text({
          '@context': [AS_URL, { Post: AS + 'Note' }],
          type: 'Create',
          object: { '@context': null, '@id': N1, '@type': 'Post', [AS + 'content']: 'private' }
        })
      ).not.toContain('private');
    });

    test('a reduced reference keeps the id its @base gives it', async () => {
      const result = await read({
        '@context': [AS_URL, { '@base': 'https://remote.example/public/' }],
        type: 'Create',
        object: { '@context': { '@base': 'https://remote.example/private/' }, id: 'image', type: 'Image' }
      }).promise;
      // However the compacted answer writes it, it still names the private image.
      const [node] = await jsonld.expand(result, { documentLoader });
      expect(node[AS + 'object']).toEqual([{ '@id': 'https://remote.example/private/image' }]);
    });

    test('an expanded node stays a node reference when reduced', async () => {
      const result = (await read({
        '@type': [AS + 'Create'],
        [AS + 'object']: [{ '@id': I1, '@type': [AS + 'Image'], [AS + 'url']: 'private.png' }]
      }).promise) as Record<string, unknown>;
      expect(JSON.stringify(result)).not.toContain('private.png');
      expect(JSON.stringify(result)).toContain(I1);
    });
  });

  test('refuses an answer too large to check', async () => {
    const orderedItems = Array.from({ length: 2001 }, (_, i) => ({ type: 'Note', id: 'https://remote.example/n' + i }));
    await expect(read(as({ type: 'OrderedCollectionPage', orderedItems })).promise).rejects.toMatchObject(FORBIDDEN);
  });

  test('refuses an answer the JSON-LD processor cannot read', async () => {
    await expect(read({ '@context': 'https://unknown.example/context', type: 'Note' }).promise).rejects.toMatchObject(
      FORBIDDEN
    );
  });

  test("with the checks turned off, only the answer's own type is checked (escape hatch)", async () => {
    const doc = { type: AS + 'Create', object: { id: 'https://remote.example/q/1', type: AS + 'Question' } };
    await expect(read(doc, { proxyReadChecks: false }).promise).resolves.toEqual(doc);
  });
});
