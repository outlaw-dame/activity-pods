'use strict';

const { OutboxPostCountMiddleware, countPostsQuery, outboxOwner } = require('../middlewares/outbox-post-count.mts');

const BASE = 'https://pods.example/';
const ALICE = 'https://pods.example/alice';
const OUTBOX = `${ALICE}/outbox`;
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const APP = 'https://app.example/app';

interface Query {
  query: string;
  dataset: string;
  webId: string;
}

async function read({
  uri = OUTBOX,
  params = {},
  meta = {},
  result = { id: uri, type: 'OrderedCollection', first: `${uri}?afterEq=x` } as unknown,
  answer = (): unknown => [{ total: { value: '3' } }],
  enabled = true
} = {}) {
  const queries: Query[] = [];
  const warnings: string[] = [];
  const middleware = OutboxPostCountMiddleware({
    baseUrl: BASE,
    enabled,
    logger: { warn: (message: string) => warnings.push(message) }
  });
  const handler = middleware.localAction(async () => result, { name: 'activitypub.collection.get' });
  const served = await handler({
    params: { resourceUri: uri, ...params },
    meta,
    call: async (_action: string, query: Query) => {
      queries.push(query);
      return answer();
    }
  });
  return { served, queries, warnings };
}

describe('the outbox says how many posts the account has', () => {
  test('totalItems is added, counted in the account’s own Pod', async () => {
    const { served, queries } = await read();
    expect(served).toEqual({ id: OUTBOX, type: 'OrderedCollection', first: `${OUTBOX}?afterEq=x`, totalItems: 3 });
    expect(queries).toHaveLength(1);
    expect(queries[0]).toMatchObject({ dataset: 'alice', webId: 'system' });
  });

  test('an account with no posts has 0, not an unknown number', async () => {
    const { served } = await read({ answer: () => [{ total: { value: '0' } }] });
    expect(served).toHaveProperty('totalItems', 0);
  });

  test('a stranger, another account and an app without the right only learn of public posts', async () => {
    for (const webId of [undefined, 'anon', 'https://pods.example/ali', 'https://pods.example/bob', APP]) {
      const { queries } = await read({ meta: { webId } });
      expect(queries[0]!.query).toBe(countPostsQuery(OUTBOX, [PUBLIC]));
      expect(queries[0]!.query).not.toContain('/followers');
    }
  });

  test('the owner, and an app that may read the outbox, count followers-only posts too', async () => {
    const all = countPostsQuery(OUTBOX, [PUBLIC, `${ALICE}/followers`]);
    expect((await read({ meta: { webId: ALICE } })).queries[0]!.query).toBe(all);
    // AppControlMiddleware reads the outbox as `system` for an app with apods:ReadOutbox.
    expect((await read({ params: { webId: 'system' }, meta: { webId: APP } })).queries[0]!.query).toBe(all);
  });

  test('pages, other collections, other servers and a total that is already there are left alone', async () => {
    const untouched = [
      { params: { afterEq: `${ALICE}/data/1` } },
      { meta: { queryString: { beforeEq: `${ALICE}/data/1` } } },
      { uri: `${ALICE}/followers` },
      { uri: 'https://other.example/alice/outbox' },
      { uri: `${ALICE}/data/outbox` },
      { result: { id: OUTBOX, type: 'OrderedCollection', totalItems: 9 } },
      { result: null },
      { enabled: false }
    ];
    for (const options of untouched) {
      const { served, queries } = await read(options);
      expect(queries).toEqual([]);
      if ('result' in options) expect(served).toBe(options.result);
      else expect(served).not.toHaveProperty('totalItems');
    }
  });

  test('a count that fails or makes no sense leaves the outbox readable', async () => {
    const failing = await read({
      answer: () => {
        throw new Error('triplestore down');
      }
    });
    expect(failing.served).toEqual({ id: OUTBOX, type: 'OrderedCollection', first: `${OUTBOX}?afterEq=x` });
    expect(failing.warnings).toHaveLength(1);
    for (const answer of [() => [], () => null, () => [{ total: { value: 'many' } }]]) {
      expect((await read({ answer })).served).not.toHaveProperty('totalItems');
    }
  });

  test('a read that is refused stays refused', async () => {
    const handler = OutboxPostCountMiddleware({ baseUrl: BASE }).localAction(
      async () => {
        throw new Error('Forbidden');
      },
      { name: 'activitypub.collection.get' }
    );
    await expect(handler({ params: { resourceUri: OUTBOX }, meta: {}, call: async () => [] })).rejects.toThrow(
      'Forbidden'
    );
  });
});

describe('outboxOwner', () => {
  test('only the outbox of an account on this provider', () => {
    expect(outboxOwner(OUTBOX, BASE)).toBe(ALICE);
    expect(outboxOwner(OUTBOX, 'https://pods.example')).toBe(ALICE);
    for (const uri of [undefined, ALICE, 'https://pods.example/outbox', `${OUTBOX}?afterEq=x`, `${ALICE}> {}/outbox`]) {
      expect(outboxOwner(uri, BASE)).toBeNull();
    }
  });
});
