export {};
const { StoredPostCopyReadMiddleware, copiedPosts } = require('../middlewares/stored-post-copy-read.mts');
const { FederationWireReadMiddleware } = require('../middlewares/federation-wire-read.mts');

const BASE = 'https://pods.example/';
const ALICE = 'https://pods.example/alice';
const LIVE = `${ALICE}/data/live`;
const GONE = `${ALICE}/data/gone`;
const SECRET = '<p>A post I deleted</p>';

const create = (post: string, content = '<p>Hello</p>') => ({
  id: `${post}-create`,
  type: 'Create',
  actor: ALICE,
  object: { type: 'Note', content, current: post },
  to: ['as:Public']
});

async function read(
  answers: unknown[],
  { meta = {}, store }: { meta?: Record<string, any>; store?: () => Promise<unknown> } = {}
) {
  const queries: any[] = [];
  const accepts: unknown[] = [];
  const ctx: any = {
    meta: { headers: { accept: 'application/ld+json' }, ...meta },
    call: async (action: string, params: any) => {
      expect(action).toBe('triplestore.query');
      queries.push(params);
      return store ? store() : params.query.includes(`<${LIVE}>`) ? [{ post: { value: LIVE } }] : [];
    }
  };
  const next = async () => {
    accepts.push(ctx.meta.headers.accept);
    return answers[Math.min(accepts.length, answers.length) - 1];
  };
  const handler = StoredPostCopyReadMiddleware({ baseUrl: BASE, logger: { warn: () => {} } }).localAction(next, {
    name: 'ldp.api.get'
  });
  return { served: (await handler(ctx)) as any, queries, accepts, ctx };
}

describe('the copy of a post kept in its Create', () => {
  test('a deleted post is a Tombstone in the outbox, and a live one says which post it is', async () => {
    const page = { type: 'OrderedCollectionPage', orderedItems: [create(GONE, SECRET), create(LIVE)] };
    const { served, queries } = await read([page]);
    expect(served.orderedItems[0].object).toEqual({ id: GONE, type: 'Tombstone', formerType: 'Note' });
    expect(JSON.stringify(served)).not.toContain('deleted</p>');
    expect(served.orderedItems[1].object).toEqual({ id: LIVE, type: 'Note', content: '<p>Hello</p>', current: LIVE });
    expect(queries).toHaveLength(1);
    expect(queries[0]).toMatchObject({ dataset: 'alice', webId: 'system' });
    // What was read is never changed: it can come from a cache.
    expect(page.orderedItems[0]!.object).toEqual({ type: 'Note', content: SECRET, current: GONE });
  });

  test('so is the activity itself, as an object, as text and inside another one', async () => {
    expect((await read([create(GONE, SECRET)])).served.object.type).toBe('Tombstone');
    expect(JSON.parse((await read([JSON.stringify(create(GONE, SECRET))])).served).object.type).toBe('Tombstone');
    const nested = (await read([{ type: 'Announce', object: create(GONE, SECRET) }])).served;
    expect(nested.object.object.type).toBe('Tombstone');
  });

  test('and in the activity read alone, where SemApps gives the copy its id', async () => {
    const alone = (post: string) => ({ ...create(post, SECRET), object: { id: post, type: 'Note', content: SECRET } });
    expect((await read([alone(GONE)])).served.object).toEqual({ id: GONE, type: 'Tombstone', formerType: 'Note' });
    expect((await read([alone(LIVE)])).served.object).toEqual({ id: LIVE, type: 'Note', content: SECRET });
    const link = await read([{ ...create(GONE), object: { id: GONE } }]);
    expect(link.served.object).toEqual({ id: GONE });
    expect(link.queries).toHaveLength(0);
  });

  test('when the Pod cannot say, only the address is given', async () => {
    const failing = await read([create(GONE, SECRET)], { store: () => Promise.reject(new Error('store down')) });
    expect(failing.served.object).toBe(GONE);
    expect((await read([create(GONE, SECRET)], { store: async () => null })).served.object).toBe(GONE);
  });

  test('Turtle that would show a deleted post is answered in JSON-LD; other Turtle is left as it is', async () => {
    const turtle = (post: string) =>
      `<${post}-create> as:object [ a as:Note; as:content "text"; as:current <${post}> ] .`;
    const meta = { headers: { accept: 'text/turtle' }, $responseType: 'text/turtle' };
    const gone = await read([turtle(GONE), create(GONE, SECRET)], { meta: { ...meta } });
    expect(gone.served.object.type).toBe('Tombstone');
    expect(gone.accepts).toEqual(['text/turtle', 'application/ld+json']);
    expect(gone.ctx.meta.headers.accept).toBe('text/turtle');
    const shortened = await read(['<x> ns1:current pod:gone .', create(GONE, SECRET)], { meta: { ...meta } });
    expect(shortened.served.object.type).toBe('Tombstone');
    const live = await read([turtle(LIVE)], { meta: { ...meta } });
    expect(live.served).toBe(turtle(LIVE));
    expect(live.accepts).toHaveLength(1);
  });

  test('posts, actors, files and posts of other servers cost nothing and stay as they are', async () => {
    for (const answer of [
      { id: LIVE, type: 'Note', content: 'x' },
      { type: 'Like', object: LIVE },
      create('https://remote.example/1'),
      Buffer.from('as:current'),
      undefined
    ]) {
      const { served, queries } = await read([answer]);
      expect(served).toBe(answer);
      expect(queries).toHaveLength(0);
    }
    expect([...copiedPosts(create('https://pods.example/alice/x> } DROP ALL'))]).toHaveLength(1);
    expect((await read([create('https://pods.example/alice/x> } DROP ALL')])).queries).toHaveLength(0);
  });

  test('other servers then get its publish date too', async () => {
    const copy = create(LIVE);
    (copy.object as any)['dc:created'] = '2026-12-26T00:07:59.965Z';
    const inner = StoredPostCopyReadMiddleware({ baseUrl: BASE }).localAction(async () => copy, {
      name: 'ldp.api.get'
    });
    const outer = FederationWireReadMiddleware().localAction(inner, { name: 'ldp.api.get' });
    const served: any = await outer({
      meta: {
        headers: { accept: 'application/activity+json' },
        originalHeaders: { accept: 'application/activity+json' }
      },
      call: async () => [{ post: { value: LIVE } }]
    });
    expect(served.object).toMatchObject({ id: LIVE, published: '2026-12-26T00:07:59.965Z' });
  });
});
