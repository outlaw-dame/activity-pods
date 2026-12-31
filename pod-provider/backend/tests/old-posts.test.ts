'use strict';

// Old fediverse posts: what counts as proof, which posts come along and how, and going on after a stop or a failure.

jest.mock('@semapps/ldp', () => ({ getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1] }));
jest.mock('@semapps/triplestore', () => ({ sanitizeSparqlQuery: String.raw }));
const mockMedia = new Map<string, { bytes: Buffer; mimeType: string; fileName: string }>();
jest.mock('../lib/old-post-media.mts', () => ({ fetchOldMedia: async (url: string) => mockMedia.get(url) ?? null }));
const {
  namesAccount,
  oldPost,
  outboxPage,
  postOf
}: typeof import('../lib/fediverse-old-posts.mts') = require('../lib/fediverse-old-posts.mts');
const {
  addSideBySide,
  OldPostsService
}: typeof import('../services/old-posts.service.mts') = require('../services/old-posts.service.mts');
const { OldPostsStore }: typeof import('../utils/old-posts-store.mts') = require('../utils/old-posts-store.mts');

const ALICE = 'https://pod.example/alice';
const OLD = 'https://old.example/users/alice';
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const id = (n: number | string) => `${OLD}/statuses/${n}`;

const note = (n: number, more: Record<string, unknown> = {}) => ({
  id: id(n),
  type: 'Note',
  attributedTo: OLD,
  published: `2020-01-0${n}T00:00:00Z`,
  content: `<p>${n}</p>`,
  to: [PUBLIC],
  cc: [`${OLD}/followers`],
  ...more
});
const create = (object: unknown) => ({ type: 'Create', actor: OLD, object });

describe('which account may bring posts in', () => {
  test('only one that the old account names itself', () => {
    expect(namesAccount({ movedTo: ALICE }, ALICE)).toBe(true);
    expect(namesAccount({ alsoKnownAs: [ALICE] }, ALICE)).toBe(true);
    expect(namesAccount({}, ALICE)).toBe(false);
    expect(namesAccount({ movedTo: `${ALICE}2`, alsoKnownAs: 'https://pod.example/bob' }, ALICE)).toBe(false);
  });
});

describe('reading the old outbox', () => {
  test('goes from the outbox to its pages, and never to another server', () => {
    const page = `${OLD}/outbox?page=true`;
    expect(outboxPage({ type: 'OrderedCollection', first: page }, OLD)).toEqual({ items: [], next: page });
    expect(outboxPage({ orderedItems: [1], next: `${page}&max_id=1` }, OLD)).toEqual({
      items: [1],
      next: `${page}&max_id=1`
    });
    expect(outboxPage({ first: { orderedItems: [2], next: page } }, OLD)).toEqual({ items: [2], next: page });
    expect(outboxPage({ orderedItems: [], next: 'https://other.example/' }, OLD).next).toBeNull();
    expect(outboxPage('nonsense', OLD)).toEqual({ items: [], next: null });
  });

  test('takes posts, not boosts, and follows an address on the same server only', () => {
    expect(postOf(create(note(1)), OLD)).toMatchObject({ id: id(1) });
    expect(postOf(create(id(1)), OLD)).toBe(id(1));
    expect(postOf(create('https://other.example/1'), OLD)).toBeNull();
    expect(postOf(id(1), OLD)).toBe(id(1));
    expect(postOf('https://other.example/1', OLD)).toBeNull();
    expect(postOf(note(1), OLD)).toMatchObject({ id: id(1) });
    expect(postOf({ type: 'Announce', actor: OLD, object: id(1) }, OLD)).toBeNull();
    expect(postOf({ ...create(note(1)), actor: 'https://old.example/users/bob' }, OLD)).toBeNull();
  });

  test('keeps text, date, warning, pictures and tags, and the address it had', () => {
    const kept = oldPost(
      note(1, {
        summary: 'careful',
        sensitive: true,
        inReplyTo: 'https://other.example/notes/5',
        url: 'https://old.example/@alice/1',
        likes: { totalItems: 4 },
        shares: { totalItems: -1 },
        attachment: [
          {
            type: 'Document',
            mediaType: 'image/png',
            url: 'https://old.example/a.png',
            name: 'A cat',
            width: 10,
            height: 5
          },
          { type: 'Document', url: 'javascript:alert(1)' }
        ],
        tag: [
          { type: 'Hashtag', name: '#cats', href: 'https://old.example/tags/cats' },
          { type: 'Mention', name: '@bob@b.example', href: 'https://b.example/bob' },
          { id: 'https://old.example/emojis/1', type: 'Emoji', name: ':x:', icon: { url: 'https://old.example/x.png' } }
        ]
      }),
      OLD
    );
    expect(kept).toEqual({
      original: id(1),
      published: '2020-01-01T00:00:00.000Z',
      post: {
        type: 'Note',
        content: '<p>1</p>',
        summary: 'careful',
        sensitive: true,
        published: '2020-01-01T00:00:00.000Z',
        inReplyTo: 'https://other.example/notes/5',
        attachment: [
          {
            type: 'Document',
            mediaType: 'image/png',
            url: 'https://old.example/a.png',
            name: 'A cat',
            width: 10,
            height: 5
          }
        ],
        tag: [
          { type: 'Hashtag', name: '#cats' },
          { type: 'Mention', name: '@bob@b.example', href: 'https://b.example/bob' },
          { type: 'Emoji', name: ':x:', icon: { type: 'Image', url: 'https://old.example/x.png' } }
        ],
        previously: id(1)
      },
      likes: 4,
      shares: null
    });
  });

  test("leaves out what isn't theirs, isn't public or can't come along", () => {
    expect(oldPost(note(1, { attributedTo: 'https://old.example/users/bob' }), OLD)).toBeNull();
    expect(oldPost(note(1, { id: 'https://other.example/1' }), OLD)).toBeNull();
    expect(oldPost(note(1, { to: [`${OLD}/followers`], cc: [] }), OLD)).toBeNull();
    expect(oldPost(note(1, { published: 'long ago' }), OLD)).toBeNull();
    expect(oldPost(note(1, { to: [`${OLD}/followers`], cc: [PUBLIC] }), OLD)?.post).toBeTruthy();
    expect(oldPost(note(1, { type: 'Question' }), OLD)).toMatchObject({ original: id(1), post: null });
    expect(oldPost(note(1, { content: '' }), OLD)?.post).toBeNull();
    expect(oldPost(note(1, { content: 'a\0b\uD800c' }), OLD)?.post?.content).toBe('abc');
  });
});

/** The two tables, as the service's store reads and writes them. */
class MemoryStore {
  rows: any[] = [];
  posts = new Map<string, any>();
  async status() {
    return [];
  }
  async begin(account: string, source: string) {
    this.rows = [{ account, source, state: 'reading', page: null, pages: 0, tries: 0, reason: null }];
  }
  async halt() {
    this.rows[0].state = 'stopped';
  }
  async claim() {
    const row = this.rows.find(({ state, wait }) => ['reading', 'adding'].includes(state) && !wait);
    return row ? { ...row } : null;
  }
  async leaveOff(row: any, change: any, wait: number) {
    if (this.rows[0].state === row.state) Object.assign(this.rows[0], change, { wait: wait > 1000 ? wait : 0 });
  }
  media = 0;
  async hold() {}
  async mediaBytes() {
    return this.media;
  }
  async addMedia(_account: string, _source: string, bytes: number) {
    this.media += bytes;
  }
  async known(_account: string, originals: string[]) {
    return new Set(originals.filter(original => this.posts.has(original)));
  }
  async keep(_account: string, _source: string, posts: any[]) {
    for (const post of posts) {
      if (!this.posts.has(post.original)) {
        this.posts.set(post.original, { ...post, state: post.post ? 'waiting' : 'left_out', tries: 0 });
      }
    }
  }
  async next(_account: string, _source: string, limit: number) {
    return [...this.posts.values()]
      .filter(({ state }) => state === 'waiting' || state === 'adding')
      .sort((a, b) => a.published.localeCompare(b.published))
      .slice(0, limit)
      .map(post => ({ ...post }));
  }
  async trying(_account: string, original: string) {
    const post = this.posts.get(original);
    post.state = 'adding';
    post.tries += 1;
  }
  async passOver(_account: string, original: string) {
    this.posts.get(original).state = 'left_out';
  }
  async settle(_account: string, original: string, copy: string | null) {
    Object.assign(this.posts.get(original), { state: copy ? 'added' : 'left_out', copy });
  }
  async copyOf(_account: string, original: string) {
    return this.posts.get(original)?.copy ?? null;
  }
}

function setUp({ oldActor = { movedTo: ALICE } as Record<string, unknown>, aliases = [OLD] } = {}) {
  const store = new MemoryStore();
  const documents: Record<string, unknown> = {
    [`${OLD}/outbox`]: { first: `${OLD}/outbox?page=1` },
    [`${OLD}/outbox?page=1`]: {
      orderedItems: [create(note(3, { inReplyTo: id(2) })), create(id(2)), { type: 'Announce', actor: OLD }],
      next: `${OLD}/outbox?page=2`
    },
    [`${OLD}/outbox?page=2`]: { orderedItems: [create(note(1, { type: 'Question' }))] },
    [id(2)]: note(2, { inReplyTo: 'https://other.example/notes/5' })
  };
  const posted: any[] = [];
  const fetched: string[] = [];
  const deleted: string[] = [];
  const found: { rows: any[]; failPosts: number } = { rows: [], failPosts: 0 };
  const call = async (action: string, params: any = {}, opts: any = {}): Promise<any> => {
    switch (action) {
      case 'auth.jwt.verifyServerSignedToken':
        return { webId: ALICE };
      case 'auth.account.findByWebId':
        return { username: 'alice' };
      case 'activitypub.actor.get':
        return { id: ALICE, outbox: `${ALICE}/outbox`, followers: `${ALICE}/followers`, alsoKnownAs: aliases };
      case 'fediverse-move.resolveActor':
        return { actor: { id: OLD, type: 'Person', outbox: `${OLD}/outbox`, ...oldActor } };
      case 'fediverse-move.fetchDocument':
        fetched.push(params.url);
        if (documents[params.url]) return documents[params.url];
        throw Object.assign(new Error('gone'), { status: 503 });
      case 'jsonld.context.get':
        return ['https://pod.example/context.json'];
      case 'triplestore.query':
        return found.rows;
      case 'files.post':
        // The container refuses an upload that doesn't say what describes it.
        if (params.contentType !== 'application/ld+json') throw new Error('Parameters validation error!');
        return `${ALICE}/files/${params.slug}`;
      case 'ldp.resource.delete':
        return deleted.push(params.resourceUri);
      case 'activitypub.outbox.post':
        if (found.failPosts > 0) {
          found.failPosts -= 1;
          throw new Error('store is away');
        }
        posted.push({ ...params, meta: opts.meta });
        return { object: { id: `${ALICE}/data/${posted.length}` } };
      default:
        return undefined;
    }
  };
  const service: any = {
    ...OldPostsService.methods,
    settings: { ...OldPostsService.settings, pauseMs: 0 },
    broker: { call },
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() },
    store,
    stopping: false
  };
  const ctx: any = { params: { account: OLD }, meta: { $headers: { authorization: 'Bearer x' } }, call };
  const start = () => OldPostsService.actions.start.handler.call(service, ctx);
  return { store, documents, posted, fetched, deleted, found, service, start };
}

describe('bringing posts in', () => {
  test('adds them oldest first, on their own dates, quietly, with replies under their parents here', async () => {
    const { start, service, posted, store } = setUp();
    await start();
    await service.run();
    expect(store.rows[0]).toMatchObject({ state: 'done', pages: 3 });
    expect(posted.map(({ object }) => [object.previously, object.published, object.inReplyTo])).toEqual([
      [id(2), '2020-01-02T00:00:00.000Z', 'https://other.example/notes/5'],
      [id(3), '2020-01-03T00:00:00.000Z', `${ALICE}/data/1`]
    ]);
    expect(posted[0]).toMatchObject({
      type: 'Create',
      actor: ALICE,
      to: [PUBLIC],
      cc: [`${ALICE}/followers`],
      object: { attributedTo: ALICE, to: [PUBLIC] },
      meta: { quietPost: true, webId: ALICE, dataset: 'alice' }
    });
    expect(store.posts.get(id(1)).state).toBe('left_out');
  });

  test('reads an outbox that lists only addresses, of posts or of their activities', async () => {
    const { start, service, documents, posted } = setUp();
    const activity = `${OLD}/activities/4`;
    documents[`${OLD}/outbox`] = { orderedItems: [activity, id(2), `${OLD}/activities/5`] };
    documents[activity] = { id: activity, ...create(id(4)) };
    documents[id(4)] = note(4);
    documents[`${OLD}/activities/5`] = { id: `${OLD}/activities/5`, type: 'Announce', actor: OLD, object: id(4) };
    await start();
    await service.run();
    // Side by side, so in either order.
    expect(posted.map(({ object }) => object.previously).sort()).toEqual([id(2), id(4)]);
  });

  test('adds nothing twice', async () => {
    const { start, service, posted, fetched } = setUp();
    await start();
    await service.run();
    fetched.length = 0;
    await start();
    await service.run();
    expect(posted).toHaveLength(2);
    expect(fetched).not.toContain(id(2));
  });

  test('copies pictures here, and leaves one it cannot have where it is', async () => {
    const { start, service, documents, posted, found, deleted, store } = setUp();
    const picture = (name: string) => ({ type: 'Document', url: `https://cdn.example/${name}`, name });
    documents[`${OLD}/outbox`] = { orderedItems: [create(note(2, { attachment: [picture('a'), picture('b')] }))] };
    mockMedia.set('https://cdn.example/a', {
      bytes: Buffer.from('abc'),
      mimeType: 'image/png',
      fileName: 'old-post.png'
    });
    found.failPosts = 1;
    await start();
    await service.run();
    // The try failed, so its file goes again.
    expect(deleted).toEqual([`${ALICE}/files/old-post.png`]);
    store.rows[0].wait = 0;
    await service.run();
    expect(posted[0].object.attachment).toEqual([
      { type: 'Document', url: `${ALICE}/files/old-post.png`, name: 'a', mediaType: 'image/png' },
      picture('b')
    ]);

    // Past the limit nothing more is copied.
    service.settings.maxMediaBytes = 6;
    const copied = await service.copyMedia(store.rows[0], { attachment: [picture('a')] });
    expect(copied).toEqual({ post: { attachment: [picture('a')] }, files: [] });
  });

  test('refuses without proof from both accounts', async () => {
    await expect(setUp({ oldActor: {} }).start()).rejects.toMatchObject({ code: 409, data: { reason: 'not-proven' } });
    await expect(setUp({ aliases: [] }).start()).rejects.toMatchObject({ code: 400, data: { reason: 'not-an-alias' } });
  });

  test('waits when the old server does not answer, and gives up in the end', async () => {
    const { start, service, documents, store } = setUp();
    delete documents[`${OLD}/outbox?page=2`];
    await start();
    await service.run();
    expect(store.rows[0]).toMatchObject({ state: 'reading', page: `${OLD}/outbox?page=2`, tries: 1 });
    expect(store.rows[0].wait).toBeGreaterThan(0);
    Object.assign(store.rows[0], { tries: 11, wait: 0 });
    await service.run();
    expect(store.rows[0]).toMatchObject({ state: 'failed', reason: 'target_unreachable' });
  });

  test('after a broken-off try, takes the post that did arrive and clears away half of one', async () => {
    const { start, service, found, store, posted, deleted } = setUp();
    found.failPosts = 1;
    await start();
    await service.run();
    expect(store.posts.get(id(2))).toMatchObject({ state: 'adding', tries: 1 });
    const post = { value: `${ALICE}/data/9` };
    const activity = { value: `${ALICE}/data/8` };

    found.rows = [{ post, activity }];
    found.failPosts = 1;
    store.rows[0].wait = 0;
    await service.run();
    expect(deleted).toEqual([activity.value, post.value]);

    found.rows = [{ post, activity, listed: { value: `${ALICE}/outbox` } }];
    store.rows[0].wait = 0;
    await service.run();
    expect(store.posts.get(id(2))).toMatchObject({ state: 'added', copy: post.value });
    expect(posted.map(({ object }) => object.previously)).toEqual([id(3)]);
  });

  test('tells which post one was made from, with its numbers', async () => {
    const { service, store } = setUp();
    (store as any).originalOf = async (copy: string) =>
      copy === `${ALICE}/data/1` ? { original: id(2), likes: 4, shares: null, counted_at: '2020-01-05' } : null;
    const ask = (post: string) => OldPostsService.actions.original.handler.call(service, { params: { post } } as any);
    expect(await ask(`${ALICE}/data/1`)).toEqual({ original: id(2), likes: 4, shares: null, countedAt: '2020-01-05' });
    await expect(ask(`${ALICE}/data/2`)).rejects.toMatchObject({ code: 404 });
  });

  test('a stop holds while a step is running', async () => {
    const { start, service, store } = setUp();
    await start();
    const row = await store.claim();
    await store.halt();
    await service.step(row);
    expect(store.rows[0].state).toBe('stopped');
  });
});

describe('adding posts side by side', () => {
  const row = (n: number, inReplyTo?: string) =>
    ({ original: id(n), post: { inReplyTo }, state: 'waiting', tries: 0 }) as const;
  const tick = () =>
    new Promise(resolve => {
      setTimeout(resolve, 5);
    });

  test('no more than a few at once, and a reply only after its parent', async () => {
    const log: string[] = [];
    let now = 0;
    let most = 0;
    await addSideBySide([row(1), row(2, id(1)), row(3, id(2)), row(4), row(5), row(6)], async ({ original }) => {
      now += 1;
      most = Math.max(most, now);
      await tick();
      log.push(original);
      now -= 1;
    });
    expect(log).toHaveLength(6);
    expect(most).toBeGreaterThan(1);
    expect(most).toBeLessThanOrEqual(3);
    expect(log.indexOf(id(1))).toBeLessThan(log.indexOf(id(2)));
    expect(log.indexOf(id(2))).toBeLessThan(log.indexOf(id(3)));
  });

  test('after a failure no reply to it is added and nothing new is begun', async () => {
    const begun: string[] = [];
    const adding = addSideBySide([row(1), row(2, id(1)), row(3), row(4), row(5)], async ({ original }) => {
      begun.push(original);
      await tick();
      if (original === id(1)) throw new Error('store is away');
    });
    await expect(adding).rejects.toThrow('store is away');
    expect(begun).not.toContain(id(2));
    expect(begun).not.toContain(id(5));
  });
});

test('the store keeps posts by their old address, and a missing post as missing', async () => {
  const queries: [string, unknown[]][] = [];
  const store = new OldPostsStore({
    query: async (sql: string, values: unknown[]) => {
      queries.push([sql, values]);
      return { rows: [] };
    }
  } as never);
  await store.keep(ALICE, OLD, [
    { original: id(1), published: '2020-01-01T00:00:00.000Z', post: null, likes: null, shares: null }
  ]);
  expect(queries[0]![0]).toContain('ON CONFLICT (account, original) DO NOTHING');
  expect(queries[0]![1][2]).toBe(
    `[{"original":"${id(1)}","published":"2020-01-01T00:00:00.000Z","likes":null,"shares":null}]`
  );
});
