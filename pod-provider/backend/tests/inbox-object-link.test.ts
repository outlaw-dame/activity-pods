/**
 * One copy of a received post per Pod: the Create links to the post, and reads put the post back.
 */
const link = require('../middlewares/inbox-object-link.mts');

// A Moleculer call: the action name, its params and the call options.
type CallArgs = [action: string, params?: any, opts?: any];
// What a wrapped write or read receives; the resource is a JSON-LD document.
interface WrittenCtx {
  params: { resource: any };
}
interface ReadCtx {
  params: { resourceUri: string };
}

const POST = 'https://remote.example/notes/1';
const CREATE = 'https://remote.example/notes/1/activity';
const BASE = 'https://pod.example';

describe('linkObjectsStoredTogether', () => {
  const note = { id: POST, type: 'Note', content: 'hi' };
  const folded = {
    id: CREATE,
    type: 'Create',
    actor: 'https://remote.example/users/carol',
    object: { type: 'Note', content: 'hi', current: POST }
  };

  test('a Create stored with its post keeps only a link and the marker', () => {
    const [, out] = link.linkObjectsStoredTogether([{ resource: note }, { resource: folded }]);
    expect(out.resource.object).toBe(POST);
    expect(out.resource[link.MARKER]).toBe(true);
  });

  test('leaves a Create alone when its post is not written in the same call', () => {
    const [out] = link.linkObjectsStoredTogether([{ resource: folded }]);
    expect(out.resource).toBe(folded);
  });

  test('an Update of a stored post is linked too', () => {
    const update = { ...folded, type: 'Update' };
    const [, out] = link.linkObjectsStoredTogether([{ resource: note }, { resource: update }]);
    expect(out.resource.object).toBe(POST);
  });

  test('leaves other activities, unfolded objects and posts a read would not put back alone', () => {
    const actor = 'https://remote.example/users/carol';
    const announce = { id: CREATE, type: 'Announce', actor, object: { type: 'Note', current: POST } };
    const plain = { id: CREATE, type: 'Create', actor, object: POST };
    const withId = { id: CREATE, type: 'Create', actor, object: { id: POST, type: 'Note' } };
    const foreign = {
      id: CREATE,
      type: 'Create',
      actor: 'https://elsewhere.example/u/x',
      object: { type: 'Note', current: POST }
    };
    for (const resource of [announce, plain, withId, foreign]) {
      const [, out] = link.linkObjectsStoredTogether([{ resource: note }, { resource }]);
      expect(out.resource).toBe(resource);
    }
  });
});

describe('the step-by-step writes of a received activity', () => {
  const actor = 'https://remote.example/users/carol';
  const folded = { id: CREATE, type: 'Update', actor, object: { type: 'Note', content: 'v2', current: POST } };
  interface WriteCtxOptions {
    stored?: boolean;
    params?: Record<string, unknown>;
    meta?: { dataset?: string };
  }
  const writeCtx = ({ stored = true, params = {}, meta = { dataset: 'bob' } }: WriteCtxOptions = {}) => ({
    params: { resource: folded, webId: 'https://pod.example/bob', ...params },
    meta,
    call: jest.fn<Promise<unknown>, CallArgs>(async action => (action === 'triplestore.query' ? stored : undefined))
  });

  test.each(['ldp.remote.store', 'apdm.local-write.storeAndLink'])(
    '%s stores a link when the Pod already holds the post',
    async name => {
      const next = jest.fn<Promise<string>, [WrittenCtx]>(async () => 'ok');
      const handler = link.InboxObjectLinkMiddleware({ baseUrl: 'https://pod.example' }).localAction(next, { name });
      const ctx = writeCtx();
      await handler(ctx);
      const [written] = next.mock.calls[0]!;
      expect(written.params.resource.object).toBe(POST);
      expect(written.params.resource[link.MARKER]).toBe(true);
      const [action, query] = ctx.call.mock.calls[0]!;
      expect(action).toBe('triplestore.query');
      expect(query).toMatchObject({ dataset: 'bob', webId: 'system' });
      expect(query.query).toBe(`ASK { <${POST}> a ?type }`);
    }
  );

  test('keeps the folded copy when the Pod does not hold the post, in a mirror graph, or when switched off', async () => {
    const run = async (ctx: ReturnType<typeof writeCtx>) => {
      const next = jest.fn<Promise<string>, [WrittenCtx]>(async () => 'ok');
      await link.InboxObjectLinkMiddleware().localAction(next, { name: 'ldp.remote.store' })(ctx);
      return next.mock.calls[0]![0].params.resource;
    };
    expect(await run(writeCtx({ stored: false }))).toBe(folded);
    expect(await run(writeCtx({ params: { mirrorGraph: true } }))).toBe(folded);
    expect(await run(writeCtx({ meta: {} }))).toBe(folded);
    process.env.POD_INBOX_OBJECT_LINK = 'false';
    try {
      expect(await run(writeCtx())).toBe(folded);
    } finally {
      delete process.env.POD_INBOX_OBJECT_LINK;
    }
  });

  test('a resource that is not a received activity is stored as given, with no query', async () => {
    const next = jest.fn(async () => 'ok');
    const ctx = writeCtx({ params: { resource: { id: POST, type: 'Note' } } });
    await link.InboxObjectLinkMiddleware().localAction(next, { name: 'ldp.remote.store' })(ctx);
    expect(ctx.call).not.toHaveBeenCalled();
  });
});

describe('reading a linked Create', () => {
  const stored = {
    '@context': 'ctx',
    id: CREATE,
    type: 'Create',
    actor: 'https://remote.example/users/carol',
    object: POST,
    'apods:objectStoredSeparately': true
  };
  const ctxWith = (answer: unknown, meta = { webId: 'https://pod.example/bob', dataset: 'bob' }) => ({
    params: { resourceUri: CREATE, accept: 'application/ld+json' },
    meta,
    call: jest.fn<Promise<unknown>, CallArgs>(async () => {
      if (answer instanceof Error) throw answer;
      return answer;
    })
  });

  test('puts the post back in the shape it had before, read as the caller', async () => {
    const ctx = ctxWith({ '@context': 'ctx', id: POST, type: 'Note', content: 'edited' });
    const doc = await link.embedLinkedObject(ctx, stored, BASE);
    expect(doc.object).toEqual({ type: 'Note', content: 'edited', current: POST });
    expect(doc).not.toHaveProperty('apods:objectStoredSeparately');
    const [action, params, opts] = ctx.call.mock.calls[0]!;
    expect(action).toBe('ldp.resource.get');
    expect(params).toMatchObject({ resourceUri: POST, webId: 'https://pod.example/bob' });
    expect(opts.meta.dataset).toBe('bob');
  });

  test('also reads a link given as a node with only its id', async () => {
    const ctx = ctxWith({ id: POST, type: 'Note' });
    const doc = await link.embedLinkedObject(ctx, { ...stored, object: { id: POST } });
    expect(doc.object).toEqual({ type: 'Note', current: POST });
  });

  test('keeps the link when the post is gone or not readable', async () => {
    const gone = Object.assign(new Error('Not found'), { code: 404 });
    const doc = await link.embedLinkedObject(ctxWith(gone), stored);
    expect(doc.object).toBe(POST);
    expect(doc).not.toHaveProperty('apods:objectStoredSeparately');
  });

  test('a marker a sender wrote itself cannot pull in the Pod owner’s data or another server’s post', async () => {
    for (const object of ['https://pod.example/bob/data/notes/private', 'https://other.example/notes/9']) {
      const ctx = ctxWith({ id: object, type: 'Note', content: 'secret' });
      const doc = await link.embedLinkedObject(ctx, { ...stored, object }, BASE);
      expect(doc.object).toBe(object);
      expect(ctx.call).not.toHaveBeenCalled();
    }
    // Nor on anything but a Create.
    const ctx = ctxWith({ id: POST, type: 'Note' });
    expect((await link.embedLinkedObject(ctx, { ...stored, type: 'Announce' })).object).toBe(POST);
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('a profile Update of a local account (the object is the actor) is put back', () => {
    const alice = 'https://pod.example/alice';
    expect(link.mayEmbed({ id: `${alice}#u`, type: 'Update', actor: alice }, alice, BASE)).toBe(true);
  });

  test('a post from another Pod of this server is put back only when its own author sent the Create', () => {
    const alice = 'https://pod.example/alice';
    const create = { id: `${alice}/data/activities/1`, type: 'Create', actor: alice };
    expect(link.mayEmbed(create, `${alice}/data/notes/1`, BASE)).toBe(true);
    expect(link.mayEmbed(create, 'https://pod.example/bob/data/notes/1', BASE)).toBe(false);
  });

  test('round trip: a remote Create whose id shares a path with its post gets the post back', async () => {
    // The received activity keeps its sender's id (here under the post's own path).
    const note = { '@context': 'c', id: POST, type: 'Note', content: 'hi' };
    const folded = {
      id: CREATE,
      type: 'Create',
      actor: 'https://remote.example/users/carol',
      object: { type: 'Note', content: 'hi', current: POST }
    };
    const [, written] = link.linkObjectsStoredTogether([{ resource: note }, { resource: folded }]);
    const readBack = { ...written.resource, [link.MARKER]: { '@value': true } };
    const ctx = ctxWith(note);
    const doc = await link.embedLinkedObject(ctx, readBack, BASE);
    expect(doc.object).toEqual({ type: 'Note', content: 'hi', current: POST });
  });

  test('never expands more than one level: no self-reference and no cycle between activities', async () => {
    // A marker pointing at the activity itself: no read at all.
    const self = { ...stored, object: CREATE };
    const selfCtx = ctxWith(self);
    expect((await link.embedLinkedObject(selfCtx, self, BASE)).object).toBe(CREATE);
    expect(selfCtx.call).not.toHaveBeenCalled();
    // Two activities pointing at each other, read through the middleware: the nested read is not expanded.
    const other = 'https://remote.example/notes/2/activity';
    const a = { ...stored, object: other };
    const b = { ...stored, id: other, object: CREATE };
    const docs: Record<string, unknown> = { [CREATE]: a, [other]: b };
    const handler = link
      .InboxObjectLinkMiddleware({ baseUrl: BASE })
      .localAction(async (c: ReadCtx) => docs[c.params.resourceUri], { name: 'ldp.resource.get' });
    const reads: string[] = [];
    const ctx = {
      params: { resourceUri: CREATE, accept: 'application/ld+json' },
      meta: { webId: 'https://pod.example/bob', dataset: 'bob' },
      call: jest.fn(async (action: string, params: any, opts: any): Promise<unknown> => {
        reads.push(params.resourceUri);
        return handler({ params, meta: opts.meta, call: ctx.call });
      })
    };
    const doc = await handler(ctx);
    expect(reads).toEqual([other]);
    expect(doc.object).toMatchObject({ current: other, object: CREATE });
  });

  test('a collection page expands every linked activity, even though child meta is merged back (as Moleculer does)', async () => {
    const posts = [
      'https://remote.example/notes/1',
      'https://remote.example/notes/2',
      'https://remote.example/notes/3'
    ];
    const activities = posts.map((post, i) => ({ ...stored, id: `${post}/activity`, object: post, n: i }));
    const handler = link
      .InboxObjectLinkMiddleware({ baseUrl: BASE })
      .localAction(
        async (c: ReadCtx) =>
          activities.find(a => a.id === c.params.resourceUri) ?? { id: c.params.resourceUri, type: 'Note' },
        { name: 'ldp.resource.get' }
      );
    const meta = { webId: 'https://pod.example/bob', dataset: 'bob' };
    const ctx = {
      params: {},
      meta,
      call: jest.fn(async (action: string, params: any, opts: any): Promise<unknown> => {
        const child = { params, meta: { ...meta, ...opts.meta }, call: ctx.call };
        const result = await handler(child);
        Object.assign(meta, child.meta); // Moleculer's merge of the child's meta into the caller's
        return result;
      })
    };
    // The collection's dereference loop reads each activity in turn with the same context.
    const page = [];
    for (const activity of activities) {
      // eslint-disable-next-line no-await-in-loop -- one after another, as SemApps' collection get does
      page.push(await handler({ ...ctx, params: { resourceUri: activity.id, accept: 'application/ld+json' } }));
    }
    expect(page.map(doc => doc.object.current)).toEqual(posts);
    expect(meta).not.toHaveProperty(link.NESTED);
  });

  test('leaves unmarked documents untouched', async () => {
    const plain = { id: CREATE, type: 'Create', object: { type: 'Note', current: POST } };
    const ctx = ctxWith(null);
    expect(await link.embedLinkedObject(ctx, plain)).toBe(plain);
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('the middleware wraps ldp.resource.get only, and only for JSON reads', async () => {
    const mw = link.InboxObjectLinkMiddleware();
    const other = jest.fn();
    expect(mw.localAction(other, { name: 'ldp.resource.put' })).toBe(other);
    const handler = mw.localAction(async () => stored, { name: 'ldp.resource.get' });
    const turtle = ctxWith(null);
    turtle.params.accept = 'text/turtle';
    expect(await handler(turtle)).toBe(stored);
    const json = ctxWith({ id: POST, type: 'Note' });
    expect((await handler(json)).object).toEqual({ type: 'Note', current: POST });
  });
});
