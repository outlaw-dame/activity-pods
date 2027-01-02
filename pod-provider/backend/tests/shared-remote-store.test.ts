/**
 * One copy of a received post per provider: Pods keep a stub, the body is stored once, reads put it back.
 */
import type { Store as OxigraphStore, Term } from 'oxigraph';

const shared = require('../middlewares/shared-remote-store.mts');

// Moleculer call params, as the middleware sends them: JSON-LD resources and SPARQL.
type CallParams = Record<string, any>;
// A call the fake broker received.
interface BrokerCall {
  action: string;
  params: CallParams;
}
type BrokerFn = (action: string, params: CallParams) => Promise<unknown>;
// The context a wrapped action handler is called with.
interface HandlerCtx {
  params: CallParams;
  meta: Record<string, unknown>;
  call: BrokerFn;
}
// An RDF term and a row of the Pod export.
interface RdfTerm {
  termType?: string;
  value?: string;
}
interface ExportRow {
  s: RdfTerm;
  p: RdfTerm;
  o: RdfTerm;
}

const BASE = 'https://pod.example';
const POST = 'https://remote.example/notes/1';
const AUTHOR = 'https://remote.example/users/carol';
const CONTEXT = 'https://www.w3.org/ns/activitystreams';
const note = (extra = {}) => ({
  '@context': CONTEXT,
  id: POST,
  type: 'Note',
  attributedTo: AUTHOR,
  published: '2026-12-21T00:00:00Z',
  to: ['https://www.w3.org/ns/activitystreams#Public'],
  cc: [`${AUTHOR}/followers`],
  content: '<p>hello</p>',
  tag: [{ type: 'Hashtag', name: '#fedi' }],
  ...extra
});

const PUBLIC_IRI = 'https://www.w3.org/ns/activitystreams#Public';
/** The graph of the public version of POST that note() makes. */
const GRAPH = () => shared.bodyGraphOf(POST, shared.audienceKeyOf(note()));

/** A fake broker: records calls, answers provisioning, the shared CONSTRUCT and the frame. */
function fakeCall({
  sharedBody = null,
  provision = true
}: { sharedBody?: Record<string, unknown> | null; provision?: boolean } = {}) {
  const calls: BrokerCall[] = [];
  const call = jest.fn<Promise<unknown>, Parameters<BrokerFn>>(async (action, params) => {
    calls.push({ action, params });
    if (action === 'dataset-provisioning.ensureSecureDataset') {
      if (!provision) throw new Error('no admin');
      return { dataset: params.dataset };
    }
    if (action === 'triplestore.query') return sharedBody ? [{ '@id': POST }] : [];
    if (action === 'jsonld.context.get') return CONTEXT;
    if (action === 'jsonld.parser.frame') return sharedBody;
    if (action === 'jsonld.parser.toRDF') {
      // The post's content and its audience, as N-Quads, with the audience expanded as the RDF has it.
      const input = params.input;
      const lines = [`<${POST}> <https://www.w3.org/ns/activitystreams#content> "x" .`];
      for (const term of ['to', 'cc']) {
        for (const id of [].concat(input[term] ?? [])) {
          if (typeof id === 'string') lines.push(`<${POST}> <https://www.w3.org/ns/activitystreams#${term}> <${id}> .`);
        }
      }
      return lines.join('\n');
    }
    return undefined;
  });
  return { call, calls };
}

// Each shared write turns the body into triples, then replaces the old body with them in one update.
const writes = (calls: BrokerCall[]) =>
  calls.filter(c => c.action === 'jsonld.parser.toRDF').map(c => ({ params: { resource: c.params.input } }));

describe('which posts are shared', () => {
  test('a remote public or followers-only post is shared', () => {
    expect(shared.isShareable(note(), BASE)).toBe(true);
    expect(shared.isShareable(note({ to: [`${AUTHOR}/followers`], cc: [] }), BASE)).toBe(true);
    expect(shared.isShareable(note({ type: 'as:Article', to: ['as:Public'] }), BASE)).toBe(true);
  });

  test('direct messages, local posts, other types and odd ids keep their full copy', () => {
    expect(shared.isShareable(note({ to: ['https://pod.example/bob'], cc: [] }), BASE)).toBe(false);
    expect(shared.isShareable(note({ id: 'https://pod.example/bob/data/1' }), BASE)).toBe(false);
    expect(shared.isShareable(note({ type: 'mls:PrivateMessage' }), BASE)).toBe(false);
    expect(shared.isShareable(note({ type: 'Person' }), BASE)).toBe(false);
    expect(shared.isShareable(note({ id: 'https://remote.example/a b' }), BASE)).toBe(false);
  });

  test("an inline collection stays in the body only, so it isn't stored twice", () => {
    const replies = { type: 'Collection', first: { type: 'CollectionPage', items: [] } };
    const stub = shared.stubOf(
      note({ replies, likes: `${POST}/likes`, cc: [`${AUTHOR}/followers`, { type: 'Mention' }] })
    );
    expect(stub).not.toHaveProperty('replies');
    expect(stub.likes).toBe(`${POST}/likes`);
    expect(stub.cc).toEqual([`${AUTHOR}/followers`]);
    expect(shared.stubOf(note({ replies: { id: `${POST}/replies`, type: 'Collection' } })).replies).toEqual({
      id: `${POST}/replies`,
      type: 'Collection'
    });
  });

  test('the stub keeps what Pod-local queries read, not the body', () => {
    const stub = shared.stubOf(note());
    expect(stub).toMatchObject({ id: POST, type: 'Note', attributedTo: AUTHOR, published: '2026-12-21T00:00:00Z' });
    expect(stub.to).toEqual(note().to);
    expect(stub['@context']).toBe(CONTEXT);
    expect(stub).not.toHaveProperty('content');
    expect(stub).not.toHaveProperty('tag');
    expect(shared.graphOfStub(stub)).toBe(GRAPH());
  });
});

describe('writing a received post', () => {
  const middleware = () => shared.SharedRemoteStoreMiddleware({ baseUrl: BASE, state: shared.newState() });
  const store = (
    mw: ReturnType<typeof middleware>,
    next = jest.fn(async (ctx: HandlerCtx) => ctx.params.resource)
  ) => ({
    handler: mw.localAction(next, { name: 'ldp.remote.store' }),
    next
  });

  test('the body is written once for every recipient Pod, and each Pod gets the stub', async () => {
    const mw = middleware();
    const { handler, next } = store(mw);
    const { call, calls } = fakeCall();
    for (const dataset of ['bob', 'dana', 'erin']) {
      await handler({ params: { resource: note(), webId: `${BASE}/${dataset}`, dataset }, meta: {}, call });
    }
    expect(writes(calls)).toHaveLength(1);
    expect(writes(calls)[0]!.params.resource.content).toBe('<p>hello</p>');
    for (const [ctx] of next.mock.calls) {
      expect(ctx.params.resource).not.toHaveProperty('content');
      expect(shared.graphOfStub(ctx.params.resource)).toBe(GRAPH());
    }
    expect(calls.filter(c => c.action === 'dataset-provisioning.ensureSecureDataset')).toHaveLength(1);
  });

  test('an edit rewrites the shared copy once', async () => {
    const mw = middleware();
    const { handler } = store(mw);
    const { call, calls } = fakeCall();
    await handler({ params: { resource: note(), dataset: 'bob' }, meta: {}, call });
    await handler({ params: { resource: note({ content: 'v2' }), dataset: 'bob' }, meta: {}, call });
    await handler({ params: { resource: note({ content: 'v2' }), dataset: 'dana' }, meta: {}, call });
    expect(writes(calls).map(c => c.params.resource.content)).toEqual(['<p>hello</p>', 'v2']);
    const bodyDeletes = calls.filter(
      c =>
        c.action === 'triplestore.update' &&
        c.params.dataset === shared.SHARED_DATASET &&
        !c.params.query.includes(shared.LAST_OPENED)
    );
    expect(bodyDeletes).toHaveLength(2);
  });

  test('an edit replaces the old body in one update, prepared before anything is removed', async () => {
    const { handler } = store(middleware());
    const { call, calls } = fakeCall();
    await handler({ params: { resource: note(), dataset: 'bob' }, meta: {}, call });
    const replace = calls.filter(
      c => c.action === 'triplestore.update' && c.params.query.includes(`DELETE { GRAPH <${GRAPH()}>`)
    );
    expect(replace).toHaveLength(1);
    expect(replace[0]!.params.query).toContain(`DELETE { GRAPH <${GRAPH()}> { ?s ?p ?o } }`);
    expect(replace[0]!.params.query).toContain(`INSERT { GRAPH <${GRAPH()}> {`);
    const failing = fakeCall();
    failing.call.mockImplementation(async (action, params) => {
      failing.calls.push({ action, params });
      if (action === 'dataset-provisioning.ensureSecureDataset') return {};
      if (action === 'jsonld.parser.toRDF') throw new Error('bad body');
      return undefined;
    });
    const { handler: other, next } = store(middleware());
    await other({ params: { resource: note({ content: 'v3' }), dataset: 'bob' }, meta: {}, call: failing.call });
    expect(failing.calls.filter(c => c.action === 'triplestore.update')).toHaveLength(0);
    expect(next.mock.calls[0]![0].params.resource.content).toBe('v3'); // this Pod keeps a full copy instead
  });

  test('a direct message keeps its full copy, and loses a marker its sender put on it', async () => {
    const { handler, next } = store(middleware());
    const { call, calls } = fakeCall();
    const dm = note({ to: [`${BASE}/bob`], cc: [], [shared.MARKER]: true });
    await handler({ params: { resource: dm, dataset: 'bob' }, meta: {}, call });
    expect(writes(calls)).toHaveLength(0);
    const written = next.mock.calls[0]![0].params.resource;
    expect(written.content).toBe('<p>hello</p>');
    expect(written).not.toHaveProperty(shared.MARKER);
  });

  test('mirror-graph writes, writes to the shared dataset and the off switch are left alone', async () => {
    const { handler } = store(middleware());
    const { call, calls } = fakeCall();
    await handler({ params: { resource: note(), dataset: 'bob', mirrorGraph: true }, meta: {}, call });
    await handler({ params: { resource: note(), dataset: shared.SHARED_DATASET }, meta: {}, call });
    process.env[shared.ENV] = 'false';
    try {
      await handler({ params: { resource: note(), dataset: 'bob' }, meta: {}, call });
    } finally {
      delete process.env[shared.ENV];
    }
    expect(writes(calls)).toHaveLength(0);
  });

  test('without a shared dataset the Pod keeps the full copy', async () => {
    const { handler, next } = store(middleware());
    const { call } = fakeCall({ provision: false });
    await handler({ params: { resource: note(), dataset: 'bob' }, meta: {}, call });
    expect(next.mock.calls[0]![0].params.resource.content).toBe('<p>hello</p>');
  });

  test('the merged write stubs the post and leaves its activity as it is', async () => {
    const next = jest.fn<Promise<{ handled: boolean }>, [ctx: HandlerCtx]>(async () => ({ handled: true }));
    const handler = middleware().localAction(next, { name: 'apdm.local-write.storeAndLinkMany' });
    const { call, calls } = fakeCall();
    const create = { id: `${POST}/activity`, type: 'Create', actor: AUTHOR, object: POST };
    await handler({ params: { dataset: 'bob', items: [{ resource: note() }, { resource: create }] }, meta: {}, call });
    const [items] = [next.mock.calls[0]![0].params.items];
    expect(items[0].resource).not.toHaveProperty('content');
    expect(items[1].resource).toBe(create);
    expect(writes(calls)).toHaveLength(1);
  });
});

describe('reading a stub', () => {
  const stub = shared.stubOf(note());
  const body = { '@context': CONTEXT, id: POST, type: 'Note', content: '<p>hello</p>', attributedTo: AUTHOR };
  const getStored = (result = stub) =>
    shared
      .SharedRemoteStoreMiddleware({ baseUrl: BASE, state: shared.newState() })
      .localAction(async () => result, { name: 'ldp.remote.getStored' });

  test('the shared body comes back under the stub, without the marker', async () => {
    const { call } = fakeCall({ sharedBody: body });
    const doc = await getStored()({ params: { resourceUri: POST }, meta: { dataset: 'bob' }, call });
    expect(doc.content).toBe('<p>hello</p>');
    expect(doc.published).toBe('2026-12-21T00:00:00Z');
    expect(doc).not.toHaveProperty(shared.MARKER);
  });

  test("the read takes everything in the post's own graph, and nothing outside it", async () => {
    const { call, calls } = fakeCall({ sharedBody: body });
    await getStored()({ params: { resourceUri: POST }, meta: { dataset: 'bob' }, call });
    const { query } = calls.find(
      c => c.action === 'triplestore.query' && c.params.query.startsWith('CONSTRUCT')
    )!.params;
    expect(query).toBe(
      `CONSTRUCT { ?s ?p ?o } WHERE { GRAPH <${shared.META_GRAPH}> { <${GRAPH()}> <${shared.BODY_OF}> <${POST}> } GRAPH <${GRAPH()}> { ?s ?p ?o } }`
    );
  });

  test('a stub with no shared body is not found, so the read goes to the origin', async () => {
    const { call } = fakeCall();
    await expect(getStored()({ params: { resourceUri: POST }, meta: { dataset: 'bob' }, call })).rejects.toMatchObject({
      code: 404
    });
  });

  test('a full copy is returned as it is, with no shared read', async () => {
    const { call } = fakeCall();
    const full = note();
    expect(await getStored(full)({ params: { resourceUri: POST }, meta: {}, call })).toBe(full);
    // Only the once-per-process read of the posts moderators took down; no body is read.
    expect(
      call.mock.calls.map(([action, params]) => (action === 'triplestore.query' ? params.query.split(' ')[0] : action))
    ).toEqual(['dataset-provisioning.ensureSecureDataset', 'SELECT']);
  });

  test("a Pod deleting its copy reads the stub alone, and the flag doesn't outlive the delete", async () => {
    const mw = shared.SharedRemoteStoreMiddleware({ baseUrl: BASE, state: shared.newState() });
    const getStoredHandler = mw.localAction(async () => stub, { name: 'ldp.remote.getStored' });
    const { call: base } = fakeCall();
    const meta = { dataset: 'bob' };
    let seen;
    const del = mw.localAction(
      async (ctx: HandlerCtx) => {
        const child = { params: { resourceUri: POST }, meta: { ...ctx.meta }, call: base };
        seen = await getStoredHandler(child);
        Object.assign(ctx.meta, child.meta); // Moleculer's merge of the child's meta into the caller's
        return { resourceUri: POST };
      },
      { name: 'ldp.remote.delete' }
    );
    await del({ params: { resourceUri: POST }, meta, call: base });
    expect(seen).not.toHaveProperty(shared.MARKER);
    expect(meta).not.toHaveProperty(shared.STUB_ONLY);
  });
});

describe("a Delete from the post's server", () => {
  // processInbox: once per received activity, for every recipient, from the inbox and from the batched delivery.
  const inboxPost = (mw: ReturnType<typeof shared.SharedRemoteStoreMiddleware>) => {
    const handler = mw.localAction(async () => undefined, { name: 'activitypub.side-effects.processInbox' });
    return ({
      params: { collectionUri, ...activity },
      ...rest
    }: Omit<HandlerCtx, 'params'> & { params: { collectionUri?: string; [key: string]: unknown } }) =>
      handler({ params: { activity, recipients: [collectionUri] }, ...rest });
  };
  const sharedDeletes = (calls: BrokerCall[]) =>
    calls.filter(
      c =>
        c.action === 'triplestore.update' &&
        c.params.dataset === shared.SHARED_DATASET &&
        !c.params.query.includes(shared.LAST_OPENED)
    );

  test('removes the shared copy once, however many Pods it reaches', async () => {
    const handler = inboxPost(shared.SharedRemoteStoreMiddleware({ baseUrl: BASE, state: shared.newState() }));
    const { call, calls } = fakeCall();
    const activity = { type: 'Delete', actor: AUTHOR, object: { id: POST, type: 'Tombstone' } };
    await handler({ params: { collectionUri: `${BASE}/bob/inbox`, ...activity }, meta: {}, call });
    await handler({ params: { collectionUri: `${BASE}/dana/inbox`, ...activity }, meta: {}, call });
    expect(sharedDeletes(calls)).toHaveLength(1);
    expect(sharedDeletes(calls)[0]!.params.query).toBe(shared.deleteBodiesUpdate(POST));
    expect(sharedDeletes(calls)[0]!.params.query).toContain(`?g <${shared.BODY_OF}> <${POST}>`);
  });

  test('ignores a Delete from another server, and an actor deleting itself', async () => {
    const handler = inboxPost(shared.SharedRemoteStoreMiddleware({ baseUrl: BASE, state: shared.newState() }));
    const { call, calls } = fakeCall();
    await handler({ params: { type: 'Delete', actor: 'https://elsewhere.example/u/x', object: POST }, meta: {}, call });
    await handler({ params: { type: 'Delete', actor: AUTHOR, object: AUTHOR }, meta: {}, call });
    await handler({ params: { type: 'Delete', actor: `${BASE}/bob`, object: `${BASE}/bob/data/1` }, meta: {}, call });
    expect(sharedDeletes(calls)).toHaveLength(0);
  });
});

describe('the Pod export', () => {
  const term = (termType: string, value: string) => ({ termType, value });
  test('fills each stub in with its shared body and drops the markers', async () => {
    const rows = [
      { s: term('NamedNode', POST), p: term('NamedNode', shared.MARKER), o: term('Literal', 'true') },
      {
        s: term('NamedNode', POST),
        p: term('NamedNode', 'https://www.w3.org/ns/activitystreams#published'),
        o: term('Literal', 'x')
      },
      {
        s: term('NamedNode', POST),
        p: term('NamedNode', 'https://www.w3.org/ns/activitystreams#to'),
        o: term('NamedNode', PUBLIC_IRI)
      },
      {
        s: term('NamedNode', POST),
        p: term('NamedNode', 'https://www.w3.org/ns/activitystreams#cc'),
        o: term('NamedNode', `${AUTHOR}/followers`)
      }
    ];
    const bodyRow = {
      s: term('NamedNode', POST),
      p: term('NamedNode', 'https://www.w3.org/ns/activitystreams#content'),
      o: term('Literal', 'hi')
    };
    const call = jest.fn<Promise<ExportRow[]>, Parameters<BrokerFn>>(async () => [bodyRow]);
    const out = await shared.fillSharedBodies(call, rows);
    expect(out).toEqual([rows[1], rows[2], rows[3], bodyRow]);
    // The stub's own audience names the version: the same graph its write used.
    expect(call.mock.calls[0]![1].query).toContain(`<${GRAPH()}>`);
  });

  test('the export reads only the graphs of the posts the Pod holds stubs for', async () => {
    const call = jest.fn<Promise<ExportRow[]>, Parameters<BrokerFn>>(async () => []);
    await shared.sharedRowsFor(call, [
      { graph: GRAPH(), post: POST },
      { graph: 'https://not-a-body-graph.example/', post: POST }
    ]);
    const { query } = call.mock.calls[0]![1];
    expect(query).toContain(`VALUES (?g ?post) { (<${GRAPH()}> <${POST}>) }`);
    expect(query).toContain(`GRAPH <${shared.META_GRAPH}> { ?g <${shared.BODY_OF}> ?post }`);
    expect(query).toContain('GRAPH ?g { ?s ?p ?o }');
  });

  test('a large dump goes through without spreading it into a call', async () => {
    const call = jest.fn();
    const row = { s: { termType: 'NamedNode', value: POST }, p: { termType: 'NamedNode', value: 'x' }, o: {} };
    const rows = new Array(300000).fill(row);
    expect(await shared.fillSharedBodies(call, rows)).toHaveLength(300000);
  });

  test('a stub whose body is gone keeps its marker, so a read after a restore goes to the origin', async () => {
    const other = 'https://remote.example/notes/2';
    const rows = [
      { s: term('NamedNode', POST), p: term('NamedNode', shared.MARKER), o: term('Literal', 'true') },
      { s: term('NamedNode', other), p: term('NamedNode', shared.MARKER), o: term('Literal', 'true') }
    ];
    const bodyRow = {
      s: term('NamedNode', POST),
      p: term('NamedNode', 'https://www.w3.org/ns/activitystreams#content'),
      o: term('Literal', 'hi')
    };
    const out = await shared.fillSharedBodies(
      jest.fn(async () => [bodyRow]),
      rows
    );
    expect(out).toEqual([rows[1], bodyRow]);
  });

  test('an export whose shared bodies cannot be read fails rather than lose them', async () => {
    const rows = [
      { s: { termType: 'NamedNode', value: POST }, p: { termType: 'NamedNode', value: shared.MARKER }, o: {} }
    ];
    const call = jest.fn(async () => {
      throw new Error('store down');
    });
    await expect(shared.fillSharedBodies(call, rows)).rejects.toThrow('store down');
  });

  test('a dump without stubs is left as it is', async () => {
    const call = jest.fn();
    const rows = [{ s: { termType: 'NamedNode', value: POST }, p: { termType: 'NamedNode', value: 'x' }, o: {} }];
    expect(await shared.fillSharedBodies(call, rows)).toEqual(rows);
    expect(call).not.toHaveBeenCalled();
  });
});

describe('what keeps a thread from being pruned', () => {
  const updates = (calls: BrokerCall[]) =>
    calls.filter(c => c.action === 'triplestore.update' && c.params.dataset === shared.SHARED_DATASET);

  test('a new or edited shared copy is dated as opened now', async () => {
    const handler = shared
      .SharedRemoteStoreMiddleware({ baseUrl: BASE, state: shared.newState() })
      .localAction(async (ctx: HandlerCtx) => ctx.params.resource, { name: 'ldp.remote.store' });
    const { call, calls } = fakeCall();
    await handler({ params: { resource: note(), dataset: 'bob' }, meta: {}, call });
    expect(updates(calls).some(c => c.params.query.includes(shared.LAST_OPENED))).toBe(true);
  });

  test('reading a post dates it, at most twice a day', async () => {
    const state = shared.newState();
    const { call, calls } = fakeCall({ sharedBody: { '@context': CONTEXT, id: POST, type: 'Note', content: 'x' } });
    const ctx = { params: { resourceUri: POST }, meta: { dataset: 'bob' }, call };
    await shared.completeRead(ctx, shared.stubOf(note()), state);
    await shared.completeRead(ctx, shared.stubOf(note()), state);
    await new Promise(resolve => setImmediate(resolve));
    expect(updates(calls).filter(c => c.params.query.includes(shared.LAST_OPENED))).toHaveLength(1);
  });

  test("an outgoing like, boost, pin, reply or quote marks the post it's about", () => {
    const actor = `${BASE}/bob`;
    expect(shared.interactedWith({ type: 'Like', actor, object: POST })).toEqual([POST]);
    expect(shared.interactedWith({ type: 'Announce', actor, object: { id: POST } })).toEqual([POST]);
    expect(shared.interactedWith({ type: 'Add', actor, object: POST, target: `${actor}/featured` })).toEqual([POST]);
    expect(shared.interactedWith({ type: 'Create', actor, object: { type: 'Note', inReplyTo: POST } })).toEqual([POST]);
    expect(
      shared.interactedWith({
        type: 'Create',
        actor,
        object: { type: 'Note', quote: 'https://remote.example/notes/2' }
      })
    ).toEqual(['https://remote.example/notes/2']);
    expect(shared.interactedWith({ type: 'Follow', actor, object: AUTHOR })).toEqual([]);
    // Every quote form the quote code accepts.
    for (const key of [
      'https://w3id.org/fep/044f#quote',
      'http://fedibird.com/ns#quoteUri',
      '_misskey_quote',
      'quoteUrl'
    ]) {
      expect(shared.interactedWith({ type: 'Create', actor, object: { type: 'Note', [key]: POST } })).toEqual([POST]);
    }
    // A bare object posted by a client counts as its own Create.
    expect(shared.interactedWith({ type: 'Note', attributedTo: actor, inReplyTo: POST })).toEqual([POST]);
    expect(shared.interactedWith({ type: 'Note', attributedTo: actor, content: 'hi' })).toEqual([]);
  });

  test('the mark is written after the outbox post, and bookmarks mark too', async () => {
    const mw = shared.SharedRemoteStoreMiddleware({ baseUrl: BASE, state: shared.newState() });
    const { call, calls } = fakeCall();
    await mw.localAction(async () => 'sent', { name: 'activitypub.outbox.post' })({
      params: { type: 'Like', actor: `${BASE}/bob`, object: POST },
      meta: {},
      call
    });
    await mw.localAction(async () => 'ok', { name: 'activitypub.bookmarks.add' })({
      params: { actorUri: `${BASE}/bob`, uri: POST },
      meta: {},
      call
    });
    const marks = updates(calls).filter(c => c.params.query.includes(shared.KEPT));
    expect(marks).toHaveLength(2);
    expect(marks[0]!.params.query).toContain(`<${POST}>`);
    expect(marks[0]!.params.query).toContain('INSERT DATA'); // kept even before the post's body is in the shared store
  });

  test('an emoji reaction keeps the post, under any of its names', () => {
    const actor = `${BASE}/bob`;
    for (const type of ['EmojiReact', 'litepub:EmojiReact', 'http://litepub.social/ns#EmojiReact']) {
      expect(shared.interactedWith({ type, actor, object: POST, content: '🔥' })).toEqual([POST]);
    }
  });
});

describe('opening a pruned post', () => {
  test('fetches it from its origin as the user, stores it again and shows it', async () => {
    const { call, calls } = fakeCall();
    const origin = note({ content: 'from origin' });
    call.mockImplementation(async (action, params) => {
      calls.push({ action, params });
      if (action === 'ldp.remote.getNetwork') return origin;
      if (action === 'triplestore.query') return [];
      return undefined;
    });
    const doc = await shared.completeRead(
      { params: { resourceUri: POST, webId: `${BASE}/bob` }, meta: { dataset: 'bob' }, call },
      shared.stubOf(note()),
      shared.newState()
    );
    expect(doc.content).toBe('from origin');
    expect(calls.find(c => c.action === 'ldp.remote.getNetwork')!.params.webId).toBe(`${BASE}/bob`);
    expect(calls.find(c => c.action === 'ldp.remote.store')!.params).toMatchObject({
      resource: origin,
      dataset: 'bob'
    });
  });

  test('a post gone from its origin stays not found', async () => {
    const call = jest.fn(async (action: string) => {
      if (action === 'ldp.remote.getNetwork') return { id: POST, type: 'Tombstone' };
      return [];
    });
    await expect(
      shared.completeRead(
        { params: { resourceUri: POST }, meta: { dataset: 'bob' }, call },
        shared.stubOf(note()),
        shared.newState()
      )
    ).rejects.toMatchObject({ code: 404 });
  });
});

describe('the shared store queries, run on Oxigraph', () => {
  const oxigraph = require('oxigraph');
  const AS_ = 'https://www.w3.org/ns/activitystreams#';
  const XSD = 'http://www.w3.org/2001/XMLSchema#dateTime';
  const body = (content: string, updated: string) =>
    [
      `<${POST}> <${AS_}content> "${content}" .`,
      `<${POST}> <${AS_}updated> "${updated}"^^<${XSD}> .`,
      `<${POST}> <${AS_}tag> _:t .`,
      '_:t <http://e/x> "y" .'
    ].join('\n');
  const contentOf = (store: OxigraphStore) =>
    [
      ...(store.query(`SELECT ?c WHERE { GRAPH <${GRAPH()}> { <${POST}> <${AS_}content> ?c } }`) as Map<string, Term>[])
    ].map(b => b.get('c')!.value);

  test('an older version never replaces a newer one, and a newer one replaces it once', () => {
    const store = new oxigraph.Store();
    store.update(
      shared.replaceUnlessNewerUpdate(POST, body('v2', '2026-12-02T00:00:00.000Z'), '2026-12-02T00:00:00.000Z', GRAPH())
    );
    store.update(
      shared.replaceUnlessNewerUpdate(POST, body('v1', '2026-12-01T00:00:00.000Z'), '2026-12-01T00:00:00.000Z', GRAPH())
    );
    expect(contentOf(store)).toEqual(['v2']);
    store.update(
      shared.replaceUnlessNewerUpdate(POST, body('v3', '2026-12-03T00:00:00.000Z'), '2026-12-03T00:00:00.000Z', GRAPH())
    );
    expect(contentOf(store)).toEqual(['v3']);
    expect(store.size).toBe(5); // the body with one tag blank node, never two, and the graph's owner record
    store.update(
      shared.replaceUnlessNewerUpdate(
        POST,
        body('v3b', '2026-12-03T00:00:00.000Z'),
        '2026-12-03T00:00:00.000Z',
        GRAPH()
      )
    );
    expect(contentOf(store)).toEqual(['v3b']); // the same version again replaces it (a redelivery)
    store.update(shared.replaceUnlessNewerUpdate(POST, `<${POST}> <${AS_}content> "undated" .`, null, GRAPH()));
    expect(contentOf(store)).toEqual(['v3b']); // an undated copy never replaces a dated one
  });

  test("the export and the read reach only the post's own graph, not one it links to", async () => {
    const store = new oxigraph.Store();
    const priv = `${POST}/private`;
    store.update(
      shared.replaceUnlessNewerUpdate(
        POST,
        `<${POST}> <${AS_}content> "public" .\n<${POST}> <${AS_}attachment> <${priv}> .`,
        null,
        GRAPH()
      )
    );
    store.update(
      shared.replaceUnlessNewerUpdate(
        priv,
        `<${priv}> <${AS_}content> "followers only" .`,
        null,
        shared.bodyGraphOf(priv, '')
      )
    );
    const call = async (action: string, params: { query: string }) => {
      const answer = store.query(params.query);
      return [...answer].map(b =>
        Object.fromEntries([...b.entries()].map(([k, v]) => [k, { termType: v.termType, value: v.value }]))
      );
    };
    const rows = await shared.sharedRowsFor(call, [{ graph: GRAPH(), post: POST }]);
    expect(rows.map((r: ExportRow) => r.o.value).sort()).toEqual([priv, 'public']);
    const { call: fake, calls } = fakeCall({ sharedBody: { id: POST, type: 'Note', content: 'x' } });
    await shared.readShared({ params: {}, meta: {}, call: fake }, POST, undefined, GRAPH());
    const quads = store.query(calls.find(c => c.action === 'triplestore.query')!.params.query);
    expect([...quads].map(q => q.object.value).sort()).toEqual([priv, 'public']);
  });
});

describe("a marker a sender wrote can't reach another post's body", () => {
  const oxigraph = require('oxigraph');
  const AS_ = 'https://www.w3.org/ns/activitystreams#';
  const toRows = (answer: Iterable<Map<string, { termType: string; value: string }>>) =>
    [...answer].map(b =>
      Object.fromEntries([...b.entries()].map(([k, v]) => [k, { termType: v.termType, value: v.value }]))
    );
  test("an aliased marker on the sender's own object pointing at another post's graph exports and reads nothing of it", async () => {
    const store = new oxigraph.Store();
    // Bob's followers-only post, stored for another Pod.
    const secret = 'https://remote.example/notes/secret';
    const secretGraph = shared.bodyGraphOf(secret, `${AUTHOR}/followers`);
    store.update(
      shared.replaceUnlessNewerUpdate(secret, `<${secret}> <${AS_}content> "followers only" .`, null, secretGraph)
    );
    // The attacker's own object, in the attacker's Pod, carries a marker (written under an alias) naming Bob's graph.
    const own = 'https://evil.example/objects/1';
    const call = async (action: string, params: { query: string }) => toRows(store.query(params.query));
    const dump = [
      {
        s: { termType: 'NamedNode', value: own },
        p: { termType: 'NamedNode', value: shared.MARKER },
        o: { termType: 'NamedNode', value: secretGraph }
      }
    ];
    const out = await shared.fillSharedBodies(call, dump);
    expect(out.map((r: ExportRow) => r.o.value)).not.toContain('followers only');
    expect(out).toEqual(dump);
    // The read of the same stub finds nothing either.
    const { call: fake, calls } = fakeCall();
    await shared.readShared({ params: {}, meta: {}, call: fake }, own, undefined, secretGraph);
    const query = calls.find(c => c.action === 'triplestore.query')!.params.query;
    expect([...store.query(query)]).toHaveLength(0);
    // Bob's own stub still gets the body.
    const rows = await shared.sharedRowsFor(call, [{ graph: secretGraph, post: secret }]);
    expect(rows.map((r: ExportRow) => r.o.value)).toEqual(['followers only']);
  });
});

describe('a version for a narrower audience', () => {
  const oxigraph = require('oxigraph');
  const AS_ = 'https://www.w3.org/ns/activitystreams#';
  test('an edit that narrows a public post to followers never reaches a Pod that only got the public version', () => {
    const store = new oxigraph.Store();
    const followersOnly = note({
      to: [`${AUTHOR}/followers`],
      cc: [],
      updated: '2026-12-22T00:00:00Z',
      content: 'only followers'
    });
    const publicGraph = GRAPH();
    const narrowGraph = shared.bodyGraphOf(POST, shared.audienceKeyOf(followersOnly));
    expect(narrowGraph).not.toBe(publicGraph);
    store.update(
      shared.replaceUnlessNewerUpdate(
        POST,
        `<${POST}> <${AS_}content> "public" .`,
        '2026-12-21T00:00:00.000Z',
        publicGraph
      )
    );
    store.update(
      shared.replaceUnlessNewerUpdate(
        POST,
        `<${POST}> <${AS_}content> "only followers" .`,
        '2026-12-22T00:00:00.000Z',
        narrowGraph
      )
    );
    const read = (graph: string) =>
      [...store.query(`SELECT ?c WHERE { GRAPH <${graph}> { ?s <${AS_}content> ?c } }`)].map(b => b.get('c').value);
    // A non-follower's stub still says public, so it reads the public graph.
    expect(read(shared.bodyGraphOf(POST, shared.audienceKeyOf(shared.stubOf(note()))))).toEqual(['public']);
    expect(read(shared.bodyGraphOf(POST, shared.audienceKeyOf(shared.stubOf(followersOnly))))).toEqual([
      'only followers'
    ]);
    store.update(
      `INSERT DATA { GRAPH <${shared.META_GRAPH}> { <${POST}> <${shared.LAST_OPENED}> "2026-12-22T00:00:00Z" . <${POST}> <${shared.KEPT}> true } }`
    );
    store.update(shared.deleteBodiesUpdate(POST));
    expect(store.size).toBe(0); // a Delete removes every version, the records of them, and the post's dates and marks
  });

  test("the stub keeps the post's dates and links from its RDF, whatever its context calls them", () => {
    const AS_ = 'https://www.w3.org/ns/activitystreams#';
    const nquads = [
      `<${POST}> <${AS_}published> "2026-12-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .`,
      `<${POST}> <${AS_}inReplyTo> <https://remote.example/notes/0> .`,
      `<${POST}> <${AS_}content> "not in the stub" .`,
      `<${POST}> <${AS_}replies> _:b0 .`,
      `<${POST}> <${AS_}context> "say \\"hi\\"\\u00e9"@en .`,
      `<https://remote.example/other> <${AS_}published> "2027-01-01T00:00:00Z" .`
    ].join('\n');
    expect(shared.stubFieldsOfNquads(nquads, POST)).toEqual({
      [`${AS_}published`]: [{ '@value': '2026-12-01T00:00:00Z', '@type': 'http://www.w3.org/2001/XMLSchema#dateTime' }],
      [`${AS_}inReplyTo`]: [{ '@id': 'https://remote.example/notes/0' }],
      [`${AS_}context`]: [{ '@value': 'say "hi"\u00e9', '@language': 'en' }]
    });
  });

  test('a post that aliases its publication date still gets it in the stub', async () => {
    const AS_ = 'https://www.w3.org/ns/activitystreams#';
    const { call } = fakeCall();
    const rdf = call.getMockImplementation()!;
    call.mockImplementation(async (action, params) => {
      if (action === 'jsonld.parser.toRDF') {
        return [
          await rdf(action, params),
          `<${POST}> <${AS_}published> "2026-12-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .`
        ].join('\n');
      }
      return rdf(action, params);
    });
    const { published, ...rest } = note();
    const stub = await shared.shareAndStub(
      { params: {}, meta: {}, call },
      shared.newState(),
      { ...rest, createdAt: published },
      BASE
    );
    expect(stub).not.toHaveProperty('createdAt');
    expect(stub[`${AS_}published`]).toEqual([
      { '@value': '2026-12-01T00:00:00Z', '@type': 'http://www.w3.org/2001/XMLSchema#dateTime' }
    ]);
  });

  test('the edit date comes from the RDF, whatever the post calls it', () => {
    const AS_ = 'https://www.w3.org/ns/activitystreams#';
    const nquads = [
      `<${POST}> <${AS_}published> "2026-12-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .`,
      `<${POST}> <${AS_}updated> "2026-12-05T10:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .`,
      `<https://remote.example/other> <${AS_}updated> "2027-01-01T00:00:00Z" .`
    ].join('\n');
    // A context that aliases as:updated (here "modified") still yields the edit date, not the publication date.
    expect(shared.versionOfNquads(nquads, POST)).toBe('2026-12-05T10:00:00.000Z');
    expect(shared.versionOfNquads(nquads.split('\n')[0], POST)).toBe('2026-12-01T00:00:00.000Z');
    expect(shared.versionOfNquads(`<${POST}> <${AS_}content> "x" .`, POST)).toBeNull();
  });

  test('the shared write compares the RDF edit date, not the JSON field', async () => {
    const AS_ = 'https://www.w3.org/ns/activitystreams#';
    const { call, calls } = fakeCall();
    const rdf = call.getMockImplementation()!;
    call.mockImplementation(async (action, params) => {
      if (action === 'jsonld.parser.toRDF') {
        return [await rdf(action, params), `<${POST}> <${AS_}updated> "2026-12-05T10:00:00Z" .`].join('\n');
      }
      return rdf(action, params);
    });
    const ctx = { params: {}, meta: {}, call };
    await shared.writeShared(ctx, shared.newState(), note({ modified: '2026-12-05T10:00:00Z' }));
    const update = calls.find(c => c.action === 'triplestore.update' && c.params.dataset === shared.SHARED_DATASET);
    expect(update!.params.query).toContain('"2026-12-05T10:00:00.000Z"');
  });

  test('the graph comes from the RDF: a compact audience IRI names the same graph as the expanded one', () => {
    const followers = `${AUTHOR}/followers`;
    const nquads = [
      `<${POST}> <https://www.w3.org/ns/activitystreams#cc> <${followers}> .`,
      `<${POST}> <https://www.w3.org/ns/activitystreams#to> <${PUBLIC_IRI}> .`
    ].join('\n');
    expect(shared.bodyGraphOf(POST, shared.audienceKeyOfNquads(nquads, POST))).toBe(GRAPH());
    expect(shared.graphOfStub({ id: POST, [shared.MARKER]: { id: GRAPH() } })).toBe(GRAPH());
    expect(shared.graphOfStub({ id: POST, [shared.MARKER]: true })).toBeNull();
  });

  test('the audience key reads the same from a received post, its stub, and its exported rows', () => {
    expect(shared.audienceKeyOf(note())).toBe(shared.audienceKeyOf(shared.stubOf(note())));
    expect(shared.audienceKeyOf(note({ to: ['as:Public'] }))).toBe(shared.audienceKeyOf(note({ to: [PUBLIC_IRI] })));
  });
});

describe('posts the moderators took down', () => {
  const removedCall = (removed: string[] = []) => {
    const calls: BrokerCall[] = [];
    const call = jest.fn(async (action: string, params: CallParams) => {
      calls.push({ action, params });
      if (action === 'dataset-provisioning.ensureSecureDataset') return { dataset: params.dataset };
      if (action === 'triplestore.query') return removed.map(u => ({ u: { termType: 'NamedNode', value: u } }));
      return undefined;
    });
    return { call, calls };
  };

  test('taking a post down removes its shared bodies and marks it for good, in one update', async () => {
    const state = shared.newState();
    const { call, calls } = removedCall();
    await shared.removeByModerator({ params: {}, meta: {}, call }, state, POST, 'post-takedown:01');
    const update = calls.find(c => c.action === 'triplestore.update')!.params.query;
    expect(update).toContain(shared.deleteBodiesUpdate(POST));
    expect(update).toContain(
      `INSERT DATA { GRAPH <${shared.META_GRAPH}> { <${POST}> <${shared.REMOVED_BY_MODERATOR}> "post-takedown:01" } }`
    );
    expect((await shared.removedPosts({ params: {}, meta: {}, call }, state)).has(POST)).toBe(true);
    await expect(
      shared.removeByModerator({ params: {}, meta: {}, call }, state, 'not a uri', 'x')
    ).rejects.toMatchObject({ code: 400 });
  });

  test('its author deleting it does not undo that, and it leaves the cache at once', async () => {
    const oxigraph = require('oxigraph');
    const store = new oxigraph.Store();
    const { call } = removedCall();
    const cacher = { clean: jest.fn(async () => undefined) };
    await shared.removeByModerator({ params: {}, meta: {}, call, broker: { cacher } }, shared.newState(), POST, 'x');
    expect(cacher.clean).toHaveBeenCalled();
    store.update(
      `INSERT DATA { GRAPH <${shared.META_GRAPH}> { <${POST}> <${shared.REMOVED_BY_MODERATOR}> "x" ; <${shared.KEPT}> true } }`
    );
    store.update(shared.deleteBodiesUpdate(POST));
    const left = (p: string) => store.query(`ASK { GRAPH <${shared.META_GRAPH}> { <${POST}> <${p}> ?o } }`);
    expect([left(shared.REMOVED_BY_MODERATOR), left(shared.KEPT)]).toEqual([true, false]);
  });

  test('no Pod reads a stored copy of it again, a stub or its own full copy', async () => {
    const { call } = removedCall([POST]);
    const read = (result: unknown) =>
      shared
        .SharedRemoteStoreMiddleware({ baseUrl: BASE, state: shared.newState() })
        .localAction(async () => result, { name: 'ldp.remote.getStored' })({
        params: { resourceUri: POST },
        meta: { dataset: 'bob' },
        call
      });
    await expect(read(note())).rejects.toMatchObject({ code: 404 });
    await expect(read(shared.stubOf(note(), GRAPH()))).rejects.toMatchObject({ code: 404 });
    const other = note({ id: 'https://remote.example/notes/2' });
    expect(await read(other)).toBe(other);
  });

  test('no Pod stores it again, alone or in a batch', async () => {
    const { call } = removedCall([POST]);
    const mw = shared.SharedRemoteStoreMiddleware({ baseUrl: BASE, state: shared.newState() });
    const next = jest.fn(async (ctx: HandlerCtx) => ctx.params);
    await expect(
      mw.localAction(next, { name: 'ldp.remote.store' })({
        params: { resource: note(), dataset: 'bob' },
        meta: {},
        call
      })
    ).rejects.toMatchObject({ code: 410, type: 'REMOVED_BY_MODERATOR' });
    const other = note({ id: 'https://remote.example/notes/2' });
    const kept = await mw.localAction(next, { name: 'apdm.local-write.storeAndLinkMany' })({
      params: { items: [{ resource: note() }, { resource: other }], dataset: 'bob' },
      meta: {},
      call
    });
    expect(kept.items.map((item: { resource: { id: string } }) => item.resource.id)).toEqual([
      'https://remote.example/notes/2'
    ]);
  });
});
