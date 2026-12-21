/**
 * One copy of a received post per provider: Pods keep a stub, the body is stored once, reads put it back.
 */
const shared = require('../middlewares/shared-remote-store.mts');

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

/** A fake broker: records calls, answers provisioning, the shared CONSTRUCT and the frame. */
function fakeCall({ sharedBody = null, provision = true } = {}) {
  const calls = [];
  const call = jest.fn(async (action, params) => {
    calls.push({ action, params });
    if (action === 'dataset-provisioning.ensureSecureDataset') {
      if (!provision) throw new Error('no admin');
      return { dataset: params.dataset };
    }
    if (action === 'triplestore.query') return sharedBody ? [{ '@id': POST }] : [];
    if (action === 'jsonld.context.get') return CONTEXT;
    if (action === 'jsonld.parser.frame') return sharedBody;
    if (action === 'jsonld.parser.toRDF') return `<${POST}> <https://www.w3.org/ns/activitystreams#content> "x" .`;
    return undefined;
  });
  return { call, calls };
}

// Each shared write turns the body into triples, then replaces the old body with them in one update.
const writes = calls =>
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
    const stub = shared.stubOf(note({ replies, likes: `${POST}/likes`, cc: [`${AUTHOR}/followers`, { type: 'Mention' }] }));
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
    expect(stub[shared.MARKER]).toBe(true);
  });
});

describe('writing a received post', () => {
  const middleware = () => shared.SharedRemoteStoreMiddleware({ baseUrl: BASE });
  const store = (mw, next = jest.fn(async ctx => ctx.params.resource)) => ({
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
    expect(writes(calls)[0].params.resource.content).toBe('<p>hello</p>');
    for (const [ctx] of next.mock.calls) {
      expect(ctx.params.resource).not.toHaveProperty('content');
      expect(ctx.params.resource[shared.MARKER]).toBe(true);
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
    expect(calls.filter(c => c.action === 'triplestore.update' && c.params.dataset === shared.SHARED_DATASET)).toHaveLength(2);
  });

  test('an edit replaces the old body in one update, prepared before anything is removed', async () => {
    const { handler } = store(middleware());
    const { call, calls } = fakeCall();
    await handler({ params: { resource: note(), dataset: 'bob' }, meta: {}, call });
    const replace = calls.filter(c => c.action === 'triplestore.update' && c.params.query.includes('INSERT DATA'));
    expect(replace).toHaveLength(1);
    expect(replace[0].params.query).toMatch(/DELETE[\s\S]*;\s*INSERT DATA/);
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
    expect(next.mock.calls[0][0].params.resource.content).toBe('v3'); // this Pod keeps a full copy instead
  });

  test('a direct message keeps its full copy, and loses a marker its sender put on it', async () => {
    const { handler, next } = store(middleware());
    const { call, calls } = fakeCall();
    const dm = note({ to: [`${BASE}/bob`], cc: [], [shared.MARKER]: true });
    await handler({ params: { resource: dm, dataset: 'bob' }, meta: {}, call });
    expect(writes(calls)).toHaveLength(0);
    const written = next.mock.calls[0][0].params.resource;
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
    expect(next.mock.calls[0][0].params.resource.content).toBe('<p>hello</p>');
  });

  test('the merged write stubs the post and leaves its activity as it is', async () => {
    const next = jest.fn(async () => ({ handled: true }));
    const handler = middleware().localAction(next, { name: 'apdm.local-write.storeAndLinkMany' });
    const { call, calls } = fakeCall();
    const create = { id: `${POST}/activity`, type: 'Create', actor: AUTHOR, object: POST };
    await handler({ params: { dataset: 'bob', items: [{ resource: note() }, { resource: create }] }, meta: {}, call });
    const [items] = [next.mock.calls[0][0].params.items];
    expect(items[0].resource).not.toHaveProperty('content');
    expect(items[1].resource).toBe(create);
    expect(writes(calls)).toHaveLength(1);
  });
});

describe('reading a stub', () => {
  const stub = shared.stubOf(note());
  const body = { '@context': CONTEXT, id: POST, type: 'Note', content: '<p>hello</p>', attributedTo: AUTHOR };
  const getStored = (result = stub) =>
    shared.SharedRemoteStoreMiddleware({ baseUrl: BASE }).localAction(async () => result, { name: 'ldp.remote.getStored' });

  test('the shared body comes back under the stub, without the marker', async () => {
    const { call } = fakeCall({ sharedBody: body });
    const doc = await getStored()({ params: { resourceUri: POST }, meta: { dataset: 'bob' }, call });
    expect(doc.content).toBe('<p>hello</p>');
    expect(doc.published).toBe('2026-12-21T00:00:00Z');
    expect(doc).not.toHaveProperty(shared.MARKER);
  });

  test('the read covers the named nodes the post links under its own id, as the writer allows', async () => {
    const { call, calls } = fakeCall({ sharedBody: body });
    await getStored()({ params: { resourceUri: POST }, meta: { dataset: 'bob' }, call });
    const { query } = calls.find(c => c.action === 'triplestore.query').params;
    expect(query).toContain('STRSTARTS(STR(?root), CONCAT(STR(?s1), "#"))');
    expect(query).toContain(`?b${shared.MAX_BLANK_DEPTH} ?p ?o`);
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
    expect(call).not.toHaveBeenCalled();
  });

  test("a Pod deleting its copy reads the stub alone, and the flag doesn't outlive the delete", async () => {
    const mw = shared.SharedRemoteStoreMiddleware({ baseUrl: BASE });
    const getStoredHandler = mw.localAction(async () => stub, { name: 'ldp.remote.getStored' });
    const { call: base } = fakeCall();
    const meta = { dataset: 'bob' };
    let seen;
    const del = mw.localAction(
      async ctx => {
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

describe('a Delete from the post\'s server', () => {
  // processInbox: once per received activity, for every recipient, from the inbox and from the batched delivery.
  const inboxPost = mw => {
    const handler = mw.localAction(async () => undefined, { name: 'activitypub.side-effects.processInbox' });
    return ({ params: { collectionUri, ...activity }, ...rest }) => handler({ params: { activity, recipients: [collectionUri] }, ...rest });
  };
  const sharedDeletes = calls =>
    calls.filter(c => c.action === 'triplestore.update' && c.params.dataset === shared.SHARED_DATASET);

  test('removes the shared copy once, however many Pods it reaches', async () => {
    const handler = inboxPost(shared.SharedRemoteStoreMiddleware({ baseUrl: BASE }));
    const { call, calls } = fakeCall();
    const activity = { type: 'Delete', actor: AUTHOR, object: { id: POST, type: 'Tombstone' } };
    await handler({ params: { collectionUri: `${BASE}/bob/inbox`, ...activity }, meta: {}, call });
    await handler({ params: { collectionUri: `${BASE}/dana/inbox`, ...activity }, meta: {}, call });
    expect(sharedDeletes(calls)).toHaveLength(1);
    expect(sharedDeletes(calls)[0].params.query).toContain(`<${POST}>`);
  });

  test('ignores a Delete from another server, and an actor deleting itself', async () => {
    const handler = inboxPost(shared.SharedRemoteStoreMiddleware({ baseUrl: BASE }));
    const { call, calls } = fakeCall();
    await handler({ params: { type: 'Delete', actor: 'https://elsewhere.example/u/x', object: POST }, meta: {}, call });
    await handler({ params: { type: 'Delete', actor: AUTHOR, object: AUTHOR }, meta: {}, call });
    await handler({ params: { type: 'Delete', actor: `${BASE}/bob`, object: `${BASE}/bob/data/1` }, meta: {}, call });
    expect(sharedDeletes(calls)).toHaveLength(0);
  });
});

describe('the Pod export', () => {
  const term = (termType, value) => ({ termType, value });
  test('fills each stub in with its shared body and drops the markers', async () => {
    const rows = [
      { s: term('NamedNode', POST), p: term('NamedNode', shared.MARKER), o: term('Literal', 'true') },
      { s: term('NamedNode', POST), p: term('NamedNode', 'https://www.w3.org/ns/activitystreams#published'), o: term('Literal', 'x') }
    ];
    const bodyRow = { s: term('NamedNode', POST), p: term('NamedNode', 'https://www.w3.org/ns/activitystreams#content'), o: term('Literal', 'hi') };
    const call = jest.fn(async () => [bodyRow]);
    const out = await shared.fillSharedBodies(call, rows);
    expect(out).toEqual([rows[1], bodyRow]);
    expect(call.mock.calls[0][1].query).toContain(`<${POST}>`);
  });

  test('every branch of the export query is bound to the requested posts', async () => {
    const call = jest.fn(async () => []);
    await shared.sharedRowsFor(call, [POST]);
    const { query } = call.mock.calls[0][1];
    const branches = query.split(' UNION { { ').length;
    expect(query.match(/VALUES \?s1/g)).toHaveLength(2 * (shared.MAX_BLANK_DEPTH + 1));
    expect(branches).toBe(shared.MAX_BLANK_DEPTH + 1);
    expect(query).toContain(`?b${shared.MAX_BLANK_DEPTH} ?p ?o`);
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
    const bodyRow = { s: term('NamedNode', POST), p: term('NamedNode', 'https://www.w3.org/ns/activitystreams#content'), o: term('Literal', 'hi') };
    const out = await shared.fillSharedBodies(jest.fn(async () => [bodyRow]), rows);
    expect(out).toEqual([rows[1], bodyRow]);
  });

  test('an export whose shared bodies cannot be read fails rather than lose them', async () => {
    const rows = [{ s: { termType: 'NamedNode', value: POST }, p: { termType: 'NamedNode', value: shared.MARKER }, o: {} }];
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

describe('how deep a shared body may go', () => {
  const nq = lines => lines.join('\n');
  test('counts the levels of blank nodes under the post and under the nodes it carries under its id', () => {
    expect(shared.blankDepth(nq([`<${POST}> <p> "x" .`]), POST)).toBe(0);
    expect(shared.blankDepth(nq([`<${POST}> <tag> _:a .`, `_:a <name> "#x" .`]), POST)).toBe(1);
    expect(
      shared.blankDepth(nq([`<${POST}> <replies> <${POST}/replies> .`, `<${POST}/replies> <first> _:p .`, `_:p <next> _:q .`, '_:q <x> "y" .']), POST)
    ).toBe(2);
  });

  test('a body describing anything else, or a blank node nothing reaches, is not covered', () => {
    const media = 'https://remote.example/media/1';
    expect(shared.blankDepth(nq([`<${POST}> <attachment> <${media}> .`, `<${media}> <url> "u" .`]), POST)).toBe(Infinity);
    expect(shared.blankDepth(nq([`<${POST}> <p> "x" .`, '_:lost <x> "y" .']), POST)).toBe(Infinity);
    expect(shared.blankDepth(nq([`<${POST}> <attachment> <${media}> .`]), POST)).toBe(0); // a bare reference is fine
    expect(shared.blankDepth(nq([`<${POST}> <p> "x" .`, `<${POST}#loose> <x> "y" .`]), POST)).toBe(Infinity);
  });

  test('a post nested deeper than the limit keeps its full copy in the Pod', async () => {
    const deep = [`<${POST}> <a> _:b1 .`];
    for (let i = 1; i <= shared.MAX_BLANK_DEPTH; i += 1) deep.push(`_:b${i} <a> _:b${i + 1} .`);
    const { call, calls } = fakeCall();
    call.mockImplementation(async (action, params) => {
      calls.push({ action, params });
      if (action === 'dataset-provisioning.ensureSecureDataset') return {};
      if (action === 'jsonld.parser.toRDF') return deep.join('\n');
      return undefined;
    });
    const next = jest.fn(async ctx => ctx.params.resource);
    const handler = shared.SharedRemoteStoreMiddleware({ baseUrl: BASE, state: shared.newState() }).localAction(next, { name: 'ldp.remote.store' });
    await handler({ params: { resource: note(), dataset: 'bob' }, meta: {}, call });
    expect(calls.filter(c => c.action === 'triplestore.update')).toHaveLength(0);
    expect(next.mock.calls[0][0].params.resource.content).toBe('<p>hello</p>');
  });

  test('a delete removes the deepest level first, down to the limit, under the post and its own nodes', () => {
    const update = shared.deleteTreeUpdate(POST);
    const operations = update.split(' ;\n');
    expect(operations).toHaveLength(shared.MAX_BLANK_DEPTH + 1);
    expect(operations[0]).toContain(`DELETE { ?b${shared.MAX_BLANK_DEPTH} ?p ?o }`);
    expect(operations[operations.length - 1]).toContain('DELETE { ?root ?p ?o }');
    expect(update).toContain('STRSTARTS(STR(?root), CONCAT(STR(?s1), "/"))');
  });
});
