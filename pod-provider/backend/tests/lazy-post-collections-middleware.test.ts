'use strict';

const {
  LazyPostCollectionsMiddleware,
  AS_REPLIES,
  AS_CONTEXT,
  F228_CONTEXT_HISTORY,
  isSafeIri,
  isLocalUri,
  parseLazyCollectionUri,
  linksToAdd,
  placeholderCollection,
  resolveStoredRootCreate
} = require('../middlewares/lazy-post-collections.mts');

const BASE = 'https://pods.example/';
const ALICE = 'https://pods.example/alice';
const POST = `${ALICE}/data/notes/1`;
const REPLY = 'https://pods.example/bob/data/notes/7';
const CREATE = `${ALICE}/data/activities/root-create`;
const OTHER_CREATE = `${ALICE}/data/activities/other-create`;
const OUTBOX = `${ALICE}/outbox`;
const ROOT_ACTIVITY = { id: CREATE, type: 'Create', actor: ALICE, object: POST, context: `${POST}/context/history` };
const ROOT_CREATE_ROW = { activity: { value: CREATE }, outbox: { value: OUTBOX } };

/** A SPARQL SELECT result row: each variable's bound term. */
type SparqlRow = Record<string, { value: string }>;

/** What a wrapped action's handler gets: Moleculer params (the action's own shape) and meta. */
interface NextContext {
  params: any;
  meta: Record<string, unknown>;
}

type NextHandler = (ctx: NextContext) => Promise<unknown>;

/** The meta of a read through ldp.api.get, with what a handler may set on it. */
interface ReadMeta {
  webId: string;
  dataset?: string;
  headers: { accept: string };
  $statusCode?: number;
  $statusMessage?: string;
  $responseType?: string;
}

interface GetCtxOptions {
  slug: string;
  webId?: string;
  exists?: boolean;
  post?: Record<string, unknown>;
  postError?: Error;
  createRows?: SparqlRow[];
  create?: Record<string, unknown>;
  createError?: Error;
}

function handlerFor(name: string, next: NextHandler, extra = {}) {
  const middleware = LazyPostCollectionsMiddleware({ baseUrl: BASE });
  return middleware.localAction(next, { name, ...extra });
}

describe('helpers', () => {
  test('isSafeIri accepts http(s) IRIs only, with nothing that breaks a SPARQL term', () => {
    expect(isSafeIri(POST)).toBe(true);
    expect(isSafeIri('http://remote.example/x')).toBe(true);
    expect(isSafeIri('ftp://remote.example/x')).toBe(false);
    expect(isSafeIri(`${POST}> } ; DROP ALL ; <x`)).toBe(false);
    expect(isSafeIri(`${POST}"`)).toBe(false);
    expect(isSafeIri(`${POST}\n`)).toBe(false);
    expect(isSafeIri(`https://x.example/${'a'.repeat(3000)}`)).toBe(false);
    expect(isSafeIri(undefined)).toBe(false);
  });

  test('isLocalUri matches this provider only', () => {
    expect(isLocalUri(POST, BASE)).toBe(true);
    expect(isLocalUri('https://pods.example.evil/alice', BASE)).toBe(false);
    expect(isLocalUri('https://remote.example/alice', BASE)).toBe(false);
    expect(isLocalUri(POST, undefined)).toBe(false);
  });

  test('parseLazyCollectionUri reads the post and kind', () => {
    expect(parseLazyCollectionUri(`${POST}/replies`)).toEqual({ postUri: POST, kind: 'replies' });
    expect(parseLazyCollectionUri(`${POST}/context`)).toEqual({ postUri: POST, kind: 'context' });
    expect(parseLazyCollectionUri(`${POST}/context/history`)).toEqual({ postUri: POST, kind: 'history' });
    expect(parseLazyCollectionUri(`${POST}/likes`)).toBeNull();
    expect(parseLazyCollectionUri(`${POST}/replies?page=1`)).toBeNull();
    expect(parseLazyCollectionUri(`${POST}/replies#x`)).toBeNull();
    expect(parseLazyCollectionUri('/replies')).toBeNull();
    expect(parseLazyCollectionUri(`${ALICE}//replies`)).toBeNull();
  });

  test('a top-level post links its replies, context and context history', () => {
    expect(linksToAdd({ type: 'Note' }, POST, null)).toEqual({
      [AS_REPLIES]: { '@id': `${POST}/replies` },
      [AS_CONTEXT]: { '@id': `${POST}/context` },
      [F228_CONTEXT_HISTORY]: { '@id': `${POST}/context/history` }
    });
  });

  test("a reply links its replies and copies its parent's context", () => {
    expect(linksToAdd({ type: 'Note', inReplyTo: POST }, REPLY, `${POST}/context`)).toEqual({
      [AS_REPLIES]: { '@id': `${REPLY}/replies` },
      [AS_CONTEXT]: { '@id': `${POST}/context` }
    });
    expect(linksToAdd({ type: 'Note', inReplyTo: POST }, REPLY, null)).toEqual({
      [AS_REPLIES]: { '@id': `${REPLY}/replies` }
    });
  });

  test('links the resource already has are kept', () => {
    const resource = {
      type: 'Note',
      replies: 'https://elsewhere.example/r',
      context: 'https://elsewhere.example/c',
      contextHistory: 'https://elsewhere.example/h'
    };
    expect(linksToAdd(resource, POST, null)).toEqual({});
    expect(linksToAdd({ type: 'Note', 'as:replies': 'x', [AS_CONTEXT]: 'y' }, POST, null)).toEqual({
      [F228_CONTEXT_HISTORY]: { '@id': `${POST}/context/history` }
    });
  });

  test('the context placeholder holds the top-level post and names its owner', () => {
    expect(placeholderCollection(`${POST}/context`, 'context', { attributedTo: ALICE }, POST)).toEqual({
      '@context': 'https://www.w3.org/ns/activitystreams',
      id: `${POST}/context`,
      type: 'OrderedCollection',
      totalItems: 1,
      orderedItems: [POST],
      attributedTo: ALICE
    });
    expect(placeholderCollection(`${POST}/replies`, 'replies', {}, POST)).toMatchObject({
      totalItems: 0,
      orderedItems: []
    });
  });
});

describe('storing a post', () => {
  function storeCtx(
    resource: Record<string, unknown>,
    { contextRows = [], meta = { dataset: 'bob' } }: { contextRows?: SparqlRow[]; meta?: Record<string, unknown> } = {}
  ) {
    return {
      params: { resource, contentType: 'application/ld+json' },
      meta,
      call: jest.fn(async action => {
        if (action === 'triplestore.query') return contextRows;
        throw new Error(`unexpected call ${action}`);
      })
    };
  }

  test('a new top-level post gets its links in the same write', async () => {
    const next = jest.fn(async ctx => ctx.params.resource);
    const handler = handlerFor('ldp.resource.create', next);
    const ctx = storeCtx({ '@id': POST, type: 'Note', content: 'hi' });
    const stored = await handler(ctx);
    expect(next).toHaveBeenCalledTimes(1);
    expect(stored[AS_REPLIES]).toEqual({ '@id': `${POST}/replies` });
    expect(stored[AS_CONTEXT]).toEqual({ '@id': `${POST}/context` });
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test("a reply reads its parent's context, as a dataset parameter, and copies it", async () => {
    const next = jest.fn(async ctx => ctx.params.resource);
    const handler = handlerFor('ldp.resource.put', next);
    const ctx = storeCtx(
      { id: REPLY, type: 'Note', inReplyTo: POST },
      { contextRows: [{ context: { value: `${POST}/context` } }] }
    );
    const stored = await handler(ctx);
    expect(stored[AS_CONTEXT]).toEqual({ '@id': `${POST}/context` });
    expect(ctx.call).toHaveBeenCalledWith(
      'triplestore.query',
      expect.objectContaining({ dataset: 'bob', webId: 'system', query: expect.stringContaining(`<${POST}>`) })
    );
    expect(ctx.meta.dataset).toBe('bob');
  });

  test("a parent IRI that could break the query isn't read", async () => {
    const next = jest.fn(async ctx => ctx.params.resource);
    const handler = handlerFor('ldp.resource.create', next);
    const ctx = storeCtx({ id: REPLY, type: 'Note', inReplyTo: `${POST}> } <x` });
    const stored = await handler(ctx);
    expect(ctx.call).not.toHaveBeenCalled();
    expect(stored[AS_CONTEXT]).toBeUndefined();
  });

  test('a new local root Create carries the history pointer in its existing activity write', async () => {
    const next = jest.fn(async ctx => ctx.params.resource);
    const handler = handlerFor('activitypub.activity.post', next);
    const root = { id: POST, type: 'Note', attributedTo: ALICE, contextHistory: `${POST}/context/history` };
    const resource = { type: 'Create', actor: ALICE, object: root };
    const ctx = { params: { resource, containerUri: `${ALICE}/data/activities` }, meta: {}, call: jest.fn() };
    const result = await handler(ctx);
    expect(result).toEqual({ ...resource, [AS_CONTEXT]: { '@id': `${POST}/context/history` } });
    expect(next).toHaveBeenCalledTimes(1);
    expect(ctx.call).not.toHaveBeenCalled();
    expect(resource).not.toHaveProperty(AS_CONTEXT);
    for (const unchanged of [
      { ...resource, id: CREATE },
      { ...resource, context: 'https://example.com/existing-context' },
      { ...resource, proof: { type: 'DataIntegrityProof' } },
      { ...resource, signature: { type: 'RsaSignature2017' } },
      { ...resource, actor: 'https://pods.example/bob' },
      { ...resource, object: { ...root, inReplyTo: REPLY } },
      { ...resource, object: { ...root, contextHistory: 'https://elsewhere.example/history' } },
      { ...resource, object: POST }
    ]) {
      expect(await handler({ ...ctx, params: { ...ctx.params, resource: unchanged } })).toBe(unchanged);
    }
    expect(await handler({
      ...ctx,
      params: { ...ctx.params, resource, containerUri: 'https://pods.example/bob/data/activities' }
    })).toBe(resource);
  });

  test('other resources, remote posts and non-JSON writes are left alone', async () => {
    const next = jest.fn(async ctx => ctx.params.resource);
    const handler = handlerFor('ldp.resource.create', next);
    for (const [resource, contentType] of [
      [{ id: `${ALICE}/data/likes/1`, type: 'Like' }, 'application/ld+json'],
      [{ id: 'https://remote.example/notes/1', type: 'Note' }, 'application/ld+json'],
      [{ id: POST, type: 'Note' }, 'text/turtle']
    ]) {
      const ctx = { params: { resource, contentType }, meta: {}, call: jest.fn() };
      expect(await handler(ctx)).toBe(resource);
    }
  });
});

describe('reading a collection that has not been made yet', () => {
  const service = {
    getUriFromSlugParts(slugParts: string[], username: string) {
      return `https://pods.example/${username}/${slugParts.join('/')}`;
    }
  };

  function getCtx({
    slug,
    webId = 'anon',
    exists = false,
    post = { id: POST, type: 'Note', attributedTo: ALICE },
    postError,
    createRows = [],
    create = ROOT_ACTIVITY,
    createError
  }: GetCtxOptions) {
    const meta: ReadMeta = { webId, dataset: 'alice', headers: { accept: 'application/activity+json' } };
    return {
      params: { username: 'alice', slugParts: slug.split('/') },
      meta,
      call: jest.fn(async (action, params) => {
        if (action === 'ldp.resource.exist') return exists;
        if (action === 'triplestore.query') return createRows;
        if (action === 'ldp.resource.get') {
          expect(params.webId).toBe(webId);
          if (params.resourceUri !== POST) {
            if (createError) throw createError;
            return create;
          }
          if (postError) throw postError;
          return post;
        }
        throw new Error(`unexpected call ${action}`);
      })
    };
  }

  function notFound(ctx: NextContext) {
    ctx.meta.$statusCode = 404;
    ctx.meta.$statusMessage = 'Not found';
  }

  test('a missing replies collection reads as empty', async () => {
    const handler = handlerFor('ldp.api.get', async ctx => notFound(ctx), { service });
    const ctx = getCtx({ slug: 'data/notes/1/replies' });
    const result = await handler(ctx);
    expect(result).toMatchObject({ id: `${POST}/replies`, type: 'OrderedCollection', totalItems: 0 });
    expect(ctx.meta.$statusCode).toBeUndefined();
    expect(ctx.meta.$responseType).toContain('activitystreams');
  });

  test('a missing context holds the top-level post, also after a 403 for a URI with nothing behind it', async () => {
    const handler = handlerFor(
      'ldp.api.get',
      async ctx => {
        ctx.meta.$statusCode = 403;
      },
      { service }
    );
    const result = await handler(getCtx({ slug: 'data/notes/1/context' }));
    expect(result).toMatchObject({ orderedItems: [POST], attributedTo: ALICE });
  });

  test('a missing history returns the real unique root Create, under the reader ACL, without writes', async () => {
    const handler = handlerFor('ldp.api.get', async ctx => { ctx.meta.webId = 'system'; notFound(ctx); }, { service });
    const ctx = getCtx({ slug: 'data/notes/1/context/history', webId: 'https://viewer.example/u/v', createRows: [ROOT_CREATE_ROW] });
    const result = await handler(ctx);
    expect(result).toMatchObject({ id: `${POST}/context/history`, totalItems: 1, orderedItems: [CREATE] });
    expect(ctx.call.mock.calls.map(([action]) => action)).toEqual([
      'ldp.resource.exist', 'ldp.resource.get', 'triplestore.query', 'ldp.resource.get'
    ]);
    expect(ctx.call).toHaveBeenCalledWith('triplestore.query', expect.objectContaining({
      query: expect.stringContaining(`as:actor <${ALICE}> ; as:object <${POST}>`), dataset: 'alice'
    }));
    expect(ctx.call).toHaveBeenCalledWith('ldp.resource.get', expect.objectContaining({
      resourceUri: CREATE, webId: 'https://viewer.example/u/v'
    }), { meta: { dataset: 'alice', webId: 'https://viewer.example/u/v' } });
    expect(ctx.meta.$statusCode).toBeUndefined();
  });

  test('a committed root skips the materializer read without filtering out ambiguous candidates', async () => {
    const args = { rootUri: POST, ownerUri: ALICE, dataset: 'alice', webId: ALICE, baseUrl: BASE, onlyIfMissingFromHistory: true };
    const present = { ...ROOT_CREATE_ROW, historyMember: { value: 'present' } };
    for (const rows of [
      [present],
      [present, { ...ROOT_CREATE_ROW, activity: { value: OTHER_CREATE } }]
    ]) {
      const call = jest.fn(async (action: string) => {
        expect(action).toBe('triplestore.query');
        return rows;
      });
      expect(await resolveStoredRootCreate({ call }, args)).toBeNull();
      expect(call).toHaveBeenCalledTimes(1);
      expect(call).toHaveBeenCalledWith('triplestore.query', expect.objectContaining({
        query: expect.stringContaining('OPTIONAL'),
        dataset: 'alice'
      }));
    }
  });

  test('an absent, ambiguous, cross-Pod or unreadable Create does not become a fake empty history', async () => {
    const handler = handlerFor('ldp.api.get', async ctx => notFound(ctx), { service });
    const base = { slug: 'data/notes/1/context/history' };
    for (const options of [
      { createRows: [] },
      { createRows: [ROOT_CREATE_ROW, { ...ROOT_CREATE_ROW, activity: { value: OTHER_CREATE } }] },
      { createRows: [{ ...ROOT_CREATE_ROW, activity: { value: 'https://pods.example/bob/data/activities/1' } }] },
      { createRows: [{ ...ROOT_CREATE_ROW, outbox: { value: 'https://pods.example/bob/outbox' } }] },
      { createRows: [ROOT_CREATE_ROW], create: { ...ROOT_ACTIVITY, actor: 'https://pods.example/bob' } },
      { createRows: [ROOT_CREATE_ROW], create: { ...ROOT_ACTIVITY, actor: [ALICE, 'https://pods.example/bob'] } },
      { createRows: [ROOT_CREATE_ROW], create: { ...ROOT_ACTIVITY, object: REPLY } },
      { createRows: [ROOT_CREATE_ROW], create: { ...ROOT_ACTIVITY, type: 'Update' } },
      { createRows: [ROOT_CREATE_ROW], create: { ...ROOT_ACTIVITY, context: 'https://elsewhere.example/history' } },
      { createRows: [ROOT_CREATE_ROW], createError: Object.assign(new Error('Forbidden'), { code: 403 }) },
      { createRows: [ROOT_CREATE_ROW], postError: Object.assign(new Error('Forbidden'), { code: 403 }) }
    ]) {
      const ctx = getCtx({ ...base, ...options });
      expect(await handler(ctx)).toBeUndefined();
      expect(ctx.meta.$statusCode).toBe(404);
    }
    const unreadable = getCtx({
      ...base,
      createRows: [ROOT_CREATE_ROW],
      postError: Object.assign(new Error('Forbidden'), { code: 403 })
    });
    await handler(unreadable);
    expect(unreadable.call.mock.calls.map(([action]) => action)).toEqual(['ldp.resource.exist', 'ldp.resource.get']);
  });

  test('materialized history and pages retain the same current root ACL', async () => {
    const collection = { id: `${POST}/context/history`, type: 'OrderedCollection', orderedItems: [CREATE], totalItems: 1 };
    const page = {
      id: `${POST}/context/history?page=1`, type: 'OrderedCollectionPage',
      partOf: collection.id, orderedItems: [CREATE]
    };
    for (const enabled of [true, false]) {
      const middleware = LazyPostCollectionsMiddleware({ baseUrl: BASE, enabled });
      for (const result of [collection, page]) {
        const handler = middleware.localAction(async (ctx: NextContext) => {
          ctx.meta.webId = 'system';
          return result;
        }, { name: 'ldp.api.get', service });
        const allowed = getCtx({ slug: 'data/notes/1/context/history', exists: true });
        expect(await handler(allowed)).toEqual(result);
        expect(allowed.call.mock.calls.map(([action]) => action)).toEqual(['ldp.resource.get']);

        const withdrawn = getCtx({
          slug: 'data/notes/1/context/history',
          exists: true, postError: Object.assign(new Error('Forbidden'), { code: 403 })
        });
        expect(await handler(withdrawn)).toBeUndefined();
        expect(withdrawn.meta.$statusCode).toBe(404);

        const unavailable = getCtx({
          slug: 'data/notes/1/context/history',
          exists: true, postError: Object.assign(new Error('store down'), { code: 503 })
        });
        expect(await handler(unavailable)).toBeUndefined();
        expect(unavailable.meta.$statusCode).toBe(503);
      }
    }
  });

  test('a collection that exists answers for itself', async () => {
    const handler = handlerFor(
      'ldp.api.get',
      async ctx => {
        ctx.meta.$statusCode = 403;
      },
      { service }
    );
    const ctx = getCtx({ slug: 'data/notes/1/replies', exists: true });
    expect(await handler(ctx)).toBeUndefined();
    expect(ctx.meta.$statusCode).toBe(403);
  });

  test("a reader who can't read the post gets the original answer", async () => {
    const handler = handlerFor('ldp.api.get', async ctx => notFound(ctx), { service });
    const ctx = getCtx({
      slug: 'data/notes/1/replies',
      postError: Object.assign(new Error('Forbidden'), { code: 403 })
    });
    expect(await handler(ctx)).toBeUndefined();
    expect(ctx.meta.$statusCode).toBe(404);
  });

  test("a reply has no context of its own, and things that aren't posts have none", async () => {
    const handler = handlerFor('ldp.api.get', async ctx => notFound(ctx), { service });
    const reply = getCtx({ slug: 'data/notes/1/context', post: { id: POST, type: 'Note', inReplyTo: REPLY } });
    expect(await handler(reply)).toBeUndefined();
    const like = getCtx({ slug: 'data/notes/1/replies', post: { id: POST, type: 'Like' } });
    expect(await handler(like)).toBeUndefined();
    const replyReplies = getCtx({ slug: 'data/notes/1/replies', post: { id: POST, type: 'Note', inReplyTo: REPLY } });
    expect(await handler(replyReplies)).toMatchObject({ totalItems: 0 });
  });

  test('other paths and successful reads pass through untouched', async () => {
    const handler = handlerFor('ldp.api.get', async ctx => notFound(ctx), { service });
    const ctx = getCtx({ slug: 'data/notes/1/likes' });
    expect(await handler(ctx)).toBeUndefined();
    expect(ctx.call).not.toHaveBeenCalled();
    const ok = handlerFor('ldp.api.get', async () => ({ id: 'x' }), { service });
    expect(await ok(getCtx({ slug: 'data/notes/1/replies' }))).toEqual({ id: 'x' });
  });

  test('a thrown 404 is handled the same way', async () => {
    const handler = handlerFor(
      'ldp.api.get',
      async () => {
        throw Object.assign(new Error('Not found'), { code: 404 });
      },
      { service }
    );
    expect(await handler(getCtx({ slug: 'data/notes/1/replies' }))).toMatchObject({ totalItems: 0 });
  });
});

describe('removing from a collection that has not been made yet', () => {
  test('counts as done for a lazy collection on this provider', async () => {
    const handler = handlerFor('activitypub.collection.remove', async () => {
      throw new Error(`Cannot detach from a non-existing collection: ${POST}/replies`);
    });
    await expect(handler({ params: { collectionUri: `${POST}/replies`, item: REPLY } })).resolves.toBeNull();
  });

  test('other failures and other collections still fail', async () => {
    const handler = handlerFor('activitypub.collection.remove', async () => {
      throw new Error('Cannot detach from a non-existing collection: x');
    });
    await expect(handler({ params: { collectionUri: `${ALICE}/followers` } })).rejects.toThrow();
    await expect(handler({ params: { collectionUri: 'https://remote.example/n/replies' } })).rejects.toThrow();
    const boom = handlerFor('activitypub.collection.remove', async () => {
      throw new Error('store down');
    });
    await expect(boom({ params: { collectionUri: `${POST}/replies` } })).rejects.toThrow('store down');
  });
});

test('switched off, it wraps nothing', () => {
  const middleware = LazyPostCollectionsMiddleware({ baseUrl: BASE, enabled: false });
  const next = jest.fn();
  expect(middleware.localAction(next, { name: 'ldp.resource.create' })).toBe(next);
});

describe('serving a conversation collection that exists', () => {
  const service = {
    getUriFromSlugParts(slugParts: string[], username: string) {
      return `https://pods.example/${username}/${slugParts.join('/')}`;
    }
  };
  const CONTEXT = `${POST}/context`;
  const served = () => ({
    '@context': 'https://www.w3.org/ns/activitystreams',
    id: CONTEXT,
    type: 'OrderedCollection',
    orderedItems: [POST, 'https://remote.example/notes/9']
  });

  function ctxWith(rows: SparqlRow[], slug = 'data/notes/1/context') {
    const meta: ReadMeta = { webId: 'anon', headers: { accept: 'application/activity+json' } };
    return {
      params: { username: 'alice', slugParts: slug.split('/') },
      meta,
      call: jest.fn(async (action, params) => {
        expect(action).toBe('triplestore.query');
        expect(params.dataset).toBe('alice');
        return rows;
      })
    };
  }

  for (const enabled of [true, false]) {
    test(`shows the owner and the history FEP-7888 and FEP-f228 ask for (lazy ${enabled ? 'on' : 'off'})`, async () => {
      const middleware = LazyPostCollectionsMiddleware({ baseUrl: BASE, enabled });
      const handler = middleware.localAction(async () => served(), { name: 'ldp.api.get', service });
      const result = await handler(ctxWith([{ owner: { value: ALICE }, history: { value: `${CONTEXT}/history` } }]));
      expect(result).toMatchObject({ attributedTo: ALICE, contextHistory: `${CONTEXT}/history` });
      expect(result['@context']).toEqual([
        'https://www.w3.org/ns/activitystreams',
        { contextHistory: { '@id': F228_CONTEXT_HISTORY, '@type': '@id' } }
      ]);
      expect(result.orderedItems).toHaveLength(2);
    });
  }

  test("falls back to the top-level post's author when the owner wasn't stored", async () => {
    const handler = handlerFor('ldp.api.get', async () => served(), { service });
    const result = await handler(ctxWith([{ author: { value: ALICE } }]));
    expect(result.attributedTo).toBe(ALICE);
    expect(result.contextHistory).toBe(`${CONTEXT}/history`);
  });

  test('leaves a replies collection, a page and a value it cannot use alone', async () => {
    const replies = { id: `${POST}/replies`, type: 'OrderedCollection', orderedItems: [] };
    const ctx = ctxWith([]);
    expect(await handlerFor('ldp.api.get', async () => replies, { service })(ctx)).toEqual(replies);
    const page = { id: `${CONTEXT}?afterEq=x`, type: 'OrderedCollectionPage', orderedItems: [] };
    expect(await handlerFor('ldp.api.get', async () => page, { service })(ctxWith([]))).toEqual(page);
    const odd = await handlerFor('ldp.api.get', async () => served(), { service })(
      ctxWith([{ owner: { value: `${ALICE}> } ; DROP ALL ; <x` } }])
    );
    expect(odd.attributedTo).toBeUndefined();
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('a store error leaves the collection as SemApps served it', async () => {
    const ctx = ctxWith([]);
    ctx.call.mockRejectedValueOnce(new Error('store down'));
    const result = await handlerFor('ldp.api.get', async () => served(), { service })(ctx);
    expect(result).toEqual(served());
  });
});
