const { Fep5bf0CollectionViewsService: serviceDefinition } = require('../services/core/fep-5bf0-collection-views.mts');

/** A ctx.call of the service: an action name and its parameters (a SPARQL query and its dataset here). */
type SparqlCall = [action: string, params: { query: string; dataset: string }];

function service() {
  const svc = { ...serviceDefinition.methods };
  for (const [name, fn] of Object.entries<(...args: unknown[]) => unknown>(serviceDefinition.methods))
    svc[name] = fn.bind(svc);
  return svc;
}

function context(call: jest.Mock) {
  return { params: {}, meta: {}, call };
}

const INJECTED_COLLECTION = 'http://x/a> } ; DROP ALL ; { <http://x/b';
const INJECTED_INBOX = 'http://x/a> } ; DROP ALL ; { <http://x/inbox';
const INJECTED_OUTBOX = 'http://x/a> } ; DROP ALL ; { <http://x/outbox';
const INJECTED_PREDICATE = 'http://x/p> ?o . } } ; DROP ALL ; { { ?s <http://x/q';

async function expectBadRequest(promise: Promise<unknown>) {
  await expect(promise).rejects.toMatchObject({ code: 400 });
}

describe('fep-5bf0 collection views: IRIs written into SPARQL', () => {
  test('getCollectionMetadata refuses a collection IRI that would break out of <>', async () => {
    const svc = service();
    const call = jest.fn();
    await expectBadRequest(svc.getCollectionMetadata(context(call), INJECTED_COLLECTION, 'anon'));
    expect(call).not.toHaveBeenCalled();
  });

  test('fetchCollectionItemUris refuses a crafted collection IRI', async () => {
    const svc = service();
    const call = jest.fn();
    await expectBadRequest(svc.fetchCollectionItemUris(context(call), INJECTED_COLLECTION, { ordered: false }));
    expect(call).not.toHaveBeenCalled();
  });

  test('fetchCollectionItemUris refuses a crafted sort predicate', async () => {
    const svc = service();
    const call = jest.fn();
    await expectBadRequest(
      svc.fetchCollectionItemUris(context(call), 'https://pod.example/alice/inbox', {
        ordered: true,
        sortPredicate: INJECTED_PREDICATE,
        sortOrder: 'http://semapps.org/ns/core#DescOrder'
      })
    );
    expect(call).not.toHaveBeenCalled();
  });

  test('a sort predicate read from the collection is checked before the items query', async () => {
    const svc = service();
    const call = jest.fn(async action => {
      if (action === 'triplestore.query' && call.mock.calls.length === 1) {
        return [{ ordered: { value: 'true' }, sortPredicate: { value: INJECTED_PREDICATE } }];
      }
      throw new Error(`unexpected call ${action}`);
    });
    await expectBadRequest(
      svc.materializeCollectionItems(context(call), { collectionUri: 'https://pod.example/alice/inbox', webId: 'anon' })
    );
    expect(call).toHaveBeenCalledTimes(1);
  });

  test.each([
    ['not absolute', 'alice/inbox'],
    ['not http(s)', 'urn:x:inbox'],
    ['a space', 'https://pod.example/al ice/inbox'],
    ['a quote', 'https://pod.example/al"ice/inbox'],
    ['a brace', 'https://pod.example/al{ice/inbox'],
    ['a pipe', 'https://pod.example/al|ice/inbox'],
    ['a caret', 'https://pod.example/al^ice/inbox'],
    ['a backslash', 'https://pod.example/al\\ice/inbox'],
    ['a backtick', 'https://pod.example/al`ice/inbox'],
    ['a control character', 'https://pod.example/al\u0001ice/inbox'],
    ['a newline', 'https://pod.example/alice/inbox\n']
  ])('getCollectionMetadata refuses an IRI with %s', async (_label, iri) => {
    const svc = service();
    const call = jest.fn();
    await expectBadRequest(svc.getCollectionMetadata(context(call), iri, 'anon'));
    expect(call).not.toHaveBeenCalled();
  });

  test('getStreamsForCollection refuses a crafted collectionUri before any call', async () => {
    const svc = service();
    const call = jest.fn(async () => []);
    const ctx = { params: { collectionUri: INJECTED_INBOX }, meta: {}, call };
    await expectBadRequest(serviceDefinition.actions.getStreamsForCollection.handler.call(svc, ctx));
    expect(call).not.toHaveBeenCalled();
  });

  test('the owner of a crafted outbox is not looked up', async () => {
    const svc = service();
    const call = jest.fn(async () => 'http://x/actor');
    const ctx = { params: { collectionUri: INJECTED_OUTBOX }, meta: {}, call };
    await expect(serviceDefinition.actions.getStreamsForCollection.handler.call(svc, ctx)).resolves.toEqual([]);
    expect(call).not.toHaveBeenCalled();
  });

  test('getView refuses a view of a crafted collection before any call', async () => {
    const svc = service();
    const call = jest.fn(async () => []);
    const ctx = { params: { resourceUri: `${INJECTED_INBOX}/streams/likes` }, meta: {}, call };
    await expectBadRequest(serviceDefinition.actions.getView.handler.call(svc, ctx));
    expect(call).not.toHaveBeenCalled();
  });

  test('an ordinary collection IRI and sort predicate still reach the query', async () => {
    const svc = service();
    const call = jest.fn<Promise<unknown>, SparqlCall>(async () => [
      { itemUri: { value: 'https://pod.example/alice/note/1' } }
    ]);
    const uris = await svc.fetchCollectionItemUris(context(call), 'https://pod.example/alice/inbox', {
      ordered: true,
      sortPredicate: 'https://www.w3.org/ns/activitystreams#published',
      sortOrder: 'http://semapps.org/ns/core#DescOrder'
    });
    expect(uris).toEqual(['https://pod.example/alice/note/1']);
    expect(call).toHaveBeenCalledTimes(1);
    const { query, dataset } = call.mock.calls[0]![1];
    expect(query).toContain('<https://pod.example/alice/inbox> as:items ?itemUri');
    expect(query).toContain('OPTIONAL { ?itemUri <https://www.w3.org/ns/activitystreams#published> ?order . }');
    expect(query).toContain('ORDER BY DESC(?order)');
    expect(dataset).toBe('alice');
  });

  test('an ordinary collection still reads its metadata', async () => {
    const svc = service();
    const call = jest.fn<Promise<unknown>, SparqlCall>(async () => [{ ordered: { value: 'false' } }]);
    const options = await svc.getCollectionMetadata(context(call), 'http://localhost:3000/alice/outbox', 'anon');
    expect(options).toEqual({
      ordered: false,
      itemsPerPage: undefined,
      sortPredicate: undefined,
      sortOrder: 'http://semapps.org/ns/core#AscOrder'
    });
    expect(call.mock.calls[0]![1].query).toContain('<http://localhost:3000/alice/outbox> a as:Collection');
  });

  test('getStreamsForCollection of an ordinary non-inbox collection still has no views', async () => {
    const svc = service();
    const call = jest.fn();
    const ctx = { params: { collectionUri: 'https://pod.example/alice/outbox' }, meta: {}, call };
    await expect(serviceDefinition.actions.getStreamsForCollection.handler.call(svc, ctx)).resolves.toEqual([]);
  });
});
