const {
  ActorCollectionsBootstrapMiddleware,
  readinessFirst
} = require('../middlewares/actor-collections-bootstrap.mts');

const ACTOR = 'https://pod.example/alice';
const AS = 'https://www.w3.org/ns/activitystreams#';

const COLLECTIONS = [
  { path: '/liked', attachPredicate: `${AS}liked` },
  { path: '/contacts', attachPredicate: 'apods:contacts' },
  { path: '/following', attachPredicate: 'as:following' },
  { path: '/inbox', attachPredicate: `${AS}inbox` },
  { path: '/followers', attachPredicate: `${AS}followers` },
  { path: '/outbox', attachPredicate: `${AS}outbox` },
  { path: '/blocked', attachPredicate: 'apods:blocked' },
  { path: '/muted', attachPredicate: 'apods:muted' }
];

function registry({ failPaths = [], actor = true } = {}) {
  const attached = [];
  const order = [];
  let inFlight = 0;
  let maxInFlight = 0;
  const logs = { info: [], warn: [] };
  const service = {
    name: 'activitypub.collections-registry',
    logger: { info: (...a) => logs.info.push(a), warn: (...a) => logs.warn.push(a) },
    getCollectionsByType: jest.fn(() => COLLECTIONS),
    isActor: jest.fn(() => actor),
    actions: {
      createAndAttachCollection: jest.fn(async ({ objectUri, collection, webId }) => {
        expect(objectUri).toBe(ACTOR);
        expect(webId).toBe(ACTOR);
        order.push(collection.path);
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        await new Promise(r => setTimeout(r, 5));
        inFlight -= 1;
        if (failPaths.includes(collection.path)) throw new Error(`boom ${collection.path}`);
        attached.push(collection.path);
      })
    }
  };
  const ctx = {
    params: { resourceUri: ACTOR, newData: { id: ACTOR, type: ['Person'] } },
    call: jest.fn(async () => undefined)
  };
  return { service, ctx, attached, order, logs, maxInFlight: () => maxInFlight };
}

function handlerFor(service, options, name = 'ldp.resource.created') {
  const original = jest.fn(async () => 'original');
  const wrapped = ActorCollectionsBootstrapMiddleware(options).localEvent(original, { name, service });
  return { wrapped, original };
}

describe('readinessFirst', () => {
  test('puts outbox, inbox, followers and following first and keeps the rest in order', () => {
    expect(readinessFirst(COLLECTIONS).map(c => c.path)).toEqual([
      '/outbox',
      '/inbox',
      '/followers',
      '/following',
      '/liked',
      '/contacts',
      '/blocked',
      '/muted'
    ]);
  });
});

describe('ActorCollectionsBootstrapMiddleware', () => {
  test('attaches every collection of a new actor with bounded concurrency, readiness ones first', async () => {
    const r = registry();
    const { wrapped, original } = handlerFor(r.service, { enabled: true, concurrency: 3 });
    await wrapped(r.ctx);
    expect(original).not.toHaveBeenCalled();
    expect(r.ctx.call).toHaveBeenCalledTimes(1);
    expect(r.ctx.call).toHaveBeenCalledWith('activitypub.collection.waitForContainerCreation', { webId: ACTOR });
    expect(r.attached.sort()).toEqual(COLLECTIONS.map(c => c.path).sort());
    expect(r.order.slice(0, 3)).toEqual(['/outbox', '/inbox', '/followers']);
    expect(r.maxInFlight()).toBe(3);
    expect(r.logs.info[0][0]).toMatch(/8\/8 collections/);
  });

  test('waits for the collection container before attaching anything', async () => {
    const r = registry();
    let containerReady = false;
    r.ctx.call.mockImplementation(async () => {
      await new Promise(res => setTimeout(res, 10));
      containerReady = true;
    });
    r.service.actions.createAndAttachCollection.mockImplementation(async () => {
      expect(containerReady).toBe(true);
    });
    const { wrapped } = handlerFor(r.service, { enabled: true });
    await wrapped(r.ctx);
    expect(r.service.actions.createAndAttachCollection).toHaveBeenCalledTimes(COLLECTIONS.length);
  });

  test('tries every collection and rethrows the first failure afterwards', async () => {
    const r = registry({ failPaths: ['/inbox', '/muted'] });
    const { wrapped } = handlerFor(r.service, { enabled: true, concurrency: 2 });
    await expect(wrapped(r.ctx)).rejects.toThrow('boom /inbox');
    expect(r.attached).toHaveLength(COLLECTIONS.length - 2);
    expect(r.logs.warn).toHaveLength(2);
  });

  test('leaves resources that are not actors to the original handler', async () => {
    const r = registry({ actor: false });
    const { wrapped, original } = handlerFor(r.service, { enabled: true });
    await expect(wrapped(r.ctx)).resolves.toBe('original');
    expect(original).toHaveBeenCalledWith(r.ctx);
    expect(r.service.actions.createAndAttachCollection).not.toHaveBeenCalled();
  });

  test('returns without waiting when an actor has no registered collections', async () => {
    const r = registry();
    r.service.getCollectionsByType.mockReturnValue([]);
    const { wrapped } = handlerFor(r.service, { enabled: true });
    await wrapped(r.ctx);
    expect(r.ctx.call).not.toHaveBeenCalled();
  });

  test('off switch, other events and other services keep the original handler', () => {
    const r = registry();
    const next = jest.fn();
    const mw = ActorCollectionsBootstrapMiddleware({ enabled: false });
    expect(mw.localEvent(next, { name: 'ldp.resource.created', service: r.service })).toBe(next);
    const on = ActorCollectionsBootstrapMiddleware({ enabled: true });
    expect(on.localEvent(next, { name: 'ldp.resource.updated', service: r.service })).toBe(next);
    expect(on.localEvent(next, { name: 'ldp.resource.created', service: { ...r.service, name: 'ldp.registry' } })).toBe(next);
  });
});
