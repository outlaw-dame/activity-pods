const {
  ActorCollectionsBootstrapMiddleware,
  concurrencyFrom,
  planActorCollections,
  readinessFirst
} = require('../middlewares/actor-collections-bootstrap.mts');

interface CollectionDefinition {
  path: string;
  attachPredicate: string;
}

interface Triple {
  predicate: { value: string };
  object: { value: string };
}

interface PlannedJob {
  collection: CollectionDefinition;
  webId: string;
}

interface RegistryOptions {
  failPaths?: string[];
  containerExistsAfter?: number;
}

const ACTOR = 'https://pod.example/alice';
const CONTAINER = 'https://pod.example/alice/as/collection';
const AS = 'https://www.w3.org/ns/activitystreams#';
const RDF_TYPE = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type';

const ACTOR_COLLECTIONS: CollectionDefinition[] = [
  { path: '/liked', attachPredicate: `${AS}liked` },
  { path: '/contacts', attachPredicate: 'apods:contacts' },
  { path: '/following', attachPredicate: 'as:following' },
  { path: '/inbox', attachPredicate: `${AS}inbox` },
  { path: '/followers', attachPredicate: `${AS}followers` },
  { path: '/outbox', attachPredicate: `${AS}outbox` },
  { path: '/blocked', attachPredicate: 'apods:blocked' },
  { path: '/muted', attachPredicate: 'apods:muted' }
];
const NOTE_COLLECTIONS: CollectionDefinition[] = [{ path: '/replies', attachPredicate: `${AS}replies` }];
const isActorType = (t: string) => ['Person', `${AS}Person`, 'Service', `${AS}Service`].includes(t);

function registry({ failPaths = [], containerExistsAfter = 0 }: RegistryOptions = {}) {
  const attached: string[] = [];
  const order: string[] = [];
  const webIds: string[] = [];
  let inFlight = 0;
  let maxInFlight = 0;
  let existChecks = 0;
  const logs: { info: unknown[][]; warn: unknown[][] } = { info: [], warn: [] };
  const service = {
    name: 'activitypub.collections-registry',
    logger: { info: (...a: unknown[]) => logs.info.push(a), warn: (...a: unknown[]) => logs.warn.push(a) },
    getCollectionsByType: jest.fn(types => {
      const list = [].concat(types || []);
      if (list.some(isActorType)) return ACTOR_COLLECTIONS;
      if (list.some(t => String(t).endsWith('Note'))) return NOTE_COLLECTIONS;
      return [];
    }),
    isActor: jest.fn(types => [].concat(types || []).some(isActorType)),
    hasTypeChanged: jest.fn((a, b) => JSON.stringify(a?.type) !== JSON.stringify(b?.type)),
    actions: {
      createAndAttachCollection: jest.fn(async ({ objectUri, collection, webId }) => {
        expect(objectUri).toBe(ACTOR);
        order.push(collection.path);
        webIds.push(webId);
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
    params: {},
    call: jest.fn(async (action, params) => {
      if (action === 'activitypub.collection.getContainerUri') return CONTAINER;
      if (action === 'ldp.container.exist') {
        existChecks += 1;
        return existChecks > containerExistsAfter;
      }
      if (action === 'activitypub.collection.waitForContainerCreation') {
        expect(params).toEqual({ containerUri: CONTAINER });
        return undefined;
      }
      throw new Error(`unexpected ${action}`);
    })
  };
  return {
    service,
    ctx,
    attached,
    order,
    webIds,
    logs,
    maxInFlight: () => maxInFlight,
    existChecks: () => existChecks
  };
}

type RegistryService = ReturnType<typeof registry>['service'];

// SemApps' actor.appendActorData gives a new WebID its ActivityStreams type with ldp.resource.patch.
const signupPatch = (extra: Triple[] = []) => ({
  resourceUri: ACTOR,
  webId: 'system',
  triplesAdded: [
    { predicate: { value: RDF_TYPE }, object: { value: `${AS}Person` } },
    { predicate: { value: `${AS}preferredUsername` }, object: { value: 'alice' } },
    ...extra
  ]
});

function handlerFor(service: RegistryService, options: Record<string, unknown>, name = 'ldp.resource.patched') {
  const original = jest.fn(async () => 'original');
  const wrapped = ActorCollectionsBootstrapMiddleware(options).localEvent(original, { name, service });
  return { wrapped, original };
}

describe('readinessFirst', () => {
  test('puts outbox, inbox, followers and following first and keeps the rest in order', () => {
    expect(readinessFirst(ACTOR_COLLECTIONS).map((c: CollectionDefinition) => c.path)).toEqual([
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

describe('concurrencyFrom', () => {
  test('defaults to 6, floors fractions, rejects nonsense and caps at 16', () => {
    expect(concurrencyFrom(undefined)).toBe(6);
    expect(concurrencyFrom('')).toBe(6);
    expect(concurrencyFrom('abc')).toBe(6);
    expect(concurrencyFrom('0')).toBe(6);
    expect(concurrencyFrom('-3')).toBe(6);
    expect(concurrencyFrom('2.9')).toBe(2);
    expect(concurrencyFrom('1000')).toBe(16);
  });
});

describe('planActorCollections', () => {
  test('signup patch: the actor type gets every actor collection, readiness ones first, as the actor', () => {
    const r = registry();
    const jobs = planActorCollections(r.service, 'ldp.resource.patched', signupPatch());
    expect(jobs.map((j: PlannedJob) => j.collection.path).slice(0, 4)).toEqual([
      '/outbox',
      '/inbox',
      '/followers',
      '/following'
    ]);
    expect(jobs).toHaveLength(ACTOR_COLLECTIONS.length);
    expect(new Set(jobs.map((j: PlannedJob) => j.webId))).toEqual(new Set([ACTOR]));
  });

  test('a patch adding no actor type, or no type at all, stays with the original handler', () => {
    const r = registry();
    const noteType = {
      resourceUri: ACTOR,
      triplesAdded: [{ predicate: { value: RDF_TYPE }, object: { value: `${AS}Note` } }]
    };
    expect(planActorCollections(r.service, 'ldp.resource.patched', noteType)).toBeNull();
    expect(
      planActorCollections(r.service, 'ldp.resource.patched', { resourceUri: ACTOR, triplesAdded: [] })
    ).toBeNull();
    expect(planActorCollections(r.service, 'ldp.resource.patched', { resourceUri: ACTOR })).toBeNull();
  });

  test('two actor types in one patch create each collection once', () => {
    const r = registry();
    const jobs = planActorCollections(
      r.service,
      'ldp.resource.patched',
      signupPatch([{ predicate: { value: RDF_TYPE }, object: { value: 'Person' } }])
    );
    expect(jobs).toHaveLength(ACTOR_COLLECTIONS.length);
  });

  test('a non-actor type added beside the actor type keeps the patch author as its webId', () => {
    const r = registry();
    const jobs = planActorCollections(r.service, 'ldp.resource.patched', {
      ...signupPatch([{ predicate: { value: RDF_TYPE }, object: { value: `${AS}Note` } }]),
      webId: 'https://pod.example/bob'
    });
    const replies = jobs.find((j: PlannedJob) => j.collection.path === '/replies');
    expect(replies.webId).toBe('https://pod.example/bob');
  });

  test('created actors are handled; created non-actors and unchanged updates are not', () => {
    const r = registry();
    const created = { resourceUri: ACTOR, newData: { type: ['Person'] } };
    expect(planActorCollections(r.service, 'ldp.resource.created', created)).toHaveLength(ACTOR_COLLECTIONS.length);
    expect(
      planActorCollections(r.service, 'ldp.resource.created', { resourceUri: ACTOR, newData: { type: 'Note' } })
    ).toBeNull();
    const same = { resourceUri: ACTOR, oldData: { type: ['Person'] }, newData: { type: ['Person'] } };
    expect(planActorCollections(r.service, 'ldp.resource.updated', same)).toBeNull();
    const changed = { resourceUri: ACTOR, oldData: { type: ['Note'] }, newData: { type: ['Person'] } };
    expect(planActorCollections(r.service, 'ldp.resource.updated', changed)).toHaveLength(ACTOR_COLLECTIONS.length);
  });
});

describe('ActorCollectionsBootstrapMiddleware', () => {
  test('attaches a signing-up actor’s collections with bounded concurrency, readiness ones first', async () => {
    const r = registry();
    r.ctx.params = signupPatch();
    const { wrapped, original } = handlerFor(r.service, { enabled: true, concurrency: 3 });
    await wrapped(r.ctx);
    expect(original).not.toHaveBeenCalled();
    expect(r.attached.sort()).toEqual(ACTOR_COLLECTIONS.map(c => c.path).sort());
    expect(r.order.slice(0, 3)).toEqual(['/outbox', '/inbox', '/followers']);
    expect(r.maxInFlight()).toBe(3);
    expect(r.logs.info[0]![0]).toMatch(/8\/8 collections .* \(ldp\.resource\.patched\)/);
  });

  test('waits for the collection container once, polling quickly, before attaching anything', async () => {
    const r = registry({ containerExistsAfter: 2 });
    r.ctx.params = signupPatch();
    let attachedBeforeReady = false;
    r.service.actions.createAndAttachCollection.mockImplementation(async () => {
      if (r.existChecks() < 3) attachedBeforeReady = true;
    });
    const { wrapped } = handlerFor(r.service, { enabled: true });
    const started = Date.now();
    await wrapped(r.ctx);
    expect(attachedBeforeReady).toBe(false);
    expect(r.existChecks()).toBe(3);
    expect(Date.now() - started).toBeLessThan(1000);
    const waits = r.ctx.call.mock.calls.filter(([a]) => a === 'activitypub.collection.waitForContainerCreation');
    expect(waits).toHaveLength(1);
  });

  test('tries every collection and rethrows the first failure afterwards', async () => {
    const r = registry({ failPaths: ['/inbox', '/muted'] });
    r.ctx.params = signupPatch();
    const { wrapped } = handlerFor(r.service, { enabled: true, concurrency: 2 });
    await expect(wrapped(r.ctx)).rejects.toThrow('boom /inbox');
    expect(r.attached).toHaveLength(ACTOR_COLLECTIONS.length - 2);
    expect(r.logs.warn).toHaveLength(2);
  });

  test('leaves events without an actor type to the original handler', async () => {
    const r = registry();
    r.ctx.params = {
      resourceUri: ACTOR,
      triplesAdded: [{ predicate: { value: RDF_TYPE }, object: { value: `${AS}Note` } }]
    };
    const { wrapped, original } = handlerFor(r.service, { enabled: true });
    await expect(wrapped(r.ctx)).resolves.toBe('original');
    expect(original).toHaveBeenCalledWith(r.ctx);
    expect(r.ctx.call).not.toHaveBeenCalled();
  });

  test('returns without waiting when an actor type has no registered collections', async () => {
    const r = registry();
    r.service.getCollectionsByType.mockReturnValue([]);
    r.ctx.params = signupPatch();
    const { wrapped, original } = handlerFor(r.service, { enabled: true });
    await wrapped(r.ctx);
    expect(original).not.toHaveBeenCalled();
    expect(r.ctx.call).not.toHaveBeenCalled();
  });

  test('wraps created, updated and patched; the off switch, other events and other services keep the original', () => {
    const r = registry();
    const next = jest.fn();
    const on = ActorCollectionsBootstrapMiddleware({ enabled: true });
    for (const name of ['ldp.resource.created', 'ldp.resource.updated', 'ldp.resource.patched']) {
      expect(on.localEvent(next, { name, service: r.service })).not.toBe(next);
    }
    expect(on.localEvent(next, { name: 'ldp.resource.deleted', service: r.service })).toBe(next);
    expect(on.localEvent(next, { name: 'ldp.resource.patched', service: { ...r.service, name: 'ldp.registry' } })).toBe(
      next
    );
    const off = ActorCollectionsBootstrapMiddleware({ enabled: false });
    expect(off.localEvent(next, { name: 'ldp.resource.patched', service: r.service })).toBe(next);
  });
});
