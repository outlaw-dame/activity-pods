const {
  createStoreClient,
  createKeyedLock,
  parseNQuads,
  fingerprint,
  sameFingerprint,
  queryForm,
  queryShape,
  compareResults
} = require('../utils/triplestore-mirror.mts');
const { createMirror, parseStoreUrl, RECREATE_AFTER } = require('../mixins/triplestore-mirror.mts');
const { resolveTriplestoreMirrorSettings } = require('../utils/triplestore-config.mts');

const fp = text => fingerprint(parseNQuads(text));
const tick = () => new Promise(resolve => setImmediate(resolve));

// An in-memory stand-in for a store's HTTP API: datasets hold N-Quads text, updates are recorded
const fakeStore = () => {
  // broken: datasets whose loads fail as Fuseki's do after an interrupted creation, until they are deleted
  const store = { failUpdates: false, broken: new Set(), loadStatus: null, refuses: null, deletes: [], creates: [] };
  const datasets = new Map();
  const updates = [];
  const respond = (status, body = '') => ({ ok: status < 300, status, text: async () => body });
  const fetchImpl = async (url, { method, body }) => {
    if (store.down) throw Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' });
    const path = new URL(url).pathname.replace(/^\/+/, '');
    if (path === '$/datasets' && method === 'GET') {
      return respond(200, JSON.stringify({ datasets: [...datasets.keys()].map(d => ({ 'ds.name': `/${d}` })) }));
    }
    if (path === '$/datasets' && method === 'POST') {
      const name = new URLSearchParams(body).get('dbName');
      if (datasets.has(name)) return respond(409);
      store.creates.push(name);
      datasets.set(name, '');
      return respond(200);
    }
    const admin = /^\$\/datasets\/(.+)$/.exec(path);
    if (admin) {
      if (!datasets.has(admin[1])) return respond(404);
      if (method === 'DELETE') {
        store.deletes.push(admin[1]);
        datasets.delete(admin[1]);
        store.broken.delete(admin[1]);
      }
      return respond(200);
    }
    const [dataset, operation] = path.split('/');
    if (!datasets.has(dataset)) return respond(404);
    if (operation === 'update') {
      if (store.failUpdates) return respond(503, 'down');
      if (body === 'DROP SILENT ALL') datasets.set(dataset, '');
      else updates.push({ dataset, body });
      return respond(200);
    }
    if (operation === 'data' && method === 'GET') return respond(200, datasets.get(dataset));
    if (operation === 'data') {
      if (store.refuses && body.includes(store.refuses)) return respond(500, 'cannot load this');
      if (store.loadStatus) return respond(store.loadStatus, 'not now');
      if (store.broken.has(dataset)) return respond(500, 'No known block type for 0\n');
      datasets.set(dataset, body);
      return respond(200);
    }
    if (operation === 'query')
      return respond(200, JSON.stringify({ head: { vars: ['s'] }, results: { bindings: [] } }));
    return respond(400);
  };
  return Object.assign(store, { datasets, updates, fetchImpl });
};

const logger = { info: jest.fn(), warn: jest.fn(), debug: jest.fn() };

const setup = ({ primaryData = {}, readSample = 0, primaryQuery, sameStore = false } = {}) => {
  const mirrorStore = fakeStore();
  const primary = {
    exists: async d => sameStore || d in primaryData,
    dump: async d => primaryData[d],
    list: async () => Object.keys(primaryData),
    query: primaryQuery || (async () => JSON.stringify({ head: { vars: ['s'] }, results: { bindings: [] } }))
  };
  const mirror = createMirror({
    settings: { url: 'http://mirror.test/', password: 'x', readSample, fetchImpl: mirrorStore.fetchImpl },
    primary,
    logger
  });
  return { mirror, mirrorStore, primaryData };
};

describe('dataset fingerprints', () => {
  test('ignore blank node labels, xsd:string and language tag case, but not the data', () => {
    const a = fp(
      '<http://x/a> <http://x/p> _:b1 <http://g> .\n_:b1 <http://x/q> "Hi"@EN-gb <http://g> .\n<http://x/a> <http://x/n> "x"^^<http://www.w3.org/2001/XMLSchema#string> .\n'
    );
    const b = fp(
      '<http://x/a> <http://x/n> "x" .\n<http://x/a> <http://x/p> _:zz <http://g> .\n_:zz <http://x/q> "Hi"@en-gb <http://g> .\n'
    );
    expect(sameFingerprint(a, b)).toBe(true);
    const c = fp(
      '<http://x/a> <http://x/p> _:zz <http://g> .\n_:zz <http://x/q> "Ho"@en-gb <http://g> .\n<http://x/a> <http://x/n> "x" .\n'
    );
    expect(sameFingerprint(a, c)).toBe(false);
  });

  test('keep how blank nodes connect', () => {
    const nested = fp('<http://x/a> <http://x/p> _:1 .\n_:1 <http://x/p> _:2 .\n_:2 <http://x/v> "1" .\n');
    const flat = fp('<http://x/a> <http://x/p> _:1 .\n<http://x/a> <http://x/p> _:2 .\n_:2 <http://x/v> "1" .\n');
    expect(sameFingerprint(nested, flat)).toBe(false);
  });

  test('count two blank nodes with the same surroundings twice', () => {
    const one = fp('<urn:note> <urn:tag> _:a .\n_:a <urn:name> "same" .\n');
    const two = fp(
      '<urn:note> <urn:tag> _:a .\n_:a <urn:name> "same" .\n<urn:note> <urn:tag> _:b .\n_:b <urn:name> "same" .\n'
    );
    expect(two.total).toBe(4);
    expect(sameFingerprint(one, two)).toBe(false);
    // The same quad twice, as a CONSTRUCT answer may list it, is one quad
    expect(
      sameFingerprint(one, fp('<urn:note> <urn:tag> _:a .\n_:a <urn:name> "same" .\n_:a <urn:name> "same" .\n'))
    ).toBe(true);
  });

  test('fail closed on a cycle of blank nodes', () => {
    const cyclic = '_:1 <http://x/p> _:2 .\n_:2 <http://x/p> _:1 .\n';
    expect(sameFingerprint(fp(cyclic), fp(cyclic))).toBe(false);
  });
});

describe('query results', () => {
  const rows = (...values) =>
    JSON.stringify({
      head: { vars: ['s'] },
      results: { bindings: values.map(v => ({ s: { type: 'uri', value: v } })) }
    });

  test('the query form skips prefixes, comments and IRIs', () => {
    expect(queryForm('PREFIX ex: <http://select.example/ask#>\n# CONSTRUCT\nSELECT ?s WHERE { ?s ?p ?o }')).toBe(
      'SELECT'
    );
    expect(queryForm('PREFIX xsd: <http://www.w3.org/2001/XMLSchema#> SELECT ?s WHERE { ?s ?p "#ASK" }')).toBe(
      'SELECT'
    );
    expect(queryForm('ASK { ?s ?p ?o }')).toBe('ASK');
    expect(queryForm('CONSTRUCT { ?s ?p ?o } WHERE { ?s ?p ?o }')).toBe('CONSTRUCT');
  });

  test('unordered rows compare as a bag, ordered rows in order', () => {
    const unordered = queryShape('SELECT ?s WHERE { ?s ?p ?o }');
    expect(compareResults('SELECT', unordered, rows('a', 'b'), rows('b', 'a'))).toBeNull();
    expect(compareResults('SELECT', unordered, rows('a', 'b'), rows('a', 'c'))).toBe('rows');
    const ordered = queryShape('SELECT ?s WHERE { ?s ?p ?o } ORDER BY ?s');
    expect(compareResults('SELECT', ordered, rows('a', 'b'), rows('a', 'b'))).toBeNull();
    expect(compareResults('SELECT', ordered, rows('a', 'b'), rows('b', 'a'))).toBe('order');
    const page = queryShape('SELECT ?s WHERE { ?s ?p ?o } ORDER BY ?d LIMIT 2');
    expect(compareResults('SELECT', page, rows('a', 'b'), rows('a', 'c'))).toBe('page');
    const slice = queryShape('SELECT ?s WHERE { ?s ?p ?o } LIMIT 2');
    expect(compareResults('SELECT', slice, rows('a', 'b'), rows('c', 'd'))).toBeNull();
    expect(compareResults('SELECT', slice, rows('a', 'b'), rows('c'))).toBe('row-count');
  });

  test('blank nodes in rows and ASK and CONSTRUCT answers', () => {
    const bnode = label =>
      JSON.stringify({ head: { vars: ['s'] }, results: { bindings: [{ s: { type: 'bnode', value: label } }] } });
    expect(compareResults('SELECT', queryShape('SELECT ?s {}'), bnode('b0'), bnode('x9'))).toBeNull();
    expect(compareResults('ASK', {}, '{"boolean":true}', '{"boolean":false}')).toBe('ask');
    expect(compareResults('CONSTRUCT', {}, '_:a <http://x/p> "1" .\n', '_:z <http://x/p> "1" .\n')).toBeNull();
    expect(compareResults('CONSTRUCT', {}, '_:a <http://x/p> "1" .\n', '_:z <http://x/p> "2" .\n')).toBe('graph');
  });
});

describe('keyed lock', () => {
  test('runs work for one key in order and other keys in parallel', async () => {
    const lock = createKeyedLock();
    const order = [];
    let releaseFirst;
    const first = lock.run('a', () => new Promise(resolve => (releaseFirst = resolve)).then(() => order.push('a1')));
    const second = lock.run('a', async () => order.push('a2'));
    const other = lock.run('b', async () => order.push('b1'));
    await other;
    expect(order).toEqual(['b1']);
    expect(lock.busy('a')).toBe(true);
    releaseFirst();
    await Promise.all([first, second]);
    expect(order).toEqual(['b1', 'a1', 'a2']);
    expect(lock.busy('a')).toBe(false);
  });
});

describe('the mirror', () => {
  const ok = { ok: true, status: 200 };

  test('mirrors writes to a Pod in sync, in order, after the primary answered', async () => {
    const { mirror, mirrorStore } = setup();
    await mirror.created('alice');
    const responses = await Promise.all([
      mirror.write('alice', 'INSERT DATA { <a> <b> "1" }', 'application/sparql-update', async () => ok),
      mirror.write('alice', 'INSERT DATA { <a> <b> "2" }', 'application/sparql-update', async () => ok)
    ]);
    expect(responses).toEqual([ok, ok]);
    await mirror.settle('alice');
    expect(mirrorStore.updates.map(u => u.body)).toEqual([
      'INSERT DATA { <a> <b> "1" }',
      'INSERT DATA { <a> <b> "2" }'
    ]);
  });

  test('does not mirror a Pod it has not copied, and copies it', async () => {
    const { mirror, mirrorStore } = setup({
      primaryData: { bob: '<http://x/a> <http://x/p> _:b .\n_:b <http://x/v> "1" <http://semapps.org/webacl> .\n' }
    });
    await mirror.write('bob', 'INSERT DATA { <a> <b> "1" }', 'application/sparql-update', async () => ok);
    expect(mirrorStore.updates).toEqual([]);
    expect(mirror.status().byState).toEqual({ pending: 1 });
    expect(await mirror.copyAll()).toEqual({ listed: 1, copied: 1, failed: 0, gone: 0, orphansRemoved: 0 });
    expect(mirrorStore.datasets.get('bob')).toContain('_:b <http://x/v> "1" <http://semapps.org/webacl>');
    expect(mirror.status().byState).toEqual({ synced: 1 });
    // A restart of a mirror in sync loads nothing
    const again = await mirror.copy('bob');
    expect(again).toMatchObject({ result: 'synced', loaded: false });
  });

  test('marks a Pod for a new copy when a mirrored write fails, without failing the request', async () => {
    const { mirror, mirrorStore } = setup();
    await mirror.created('carol');
    mirrorStore.failUpdates = true;
    const response = await mirror.write('carol', 'INSERT DATA { <a> <b> "1" }', undefined, async () => ok);
    expect(response).toBe(ok);
    await mirror.settle('carol');
    expect(mirror.status()).toMatchObject({ writesFailed: 1, byState: { recopy: 1 } });
  });

  test('passes a primary failure on and mirrors nothing', async () => {
    const { mirror, mirrorStore } = setup();
    await mirror.created('dave');
    await expect(
      mirror.write('dave', 'INSERT DATA {}', undefined, async () => {
        throw new Error('primary down');
      })
    ).rejects.toThrow('primary down');
    expect(mirrorStore.updates).toEqual([]);
  });

  test('compares sampled reads and counts differences', async () => {
    let answer = JSON.stringify({ head: { vars: ['s'] }, results: { bindings: [] } });
    const { mirror } = setup({ readSample: 1, primaryQuery: async () => answer });
    await mirror.created('erin');
    mirror.maybeCheckRead('erin', 'SELECT ?s WHERE { ?s ?p ?o }');
    await tick();
    await tick();
    expect(mirror.status()).toMatchObject({ readsCompared: 1, readsSame: 1 });
    answer = JSON.stringify({ head: { vars: ['s'] }, results: { bindings: [{ s: { type: 'uri', value: 'x' } }] } });
    mirror.maybeCheckRead('erin', 'SELECT ?s WHERE { ?s ?p ?o }');
    await tick();
    await tick();
    expect(mirror.status()).toMatchObject({ readsCompared: 2, readsDifferent: 1, differences: { rows: 1 } });
    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining('triplestore mirror difference'));
    expect(mirror.status().byState).toEqual({ recopy: 1 });
    // The query text never reaches the log, only its hash
    expect(JSON.stringify(logger.warn.mock.calls)).not.toContain('?s ?p ?o');
  });

  test('removes a deleted Pod from the mirror', async () => {
    const { mirror, mirrorStore } = setup();
    await mirror.created('fred');
    expect(mirrorStore.datasets.has('fred')).toBe(true);
    await mirror.deleted('fred');
    expect(mirrorStore.datasets.has('fred')).toBe(false);
    expect(mirror.status().pods).toBe(0);
  });

  test('keeps a Pod on the mirror when the primary refuses to delete it', async () => {
    const { mirror, mirrorStore } = setup();
    await mirror.created('gina');
    await expect(
      mirror.deleted('gina', async () => {
        throw new Error("Can't expel: Active transactions");
      })
    ).rejects.toThrow(/expel/);
    expect(mirrorStore.datasets.has('gina')).toBe(true);
    expect(mirror.status().byState).toEqual({ synced: 1 });
    expect(await mirror.deleted('gina', async () => 'deleted')).toBe('deleted');
    expect(mirrorStore.datasets.has('gina')).toBe(false);
  });

  test('refuses to mirror to the primary store under another name', async () => {
    const { mirror, mirrorStore } = setup({ sameStore: true });
    await expect(mirror.copyAll()).rejects.toThrow(/leads to the primary store/);
    await mirror.created('ines');
    expect(mirror.status().byState).toEqual({ recopy: 1 });
    await mirror.write('ines', 'INSERT DATA { <a> <b> "1" }', undefined, async () => ({ ok: true }));
    await mirror.settle('ines');
    expect(mirrorStore.updates).toEqual([]);
    // The probe dataset is gone again
    expect([...mirrorStore.datasets.keys()].filter(d => d.startsWith('mirror-probe-'))).toEqual([]);
  });

  test('removes a Pod from the mirror that the primary no longer has', async () => {
    const { mirror, mirrorStore } = setup({ primaryData: { kept: '' } });
    mirrorStore.datasets.set('gone', '<http://x/a> <http://x/p> "1" .\n');
    expect(await mirror.copyAll()).toMatchObject({ orphansRemoved: 1, copied: 1 });
    expect([...mirrorStore.datasets.keys()]).toEqual(['kept']);
  });

  test('retires stale absent state after both stores no longer have the Pod', async () => {
    const { mirror, mirrorStore, primaryData } = setup({ primaryData: { retired: '' } });
    await mirror.copyAll();
    delete primaryData.retired;
    mirrorStore.datasets.delete('retired');
    // A late failed write left a bookkeeping entry after deletion.
    await mirror.write('retired', 'INSERT DATA {}', undefined, async () => ok);
    await mirror.settle('retired');
    expect(mirror.status().notSynced).toEqual([{ dataset: 'retired', state: 'recopy' }]);
    expect(await mirror.copyAll()).toMatchObject({ listed: 0, orphansRemoved: 0 });
    expect(mirror.status()).toMatchObject({ pods: 0, busyPods: 0, notSynced: [] });
  });

  test('coalesces equivalent full repairs and serializes stronger repair after a sweep', async () => {
    const mirrorStore = fakeStore();
    let listCalls = 0;
    let release;
    const primary = {
      exists: async d => d === 'alice',
      dump: async () => '',
      list: async () => {
        listCalls++;
        if (listCalls === 1) await new Promise(resolve => { release = resolve; });
        return ['alice'];
      }
    };
    const mirror = createMirror({
      settings: { url: 'http://mirror.test/', fetchImpl: mirrorStore.fetchImpl },
      primary, logger
    });
    const sweep = mirror.sweep();
    while (!release) await tick();
    const manual = mirror.copyAll({ force: true });
    const duplicate = mirror.copyAll({ force: true });
    await tick();
    expect(listCalls).toBe(1);
    release();
    await Promise.all([sweep, manual, duplicate]);
    expect(listCalls).toBe(2);
    expect(mirror.status()).toMatchObject({ pods: 1, byState: { synced: 1 }, busyPods: 0 });
  });

  test('a stale primary listing cannot resurrect an already deleted Pod state', async () => {
    const mirrorStore = fakeStore();
    let release;
    let present = true;
    const primary = {
      exists: async d => d === 'stale' && present,
      dump: async () => '',
      list: async () => {
        const snapshot = present ? ['stale'] : [];
        await new Promise(resolve => { release = resolve; });
        return snapshot;
      }
    };
    const mirror = createMirror({
      settings: { url: 'http://mirror.test/', fetchImpl: mirrorStore.fetchImpl },
      primary, logger
    });
    const pass = mirror.copyAll();
    while (!release) await tick();
    present = false;
    await mirror.deleted('stale');
    release();
    await pass;
    expect(mirror.status()).toMatchObject({ pods: 0, notSynced: [], busyPods: 0 });
  });

  test('copies again at the next sweep once a mirror that was down answers, without backing off', async () => {
    const { mirror, mirrorStore } = setup({ primaryData: { hana: '<http://x/a> <http://x/p> "1" .\n' } });
    expect(await mirror.copyAll()).toMatchObject({ copied: 1 });
    // The mirror goes down; a mirrored write fails and the Pod is due for a new copy, which fails too
    mirrorStore.down = true;
    await mirror.write('hana', 'INSERT DATA { <a> <b> "2" }', undefined, async () => ({ ok: true }));
    await mirror.settle('hana');
    expect(await mirror.copy('hana')).toMatchObject({ result: 'failed' });
    mirrorStore.down = false;
    // The sweep only copies Pods whose retry time has come
    expect(await mirror.sweep()).toMatchObject({ copied: 1, failed: 0 });
    expect(mirror.status().byState).toEqual({ synced: 1 });
  });
});

describe('a dataset the mirror store cannot use', () => {
  const DATA = '<http://x/a> <http://x/p> "1" .\n';
  const podDeletes = store => store.deletes.filter(d => !d.startsWith('mirror-probe-'));
  // Every temporary dataset made was removed again
  const expectNoProbeLeft = (store, atLeast) => {
    const isProbe = d => d.startsWith('mirror-probe-');
    expect(store.creates.filter(isProbe).length).toBeGreaterThanOrEqual(atLeast);
    expect([...store.datasets.keys()].filter(isProbe)).toEqual([]);
  };
  const fail = async (mirror, dataset, times) => {
    for (let i = 0; i < times; i++) expect(await mirror.copy(dataset)).toMatchObject({ result: 'failed' });
  };

  // Both stores behind the real HTTP client, so that a deletion sent to the primary would be seen
  const twoStores = () => {
    const primaryStore = fakeStore();
    const mirrorStore = fakeStore();
    const requests = [];
    const primary = createStoreClient({
      url: 'http://primary.test/',
      fetchImpl: (url, init) => {
        requests.push({ method: init.method, path: new URL(url).pathname });
        return primaryStore.fetchImpl(url, init);
      }
    });
    const mirror = createMirror({
      settings: { url: 'http://mirror.test/', readSample: 0, fetchImpl: mirrorStore.fetchImpl },
      primary,
      logger
    });
    return { mirror, primaryStore, mirrorStore, requests };
  };

  test('is deleted and made again there after repeated failures, and the primary is only read', async () => {
    const { mirror, primaryStore, mirrorStore, requests } = twoStores();
    primaryStore.datasets.set('new9000', DATA);
    // What the restart left: a dataset that exists, reads as empty and cannot be loaded
    mirrorStore.datasets.set('new9000', '');
    mirrorStore.broken.add('new9000');

    await fail(mirror, 'new9000', RECREATE_AFTER - 1);
    expect(podDeletes(mirrorStore)).toEqual([]);
    expect(await mirror.copy('new9000')).toMatchObject({ result: 'synced', loaded: true });

    expect(podDeletes(mirrorStore)).toEqual(['new9000']);
    expect(mirrorStore.datasets.get('new9000')).toBe(DATA);
    // One to check the stores differ at the start, one before the deletion, one that took the Pod's data
    expectNoProbeLeft(mirrorStore, 3);
    expect(mirror.status()).toMatchObject({ recreated: 1, byState: { synced: 1 } });
    expect(requests.length).toBeGreaterThan(0);
    expect(requests.filter(r => r.method !== 'GET')).toEqual([]);
    expect(primaryStore.deletes).toEqual([]);
    expect(primaryStore.datasets.get('new9000')).toBe(DATA);
  });

  test('recovers through the sweep alone, with its back-off', async () => {
    const { mirror, mirrorStore } = setup({ primaryData: { ivan: DATA } });
    mirrorStore.datasets.set('ivan', '');
    mirrorStore.broken.add('ivan');
    let now = Date.now();
    const clock = jest.spyOn(Date, 'now').mockImplementation(() => now);
    try {
      for (const minutes of [1, 2]) {
        expect(await mirror.sweep()).toMatchObject({ failed: 1 });
        now += minutes * 60000 - 1;
        expect(await mirror.sweep()).toMatchObject({ failed: 0, copied: 0 });
        now += 1;
      }
      expect(await mirror.sweep()).toMatchObject({ copied: 1, failed: 0 });
    } finally {
      clock.mockRestore();
    }
    expect(podDeletes(mirrorStore)).toEqual(['ivan']);
  });

  test('is not deleted because the mirror is unreachable, not ready or refuses the load', async () => {
    const { mirror, mirrorStore } = setup({ primaryData: { judy: DATA } });
    mirrorStore.datasets.set('judy', '');
    for (const status of [400, 401, 502, 503, 504]) {
      mirrorStore.loadStatus = status;
      await fail(mirror, 'judy', RECREATE_AFTER + 1);
    }
    mirrorStore.loadStatus = null;
    mirrorStore.down = true;
    await fail(mirror, 'judy', RECREATE_AFTER + 1);
    mirrorStore.down = false;
    expect(await mirror.copy('judy')).toMatchObject({ result: 'synced' });
    expect(podDeletes(mirrorStore)).toEqual([]);
    expect(mirror.status().recreated).toBe(0);
  });

  test('is not deleted because the primary fails with a 500', async () => {
    const { mirror, primaryStore, mirrorStore } = twoStores();
    primaryStore.datasets.set('kim', DATA);
    await mirror.copy('kim');
    const { fetchImpl } = primaryStore;
    primaryStore.fetchImpl = async (url, init) =>
      url.endsWith('/data') ? { ok: false, status: 500, text: async () => 'broken' } : fetchImpl(url, init);
    await fail(mirror, 'kim', RECREATE_AFTER + 1);
    expect(podDeletes(mirrorStore)).toEqual([]);
    expect(mirrorStore.datasets.get('kim')).toBe(DATA);
  });

  test('is not deleted once the mirror URL has come to lead to the primary', async () => {
    const { mirror, primaryStore, mirrorStore } = twoStores();
    primaryStore.datasets.set('lea', DATA);
    mirrorStore.datasets.set('lea', '');
    mirrorStore.broken.add('lea');
    await fail(mirror, 'lea', RECREATE_AFTER - 1);
    // From here on the primary client reaches the same store as the mirror's
    primaryStore.fetchImpl = async (url, init) =>
      url.endsWith('/data') ? { ok: true, status: 200, text: async () => DATA } : mirrorStore.fetchImpl(url, init);
    await fail(mirror, 'lea', 1);
    expect(logger.warn).toHaveBeenCalledWith(expect.stringMatching(/dataset kept .*leads to the primary store/));
    expect(podDeletes(mirrorStore)).toEqual([]);
  });

  test('no dataset is deleted when the whole store fails with a 500', async () => {
    const { mirror, mirrorStore } = setup({ primaryData: { mia: DATA, noa: DATA } });
    await mirror.copyAll();
    mirrorStore.datasets.set('mia', '');
    mirrorStore.datasets.set('noa', '');
    mirrorStore.loadStatus = 500;
    for (const dataset of ['mia', 'noa']) await fail(mirror, dataset, 2 * RECREATE_AFTER);
    expect(podDeletes(mirrorStore)).toEqual([]);
    expect(mirror.status()).toMatchObject({ recreated: 0, copiesFailed: 4 * RECREATE_AFTER });
    expectNoProbeLeft(mirrorStore, 3);
    // Once the store works again, an ordinary copy is enough
    mirrorStore.loadStatus = null;
    expect(await mirror.copyAll()).toMatchObject({ copied: 2, failed: 0 });
    expect(podDeletes(mirrorStore)).toEqual([]);
  });

  test('is not deleted when its reads fail and the store takes no new dataset either', async () => {
    const mirrorStore = fakeStore();
    mirrorStore.datasets.set('old', DATA);
    const { fetchImpl } = mirrorStore;
    const failing = createMirror({
      settings: {
        url: 'http://mirror.test/',
        fetchImpl: async (url, init) =>
          url.endsWith('/data') ? { ok: false, status: 500, text: async () => 'disk error' } : fetchImpl(url, init)
      },
      primary: { exists: async d => d === 'old', dump: async () => DATA, list: async () => ['old'] },
      logger
    });
    await fail(failing, 'old', 2 * RECREATE_AFTER);
    expect(podDeletes(mirrorStore)).toEqual([]);
    expect(mirrorStore.datasets.get('old')).toBe(DATA);
  });

  test('is not deleted when the store cannot load the content of the Pod', async () => {
    const { mirror, mirrorStore } = setup({ primaryData: { odd: '<http://x/a> <http://x/p> "poison" .\n', pia: DATA } });
    mirrorStore.refuses = 'poison';
    await fail(mirror, 'odd', 2 * RECREATE_AFTER);
    expect(podDeletes(mirrorStore)).toEqual([]);
    expectNoProbeLeft(mirrorStore, 2);
    expect(await mirror.copy('pia')).toMatchObject({ result: 'synced' });
  });

  test('is not deleted at every copy when making it again did not help', async () => {
    const { mirror, mirrorStore } = setup({ primaryData: { quin: DATA } });
    // Breaks again each time it is made, while other datasets work
    mirrorStore.broken = { has: d => d === 'quin', delete: () => true };
    await fail(mirror, 'quin', 2 * RECREATE_AFTER - 1);
    expect(podDeletes(mirrorStore)).toEqual(['quin']);
    await fail(mirror, 'quin', 1);
    expect(podDeletes(mirrorStore)).toEqual(['quin', 'quin']);
  });

  test('a temporary dataset left behind by a check cut short is removed by the next sweep', async () => {
    const { mirror, mirrorStore } = setup({ primaryData: { rosa: DATA } });
    mirrorStore.datasets.set('mirror-probe-0123456789ab', DATA);
    expect(await mirror.sweep()).toMatchObject({ copied: 1, orphansRemoved: 1 });
    expect([...mirrorStore.datasets.keys()]).toEqual(['rosa']);
  });
});

describe('settings', () => {
  test('off unless a URL is set, and refuses unsafe settings', () => {
    expect(resolveTriplestoreMirrorSettings({})).toBeNull();
    expect(() => resolveTriplestoreMirrorSettings({ SEMAPPS_TRIPLESTORE_MIRROR_URL: 'http://m:3030' })).toThrow(
      /PASSWORD/
    );
    expect(() =>
      resolveTriplestoreMirrorSettings(
        { SEMAPPS_TRIPLESTORE_MIRROR_URL: 'http://f:3030/', SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD: 'p' },
        'http://f:3030'
      )
    ).toThrow(/primary store/);
    expect(() =>
      resolveTriplestoreMirrorSettings({
        SEMAPPS_TRIPLESTORE_MIRROR_URL: 'http://m:3030',
        SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD: 'p',
        SEMAPPS_TRIPLESTORE_MIRROR_READ_SAMPLE: '2'
      })
    ).toThrow(/READ_SAMPLE/);
    expect(
      resolveTriplestoreMirrorSettings({
        SEMAPPS_TRIPLESTORE_MIRROR_URL: 'http://m:3030',
        SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD: 'p',
        SEMAPPS_TRIPLESTORE_MIRROR_COPY_ON_START: 'false'
      })
    ).toEqual({
      url: 'http://m:3030',
      user: 'admin',
      password: 'p',
      readSample: 0.02,
      copyOnStart: false,
      copyConcurrency: 2,
      timeoutMs: 15000
    });
  });

  test('store URLs map to a dataset and an operation', () => {
    expect(parseStoreUrl('http://f:3030/', 'http://f:3030/alice/update')).toEqual({
      dataset: 'alice',
      operation: 'update'
    });
    expect(parseStoreUrl('http://f:3030', 'http://f:3030/alice/query')).toEqual({
      dataset: 'alice',
      operation: 'query'
    });
    expect(parseStoreUrl('http://f:3030/', 'http://f:3030/$/datasets')).toBeNull();
    expect(parseStoreUrl('http://f:3030/', 'http://other/alice/update')).toBeNull();
  });
});
