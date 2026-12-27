'use strict';

const Redis = require('ioredis');
const { ServiceBroker, Cachers } = require('moleculer');
const { IndexedRedisCacher, parseIndexablePattern, splitKey } = require('../lib/indexed-redis-cacher.mts');

// The parts of a broker node, a cacher and a fake store that these tests touch.
interface NodeInfo {
  id: string;
  metadata: Record<string, string>;
  services?: { name: string }[];
}
interface KeyedCacher {
  client: { keys(pattern: string): Promise<string[]> };
  prefix: string;
}
interface FleetState {
  others: NodeInfo[];
  recheck: () => void;
}
interface StoreState {
  data: Record<string, string>;
  gate: Promise<unknown> | null;
  reads: number;
}

const REDIS_URL = process.env.APDM_TEST_REDIS_URL || 'redis://127.0.0.1:6379/15';

async function redisAvailable() {
  const client = new Redis(REDIS_URL, { lazyConnect: true, maxRetriesPerRequest: 0, enableOfflineQueue: false });
  try {
    await client.connect();
    await client.ping();
    return true;
  } catch {
    return false;
  } finally {
    client.disconnect();
  }
}

describe('indexed redis cacher pattern parsing', () => {
  test('accepts only <action>:<literal prefix>** patterns', () => {
    expect(parseIndexablePattern('ldp.resource.get:https://pod.example/alice/data/x**')).toEqual({
      action: 'ldp.resource.get',
      prefix: 'https://pod.example/alice/data/x'
    });
    expect(parseIndexablePattern('ldp.container.get:**')).toEqual({ action: 'ldp.container.get', prefix: '' });
    expect(parseIndexablePattern('**')).toBeNull();
    expect(parseIndexablePattern('*')).toBeNull();
    expect(parseIndexablePattern('ldp.resource.get:https://a?b**')).toBeNull();
    expect(parseIndexablePattern('ldp.resource.get:a*b**')).toBeNull();
    expect(parseIndexablePattern('ldp.resource.get:[ab]**')).toBeNull();
    expect(parseIndexablePattern('ldp.resource.get:abc')).toBeNull();
    expect(parseIndexablePattern(['x:**'])).toBeNull();
  });

  test('splits keys at the first colon only', () => {
    expect(splitKey('ldp.resource.get:https://a.example/x|system')).toEqual({
      action: 'ldp.resource.get',
      member: 'https://a.example/x|system'
    });
    expect(splitKey('nocolon')).toBeNull();
    expect(splitKey(':leading')).toBeNull();
  });
});

describe('indexed redis cacher against real Redis', () => {
  let available = false;
  beforeAll(async () => {
    available = await redisAvailable();
    if (!available && process.env.APDM_TEST_REDIS_REQUIRED === 'true') {
      throw new Error(`Redis is required at ${REDIS_URL}`);
    }
  });

  async function makeBroker(cacher: unknown) {
    const broker = new ServiceBroker({ logger: false, cacher });
    await broker.start();
    return broker;
  }

  async function remainingKeys(cacher: KeyedCacher) {
    const keys = await cacher.client.keys(`${cacher.prefix}*`);
    return keys
      .filter(key => !key.includes('__lexidx__') && !key.includes('__expidx__') && !key.includes('__gen__'))
      .map(key => key.slice(cacher.prefix.length))
      .sort();
  }

  const KEYS = [
    'ldp.resource.get:https://pod.example/alice/data/activities/1|system',
    'ldp.resource.get:https://pod.example/alice/data/activities/1|https://pod.example/bob',
    'ldp.resource.get:https://pod.example/alice/data/activities/10|system',
    'ldp.resource.get:https://pod.example/alice/data/activities/1/replies|system',
    'ldp.resource.get:https://pod.example/bob/data/activities/1|system',
    'ldp.resource.getTypes:https://pod.example/alice/data/activities/1|system',
    'ldp.container.get:https://pod.example/alice/inbox|system',
    'ldp.container.get:https://pod.example/alice/inbox|https://pod.example/alice',
    'ldp.container.get:https://pod.example/alice/inbox-archive|system',
    'other.action:éàü unicode|x'
  ];
  const PATTERNS = [
    ['ldp.resource.get:https://pod.example/alice/data/activities/1**'],
    ['ldp.resource.getTypes:https://pod.example/alice/data/activities/1**'],
    ['ldp.container.get:https://pod.example/alice/inbox**'],
    ['other.action:éà**'],
    [
      'ldp.resource.get:https://pod.example/alice/data/activities/1**',
      'ldp.container.get:https://pod.example/alice/inbox**'
    ],
    ['ldp.resource.get:**'],
    ['ldp.resource.get:https://pod.example/*/data/activities/1**']
  ];

  test.each(PATTERNS)('clean %j leaves exactly what the upstream SCAN clean leaves', async (...patterns) => {
    if (!available) return;
    const upstream = new Cachers.Redis({ redis: REDIS_URL, prefix: 'apdm-test-up', ttl: 60 });
    const indexed = new IndexedRedisCacher({ redis: REDIS_URL, prefix: 'apdm-test-ix', ttl: 60 });
    const brokers = [await makeBroker(upstream), await makeBroker(indexed)];
    try {
      await indexed.ready;
      await upstream.clean('**');
      for (const key of KEYS) {
        await upstream.set(key, { key });
        await indexed.set(key, { key });
      }
      await upstream.clean(patterns.length === 1 ? patterns[0] : patterns);
      await indexed.clean(patterns.length === 1 ? patterns[0] : patterns);
      expect(await remainingKeys(indexed)).toEqual(await remainingKeys(upstream));
      for (const key of await remainingKeys(indexed)) {
        await expect(indexed.get(key)).resolves.toEqual({ key });
      }
    } finally {
      await indexed.clean('**');
      await upstream.clean('**');
      await Promise.all(brokers.map(broker => broker.stop()));
    }
  });

  test('a set racing with a clean is never left unindexed', async () => {
    if (!available) return;
    const indexed = new IndexedRedisCacher({ redis: REDIS_URL, prefix: 'apdm-test-race', ttl: 60 });
    const broker = await makeBroker(indexed);
    try {
      await indexed.ready;
      const key = 'ldp.resource.get:https://pod.example/x|system';
      await Promise.all(
        Array.from({ length: 50 }, (_, index) =>
          index % 2 ? indexed.set(key, index) : indexed.clean('ldp.resource.get:https://pod.example/x**')
        )
      );
      if ((await indexed.get(key)) !== null) {
        await indexed.clean('ldp.resource.get:https://pod.example/x**');
        expect(await indexed.get(key)).toBeNull();
      }
    } finally {
      await indexed.clean('**');
      await broker.stop();
    }
  });

  test('sweeps index members of expired keys without dropping live ones', async () => {
    if (!available) return;
    const indexed = new IndexedRedisCacher({ redis: REDIS_URL, prefix: 'apdm-test-sweep', ttl: 1 });
    const broker = await makeBroker(indexed);
    try {
      await indexed.ready;
      await indexed.set('a.b:expired', 1, 1);
      await indexed.set('a.b:live', 2, 600);
      const pruned = await indexed.sweepExpired(Date.now() + 5000);
      expect(pruned).toBe(1);
      const members = await indexed.client.zrange(`${indexed.prefix}__lexidx__:a.b`, 0, -1);
      expect(members).toEqual(['live']);
      await indexed.clean('a.b:**');
      expect(await indexed.get('a.b:live')).toBeNull();
    } finally {
      await indexed.clean('**');
      await broker.stop();
    }
  });

  test('flushes pre-existing unindexed keys at startup', async () => {
    if (!available) return;
    const legacy = new Cachers.Redis({ redis: REDIS_URL, prefix: 'apdm-test-flush', ttl: 60 });
    const legacyBroker = await makeBroker(legacy);
    await legacy.set('ldp.resource.get:https://pod.example/old|system', 1);
    await legacyBroker.stop();
    const indexed = new IndexedRedisCacher({ redis: REDIS_URL, prefix: 'apdm-test-flush', ttl: 60 });
    const broker = await makeBroker(indexed);
    try {
      await indexed.ready;
      expect(await indexed.get('ldp.resource.get:https://pod.example/old|system')).toBeNull();
    } finally {
      await indexed.clean('**');
      await broker.stop();
    }
  });
  test('mixed fleet: no hits or stores while a legacy node is present, one flush when it leaves', async () => {
    if (!available) return;
    const indexed = new IndexedRedisCacher({ redis: REDIS_URL, prefix: 'apdm-test-mixed-ix1', ttl: 60 });
    const broker = await makeBroker(indexed);
    let others: NodeInfo[] = [];
    jest
      .spyOn(broker.registry, 'getNodeList')
      .mockImplementation(() => [{ id: broker.nodeID, metadata: { apdmActionCache: 'indexed-v1' } }, ...others]);
    const recheck = () => {
      indexed.legacyCheckedAt = 0;
    };
    try {
      await indexed.ready;
      const key = 'ldp.resource.get:https://pod.example/a/x|system';
      await indexed.set(key, 1);
      expect(await indexed.get(key)).toBe(1);

      // An older node joins: this cacher stops serving and storing.
      others = [{ id: 'old-node', metadata: {}, services: [{ name: '$node' }, { name: 'ldp.resource' }] }];
      recheck();
      expect(await indexed.get(key)).toBeNull();
      await indexed.set('ldp.resource.get:https://pod.example/a/y|system', 2);
      expect(await indexed.client.exists(`${indexed.prefix}ldp.resource.get:https://pod.example/a/y|system`)).toBe(0);

      // It leaves: entries cached before it appeared may be stale, so the namespace is flushed once.
      // A client-only broker (no services but $node, no cache metadata) never pauses caching.
      others = [
        { id: 'measure-client', metadata: {}, services: [{ name: '$node' }] },
        { id: 'new-node', metadata: { apdmActionCache: 'indexed-v1' } },
        { id: 'group-node', metadata: { apdmActionCache: 'none' } }
      ];
      recheck();
      expect(await indexed.get(key)).toBeNull();
      await indexed.set(key, 3);
      expect(await indexed.get(key)).toBe(3);

      // A node with the kill switch set (scan) also counts as legacy.
      others = [{ id: 'switched-off', metadata: { apdmActionCache: 'scan' }, services: [{ name: 'webacl.resource' }] }];
      recheck();
      expect(await indexed.get(key)).toBeNull();
    } finally {
      others = [];
      recheck();
      await indexed.clean('**');
      await broker.stop();
    }
  });

  test('startup flush clears indexed entries atomically and never deletes index sets of concurrent sets', async () => {
    if (!available) return;
    const prefix = 'apdm-test-restart-ix1';
    const first = new IndexedRedisCacher({ redis: REDIS_URL, prefix, ttl: 60 });
    const firstBroker = await makeBroker(first);
    await first.ready;
    await first.set('ldp.resource.get:https://pod.example/old|system', 1);
    const second = new IndexedRedisCacher({ redis: REDIS_URL, prefix, ttl: 60 });
    const secondBroker = await makeBroker(second);
    try {
      // Sets from the running node race the new node's startup flush.
      const racing = Array.from({ length: 40 }, (_, i) =>
        first.set(`ldp.resource.get:https://pod.example/r${i}|system`, i)
      );
      await Promise.all([second.ready, ...racing]);
      expect(await second.get('ldp.resource.get:https://pod.example/old|system')).toBeNull();
      // Whatever survived the flush is still indexed, so a prefix clean removes all of it.
      await second.clean('ldp.resource.get:https://pod.example/**');
      const left = (await second.client.keys(`${second.prefix}ldp.resource.get:*`)).length;
      expect(left).toBe(0);
    } finally {
      await second.clean('**');
      await Promise.all([firstBroker.stop(), secondBroker.stop()]);
    }
  });

  function fleet(
    indexed: { legacyCheckedAt: number },
    broker: { nodeID: string; registry: { getNodeList(): NodeInfo[] } }
  ) {
    // recheck is set just below.
    const state = { others: [] as NodeInfo[] } as FleetState;
    jest
      .spyOn(broker.registry, 'getNodeList')
      .mockImplementation(() => [{ id: broker.nodeID, metadata: { apdmActionCache: 'indexed-v1' } }, ...state.others]);
    state.recheck = () => {
      indexed.legacyCheckedAt = 0;
    };
    return state;
  }
  const OLD_NODE = { id: 'old-node', metadata: {}, services: [{ name: '$node' }, { name: 'ldp.resource' }] };

  test('while an older node is present, cleans also invalidate its namespace; it is emptied when it leaves', async () => {
    if (!available) return;
    const legacy = new Cachers.Redis({ redis: REDIS_URL, prefix: 'apdm-test-leg', ttl: 60 });
    const legacyBroker = await makeBroker(legacy);
    const indexed = new IndexedRedisCacher({
      redis: REDIS_URL,
      prefix: 'apdm-test-leg-ix1',
      legacyPrefix: 'apdm-test-leg',
      ttl: 60
    });
    const broker = await makeBroker(indexed);
    const state = fleet(indexed, broker);
    try {
      await indexed.ready;
      state.others = [OLD_NODE];
      state.recheck();
      await legacy.set('ldp.resource.get:https://pod.example/a/x|system', 'old');
      await legacy.set('ldp.resource.get:https://pod.example/b/x|system', 'keep');
      await indexed.clean('ldp.resource.get:https://pod.example/a/**');
      expect(await legacy.get('ldp.resource.get:https://pod.example/a/x|system')).toBeNull();
      expect(await legacy.get('ldp.resource.get:https://pod.example/b/x|system')).toBe('keep');
      // Non-indexable patterns reach the older namespace too.
      await indexed.clean('ldp.resource.get:**/b/x**');
      expect(await legacy.get('ldp.resource.get:https://pod.example/b/x|system')).toBeNull();

      // On its way down the old node announces no services, but it may still be writing: still legacy.
      await legacy.set('ldp.resource.get:https://pod.example/c/x|system', 'late');
      state.others = [{ ...OLD_NODE, services: [] }];
      state.recheck();
      expect(await indexed.get('ldp.resource.get:https://pod.example/c/x|system')).toBeNull();
      await indexed.set('ldp.resource.get:https://pod.example/d|system', 1);
      expect(await indexed.get('ldp.resource.get:https://pod.example/d|system')).toBeNull();

      // Gone: both namespaces are emptied once, so a later rollback reads nothing stale.
      state.others = [];
      state.recheck();
      await indexed.set('ldp.resource.get:https://pod.example/d|system', 2);
      expect(await indexed.get('ldp.resource.get:https://pod.example/d|system')).toBe(2);
      expect(await legacy.get('ldp.resource.get:https://pod.example/c/x|system')).toBeNull();
      expect((await indexed.client.keys('apdm-test-leg-ldp*')).length).toBe(0);
    } finally {
      state.others = [];
      await indexed.clean('**');
      await legacy.clean('**');
      await Promise.all([broker.stop(), legacyBroker.stop()]);
    }
  });

  test('a failed flush serves and stores nothing until a retried flush succeeds', async () => {
    if (!available) return;
    const indexed = new IndexedRedisCacher({ redis: REDIS_URL, prefix: 'apdm-test-flushfail-ix1', ttl: 60 });
    const broker = await makeBroker(indexed);
    try {
      await indexed.ready;
      const key = 'ldp.resource.get:https://pod.example/x|system';
      await indexed.set(key, 1);
      const scan = jest.spyOn(indexed.client, 'scan').mockRejectedValueOnce(new Error('Redis unreachable'));
      await indexed.flushNamespace();
      expect(indexed.flushFailed).toBe(true);
      expect(await indexed.get(key)).toBeNull();
      await indexed.set('ldp.resource.get:https://pod.example/y|system', 2);
      expect(await indexed.client.exists(`${indexed.prefix}ldp.resource.get:https://pod.example/y|system`)).toBe(0);
      scan.mockRestore();
      indexed.flushRetryAt = 0;
      expect(await indexed.get(key)).toBeNull(); // the retried flush emptied the namespace
      expect(indexed.flushFailed).toBe(false);
      await indexed.set(key, 3);
      expect(await indexed.get(key)).toBe(3);
    } finally {
      await indexed.clean('**');
      await broker.stop();
    }
  });

  test('SCAN-fallback cleans remove the index members of the keys they delete', async () => {
    if (!available) return;
    const indexed = new IndexedRedisCacher({ redis: REDIS_URL, prefix: 'apdm-test-fallback-ix1', ttl: 60 });
    const broker = await makeBroker(indexed);
    try {
      await indexed.ready;
      await indexed.set('webacl.resource.hasRights:https://pod.example/a/x|https://pod.example/bob', true);
      await indexed.set('webacl.resource.hasRights:https://pod.example/b/y|https://pod.example/bob', true);
      await indexed.clean('webacl.resource.hasRights:**/a/x**');
      const members = await indexed.client.zrange(`${indexed.prefix}__lexidx__:webacl.resource.hasRights`, 0, -1);
      expect(members).toEqual(['https://pod.example/b/y|https://pod.example/bob']);
      const expiry = await indexed.client.zrange(`${indexed.prefix}__expidx__:webacl.resource.hasRights`, 0, -1);
      expect(expiry).toEqual(members);
    } finally {
      await indexed.clean('**');
      await broker.stop();
    }
  });

  test('a large prefix clean is done in chunks and removes every key', async () => {
    if (!available) return;
    const indexed = new IndexedRedisCacher({ redis: REDIS_URL, prefix: 'apdm-test-chunks-ix1', ttl: 60 });
    const broker = await makeBroker(indexed);
    try {
      await indexed.ready;
      const pipeline = [];
      for (let i = 0; i < 2500; i += 1)
        pipeline.push(indexed.set(`ldp.resource.get:https://pod.example/a/${i}|system`, i));
      await Promise.all(pipeline);
      const calls = jest.spyOn(indexed.client, 'apdmIndexedClean');
      await indexed.clean('ldp.resource.get:https://pod.example/a/**');
      expect(calls.mock.calls.length).toBe(3);
      expect((await indexed.client.keys(`${indexed.prefix}ldp.resource.get:*`)).length).toBe(0);
    } finally {
      await indexed.clean('**');
      await broker.stop();
    }
  });

  test('kill-switch scan mode caches nothing during its grace period, then starts from an empty namespace', async () => {
    if (!available) return;
    const old = new Cachers.Redis({ redis: REDIS_URL, prefix: 'apdm-test-scanmode', ttl: 60 });
    const oldBroker = await makeBroker(old);
    await old.set('ldp.resource.get:https://pod.example/stale|system', 'stale');
    await oldBroker.stop();
    const ix = new IndexedRedisCacher({ redis: REDIS_URL, prefix: 'apdm-test-scanmode-ix1', ttl: 60 });
    const ixBroker = await makeBroker(ix);
    await ix.ready;
    await ix.set('ldp.resource.get:https://pod.example/ix|system', 'ix');
    const scan = new IndexedRedisCacher({
      redis: REDIS_URL,
      prefix: 'apdm-test-scanmode',
      ttl: 60,
      mode: 'scan',
      scanModeGraceMs: 300
    });
    const broker = await makeBroker(scan);
    try {
      expect(await scan.get('ldp.resource.get:https://pod.example/stale|system')).toBeNull();
      await scan.set('ldp.resource.get:https://pod.example/early|system', 1);
      await scan.ready;
      expect(await scan.client.exists(`${scan.prefix}ldp.resource.get:https://pod.example/stale|system`)).toBe(0);
      expect(await scan.client.exists(`${scan.prefix}ldp.resource.get:https://pod.example/early|system`)).toBe(0);
      // The indexed namespace is left alone.
      expect(await ix.get('ldp.resource.get:https://pod.example/ix|system')).toBe('ix');
      await scan.set('ldp.resource.get:https://pod.example/now|system', 2);
      expect(await scan.get('ldp.resource.get:https://pod.example/now|system')).toBe(2);
      await scan.clean('ldp.resource.get:https://pod.example/now**');
      expect(await scan.get('ldp.resource.get:https://pod.example/now|system')).toBeNull();
    } finally {
      await ix.clean('**');
      await scan.clean('ldp.resource.get:**');
      await Promise.all([broker.stop(), ixBroker.stop()]);
    }
  });

  test('index expiry scores use the Redis clock', async () => {
    if (!available) return;
    const indexed = new IndexedRedisCacher({ redis: REDIS_URL, prefix: 'apdm-test-clock-ix1', ttl: 60 });
    const broker = await makeBroker(indexed);
    try {
      await indexed.ready;
      await indexed.set('a.b:k', 1, 100);
      const [seconds] = await indexed.client.time();
      const score = Number(await indexed.client.zscore(`${indexed.prefix}__expidx__:a.b`, 'k'));
      expect(Math.abs(score - (Number(seconds) * 1000 + 100000))).toBeLessThan(5000);
      expect(await indexed.sweepExpired()).toBe(0);
    } finally {
      await indexed.clean('**');
      await broker.stop();
    }
  });

  describe('read guard: a slow cache miss never stores a copy older than the last clean', () => {
    const URI = 'https://pod.example/alice';
    const settle = () => new Promise(resolve => setTimeout(resolve, 100));

    // A store and a cached reader shaped like ldp.resource.get: the reader takes the value, then may be held
    // (as a slow read is), then returns what it took. patch writes, then cleans as SemApps' ldp.cache does.
    async function makeStoreBroker(cacher: { ready: Promise<unknown> }) {
      const state: StoreState = { data: { [URI]: 'v1' }, gate: null, reads: 0 };
      const broker = new ServiceBroker({ logger: false, cacher });
      broker.createService({
        name: 'store',
        actions: {
          get: {
            cache: { keys: ['resourceUri', 'accept'] },
            async handler(ctx: { params: { resourceUri: string } }) {
              state.reads += 1;
              const value = state.data[ctx.params.resourceUri];
              if (state.gate) await state.gate;
              return { value };
            }
          },
          async patch(this: { broker: { cacher: any } }, ctx: { params: { resourceUri: string; value: string } }) {
            state.data[ctx.params.resourceUri] = ctx.params.value;
            const { cacher: c } = this.broker;
            if (typeof c.cleanByUri === 'function') await c.cleanByUri('store.get', ctx.params.resourceUri);
            else await c.clean([`store.get:${ctx.params.resourceUri}`, `store.get:${ctx.params.resourceUri}|**`]);
          }
        }
      });
      await broker.start();
      await cacher.ready;
      return { broker, state };
    }

    // Starts a read, lets the write and its clean land while the read is held, then releases the read.
    async function raceReadAgainst(
      broker: { call(action: string, params: Record<string, string>): Promise<unknown> },
      state: StoreState,
      write: () => Promise<unknown>
    ) {
      // Assigned by the Promise executor, which runs at once.
      let release!: (value?: unknown) => void;
      state.gate = new Promise(resolve => {
        release = resolve;
      });
      const slowRead = broker.call('store.get', { resourceUri: URI, accept: 'json' });
      while (state.reads === 0) await new Promise(resolve => setImmediate(resolve));
      await write();
      state.gate = null;
      release();
      const inFlight = await slowRead;
      await settle();
      return inFlight;
    }

    test('without the guard the race caches the old copy (the test reproduces the bug)', async () => {
      if (!available) return;
      const cacher = new IndexedRedisCacher({
        redis: REDIS_URL,
        prefix: 'apdm-test-guard-off',
        ttl: 60,
        readGuard: false
      });
      const { broker, state } = await makeStoreBroker(cacher);
      try {
        const inFlight = await raceReadAgainst(broker, state, () =>
          broker.call('store.patch', { resourceUri: URI, value: 'v2' })
        );
        expect(inFlight).toEqual({ value: 'v1' });
        // The old copy was stored after the clean and is served from now on.
        await expect(broker.call('store.get', { resourceUri: URI, accept: 'json' })).resolves.toEqual({ value: 'v1' });
      } finally {
        await cacher.clean('**');
        await broker.stop();
      }
    });

    test('with the guard the stale result is served to its caller but never cached', async () => {
      if (!available) return;
      const cacher = new IndexedRedisCacher({ redis: REDIS_URL, prefix: 'apdm-test-guard-uri', ttl: 60 });
      const { broker, state } = await makeStoreBroker(cacher);
      try {
        const inFlight = await raceReadAgainst(broker, state, () =>
          broker.call('store.patch', { resourceUri: URI, value: 'v2' })
        );
        expect(inFlight).toEqual({ value: 'v1' });
        const readsBefore = state.reads;
        await expect(broker.call('store.get', { resourceUri: URI, accept: 'json' })).resolves.toEqual({ value: 'v2' });
        expect(state.reads).toBe(readsBefore + 1);
      } finally {
        await cacher.clean('**');
        await broker.stop();
      }
    });

    test('a clean by pattern or a whole-cache clean also refuses reads that started before it', async () => {
      if (!available) return;
      const cacher = new IndexedRedisCacher({ redis: REDIS_URL, prefix: 'apdm-test-guard-pattern', ttl: 60 });
      const { broker, state } = await makeStoreBroker(cacher);
      try {
        for (const clean of [() => cacher.clean('store.get:**'), () => cacher.clean('**')]) {
          state.data[URI] = 'old';
          state.reads = 0;
          await cacher.clean('store.get:**');
          await raceReadAgainst(broker, state, async () => {
            state.data[URI] = 'new';
            await clean();
          });
          await expect(broker.call('store.get', { resourceUri: URI, accept: 'json' })).resolves.toEqual({
            value: 'new'
          });
        }
      } finally {
        await cacher.clean('**');
        await broker.stop();
      }
    });

    test('ordinary misses are still cached, and the clean by URI removes every variant', async () => {
      if (!available) return;
      const cacher = new IndexedRedisCacher({ redis: REDIS_URL, prefix: 'apdm-test-guard-hit', ttl: 60 });
      const { broker, state } = await makeStoreBroker(cacher);
      try {
        await broker.call('store.get', { resourceUri: URI, accept: 'json' });
        await broker.call('store.get', { resourceUri: URI, accept: 'turtle' });
        await settle();
        await broker.call('store.get', { resourceUri: URI, accept: 'json' });
        await broker.call('store.get', { resourceUri: URI, accept: 'turtle' });
        expect(state.reads).toBe(2);
        // Kept in webacl's per-URI key set too, for nodes that clean through webacl's cleanByUri.
        const listed = await cacher.client.smembers(`${cacher.prefix}index:store.get:${URI}`);
        expect(listed.sort()).toEqual([`store.get:${URI}|json`, `store.get:${URI}|turtle`]);
        await broker.call('store.patch', { resourceUri: URI, value: 'v2' });
        expect(await remainingKeys(cacher)).toEqual([]);
        await expect(broker.call('store.get', { resourceUri: URI, accept: 'turtle' })).resolves.toEqual({
          value: 'v2'
        });
        expect(state.reads).toBe(3);
      } finally {
        await cacher.clean('**');
        await broker.stop();
      }
    });

    test('takes over the cleanByUri that webacl defines before calling middleware()', async () => {
      if (!available) return;
      const cacher = new IndexedRedisCacher({ redis: REDIS_URL, prefix: 'apdm-test-guard-webacl', ttl: 60 });
      const webaclClean = jest.fn();
      cacher.cleanByUri = webaclClean;
      const broker = new ServiceBroker({ logger: false, cacher });
      try {
        await broker.start();
        expect(cacher.cleanByUri).not.toBe(webaclClean);
        const off = new IndexedRedisCacher({
          redis: REDIS_URL,
          prefix: 'apdm-test-guard-webacl-off',
          readGuard: false
        });
        off.cleanByUri = webaclClean;
        off.middleware();
        expect(off.cleanByUri).toBe(webaclClean);
      } finally {
        await broker.stop();
      }
    });
  });
});
