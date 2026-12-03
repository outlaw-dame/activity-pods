'use strict';

const Redis = require('ioredis');
const { ServiceBroker, Cachers } = require('moleculer');
const { IndexedRedisCacher, parseIndexablePattern, splitKey } = require('../lib/indexed-redis-cacher');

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

  async function makeBroker(cacher) {
    const broker = new ServiceBroker({ logger: false, cacher });
    await broker.start();
    return broker;
  }

  async function remainingKeys(cacher) {
    const keys = await cacher.client.keys(`${cacher.prefix}*`);
    return keys
      .filter(key => !key.includes('__lexidx__') && !key.includes('__expidx__'))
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
    ['ldp.resource.get:https://pod.example/alice/data/activities/1**', 'ldp.container.get:https://pod.example/alice/inbox**'],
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
      await Promise.all(Array.from({ length: 50 }, (_, index) => (index % 2 ? indexed.set(key, index) : indexed.clean('ldp.resource.get:https://pod.example/x**'))));
      if (await indexed.get(key) !== null) {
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
});
