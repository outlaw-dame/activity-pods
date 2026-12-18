'use strict';

// The receive endpoint's intent claims and id aliases, on Redis semantics (SET NX EX, compare-and-delete).

const { AtprotoBridgeReceiveStore, intentKey } = require('../utils/atproto-bridge-receive-store.mts');

function fakeRedis() {
  const data = new Map();
  return {
    data,
    set: jest.fn(async (key, value, ...args) => {
      if (args.includes('NX') && data.has(key)) return null;
      data.set(key, value);
      return 'OK';
    }),
    get: jest.fn(async key => data.get(key) ?? null),
    mget: jest.fn(async (...keys) => keys.map(key => data.get(key) ?? null)),
    eval: jest.fn(async (script, numKeys, key, expected) => {
      if (data.get(key) === expected) {
        data.delete(key);
        return 1;
      }
      return 0;
    })
  };
}

const options = { claimTtlSec: 300, resultTtlSec: 3600, aliasTtlSec: 7200 };

describe.each([
  ['redis', () => fakeRedis()],
  ['memory', () => null]
])('AtprotoBridgeReceiveStore (%s)', (_name, makeRedis) => {
  test('claim, repeat while pending, complete, repeat after', async () => {
    const redis = makeRedis();
    const store = new AtprotoBridgeReceiveStore(redis, options);
    const key = intentKey('https://pods.example/alice', 'intent-1');
    const first = await store.claim(key);
    expect(first.state).toBe('claimed');
    expect((await store.claim(key)).state).toBe('pending');
    await store.complete(key, { activityId: 'https://pods.example/alice/data/a', canonicalIntentId: 'intent-1' });
    expect(await store.claim(key)).toEqual({
      state: 'done',
      result: { activityId: 'https://pods.example/alice/data/a', canonicalIntentId: 'intent-1' }
    });
    if (redis) {
      expect(redis.set).toHaveBeenCalledWith(key, expect.any(String), 'EX', 300, 'NX');
      expect(redis.set).toHaveBeenCalledWith(key, expect.any(String), 'EX', 3600);
    }
  });

  test('release frees only its own claim', async () => {
    const store = new AtprotoBridgeReceiveStore(makeRedis(), options);
    const key = intentKey('https://pods.example/alice', 'intent-2');
    const claim = await store.claim(key);
    await store.release(key, 'someone-else');
    expect((await store.claim(key)).state).toBe('pending');
    await store.release(key, claim.token);
    expect((await store.claim(key)).state).toBe('claimed');
  });

  test('the same intent id of another actor is another intent', async () => {
    const store = new AtprotoBridgeReceiveStore(makeRedis(), options);
    await store.claim(intentKey('https://pods.example/alice', 'x'));
    expect((await store.claim(intentKey('https://pods.example/bob', 'x'))).state).toBe('claimed');
  });

  test('aliases round-trip', async () => {
    const store = new AtprotoBridgeReceiveStore(makeRedis(), options);
    await store.putAliases(new Map([['at://a', 'https://pods.example/alice/data/n']]));
    const found = await store.getAliases(['at://a', 'at://unknown', 'at://a']);
    expect([...found]).toEqual([['at://a', 'https://pods.example/alice/data/n']]);
  });
});

test('the in-memory store stays bounded', async () => {
  const store = new AtprotoBridgeReceiveStore(null, { ...options, maxMemoryEntries: 3 });
  for (let i = 0; i < 10; i += 1) await store.claim(intentKey('https://pods.example/alice', `i${i}`));
  expect((await store.claim(intentKey('https://pods.example/alice', 'i0'))).state).toBe('claimed');
  expect((await store.claim(intentKey('https://pods.example/alice', 'i9'))).state).toBe('pending');
});
