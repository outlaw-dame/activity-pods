/**
 * Single-use passkey challenges (WebAuthn L3 asks that a challenge be accepted once). Before, a challenge lived
 * only inside its signed ticket, so a captured response could be replayed until the ticket expired.
 */
const {
  challengeKey,
  challengeBinding,
  rememberChallenge,
  consumeChallenge,
  CHALLENGE_KEY_PREFIX
} = require('../utils/passkey-challenges.mts');

function fakeRedis() {
  const store = new Map<string, string>();
  const ttl = new Map<string, number>();
  let down = false;
  const client = {
    store,
    ttl,
    setDown: (value: boolean) => {
      down = value;
    },
    async eval(script: string, numKeys: number, key: string, binding: string, seconds?: number | string) {
      if (down) throw new Error('connection refused');
      if (script.includes("'NX'")) {
        if (store.has(key)) return 0;
        store.set(key, binding);
        ttl.set(key, Number(seconds));
        return 1;
      }
      const stored = store.get(key);
      if (stored === undefined) return 0;
      store.delete(key);
      return stored === binding ? 1 : 0;
    }
  };
  // The helpers take a getter, as the service passes providerInvitationRedis.
  const get = async () => client;
  return Object.assign(get, { store, ttl, setDown: client.setDown });
}

const ALICE = 'https://pods.example.org/alice';

test('keys hash the challenge and carry the prefix', () => {
  const key = challengeKey('abc');
  expect(key.startsWith(CHALLENGE_KEY_PREFIX)).toBe(true);
  expect(key).not.toContain('abc');
  expect(key).toMatch(/[0-9a-f]{64}$/);
});

test('a challenge is used up by its first use', async () => {
  const redis = fakeRedis();
  const binding = challengeBinding('registration', ALICE);
  await rememberChallenge(redis, 'c1', binding, 120);
  expect(redis.ttl.get(challengeKey('c1'))).toBe(120);
  await expect(consumeChallenge(redis, 'c1', binding)).resolves.toBeUndefined();
  await expect(consumeChallenge(redis, 'c1', binding)).rejects.toMatchObject({
    code: 400,
    type: 'PASSKEY_TICKET_EXPIRED'
  });
});

test('a challenge used with the wrong binding fails and is used up anyway', async () => {
  const redis = fakeRedis();
  await rememberChallenge(redis, 'c2', challengeBinding('registration', ALICE), 120);
  await expect(consumeChallenge(redis, 'c2', challengeBinding('authentication'))).rejects.toMatchObject({
    type: 'PASSKEY_TICKET_EXPIRED'
  });
  await expect(consumeChallenge(redis, 'c2', challengeBinding('registration', ALICE))).rejects.toMatchObject({
    type: 'PASSKEY_TICKET_EXPIRED'
  });
});

test('the same challenge cannot be remembered twice', async () => {
  const redis = fakeRedis();
  await rememberChallenge(redis, 'c3', challengeBinding('authentication'), 120);
  await expect(rememberChallenge(redis, 'c3', challengeBinding('authentication'), 120)).rejects.toMatchObject({
    code: 503,
    type: 'PASSKEYS_UNAVAILABLE'
  });
});

test('Valkey errors answer 503 and accept nothing', async () => {
  const redis = fakeRedis();
  redis.setDown(true);
  await expect(rememberChallenge(redis, 'c4', challengeBinding('authentication'), 120)).rejects.toMatchObject({
    code: 503,
    type: 'PASSKEYS_UNAVAILABLE'
  });
  await expect(consumeChallenge(redis, 'c4', challengeBinding('authentication'))).rejects.toMatchObject({
    code: 503,
    type: 'PASSKEYS_UNAVAILABLE'
  });
});
