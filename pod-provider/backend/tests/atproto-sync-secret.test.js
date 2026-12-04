'use strict';

const crypto = require('crypto');

jest.mock('@semapps/ldp', () => ({ getDatasetFromUri: () => 'alice' }));
jest.mock('@semapps/triplestore', () => ({
  sanitizeSparqlQuery: (strings, ...values) => String.raw(strings, ...values)
}));

const {
  LEGACY_BUILT_IN_KEYWORD,
  decryptWithKeys,
  encryptWithKey,
  resolveAtprotoSyncKeys
} = require('../lib/atproto-sync-secret');

const fresh = () => crypto.randomBytes(32).toString('hex');
const sha256 = value => crypto.createHash('sha256').update(value, 'utf8').digest();
// The old built-in value, built at runtime so the literal never sits in the source.
const OLD_BUILT_IN = ['activitypods', 'dev', 'sync', 'key'].join('-');

describe('resolveAtprotoSyncKeys', () => {
  test('production requires its own key', () => {
    expect(() => resolveAtprotoSyncKeys({ env: {}, production: true })).toThrow('ATPROTO_SYNC_SECRET_KEY');
  });

  test('production refuses a short key', () => {
    expect(() => resolveAtprotoSyncKeys({ env: { ATPROTO_SYNC_SECRET_KEY: 'short' }, production: true })).toThrow(
      '32 bytes'
    );
  });

  test('production refuses borrowing an internal token', () => {
    const token = fresh();
    for (const name of ['ACTIVITYPODS_TOKEN', 'SIDECAR_TOKEN', 'INTERNAL_API_TOKEN']) {
      expect(() =>
        resolveAtprotoSyncKeys({ env: { ATPROTO_SYNC_SECRET_KEY: token, [name]: token }, production: true })
      ).toThrow(name);
    }
  });

  test('refuses the old built-in value and the keyword as the current key, everywhere', () => {
    for (const production of [true, false]) {
      expect(() => resolveAtprotoSyncKeys({ env: { ATPROTO_SYNC_SECRET_KEY: OLD_BUILT_IN }, production })).toThrow(
        'published'
      );
      expect(() =>
        resolveAtprotoSyncKeys({ env: { ATPROTO_SYNC_SECRET_KEY: LEGACY_BUILT_IN_KEYWORD }, production })
      ).toThrow('published');
    }
  });

  test('production accepts its own 32+ byte key', () => {
    const secret = fresh();
    const keys = resolveAtprotoSyncKeys({ env: { ATPROTO_SYNC_SECRET_KEY: secret, ACTIVITYPODS_TOKEN: fresh() }, production: true });
    expect(keys.current.equals(sha256(secret))).toBe(true);
    expect(keys.ephemeral).toBe(false);
    expect(keys.previous).toEqual([]);
  });

  test('outside production an unset key is random per process, with a warning', () => {
    const a = resolveAtprotoSyncKeys({ env: {}, production: false });
    const b = resolveAtprotoSyncKeys({ env: {}, production: false });
    expect(a.ephemeral).toBe(true);
    expect(a.current.equals(b.current)).toBe(false);
    expect(a.warnings.join(' ')).toContain('ATPROTO_SYNC_SECRET_KEY');
  });

  test('previous keys: comma separated, keyword maps to the old built-in key, current and duplicates dropped', () => {
    const current = fresh();
    const old = fresh();
    const keys = resolveAtprotoSyncKeys({
      env: {
        ATPROTO_SYNC_SECRET_KEY: current,
        ATPROTO_SYNC_SECRET_KEY_PREVIOUS: ` ${old}, ${LEGACY_BUILT_IN_KEYWORD},${old},${current}`
      },
      production: true
    });
    expect(keys.previous).toHaveLength(2);
    expect(keys.previous[0].equals(sha256(old))).toBe(true);
    expect(keys.previous[1].equals(sha256(OLD_BUILT_IN))).toBe(true);
  });
});

describe('encrypt / decrypt with rotation', () => {
  test('round trip with the current key', () => {
    const keys = resolveAtprotoSyncKeys({ env: { ATPROTO_SYNC_SECRET_KEY: fresh() }, production: true });
    const sealed = encryptWithKey(keys.current, 'app-password');
    expect(decryptWithKeys(sealed, keys)).toEqual({ secret: 'app-password', usedPrevious: false });
  });

  test('opens values sealed under the old fallbacks only when listed as previous', () => {
    const oldToken = fresh();
    const underToken = encryptWithKey(sha256(oldToken), 'pw-1');
    const underBuiltIn = encryptWithKey(sha256(OLD_BUILT_IN), 'pw-2');

    const without = resolveAtprotoSyncKeys({ env: { ATPROTO_SYNC_SECRET_KEY: fresh() }, production: true });
    expect(() => decryptWithKeys(underToken, without)).toThrow('invalid_encrypted_secret');
    expect(() => decryptWithKeys(underBuiltIn, without)).toThrow('invalid_encrypted_secret');

    const withPrevious = resolveAtprotoSyncKeys({
      env: {
        ATPROTO_SYNC_SECRET_KEY: fresh(),
        ATPROTO_SYNC_SECRET_KEY_PREVIOUS: `${oldToken},${LEGACY_BUILT_IN_KEYWORD}`
      },
      production: true
    });
    expect(decryptWithKeys(underToken, withPrevious)).toEqual({ secret: 'pw-1', usedPrevious: true });
    expect(decryptWithKeys(underBuiltIn, withPrevious)).toEqual({ secret: 'pw-2', usedPrevious: true });
  });

  test('rejects garbage', () => {
    const keys = resolveAtprotoSyncKeys({ env: {}, production: false });
    expect(() => decryptWithKeys('', keys)).toThrow('invalid_encrypted_secret');
    expect(() => decryptWithKeys('AAAA', keys)).toThrow('invalid_encrypted_secret');
  });
});

describe('user-settings-api stored password re-encryption', () => {
  const serviceDefinition = require('../services/dashboard/user-settings-api.service');

  function makeService({ current, previous }, store) {
    const service = {
      settings: {},
      logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() },
      ...serviceDefinition.methods,
      _atprotoSyncKeys: resolveAtprotoSyncKeys({
        env: { ATPROTO_SYNC_SECRET_KEY: current, ATPROTO_SYNC_SECRET_KEY_PREVIOUS: previous || '' },
        production: true
      }),
      getAtprotoSyncConfigValue: jest.fn(async (_ctx, webId) => ({ ...(store[webId] || {}) })),
      upsertAtprotoSyncConfig: jest.fn(async (_ctx, webId, config) => {
        store[webId] = { ...config };
      }),
      broker: { call: jest.fn(async action => (action === 'auth.account.find' ? Object.keys(store).map(webId => ({ webId })) : null)) }
    };
    return service;
  }

  test('the startup sweep re-encrypts old-key values, leaves current ones, counts unreadable ones', async () => {
    const oldToken = fresh();
    const current = fresh();
    const store = {
      'https://pod.example/a': { identifier: 'a', encryptedSecret: encryptWithKey(sha256(oldToken), 'pw-a'), updatedAt: 'u1' },
      'https://pod.example/b': { identifier: 'b', encryptedSecret: encryptWithKey(sha256(current), 'pw-b'), updatedAt: 'u2' },
      'https://pod.example/c': { identifier: 'c', encryptedSecret: encryptWithKey(sha256(fresh()), 'pw-c') },
      'https://pod.example/d': { identifier: null, encryptedSecret: null }
    };
    const service = makeService({ current, previous: oldToken }, store);
    const counts = await service.migrateAtprotoSyncSecrets();
    expect(counts).toEqual({ reencrypted: 1, current: 1, unreadable: 1, failed: 0 });

    // Now opens with the current key alone, and keeps its other fields.
    const currentOnly = resolveAtprotoSyncKeys({ env: { ATPROTO_SYNC_SECRET_KEY: current }, production: true });
    expect(decryptWithKeys(store['https://pod.example/a'].encryptedSecret, currentOnly)).toEqual({
      secret: 'pw-a',
      usedPrevious: false
    });
    expect(store['https://pod.example/a']).toMatchObject({ identifier: 'a', updatedAt: 'u1' });
    expect(service.upsertAtprotoSyncConfig).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(service.logger.info.mock.calls)).not.toContain('pw-');
  });

  test('never overwrites a password the user changed meanwhile', async () => {
    const oldToken = fresh();
    const current = fresh();
    const webId = 'https://pod.example/a';
    const store = { [webId]: { encryptedSecret: encryptWithKey(sha256(oldToken), 'pw-old') } };
    const service = makeService({ current, previous: oldToken }, store);
    const read = store[webId].encryptedSecret;
    store[webId] = { encryptedSecret: encryptWithKey(sha256(current), 'pw-new') };
    const written = await service.reencryptAtprotoSyncSecret({}, webId, read, 'pw-old');
    expect(written).toBe(false);
    expect(service.upsertAtprotoSyncConfig).not.toHaveBeenCalled();
  });
});
