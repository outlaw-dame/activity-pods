'use strict';

const crypto: typeof import('crypto') = require('crypto');

jest.mock('@semapps/ldp', () => ({ getDatasetFromUri: () => 'alice' }));
jest.mock('@semapps/triplestore', () => ({
  sanitizeSparqlQuery: (strings: TemplateStringsArray, ...values: unknown[]) => String.raw(strings, ...values)
}));

const { decryptWithKey, encryptWithKey, resolveAtprotoSyncKeys } = require('../lib/atproto-sync-secret.mts');

const fresh = () => crypto.randomBytes(32).toString('hex');
const sha256 = (value: string) => crypto.createHash('sha256').update(value, 'utf8').digest();
// The old built-in value, built at runtime so the literal never sits in the source.
const OLD_BUILT_IN = ['activitypods', 'dev', 'sync', 'key'].join('-');

describe('resolveAtprotoSyncKeys', () => {
  test('production requires its own key; there is no fallback to ACTIVITYPODS_TOKEN', () => {
    expect(() => resolveAtprotoSyncKeys({ env: {}, production: true })).toThrow('ATPROTO_SYNC_SECRET_KEY');
    expect(() => resolveAtprotoSyncKeys({ env: { ACTIVITYPODS_TOKEN: fresh() }, production: true })).toThrow(
      'ATPROTO_SYNC_SECRET_KEY'
    );
  });

  test('production refuses a short key', () => {
    expect(() => resolveAtprotoSyncKeys({ env: { ATPROTO_SYNC_SECRET_KEY: 'short' }, production: true })).toThrow(
      '32 bytes'
    );
  });

  test('production refuses borrowing an internal token', () => {
    const token = fresh();
    for (const name of [
      'ACTIVITYPODS_TOKEN',
      'SIDECAR_TOKEN',
      'INTERNAL_API_TOKEN',
      'SIGNING_API_TOKEN',
      'OAUTH_SESSION_SECRET',
      'SEMAPPS_COOKIE_SECRET'
    ]) {
      expect(() =>
        resolveAtprotoSyncKeys({ env: { ATPROTO_SYNC_SECRET_KEY: token, [name]: token }, production: true })
      ).toThrow(name);
    }
  });

  test('outside production borrowing an internal token only warns', () => {
    const token = fresh();
    const keys = resolveAtprotoSyncKeys({
      env: { ATPROTO_SYNC_SECRET_KEY: token, ACTIVITYPODS_TOKEN: token },
      production: false
    });
    expect(keys.warnings.join(' ')).toContain('ACTIVITYPODS_TOKEN');
  });

  test('refuses the old built-in value as the key, in every environment', () => {
    for (const production of [true, false]) {
      expect(() => resolveAtprotoSyncKeys({ env: { ATPROTO_SYNC_SECRET_KEY: OLD_BUILT_IN }, production })).toThrow(
        'published'
      );
    }
  });

  test('production accepts its own 32+ byte key, trimmed', () => {
    const secret = fresh();
    const keys = resolveAtprotoSyncKeys({
      env: { ATPROTO_SYNC_SECRET_KEY: ` ${secret}\n`, ACTIVITYPODS_TOKEN: fresh() },
      production: true
    });
    expect(keys.current.equals(sha256(secret))).toBe(true);
    expect(keys.ephemeral).toBe(false);
    expect(keys.warnings).toEqual([]);
  });

  test('outside production an unset key is random per process, with a warning', () => {
    const a = resolveAtprotoSyncKeys({ env: {}, production: false });
    const b = resolveAtprotoSyncKeys({ env: {}, production: false });
    expect(a.ephemeral).toBe(true);
    expect(a.current.equals(b.current)).toBe(false);
    expect(a.warnings.join(' ')).toContain('ATPROTO_SYNC_SECRET_KEY');
  });
});

describe('encrypt / decrypt', () => {
  test('round trip with the key', () => {
    const { current } = resolveAtprotoSyncKeys({ env: { ATPROTO_SYNC_SECRET_KEY: fresh() }, production: true });
    expect(decryptWithKey(current, encryptWithKey(current, 'app-password'))).toBe('app-password');
  });

  test('a value sealed under the old fallbacks does not open with the new key', () => {
    const { current } = resolveAtprotoSyncKeys({ env: { ATPROTO_SYNC_SECRET_KEY: fresh() }, production: true });
    expect(() => decryptWithKey(current, encryptWithKey(sha256(OLD_BUILT_IN), 'pw'))).toThrow();
    expect(() => decryptWithKey(current, encryptWithKey(sha256(fresh()), 'pw'))).toThrow();
  });

  test('rejects garbage', () => {
    const { current } = resolveAtprotoSyncKeys({ env: {}, production: false });
    expect(() => decryptWithKey(current, '')).toThrow('invalid_encrypted_secret');
    expect(() => decryptWithKey(current, 'AAAA')).toThrow('invalid_encrypted_secret');
  });
});

describe('user-settings-api uses the resolved key', () => {
  const { UserSettingsApiService: serviceDefinition } = require('../services/dashboard/user-settings-api.service.mts');
  const SAVED: Record<string, string | undefined> = {};

  beforeEach(() => {
    for (const name of ['NODE_ENV', 'ATPROTO_SYNC_SECRET_KEY', 'ACTIVITYPODS_TOKEN']) SAVED[name] = process.env[name];
  });
  afterEach(() => {
    for (const [name, value] of Object.entries(SAVED)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  function createWith(env: Record<string, string>) {
    delete process.env.ATPROTO_SYNC_SECRET_KEY;
    Object.assign(process.env, env);
    const service = {
      settings: { ...serviceDefinition.settings },
      logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() },
      ...serviceDefinition.methods
    };
    serviceDefinition.created.call(service);
    return service;
  }

  test('production without its own key refuses to start', () => {
    expect(() => createWith({ NODE_ENV: 'production', ACTIVITYPODS_TOKEN: fresh() })).toThrow(
      'ATPROTO_SYNC_SECRET_KEY'
    );
  });

  test('stored passwords round-trip under the configured key only', () => {
    const secret = fresh();
    const service = createWith({
      NODE_ENV: 'production',
      ATPROTO_SYNC_SECRET_KEY: secret,
      ACTIVITYPODS_TOKEN: fresh()
    });
    const sealed = service.encryptAtprotoSecret('app-password');
    expect(service.decryptAtprotoSecret(sealed)).toBe('app-password');
    expect(decryptWithKey(sha256(secret), sealed)).toBe('app-password');
    expect(JSON.stringify(service.logger.warn.mock.calls)).not.toContain(secret);
  });
});
