'use strict';

const crypto = require('crypto');

// The real config needs the full backend environment; only BASE_URL is read here.
jest.mock('../config/config', () => ({ BASE_URL: 'https://pods.example' }));

const { resolveOauthSessionSecret } = require('../lib/oauth-session-secret.mts');

const fresh = () => crypto.randomBytes(32).toString('hex');
// The old built-in value, built at runtime so the literal never sits in the source.
const OLD_BUILT_IN = ['dev', 'oauth', 'session', 'secret'].join('-');

describe('resolveOauthSessionSecret', () => {
  test('production requires its own secret; there is no fallback to ACTIVITYPODS_TOKEN', () => {
    expect(() => resolveOauthSessionSecret({ env: {}, production: true })).toThrow('OAUTH_SESSION_SECRET');
    expect(() => resolveOauthSessionSecret({ env: { ACTIVITYPODS_TOKEN: fresh() }, production: true })).toThrow(
      'OAUTH_SESSION_SECRET'
    );
    expect(() => resolveOauthSessionSecret({ env: { OAUTH_SESSION_SECRET: '   ' }, production: true })).toThrow(
      'OAUTH_SESSION_SECRET'
    );
  });

  test('production refuses a short secret', () => {
    expect(() => resolveOauthSessionSecret({ env: { OAUTH_SESSION_SECRET: 'short' }, production: true })).toThrow(
      '32 bytes'
    );
  });

  test('production refuses borrowing another secret', () => {
    const value = fresh();
    for (const name of [
      'ACTIVITYPODS_TOKEN',
      'SIDECAR_TOKEN',
      'INTERNAL_API_TOKEN',
      'SIGNING_API_TOKEN',
      'ATPROTO_SYNC_SECRET_KEY',
      'SEMAPPS_COOKIE_SECRET',
      'OAUTH_REFRESH_TOKEN_ENC_KEY_HEX',
      'ATPROTO_MIGRATION_SECRET_ENC_KEY_HEX',
      'SEMAPPS_LOG_HMAC_KEY',
      'POD_MEDIA_BINDING_SECRET'
    ]) {
      expect(() =>
        resolveOauthSessionSecret({ env: { OAUTH_SESSION_SECRET: value, [name]: ` ${value}\n` }, production: true })
      ).toThrow(name);
    }
  });

  test('outside production borrowing another secret only warns', () => {
    const value = fresh();
    const result = resolveOauthSessionSecret({
      env: { OAUTH_SESSION_SECRET: value, ACTIVITYPODS_TOKEN: value },
      production: false
    });
    expect(result.secret).toBe(value);
    expect(result.warnings.join(' ')).toContain('ACTIVITYPODS_TOKEN');
    expect(result.warnings.join(' ')).not.toContain(value);
  });

  test('refuses the old built-in value in every environment', () => {
    for (const production of [true, false]) {
      expect(() => resolveOauthSessionSecret({ env: { OAUTH_SESSION_SECRET: OLD_BUILT_IN }, production })).toThrow(
        'published'
      );
      expect(() => resolveOauthSessionSecret({ secret: OLD_BUILT_IN, env: {}, production })).toThrow('published');
    }
  });

  test('refuses every retired internal token, not only the old session value', () => {
    const oldSidecarDefault = ['sidecar', 'local', 'token'].join('-');
    expect(() => resolveOauthSessionSecret({ secret: oldSidecarDefault, env: {}, production: false })).toThrow(
      'published'
    );
  });

  test('production accepts its own 32+ byte secret, trimmed', () => {
    const value = fresh();
    const result = resolveOauthSessionSecret({
      env: { OAUTH_SESSION_SECRET: ` ${value}\n`, ACTIVITYPODS_TOKEN: fresh() },
      production: true
    });
    expect(result).toEqual({ secret: value, ephemeral: false, warnings: [] });
  });

  test('an explicit secret wins over the environment', () => {
    const value = fresh();
    const result = resolveOauthSessionSecret({
      secret: value,
      env: { OAUTH_SESSION_SECRET: fresh() },
      production: true
    });
    expect(result.secret).toBe(value);
  });

  test('outside production an unset secret is random, shared within the process, with a warning', () => {
    const a = resolveOauthSessionSecret({ env: {}, production: false });
    const b = resolveOauthSessionSecret({ env: { ACTIVITYPODS_TOKEN: fresh() }, production: false });
    expect(a.ephemeral).toBe(true);
    expect(Buffer.byteLength(a.secret, 'utf8')).toBeGreaterThanOrEqual(32);
    // oauth-api signs and internal-streaming-principal-api verifies: same key.
    expect(b.secret).toBe(a.secret);
    expect(a.warnings.join(' ')).toContain('OAUTH_SESSION_SECRET');
  });
});

/** A service schema, as far as these tests use it. */
interface LoadedSchema {
  settings: Record<string, unknown>;
  methods?: Record<string, unknown>;
  created: (this: unknown) => void;
}

describe('services use the resolved secret', () => {
  const SAVED: Record<string, string | undefined> = {};
  const NAMES = ['NODE_ENV', 'OAUTH_SESSION_SECRET', 'ACTIVITYPODS_TOKEN'];
  beforeEach(() => {
    for (const name of NAMES) SAVED[name] = process.env[name];
  });
  afterEach(() => {
    for (const [name, value] of Object.entries(SAVED)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  function loadSchemas(env: Record<string, string>) {
    for (const name of NAMES) delete process.env[name];
    Object.assign(process.env, env);
    // Both are set by the synchronous isolateModules callback below (a failed require throws instead).
    let oauth!: LoadedSchema;
    let streaming!: LoadedSchema;
    jest.isolateModules(() => {
      ({ OauthApiService: oauth } = require('../services/oauth/oauth-api.service.mts'));
      ({
        InternalStreamingPrincipalApiService: streaming
      } = require('../services/internal-streaming-principal-api.service.mts'));
    });
    return { oauth, streaming };
  }

  function instance(schema: LoadedSchema) {
    return {
      settings: JSON.parse(JSON.stringify(schema.settings)),
      logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() },
      ...schema.methods
    };
  }

  test('production without OAUTH_SESSION_SECRET refuses to start, even with ACTIVITYPODS_TOKEN', () => {
    const { oauth, streaming } = loadSchemas({ NODE_ENV: 'production', ACTIVITYPODS_TOKEN: fresh() });
    expect(() => oauth.created.call(instance(oauth))).toThrow('OAUTH_SESSION_SECRET');
    expect(() => streaming.created.call(instance(streaming))).toThrow('OAUTH_SESSION_SECRET');
  });

  test('a cookie signed by oauth-api verifies in the streaming principal service', () => {
    const value = fresh();
    const { oauth, streaming } = loadSchemas({
      NODE_ENV: 'production',
      OAUTH_SESSION_SECRET: value,
      ACTIVITYPODS_TOKEN: fresh()
    });
    const a = instance(oauth);
    const s = instance(streaming);
    oauth.created.call(a);
    streaming.created.call(s);
    expect(a.settings.sessionSecret).toBe(value);
    expect(s.settings.auth.oauthSessionSecret).toBe(value);
    expect(JSON.stringify(a.logger.warn.mock.calls)).not.toContain(value);
  });

  test('neither service publishes its secrets to other nodes', () => {
    const { oauth, streaming } = loadSchemas({ NODE_ENV: 'development' });
    expect(oauth.settings.$secureSettings).toEqual(
      expect.arrayContaining(['sessionSecret', 'auth.internalBearerToken'])
    );
    expect(streaming.settings.$secureSettings).toEqual(
      expect.arrayContaining(['auth.oauthSessionSecret', 'auth.bearerToken'])
    );
  });

  test('outside production with no secret both services agree on the per-process key', () => {
    const { oauth, streaming } = loadSchemas({ NODE_ENV: 'development' });
    const a = instance(oauth);
    const s = instance(streaming);
    oauth.created.call(a);
    streaming.created.call(s);
    expect(a.settings.sessionSecret).toBeTruthy();
    expect(s.settings.auth.oauthSessionSecret).toBe(a.settings.sessionSecret);
    expect(a.logger.warn).toHaveBeenCalled();
  });
});
