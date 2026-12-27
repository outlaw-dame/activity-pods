const { resolveTriplestoreSettings, TRIPLESTORE_PASSWORD_ENV } = require('../utils/triplestore-config.mts');

describe('store-neutral triplestore settings', () => {
  test('the older Fuseki names keep working', () => {
    expect(
      resolveTriplestoreSettings({
        SEMAPPS_SPARQL_ENDPOINT: 'http://fuseki:3030/',
        SEMAPPS_JENA_USER: 'admin',
        SEMAPPS_JENA_PASSWORD: 'old'
      })
    ).toEqual({ url: 'http://fuseki:3030/', user: 'admin', password: 'old' });
  });

  test('the new names work alone', () => {
    expect(
      resolveTriplestoreSettings({
        SEMAPPS_TRIPLESTORE_URL: 'http://oxigraph:3030/',
        SEMAPPS_TRIPLESTORE_USER: 'admin',
        SEMAPPS_TRIPLESTORE_PASSWORD: 'new'
      })
    ).toEqual({ url: 'http://oxigraph:3030/', user: 'admin', password: 'new' });
  });

  test('a new name beside an empty old one (as .env.example leaves it) is used', () => {
    expect(
      resolveTriplestoreSettings({ SEMAPPS_TRIPLESTORE_PASSWORD: 'new', SEMAPPS_JENA_PASSWORD: '' }).password
    ).toBe('new');
  });

  test('both names with the same value are fine', () => {
    expect(
      resolveTriplestoreSettings({ SEMAPPS_TRIPLESTORE_URL: 'http://a/', SEMAPPS_SPARQL_ENDPOINT: 'http://a/' }).url
    ).toBe('http://a/');
  });

  test.each([
    ['SEMAPPS_TRIPLESTORE_URL', 'SEMAPPS_SPARQL_ENDPOINT'],
    ['SEMAPPS_TRIPLESTORE_USER', 'SEMAPPS_JENA_USER'],
    ['SEMAPPS_TRIPLESTORE_PASSWORD', 'SEMAPPS_JENA_PASSWORD']
  ])('%s and %s set to different values stop the backend', (name, alias) => {
    expect(() => resolveTriplestoreSettings({ [name]: 'one', [alias]: 'two' })).toThrow(`set only ${name}`);
  });

  test('a name set in the environment outranks the other name from a .env* file (the tracked .env.test)', () => {
    const env = {
      SEMAPPS_TRIPLESTORE_URL: 'http://localhost:3050/',
      SEMAPPS_SPARQL_ENDPOINT: 'http://localhost:3040/'
    };
    const explicit = new Set(['SEMAPPS_TRIPLESTORE_URL']);
    expect(resolveTriplestoreSettings(env, { explicit }).url).toBe('http://localhost:3050/');
  });

  test('an old name set in the environment outranks a new name from a .env* file', () => {
    const env = { SEMAPPS_TRIPLESTORE_PASSWORD: 'from-file', SEMAPPS_JENA_PASSWORD: 'from-env' };
    expect(resolveTriplestoreSettings(env, { explicit: new Set(['SEMAPPS_JENA_PASSWORD']) }).password).toBe('from-env');
  });

  test.each([
    ['both in the environment', new Set(['SEMAPPS_TRIPLESTORE_USER', 'SEMAPPS_JENA_USER'])],
    ['both from .env* files', new Set()]
  ])('different values %s still stop the backend', (_, explicit) => {
    const env = { SEMAPPS_TRIPLESTORE_USER: 'one', SEMAPPS_JENA_USER: 'two' };
    expect(() => resolveTriplestoreSettings(env, { explicit })).toThrow('set only SEMAPPS_TRIPLESTORE_USER');
  });

  test('config.js resolves the new URL name next to the tracked .env.test', () => {
    const keys = [
      'NODE_ENV',
      'SEMAPPS_TRIPLESTORE_URL',
      'SEMAPPS_SPARQL_ENDPOINT',
      'SEMAPPS_AVAILABLE_LOCALES',
      'SEMAPPS_AUTH_RESERVED_USER_NAMES'
    ];
    const saved = Object.fromEntries(keys.map(key => [key, process.env[key]]));
    delete process.env.SEMAPPS_SPARQL_ENDPOINT;
    process.env.NODE_ENV = 'test';
    process.env.SEMAPPS_TRIPLESTORE_URL = 'http://localhost:3050/';
    process.env.SEMAPPS_AVAILABLE_LOCALES = saved.SEMAPPS_AVAILABLE_LOCALES || 'en';
    process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES = saved.SEMAPPS_AUTH_RESERVED_USER_NAMES || 'admin';
    const cwd = process.cwd();
    try {
      // dotenv-flow reads the .env* files of the working directory: the backend's, where .env.test sets the old name
      process.chdir(require('path').resolve(__dirname, '..'));
      let config: { SPARQL_ENDPOINT?: string } | undefined;
      jest.isolateModules(() => {
        config = require('../config/config');
      });
      expect(process.env.SEMAPPS_SPARQL_ENDPOINT).toBe('http://localhost:3040/');
      expect(config!.SPARQL_ENDPOINT).toBe('http://localhost:3050/');
    } finally {
      process.chdir(cwd);
      for (const [key, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  });

  test('the password check list names every store password variable', () => {
    expect(TRIPLESTORE_PASSWORD_ENV).toEqual([
      'SEMAPPS_TRIPLESTORE_PASSWORD',
      'SEMAPPS_JENA_PASSWORD',
      'SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD'
    ]);
  });

  test('the disposable dataset delegation refuses a store password under either name', () => {
    const { assertDisposableProvider } = require('../services/utils/atproto-dataset-admin-delegation.mts');
    const disposable = {
      NODE_ENV: 'test',
      APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE: 'confirmed',
      ATPROTO_REPO_PROOF_DISPOSABLE: 'confirmed',
      ATPROTO_FUSEKI_ISOLATION_DISPOSABLE: 'confirmed',
      FUSEKI_ISOLATION_URL: 'http://127.0.0.1:3041'
    };
    const leak = (env: Record<string, string>) => {
      try {
        assertDisposableProvider(env);
        return null;
      } catch (caught) {
        const error = caught as { type?: string; code?: string; message?: string };
        return error.type || error.code || error.message;
      }
    };
    expect(leak(disposable)).toBeNull();
    for (const key of TRIPLESTORE_PASSWORD_ENV) {
      expect(leak({ ...disposable, [key]: 'secret' })).toMatch(/PRIVILEGE_LEAK/);
    }
  });
});
