const { resolveTriplestoreSettings, TRIPLESTORE_PASSWORD_ENV } = require('../utils/triplestore-config');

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
    expect(resolveTriplestoreSettings({ SEMAPPS_TRIPLESTORE_PASSWORD: 'new', SEMAPPS_JENA_PASSWORD: '' }).password).toBe('new');
  });

  test('both names with the same value are fine', () => {
    expect(resolveTriplestoreSettings({ SEMAPPS_TRIPLESTORE_URL: 'http://a/', SEMAPPS_SPARQL_ENDPOINT: 'http://a/' }).url).toBe('http://a/');
  });

  test.each([
    ['SEMAPPS_TRIPLESTORE_URL', 'SEMAPPS_SPARQL_ENDPOINT'],
    ['SEMAPPS_TRIPLESTORE_USER', 'SEMAPPS_JENA_USER'],
    ['SEMAPPS_TRIPLESTORE_PASSWORD', 'SEMAPPS_JENA_PASSWORD']
  ])('%s and %s set to different values stop the backend', (name, alias) => {
    expect(() => resolveTriplestoreSettings({ [name]: 'one', [alias]: 'two' })).toThrow(`set only ${name}`);
  });

  test('the password check list names both variables', () => {
    expect(TRIPLESTORE_PASSWORD_ENV).toEqual(['SEMAPPS_TRIPLESTORE_PASSWORD', 'SEMAPPS_JENA_PASSWORD']);
  });

  test('the disposable dataset delegation refuses a store password under either name', () => {
    const { assertDisposableProvider } = require('../services/utils/atproto-dataset-admin-delegation');
    const disposable = {
      NODE_ENV: 'test',
      APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE: 'confirmed',
      ATPROTO_REPO_PROOF_DISPOSABLE: 'confirmed',
      ATPROTO_FUSEKI_ISOLATION_DISPOSABLE: 'confirmed',
      FUSEKI_ISOLATION_URL: 'http://127.0.0.1:3041'
    };
    const leak = env => {
      try {
        assertDisposableProvider(env);
        return null;
      } catch (error) {
        return error.type || error.code || error.message;
      }
    };
    expect(leak(disposable)).toBeNull();
    for (const key of TRIPLESTORE_PASSWORD_ENV) {
      expect(leak({ ...disposable, [key]: 'secret' })).toMatch(/PRIVILEGE_LEAK/);
    }
  });
});
