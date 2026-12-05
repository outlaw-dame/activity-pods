const http = require('http');
const { ServiceBroker } = require('moleculer');
const { DatasetService } = require('@semapps/triplestore');
const { datasetDeleteAction } = require('../utils/triplestore-dataset-delete');

// A stand-in for the store's admin API that records each request and answers with a chosen status
const startStore = async status => {
  const requests = [];
  const server = http.createServer((req, res) => {
    requests.push({ method: req.method, url: req.url, auth: req.headers.authorization });
    res.statusCode = status;
    res.end();
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${server.address().port}/`, requests, close: () => server.close() };
};

const run = async ({ status = 200, dataset = 'alice', confirm = true, fusekiBase }) => {
  const store = await startStore(status);
  const broker = new ServiceBroker({ logger: false });
  broker.createService({
    mixins: [DatasetService],
    settings: { url: store.url, user: 'admin', password: 'pw', fusekiBase },
    actions: { delete: datasetDeleteAction() }
  });
  await broker.start();
  try {
    const result = await broker.call('triplestore.dataset.delete', { dataset, iKnowWhatImDoing: confirm });
    return { result, requests: store.requests };
  } catch (error) {
    return { error, requests: store.requests };
  } finally {
    await broker.stop();
    store.close();
  }
};

describe('Pod dataset deletion through the store admin API', () => {
  test('deletes through DELETE $/datasets/<name> with the admin login', async () => {
    const { result, requests } = await run({});
    expect(requests).toEqual([
      { method: 'DELETE', url: '/$/datasets/alice', auth: `Basic ${Buffer.from('admin:pw').toString('base64')}` }
    ]);
    expect(result).toEqual({ dataset: 'alice', deleted: true });
  });

  test('works without a Fuseki data folder (Railway sets none), where SemApps 1.3.6 threw', async () => {
    const { result, error } = await run({ fusekiBase: undefined });
    expect(error).toBeUndefined();
    expect(result.deleted).toBe(true);
  });

  test('an already deleted dataset (404) counts as deleted', async () => {
    const { result, error } = await run({ status: 404 });
    expect(error).toBeUndefined();
    expect(result.deleted).toBe(false);
  });

  test('a store error is reported', async () => {
    const { error } = await run({ status: 500 });
    expect(error.code).toBe(500);
    expect(error.type).toBe('DATASET_DELETE_FAILED');
  });

  test('a name that would become another admin path is refused before any request', async () => {
    for (const dataset of ['..', '.', 'a/b', 'a\\b']) {
      const { error, requests } = await run({ dataset });
      expect(error.type).toBe('INVALID_DATASET_NAME');
      expect(requests).toHaveLength(0);
    }
  });

  test('a name with + (allowed by SemApps signup) is encoded in the URL', async () => {
    const { requests } = await run({ dataset: 'a+b' });
    expect(requests.map(r => r.url)).toEqual(['/$/datasets/a%2Bb']);
  });

  test('refuses without confirmation and sends nothing', async () => {
    const { error, requests } = await run({ confirm: false });
    expect(error.message).toMatch(/iKnowWhatImDoing/);
    expect(requests).toHaveLength(0);
  });

  test('the backend triplestore service installs this delete action', () => {
    const saved = { ...process.env };
    Object.assign(process.env, {
      SEMAPPS_AVAILABLE_LOCALES: process.env.SEMAPPS_AVAILABLE_LOCALES || 'en',
      SEMAPPS_AUTH_RESERVED_USER_NAMES: process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES || 'admin',
      SEMAPPS_SPARQL_ENDPOINT: 'http://127.0.0.1:1/'
    });
    try {
      jest.isolateModules(() => {
        const broker = new ServiceBroker({ logger: false });
        broker.createService(require('../services/core/triplestore'));
        const dataset = broker.getLocalService('triplestore.dataset');
        expect(dataset.schema.actions.delete.handler.toString()).toContain('INVALID_DATASET_NAME');
      });
    } finally {
      process.env = saved;
    }
  });
});
