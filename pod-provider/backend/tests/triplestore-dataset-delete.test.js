const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { ServiceBroker } = require('moleculer');
const { DatasetService } = require('@semapps/triplestore');
const { datasetDeleteAction, resolveStoreKind } = require('../utils/triplestore-dataset-delete');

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

const makeFusekiBase = dataset => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'dataset-delete-'));
  for (const dir of [dataset, `${dataset}Acl`, `${dataset}Mirror`, 'other']) {
    fs.mkdirSync(path.join(base, 'databases', dir), { recursive: true });
    fs.writeFileSync(path.join(base, 'databases', dir, 'data'), 'x');
  }
  fs.mkdirSync(path.join(base, 'configuration'));
  fs.writeFileSync(path.join(base, 'configuration', `${dataset}.ttl`), 'x');
  return base;
};

const exists = (...parts) => fs.existsSync(path.join(...parts));

const run = async ({ kind, status = 200, fusekiBase, dataset = 'alice', confirm = true }) => {
  const store = await startStore(status);
  const broker = new ServiceBroker({ logger: false });
  broker.createService({
    mixins: [DatasetService],
    settings: { url: store.url, user: 'admin', password: 'pw', fusekiBase },
    actions: { delete: datasetDeleteAction({ kind }) }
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
  test('Fuseki with its data folder: deletes through the API, then removes the leftover folders', async () => {
    const base = makeFusekiBase('alice');
    const { result, requests } = await run({ kind: 'fuseki', fusekiBase: base });
    expect(requests).toEqual([{ method: 'DELETE', url: '/$/datasets/alice', auth: `Basic ${Buffer.from('admin:pw').toString('base64')}` }]);
    expect(result).toEqual({ dataset: 'alice', deleted: true, filesRemoved: true });
    expect(exists(base, 'databases', 'alice')).toBe(false);
    expect(exists(base, 'databases', 'aliceAcl')).toBe(false);
    expect(exists(base, 'databases', 'aliceMirror')).toBe(false);
    expect(exists(base, 'configuration', 'alice.ttl')).toBe(false);
    expect(exists(base, 'databases', 'other', 'data')).toBe(true);
  });

  test('Oxigraph never touches files, even if a data folder is configured', async () => {
    const base = makeFusekiBase('alice');
    const { result, requests } = await run({ kind: 'oxigraph', fusekiBase: base });
    expect(requests.map(r => `${r.method} ${r.url}`)).toEqual(['DELETE /$/datasets/alice']);
    expect(result.filesRemoved).toBe(false);
    expect(exists(base, 'databases', 'alice', 'data')).toBe(true);
  });

  test('Fuseki without a data folder (Railway) deletes instead of throwing', async () => {
    const { result, error, requests } = await run({ kind: 'fuseki' });
    expect(error).toBeUndefined();
    expect(requests).toHaveLength(1);
    expect(result).toEqual({ dataset: 'alice', deleted: true, filesRemoved: false });
  });

  test('an already deleted dataset (404) counts as deleted', async () => {
    const { result, error } = await run({ kind: 'oxigraph', status: 404 });
    expect(error).toBeUndefined();
    expect(result.deleted).toBe(false);
  });

  test('a store error is reported and leaves the files alone', async () => {
    const base = makeFusekiBase('alice');
    const { error } = await run({ kind: 'fuseki', status: 500, fusekiBase: base });
    expect(error.code).toBe(500);
    expect(error.type).toBe('DATASET_DELETE_FAILED');
    expect(exists(base, 'databases', 'alice', 'data')).toBe(true);
  });

  test('a name that would become another admin path is refused before any request', async () => {
    for (const dataset of ['..', '.', 'a/b', 'a\\b']) {
      const { error, requests } = await run({ kind: 'fuseki', dataset });
      expect(error.type).toBe('INVALID_DATASET_NAME');
      expect(requests).toHaveLength(0);
    }
  });

  test('a name with a leading dot is deleted through the API but its folders are left alone', async () => {
    const base = makeFusekiBase('.hidden');
    const { result, requests } = await run({ kind: 'fuseki', fusekiBase: base, dataset: '.hidden' });
    expect(requests.map(r => r.url)).toEqual(['/$/datasets/.hidden']);
    expect(result.filesRemoved).toBe(false);
    expect(exists(base, 'databases', '.hidden', 'data')).toBe(true);
  });

  test('a name with + (allowed by SemApps signup) is encoded in the URL and its folders removed', async () => {
    const base = makeFusekiBase('a+b');
    const { result, requests } = await run({ kind: 'fuseki', fusekiBase: base, dataset: 'a+b' });
    expect(requests.map(r => r.url)).toEqual(['/$/datasets/a%2Bb']);
    expect(result.filesRemoved).toBe(true);
    expect(exists(base, 'databases', 'a+b')).toBe(false);
  });

  test('refuses without confirmation and sends nothing', async () => {
    const { error, requests } = await run({ kind: 'fuseki', confirm: false });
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

  test('store kind setting', () => {
    expect(resolveStoreKind(undefined)).toBe('fuseki');
    expect(resolveStoreKind(' Oxigraph ')).toBe('oxigraph');
    expect(() => resolveStoreKind('virtuoso')).toThrow(/SEMAPPS_TRIPLESTORE_KIND/);
    expect(() => datasetDeleteAction({ kind: 'virtuoso' })).toThrow(/Unknown triplestore kind/);
  });
});
