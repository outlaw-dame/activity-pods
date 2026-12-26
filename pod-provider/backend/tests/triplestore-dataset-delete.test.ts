import type { ServiceBroker as Broker, ServiceSchema } from 'moleculer';
import type { AddressInfo } from 'node:net';

const http: typeof import('node:http') = require('http');
const { ServiceBroker } = require('moleculer');
const { DatasetService } = require('@semapps/triplestore');
const { datasetDeleteAction } = require('../utils/triplestore-dataset-delete.mts');

// A stand-in for the store's admin API that records each request and answers DELETE with a chosen status, the
// dataset list with another, and can hang instead of answering
/** A request the stand-in store received. */
interface StoreRequest {
  method: string | undefined;
  url: string | undefined;
  auth: string | undefined;
}

/** What the delete action answers, and what it throws (a MoleculerError). */
interface DeleteResult {
  dataset: string;
  deleted: boolean;
}
interface DeleteFailure {
  type?: string;
  code?: number;
  message: string;
}

interface RunOptions {
  status?: number;
  listStatus?: number;
  hang?: boolean;
  timeoutMs?: number;
  dataset?: string;
  confirm?: boolean;
  fusekiBase?: string;
}

const startStore = async ({
  status,
  listStatus = 200,
  hang = false
}: {
  status: number;
  listStatus?: number;
  hang?: boolean;
}) => {
  const requests: StoreRequest[] = [];
  const server = http.createServer((req, res) => {
    requests.push({ method: req.method, url: req.url, auth: req.headers.authorization });
    if (hang) return;
    res.statusCode = req.method === 'GET' ? listStatus : status;
    res.end();
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  return {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/`,
    requests,
    close: () => {
      server.closeAllConnections();
      server.close();
    }
  };
};

const run = async ({
  status = 200,
  listStatus,
  hang,
  timeoutMs,
  dataset = 'alice',
  confirm = true,
  fusekiBase
}: RunOptions) => {
  const store = await startStore({ status, listStatus, hang });
  const broker = new ServiceBroker({ logger: false });
  broker.createService({
    mixins: [DatasetService],
    settings: { url: store.url, user: 'admin', password: 'pw', fusekiBase },
    actions: { delete: datasetDeleteAction({ timeoutMs }) }
  });
  await broker.start();
  try {
    const result: DeleteResult = await broker.call('triplestore.dataset.delete', {
      dataset,
      iKnowWhatImDoing: confirm
    });
    return { result, requests: store.requests };
  } catch (error) {
    // Moleculer rejects with the action's error.
    return { error: error as DeleteFailure, requests: store.requests };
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
    expect(result!.deleted).toBe(true);
  });

  test('an already deleted dataset (404) is accepted once the dataset list answers at the same URL', async () => {
    const { result, error, requests } = await run({ status: 404 });
    expect(error).toBeUndefined();
    expect(result).toEqual({ dataset: 'alice', deleted: false });
    expect(requests.map(r => `${r.method} ${r.url}`)).toEqual(['DELETE /$/datasets/alice', 'GET /$/datasets']);
  });

  test('a 404 from a wrong URL (no dataset list there) fails, so the Pod is not taken as deleted', async () => {
    const { error } = await run({ status: 404, listStatus: 404 });
    expect(error!.type).toBe('DATASET_DELETE_FAILED');
  });

  test('a store that does not answer fails the deletion instead of holding it', async () => {
    const { error } = await run({ hang: true, timeoutMs: 200 });
    expect(error!.type).toBe('DATASET_DELETE_FAILED');
    expect(error!.message).toMatch(/timed out after 200 ms/);
  });

  test('a store error is reported', async () => {
    const { error } = await run({ status: 500 });
    expect(error!.code).toBe(500);
    expect(error!.type).toBe('DATASET_DELETE_FAILED');
  });

  test('a name that would become another admin path is refused before any request', async () => {
    for (const dataset of ['..', '.', 'a/b', 'a\\b']) {
      const { error, requests } = await run({ dataset });
      expect(error!.type).toBe('INVALID_DATASET_NAME');
      expect(requests).toHaveLength(0);
    }
  });

  test('a name with + (allowed by SemApps signup) is encoded in the URL', async () => {
    const { requests } = await run({ dataset: 'a+b' });
    expect(requests.map(r => r.url)).toEqual(['/$/datasets/a%2Bb']);
  });

  test('refuses without confirmation and sends nothing', async () => {
    const { error, requests } = await run({ confirm: false });
    expect(error!.message).toMatch(/iKnowWhatImDoing/);
    expect(requests).toHaveLength(0);
  });

  test('the backend triplestore service installs this delete action', async () => {
    const store = await startStore({ status: 200 });
    const keys = ['SEMAPPS_AVAILABLE_LOCALES', 'SEMAPPS_AUTH_RESERVED_USER_NAMES', 'SEMAPPS_SPARQL_ENDPOINT'];
    const saved = Object.fromEntries(keys.map(key => [key, process.env[key]]));
    process.env.SEMAPPS_AVAILABLE_LOCALES = saved.SEMAPPS_AVAILABLE_LOCALES || 'en';
    process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES = saved.SEMAPPS_AUTH_RESERVED_USER_NAMES || 'admin';
    process.env.SEMAPPS_SPARQL_ENDPOINT = store.url;
    try {
      // Set by the synchronous isolateModules callback below (a failed require throws instead).
      let schema!: ServiceSchema;
      jest.isolateModules(() => {
        ({ ProviderTripleStoreService: schema } = require('../services/core/triplestore.mts'));
      });
      const broker: Broker = new ServiceBroker({ logger: false });
      broker.createService(schema);
      // Only the dataset subservice is started: the main service would wait for the store's other endpoints
      await broker.getLocalService('triplestore.dataset')._start();
      const result = await broker.call('triplestore.dataset.delete', { dataset: 'alice', iKnowWhatImDoing: true });
      expect(result).toEqual({ dataset: 'alice', deleted: true });
      expect(store.requests.map(r => `${r.method} ${r.url}`)).toEqual(['DELETE /$/datasets/alice']);
    } finally {
      for (const [key, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
      store.close();
    }
  });
});
