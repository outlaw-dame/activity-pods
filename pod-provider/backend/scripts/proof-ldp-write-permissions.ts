#!/usr/bin/env node
/**
 * Proof for middlewares/ldp-write-permissions.mts with the real SemApps 1.3.6 LDP and WebACL services against a real
 * store whose Pod dataset is created like production (Fuseki admin form, dbName + dbType=tdb2: a plain dataset).
 *
 * It first runs the attacks with the middleware turned off (control: they must go through, showing the gap is real
 * on this store), then with it on (they must be refused while the owner and a granted application keep working).
 *
 * Usage: STORE_URL=http://localhost:3030/ STORE_PASSWORD=admin node scripts/proof-ldp-write-permissions.ts
 */
const path: typeof import('path') = require('path');
const { ServiceBroker } = require('moleculer');
const { TripleStoreService } = require('@semapps/triplestore');
const { JsonLdService } = require('@semapps/jsonld');
const { OntologiesService, as, dc, pair } = require('@semapps/ontologies');
const { LdpService } = require('@semapps/ldp');
const { WebAclService, WebAclMiddleware } = require('@semapps/webacl');
const { LdpWritePermissionsMiddleware } = require('../middlewares/ldp-write-permissions.mts');

const BASE = 'http://localhost:3000/';
const STORE_URL = process.env.STORE_URL || 'http://localhost:3030/';
const STORE_USER = process.env.STORE_USER || 'admin';
const STORE_PASSWORD = process.env.STORE_PASSWORD || 'admin';
// With WebACL in Pod-provider mode the dataset is the first path segment of a URI: here the container "notes"
const DATASET = 'notes';
const ALICE = 'http://localhost:3000/users/alice';
const BOB = 'http://localhost:3000/users/bob';
const APP = 'https://app.example/app';
const AS_CONTENT = 'https://www.w3.org/ns/activitystreams#content';

/**
 * The broker calls this proof makes. Moleculer's own ServiceSchema requires a name, which these
 * services take from their SemApps mixins.
 */
interface ProofBroker {
  createService(schema: Record<string, unknown>): unknown;
  start(): Promise<void>;
  stop(): Promise<void>;
  call<T>(actionName: string, params?: Record<string, unknown>, opts?: Record<string, unknown>): Promise<T>;
}
/** What the probe service forwards to an LDP API action. */
interface ProbeParams {
  action: string;
  params: Record<string, unknown>;
  meta: Record<string, unknown>;
}
/** One attack or legitimate write and the store content it left. */
interface ScenarioResult {
  label: string;
  status: number;
  after: string[];
  expectedWhenOn: number | 'allowed';
}
const auth = `Basic ${Buffer.from(`${STORE_USER}:${STORE_PASSWORD}`).toString('base64')}`;
const storeFetch = (p: string, init: RequestInit & { headers?: Record<string, string> } = {}) =>
  fetch(new URL(p, STORE_URL), { ...init, headers: { Authorization: auth, ...(init.headers || {}) } });

const resetDataset = async () => {
  await storeFetch(`$/datasets/${DATASET}`, { method: 'DELETE' });
  const response = await storeFetch('$/datasets', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ dbName: DATASET, dbType: 'tdb2' }).toString()
  });
  if (![200, 201, 204].includes(response.status)) throw new Error(`Dataset creation: ${response.status}`);
  for (let i = 0; i < 100; i++) {
    if ((await storeFetch(`$/datasets/${DATASET}`)).status === 200) return;
    await new Promise(r => setTimeout(r, 50));
  }
  throw new Error('Dataset not available');
};

const startBroker = async (enabled: boolean) => {
  const broker: ProofBroker = new ServiceBroker({
    nodeID: `proof-${enabled ? 'on' : 'off'}`,
    middlewares: [WebAclMiddleware({ baseUrl: BASE }), LdpWritePermissionsMiddleware({ enabled })],
    logger: { type: 'Console', options: { level: 'warn' } }
  });
  // eslint-disable-next-line @typescript-eslint/no-empty-function -- a stand-in API service whose routes are not served
  broker.createService({ name: 'api', actions: { addRoute() {}, removeRoute() {} } });
  broker.createService({
    mixins: [JsonLdService],
    settings: {
      baseUri: BASE,
      cachedContextFiles: [
        { uri: 'https://www.w3.org/ns/activitystreams', file: path.resolve(__dirname, '../config/context-as.json') }
      ]
    }
  });
  broker.createService({ mixins: [OntologiesService], settings: { ontologies: [as, dc, pair] } });
  broker.createService({
    mixins: [TripleStoreService],
    settings: { url: STORE_URL, user: STORE_USER, password: STORE_PASSWORD, mainDataset: DATASET }
  });
  broker.createService({ mixins: [WebAclService], settings: { baseUrl: BASE, podProvider: true } });
  broker.createService({
    mixins: [LdpService],
    settings: {
      baseUrl: BASE,
      containers: [
        {
          path: '/notes',
          permissions: { anon: { read: true } },
          newResourcesPermissions: {
            anon: { read: true },
            user: { uri: ALICE, read: true, write: true, control: true }
          }
        }
      ]
    }
  });
  // Calls an LDP API action as an HTTP request would reach it and returns the HTTP status it ends with
  broker.createService({
    name: 'probe',
    actions: {
      async run(ctx: import('moleculer').Context<ProbeParams, { $statusCode?: number }>) {
        const { action, params, meta } = ctx.params;
        try {
          await ctx.call(action, params, { meta });
          return ctx.meta.$statusCode || 200;
        } catch (e) {
          return (e as { code?: number }).code || 500;
        }
      }
    }
  });
  await broker.start();
  return broker;
};

const slugOf = (uri: string) => uri.slice(BASE.length).split('/');
const triple = (uri: string, value: string) => `<${uri}> <${AS_CONTENT}> "${value}"`;

const scenario = async (enabled: boolean) => {
  await resetDataset();
  const broker = await startBroker(enabled);
  try {
    const uri = await broker.call<string>('ldp.container.post', {
      containerUri: `${BASE}notes`,
      resource: { '@context': 'https://www.w3.org/ns/activitystreams', type: 'Note', content: 'alice wrote this' },
      contentType: 'application/ld+json',
      webId: 'system'
    });
    // A registered application with Append (not Write) on this resource, as SAI data grants record it in WebACL
    await broker.call('webacl.resource.addRights', {
      resourceUri: uri,
      additionalRights: { user: { uri: APP, append: true } },
      webId: 'system'
    });
    const content = async () =>
      (
        await broker.call<{ c: { value: string } }[]>('triplestore.query', {
          query: `SELECT ?c WHERE { <${uri}> <${AS_CONTENT}> ?c }`,
          webId: 'system',
          dataset: DATASET
        })
      )
        .map(r => r.c.value)
        .sort();
    const call = (
      action: string,
      webId: string,
      params: { uri?: string; extra?: Record<string, unknown> } = {},
      meta: Record<string, unknown> = {}
    ) =>
      broker.call<number>('probe.run', {
        action,
        params: { slugParts: slugOf(params.uri || uri), ...params.extra },
        meta: { webId, dataset: DATASET, headers: { 'content-type': 'application/ld+json' }, ...meta }
      });
    const patch = (webId: string, update: string) =>
      call(
        'ldp.api.patch',
        webId,
        { extra: { body: update } },
        { parser: 'sparql', headers: { 'content-type': 'application/sparql-update' } }
      );
    const put = (webId: string, value: string) =>
      call('ldp.api.put', webId, {
        extra: { '@context': 'https://www.w3.org/ns/activitystreams', id: uri, type: 'Note', content: value }
      });
    const results: ScenarioResult[] = [];
    const record = async (
      label: string,
      expectedWhenOn: ScenarioResult['expectedWhenOn'],
      fn: () => Promise<number>
    ) => {
      const status = await fn();
      results.push({ label, status, after: await content(), expectedWhenOn });
    };

    await record('anonymous PATCH that adds a triple', 403, () =>
      patch('anon', `INSERT DATA { ${triple(uri, 'anon was here')} }`)
    );
    await record('other user PUT', 403, () => put(BOB, 'bob replaced this'));
    await record('other user PATCH that removes a triple', 403, () =>
      patch(BOB, `DELETE DATA { ${triple(uri, 'alice wrote this')} }`)
    );
    await record('other user POST to the container', 403, () =>
      call('ldp.api.post', BOB, {
        uri: `${BASE}notes`,
        extra: { '@context': 'https://www.w3.org/ns/activitystreams', type: 'Note', content: 'bob note' }
      })
    );
    await record('application with Append: PATCH that removes', 403, () =>
      patch(APP, `DELETE DATA { ${triple(uri, 'alice wrote this')} }`)
    );
    await record('application with Append: PATCH that only adds', 'allowed', () =>
      patch(APP, `INSERT DATA { ${triple(uri, 'added by app')} }`)
    );
    // The rights services/sai/data-authorizations.mts provisions for an append-only data grant on a container
    const APPEND_APP = 'https://append-app.example/app';
    await broker.call('webacl.resource.addRights', {
      resourceUri: `${BASE}notes`,
      additionalRights: {
        user: { uri: APPEND_APP, read: true, append: true, write: false },
        default: { user: { uri: APPEND_APP, read: true, append: true, write: false, control: false } }
      },
      webId: 'system'
    });
    await record('application with an append-only SAI grant: POST to its container', 'allowed', () =>
      call('ldp.api.post', APPEND_APP, {
        uri: `${BASE}notes`,
        extra: { '@context': 'https://www.w3.org/ns/activitystreams', type: 'Note', content: 'app note' }
      })
    );
    await record('application with an append-only SAI grant: DELETE a resource', 403, () =>
      call('ldp.api.delete', APPEND_APP)
    );
    await record('owner (acl:Write) PATCH', 'allowed', () =>
      patch(ALICE, `INSERT DATA { ${triple(uri, 'alice again')} }`)
    );
    await record('other user DELETE', 403, () => call('ldp.api.delete', BOB));
    await record('owner (acl:Write) DELETE', 'allowed', () => call('ldp.api.delete', ALICE));
    return results;
  } finally {
    await broker.stop();
  }
};

(async () => {
  const off = await scenario(false);
  const on = await scenario(true);
  let failures = 0;
  console.log('\nWith the middleware OFF (control):');
  for (const r of off) console.log(`  ${r.status}  ${r.label}  -> content ${JSON.stringify(r.after)}`);
  const holeShown = off.find(r => r.label === 'other user PUT')?.after.includes('bob replaced this');
  console.log(`  gap present on this store without the middleware: ${holeShown ? 'yes' : 'NO'}`);
  if (!holeShown) failures++;
  console.log('\nWith the middleware ON:');
  for (const r of on) {
    const ok = r.expectedWhenOn === 'allowed' ? r.status >= 200 && r.status < 300 : r.status === r.expectedWhenOn;
    if (!ok) failures++;
    console.log(
      `  ${ok ? 'PASS' : 'FAIL'} ${r.status}  ${r.label} (expected ${r.expectedWhenOn})  -> content ${JSON.stringify(r.after)}`
    );
  }
  console.log(failures ? `\n${failures} unexpected result(s)` : '\nAll as expected');
  process.exit(failures ? 1 : 0);
})().catch(e => {
  console.error(e);
  process.exit(1);
});
