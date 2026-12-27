/**
 * Application SPARQL queries must only see what the application may read.
 *
 * The fixture Pod is a real Oxigraph store standing in for Fuseki. Like a Pod
 * dataset created by dataset-provisioning.mts, it applies no access control of
 * its own: it holds the owner's private key, the WebACL graph, data the app was
 * granted and data it was not. Every triplestore.query the code under test
 * sends is answered from it, so the tests exercise the real CONSTRUCT/ASK the
 * sandbox issues, not a mock of their results.
 */
// @semapps/activitypub pulls in ESM-only crypto packages that this Jest setup
// does not transform; the SPARQL branch of the middleware uses neither module.
jest.mock('@semapps/activitypub', () => ({ FULL_ACTIVITY_TYPES: {}, FULL_ACTOR_TYPES: {} }));
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value === undefined || value === null ? [] : ([] as unknown[]).concat(value)),
  hasType: () => false,
  getWebIdFromUri: (uri: string) => uri,
  getParentContainerUri: (uri: string) => uri
}));

const oxigraph = require('oxigraph');
const { AppControlMiddleware } = require('../middlewares/app-control.mts');
const {
  executeAppSparqlQuery,
  readSandboxConfig,
  constructQuery
} = require('../services/utils/app-sparql-sandbox.mts');

import type { SandboxConfig, ShapedResult } from '../services/utils/app-sparql-sandbox.mts';
import type { SearchSource, SourceSearchRequest } from '../services/utils/provider-search-coordinator.mts';

// Moleculer call params are free-form objects in the Pod fixture.
type PodCallArgs = [action: string, params?: any, opts?: unknown];

interface PodCall {
  action: string;
  params: any;
}

interface CtxOptions {
  query?: string;
  accept?: string;
  impersonatedUser?: string;
}

interface CtxMeta {
  webId: string;
  impersonatedUser?: string;
  dataset: string;
  headers: { accept: string };
  $responseType?: string;
}

/** One SPARQL JSON result binding row. */
type SparqlRow = Record<string, { value: string }>;

jest.setTimeout(30000);

const BASE = 'http://localhost:3000';
const OWNER = `${BASE}/alice`;
const APP = 'http://localhost:3001/app';
const APP_WITHOUT_RIGHT = 'http://localhost:3002/app';
const UNREGISTERED_CLIENT = 'http://localhost:3003/app';
const EVENTS = `${OWNER}/data/as/event`;
const NOTES = `${OWNER}/data/as/note`;
const CONTACTS = `${OWNER}/data/vcard/individual`;
const DRAFTS = `${OWNER}/data/as/article`;
const KEY = `${OWNER}/key/k1`;
const WEBACL = 'http://semapps.org/webacl';
const SECRET = 'PRIVATE-KEY-MATERIAL';

const FIXTURE = `
@prefix as: <https://www.w3.org/ns/activitystreams#> .
@prefix ldp: <http://www.w3.org/ns/ldp#> .
@prefix sec: <https://w3id.org/security#> .
@prefix vcard: <http://www.w3.org/2006/vcard/ns#> .
@prefix acl: <http://www.w3.org/ns/auth/acl#> .

<${OWNER}/key> ldp:contains <${KEY}> .
<${KEY}> a sec:Key ; sec:privateKeyPem "${SECRET}" ; sec:owner <${OWNER}> .

<${EVENTS}> a ldp:Container ; ldp:contains <${EVENTS}/e1>, <${EVENTS}/e2> .
<${EVENTS}/e1> a as:Event ; as:name "Picnic" .
<${EVENTS}/e2> a as:Event ; as:name "Concert" ; as:location [ a as:Place ; as:name "Park" ; as:attributedTo [ as:name "City" ] ] .

<${NOTES}> a ldp:Container ; ldp:contains <${NOTES}/n1>, <${NOTES}/n2> .
<${NOTES}/n1> a as:Note ; as:content "Shared note" .
<${NOTES}/n2> a as:Note ; as:content "Private note" .

<${CONTACTS}> a ldp:Container ; ldp:contains <${CONTACTS}/c1> .
<${CONTACTS}/c1> a vcard:Individual ; vcard:fn "Bob" .

<${DRAFTS}> a ldp:Container ; ldp:contains <${DRAFTS}/d1> .
<${DRAFTS}/d1> a as:Article ; as:name "Write-only draft" .

GRAPH <${WEBACL}> {
  <${BASE}/_acl/alice/data/as/event#DefaultRead> a acl:Authorization ;
    acl:default <${EVENTS}> ; acl:mode acl:Read ; acl:agent <${APP}> .
  <${BASE}/_acl/alice/key/k1#Read> a acl:Authorization ;
    acl:accessTo <${KEY}> ; acl:mode acl:Read ; acl:agent <${OWNER}> .
}
`;

const PREFIXES = `
  PREFIX as: <https://www.w3.org/ns/activitystreams#>
  PREFIX ldp: <http://www.w3.org/ns/ldp#>
  PREFIX sec: <https://w3id.org/security#>
`;

function makePod() {
  const store = new oxigraph.Store();
  store.load(FIXTURE, { format: 'application/trig' });

  const dataAuthorizations: Record<string, Record<string, unknown>[]> = {
    [APP]: [
      {
        'interop:scopeOfAuthorization': 'interop:All',
        'interop:dataOwner': OWNER,
        'interop:grantee': APP,
        'interop:accessMode': ['acl:Read', 'acl:Write'],
        'interop:hasDataRegistration': EVENTS
      },
      {
        'interop:scopeOfAuthorization': 'interop:All',
        'interop:dataOwner': OWNER,
        'interop:grantee': APP,
        'interop:accessMode': 'acl:Read',
        'interop:registeredShapeTree': 'https://shapes.example/note'
      },
      {
        'interop:scopeOfAuthorization': 'interop:All',
        'interop:dataOwner': OWNER,
        'interop:grantee': APP,
        'interop:accessMode': 'acl:Write',
        'interop:hasDataRegistration': DRAFTS
      },
      // A row that names another grantee must never widen scope.
      {
        'interop:scopeOfAuthorization': 'interop:All',
        'interop:dataOwner': OWNER,
        'interop:grantee': 'http://evil.example/app',
        'interop:accessMode': 'acl:Read',
        'interop:hasDataRegistration': CONTACTS
      }
    ]
  };
  // Per-resource WebACL outcome for resources without an inherited default.
  const resourceReadable: Record<string, boolean> = { [`${NOTES}/n1`]: true, [`${NOTES}/n2`]: false };

  const calls: PodCall[] = [];
  const call = jest.fn<Promise<unknown>, PodCallArgs>(async (action, params) => {
    calls.push({ action, params });
    switch (action) {
      case 'app-registrations.isRegistered':
        return [APP, APP_WITHOUT_RIGHT].includes(params.appUri) && params.podOwner === OWNER;
      case 'access-authorizations.getSpecialRights':
        return params.appUri === APP ? ['apods:QuerySparqlEndpoint'] : [];
      case 'data-authorizations.getForApp':
        return dataAuthorizations[params.appUri] || [];
      case 'data-registrations.getByShapeTree':
        return params.shapeTreeUri === 'https://shapes.example/note' ? NOTES : undefined;
      case 'ldp.container.getUris':
        return store
          .query(`SELECT ?r WHERE { <${params.containerUri}> <http://www.w3.org/ns/ldp#contains> ?r }`)
          .map((row: { get(name: string): { value: string } }) => row.get('r').value);
      case 'webacl.resource.hasRights':
        if (params.webId !== APP) return { read: false };
        return { read: resourceReadable[params.resourceUri] === true };
      case 'triplestore.query': {
        if (params.accept === 'application/n-triples') {
          return store.query(params.query, { results_format: 'application/n-triples' });
        }
        return store.query(params.query);
      }
      default:
        throw new Error(`Unexpected call ${action}`);
    }
  });
  return { store, call, calls };
}

type Pod = ReturnType<typeof makePod>;

const ctxFor = (
  pod: Pod,
  webId: string,
  { query, accept = 'application/sparql-results+json', impersonatedUser }: CtxOptions = {}
) => ({
  params: { username: 'alice', query },
  meta: { webId, impersonatedUser, dataset: 'alice', headers: { accept } } as CtxMeta,
  call: pod.call
});

const middleware = AppControlMiddleware({ baseUrl: BASE });

function wrapQuery(next: (ctx: unknown) => unknown) {
  return middleware.localAction(next, { name: 'sparqlEndpoint.query' });
}

const values = (rows: SparqlRow[], name: string) => rows.map(row => row[name]!.value).sort();

describe('SPARQL endpoint access for applications', () => {
  test('the Pod owner still queries the dataset directly', async () => {
    const pod = makePod();
    const next = jest.fn(async () => 'owner result');
    const result = await wrapQuery(next)(ctxFor(pod, OWNER, { query: 'SELECT * WHERE { ?s ?p ?o }' }));
    expect(result).toBe('owner result');
    expect(next).toHaveBeenCalledTimes(1);
    expect(pod.calls).toHaveLength(0);
  });

  test.each([
    ['an unregistered Solid-OIDC client acting for the owner', UNREGISTERED_CLIENT, OWNER],
    ['an anonymous caller', 'anon', undefined],
    ['the system identity', 'system', undefined],
    ['another user', `${BASE}/bob`, undefined]
  ])('%s is refused before any query runs', async (_label, webId, impersonatedUser) => {
    const pod = makePod();
    const next = jest.fn();
    await expect(
      wrapQuery(next)(
        ctxFor(pod, webId, { query: `${PREFIXES} SELECT ?pem WHERE { ?k sec:privateKeyPem ?pem }`, impersonatedUser })
      )
    ).rejects.toMatchObject({ code: 403 });
    expect(next).not.toHaveBeenCalled();
    expect(pod.calls.filter(c => c.action === 'triplestore.query')).toHaveLength(0);
  });

  test('a registered app without apods:QuerySparqlEndpoint is refused', async () => {
    const pod = makePod();
    const next = jest.fn();
    await expect(wrapQuery(next)(ctxFor(pod, APP_WITHOUT_RIGHT, { query: 'ASK { ?s ?p ?o }' }))).rejects.toMatchObject({
      code: 403
    });
    expect(next).not.toHaveBeenCalled();
  });

  test('an app with the right never reaches the Pod dataset with its own query', async () => {
    const pod = makePod();
    const next = jest.fn();
    const appQuery = `${PREFIXES} SELECT ?pem WHERE { ?k sec:privateKeyPem ?pem }`;
    const ctx = ctxFor(pod, APP, { query: appQuery });
    const rows = await wrapQuery(next)(ctx);

    expect(rows).toEqual([]);
    expect(next).not.toHaveBeenCalled();
    expect(ctx.meta.$responseType).toBe('application/sparql-results+json');
    const storeCalls = pod.calls.filter(c => c.action === 'triplestore.query');
    expect(storeCalls.length).toBeGreaterThan(0);
    for (const { params } of storeCalls) {
      expect(params.query).not.toContain('privateKeyPem');
      expect(params.webId).toBe('system');
    }
  });

  test('an app sees exactly the resources it may read over LDP', async () => {
    const pod = makePod();
    const run = (query: string) => wrapQuery(jest.fn())(ctxFor(pod, APP, { query }));

    expect(values(await run(`${PREFIXES} SELECT ?name WHERE { ?e a as:Event ; as:name ?name }`), 'name')).toEqual([
      'Concert',
      'Picnic'
    ]);
    // Per-resource WebACL: n1 readable, n2 not.
    expect(values(await run(`${PREFIXES} SELECT ?c WHERE { ?n as:content ?c }`), 'c')).toEqual(['Shared note']);
    // Blank-node trees come with their resource, as with ldp.resource.get.
    expect(values(await run(`${PREFIXES} SELECT ?n WHERE { ?e as:location/as:attributedTo/as:name ?n }`), 'n')).toEqual(
      ['City']
    );
    // Containment is limited to readable resources.
    expect(values(await run(`${PREFIXES} SELECT ?r WHERE { <${NOTES}> ldp:contains ?r }`), 'r')).toEqual([
      `${NOTES}/n1`
    ]);

    // Nothing outside the grants: keys, other apps' data, write-only grants, every subject at all.
    const subjects = values(await run('SELECT DISTINCT ?s WHERE { ?s ?p ?o FILTER(isIRI(?s)) }'), 's');
    expect(subjects).toEqual([EVENTS, `${EVENTS}/e1`, `${EVENTS}/e2`, NOTES, `${NOTES}/n1`].sort());
    expect(await run(`SELECT ?s WHERE { GRAPH ?g { ?s ?p ?o } }`)).toEqual([]);
    expect(await run(`SELECT ?s WHERE { GRAPH <${WEBACL}> { ?s ?p ?o } }`)).toEqual([]);
    expect(await run(`${PREFIXES} ASK { ?k sec:privateKeyPem ?pem }`)).toBe(false);
  });

  test.each([
    {},
    { 'interop:scopeOfAuthorization': 'interop:SelectedFromRegistry' },
    { 'interop:scopeOfAuthorization': ['interop:All', 'interop:SelectedFromRegistry'] },
    { 'interop:scopeOfAuthorization': 'interop:All', 'interop:hasDataInstance': EVENTS + '/e1' },
    {
      'interop:scopeOfAuthorization': 'interop:All',
      'http://www.w3.org/ns/solid/interop#scopeOfAuthorization': 'interop:SelectedFromRegistry'
    }
  ])('does not enumerate a container from unsupported scope: %j', async patch => {
    const pod = makePod();
    const realCall = pod.call.getMockImplementation()!;
    pod.call.mockImplementation(async (action, params) => {
      if (action === 'data-authorizations.getForApp') {
        return [
          {
            'interop:dataOwner': OWNER,
            'interop:grantee': APP,
            'interop:accessMode': 'acl:Read',
            'interop:hasDataRegistration': EVENTS,
            ...patch
          }
        ];
      }
      return realCall(action, params);
    });
    // EVENTS has a real inherited Read ACL. It must not turn selected or
    // missing SAI scope into permission to copy the entire container.
    const rows = await wrapQuery(jest.fn())(ctxFor(pod, APP, { query: 'SELECT * WHERE { ?s ?p ?o }' }));
    expect(rows).toEqual([]);
    expect(pod.calls.some(c => c.action === 'ldp.container.getUris')).toBe(false);
    expect(pod.calls.some(c => c.action === 'triplestore.query')).toBe(false);
  });

  test('result shapes match what the triplestore returns to the owner', async () => {
    const pod = makePod();
    const run = (query: string, accept?: string) => wrapQuery(jest.fn())(ctxFor(pod, APP, { query, accept }));

    const [row] = await run(
      `${PREFIXES} SELECT ?e ?name WHERE { ?e a as:Event ; as:name ?name } ORDER BY ?name LIMIT 1`
    );
    expect(row).toEqual({
      e: { termType: 'NamedNode', value: `${EVENTS}/e2` },
      name: {
        termType: 'Literal',
        value: 'Concert',
        language: '',
        datatype: { termType: 'NamedNode', value: 'http://www.w3.org/2001/XMLSchema#string' }
      }
    });

    const turtle = await run(`${PREFIXES} CONSTRUCT WHERE { ?s ?p ?o }`, 'text/turtle');
    expect(typeof turtle).toBe('string');
    expect(turtle).toContain('Picnic');
    expect(turtle).not.toContain(SECRET);
    expect(turtle).not.toContain('Private note');

    const jsonld = await run(`${PREFIXES} CONSTRUCT { ?e as:name ?n } WHERE { ?e as:name ?n }`, 'application/ld+json');
    expect(Array.isArray(jsonld)).toBe(true);
    expect(JSON.stringify(jsonld)).toContain('Picnic');
  });

  test('updates, federated queries and unsupported formats are refused', async () => {
    const pod = makePod();
    const run = (query: string, accept?: string) => wrapQuery(jest.fn())(ctxFor(pod, APP, { query, accept }));

    await expect(run(`INSERT DATA { <${KEY}> <urn:x> "y" }`)).rejects.toMatchObject({ code: 400 });
    await expect(run('SELECT * WHERE { SERVICE <http://169.254.169.254/sparql> { ?s ?p ?o } }')).rejects.toMatchObject({
      code: 400
    });
    await expect(run('SELECT * WHERE { ?s ?p ?o }', 'text/csv')).rejects.toMatchObject({ code: 406 });
  });

  test('the inherited container default replaces per-resource checks; other containers are checked one by one', async () => {
    const pod = makePod();
    await wrapQuery(jest.fn())(ctxFor(pod, APP, { query: 'ASK { ?s ?p ?o }' }));
    const checked = pod.calls.filter(c => c.action === 'webacl.resource.hasRights').map(c => c.params.resourceUri);
    expect(checked.sort()).toEqual([`${NOTES}/n1`, `${NOTES}/n2`]);
    for (const c of pod.calls.filter(x => x.action === 'webacl.resource.hasRights')) {
      expect(c.params.webId).toBe(APP);
    }
  });
});

describe('sandbox limits and modes', () => {
  const base = readSandboxConfig({});
  const call = (pod: Pod, config: Partial<SandboxConfig>, query: string, accept = 'application/sparql-results+json') =>
    executeAppSparqlQuery(ctxFor(pod, APP), {
      appUri: APP,
      podOwner: OWNER,
      dataset: 'alice',
      query,
      accept,
      config: { ...base, ...config }
    }).then((result: ShapedResult) => result.body);

  test('defaults are bounded and invalid settings fail closed', () => {
    expect(base.mode).toBe('filtered');
    expect(base.timeoutMs).toBeGreaterThan(0);
    expect(() => readSandboxConfig({ APODS_APP_SPARQL_MODE: 'unfiltered' })).toThrow();
    expect(() => readSandboxConfig({ APODS_APP_SPARQL_TIMEOUT_MS: '0' })).toThrow();
    expect(() => readSandboxConfig({ APODS_APP_SPARQL_MAX_RESOURCES: 'lots' })).toThrow();
    expect(base.workerWasmMb).toBe(512);
    expect(() => readSandboxConfig({ APODS_APP_SPARQL_WORKER_WASM_MB: '4096' })).toThrow();
  });

  test('deny mode refuses every application query', async () => {
    await expect(call(makePod(), { mode: 'deny' }, 'ASK { ?s ?p ?o }')).rejects.toMatchObject({ code: 403 });
  });

  test('a scope larger than the cap is refused instead of truncated', async () => {
    await expect(call(makePod(), { maxResources: 1 }, 'ASK { ?s ?p ?o }')).rejects.toMatchObject({ code: 413 });
    await expect(call(makePod(), { maxTriples: 3 }, 'ASK { ?s ?p ?o }')).rejects.toMatchObject({ code: 413 });
  });

  test('a runaway query is stopped without blocking the backend', async () => {
    const pod = makePod();
    const started = Date.now();
    let ticks = 0;
    const timer = setInterval(() => {
      ticks += 1;
    }, 20);
    await expect(
      call(
        pod,
        { timeoutMs: 300, maxResultRows: 1e9, maxResultBytes: 1024 ** 3 },
        'SELECT * WHERE { ?a ?b ?c . ?d ?e ?f . ?g ?h ?i . ?j ?k ?l . ?m ?n ?o . ?p ?q ?r }'
      )
    ).rejects.toMatchObject({ code: 503 });
    clearInterval(timer);
    expect(Date.now() - started).toBeLessThan(5000);
    // The event loop kept running while the worker computed.
    expect(ticks).toBeGreaterThan(3);
  });

  test('a query that needs more engine memory than the cap is stopped with an error, not run unbounded', async () => {
    // Oxigraph allocates outside the V8 heap; ORDER BY over a cross product materialises every row.
    const query = 'SELECT * WHERE { ?a ?b ?c . ?d ?e ?f . ?g ?h ?i . ?j ?k ?l } ORDER BY ?c ?f ?i ?l';
    const started = Date.now();
    await expect(
      call(makePod(), { workerWasmMb: 16, timeoutMs: 60000, maxResultRows: 1e9, maxResultBytes: 1024 ** 3 }, query)
    ).rejects.toMatchObject({ code: 503, type: 'SPARQL_MEMORY_LIMIT' });
    expect(Date.now() - started).toBeLessThan(30000);
    // The same query within a generous cap is not refused for memory.
    await expect(
      call(makePod(), { workerWasmMb: 1024, timeoutMs: 60000, maxResultRows: 1e9, maxResultBytes: 1024 ** 3 }, query)
    ).resolves.toBeDefined();
  });

  test('too many result rows are refused', async () => {
    await expect(call(makePod(), { maxResultRows: 2 }, 'SELECT * WHERE { ?s ?p ?o }')).rejects.toMatchObject({
      code: 413
    });
  });

  test('the copy query reads the named resources from the default graph only', () => {
    const query = constructQuery([`${EVENTS}/e1`]);
    expect(query).toContain(`VALUES ?s { <${EVENTS}/e1> }`);
    expect(query).not.toMatch(/GRAPH/);
  });

  test('container listings with unsafe or foreign IRIs are dropped, not interpolated', async () => {
    const pod = makePod();
    const realCall = pod.call.getMockImplementation()!;
    pod.call.mockImplementation(async (action, params) => {
      if (action === 'ldp.container.getUris' && params.containerUri === NOTES) {
        return [`${NOTES}/n1`, `${NOTES}/n1> } . ?x ?y ?z . VALUES ?q { <x`, 'http://other.example/alice/data/x'];
      }
      return realCall(action, params);
    });
    const rows = await call(pod, {}, 'SELECT DISTINCT ?s WHERE { ?s ?p ?o FILTER(isIRI(?s)) }');
    expect(values(rows as SparqlRow[], 's')).toEqual(
      [EVENTS, `${EVENTS}/e1`, `${EVENTS}/e2`, NOTES, `${NOTES}/n1`].sort()
    );
    const checked = pod.calls.filter(c => c.action === 'webacl.resource.hasRights').map(c => c.params.resourceUri);
    expect(checked).toEqual([`${NOTES}/n1`]);
  });
});

describe('typed application-authorized pod search over the real RDF worker', () => {
  const { createAuthorizedAppPodSearch } = require('../services/utils/authorized-app-pod-search.mts');
  const { ProviderSearchCoordinator } = require('../services/utils/provider-search-coordinator.mts');
  const auth =
    (appUri = APP) =>
    async () => ({ appUri, podOwner: OWNER, dataset: 'alice', epoch: 'fixture-1' });
  const signal = new AbortController().signal;
  const search = (source: SearchSource, query: string, limit = 10) => source.search({ query, limit }, signal);
  test('only approved text fields and readable resources are searched', async () => {
    const pod = makePod();
    const source = createAuthorizedAppPodSearch({ call: pod.call }, auth(), readSandboxConfig({}));
    expect(await search(source, 'NOTE')).toEqual({ results: [{ resourceId: NOTES + '/n1' }] });
    expect(await search(source, 'Picnic')).toEqual({ results: [{ resourceId: EVENTS + '/e1' }] });
    expect(await search(source, 'Private note')).toEqual({ results: [] });
    expect(await search(source, SECRET)).toEqual({ results: [] });
    expect(await search(source, 'Bob')).toEqual({ results: [] });
    expect(await search(source, 'Write-only')).toEqual({ results: [] });
    expect(await search(source, 'City')).toEqual({ results: [] });
  });
  test('unregistered app and missing special right cannot run search', async () => {
    const pod = makePod();
    for (const app of [UNREGISTERED_CLIENT, APP_WITHOUT_RIGHT]) {
      const source = createAuthorizedAppPodSearch({ call: pod.call }, auth(app), readSandboxConfig({}));
      await expect(search(source, 'note')).rejects.toThrow('Authorized pod search unavailable');
    }
    expect(pod.calls.some(c => c.action === 'triplestore.query')).toBe(false);
  });
  test('authorization loss after evaluation cannot disclose previous matches', async () => {
    const pod = makePod();
    let calls = 0;
    const source = createAuthorizedAppPodSearch(
      { call: pod.call },
      async () => {
        calls++;
        return calls === 1 ? { appUri: APP, podOwner: OWNER, dataset: 'alice', epoch: 'fixture-1' } : null;
      },
      readSandboxConfig({})
    );
    await expect(search(source, 'note')).rejects.toThrow('Authorized pod search unavailable');
    expect(calls).toBe(2);
  });
  test('revoked resource access is refused even when the admission epoch is unchanged', async () => {
    const pod = makePod();
    const real = pod.call.getMockImplementation()!;
    let checks = 0;
    pod.call.mockImplementation(async (action, params) => {
      if (action === 'webacl.resource.hasRights' && params.resourceUri === NOTES + '/n1' && ++checks > 1)
        return { read: false };
      return real(action, params);
    });
    const source = createAuthorizedAppPodSearch({ call: pod.call }, auth(), readSandboxConfig({}));
    await expect(search(source, 'note')).rejects.toThrow('Authorized pod search unavailable');
  });
  test('bounded overflow is unavailable, not falsely empty or silently incomplete', async () => {
    const pod = makePod();
    const source = createAuthorizedAppPodSearch({ call: pod.call }, auth(), readSandboxConfig({}));
    const coordinator = new ProviderSearchCoordinator(5000, 2);
    expect(
      await coordinator.search(
        [{ scope: 'personal', request: { query: 'note', limit: 10 } }],
        new Map([['personal', source]])
      )
    ).toEqual([{ scope: 'personal', status: 'ok', page: { results: [{ resourceId: NOTES + '/n1' }] } }]);
    // Two readable event names contain the letter c.
    await expect(search(source, 'c', 1)).rejects.toThrow('Authorized pod search unavailable');
    await expect(source.search({ query: 'note', limit: 10, cursor: 'unqualified' }, signal)).rejects.toThrow(
      'Authorized pod search unavailable'
    );
  });
});

describe('authorization-bound encrypted pod search continuation', () => {
  const { createAuthorizedAppPodSearch } = require('../services/utils/authorized-app-pod-search.mts');
  const { randomBytes } = require('node:crypto');
  const signal = new AbortController().signal;
  test('paginates without overlap and refuses changed scope, query, limit, tampering and expiry', async () => {
    const pod = makePod();
    const key = randomBytes(32);
    let epoch = 'fixture-1',
      clock = 1700000000000;
    const auth = async () => ({ appUri: APP, podOwner: OWNER, dataset: 'alice', epoch });
    const source = createAuthorizedAppPodSearch({ call: pod.call }, auth, readSandboxConfig({}), {
      key,
      now: () => clock
    });
    const first = await source.search({ query: 'c', limit: 1 }, signal);
    expect(first.results).toEqual([{ resourceId: EVENTS + '/e1' }]);
    expect(typeof first.cursor).toBe('string');
    expect(Buffer.from(first.cursor, 'base64url').includes(Buffer.from(EVENTS))).toBe(false);
    const second = await source.search({ query: 'c', limit: 1, cursor: first.cursor }, signal);
    expect(second.results).toEqual([{ resourceId: EVENTS + '/e2' }]);
    expect(second.cursor).toBeUndefined();
    const invalid = async (request: SourceSearchRequest) =>
      expect(source.search(request, signal)).rejects.toThrow('Authorized pod search unavailable');
    await invalid({ query: 'note', limit: 1, cursor: first.cursor });
    await invalid({ query: 'c', limit: 2, cursor: first.cursor });
    await invalid({ query: 'c', limit: 1, cursor: (first.cursor[0] === 'A' ? 'B' : 'A') + first.cursor.slice(1) });
    epoch = 'fixture-2';
    await invalid({ query: 'c', limit: 1, cursor: first.cursor });
    epoch = 'fixture-1';
    clock += 5 * 60 * 1000;
    await invalid({ query: 'c', limit: 1, cursor: first.cursor });
  });
  test('another application or Pod cannot reuse a continuation', async () => {
    const pod = makePod(),
      key = randomBytes(32);
    const opts = { key };
    const auth = (appUri: string, podOwner: string, dataset: string) => async () => ({
      appUri,
      podOwner,
      dataset,
      epoch: 'fixture-1'
    });
    const source = createAuthorizedAppPodSearch(
      { call: pod.call },
      auth(APP, OWNER, 'alice'),
      readSandboxConfig({}),
      opts
    );
    const first = await source.search({ query: 'c', limit: 1 }, signal);
    for (const other of [auth(APP_WITHOUT_RIGHT, OWNER, 'alice'), auth(APP, BASE + '/bob', 'bob')]) {
      const next = createAuthorizedAppPodSearch({ call: pod.call }, other, readSandboxConfig({}), opts);
      await expect(next.search({ query: 'c', limit: 1, cursor: first.cursor }, signal)).rejects.toThrow(
        'Authorized pod search unavailable'
      );
    }
    const wrongKey = createAuthorizedAppPodSearch(
      { call: pod.call },
      auth(APP, OWNER, 'alice'),
      readSandboxConfig({}),
      { key: randomBytes(32) }
    );
    await expect(wrongKey.search({ query: 'c', limit: 1, cursor: first.cursor }, signal)).rejects.toThrow(
      'Authorized pod search unavailable'
    );
  });
});

describe('direct owner registered content search over existing RDF worker', () => {
  const {
    createDirectOwnerPodSearch,
    createAuthorizedAppPodSearch
  } = require('../services/utils/authorized-app-pod-search.mts');
  const { randomBytes } = require('node:crypto');
  const shape = 'https://shapes.example/owner-note';
  const root = OWNER + '/data';
  const admission = { appUri: OWNER, podOwner: OWNER, dataset: 'alice', epoch: 'owner-1' };
  const signal = new AbortController().signal;
  function ownerPod() {
    const pod = makePod();
    const real = pod.call.getMockImplementation()!;
    pod.call.mockImplementation(async (action, params, opts) => {
      if (action === 'solid-storage.getUrl') return root;
      if (action === 'data-registry.get')
        return { id: root + '/registry', type: 'interop:DataRegistry', 'interop:hasDataRegistration': [NOTES, EVENTS] };
      if (action === 'data-registrations.getByShapeTree' && params.shapeTreeUri === shape) return NOTES;
      if (action === 'webacl.resource.hasRights' && params.webId === OWNER)
        return { read: params.resourceUri === NOTES + '/n1' || params.resourceUri === NOTES + '/n2' };
      return real(action, params, opts);
    });
    return pod;
  }
  test('direct owner sees own private and public note data; app remains separately scoped', async () => {
    const pod = ownerPod(),
      auth = async () => admission;
    const source = createDirectOwnerPodSearch({ call: pod.call }, auth, [shape], readSandboxConfig({}));
    expect(await source.search({ query: 'note', limit: 10 }, signal)).toEqual({
      results: [{ resourceId: NOTES + '/n1' }, { resourceId: NOTES + '/n2' }]
    });
    expect(await source.search({ query: SECRET, limit: 10 }, signal)).toEqual({ results: [] });
    expect(await source.search({ query: 'Picnic', limit: 10 }, signal)).toEqual({ results: [] });
    const app = createAuthorizedAppPodSearch(
      { call: pod.call },
      async () => ({ ...admission, appUri: APP }),
      readSandboxConfig({})
    );
    expect(await app.search({ query: 'note', limit: 10 }, signal)).toEqual({
      results: [{ resourceId: NOTES + '/n1' }]
    });
  });
  test('refuses non-owner admission and out-of-registry container before reading it', async () => {
    const pod = ownerPod();
    const denied = createDirectOwnerPodSearch(
      { call: pod.call },
      async () => ({ ...admission, appUri: APP }),
      [shape],
      readSandboxConfig({})
    );
    await expect(denied.search({ query: 'note', limit: 10 }, signal)).rejects.toThrow(
      'Authorized pod search unavailable'
    );
    const real = pod.call.getMockImplementation()!;
    pod.call.mockImplementation(async (action, params, opts) => {
      if (action === 'data-registrations.getByShapeTree') return root + '/unregistered';
      return real(action, params, opts);
    });
    const source = createDirectOwnerPodSearch(
      { call: pod.call },
      async () => admission,
      [shape],
      readSandboxConfig({})
    );
    await expect(source.search({ query: 'note', limit: 10 }, signal)).rejects.toThrow('Owner search scope refused');
    expect(
      pod.call.mock.calls.some(
        ([action, params]) => action === 'ldp.container.getUris' && params.containerUri === root + '/unregistered'
      )
    ).toBe(false);
  });
  test('owner pagination cannot be reused by a delegated app or after epoch changes', async () => {
    const pod = ownerPod(),
      key = randomBytes(32);
    let epoch = 'owner-1';
    const source = createDirectOwnerPodSearch(
      { call: pod.call },
      async () => ({ ...admission, epoch }),
      [shape],
      readSandboxConfig({}),
      { key }
    );
    const first = await source.search({ query: 'note', limit: 1 }, signal);
    expect(first.results).toEqual([{ resourceId: NOTES + '/n1' }]);
    expect(await source.search({ query: 'note', limit: 1, cursor: first.cursor }, signal)).toEqual({
      results: [{ resourceId: NOTES + '/n2' }]
    });
    const app = createAuthorizedAppPodSearch(
      { call: pod.call },
      async () => ({ ...admission, appUri: APP }),
      readSandboxConfig({}),
      { key }
    );
    await expect(app.search({ query: 'note', limit: 1, cursor: first.cursor }, signal)).rejects.toThrow(
      'Authorized pod search unavailable'
    );
    epoch = 'owner-2';
    await expect(source.search({ query: 'note', limit: 1, cursor: first.cursor }, signal)).rejects.toThrow(
      'Authorized pod search unavailable'
    );
  });
});

describe('bounded search cancellation and provider work drain', () => {
  const { createAuthorizedAppPodSearch } = require('../services/utils/authorized-app-pod-search.mts');
  const auth = async () => ({ appUri: APP, podOwner: OWNER, dataset: 'alice', epoch: 'cancel-fixture' });
  test('waits for an admitted provider call and does not dispatch new reads after cancellation', async () => {
    const pod = makePod(),
      controller = new AbortController();
    const original = pod.call.getMockImplementation()!;
    let enter!: (value?: unknown) => void, release!: (value?: unknown) => void;
    const entered = new Promise(resolve => {
      enter = resolve;
    });
    const barrier = new Promise(resolve => {
      release = resolve;
    });
    pod.call.mockImplementation(async (action, params, opts) => {
      if (action === 'data-authorizations.getForApp') {
        enter();
        await barrier;
      }
      return original(action, params, opts);
    });
    const source = createAuthorizedAppPodSearch({ call: pod.call }, auth, readSandboxConfig({}));
    const pending = source.search({ query: 'note', limit: 10 }, controller.signal);
    let settled = false;
    void pending.then(
      () => {
        settled = true;
      },
      () => {
        settled = true;
      }
    );
    try {
      await entered;
      controller.abort();
      await new Promise(resolve => setImmediate(resolve));
      expect(settled).toBe(false);
    } finally {
      release();
    }
    await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
    expect(pod.call.mock.calls.some(([action]) => action === 'ldp.container.getUris')).toBe(false);
  });
  test('drains parallel ACL checks after a failed check before settling', async () => {
    const pod = makePod();
    const original = pod.call.getMockImplementation()!;
    let enter!: (value?: unknown) => void,
      release!: (value?: unknown) => void,
      checks = 0;
    const entered = new Promise(resolve => {
      enter = resolve;
    });
    const barrier = new Promise(resolve => {
      release = resolve;
    });
    pod.call.mockImplementation(async (action, params, opts) => {
      if (action === 'webacl.resource.hasRights') {
        checks++;
        if (params.resourceUri === NOTES + '/n1') {
          enter();
          await barrier;
        } else throw Error('fixture ACL unavailable');
      }
      return original(action, params, opts);
    });
    const source = createAuthorizedAppPodSearch({ call: pod.call }, auth, {
      ...readSandboxConfig({}),
      aclConcurrency: 2
    });
    const pending = source.search({ query: 'note', limit: 10 }, new AbortController().signal);
    let settled = false;
    void pending.then(
      () => {
        settled = true;
      },
      () => {
        settled = true;
      }
    );
    try {
      await entered;
      await new Promise(resolve => setImmediate(resolve));
      expect(checks).toBe(2);
      expect(settled).toBe(false);
    } finally {
      release();
    }
    await expect(pending).rejects.toThrow('fixture ACL unavailable');
    expect(
      pod.calls.some(
        ({ action, params }) => action === 'triplestore.query' && params.accept === 'application/n-triples'
      )
    ).toBe(false);
  });
});
