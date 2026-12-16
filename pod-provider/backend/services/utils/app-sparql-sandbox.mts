/**
 * Access-controlled SPARQL for applications.
 *
 * Pod datasets are created as plain TDB2 datasets (see
 * services/core/dataset-provisioning.mts), so Fuseki ignores the
 * X-SemappsUser header and enforces no WebACL at all. An application query must
 * therefore never run against the Pod dataset. Instead this module:
 *
 *   1. lists the containers the application holds an acl:Read data
 *      authorization for, in the Pod it is querying;
 *   2. keeps the local resources of those containers that WebACL lets the
 *      application read (webacl.resource.hasRights, as the application);
 *   3. copies only those resources' triples (and their blank-node trees, the
 *      same shape ldp.resource.get returns) out of the default graph;
 *   4. evaluates the application's query over that copy in a worker thread,
 *      with a timeout, a heap cap, a cap on the query engine's own
 *      (WebAssembly) memory and result caps.
 *
 * The result can only contain triples the application could already GET over
 * LDP. Nothing else in the Pod (private keys, the WebACL graph, other
 * applications' data, undeclared containers) is in scope, whatever the query.
 * Anything this module cannot classify is refused, never passed through.
 */

import path from 'path';
import { Worker } from 'worker_threads';
import moleculer from 'moleculer';
import { isLegacyWholeRegistrationAuthorization } from './sai-v23-policy.mts';
import { checkedIri, within } from './sai-native-membership.mts';

const { MoleculerError } = moleculer.Errors;

const LDP_CONTAINS = 'http://www.w3.org/ns/ldp#contains';
const WEBACL_GRAPH = 'http://semapps.org/webacl';
export const MIME = {
  JSON: 'application/ld+json',
  SPARQL_JSON: 'application/sparql-results+json',
  TURTLE: 'text/turtle',
  TRIPLE: 'application/n-triples'
};
const WORKER_PATH = path.join(import.meta.dirname, 'app-sparql-sandbox-worker.mts');
// An IRI we are willing to interpolate into a query: absolute, and free of
// every character N-Triples/SPARQL forbid inside <...>.
const SAFE_IRI = /^[a-z][a-z0-9+.-]*:[^\s<>"{}|\\^`]+$/i;

const MODES = ['filtered', 'deny'];

type Env = Record<string, string | undefined>;
/** The parts of a Moleculer Context the sandbox uses. */
export interface SandboxContext {
  call: (action: string, params?: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<unknown>;
}
export interface SandboxConfig {
  mode: string;
  maxQueryBytes: number;
  maxResources: number;
  maxTriples: number;
  maxResultRows: number;
  maxResultBytes: number;
  timeoutMs: number;
  workerHeapMb: number;
  workerWasmMb: number;
  aclConcurrency: number;
  fetchChunkSize: number;
}
interface ScopeInput {
  appUri: string;
  podOwner: string;
  dataset: unknown;
  config: SandboxConfig;
}
export interface ReadableResources {
  resources: string[];
  containerOf: Map<string, string>;
}
/** What the worker answers on success. */
type WorkerResult =
  | { kind: 'boolean'; value: boolean }
  | { kind: 'bindings'; rows: unknown[] }
  | { kind: 'graph'; body: string };
interface WorkerMessage {
  ok: boolean;
  result: WorkerResult;
  code: string;
  message: string;
}
export interface ShapedResult {
  body: unknown;
  responseType: string;
}
export interface AppSparqlQueryInput {
  appUri: string;
  podOwner: string;
  dataset: unknown;
  query: unknown;
  accept: string;
  config?: SandboxConfig;
  signal?: AbortSignal;
}
type Authorization = Record<string, unknown>;

function readInt(env: Env, name: string, fallback: number, min: number, max: number): number {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}, got "${raw}"`);
  }
  return value;
}

/**
 * Limits come from the environment so operators can tune them, but every one
 * has a bounded default and an invalid value fails closed.
 */
export function readSandboxConfig(env: Env = process.env): SandboxConfig {
  const mode = (env.APODS_APP_SPARQL_MODE || 'filtered').trim();
  if (!MODES.includes(mode)) throw new Error(`APODS_APP_SPARQL_MODE must be one of ${MODES.join(', ')}`);
  return {
    mode,
    maxQueryBytes: readInt(env, 'APODS_APP_SPARQL_MAX_QUERY_BYTES', 64 * 1024, 1, 1024 * 1024),
    maxResources: readInt(env, 'APODS_APP_SPARQL_MAX_RESOURCES', 5000, 1, 1000000),
    maxTriples: readInt(env, 'APODS_APP_SPARQL_MAX_TRIPLES', 500000, 1, 50000000),
    maxResultRows: readInt(env, 'APODS_APP_SPARQL_MAX_RESULT_ROWS', 10000, 1, 10000000),
    maxResultBytes: readInt(env, 'APODS_APP_SPARQL_MAX_RESULT_BYTES', 16 * 1024 * 1024, 1024, 1024 * 1024 * 1024),
    timeoutMs: readInt(env, 'APODS_APP_SPARQL_TIMEOUT_MS', 10000, 100, 120000),
    workerHeapMb: readInt(env, 'APODS_APP_SPARQL_WORKER_HEAP_MB', 256, 16, 8192),
    // Oxigraph's memory lives outside the V8 heap. 500,000 triples (the default
    // maxTriples) take about 240 MB there, which leaves room for query work.
    workerWasmMb: readInt(env, 'APODS_APP_SPARQL_WORKER_WASM_MB', 512, 16, 4095),
    aclConcurrency: readInt(env, 'APODS_APP_SPARQL_ACL_CONCURRENCY', 8, 1, 64),
    fetchChunkSize: readInt(env, 'APODS_APP_SPARQL_FETCH_CHUNK', 200, 1, 2000)
  };
}

const forbidden = (message: string) => new MoleculerError(message, 403, 'FORBIDDEN');

const asArray = (value: unknown): unknown[] =>
  value === undefined || value === null ? [] : ([] as unknown[]).concat(value);
const asUri = (value: unknown): unknown =>
  value && typeof value === 'object' ? (value as Authorization).id || (value as Authorization)['@id'] : value;

async function mapWithConcurrency<T>(items: T[], concurrency: number, fn: (item: T) => Promise<void>): Promise<void> {
  let next = 0;
  let failed = false;
  let failure: unknown;
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (!failed && next < items.length) {
      const index = next;
      next += 1;
      try {
        await fn(items[index]!);
      } catch (error) {
        if (!failed) { failed = true; failure = error; }
      }
    }
  });
  // Drain already dispatched checks before releasing caller capacity.
  await Promise.all(runners);
  if (failed) throw failure;
}

/**
 * Local resources the application may read, plus the containers they came
 * from. Containers are scoped by the app's own acl:Read data authorizations
 * for this Pod, then every resource is checked against WebACL as the app.
 */
export async function listReadableResources(
  ctx: SandboxContext,
  { appUri, podOwner, dataset, config }: ScopeInput
): Promise<ReadableResources> {
  const ownerPrefix = podOwner.endsWith('/') ? podOwner : `${podOwner}/`;
  const opts = { meta: { dataset } };
  const isLocal = (uri: unknown): uri is string =>
    typeof uri === 'string' && uri.startsWith(ownerPrefix) && SAFE_IRI.test(uri);

  if (!SAFE_IRI.test(appUri)) throw forbidden('Invalid application identifier');

  const authorizations = asArray(await ctx.call('data-authorizations.getForApp', { appUri, podOwner }, opts));

  const containers = new Set<string>();
  for (const authorization of authorizations as Authorization[]) {
    // Selected-resource and ambiguous grants cannot authorize container enumeration.
    // The native scoped read path must be implemented separately before enabling them.
    if (!isLegacyWholeRegistrationAuthorization(authorization)) continue;
    // getForApp already filters on these; re-check so a wrong row cannot widen scope.
    if (asUri(authorization['interop:grantee']) !== appUri) continue;
    if (asUri(authorization['interop:dataOwner']) !== podOwner) continue;
    if (!asArray(authorization['interop:accessMode']).map(asUri).includes('acl:Read')) continue;

    let containerUri = asUri(authorization['interop:hasDataRegistration']);
    if (!containerUri && authorization['interop:registeredShapeTree']) {
      containerUri = await ctx.call(
        'data-registrations.getByShapeTree',
        { shapeTreeUri: asUri(authorization['interop:registeredShapeTree']), podOwner },
        opts
      );
    }
    if (isLocal(containerUri)) containers.add(containerUri);
  }

  const containerOf = new Map<string, string>();
  for (const containerUri of containers) {
    for (const uri of asArray(await ctx.call('ldp.container.getUris', { containerUri }, opts))) {
      // Remote and mirrored resources are out of scope: default deny.
      if (!isLocal(uri) || containerOf.has(uri)) continue;
      containerOf.set(uri, containerUri);
      if (containerOf.size > config.maxResources) {
        throw new MoleculerError(
          `This application can read more than ${config.maxResources} resources in this Pod, which is more than ` +
            'one SPARQL query may cover. Query a narrower data registration over LDP instead.',
          413,
          'SPARQL_SCOPE_TOO_LARGE'
        );
      }
    }
  }

  // WebACL inheritance in SemApps is additive: a resource-level ACL can add
  // rights but never removes a default inherited from its container. So when
  // the container's default ACL names the application directly with acl:Read,
  // every resource it contains is readable and one ASK replaces N checks.
  // Otherwise each resource goes through webacl.resource.hasRights as the app.
  const inheritsRead = new Set<string>();
  for (const containerUri of containers) {
    if (await containerDefaultGrantsRead(ctx, { containerUri, appUri, dataset })) inheritsRead.add(containerUri);
  }

  const readable: string[] = [];
  const toCheck: string[] = [];
  for (const [uri, containerUri] of containerOf) {
    if (inheritsRead.has(containerUri)) readable.push(uri);
    else toCheck.push(uri);
  }
  await mapWithConcurrency(toCheck, config.aclConcurrency, async resourceUri => {
    const rights = (await ctx.call(
      'webacl.resource.hasRights',
      { resourceUri, rights: { read: true }, webId: appUri },
      opts
    )) as { read?: unknown } | null | undefined;
    if (rights && rights.read === true) readable.push(resourceUri);
  });
  readable.sort();

  return { resources: readable, containerOf };
}

async function containerDefaultGrantsRead(
  ctx: SandboxContext,
  { containerUri, appUri, dataset }: { containerUri: string; appUri: string; dataset: unknown }
): Promise<boolean> {
  // Same pattern webacl.resource.hasRights matches for an inherited default
  // (AUTHORIZATION_NODE_QUERY with acl:default), restricted to a direct agent.
  const granted = await ctx.call('triplestore.query', {
    query: `
      PREFIX acl: <http://www.w3.org/ns/auth/acl#>
      ASK WHERE {
        GRAPH <${WEBACL_GRAPH}> {
          ?auth a acl:Authorization ;
            acl:default <${containerUri}> ;
            acl:mode acl:Read ;
            acl:agent <${appUri}> .
        }
      }`,
    accept: MIME.JSON,
    dataset,
    webId: 'system'
  });
  return granted === true;
}

export function constructQuery(resourceUris: string[]): string {
  // Mirrors ldp.resource.get: the resource's own triples and the blank-node
  // trees hanging off them, from the default graph only (never GRAPH ?g).
  return `
    CONSTRUCT {
      ?s ?p ?o . ?o ?p1 ?o1 . ?o1 ?p2 ?o2 . ?o2 ?p3 ?o3 .
    }
    WHERE {
      VALUES ?s { ${resourceUris.map(uri => `<${uri}>`).join(' ')} }
      ?s ?p ?o .
      OPTIONAL {
        ?o ?p1 ?o1 . FILTER(isBlank(?o))
        OPTIONAL {
          ?o1 ?p2 ?o2 . FILTER(isBlank(?o1))
          OPTIONAL { ?o2 ?p3 ?o3 . FILTER(isBlank(?o2)) }
        }
      }
    }`;
}

async function copyReadableTriples(
  ctx: SandboxContext,
  { dataset, resources, containerOf, config }: { dataset: unknown; config: SandboxConfig } & ReadableResources
): Promise<string[]> {
  const chunks: string[] = [];
  let triples = 0;
  const count = (text: string) => {
    triples += text.split('\n').filter(line => line.trim() !== '').length;
    if (triples > config.maxTriples) {
      throw new MoleculerError(
        `The data this application can read exceeds ${config.maxTriples} triples, which is more than one SPARQL query may cover.`,
        413,
        'SPARQL_SCOPE_TOO_LARGE'
      );
    }
  };

  for (let i = 0; i < resources.length; i += config.fetchChunkSize) {
    const batch = resources.slice(i, i + config.fetchChunkSize);
    const text = await ctx.call('triplestore.query', {
      query: constructQuery(batch),
      accept: MIME.TRIPLE,
      dataset,
      // Read as system on purpose: the batch was already restricted to what
      // the application may read, and Fuseki filters nothing on Pod datasets.
      webId: 'system'
    });
    if (typeof text !== 'string')
      throw new MoleculerError('Unexpected triplestore response', 500, 'SPARQL_SANDBOX_FAILED');
    count(text);
    chunks.push(text);
  }

  // Containers are not copied (their ldp:contains lists every resource);
  // only the containment of resources the application may read is kept.
  const containment = resources.map(uri => `<${containerOf.get(uri)}> <${LDP_CONTAINS}> <${uri}> .`).join('\n');
  if (containment) {
    count(containment);
    chunks.push(containment);
  }
  return chunks;
}

function evaluateInWorker({
  query,
  chunks,
  rdfFormat,
  config,
  signal
}: {
  query: string;
  chunks: string[];
  rdfFormat: string;
  config: SandboxConfig;
  signal?: AbortSignal;
}): Promise<WorkerResult> {
  return new Promise<WorkerResult>((resolve, reject) => {
    signal?.throwIfAborted();
    const worker = new Worker(WORKER_PATH, {
      workerData: {
        query,
        chunks,
        rdfFormat,
        maxResultRows: config.maxResultRows,
        maxResultBytes: config.maxResultBytes,
        maxWasmMb: config.workerWasmMb
      },
      resourceLimits: { maxOldGenerationSizeMb: config.workerHeapMb, maxYoungGenerationSizeMb: 32 }
    });
    let settled = false;
    const settle = <V,>(fn: (value: V) => void, value: V) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      // Search capacity must not be released while its RDF worker is still
      // terminating. Legacy direct callers retain their original semantics.
      if (signal) {
        void worker.terminate().then(() => fn(value), reject);
      } else {
        // eslint-disable-next-line @typescript-eslint/no-empty-function -- the worker is being discarded either way
        worker.terminate().catch(() => {});
        fn(value);
      }
    };
    const timer = setTimeout(
      () =>
        settle(
          reject,
          new MoleculerError(`The SPARQL query took longer than ${config.timeoutMs} ms`, 503, 'SPARQL_QUERY_TIMEOUT')
        ),
      config.timeoutMs
    );
    const onAbort = () => settle(reject, signal?.reason ?? new Error('SPARQL query cancelled'));
    signal?.addEventListener('abort', onAbort, { once: true });
    worker.once('message', (message: WorkerMessage) => {
      if (message.ok) return settle(resolve, message.result);
      const status =
        message.code === 'INVALID_QUERY'
          ? 400
          : message.code === 'RESULT_TOO_LARGE'
            ? 413
            : message.code === 'SPARQL_MEMORY_LIMIT'
              ? 503
              : 500;
      return settle(reject, new MoleculerError(message.message, status, message.code));
    });
    worker.once('error', (error: Error) =>
      settle(
        reject,
        new MoleculerError(`The SPARQL query could not be evaluated: ${error.message}`, 503, 'SPARQL_SANDBOX_FAILED')
      )
    );
    worker.once('exit', code => {
      if (!settled) {
        settle(reject, new MoleculerError(`The SPARQL sandbox exited with code ${code}`, 503, 'SPARQL_SANDBOX_FAILED'));
      }
    });
    if (signal?.aborted) onAbort();
  });
}

function shapeResult(result: WorkerResult, accept: string): ShapedResult {
  const jsonAccept = accept === MIME.JSON || accept === MIME.SPARQL_JSON;
  if (result.kind === 'boolean') {
    if (!jsonAccept) {
      throw new MoleculerError('Only JSON accept type is currently allowed for ASK queries', 406, 'NOT_ACCEPTABLE');
    }
    return { body: result.value, responseType: MIME.SPARQL_JSON };
  }
  if (result.kind === 'bindings') {
    if (!jsonAccept) {
      throw new MoleculerError(
        'Applications can read SELECT results as application/sparql-results+json or application/ld+json only',
        406,
        'NOT_ACCEPTABLE'
      );
    }
    return { body: result.rows, responseType: MIME.SPARQL_JSON };
  }
  if (accept === MIME.TURTLE || accept === MIME.TRIPLE) return { body: result.body, responseType: accept };
  return { body: JSON.parse(result.body), responseType: MIME.JSON };
}

/**
 * Run an application's query against the Pod `dataset` owned by `podOwner`.
 * Returns what @semapps/triplestore would return for the same accept type.
 */
export async function executeAppSparqlQuery(
  ctx: SandboxContext,
  { appUri, podOwner, dataset, query, accept, config = readSandboxConfig(), signal }: AppSparqlQueryInput
): Promise<ShapedResult> {
  if (config.mode === 'deny') {
    throw forbidden('SPARQL queries by applications are disabled on this Pod provider (APODS_APP_SPARQL_MODE=deny)');
  }
  if (typeof query !== 'string' || query.trim() === '') {
    throw new MoleculerError('A SPARQL query is required', 400, 'INVALID_QUERY');
  }
  if (Buffer.byteLength(query) > config.maxQueryBytes) {
    throw new MoleculerError(`The SPARQL query is larger than ${config.maxQueryBytes} bytes`, 413, 'QUERY_TOO_LARGE');
  }
  if (![MIME.JSON, MIME.SPARQL_JSON, MIME.TURTLE, MIME.TRIPLE].includes(accept)) {
    throw new MoleculerError(`Applications cannot request ${accept} from the SPARQL endpoint`, 406, 'NOT_ACCEPTABLE');
  }

  const { resources, containerOf } = await listReadableResources(ctx, { appUri, podOwner, dataset, config });
  const chunks = resources.length ? await copyReadableTriples(ctx, { dataset, resources, containerOf, config }) : [];
  const rdfFormat = accept === MIME.TURTLE || accept === MIME.TRIPLE ? accept : MIME.JSON;
  const result = await evaluateInWorker({ query, chunks, rdfFormat, config, signal });
  return shapeResult(result, accept);
}

/** Direct owner search only: a provider policy supplies searchable shape trees,
 * never arbitrary container URLs from the caller. Resolve current native
 * registry membership and independently check resource Read as the owner.
 * No system/operational dataset scan or inherited application permission. */
export async function listOwnerSearchResources(
  ctx:SandboxContext,
  input:{podOwner:string;dataset:string;config:SandboxConfig;shapeTrees:readonly string[]}
):Promise<ReadableResources>{
  const {podOwner,dataset,config,shapeTrees}=input;
  const owner=checkedIri(podOwner);
  if(!/^[a-z0-9][a-z0-9._-]{0,127}$/u.test(dataset)||['system','settings'].includes(dataset)||
    !Array.isArray(shapeTrees)||shapeTrees.length<1||shapeTrees.length>32||
    new Set(shapeTrees).size!==shapeTrees.length)throw forbidden('Owner search scope refused');
  const opts={meta:{dataset}};
  const root=within(owner,await ctx.call('solid-storage.getUrl',{webId:owner},opts));
  const registry=await ctx.call('data-registry.get',{webId:owner},opts) as Authorization|null;
  if(!registry||!asArray(registry.type??registry['@type']).includes('interop:DataRegistry'))throw forbidden('Owner search scope refused');
  const registryUri=within(root,asUri(registry));
  const registrations=asArray(registry['interop:hasDataRegistration']).map(value=>within(root,asUri(value)));
  if(registrations.length>1024||new Set(registrations).size!==registrations.length)throw forbidden('Owner search scope refused');
  const registered=new Set(registrations),containers=new Set<string>();
  for(const shapeTree of shapeTrees){
    const tree=checkedIri(shapeTree,true);
    const value=await ctx.call('data-registrations.getByShapeTree',{shapeTreeUri:tree,podOwner:owner},opts);
    if(value===undefined||value===null)continue;
    const container=within(root,value);
    if(!registered.has(container)||container===registryUri||containers.has(container))throw forbidden('Owner search scope refused');
    containers.add(container);
  }
  const containerOf=new Map<string,string>();
  for(const containerUri of containers){
    const listing=await ctx.call('ldp.container.getUris',{containerUri,webId:owner},opts);
    if(!Array.isArray(listing))throw forbidden('Owner search scope refused');
    for(const value of listing){
      const resource=within(root,value);
      if(resource===registryUri||registered.has(resource))throw forbidden('Owner search scope refused');
      const prior=containerOf.get(resource);
      if(prior&&prior!==containerUri)throw forbidden('Owner search scope refused');
      containerOf.set(resource,containerUri);
      if(containerOf.size>config.maxResources)throw new MoleculerError('Owner search scope too large',413,'SPARQL_SCOPE_TOO_LARGE');
    }
  }
  const resources:string[]=[];
  await mapWithConcurrency([...containerOf.keys()],config.aclConcurrency,async resourceUri=>{
    const rights=await ctx.call('webacl.resource.hasRights',{resourceUri,rights:{read:true},webId:owner},opts) as {read?:unknown}|null;
    if(rights?.read===true)resources.push(resourceUri);
  });
  resources.sort();
  return {resources,containerOf};
}

/** Internal owner-only bounded snapshot evaluation. The only caller supplies
 * a fixed typed content query and an independently authenticated direct-owner
 * admission. Never expose this as a general SPARQL route. */
export async function executeOwnerSearchSnapshot(ctx:SandboxContext,input:{
  podOwner:string;dataset:string;config:SandboxConfig;shapeTrees:readonly string[];query:string;signal?:AbortSignal
}):Promise<ShapedResult>{
  const {config,query,dataset}=input;
  if(config.mode!=='filtered'||typeof query!=='string'||!query.trim()||Buffer.byteLength(query)>config.maxQueryBytes)
    throw forbidden('Owner search scope refused');
  const readable=await listOwnerSearchResources(ctx,input);
  const chunks=readable.resources.length?await copyReadableTriples(ctx,{dataset,config,...readable}):[];
  return shapeResult(await evaluateInWorker({query,chunks,rdfFormat:MIME.JSON,config,signal:input.signal}),MIME.SPARQL_JSON);
}

/** Internal fixed-query evaluator for an exact, already authenticated native
 * selected-resource proof. No registration enumeration. The caller must
 * re-prove selection and authorization before releasing any result. */
export async function executeSelectedSearchSnapshot(ctx:SandboxContext,input:{
  podOwner:string;dataset:string;config:SandboxConfig;query:string;readable:ReadableResources;signal:AbortSignal
}):Promise<ShapedResult>{
  const {podOwner,dataset,config,query,readable,signal}=input;
  signal.throwIfAborted();
  const owner=checkedIri(podOwner);
  if(config.mode!=='filtered'||!/^[a-z0-9][a-z0-9._-]{0,127}$/u.test(dataset)||['system','settings'].includes(dataset)||
    typeof query!=='string'||!query.trim()||Buffer.byteLength(query)>config.maxQueryBytes||
    !Array.isArray(readable.resources)||readable.resources.length>Math.min(16,config.maxResources)||
    new Set(readable.resources).size!==readable.resources.length||readable.containerOf.size!==readable.resources.length)
    throw forbidden('Selected search scope refused');
  const resources=readable.resources.map(uri=>within(owner,uri));
  const containerOf=new Map(resources.map(uri=>{
    const container=within(owner,readable.containerOf.get(uri));
    if(uri===container)throw forbidden('Selected search scope refused');
    return [uri,container] as const;
  }));
  const chunks=resources.length?await copyReadableTriples(ctx,{dataset,config,resources,containerOf}):[];
  signal.throwIfAborted();
  return shapeResult(await evaluateInWorker({query,chunks,rdfFormat:MIME.JSON,config,signal}),MIME.SPARQL_JSON);
}
