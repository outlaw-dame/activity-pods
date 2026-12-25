/**
 * Worker thread that evaluates one application SPARQL query.
 *
 * It only ever sees the N-Triples the main thread already filtered down to
 * resources the application may read, so the query cannot reach anything
 * else: no Pod dataset, no named graph (the WebACL graph included), no network
 * (Oxigraph rejects SERVICE) and no updates (store.query only parses queries).
 * Running in a worker lets the main thread enforce a wall-clock timeout and a
 * heap cap without blocking the backend's event loop. Oxigraph allocates in
 * WebAssembly linear memory, outside the V8 heap the worker's resourceLimits
 * bound, so its module is compiled with a maximum memory size: past it the
 * engine refuses to grow and the query stops with an error.
 */
import { createRequire } from 'node:module';
import { parentPort, workerData } from 'worker_threads';
import { loadWithCappedWasmMemory } from '../../utils/wasm-memory-cap.mts';

// Oxigraph is CommonJS and compiles its WebAssembly module synchronously while it loads, inside
// loadWithCappedWasmMemory; require() keeps that load synchronous.
const require = createRequire(import.meta.url);

const XSD_STRING = 'http://www.w3.org/2001/XMLSchema#string';
const RDF_LANG_STRING = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#langString';

/** One term of a SPARQL JSON result binding. */
interface RawTerm {
  type: string;
  value: string;
  'xml:lang'?: string;
  datatype?: string;
}
/** The parts of an Oxigraph store the worker uses. */
interface OxigraphStore {
  load: (data: string, options: { format: string }) => void;
  query: (query: string, options: { results_format: string }) => string;
}
interface Oxigraph {
  Store: new () => OxigraphStore;
}
/** What the main thread sends (see evaluateInWorker in app-sparql-sandbox.mts). */
interface SandboxJob {
  query: string;
  chunks: string[];
  rdfFormat: string;
  maxResultRows: number;
  maxResultBytes: number;
  maxWasmMb: number;
}
type SandboxResult =
  | { kind: 'graph'; body: string }
  | { kind: 'boolean'; value: boolean }
  | { kind: 'bindings'; rows: Record<string, unknown>[] };

class SandboxError extends Error {
  // Declared only: the constructor sets it, as before.
  declare code: string;

  constructor(message: string, code: string) {
    super(message);
    this.code = code;
  }
}

// Same JSON shape the Pod owner gets from @semapps/triplestore, which parses
// Fuseki's SPARQL JSON with sparqljson-parse into rdf-data-factory terms.
function toTermJson(raw: RawTerm): Record<string, unknown> {
  switch (raw.type) {
    case 'uri':
      return { termType: 'NamedNode', value: raw.value };
    case 'bnode':
      return { termType: 'BlankNode', value: raw.value };
    case 'literal': {
      const language = raw['xml:lang'] || '';
      const datatype = language ? RDF_LANG_STRING : raw.datatype || XSD_STRING;
      return { termType: 'Literal', value: raw.value, language, datatype: { termType: 'NamedNode', value: datatype } };
    }
    default:
      throw new SandboxError(`Unsupported term type in result: ${raw.type}`, 'UNSUPPORTED_RESULT');
  }
}

function memoryLimitError(maxWasmMb: number): SandboxError {
  return new SandboxError(
    `The SPARQL query needed more than the sandbox's ${maxWasmMb} MB of query memory`,
    'SPARQL_MEMORY_LIMIT'
  );
}

function evaluate(store: OxigraphStore, query: string, format: string): string | Error {
  try {
    return store.query(query, { results_format: format });
  } catch (e) {
    return e as Error;
  }
}

function run({ query, chunks, rdfFormat, maxResultRows, maxResultBytes, maxWasmMb }: SandboxJob): SandboxResult {
  const oxigraph = loadWithCappedWasmMemory(() => require('oxigraph') as Oxigraph, maxWasmMb * 1024 * 1024);
  const store = new oxigraph.Store();
  // Each chunk is a separate Fuseki response, so blank node labels are only
  // unique within a chunk. Oxigraph scopes labels to each load() call.
  try {
    for (const chunk of chunks) {
      if (chunk) store.load(chunk, { format: 'application/n-triples' });
    }
  } catch (e) {
    // A trap (the memory cap) leaves the module unusable; anything else is a load failure.
    if (e instanceof WebAssembly.RuntimeError) throw memoryLimitError(maxWasmMb);
    throw e;
  }

  // SELECT and ASK serialize as SPARQL results; CONSTRUCT and DESCRIBE are
  // refused for that format and serialize as RDF instead. Oxigraph decides the
  // query form with its own parser, so no regex guessing is needed here.
  let body = evaluate(store, query, 'application/sparql-results+json');
  let form = 'results';
  if (body instanceof Error && !(body instanceof WebAssembly.RuntimeError) && /RDF format/i.test(body.message)) {
    body = evaluate(store, query, rdfFormat);
    form = 'graph';
  }
  // A trap is the engine refusing to grow memory past the cap (the module is unusable after it).
  if (body instanceof WebAssembly.RuntimeError) throw memoryLimitError(maxWasmMb);
  if (body instanceof Error) {
    throw new SandboxError(`Invalid or unsupported SPARQL query: ${body.message}`, 'INVALID_QUERY');
  }
  if (Buffer.byteLength(body) > maxResultBytes) {
    throw new SandboxError(`The query result is larger than ${maxResultBytes} bytes`, 'RESULT_TOO_LARGE');
  }

  if (form === 'graph') return { kind: 'graph', body };

  const json = JSON.parse(body) as {
    boolean?: unknown;
    results: { bindings: Record<string, RawTerm>[] };
  };
  if (typeof json.boolean === 'boolean') return { kind: 'boolean', value: json.boolean };

  const bindings = json.results.bindings;
  if (bindings.length > maxResultRows) {
    throw new SandboxError(`The query returned more than ${maxResultRows} results`, 'RESULT_TOO_LARGE');
  }
  const rows = bindings.map(binding => {
    const row: Record<string, unknown> = {};
    for (const [name, raw] of Object.entries(binding)) row[name] = toTermJson(raw);
    return row;
  });
  return { kind: 'bindings', rows };
}

try {
  parentPort!.postMessage({ ok: true, result: run(workerData as SandboxJob) });
} catch (e) {
  parentPort!.postMessage({
    ok: false,
    code: (e as SandboxError).code || 'SANDBOX_FAILED',
    message: (e as Error).message
  });
}
