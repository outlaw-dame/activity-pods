// Building blocks of the triplestore mirror (mixins/triplestore-mirror.mts), used while Pods move from Jena Fuseki to
// Oxigraph: a client for the second store, a per-Pod lock, and the comparisons that decide whether both stores hold
// the same data and answer the same. Nothing here knows about Moleculer, so it is tested on its own.

import { createHash } from 'node:crypto';
import fetch from 'node-fetch';
import urlJoin from 'url-join';

// ---------------------------------------------------------------------------------------------------------------
// Client for the mirror store (the subset of the Fuseki HTTP API both stores implement)

export const DEFAULT_TIMEOUT_MS = 30000;

interface StoreResponseLike {
  ok: boolean;
  status: number;
  text(): Promise<string>;
}

type StoreFetch = (
  url: string,
  init: { method: string; body: string | undefined; headers: Record<string, string>; timeout: number }
) => Promise<StoreResponseLike>;

export interface StoreClientOptions {
  url: string;
  user?: string;
  password?: string | null;
  timeoutMs?: number;
  fetchImpl?: StoreFetch;
}

export interface StoreRequestOptions {
  method?: string;
  body?: string;
  contentType?: string;
  accept?: string;
  ok?: number[];
}

export interface StoreClient {
  request(path: string, options?: StoreRequestOptions): Promise<{ status: number; text: string }>;
  exists(dataset: string): Promise<boolean>;
  create(dataset: string): Promise<void>;
  ensure(dataset: string): Promise<void>;
  delete(dataset: string): Promise<void>;
  list(): Promise<string[]>;
  update(dataset: string, body: string, contentType?: string): Promise<void>;
  query(dataset: string, query: string, accept?: string): Promise<string>;
  dump(dataset: string): Promise<string>;
  replace(dataset: string, nquads: string): Promise<void>;
}

export class MirrorStoreError extends Error {
  // Declared only: the constructor sets it after `name`, which keeps their order.
  declare status: number | undefined;

  constructor(message: string, status?: number) {
    super(message);
    this.name = 'MirrorStoreError';
    this.status = status;
  }
}

// Dataset names go into URL paths: the Pod name rule (utils/pod-dataset-name.mts) already keeps them to letters,
// digits, _, - and ., but this client also refuses anything that would turn into another path.
export const assertDatasetName = (dataset: unknown): void => {
  if (typeof dataset !== 'string' || !dataset || dataset === '.' || dataset === '..' || /[/\\?#%\s]/.test(dataset)) {
    throw new MirrorStoreError(`Invalid dataset name ${JSON.stringify(dataset)}`, 400);
  }
};

export const createStoreClient = ({
  url,
  user = 'admin',
  password,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  fetchImpl = fetch
}: StoreClientOptions): StoreClient => {
  if (!url) throw new Error('The mirror store needs a URL');
  const authorization = `Basic ${Buffer.from(`${user}:${password ?? ''}`).toString('base64')}`;

  const request = async (
    path: string,
    { method = 'POST', body, contentType, accept, ok = [] }: StoreRequestOptions = {}
  ): Promise<{ status: number; text: string }> => {
    const headers: Record<string, string> = { Authorization: authorization };
    if (contentType) headers['Content-Type'] = contentType;
    if (accept) headers.Accept = accept;
    let response: StoreResponseLike;
    try {
      response = await fetchImpl(urlJoin(url, path), { method, body, headers, timeout: timeoutMs });
    } catch (error) {
      const failure = error as { type?: unknown; message?: unknown };
      throw new MirrorStoreError(
        `${method} ${path}: ${failure.type === 'request-timeout' ? 'timed out' : failure.message}`
      );
    }
    const text = await response.text();
    if (!response.ok && !ok.includes(response.status)) {
      throw new MirrorStoreError(`${method} ${path}: ${response.status} ${text.slice(0, 200)}`, response.status);
    }
    return { status: response.status, text };
  };

  const client: StoreClient = {
    request,
    // The same admin form our Pod provider uses (services/core/dataset-provisioning.mts): a plain dataset per Pod
    async exists(dataset) {
      assertDatasetName(dataset);
      return (await request(`$/datasets/${dataset}`, { method: 'GET', ok: [404] })).status === 200;
    },
    async create(dataset) {
      assertDatasetName(dataset);
      await request('$/datasets', {
        body: new URLSearchParams({ dbName: dataset, dbType: 'tdb2' }).toString(),
        contentType: 'application/x-www-form-urlencoded',
        ok: [409]
      });
    },
    async ensure(dataset) {
      if (!(await client.exists(dataset))) await client.create(dataset);
    },
    async delete(dataset) {
      assertDatasetName(dataset);
      await request(`$/datasets/${dataset}`, { method: 'DELETE', ok: [404] });
    },
    async list() {
      const { text } = await request('$/datasets', { method: 'GET', accept: 'application/json' });
      return (JSON.parse(text) as { datasets: { 'ds.name': string }[] }).datasets.map(d =>
        d['ds.name'].replace(/^\//, '')
      );
    },
    // The same body and content type the primary store received (a SPARQL update, or a form-encoded one)
    async update(dataset, body, contentType = 'application/sparql-update') {
      assertDatasetName(dataset);
      await request(`${dataset}/update`, { body, contentType });
    },
    async query(dataset, query, accept) {
      assertDatasetName(dataset);
      return (await request(`${dataset}/query`, { body: query, contentType: 'application/sparql-query', accept })).text;
    },
    // Whole dataset (default graph and named graphs) through the Graph Store Protocol
    async dump(dataset) {
      assertDatasetName(dataset);
      return (await request(`${dataset}/data`, { method: 'GET', accept: 'application/n-quads' })).text;
    },
    async replace(dataset, nquads) {
      assertDatasetName(dataset);
      await request(`${dataset}/update`, { body: 'DROP SILENT ALL', contentType: 'application/sparql-update' });
      if (nquads.trim()) await request(`${dataset}/data`, { body: nquads, contentType: 'application/n-quads' });
    }
  };
  return client;
};

// ---------------------------------------------------------------------------------------------------------------
// One lock per Pod: writes to a Pod run one at a time while the mirror is on, so both stores apply them in the same
// order, and a copy of the Pod runs with no write in between.

export interface KeyedLock {
  run<T>(key: unknown, fn: () => T | Promise<T>): Promise<T>;
  busy(key: unknown): boolean;
  size(): number;
}

export const createKeyedLock = (): KeyedLock => {
  const tails = new Map<unknown, Promise<void>>();
  const run = async <T,>(key: unknown, fn: () => T | Promise<T>): Promise<T> => {
    const previous = tails.get(key) || Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>(resolve => {
      release = resolve;
    });
    const tail = previous.then(() => current);
    tails.set(key, tail);
    await previous;
    try {
      return await fn();
    } finally {
      release();
      if (tails.get(key) === tail) tails.delete(key);
    }
  };
  return { run, busy: key => tails.has(key), size: () => tails.size };
};

// ---------------------------------------------------------------------------------------------------------------
// N-Quads and dataset fingerprints

export interface Quad {
  s: string;
  p: string;
  o: string;
  g: string;
}

export interface Fingerprint {
  total: number;
  cyclic: boolean;
  digest: string;
}

// A line parser good enough for what the stores dump: IRIs, blank nodes, literals with escapes, language tags and
// datatypes. Returns { s, p, o, g } as N-Quads term strings.
const TERM = /^(<[^>]*>|_:[^\s]+|"(?:[^"\\]|\\.)*"(?:@[A-Za-z0-9-]+|\^\^<[^>]*>)?)\s*/;
export const parseNQuads = (text: string): Quad[] => {
  const quads: Quad[] = [];
  for (const raw of text.split('\n')) {
    let line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const terms: string[] = [];
    while (line && line !== '.') {
      const m = TERM.exec(line);
      if (!m) throw new Error(`Cannot parse N-Quads line: ${raw.slice(0, 200)}`);
      terms.push(m[1] as string);
      line = line.slice(m[0].length);
    }
    if (terms.length < 3 || terms.length > 4) throw new Error(`Unexpected N-Quads line: ${raw.slice(0, 200)}`);
    quads.push({ s: terms[0] as string, p: terms[1] as string, o: terms[2] as string, g: terms[3] || '' });
  }
  return quads;
};

// Serialisation differences that carry no meaning: xsd:string is implicit in RDF 1.1, and language tags are
// case-insensitive (Oxigraph writes them in lower case)
const normLiteral = (t: string): string =>
  t
    .replace(/\^\^<http:\/\/www\.w3\.org\/2001\/XMLSchema#string>$/, '')
    .replace(
      /^("(?:[^"\\]|\\.)*")@([A-Za-z0-9-]+)$/,
      (_: string, v: string, lang: string) => `${v}@${lang.toLowerCase()}`
    );

export const hashOf = (text: string): string => createHash('sha256').update(text).digest('base64url').slice(0, 22);
const isBlank = (t: string): boolean => t.startsWith('_:');

// A fingerprint independent of blank node labels that keeps how blank nodes connect: each blank node gets a label
// derived from everything around it (colour refinement, repeated until the labels stop splitting). For blank nodes
// that form trees, which is how SemApps uses them (nested under one resource, never shared), equal fingerprints mean
// isomorphic data. Refinement can't prove that for cycles of blank nodes, so data with such a cycle never compares
// equal (fails closed).
export const fingerprint = (quads: readonly { s: string; p: string; o: string; g?: string | null }[]): Fingerprint => {
  // A graph is a set: the same quad written twice (as a CONSTRUCT answer may be) counts once. Blank nodes keep their
  // own labels here, so two distinct blank nodes are never merged.
  const norm = [
    ...new Map(
      quads.map((q): [string, Quad] => {
        const n = { s: q.s, p: q.p, o: normLiteral(q.o), g: q.g || '' };
        return [`${n.s} ${n.p} ${n.o} ${n.g}`, n];
      })
    ).values()
  ];
  const incident = new Map<string, Quad[]>();
  const parent = new Map<string, string>();
  const root = (b: string): string => {
    while (parent.get(b) !== b) {
      parent.set(b, parent.get(parent.get(b) as string) as string);
      b = parent.get(b) as string;
    }
    return b;
  };
  let cyclic = false;
  for (const q of norm) {
    const blanks = [...new Set([q.s, q.o, q.g].filter(isBlank))];
    for (const b of blanks) {
      if (!incident.has(b)) {
        incident.set(b, []);
        parent.set(b, b);
      }
      (incident.get(b) as Quad[]).push(q);
    }
    for (let i = 1; i < blanks.length; i++) {
      const [x, y] = [root(blanks[0] as string), root(blanks[i] as string)];
      if (x === y) cyclic = true;
      else parent.set(x, y);
    }
  }
  let label = new Map([...incident.keys()].map((b): [string, string] => [b, '']));
  const classes = (m: Map<string, string>): number => new Set(m.values()).size;
  for (let round = 0; round <= incident.size; round++) {
    const next = new Map<string, string>();
    for (const [b, qs] of incident) {
      const around = qs
        .map(q => [q.s, q.p, q.o, q.g].map(t => (t === b ? '_:self' : isBlank(t) ? `_:${label.get(t)}` : t)).join(' '))
        .sort()
        .join('\n');
      next.set(b, hashOf(`${label.get(b)}\n${around}`));
    }
    const stable = classes(next) === classes(label);
    label = next;
    if (stable) break;
  }
  // As a multiset: two blank nodes with the same surroundings get the same label, so their quads must each count
  const lines = norm.map(q => [q.s, q.p, q.o, q.g].map(t => (isBlank(t) ? `_:${label.get(t)}` : t)).join(' '));
  lines.sort();
  return { total: lines.length, cyclic, digest: hashOf(lines.join('\n')) };
};

export const sameFingerprint = (a: Fingerprint, b: Fingerprint): boolean =>
  !a.cyclic && !b.cyclic && a.total === b.total && a.digest === b.digest;

// ---------------------------------------------------------------------------------------------------------------
// Query results

export interface QueryShape {
  ordered: boolean;
  sliced: boolean;
}

// The query form decides how the results are fetched and compared. Prologue (BASE, PREFIX) and comments are skipped.
export const queryForm = (query: unknown): string | null => {
  // IRIs and strings first: both may hold a #, which would otherwise start a comment
  const text = String(query)
    .replace(/<[^>\s]*>/g, '<>')
    .replace(/"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/g, '""')
    .replace(/#[^\n]*$/gm, ' ');
  const m = /\b(SELECT|CONSTRUCT|ASK|DESCRIBE)\b/i.exec(text);
  return m ? (m[1] as string).toUpperCase() : null;
};

// ORDER BY makes the order part of the answer; LIMIT or OFFSET without it may pick different rows on each store,
// which is not a difference in the data
export const queryShape = (query: unknown): QueryShape => {
  const text = String(query)
    .replace(/"(?:[^"\\]|\\.)*"/g, '""')
    .replace(/<[^>]*>/g, '<>');
  return { ordered: /\bORDER\s+BY\b/i.test(text), sliced: /\b(LIMIT|OFFSET)\b/i.test(text) };
};

export const ACCEPT: Record<string, string> = {
  SELECT: 'application/sparql-results+json',
  ASK: 'application/sparql-results+json',
  CONSTRUCT: 'application/n-triples',
  DESCRIBE: 'application/n-triples'
};

interface SparqlTerm {
  type?: string;
  value?: unknown;
  'xml:lang'?: string;
  datatype?: string;
}

// Blank nodes in SELECT rows only say "a blank node": their labels mean nothing across stores
const normBinding = (value: SparqlTerm | null | undefined): string | null => {
  if (!value) return null;
  if (value.type === 'bnode') return '_:';
  if (value.type === 'uri') return `<${value.value}>`;
  let lexical = JSON.stringify(value.value);
  if (value['xml:lang']) lexical += `@${value['xml:lang'].toLowerCase()}`;
  else if (value.datatype && value.datatype !== 'http://www.w3.org/2001/XMLSchema#string')
    lexical += `^^<${value.datatype}>`;
  return lexical;
};

type NormalizedResults =
  | { kind: 'boolean'; value: boolean }
  | { kind: 'rows'; rows: string[] }
  | { kind: 'graph'; fingerprint: Fingerprint };

const normalizeResults = (form: string | null, text: string): NormalizedResults => {
  if (form === 'ASK') return { kind: 'boolean', value: (JSON.parse(text) as { boolean?: unknown }).boolean === true };
  if (form === 'SELECT') {
    const json = JSON.parse(text) as {
      head?: { vars?: string[] };
      results?: { bindings?: Record<string, SparqlTerm | undefined>[] };
    };
    const vars = [...(json.head?.vars || [])].sort();
    const rows = (json.results?.bindings || []).map(row => JSON.stringify(vars.map(v => normBinding(row[v]))));
    return { kind: 'rows', rows };
  }
  return { kind: 'graph', fingerprint: fingerprint(parseNQuads(text)) };
};

// The one kind of difference that only reflects how a store orders rows with equal sort keys, not different data. A
// sliced page with other rows ('page') counts as a difference, though ties can cause it too: it fails safe.
export const ORDER_ONLY = new Set(['order']);

// Returns null when both answers are the same, otherwise the kind of difference
export const compareResults = (
  form: string | null,
  shape: QueryShape,
  primaryText: string,
  mirrorText: string
): string | null => {
  const a = normalizeResults(form, primaryText);
  const b = normalizeResults(form, mirrorText);
  // Both answers come from the same form, so b is of a's kind
  if (a.kind === 'boolean') return a.value === (b as { value: boolean }).value ? null : 'ask';
  if (a.kind === 'graph')
    return sameFingerprint(a.fingerprint, (b as { fingerprint: Fingerprint }).fingerprint) ? null : 'graph';
  const bRows = (b as { rows: string[] }).rows;
  if (shape.sliced && !shape.ordered) return a.rows.length === bRows.length ? null : 'row-count';
  const sortedA = [...a.rows].sort();
  const sortedB = [...bRows].sort();
  const sameRows = sortedA.length === sortedB.length && sortedA.every((r, i) => r === sortedB[i]);
  if (!shape.ordered) return sameRows ? null : 'rows';
  if (a.rows.every((r, i) => r === bRows[i]) && a.rows.length === bRows.length) return null;
  // Rows with equal sort keys may come in any order: a sliced page may then also hold other rows
  return sameRows ? 'order' : shape.sliced ? 'page' : 'rows';
};
