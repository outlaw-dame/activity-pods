'use strict';

// Building blocks of the triplestore mirror (mixins/triplestore-mirror.js), used while Pods move from Jena Fuseki to
// Oxigraph: a client for the second store, a per-Pod lock, and the comparisons that decide whether both stores hold
// the same data and answer the same. Nothing here knows about Moleculer, so it is tested on its own.

const { createHash } = require('node:crypto');
const fetch = require('node-fetch');
const urlJoin = require('url-join');

// ---------------------------------------------------------------------------------------------------------------
// Client for the mirror store (the subset of the Fuseki HTTP API both stores implement)

const DEFAULT_TIMEOUT_MS = 30000;

class MirrorStoreError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'MirrorStoreError';
    this.status = status;
  }
}

// Dataset names go into URL paths: the Pod name rule (utils/pod-dataset-name.js) already keeps them to letters,
// digits, _, - and ., but this client also refuses anything that would turn into another path.
const assertDatasetName = dataset => {
  if (typeof dataset !== 'string' || !dataset || dataset === '.' || dataset === '..' || /[/\\?#%\s]/.test(dataset)) {
    throw new MirrorStoreError(`Invalid dataset name ${JSON.stringify(dataset)}`, 400);
  }
};

const createStoreClient = ({ url, user = 'admin', password, timeoutMs = DEFAULT_TIMEOUT_MS, fetchImpl = fetch }) => {
  if (!url) throw new Error('The mirror store needs a URL');
  const authorization = `Basic ${Buffer.from(`${user}:${password ?? ''}`).toString('base64')}`;

  const request = async (path, { method = 'POST', body, contentType, accept, ok = [] } = {}) => {
    const headers = { Authorization: authorization };
    if (contentType) headers['Content-Type'] = contentType;
    if (accept) headers.Accept = accept;
    let response;
    try {
      response = await fetchImpl(urlJoin(url, path), { method, body, headers, timeout: timeoutMs });
    } catch (error) {
      throw new MirrorStoreError(
        `${method} ${path}: ${error.type === 'request-timeout' ? 'timed out' : error.message}`
      );
    }
    const text = await response.text();
    if (!response.ok && !ok.includes(response.status)) {
      throw new MirrorStoreError(`${method} ${path}: ${response.status} ${text.slice(0, 200)}`, response.status);
    }
    return { status: response.status, text };
  };

  const client = {
    request,
    // The same admin form our Pod provider uses (services/core/dataset-provisioning.js): a plain dataset per Pod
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
      return JSON.parse(text).datasets.map(d => d['ds.name'].replace(/^\//, ''));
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

const createKeyedLock = () => {
  const tails = new Map();
  const run = async (key, fn) => {
    const previous = tails.get(key) || Promise.resolve();
    let release;
    const current = new Promise(resolve => {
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

// A line parser good enough for what the stores dump: IRIs, blank nodes, literals with escapes, language tags and
// datatypes. Returns { s, p, o, g } as N-Quads term strings.
const TERM = /^(<[^>]*>|_:[^\s]+|"(?:[^"\\]|\\.)*"(?:@[A-Za-z0-9-]+|\^\^<[^>]*>)?)\s*/;
const parseNQuads = text => {
  const quads = [];
  for (const raw of text.split('\n')) {
    let line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const terms = [];
    while (line && line !== '.') {
      const m = TERM.exec(line);
      if (!m) throw new Error(`Cannot parse N-Quads line: ${raw.slice(0, 200)}`);
      terms.push(m[1]);
      line = line.slice(m[0].length);
    }
    if (terms.length < 3 || terms.length > 4) throw new Error(`Unexpected N-Quads line: ${raw.slice(0, 200)}`);
    quads.push({ s: terms[0], p: terms[1], o: terms[2], g: terms[3] || '' });
  }
  return quads;
};

// Serialisation differences that carry no meaning: xsd:string is implicit in RDF 1.1, and language tags are
// case-insensitive (Oxigraph writes them in lower case)
const normLiteral = t =>
  t
    .replace(/\^\^<http:\/\/www\.w3\.org\/2001\/XMLSchema#string>$/, '')
    .replace(/^("(?:[^"\\]|\\.)*")@([A-Za-z0-9-]+)$/, (_, v, lang) => `${v}@${lang.toLowerCase()}`);

const hashOf = text => createHash('sha256').update(text).digest('base64url').slice(0, 22);
const isBlank = t => t.startsWith('_:');

// A fingerprint independent of blank node labels that keeps how blank nodes connect: each blank node gets a label
// derived from everything around it (colour refinement, repeated until the labels stop splitting). For blank nodes
// that form trees, which is how SemApps uses them (nested under one resource, never shared), equal fingerprints mean
// isomorphic data. Refinement can't prove that for cycles of blank nodes, so data with such a cycle never compares
// equal (fails closed).
const fingerprint = quads => {
  // A graph is a set: the same quad written twice (as a CONSTRUCT answer may be) counts once. Blank nodes keep their
  // own labels here, so two distinct blank nodes are never merged.
  const norm = [
    ...new Map(
      quads.map(q => {
        const n = { s: q.s, p: q.p, o: normLiteral(q.o), g: q.g || '' };
        return [`${n.s} ${n.p} ${n.o} ${n.g}`, n];
      })
    ).values()
  ];
  const incident = new Map();
  const parent = new Map();
  const root = b => {
    while (parent.get(b) !== b) {
      parent.set(b, parent.get(parent.get(b)));
      b = parent.get(b);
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
      incident.get(b).push(q);
    }
    for (let i = 1; i < blanks.length; i++) {
      const [x, y] = [root(blanks[0]), root(blanks[i])];
      if (x === y) cyclic = true;
      else parent.set(x, y);
    }
  }
  let label = new Map([...incident.keys()].map(b => [b, '']));
  const classes = m => new Set(m.values()).size;
  for (let round = 0; round <= incident.size; round++) {
    const next = new Map();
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

const sameFingerprint = (a, b) => !a.cyclic && !b.cyclic && a.total === b.total && a.digest === b.digest;

// ---------------------------------------------------------------------------------------------------------------
// Query results

// The query form decides how the results are fetched and compared. Prologue (BASE, PREFIX) and comments are skipped.
const queryForm = query => {
  // IRIs and strings first: both may hold a #, which would otherwise start a comment
  const text = String(query)
    .replace(/<[^>\s]*>/g, '<>')
    .replace(/"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/g, '""')
    .replace(/#[^\n]*$/gm, ' ');
  const m = /\b(SELECT|CONSTRUCT|ASK|DESCRIBE)\b/i.exec(text);
  return m ? m[1].toUpperCase() : null;
};

// ORDER BY makes the order part of the answer; LIMIT or OFFSET without it may pick different rows on each store,
// which is not a difference in the data
const queryShape = query => {
  const text = String(query)
    .replace(/"(?:[^"\\]|\\.)*"/g, '""')
    .replace(/<[^>]*>/g, '<>');
  return { ordered: /\bORDER\s+BY\b/i.test(text), sliced: /\b(LIMIT|OFFSET)\b/i.test(text) };
};

const ACCEPT = {
  SELECT: 'application/sparql-results+json',
  ASK: 'application/sparql-results+json',
  CONSTRUCT: 'application/n-triples',
  DESCRIBE: 'application/n-triples'
};

// Blank nodes in SELECT rows only say "a blank node": their labels mean nothing across stores
const normBinding = value => {
  if (!value) return null;
  if (value.type === 'bnode') return '_:';
  if (value.type === 'uri') return `<${value.value}>`;
  let lexical = JSON.stringify(value.value);
  if (value['xml:lang']) lexical += `@${value['xml:lang'].toLowerCase()}`;
  else if (value.datatype && value.datatype !== 'http://www.w3.org/2001/XMLSchema#string')
    lexical += `^^<${value.datatype}>`;
  return lexical;
};

const normalizeResults = (form, text) => {
  if (form === 'ASK') return { kind: 'boolean', value: JSON.parse(text).boolean === true };
  if (form === 'SELECT') {
    const json = JSON.parse(text);
    const vars = [...(json.head?.vars || [])].sort();
    const rows = (json.results?.bindings || []).map(row => JSON.stringify(vars.map(v => normBinding(row[v]))));
    return { kind: 'rows', rows };
  }
  return { kind: 'graph', fingerprint: fingerprint(parseNQuads(text)) };
};

// The one kind of difference that only reflects how a store orders rows with equal sort keys, not different data. A
// sliced page with other rows ('page') counts as a difference, though ties can cause it too: it fails safe.
const ORDER_ONLY = new Set(['order']);

// Returns null when both answers are the same, otherwise the kind of difference
const compareResults = (form, shape, primaryText, mirrorText) => {
  const a = normalizeResults(form, primaryText);
  const b = normalizeResults(form, mirrorText);
  if (a.kind === 'boolean') return a.value === b.value ? null : 'ask';
  if (a.kind === 'graph') return sameFingerprint(a.fingerprint, b.fingerprint) ? null : 'graph';
  if (shape.sliced && !shape.ordered) return a.rows.length === b.rows.length ? null : 'row-count';
  const sortedA = [...a.rows].sort();
  const sortedB = [...b.rows].sort();
  const sameRows = sortedA.length === sortedB.length && sortedA.every((r, i) => r === sortedB[i]);
  if (!shape.ordered) return sameRows ? null : 'rows';
  if (a.rows.every((r, i) => r === b.rows[i]) && a.rows.length === b.rows.length) return null;
  // Rows with equal sort keys may come in any order: a sliced page may then also hold other rows
  return sameRows ? 'order' : shape.sliced ? 'page' : 'rows';
};

module.exports = {
  createStoreClient,
  createKeyedLock,
  parseNQuads,
  fingerprint,
  sameFingerprint,
  queryForm,
  queryShape,
  compareResults,
  ORDER_ONLY,
  hashOf,
  ACCEPT,
  MirrorStoreError,
  assertDatasetName,
  DEFAULT_TIMEOUT_MS
};
