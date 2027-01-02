'use strict';

// Data-equivalence check for the local fan-out profile.
//
// Every variant of the profile workflow starts from the same Fuseki/Redis snapshot and posts the same
// activities (same labels, same sender, same followers). A variant that only changes HOW the write
// happens (skipped no-op cleanup, reused account lookups, concurrency, combined writes) must leave
// exactly the same triples in every Pod. This script makes that checkable:
//
//   iris   <manifest> <k> <out.json>               before measuring: record every IRI in the sender's and
//                                                 the first k recipients' datasets.
//   digest <manifest> <k> <iris.json> <out.json>  after measuring: dump the same datasets, turn every IRI
//                                                 that was not in the snapshot (activities, objects,
//                                                 their ACL nodes) into a blank node, replace dateTime
//                                                 literals by a constant, canonicalize (RDFC-1.0 /
//                                                 URDNA2015) and hash each dataset.
//   compare <a.json> <b.json>                     print whether two digests match, and the first
//                                                 differing lines of the first dataset that differs.
//
// Run it inside the backend container, which has the Fuseki endpoint and credentials in its env.
const fs = require('fs');
const crypto = require('crypto');

const XSD_DATETIME = 'http://www.w3.org/2001/XMLSchema#dateTime';
// dc:created, dc:modified and dc:creator are the metadata the sender's Pod adds to its own new
// resources. Runs of the same setup have differed in whether one post (sender's resource and its
// copies) carries them at all, so they are compared separately from everything else.
const TIMESTAMP_PREDICATES = new Set([
  'http://purl.org/dc/terms/created',
  'http://purl.org/dc/terms/modified',
  'http://purl.org/dc/terms/creator'
]);
// IRIs minted during the run (activities, objects and their ACL nodes) end in a fresh UUID. Other IRIs
// that were not in the snapshot (for example followers added by the run's setup) are the same in every
// variant, so they stay named: turning them into blank nodes too would make canonicalization explode
// on hundreds of indistinguishable nodes.
const MINTED_IRI = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/iu;

/** A term of a SPARQL JSON result row. */
interface SparqlTerm {
  type: string;
  value: string;
  datatype?: string;
  'xml:lang'?: string;
}
/** One row of the quad dump; ?g is unbound for the default graph. */
interface QuadRow {
  s: SparqlTerm;
  p: SparqlTerm;
  o: SparqlTerm;
  g?: SparqlTerm;
}
interface FusekiConfig {
  url: string;
  auth: string;
}
/** The provisioned actors, as the measurement manifest lists them. */
interface Manifest {
  sender?: { username: string };
  recipients?: { username: string }[];
}
/** What the digest step records for one dataset. */
interface DatasetDigest {
  sha256: string;
  sha256WithoutTimestamps?: string;
  quadCount: number;
  freshIris: number;
  nquads: string;
  masked?: string[];
}
type Digest = Record<string, DatasetDigest>;

function fusekiConfig(): FusekiConfig {
  const { url, user, password } = require('../utils/triplestore-config.mts').resolveTriplestoreSettings();
  if (!url || !user || !password)
    throw new Error(
      'SEMAPPS_TRIPLESTORE_URL, SEMAPPS_TRIPLESTORE_USER and SEMAPPS_TRIPLESTORE_PASSWORD (or their older names) are required'
    );
  return {
    url: url.endsWith('/') ? url : `${url}/`,
    auth: `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`
  };
}

async function listDatasets(config: FusekiConfig) {
  const response = await fetch(`${config.url}$/datasets`, { headers: { Authorization: config.auth } });
  if (!response.ok) throw new Error(`Listing datasets failed: ${response.status}`);
  const body = (await response.json()) as { datasets: { 'ds.name': string }[] };
  return body.datasets.map(dataset => dataset['ds.name'].replace(/^\//u, ''));
}

// The datasets that belong to one Pod: its own and any suffixed companions (for example a mirror).
function podDatasets(all: string[], username: string) {
  return all
    .filter(name => name === username || name.startsWith(`${username}_`) || name.startsWith(`${username}-`))
    .sort();
}

async function dumpQuads(config: FusekiConfig, dataset: string) {
  const query = 'SELECT ?s ?p ?o ?g WHERE { { ?s ?p ?o } UNION { GRAPH ?g { ?s ?p ?o } } }';
  const response = await fetch(`${config.url}${dataset}/query`, {
    method: 'POST',
    body: query,
    headers: {
      'Content-Type': 'application/sparql-query',
      Accept: 'application/sparql-results+json',
      'X-SemappsUser': 'system',
      Authorization: config.auth
    }
  });
  if (!response.ok) throw new Error(`Dumping ${dataset} failed: ${response.status}`);
  const body = (await response.json()) as { results: { bindings: QuadRow[] } };
  return body.results.bindings;
}

function selectedPods(manifest: Manifest, k: number) {
  if (!manifest.sender || !Array.isArray(manifest.recipients)) throw new Error('Manifest needs sender and recipients');
  return [
    { role: 'sender', username: manifest.sender.username },
    ...manifest.recipients
      .slice(0, k)
      .map((recipient, index) => ({ role: `recipient-${index}`, username: recipient.username }))
  ];
}

async function collectIris(manifest: Manifest, k: number) {
  const config = fusekiConfig();
  const all = await listDatasets(config);
  const iris = new Set<string>();
  for (const pod of selectedPods(manifest, k)) {
    for (const dataset of podDatasets(all, pod.username)) {
      for (const row of await dumpQuads(config, dataset)) {
        for (const term of [row.s, row.p, row.o, row.g]) if (term && term.type === 'uri') iris.add(term.value);
      }
    }
  }
  return [...iris].sort();
}

function toTerm(term: SparqlTerm, known: Set<string>, fresh: Map<string, string>) {
  if (term.type === 'uri') {
    if (known.has(term.value) || !MINTED_IRI.test(term.value)) return { termType: 'NamedNode', value: term.value };
    if (!fresh.has(term.value)) fresh.set(term.value, `n${fresh.size}`);
    return { termType: 'BlankNode', value: fresh.get(term.value) };
  }
  if (term.type === 'bnode') return { termType: 'BlankNode', value: `b${term.value}` };
  const datatype =
    term.datatype ||
    (term['xml:lang']
      ? 'http://www.w3.org/1999/02/22-rdf-syntax-ns#langString'
      : 'http://www.w3.org/2001/XMLSchema#string');
  return {
    termType: 'Literal',
    value: datatype === XSD_DATETIME ? 'normalized-datetime' : term.value,
    datatype: { termType: 'NamedNode', value: datatype },
    language: term['xml:lang'] || ''
  };
}

// A readable, label-free view of each quad: minted UUIDs become {id} and timestamps are normalized, so a
// difference can be traced to a path (which collection, which kind of resource) without canonical labels.
const MINTED_IRI_GLOBAL = new RegExp(MINTED_IRI.source, 'giu');
function maskedQuadLines(rows: QuadRow[]) {
  const term = (value: SparqlTerm | undefined) =>
    !value
      ? ''
      : value.type === 'uri'
        ? `<${value.value.replace(MINTED_IRI_GLOBAL, '{id}')}>`
        : value.type === 'bnode'
          ? '_:b'
          : value.datatype === XSD_DATETIME
            ? '"normalized-datetime"'
            : JSON.stringify(String(value.value).replace(MINTED_IRI_GLOBAL, '{id}').slice(0, 80));
  return rows.map(row => [term(row.s), term(row.p), term(row.o), row.g ? term(row.g) : ''].join(' ').trim()).sort();
}

async function canonicalDataset(rows: QuadRow[], known: Set<string>) {
  const fresh = new Map<string, string>();
  const quads = rows.map(row => ({
    subject: toTerm(row.s, known, fresh),
    predicate: toTerm(row.p, known, fresh),
    object: toTerm(row.o, known, fresh),
    graph: row.g ? toTerm(row.g, known, fresh) : { termType: 'DefaultGraph', value: '' }
  }));
  // Loaded here so `compare` also runs on a host without the backend's node_modules.
  // eslint-disable-next-line global-require
  const canonize = require('rdf-canonize');
  const nquads = await canonize.canonize(quads, { algorithm: 'RDFC-1.0', maxWorkFactor: 3 });
  return { nquads, quadCount: quads.length, freshIris: fresh.size };
}

async function countQuads(config: FusekiConfig, dataset: string) {
  const response = await fetch(`${config.url}${dataset}/query`, {
    method: 'POST',
    body: 'SELECT (COUNT(*) AS ?n) WHERE { { ?s ?p ?o } UNION { GRAPH ?g { ?s ?p ?o } } }',
    headers: {
      'Content-Type': 'application/sparql-query',
      Accept: 'application/sparql-results+json',
      'X-SemappsUser': 'system',
      Authorization: config.auth
    }
  });
  if (!response.ok) throw new Error(`Counting ${dataset} failed: ${response.status}`);
  const body = (await response.json()) as { results: { bindings: { n: { value: string } }[] } };
  return Number(body.results.bindings[0]!.n.value);
}

// Work the app finishes after local delivery (later Update activities, notifications) can still be
// writing. Wait until the selected Pods' quad counts stay the same over two checks, so a digest does
// not depend on how far that work got.
async function waitUntilQuiet(
  manifest: Manifest,
  k: number,
  { intervalMs = 10_000, maxWaitMs = 180_000 }: { intervalMs?: number; maxWaitMs?: number } = {}
) {
  const config = fusekiConfig();
  const all = await listDatasets(config);
  const datasets = selectedPods(manifest, k).flatMap(pod => podDatasets(all, pod.username));
  const snapshot = async () => (await Promise.all(datasets.map(dataset => countQuads(config, dataset)))).join(',');
  const started = Date.now();
  let previous = await snapshot();
  while (Date.now() - started < maxWaitMs) {
    await new Promise(resolve => setTimeout(resolve, intervalMs));
    const current = await snapshot();
    if (current === previous) return { quiet: true, waitedMs: Date.now() - started };
    previous = current;
  }
  return { quiet: false, waitedMs: Date.now() - started };
}

async function digest(manifest: Manifest, k: number, knownIris: string[]) {
  const config = fusekiConfig();
  const all = await listDatasets(config);
  const known = new Set(knownIris);
  const result: Digest = {};
  for (const pod of selectedPods(manifest, k)) {
    for (const dataset of podDatasets(all, pod.username)) {
      const key = `${pod.role}${dataset.slice(pod.username.length)}`;
      const rows = await dumpQuads(config, dataset);
      const { nquads, quadCount, freshIris } = await canonicalDataset(rows, known);
      // The same dataset without dc:created / dc:modified, whose values on stored copies vary with timing.
      const withoutTimestamps = await canonicalDataset(
        rows.filter(row => !TIMESTAMP_PREDICATES.has(row.p.value)),
        known
      );
      result[key] = {
        sha256: crypto.createHash('sha256').update(nquads).digest('hex'),
        sha256WithoutTimestamps: crypto.createHash('sha256').update(withoutTimestamps.nquads).digest('hex'),
        quadCount,
        freshIris,
        nquads,
        masked: maskedQuadLines(rows)
      };
    }
  }
  return result;
}

// A label-free view of a quad: blank nodes (minted IRIs) become "_", so the shape counts of two
// datasets can be compared even when one difference shifts every canonical label.
function quadShape(line: string) {
  return line.replace(/_:c14n\d+/gu, '_');
}

function shapeDiff(leftText: string | undefined, rightText: string | undefined) {
  const count = (text: string | undefined) => {
    const counts = new Map<string, number>();
    for (const line of (text || '').split('\n')) {
      if (line) counts.set(quadShape(line), (counts.get(quadShape(line)) || 0) + 1);
    }
    return counts;
  };
  const left = count(leftText);
  const right = count(rightText);
  const shapes = [...new Set([...left.keys(), ...right.keys()])].sort();
  return shapes
    .map(shape => ({ shape, left: left.get(shape) || 0, right: right.get(shape) || 0 }))
    .filter(entry => entry.left !== entry.right);
}

// A difference made only of dc:created / dc:modified / dc:creator quads (see TIMESTAMP_PREDICATES)
// is reported as post metadata but does not count as a data difference.
const TIMESTAMP_SHAPE = /^_ <http:\/\/purl\.org\/dc\/terms\/(created|modified|creator)> /u;

function compare(a: Digest, b: Digest, maxLines = 40) {
  const keys = [...new Set([...Object.keys(a), ...Object.keys(b)])].sort();
  const differing: string[] = [];
  const timestampOnly: string[] = [];
  const lines = [];
  for (const key of keys) {
    if (a[key] && b[key] && a[key].sha256 === b[key].sha256) continue;
    const shapes = a[key] && b[key] ? shapeDiff(a[key].nquads, b[key].nquads) : null;
    const onlyTimestamps =
      a[key] && b[key] && a[key].sha256WithoutTimestamps && b[key].sha256WithoutTimestamps
        ? a[key].sha256WithoutTimestamps === b[key].sha256WithoutTimestamps
        : shapes !== null && shapes.length > 0 && shapes.every(entry => TIMESTAMP_SHAPE.test(entry.shape));
    (onlyTimestamps ? timestampOnly : differing).push(key);
    lines.push(
      `${onlyTimestamps ? 'post metadata only' : 'differing dataset'}: ${key} (quads ${a[key]?.quadCount ?? 'missing'} vs ${b[key]?.quadCount ?? 'missing'})`
    );
    if (shapes && shapes.length === 0) lines.push('  same quad shapes; only how minted resources link up differs');
    for (const entry of (shapes || []).slice(0, maxLines))
      lines.push(`  ${entry.left} vs ${entry.right}: ${entry.shape}`);
    if (!onlyTimestamps && a[key] && b[key] && a[key].masked && b[key].masked) {
      // Which paths differ: multiset difference of the masked quads, both directions.
      const counts = (list: string[]) =>
        list.reduce((map, line) => map.set(line, (map.get(line) || 0) + 1), new Map<string, number>());

      const left = counts(a[key].masked);
      const right = counts(b[key].masked);
      const masked = [...new Set([...left.keys(), ...right.keys()])]
        .filter(line => (left.get(line) || 0) !== (right.get(line) || 0))
        .slice(0, maxLines);
      for (const line of masked) lines.push(`  paths ${left.get(line) || 0} vs ${right.get(line) || 0}: ${line}`);
    }
  }
  lines.unshift(
    `datasets compared: ${keys.length}, differing: ${differing.length}, post metadata only (dc:created/modified/creator): ${timestampOnly.length}`
  );
  return { equal: differing.length === 0, differing, timestampOnly, lines };
}

async function main(argv = process.argv.slice(2)) {
  const [command, ...args] = argv;
  if (command === 'iris') {
    const [manifestPath, k, outPath] = args;
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    const iris = await collectIris(manifest, Number(k));
    fs.writeFileSync(outPath, JSON.stringify(iris));
    process.stdout.write(`[APDM-DATA] recorded ${iris.length} snapshot IRIs\n`);
  } else if (command === 'digest') {
    const [manifestPath, k, irisPath, outPath] = args;
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    const quiet = await waitUntilQuiet(manifest, Number(k));
    process.stdout.write(
      `[APDM-DATA] ${quiet.quiet ? 'quiet' : 'STILL WRITING'} after ${Math.round(quiet.waitedMs / 1000)} s\n`
    );
    const result = await digest(manifest, Number(k), JSON.parse(fs.readFileSync(irisPath, 'utf8')));
    fs.writeFileSync(outPath, JSON.stringify(result));
    for (const [key, value] of Object.entries(result)) {
      process.stdout.write(
        `[APDM-DATA] ${key} quads=${value.quadCount} new=${value.freshIris} sha256=${value.sha256.slice(0, 16)}\n`
      );
    }
  } else if (command === 'compare') {
    const [aPath, bPath] = args;
    const outcome = compare(JSON.parse(fs.readFileSync(aPath, 'utf8')), JSON.parse(fs.readFileSync(bPath, 'utf8')));
    for (const line of outcome.lines) process.stdout.write(`${line}\n`);
    process.exitCode = outcome.equal ? 0 : 3;
  } else {
    throw new Error('Usage: apdm-fanout-dataset-digest.ts iris|digest|compare ...');
  }
}

if (require.main === module) {
  main().catch(error => {
    process.stderr.write(`${error.stack || error.message}\n`);
    process.exitCode = 1;
  });
}

module.exports = { toTerm, canonicalDataset, compare, shapeDiff, podDatasets, selectedPods };
