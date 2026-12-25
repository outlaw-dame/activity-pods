// Fuseki -> Oxigraph migration rehearsal and compatibility check.
//
// 1. Creates Pod datasets in Fuseki exactly as our Pod provider does today (plain TDB2 dataset per Pod, WebACL and
//    mirror data as named graphs inside it) and fills them with fixtures.mjs.
// 2. Migrates each one to Oxigraph through the Graph Store Protocol (dump N-Quads as "system", load), and checks that
//    the copy holds the same quads in the same graphs (blank-node-insensitive fingerprint).
// 3. Runs the SPARQL query shapes SemApps 1.3.6 and our fork send (resource get with 4 levels of blank nodes, container
//    listing, keyword and distance filters, collections, WebACL graph lookups, counts...) on both stores and compares.
// 4. Applies the same updates on both stores (patch, resource delete with blank nodes, WebACL graph edits, CLEAR of the
//    mirror graph...) and compares the resulting datasets again.
//
// Usage: node compat-migrate.mjs --fuseki http://localhost:3030 --oxigraph http://localhost:3031 [--pods 20] [--out file]
import { writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { createClient, parseNQuads, fingerprint, sameFingerprint } from './store.mjs';
import { PREFIXES, WEBACL_GRAPH, MIRROR_GRAPH, podBase, podData } from './fixtures.mjs';

const { values: args } = parseArgs({
  options: {
    fuseki: { type: 'string', default: 'http://localhost:3030' },
    oxigraph: { type: 'string', default: 'http://localhost:3031' },
    'fuseki-password': { type: 'string', default: 'admin' },
    'oxigraph-password': { type: 'string', default: 'admin' },
    pods: { type: 'string', default: '20' },
    out: { type: 'string' }
  }
});

const fuseki = createClient({ url: args.fuseki, password: args['fuseki-password'], kind: 'fuseki' });
const oxigraph = createClient({ url: args.oxigraph, password: args['oxigraph-password'], kind: 'oxigraph' });
const names = Array.from({ length: parseInt(args.pods) }, (_, i) => `compat${i}`);

// --- Query shapes, copied from @semapps 1.3.6 (ldp/utils.ts, ldp container/resource actions, activitypub collection) ---
const buildBlankNodesQuery = depth => {
  const BASE = '?s1 ?p1 ?o1 .';
  let construct = BASE;
  const whereQueries = [[BASE]];
  for (let i = 1; i <= depth; i++) {
    construct += `\n?o${i} ?p${i + 1} ?o${i + 1} .`;
    whereQueries.push([
      ...whereQueries[whereQueries.length - 1],
      `FILTER((isBLANK(?o${i}))) .`,
      `?o${i} ?p${i + 1} ?o${i + 1} .`
    ]);
  }
  return { construct, where: `{\n${whereQueries.map(q => q.join('\n')).join('\n} UNION {\n')}\n}` };
};
const ACCENTS = { a: '[aàáâäã]', c: '[cç]', e: '[eéèêë]', i: '[iìíîï]', o: '[oòóôöõ]', u: '[uùúûü]' };
const searchPattern = keywords =>
  keywords
    .normalize('NFD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .replace(/[a-z]/g, l => ACCENTS[l] || l);
const math = fn => `<http://www.w3.org/2005/xpath-functions/math#${fn}>`;
const nearFilter = (latitude, longitude, radius) => {
  const geo = `?s1 vcard:hasGeo ?g . ?g vcard:latitude ?nearLatitude ; vcard:longitude ?nearLongitude .`;
  const rad = `${math('pi')}() / 180`;
  const lat = 'xsd:double(?nearLatitude)';
  const lon = 'xsd:double(?nearLongitude)';
  return `FILTER(EXISTS { ${geo}
    BIND(${math('sin')}((${lat} - (${latitude})) * ${rad} / 2) AS ?sLat)
    BIND(${math('sin')}((${lon} - (${longitude})) * ${rad} / 2) AS ?sLon)
    FILTER(12742 * ${math('asin')}(${math('sqrt')}(?sLat * ?sLat + ${math('cos')}((${latitude}) * ${rad}) * ${math('cos')}(${lat} * ${rad}) * ?sLon * ?sLon)) <= (${radius})) })`;
};

// ordered: the result order is meaningful (ORDER BY on a unique key) and is compared as is
const queries = name => {
  const b = podBase(name);
  const container = `${b}/data/as/note`;
  const bn = buildBlankNodesQuery(4);
  return [
    {
      id: 'resource-get-4-blank-levels',
      type: 'construct',
      q: `${PREFIXES} CONSTRUCT { ${bn.construct} } WHERE { BIND(<${container}/3> AS ?s1) . ${bn.where} }`
    },
    {
      id: 'resource-get-missing',
      type: 'construct',
      q: `${PREFIXES} CONSTRUCT { ${bn.construct} } WHERE { BIND(<${container}/nope> AS ?s1) . ${bn.where} }`
    },
    {
      id: 'container-metadata-minus',
      type: 'construct',
      q: `${PREFIXES} CONSTRUCT { ?s1 ?p ?o } WHERE { BIND(<${container}> AS ?s1) . ?s1 ?p ?o . MINUS { <${container}> ldp:contains ?o } }`
    },
    {
      id: 'container-page-sorted',
      type: 'select',
      ordered: true,
      q: `${PREFIXES} SELECT DISTINCT ?s1 WHERE { <${container}> ldp:contains ?s1 . ?s1 as:published ?d } ORDER BY DESC(?d) LIMIT 20 OFFSET 5`
    },
    {
      id: 'container-keyword-search',
      type: 'select',
      q: `${PREFIXES} SELECT ?s1 WHERE { <${container}> ldp:contains ?s1 . FILTER EXISTS { VALUES ?searchPredicate { as:content as:name } ?s1 ?searchPredicate ?v . FILTER(isLiteral(?v) && REGEX(STR(?v), "${searchPattern('Café')}", "i")) } }`
    },
    {
      id: 'container-search-nested-place',
      type: 'select',
      q: `${PREFIXES} SELECT ?s1 WHERE { <${container}> ldp:contains ?s1 . ?s1 as:location ?l . ?l as:name ?n . FILTER(REGEX(STR(?n), "${searchPattern('creme brulee')}", "i")) }`
    },
    {
      id: 'near-distance-math-functions',
      type: 'select',
      q: `${PREFIXES} SELECT ?n WHERE { ?n a as:Note ; as:location ?s1 . ${nearFilter(48.8566, 2.3522, 3)} }`
    },
    {
      id: 'filters-exists-not-exists',
      type: 'select',
      q: `${PREFIXES} SELECT ?s1 WHERE { <${container}> ldp:contains ?s1 . FILTER EXISTS { ?s1 as:tag <${b}/data/tags/2> } . FILTER NOT EXISTS { ?s1 semapps:draft ?u } }`
    },
    {
      id: 'collection-metadata',
      type: 'select',
      q: `${PREFIXES} SELECT ?ordered ?summary ?dereferenceItems ?itemsPerPage ?sortPredicate ?sortOrder WHERE { <${b}/outbox> a as:Collection . BIND (EXISTS{<${b}/outbox> a as:OrderedCollection} AS ?ordered) OPTIONAL { <${b}/outbox> as:summary ?summary . } OPTIONAL { <${b}/outbox> semapps:dereferenceItems ?dereferenceItems . } OPTIONAL { <${b}/outbox> semapps:itemsPerPage ?itemsPerPage . } OPTIONAL { <${b}/outbox> semapps:sortPredicate ?sortPredicate . } OPTIONAL { <${b}/outbox> semapps:sortOrder ?sortOrder . } }`
    },
    {
      id: 'collection-items-ordered',
      type: 'select',
      ordered: true,
      q: `${PREFIXES} SELECT DISTINCT ?itemUri WHERE { <${b}/outbox> as:items ?itemUri . OPTIONAL { ?itemUri as:published ?order . } } ORDER BY DESC( ?order )`
    },
    {
      id: 'collection-items-unordered-stable',
      type: 'select',
      ordered: true,
      q: `${PREFIXES} SELECT DISTINCT ?itemUri WHERE { <${b}/outbox> as:items ?itemUri . } ORDER BY ?itemUri`
    },
    {
      id: 'webacl-authorizations-for-resource',
      type: 'select',
      q: `${PREFIXES} SELECT ?auth ?mode ?agent ?agentClass WHERE { GRAPH <${WEBACL_GRAPH}> { ?auth a acl:Authorization ; acl:accessTo <${container}/3> ; acl:mode ?mode . OPTIONAL { ?auth acl:agent ?agent } OPTIONAL { ?auth acl:agentClass ?agentClass } } }`
    },
    {
      id: 'webacl-default-rights',
      type: 'select',
      q: `${PREFIXES} SELECT ?auth ?mode WHERE { GRAPH <${WEBACL_GRAPH}> { ?auth acl:default <${container}> ; acl:mode ?mode } }`
    },
    {
      id: 'webacl-public-readable',
      type: 'select',
      q: `${PREFIXES} SELECT ?r WHERE { GRAPH <${WEBACL_GRAPH}> { ?a acl:accessTo ?r ; acl:mode acl:Read ; acl:agentClass foaf:Agent } }`
    },
    {
      id: 'count-distinct',
      type: 'select',
      q: `${PREFIXES} SELECT (COUNT(DISTINCT ?s) AS ?c) WHERE { <${container}> ldp:contains ?s }`
    },
    {
      id: 'group-by-tag',
      type: 'select',
      q: `${PREFIXES} SELECT ?tag (COUNT(?s) AS ?n) WHERE { ?s as:tag ?tag } GROUP BY ?tag`
    },
    { id: 'ask-exists', type: 'select', q: `${PREFIXES} ASK WHERE { <${container}/5> a as:Note }` },
    { id: 'ask-missing', type: 'select', q: `${PREFIXES} ASK WHERE { <${container}/nope> ?p ?o }` },
    {
      id: 'datetime-filter',
      type: 'select',
      q: `${PREFIXES} SELECT ?s WHERE { ?s a as:Note ; as:published ?d . FILTER(?d > "2026-01-01T00:00:40Z"^^xsd:dateTime) }`
    },
    {
      id: 'lang-tags',
      type: 'select',
      q: `${PREFIXES} SELECT ?name (LANG(?name) AS ?l) WHERE { <${b}> as:name ?name . FILTER(LANGMATCHES(LANG(?name), "fr")) }`
    },
    {
      id: 'numeric-compare-blank',
      type: 'select',
      q: `${PREFIXES} SELECT ?n ?w WHERE { ?n as:attachment ?a . ?a as:icon ?i . ?i as:size ?sz . ?sz as:width ?w . FILTER(?w >= 100) }`
    },
    { id: 'default-graph-is-not-union', type: 'select', q: `SELECT (COUNT(*) AS ?c) WHERE { ?s ?p ?o }` },
    { id: 'named-graphs', type: 'select', q: `SELECT ?g (COUNT(*) AS ?c) WHERE { GRAPH ?g { ?s ?p ?o } } GROUP BY ?g` },
    {
      id: 'mirror-graph-notes',
      type: 'select',
      q: `${PREFIXES} SELECT ?s WHERE { GRAPH <${MIRROR_GRAPH}> { ?s a as:Note } }`
    },
    { id: 'types-of-resource', type: 'select', q: `${PREFIXES} SELECT ?type WHERE { <${b}> a ?type }` }
  ];
};

const updates = name => {
  const b = podBase(name);
  const container = `${b}/data/as/note`;
  const bn = buildBlankNodesQuery(4);
  return [
    {
      id: 'patch-modified',
      q: `${PREFIXES} DELETE { <${container}/1> dc:modified ?m } INSERT { <${container}/1> dc:modified "2026-12-04T00:00:00Z"^^xsd:dateTime } WHERE { <${container}/1> dc:modified ?m }`
    },
    {
      id: 'delete-resource-with-blank-nodes',
      q: `${PREFIXES} DELETE { ${bn.construct} } WHERE { BIND(<${container}/2> AS ?s1) . ${bn.where} }`
    },
    {
      id: 'detach-from-container',
      q: `${PREFIXES} DELETE DATA { <${container}> ldp:contains <${container}/2> . <${b}/outbox> as:items <${container}/2> . }`
    },
    {
      id: 'webacl-add-rights',
      q: `${PREFIXES} INSERT DATA { GRAPH <${WEBACL_GRAPH}> { <${b}/_acl/data/as/note/4#Append> a acl:Authorization ; acl:accessTo <${container}/4> ; acl:mode acl:Append ; acl:agent <http://remote.example/users/x> . } }`
    },
    {
      id: 'webacl-remove-rights-where',
      q: `${PREFIXES} DELETE { GRAPH <${WEBACL_GRAPH}> { ?a ?p ?o } } WHERE { GRAPH <${WEBACL_GRAPH}> { ?a acl:accessTo <${container}/6> ; ?p ?o } }`
    },
    {
      id: 'insert-where-optional-counter',
      q: `${PREFIXES} INSERT { <${b}> semapps:counter ?next } WHERE { OPTIONAL { <${b}> semapps:counter ?c } BIND(COALESCE(?c, 0) + 1 AS ?next) }`
    },
    { id: 'clear-mirror-graph', q: `CLEAR GRAPH <${MIRROR_GRAPH}>` }
  ];
};

// --- Result normalisation ---
const term = t => {
  if (!t) return '';
  if (t.type === 'bnode') return '_:b';
  if (t.type === 'uri') return `<${t.value}>`;
  const dt = t.datatype && t.datatype !== 'http://www.w3.org/2001/XMLSchema#string' ? `^^<${t.datatype}>` : '';
  const lang = t['xml:lang'] ? `@${t['xml:lang'].toLowerCase()}` : '';
  // Numbers: compare the value, not the lexical form (e.g. "3"^^xsd:integer vs "3"^^xsd:integer is equal anyway, but
  // decimals/doubles may be written differently by each store)
  if (/#(double|float|decimal)$/.test(t.datatype || '')) return `${Number(t.value)}${dt}`;
  return `"${t.value}"${lang}${dt}`;
};
const normaliseSelect = (json, ordered) => {
  if (typeof json.boolean === 'boolean') return [`ASK ${json.boolean}`];
  const vars = json.head.vars;
  const rows = json.results.bindings.map(row => vars.map(v => `${v}=${term(row[v])}`).join(' | '));
  return ordered ? rows : rows.sort();
};
const normaliseGraph = text => {
  const f = fingerprint(parseNQuads(text));
  return [...f.ground, ...f.withBlank];
};

const report = { pods: names.length, load: {}, migration: {}, queries: {}, updates: {}, mismatches: [] };
const time = async fn => {
  const start = performance.now();
  const result = await fn();
  return [result, performance.now() - start];
};

// 1. Fuseki, production layout (plain TDB2 dataset per Pod)
let loadMs = 0;
for (const name of names) {
  const [, ms] = await time(async () => {
    await fuseki.createDataset(name);
    await fuseki.update(name, podData(name));
  });
  loadMs += ms;
}
report.load.fusekiMsPerPod = +(loadMs / names.length).toFixed(1);

// 2. Migration through the Graph Store Protocol
let exportMs = 0;
let importMs = 0;
let bytes = 0;
let migrated = 0;
for (const name of names) {
  const [dump, eMs] = await time(() => fuseki.dump(name));
  const [, iMs] = await time(async () => {
    await oxigraph.createDataset(name);
    await oxigraph.load(name, dump);
  });
  exportMs += eMs;
  importMs += iMs;
  bytes += Buffer.byteLength(dump);
  const before = fingerprint(parseNQuads(dump));
  const after = fingerprint(parseNQuads(await oxigraph.dump(name)));
  if (sameFingerprint(before, after)) migrated++;
  else report.mismatches.push({ stage: 'migration', pod: name, before: before.graphs, after: after.graphs });
  if (name === names[0]) report.migration.graphsOfFirstPod = before.graphs;
}
Object.assign(report.migration, {
  podsIdentical: `${migrated}/${names.length}`,
  exportMsPerPod: +(exportMs / names.length).toFixed(1),
  importMsPerPod: +(importMs / names.length).toFixed(1),
  nquadsBytesPerPod: Math.round(bytes / names.length)
});

// 3. Read queries
const compareQueries = async stage => {
  for (const name of names) {
    for (const { id, type, q, ordered } of queries(name)) {
      const run = async store => {
        const start = performance.now();
        try {
          const out =
            type === 'construct'
              ? normaliseGraph(await store.construct(name, q))
              : normaliseSelect(await store.select(name, q), ordered);
          return { out, ms: performance.now() - start };
        } catch (e) {
          return { error: e.message.slice(0, 300), ms: performance.now() - start };
        }
      };
      const [f, o] = [await run(fuseki), await run(oxigraph)];
      const key = `${stage}:${id}`;
      const entry = (report.queries[key] ||= {
        same: 0,
        different: 0,
        fusekiMs: 0,
        oxigraphMs: 0,
        rows: f.out?.length ?? null
      });
      entry.fusekiMs += f.ms / names.length;
      entry.oxigraphMs += o.ms / names.length;
      const same = !f.error && !o.error && JSON.stringify(f.out) === JSON.stringify(o.out);
      if (same) entry.same++;
      else {
        entry.different++;
        if (entry.different <= 2) {
          report.mismatches.push({
            stage: key,
            pod: name,
            fuseki: f.error || f.out.slice(0, 15),
            oxigraph: o.error || o.out.slice(0, 15)
          });
        }
      }
    }
  }
};
await compareQueries('before-updates');

// 4. Updates applied to both, then whole datasets compared
for (const name of names) {
  for (const { id, q } of updates(name)) {
    const entry = (report.updates[id] ||= { ok: 0, failed: 0 });
    try {
      await fuseki.update(name, q);
      await oxigraph.update(name, q);
      entry.ok++;
    } catch (e) {
      entry.failed++;
      report.mismatches.push({ stage: `update:${id}`, pod: name, error: e.message.slice(0, 300) });
    }
  }
}
let sameAfterUpdates = 0;
for (const name of names) {
  const a = fingerprint(parseNQuads(await fuseki.dump(name)));
  const b = fingerprint(parseNQuads(await oxigraph.dump(name)));
  if (sameFingerprint(a, b)) sameAfterUpdates++;
  else report.mismatches.push({ stage: 'after-updates', pod: name, fuseki: a.graphs, oxigraph: b.graphs });
}
report.updates.datasetsIdenticalAfterUpdates = `${sameAfterUpdates}/${names.length}`;
await compareQueries('after-updates');

for (const entry of Object.values(report.queries)) {
  entry.fusekiMs = +entry.fusekiMs.toFixed(2);
  entry.oxigraphMs = +entry.oxigraphMs.toFixed(2);
}

// JSON-LD output shape of a CONSTRUCT (SemApps frames it afterwards; recorded for review, not compared)
const bn = buildBlankNodesQuery(4);
const jsonldQuery = `${PREFIXES} CONSTRUCT { ${bn.construct} } WHERE { BIND(<${podBase(names[0])}/data/as/note/3> AS ?s1) . ${bn.where} }`;
const shape = async store => {
  const text = await store.construct(names[0], jsonldQuery, 'application/ld+json');
  const json = JSON.parse(text);
  return { topLevelKeys: Object.keys(json).slice(0, 12), hasGraph: '@graph' in json, bytes: text.length };
};
report.jsonldShape = { fuseki: await shape(fuseki), oxigraph: await shape(oxigraph) };

const differing = Object.entries(report.queries)
  .filter(([, v]) => v.different > 0)
  .map(([k]) => k);
report.summary = {
  migrationIdentical: report.migration.podsIdentical,
  datasetsIdenticalAfterUpdates: report.updates.datasetsIdenticalAfterUpdates,
  queryShapes: Object.keys(report.queries).length,
  queryShapesDiffering: differing
};
console.log(JSON.stringify(report, null, 2));
if (args.out) await writeFile(args.out, JSON.stringify(report, null, 2));
