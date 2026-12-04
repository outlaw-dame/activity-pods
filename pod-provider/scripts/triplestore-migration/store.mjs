// Minimal client for the subset of the Fuseki HTTP API that SemApps uses, which both Jena Fuseki
// (semapps/jena-fuseki-webacl) and activitypods/oxigraph implement. Research tooling for the Fuseki -> Oxigraph
// migration plan; not loaded by the backend.

export const createClient = ({ url, user = 'admin', password = 'admin', kind }) => {
  if (!['fuseki', 'oxigraph'].includes(kind)) throw new Error(`Unknown store kind ${kind}`);
  const root = url.replace(/\/$/, '');
  const auth = `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`;

  const request = async (path, { method = 'POST', body, contentType, accept, ok = [] } = {}) => {
    const headers = { Authorization: auth };
    if (contentType) headers['Content-Type'] = contentType;
    if (accept) headers.Accept = accept;
    const response = await fetch(`${root}${path}`, { method, body, headers });
    const text = await response.text();
    if (!response.ok && !ok.includes(response.status)) {
      throw new Error(`${method} ${path}: ${response.status} ${text.slice(0, 300)}`);
    }
    return { status: response.status, text, type: response.headers.get('content-type') || '' };
  };

  return {
    kind,
    request,
    // Both: what our Pod provider does today (services/core/dataset-provisioning.js): the Fuseki admin form with
    // dbName + dbType=tdb2, i.e. a plain TDB2 dataset whose WebACL and mirror data are named graphs inside it.
    // Oxigraph reads the same form (dbType is ignored). Fuseki answers before the dataset is usable, so wait for it.
    createDataset: async name => {
      await request('/$/datasets', {
        body: new URLSearchParams({ dbName: name, dbType: 'tdb2' }).toString(),
        contentType: 'application/x-www-form-urlencoded'
      });
      for (let i = 0; i < 200; i++) {
        if ((await request(`/$/datasets/${name}`, { method: 'GET', ok: [404] })).status === 200) return;
        await new Promise(r => setTimeout(r, 25));
      }
      throw new Error(`Dataset ${name} not available after creation`);
    },
    deleteDataset: name => request(`/$/datasets/${name}`, { method: 'DELETE' }),
    listDatasets: async () =>
      JSON.parse((await request('/$/datasets', { method: 'GET', accept: 'application/json' })).text),
    update: (name, query) => request(`/${name}/update`, { body: query, contentType: 'application/sparql-update' }),
    select: async (name, query) =>
      JSON.parse(
        (
          await request(`/${name}/query`, {
            body: query,
            contentType: 'application/sparql-query',
            accept: 'application/sparql-results+json'
          })
        ).text
      ),
    construct: async (name, query, accept = 'application/n-triples') =>
      (await request(`/${name}/query`, { body: query, contentType: 'application/sparql-query', accept })).text,
    // Whole dataset (default graph + named graphs) through the Graph Store Protocol
    dump: async name => (await request(`/${name}/data`, { method: 'GET', accept: 'application/n-quads' })).text,
    load: (name, nquads) => request(`/${name}/data`, { body: nquads, contentType: 'application/n-quads' })
  };
};

// N-Quads line parser good enough for the data these scripts write and the stores dump (IRIs, blank nodes, literals
// with escapes, language tags and datatypes). Returns { s, p, o, g } as N-Quads term strings.
const TERM = /^(<[^>]*>|_:[^\s]+|"(?:[^"\\]|\\.)*"(?:@[A-Za-z0-9-]+|\^\^<[^>]*>)?)\s*/;
export const parseNQuads = text => {
  const quads = [];
  for (const raw of text.split('\n')) {
    let line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const terms = [];
    while (line && line !== '.') {
      const m = TERM.exec(line);
      if (!m) throw new Error(`Cannot parse N-Quads line: ${raw}`);
      terms.push(m[1]);
      line = line.slice(m[0].length);
    }
    if (terms.length < 3 || terms.length > 4) throw new Error(`Unexpected N-Quads line: ${raw}`);
    quads.push({ s: terms[0], p: terms[1], o: terms[2], g: terms[3] || '' });
  }
  return quads;
};

// Normalises literal datatypes that only differ in serialisation (xsd:string is implicit in RDF 1.1)
const normLiteral = t => t.replace(/\^\^<http:\/\/www\.w3\.org\/2001\/XMLSchema#string>$/, '');

// A blank-node-insensitive fingerprint of a dataset: per-graph counts, the exact set of ground quads, and the
// multiset of quads with blank node labels replaced. Equal fingerprints mean the same data up to blank node renaming
// for the shapes we store (blank nodes are only nested under one resource, never shared).
export const fingerprint = quads => {
  const graphs = {};
  const ground = [];
  const withBlank = [];
  for (const q of quads) {
    const g = q.g || '(default)';
    graphs[g] = (graphs[g] || 0) + 1;
    const o = normLiteral(q.o);
    const isBlank = [q.s, o].some(t => t.startsWith('_:'));
    const line = [q.s, q.p, o, q.g].map(t => (t.startsWith('_:') ? '_:b' : t)).join(' ');
    (isBlank ? withBlank : ground).push(line);
  }
  ground.sort();
  withBlank.sort();
  return { total: quads.length, graphs, ground, withBlank };
};

export const sameFingerprint = (a, b) =>
  a.total === b.total &&
  JSON.stringify(Object.entries(a.graphs).sort()) === JSON.stringify(Object.entries(b.graphs).sort()) &&
  a.ground.join('\n') === b.ground.join('\n') &&
  a.withBlank.join('\n') === b.withBlank.join('\n');
