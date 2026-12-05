#!/usr/bin/env node
/**
 * Proof that the store queries the application SPARQL sandbox depends on (services/utils/app-sparql-sandbox.js)
 * answer the same way on a real store, through SemApps 1.3.6's real triplestore service, with data shaped like a
 * Pod (plain dataset, WebACL as a named graph):
 *   - the CONSTRUCT that copies readable resources returns each resource's own triples and its blank-node trees,
 *     from the default graph only: nothing of a resource left out of the batch, nothing of the WebACL graph;
 *   - the ASK for an inherited Read grant in the WebACL graph is true for the granted application, false otherwise.
 *
 * Run it against each store; CI compares Fuseki and Oxigraph.
 * Usage: STORE_URL=http://127.0.0.1:3030/ STORE_PASSWORD=... node scripts/proof-app-sparql-store-queries.js
 */
const path = require('path');
const { ServiceBroker } = require('moleculer');
const { TripleStoreService } = require('@semapps/triplestore');
const { JsonLdService } = require('@semapps/jsonld');
const { OntologiesService, as, dc } = require('@semapps/ontologies');
const { constructQuery, MIME } = require('../services/utils/app-sparql-sandbox');

const STORE_URL = process.env.STORE_URL || 'http://127.0.0.1:3030/';
const STORE_USER = process.env.STORE_USER || 'admin';
const STORE_PASSWORD = process.env.STORE_PASSWORD || 'admin';
const DATASET = `sparqlproof${Math.random().toString(36).slice(2, 10)}`;
const BASE = 'http://localhost:3000/';
const POD = `${BASE}${DATASET}`;
const NOTE = `${POD}/data/notes/1`;
const PRIVATE = `${POD}/data/notes/2`;
const CONTAINER = `${POD}/data/notes`;
const APP = 'https://app.example/app';
const OTHER_APP = 'https://other.example/app';
const AS = 'https://www.w3.org/ns/activitystreams#';

const auth = `Basic ${Buffer.from(`${STORE_USER}:${STORE_PASSWORD}`).toString('base64')}`;
const storeFetch = (p, init = {}) =>
  fetch(new URL(p, STORE_URL), { ...init, headers: { Authorization: auth, ...(init.headers || {}) } });

const failures = [];
const check = (label, ok, detail = '') => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}${!ok && detail ? `\n       ${detail}` : ''}`);
  if (!ok) failures.push(label);
};

(async () => {
  const created = await storeFetch('$/datasets', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ dbName: DATASET, dbType: 'tdb2' }).toString()
  });
  if (![200, 201, 204].includes(created.status)) throw new Error(`Dataset creation: ${created.status}`);

  const broker = new ServiceBroker({ nodeID: `sparql-proof-${process.pid}`, logger: false });
  // The JSON-LD service registers its context route and needs the ontologies, as in the LDP write proof
  broker.createService({ name: 'api', actions: { addRoute() {}, removeRoute() {} } });
  broker.createService({ mixins: [OntologiesService], settings: { ontologies: [as, dc] } });
  broker.createService({
    mixins: [JsonLdService],
    settings: {
      baseUri: BASE,
      cachedContextFiles: [
        { uri: 'https://www.w3.org/ns/activitystreams', file: path.resolve(__dirname, '../config/context-as.json') }
      ]
    }
  });
  broker.createService({
    mixins: [TripleStoreService],
    settings: { url: STORE_URL, user: STORE_USER, password: STORE_PASSWORD, mainDataset: DATASET }
  });
  await broker.start();

  try {
    // A note with a location (blank node) holding coordinates (a nested blank node), a private note, and WebACL
    await broker.call('triplestore.update', {
      dataset: DATASET,
      webId: 'system',
      query: `
        PREFIX as: <${AS}>
        PREFIX acl: <http://www.w3.org/ns/auth/acl#>
        INSERT DATA {
          <${NOTE}> a as:Note ; as:content "readable" ;
            as:location [ a as:Place ; as:name "Lyon" ; as:geo [ as:latitude "45.76" ; as:longitude "4.83" ] ] .
          <${PRIVATE}> a as:Note ; as:content "private" ; as:location [ as:name "secret place" ] .
          <${CONTAINER}> <http://www.w3.org/ns/ldp#contains> <${NOTE}>, <${PRIVATE}> .
          GRAPH <http://semapps.org/webacl> {
            <${POD}/_acl#app> a acl:Authorization ; acl:default <${CONTAINER}> ; acl:mode acl:Read ; acl:agent <${APP}> .
            <${NOTE}> as:content "must never be copied" .
          }
        }`
    });

    const text = await broker.call('triplestore.query', {
      query: constructQuery([NOTE]),
      accept: MIME.TRIPLE,
      dataset: DATASET,
      webId: 'system'
    });
    check('the copy query returns N-Triples text', typeof text === 'string', typeof text);
    const lines = String(text).split('\n').map(l => l.trim()).filter(Boolean);
    const has = fragment => lines.some(line => line.includes(fragment));
    check('the readable note\'s own triples are copied', has('"readable"') && has(`<${NOTE}> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type>`));
    check('its blank-node tree is copied to the third level', has('"Lyon"') && has('"45.76"') && has('"4.83"'));
    check('nothing of the note left out of the batch is copied', !has('"private"') && !has('"secret place"'));
    check('nothing of the WebACL graph is copied', !has('must never be copied') && !has('Authorization'));
    check('containment is not copied (the sandbox adds only what may be read)', !has('ldp#contains'));
    check('exactly the expected 8 triples', lines.length === 8, `${lines.length} lines:\n       ${lines.join('\n       ')}`);

    const grant = async appUri =>
      broker.call('triplestore.query', {
        query: `
          PREFIX acl: <http://www.w3.org/ns/auth/acl#>
          ASK WHERE {
            GRAPH <http://semapps.org/webacl> {
              ?auth a acl:Authorization ; acl:default <${CONTAINER}> ; acl:mode acl:Read ; acl:agent <${appUri}> .
            }
          }`,
        accept: MIME.JSON,
        dataset: DATASET,
        webId: 'system'
      });
    check('the inherited Read grant is found for the granted application', (await grant(APP)) === true);
    check('and not for another application', (await grant(OTHER_APP)) === false);
  } finally {
    await broker.stop();
    await storeFetch(`$/datasets/${DATASET}`, { method: 'DELETE' });
  }

  if (failures.length) {
    console.error(`${failures.length} check(s) failed`);
    process.exit(1);
  }
  console.log('All checks passed');
})().catch(error => {
  console.error(error);
  process.exit(1);
});
