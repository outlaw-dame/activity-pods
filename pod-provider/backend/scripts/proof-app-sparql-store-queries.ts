#!/usr/bin/env node
/**
 * Proof that the store queries the application SPARQL sandbox depends on (services/utils/app-sparql-sandbox.mts)
 * answer the same way on a real store, through SemApps 1.3.6's real triplestore service, with data shaped like a
 * Pod (plain dataset, WebACL as a named graph):
 *   - the CONSTRUCT that copies a batch of readable resources (constructQuery, as the sandbox builds it) returns each
 *     resource's own triples and its blank-node trees down to the depth the sandbox copies, from the default graph
 *     only: nothing below that depth, nothing of a resource left out of the batch, nothing of the WebACL graph;
 *   - listReadableResources, run with the real store query and stubbed authorization and container lookups, finds
 *     the inherited Read grant in the WebACL graph for the granted application (no per-resource checks needed) and
 *     not for another application (every resource falls back to a per-resource check).
 *
 * Run it against each store; CI compares Fuseki and Oxigraph.
 * Usage: STORE_URL=http://127.0.0.1:3030/ STORE_PASSWORD=... node scripts/proof-app-sparql-store-queries.ts
 */
const path = require('path');
const { ServiceBroker } = require('moleculer');
const { TripleStoreService } = require('@semapps/triplestore');
const { JsonLdService } = require('@semapps/jsonld');
const { OntologiesService, as, dc } = require('@semapps/ontologies');
const { constructQuery, listReadableResources, MIME } = require('../services/utils/app-sparql-sandbox.mts');

const STORE_URL = process.env.STORE_URL || 'http://127.0.0.1:3030/';
const STORE_USER = process.env.STORE_USER || 'admin';
const STORE_PASSWORD = process.env.STORE_PASSWORD || 'admin';
const DATASET = `sparqlproof${Math.random().toString(36).slice(2, 10)}`;
const BASE = 'http://localhost:3000/';
const POD = `${BASE}${DATASET}`;
const NOTE = `${POD}/data/notes/1`;
const PRIVATE = `${POD}/data/notes/2`;
const DEEP = `${POD}/data/notes/3`;
const CONTAINER = `${POD}/data/notes`;
const APP = 'https://app.example/app';
const OTHER_APP = 'https://other.example/app';
const AS = 'https://www.w3.org/ns/activitystreams#';

const auth = `Basic ${Buffer.from(`${STORE_USER}:${STORE_PASSWORD}`).toString('base64')}`;
const storeFetch = (p: string, init: RequestInit = {}) =>
  fetch(new URL(p, STORE_URL), { ...init, headers: { Authorization: auth, ...(init.headers || {}) } });

const failures: string[] = [];
const check = (label: string, ok: boolean, detail = '') => {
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
  // eslint-disable-next-line @typescript-eslint/no-empty-function -- a stand-in API service whose routes are not served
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
          # Blank nodes four levels down: the sandbox copies the first three levels' triples and stops there
          <${DEEP}> a as:Note ;
            as:attachment [ as:name "level 1" ; as:tag [ as:name "level 2" ; as:tag [ as:name "level 3" ;
              as:tag [ as:name "level 4" ] ] ] ] .
          <${CONTAINER}> <http://www.w3.org/ns/ldp#contains> <${NOTE}>, <${PRIVATE}>, <${DEEP}> .
          GRAPH <http://semapps.org/webacl> {
            <${POD}/_acl#app> a acl:Authorization ; acl:default <${CONTAINER}> ; acl:mode acl:Read ; acl:agent <${APP}> .
            <${NOTE}> as:content "must never be copied" .
          }
        }`
    });

    const text = await broker.call('triplestore.query', {
      query: constructQuery([NOTE, DEEP]),
      accept: MIME.TRIPLE,
      dataset: DATASET,
      webId: 'system'
    });
    check('the copy query returns N-Triples text', typeof text === 'string', typeof text);
    const lines = String(text)
      .split('\n')
      .map(l => l.trim())
      .filter(Boolean);
    const has = (fragment: string) => lines.some(line => line.includes(fragment));
    check(
      "the readable note's own triples are copied",
      has('"readable"') && has(`<${NOTE}> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type>`)
    );
    check('its blank-node tree is copied to the third level', has('"Lyon"') && has('"45.76"') && has('"4.83"'));
    check(
      'a second resource in the same batch is copied down to the third level of blank nodes',
      has('"level 1"') && has('"level 2"') && has('"level 3"')
    );
    check('nothing below the third level is copied', !has('"level 4"'));
    check('nothing of the note left out of the batch is copied', !has('"private"') && !has('"secret place"'));
    check('nothing of the WebACL graph is copied', !has('must never be copied') && !has('Authorization'));
    check('containment is not copied (the sandbox adds only what may be read)', !has('ldp#contains'));
    // 8 for the note with a location (type, content, location; the place's type, name, geo; latitude, longitude)
    // and 8 for the deep note (type, attachment; three levels of name and tag)
    check(
      'exactly the expected 16 triples',
      lines.length === 16,
      `${lines.length} lines:\n       ${lines.join('\n       ')}`
    );

    // The production path: listReadableResources with the store queries forwarded to the real triplestore service,
    // and the authorization and container lookups answered as the SAI services would for this Pod
    const perResourceChecks: (string | undefined)[] = [];
    const ctxFor = (appUri: string, scope = 'interop:All') => ({
      call: async (action: string, params: { resourceUri?: string }, opts?: unknown) => {
        switch (action) {
          case 'data-authorizations.getForApp':
            return [
              {
                'interop:scopeOfAuthorization': scope,
                'interop:grantee': appUri,
                'interop:dataOwner': POD,
                'interop:accessMode': 'acl:Read',
                'interop:hasDataRegistration': CONTAINER
              }
            ];
          case 'ldp.container.getUris':
            return [NOTE, PRIVATE, DEEP];
          case 'webacl.resource.hasRights':
            perResourceChecks.push(params.resourceUri);
            return { read: false };
          case 'triplestore.query':
            return broker.call(action, params, opts);
          default:
            throw new Error(`Unexpected call ${action}`);
        }
      }
    });
    const readable = async (appUri: string, scope?: string) =>
      listReadableResources(ctxFor(appUri, scope), {
        appUri,
        podOwner: POD,
        dataset: DATASET,
        config: { maxResources: 100, aclConcurrency: 2 }
      });

    const granted = await readable(APP);
    check(
      'the inherited Read grant is found for the granted application',
      JSON.stringify(granted.resources) === JSON.stringify([NOTE, PRIVATE, DEEP].sort()) &&
        perResourceChecks.length === 0,
      `${JSON.stringify(granted.resources)}, ${perResourceChecks.length} per-resource checks`
    );
    const selected = await readable(APP, 'interop:SelectedFromRegistry');
    check(
      'selected SAI scope cannot use the inherited container ACL shortcut',
      selected.resources.length === 0 && selected.containerOf.size === 0 && perResourceChecks.length === 0
    );
    const other = await readable(OTHER_APP);
    check(
      'and not for another application, whose resources each go to a per-resource check',
      other.resources.length === 0 && perResourceChecks.length === 3,
      `${JSON.stringify(other.resources)}, ${perResourceChecks.length} per-resource checks`
    );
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
