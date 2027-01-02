#!/usr/bin/env node
/**
 * Proof that a post with the tags, attachments and text the pod really writes is stored, byte for byte, on a
 * real store, through the real SemApps 1.3.6 LDP service with our postinstall patches and our ontologies.
 *
 * It covers the forms Fuseki tolerated and Oxigraph refuses (an undefined `type`, which the LDP layer wrote
 * as the IRI <_:Type>) and the escaping that broke on every store (text with a backslash). See
 * scripts/patch-semapps-ldp-sparql-terms.js and utils/media-jsonld-terms.mts.
 *
 * Usage: STORE_URL=http://localhost:3030/ STORE_PASSWORD=admin node scripts/proof-ldp-store-terms.ts
 */
const path = require('path');
const { ServiceBroker } = require('moleculer');
const { TripleStoreService } = require('@semapps/triplestore');
const { JsonLdService } = require('@semapps/jsonld');
const { OntologiesService, as, dc, pair, sec } = require('@semapps/ontologies');
const { LdpService } = require('@semapps/ldp');
const { StorageService } = require('@semapps/solid');
const { WebAclService, WebAclMiddleware } = require('@semapps/webacl');
const { mediaTerms } = require('../utils/media-jsonld-terms.mts');
const { proveAssertionKeyBinding } = require('./proof-assertion-key-binding.mts');
const { installStoredCreateProofServices, proveStoredCreateSigning } = require('./proof-stored-create-signing.mts');
const { verifyRootCreateAdmissionAfterRestart } = require('./proof-root-create-admission.mts');
const { proveManagedBirthStore, verifyManagedBirthStoreAfterRestart } = require('./proof-managed-birth-store.mts');

const BASE = 'http://localhost:3000/';
const STORE_URL = process.env.STORE_URL || 'http://localhost:3030/';
const STORE_USER = process.env.STORE_USER || 'admin';
const STORE_PASSWORD = process.env.STORE_PASSWORD || 'admin';
const DATASET = 'terms';
const AS = 'https://www.w3.org/ns/activitystreams#';
const RDF_TYPE = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type';

const auth = `Basic ${Buffer.from(`${STORE_USER}:${STORE_PASSWORD}`).toString('base64')}`;
const storeFetch = (p: string, init: RequestInit = {}) =>
  fetch(new URL(p, STORE_URL), { ...init, headers: { Authorization: auth, ...(init.headers || {}) } });

const resetDataset = async () => {
  await storeFetch(`$/datasets/${DATASET}`, { method: 'DELETE' });
  const response = await storeFetch('$/datasets', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ dbName: DATASET, dbType: 'tdb2' }).toString()
  });
  if (![200, 201, 204].includes(response.status)) throw new Error(`Dataset creation: ${response.status}`);
  for (let i = 0; i < 100; i++) {
    if ((await storeFetch(`$/datasets/${DATASET}`)).status === 200) return;
    await new Promise(r => setTimeout(r, 50));
  }
  throw new Error('Dataset not available');
};

const startBroker = async () => {
  const broker = new ServiceBroker({
    nodeID: 'proof-terms',
    middlewares: [WebAclMiddleware({ baseUrl: BASE })],
    logger: { type: 'Console', options: { level: 'warn' } }
  });
  // eslint-disable-next-line @typescript-eslint/no-empty-function -- a stand-in API service whose routes are not served
  broker.createService({ name: 'api', actions: { addRoute() {}, removeRoute() {} } });
  broker.createService({
    name: 'solid-storage',
    settings: StorageService.settings,
    actions: { getUrl: StorageService.actions.getUrl }
  });
  broker.createService({
    mixins: [JsonLdService],
    settings: {
      baseUri: BASE,
      cachedContextFiles: [
        { uri: 'https://www.w3.org/ns/activitystreams', file: path.resolve(__dirname, '../config/context-as.json') },
        {
          uri: 'https://w3id.org/security/multikey/v1',
          file: path.resolve(__dirname, '../config/context-multikey-v1.json')
        }
      ]
    }
  });
  broker.createService({ mixins: [OntologiesService], settings: { ontologies: [as, dc, pair, sec, mediaTerms] } });
  broker.createService({
    mixins: [TripleStoreService],
    settings: { url: STORE_URL, user: STORE_USER, password: STORE_PASSWORD, mainDataset: DATASET }
  });
  broker.createService({ mixins: [WebAclService], settings: { baseUrl: BASE, podProvider: true } });
  broker.createService({
    mixins: [LdpService],
    settings: { baseUrl: BASE, containers: [{ path: '/terms', permissions: { anon: { read: true } } }] }
  });
  installStoredCreateProofServices(broker, { baseUrl: BASE, dataset: DATASET });
  await broker.start();
  return broker;
};

// Text the pod stores as typed: a trailing backslash, a backslash before n (not a newline), a Windows path,
// quotes at the end, and a language-tagged string with both.
const TEXT = {
  content: 'ends with \\',
  summary: 'a\\nb and C:\\dir\\x',
  name: 'it\'s "quoted" \''
};
const TAGGED = { en: "it's \\ tagged" };

type Row = Record<string, { value: string }>;

const expectEqual = (label: string, actual: unknown, expected: unknown) => {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a !== e) throw new Error(`${label}: expected ${e}, got ${a}`);
  console.log(`ok   ${label}`);
};

const main = async () => {
  const verifyReceiptOnly = process.argv[2] === 'verify-root-admission';
  if (!verifyReceiptOnly) await resetDataset();
  const broker = await startBroker();
  try {
    if (verifyReceiptOnly) {
      await verifyRootCreateAdmissionAfterRestart(broker, { baseUrl: BASE, dataset: DATASET });
      await verifyManagedBirthStoreAfterRestart(broker, { baseUrl: BASE, dataset: DATASET });
      return;
    }
    const context = await broker.call('jsonld.context.get');
    const uri = await broker.call('ldp.container.post', {
      containerUri: `${BASE}terms`,
      resource: {
        '@context': context,
        type: 'Note',
        ...TEXT,
        contentMap: TAGGED,
        tag: [
          { type: 'Hashtag', name: '#cats', href: `${BASE}tags/cats` },
          { type: 'Emoji', name: ':blob:' },
          { type: 'Mystery', name: 'an undefined type' }
        ],
        attachment: [{ type: 'PropertyValue', name: 'Site' }]
      },
      contentType: 'application/ld+json',
      webId: 'system'
    });
    console.log(`ok   the post was stored (${uri})`);

    const select = async (query: string): Promise<Row[]> =>
      broker.call('triplestore.query', { query, webId: 'system', dataset: DATASET });
    for (const [key, expected] of Object.entries(TEXT)) {
      const rows = await select(`SELECT ?v WHERE { <${uri}> <${AS}${key}> ?v FILTER(lang(?v) = "") }`);
      expectEqual(
        `${key} reads back exactly`,
        rows.map(r => r.v!.value),
        [expected]
      );
    }
    const tagged = await select(`SELECT ?v WHERE { <${uri}> <${AS}content> ?v FILTER(lang(?v) = "en") }`);
    expectEqual(
      'the English content reads back exactly',
      tagged.map(r => r.v!.value),
      [TAGGED.en]
    );

    const types = (await select(`SELECT DISTINCT ?t WHERE { ?s <${RDF_TYPE}> ?t }`)).map(r => r.t!.value).sort();
    for (const iri of [`${AS}Hashtag`, 'http://joinmastodon.org/ns#Emoji', 'http://schema.org#PropertyValue']) {
      expectEqual(`${iri} is stored as a type`, types.includes(iri), true);
    }
    expectEqual(
      'no type is stored under a _: name',
      types.filter(t => t.startsWith('_:')),
      []
    );
    const mystery = await select(
      `SELECT ?tag WHERE { <${uri}> <${AS}tag> ?tag . ?tag <${AS}name> "an undefined type" }`
    );
    expectEqual('the tag with an undefined type is kept without that type', mystery.length, 1);

    const back = await broker.call('ldp.resource.get', {
      resourceUri: uri,
      accept: 'application/ld+json',
      webId: 'system'
    });
    const tagTypes = ([] as { type?: string }[])
      .concat(back.tag || [])
      .map(t => t.type)
      .filter(Boolean)
      .sort();
    expectEqual('the tags read back under the keys Mastodon reads', tagTypes, ['Emoji', 'Hashtag']);
    await proveAssertionKeyBinding(broker, { baseUrl: BASE, dataset: DATASET });
    await proveStoredCreateSigning(broker, { baseUrl: BASE, dataset: DATASET });
    await proveManagedBirthStore(broker, { baseUrl: BASE, dataset: DATASET });
  } finally {
    await broker.stop();
  }
};

main().catch(e => {
  console.error(`FAIL ${e.message}`);
  process.exit(1);
});
