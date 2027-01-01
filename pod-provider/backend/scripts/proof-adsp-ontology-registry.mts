import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const dataset = 'adsp-ontology-proof-alt';
const endpoint = 'http://127.0.0.1:3042/';
if (
  process.env.NODE_ENV !== 'test' ||
  process.env.ADSP_ONTOLOGY_REGISTRY_DISPOSABLE !== 'confirmed' ||
  process.env.SEMAPPS_SPARQL_ENDPOINT !== endpoint ||
  process.env.SEMAPPS_AUTH_ACCOUNTS_DATASET !== dataset
) {
  throw new Error('Configured ontology registry proof requires the isolated CI store');
}
const CONFIG = require('../config/config.js');
assert.equal(CONFIG.SPARQL_ENDPOINT, endpoint);
assert.equal(CONFIG.AUTH_ACCOUNTS_DATASET, dataset);
assert(CONFIG.JENA_USER && CONFIG.JENA_PASSWORD);

const { ServiceBroker } = require('moleculer');
const { TripleStoreService } = require('@semapps/triplestore');
const jsonld = require('jsonld');
// Import the actual provider schema only after checking the disposable
// configuration: its persisted registry must inherit the configured dataset.
const { ProviderOntologiesService } = await import('../services/core/ontologies.mts');
const { ProviderOntologiesRegistryService } = await import('../services/core/ontologies-registry.mts');
const { webfingerTerms } = await import('../utils/webfinger-jsonld-terms.mts');
assert.equal(ProviderOntologiesService.settings.persistRegistry, true);
assert.equal(ProviderOntologiesService.settings.settingsDataset, dataset);

const response = await fetch(`${endpoint}$/datasets/settings`, {
  headers: { Authorization: `Basic ${Buffer.from(`${CONFIG.JENA_USER}:${CONFIG.JENA_PASSWORD}`).toString('base64')}` }
});
assert([200, 404].includes(response.status), 'unexpected default dataset inventory response');
const defaultExistedBefore = response.status === 200;
await response.body?.cancel();

const broker = new ServiceBroker({ logger: false, skipProcessEventRegistration: true });
broker.createService({
  name: 'jsonld.parser',
  actions: {
    toRDF: { handler: (ctx: { params: { input: unknown; options: object } }) => jsonld.toRDF(ctx.params.input, ctx.params.options) }
  }
});
broker.createService({
  mixins: [TripleStoreService],
  settings: { url: endpoint, user: CONFIG.JENA_USER, password: CONFIG.JENA_PASSWORD, mainDataset: dataset }
});
broker.createService(ProviderOntologiesService);
const registryInstances = broker.services.filter((service: { fullName: string }) => service.fullName === 'ontologies.registry');
assert.equal(registryInstances.length, 1);
const registry = registryInstances[0];
assert.equal(registry.adapter.dataset, dataset);
assert.equal(registry.adapter.type, 'Ontology');
assert.equal(registry.settings.idField, '@id');
// The provider keeps the exact upstream dynamically-created schema,
// identifiers and permissions/visibility; no new registry authority.
// Resolve the actual standalone schema in a separate, never-started broker.
// Comparing raw mixins misses inherited DB list validation, as the previous
// fixture demonstrated. No reference schema is started or writes to the store.
const referenceBroker = new ServiceBroker({ logger: false, skipProcessEventRegistration: true });
const reference = referenceBroker.createService(ProviderOntologiesRegistryService);
assert.equal(reference.adapter.dataset, 'settings');
const actionNames = Object.keys(reference.schema.actions).sort();
assert.deepEqual(Object.keys(registry.schema.actions).sort(), actionNames);
for (const name of actionNames) {
  const actual = registry.schema.actions[name];
  const expected = reference.schema.actions[name];
  assert.equal(typeof actual.handler, typeof expected.handler);
  assert.deepEqual(actual.params, expected.params);
  assert.equal(actual.visibility, expected.visibility);
}
assert(actionNames.includes('list'));
assert(registry.schema.actions.list.params.page);
assert(registry.schema.actions.list.params.query);

try {
  await broker.start();
  assert.equal(await broker.call('triplestore.dataset.exist', { dataset }), true);
  assert.equal(await broker.call('triplestore.dataset.exist', { dataset: 'settings' }), defaultExistedBefore);
  // Establish a separate disposable default control dataset only after
  // proving registry startup did not create it as an unintended authority.
  if (!defaultExistedBefore) await broker.call('triplestore.dataset.create', { dataset: 'settings', secure: false });

  const configuredAs = ProviderOntologiesService.settings.ontologies.find((ontology: { prefix?: string }) => ontology.prefix === 'as');
  assert(configuredAs);
  const as = await broker.call('ontologies.get', { prefix: 'as' });
  assert.equal(as.namespace, configuredAs.namespace);
  const wf = await broker.call('ontologies.get', { prefix: 'wf' });
  assert.equal(wf.namespace, webfingerTerms.namespace);
  assert.deepEqual(wf.jsonldContext, webfingerTerms.jsonldContext);
  const prefix = 'adspregproof';
  const first = 'https://ontology-proof.invalid/v1#';
  const second = 'https://ontology-proof.invalid/v2#';
  const query = (namespace?: string) => `ASK { ?entity a <http://semapps.org/ns/core#Ontology> ;
    <http://semapps.org/ns/core#prefix> "${prefix}" ${namespace ? `; <http://semapps.org/ns/core#namespace> "${namespace}"` : ''} . }`;
  const ask = (target: string, namespace?: string) => broker.call('triplestore.query', { dataset: target, query: query(namespace), webId: 'system' });
  assert.equal(await ask(dataset), false);
  assert.equal(await ask('settings'), false);
  await broker.call('ontologies.register', { prefix, namespace: first, persist: true });
  assert.deepEqual(await broker.call('ontologies.registry.getByPrefix', { prefix }), { prefix, namespace: first });
  assert.deepEqual(await broker.call('ontologies.registry.getByNamespace', { namespace: first }), { prefix, namespace: first });
  assert.equal(await ask(dataset, first), true);
  assert.equal(await ask('settings'), false);
  await broker.call('ontologies.register', { prefix, namespace: second, persist: true });
  assert.deepEqual(await broker.call('ontologies.registry.getByPrefix', { prefix }), { prefix, namespace: second });
  assert.deepEqual(await broker.call('ontologies.registry.getByNamespace', { namespace: second }), { prefix, namespace: second });
  assert(!(await broker.call('ontologies.registry.getByNamespace', { namespace: first })));
  const records = await broker.call('ontologies.registry.list');
  assert.deepEqual(records.filter((record: { prefix: string }) => record.prefix === prefix), [{ prefix, namespace: second }]);
  assert.equal(await ask(dataset, second), true);
  assert.equal(await ask(dataset, first), false);
  assert.equal(await ask('settings'), false);
  assert.equal((await broker.call('ontologies.get', { prefix })).namespace, second);

  console.log(JSON.stringify({
    proof: 'actual-configured-ontology-registry',
    localRegistryInstances: registryInstances.length,
    configuredDataset: dataset,
    defaultDatasetNotCreatedByRegistry: !defaultExistedBefore,
    defaultInventoryUnchangedAtStartup: true,
    schemaPermissionsUnchanged: true,
    resolvedActionCount: actionNames.length,
    customDomainWebfingerContextReady: true,
    baselineOntologyReady: true,
    persistedCreateReadUpdate: true,
    exactlyOneRegistryRecord: true,
    separateDefaultDatasetMarkerAbsent: true,
    store: 'disposable real Fuseki; actual SemApps registry and triplestore adapter'
  }, null, 2));
} finally {
  await broker.stop();
}
