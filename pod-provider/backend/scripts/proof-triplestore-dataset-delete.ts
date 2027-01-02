#!/usr/bin/env node
/**
 * Proof for utils/triplestore-dataset-delete.mts against a real store: a Pod dataset created like production (admin
 * form, dbName + dbType=tdb2), holding a note and a WebACL triple (which makes SemApps 1.3.6 call it "secure"), is
 * deleted through the backend's dataset service. Then a new Pod with the SAME name must start empty: the old Pod's
 * data must not come back.
 *
 * The backend touches no files: with DATA_DIR (the host path of the store's data) the proof also checks that the
 * store removed the Pod's folder itself.
 *
 * Usage: STORE_URL=http://127.0.0.1:3030/ STORE_PASSWORD=pw [STORE_KIND=fuseki|oxigraph] [DATA_DIR=/host/path/of/store/data]
 *        node scripts/proof-triplestore-dataset-delete.ts
 */
const fs = require('fs');
const path = require('path');
const { ServiceBroker } = require('moleculer');
const { DatasetService } = require('@semapps/triplestore');
const { datasetDeleteAction } = require('../utils/triplestore-dataset-delete.mts');

const STORE_URL = process.env.STORE_URL || 'http://127.0.0.1:3030/';
const STORE_USER = process.env.STORE_USER || 'admin';
const STORE_PASSWORD = process.env.STORE_PASSWORD || 'admin';
const KIND = process.env.STORE_KIND || 'fuseki';
const DATA_DIR = process.env.DATA_DIR;

const auth = `Basic ${Buffer.from(`${STORE_USER}:${STORE_PASSWORD}`).toString('base64')}`;
const storeFetch = (p: string, init: RequestInit = {}) =>
  fetch(new URL(p, STORE_URL), { ...init, headers: { Authorization: auth, ...(init.headers || {}) } });

const createDataset = async (name: string) => {
  const response = await storeFetch('$/datasets', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ dbName: name, dbType: 'tdb2' }).toString()
  });
  if (![200, 201, 204].includes(response.status)) throw new Error(`Creating ${name}: ${response.status}`);
};

const update = async (name: string, query: string) => {
  const response = await storeFetch(`${name}/update`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/sparql-update' },
    body: query
  });
  if (!response.ok) throw new Error(`Update on ${name}: ${response.status} ${await response.text()}`);
};

const holdsSecret = async (name: string) => {
  const response = await storeFetch(`${name}/query`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/sparql-query', Accept: 'application/sparql-results+json' },
    body: 'ASK { { ?s ?p "old secret" } UNION { GRAPH ?g { ?s ?p "old secret" } } }'
  });
  if (!response.ok) throw new Error(`Query on ${name}: ${response.status}`);
  return ((await response.json()) as { boolean: boolean }).boolean;
};

const folderExists = (name: string) => (DATA_DIR ? fs.existsSync(path.join(DATA_DIR, 'databases', name)) : null);

const deleteThroughBackend = async (name: string) => {
  const broker = new ServiceBroker({ nodeID: `delete-proof-${process.pid}`, logger: false });
  broker.createService({
    mixins: [DatasetService],
    settings: { url: STORE_URL, user: STORE_USER, password: STORE_PASSWORD },
    actions: { delete: datasetDeleteAction() }
  });
  await broker.start();
  try {
    return await broker.call('triplestore.dataset.delete', { dataset: name, iKnowWhatImDoing: true });
  } finally {
    await broker.stop();
  }
};

const failures: string[] = [];
const check = (label: string, ok: boolean, detail = '') => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}${detail ? ` (${detail})` : ''}`);
  if (!ok) failures.push(label);
};

const runCase = async ({ label }: { label: string }) => {
  const name = `deleteproof${Math.random().toString(36).slice(2, 10)}`;
  await createDataset(name);
  await update(
    name,
    `INSERT DATA { <http://localhost:3000/${name}/data/note> <https://www.w3.org/ns/activitystreams#content> "old secret" .
       GRAPH <http://semapps.org/webacl> { <http://localhost:3000/_acl/${name}#owner> <http://www.w3.org/ns/auth/acl#mode> <http://www.w3.org/ns/auth/acl#Read> } }`
  );
  check(`${label}: the Pod holds its data before deletion`, await holdsSecret(name));
  const folderBefore = folderExists(name);
  // Without this, a wrong DATA_DIR would make "the store removed the folder" pass without proving anything
  if (folderBefore !== null) check(`${label}: the Pod's folder is where the proof looks for it`, folderBefore);

  let result;
  try {
    result = await deleteThroughBackend(name);
    check(`${label}: deleting through the backend succeeds`, true, JSON.stringify(result));
  } catch (error) {
    check(`${label}: deleting through the backend succeeds`, false, (error as Error).message);
    return;
  }
  check(`${label}: the store no longer lists the Pod`, (await storeFetch(`$/datasets/${name}`)).status === 404);
  try {
    const again = await deleteThroughBackend(name);
    check(`${label}: deleting it again (a retried job) is accepted as already done`, again.deleted === false);
  } catch (error) {
    check(`${label}: deleting it again (a retried job) is accepted as already done`, false, (error as Error).message);
  }
  if (folderBefore !== null) {
    const after = folderExists(name);
    console.log(`     store folder on disk: before ${folderBefore}, after ${after}`);
    check(`${label}: the store removed the Pod's folder itself`, folderBefore && !after);
  }

  await createDataset(name);
  check(`${label}: a new Pod with the same name starts empty`, !(await holdsSecret(name)));
  await storeFetch(`$/datasets/${name}`, { method: 'DELETE' });
};

(async () => {
  console.log(`Store: ${KIND} at ${STORE_URL}${DATA_DIR ? `, data in ${DATA_DIR}` : ''}`);
  await runCase({ label: KIND === 'oxigraph' ? 'Oxigraph' : 'Fuseki' });
  if (failures.length) {
    console.error(`${failures.length} check(s) failed`);
    process.exit(1);
  }
  console.log('All checks passed');
})().catch(error => {
  console.error(error);
  process.exit(1);
});
