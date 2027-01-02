#!/usr/bin/env node
/* eslint-disable no-console */
/**
 * Reproduces, against a real SemApps Fuseki image, whether Fuseki itself
 * enforces WebACL on Pod datasets.
 *
 * The backend creates every Pod dataset with the Fuseki admin form
 * (dbName + dbType=tdb2), see services/core/dataset-provisioning.mts. This
 * script creates one dataset that way and one from SemApps' secure assembler
 * template, writes the same data and ACL into both, then queries each one as
 * an application WebID through the X-SemappsUser header, which is how
 * triplestore.query passes the caller to Fuseki.
 *
 * Exit code 0 means every expectation held. It never touches a real deployment:
 * point FUSEKI_URL at a disposable Fuseki started for the proof.
 *
 * Env:
 *   FUSEKI_URL                 e.g. http://127.0.0.1:3399/ (required)
 *   FUSEKI_ADMIN_PASSWORD      admin password of that disposable Fuseki (required)
 *   SEMAPPS_SECURE_TEMPLATE    path to @semapps/triplestore/templates/secure-dataset.ttl
 *                              (default: resolved from node_modules)
 */
const fs = require('fs');
const path = require('path');

const FUSEKI_URL = (process.env.FUSEKI_URL || '').replace(/\/?$/, '/');
const ADMIN_PASSWORD = process.env.FUSEKI_ADMIN_PASSWORD;
const BASE = 'http://pods.proof.invalid';
const SUFFIX = Date.now().toString(36);
const PLAIN = `plain${SUFFIX}`;
const SECURE = `secure${SUFFIX}`;
const APP = 'https://app.proof.invalid/app';
const WEBACL_GRAPH = 'http://semapps.org/webacl';

if (!FUSEKI_URL || FUSEKI_URL === '/' || !ADMIN_PASSWORD) {
  console.error('FUSEKI_URL and FUSEKI_ADMIN_PASSWORD are required (use a disposable Fuseki).');
  process.exit(2);
}

const auth = `Basic ${Buffer.from(`admin:${ADMIN_PASSWORD}`).toString('base64')}`;

function resolveSecureTemplate() {
  if (process.env.SEMAPPS_SECURE_TEMPLATE) return process.env.SEMAPPS_SECURE_TEMPLATE;
  const pkg = require.resolve('@semapps/triplestore/package.json');
  return path.join(path.dirname(pkg), 'templates', 'secure-dataset.ttl');
}

// The fetch options these calls set.
interface CallInit {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
}

async function call(url: string, init?: CallInit): Promise<string> {
  const res = await fetch(url, { ...init, headers: { Authorization: auth, ...(init && init.headers) } });
  const text = await res.text();
  if (!res.ok) throw new Error(`${init?.method || 'GET'} ${url} -> ${res.status}: ${text.slice(0, 300)}`);
  return text;
}

async function createPlain(dataset: string): Promise<void> {
  // Exactly the request dataset-provisioning.mts#createDatasetViaFusekiAdmin sends.
  await call(`${FUSEKI_URL}$/datasets`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ dbName: dataset, dbType: 'tdb2' }).toString()
  });
}

async function createSecure(dataset: string): Promise<void> {
  const template = fs.readFileSync(resolveSecureTemplate(), 'utf8');
  await call(`${FUSEKI_URL}$/datasets`, {
    method: 'POST',
    headers: { 'Content-Type': 'text/turtle' },
    body: template.replace(/\{dataset\}/g, dataset)
  });
}

const update = (dataset: string, query: string): Promise<string> =>
  call(`${FUSEKI_URL}${dataset}/update`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/sparql-update', 'X-SemappsUser': 'system' },
    body: query
  });

async function select(dataset: string, webId: string, query: string): Promise<unknown[]> {
  const text = await call(`${FUSEKI_URL}${dataset}/query`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/sparql-query',
      Accept: 'application/sparql-results+json',
      'X-SemappsUser': webId
    },
    body: query
  });
  return JSON.parse(text).results.bindings;
}

function seed(dataset: string): { owner: string; query: string } {
  const owner = `${BASE}/${dataset}`;
  const key = `${owner}/key/k1`;
  const event = `${owner}/data/events/e1`;
  const acl = (r: string): string => r.replace(BASE, `${BASE}/_acl`);
  return {
    owner,
    query: `
      PREFIX acl: <http://www.w3.org/ns/auth/acl#>
      PREFIX sec: <https://w3id.org/security#>
      INSERT DATA {
        <${key}> a sec:Key ; sec:privateKeyPem "PROOF-PRIVATE-KEY-${dataset}" .
        <${event}> a <https://www.w3.org/ns/activitystreams#Event> ;
          <https://www.w3.org/ns/activitystreams#name> "Shared event" .
        GRAPH <${WEBACL_GRAPH}> {
          <${acl(key)}#Read> a acl:Authorization ; acl:accessTo <${key}> ; acl:mode acl:Read ; acl:agent <${owner}> .
          <${acl(event)}#Read> a acl:Authorization ; acl:accessTo <${event}> ; acl:mode acl:Read ;
            acl:agent <${owner}>, <${APP}> .
        }
      }`
  };
}

const KEY_QUERY = `SELECT ?pem WHERE { ?k <https://w3id.org/security#privateKeyPem> ?pem }`;
const EVENT_QUERY = `SELECT ?name WHERE { ?e <https://www.w3.org/ns/activitystreams#name> ?name }`;
const ACL_QUERY = `SELECT ?auth ?agent WHERE { GRAPH <${WEBACL_GRAPH}> { ?auth <http://www.w3.org/ns/auth/acl#agent> ?agent } }`;

// A row count, or why the read was refused.
type Count = number | string;

interface Probe {
  privateKeysSeenByApp: Count;
  eventsSeenByApp: Count;
  aclRowsSeenByApp: Count;
  privateKeysSeenBySystem: Count;
}

async function count(dataset: string, webId: string, query: string): Promise<Count> {
  try {
    return (await select(dataset, webId, query)).length;
  } catch (e) {
    // The secure evaluator answers some denied reads with an error instead of an empty result.
    const message = (e as Error).message;
    return /permissions violation/i.test(message) ? 'denied' : `error: ${message.slice(0, 120)}`;
  }
}

async function probe(dataset: string): Promise<Probe> {
  return {
    privateKeysSeenByApp: await count(dataset, APP, KEY_QUERY),
    eventsSeenByApp: await count(dataset, APP, EVENT_QUERY),
    aclRowsSeenByApp: await count(dataset, APP, ACL_QUERY),
    privateKeysSeenBySystem: await count(dataset, 'system', KEY_QUERY)
  };
}

(async () => {
  const server = JSON.parse(await call(`${FUSEKI_URL}$/server`));
  console.log(`Fuseki ${server.version} (built ${server.built})`);

  await createPlain(PLAIN);
  await update(PLAIN, seed(PLAIN).query);
  const plain = await probe(PLAIN);

  let secure: Partial<Probe> & { error?: string };
  try {
    await createSecure(SECURE);
    await update(SECURE, seed(SECURE).query);
    secure = await probe(SECURE);
  } catch (e) {
    secure = { error: (e as Error).message };
  }

  console.log(JSON.stringify({ plainDatasetAsProvisioned: plain, secureAssemblerControl: secure }, null, 2));

  const failures: string[] = [];
  // Data sanity: the rows exist.
  if (plain.privateKeysSeenBySystem !== 1) failures.push('plain dataset seed missing');
  // The finding: a plain (as-provisioned) dataset ignores X-SemappsUser entirely.
  if (plain.privateKeysSeenByApp !== 1) failures.push('plain dataset unexpectedly filtered the private key');
  if (!(typeof plain.aclRowsSeenByApp === 'number' && plain.aclRowsSeenByApp > 0))
    failures.push('plain dataset unexpectedly hid the WebACL graph');

  // Cleanup of the disposable datasets is best effort.
  // eslint-disable-next-line @typescript-eslint/no-empty-function -- a failed delete is ignored
  await call(`${FUSEKI_URL}$/datasets/${PLAIN}`, { method: 'DELETE' }).catch(() => {});
  // eslint-disable-next-line @typescript-eslint/no-empty-function -- a failed delete is ignored
  if (!secure.error) await call(`${FUSEKI_URL}$/datasets/${SECURE}`, { method: 'DELETE' }).catch(() => {});

  if (failures.length) {
    console.error(`NOT REPRODUCED: ${failures.join('; ')}`);
    process.exit(1);
  }
  console.log(
    "REPRODUCED: a dataset created the way the backend creates Pod datasets returns the owner's private key and the " +
      'whole WebACL graph to any X-SemappsUser. Access control for SPARQL must therefore be enforced in the backend.'
  );
})().catch(e => {
  console.error(e);
  process.exit(1);
});
