#!/usr/bin/env node
/**
 * Proof for the triplestore mirror (mixins/triplestore-mirror.mts), phase 3 of the move from Fuseki to Oxigraph: the
 * real SemApps 1.3.6 triplestore service with the mirror on, a primary store and a mirror store, under concurrent
 * writes and reads of the shapes SemApps sends.
 *
 * 1. Pods that exist before the mirror starts are filled on the primary only.
 * 2. Traffic runs with the mirror off, to measure the latency it adds.
 * 3. The mirror starts: it copies those Pods while traffic keeps writing to them, mirrors every write to a Pod it has
 *    copied, compares a sample of reads, and takes Pods created and deleted during the run. If MIRROR_CONTAINER is
 *    set, that container is restarted mid-run, so mirrored writes fail and the sweep has to repair the Pods.
 *    With MIRROR_BREAK_DATA (the container's data folder, Fuseki only), the storage of one Pod's dataset is zeroed while
 *    that container is down, which leaves a dataset Fuseki lists but cannot use, as a restart during its creation does.
 *    The mirror has to delete it there and make it again.
 * 4. With traffic stopped, every Pod is read back from both stores and compared quad for quad.
 *
 * Fails unless every Pod is identical on both stores, no compared read differed, and the Pods deleted during the run
 * are gone from the mirror.
 *
 * Usage: PRIMARY_URL=http://127.0.0.1:3040/ PRIMARY_PASSWORD=... MIRROR_URL=http://127.0.0.1:3041/
 *        MIRROR_PASSWORD=... [PODS=60] [SECONDS=60] [WORKERS=16] [MIRROR_CONTAINER=name [MIRROR_BREAK_DATA=/fuseki]] [OUT=file.json]
 *        node scripts/proof-triplestore-mirror.js
 */
const { execFile } = require('child_process');
const { promisify } = require('util');
const fs = require('fs');
const { ServiceBroker } = require('moleculer');
const { TripleStoreService } = require('@semapps/triplestore');
const { TriplestoreMirrorMixin } = require('../mixins/triplestore-mirror.mts');
const { createStoreClient, parseNQuads, fingerprint, sameFingerprint } = require('../utils/triplestore-mirror.mts');

const docker = (...args) => promisify(execFile)('docker', args);
const env = name => {
  if (!process.env[name]) throw new Error(`${name} is required`);
  return process.env[name];
};
const PRIMARY = { url: env('PRIMARY_URL'), user: 'admin', password: env('PRIMARY_PASSWORD') };
const MIRROR = { url: env('MIRROR_URL'), user: 'admin', password: env('MIRROR_PASSWORD') };
const PODS = Number(process.env.PODS || 60);
const SECONDS = Number(process.env.SECONDS || 60);
const WORKERS = Number(process.env.WORKERS || 16);
const MIRROR_CONTAINER = process.env.MIRROR_CONTAINER;
const MIRROR_BREAK_DATA = process.env.MIRROR_BREAK_DATA || '';

const BASE = 'http://localhost:3000';
const WEBACL = 'http://semapps.org/webacl';
const MIRROR_GRAPH = 'http://semapps.org/mirror';
const P = {
  as: 'https://www.w3.org/ns/activitystreams#',
  ldp: 'http://www.w3.org/ns/ldp#',
  acl: 'http://www.w3.org/ns/auth/acl#',
  vcard: 'http://www.w3.org/2006/vcard/ns#',
  xsd: 'http://www.w3.org/2001/XMLSchema#'
};
const PREFIXES = Object.entries(P)
  .map(([k, v]) => `PREFIX ${k}: <${v}>`)
  .join('\n');

const primaryStore = createStoreClient(PRIMARY);
const mirrorStore = createStoreClient(MIRROR);
const rand = n => Math.floor(Math.random() * n);
const pick = list => list[rand(list.length)];
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const escape = s => s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');

// --- Data shaped like SemApps' --------------------------------------------------------------------------------

const container = pod => `${BASE}/${pod}/data/as/note`;
let serial = 0;
const noteInsert = pod => {
  serial += 1;
  const s = `<${container(pod)}/${serial}-${rand(1e9)}>`;
  const text = escape(pick(['Café crème', 'Ünïcödé "quoted"', 'line\nbreak', 'plain words', '日本語のテキスト']));
  return `${PREFIXES}
INSERT DATA {
  <${container(pod)}> ldp:contains ${s} .
  ${s} a as:Note ; as:content "${text}"@${pick(['en', 'FR', 'ja'])} ; as:published "2026-12-05T${String(rand(24)).padStart(2, '0')}:00:00Z"^^xsd:dateTime ;
    as:likes ${rand(1000)} ; as:tag <${BASE}/${pod}/data/tags/${rand(5)}> ;
    as:location [ a as:Place ; as:name "Place ${rand(50)}" ; vcard:hasGeo [ vcard:latitude "48.${rand(9999)}" ; vcard:longitude "2.${rand(9999)}" ] ] .
  GRAPH <${WEBACL}> { <${BASE}/${pod}/_acl/${serial}#Read> a acl:Authorization ; acl:accessTo ${s} ; acl:mode acl:Read ; acl:agentClass <http://xmlns.com/foaf/0.1/Agent> . }
}`;
};
const somePodNote = async (broker, pod) => {
  const rows = await broker.call('triplestore.query', {
    dataset: pod,
    webId: 'system',
    query: `${PREFIXES} SELECT ?s WHERE { <${container(pod)}> ldp:contains ?s } LIMIT 20`
  });
  return rows.length ? pick(rows).s.value : null;
};

// SemApps' resource delete shape (blank nodes two levels down), its patch, and other updates it sends
const writes = {
  insert: async (broker, pod) =>
    broker.call('triplestore.update', { dataset: pod, webId: 'system', query: noteInsert(pod) }),
  patch: async (broker, pod) => {
    const s = await somePodNote(broker, pod);
    if (!s) return null;
    return broker.call('triplestore.update', {
      dataset: pod,
      webId: 'system',
      query: `${PREFIXES} DELETE { <${s}> as:content ?c } INSERT { <${s}> as:content "edited ${rand(1e6)}"@en } WHERE { <${s}> as:content ?c }`
    });
  },
  delete: async (broker, pod) => {
    const s = await somePodNote(broker, pod);
    if (!s) return null;
    return broker.call('triplestore.update', {
      dataset: pod,
      webId: 'system',
      query: `${PREFIXES} DELETE { ?s1 ?p1 ?o1 . ?o1 ?p2 ?o2 . ?o2 ?p3 ?o3 . } WHERE { BIND(<${s}> AS ?s1) . ?s1 ?p1 ?o1 . OPTIONAL { FILTER(isBLANK(?o1)) ?o1 ?p2 ?o2 . OPTIONAL { FILTER(isBLANK(?o2)) ?o2 ?p3 ?o3 } } } ;
DELETE WHERE { <${container(pod)}> ldp:contains <${s}> } ;
DELETE WHERE { GRAPH <${WEBACL}> { ?a acl:accessTo <${s}> ; ?ap ?ao } }`
    });
  },
  insertTriples: async (broker, pod) =>
    broker.call('triplestore.insert', {
      dataset: pod,
      webId: 'system',
      graphName: MIRROR_GRAPH,
      resource: `<https://remote.example/${pod}/${rand(1e6)}> <${P.as}name> "mirrored ${rand(1e6)}" .`
    }),
  clearMirrorGraph: async (broker, pod) =>
    broker.call('triplestore.update', {
      dataset: pod,
      webId: 'system',
      query: `CLEAR SILENT GRAPH <${MIRROR_GRAPH}> ; INSERT DATA { GRAPH <${MIRROR_GRAPH}> { <urn:marker> <urn:at> "${Date.now()}" } }`
    }),
  orphans: async (broker, pod) => broker.call('triplestore.deleteOrphanBlankNodes', { dataset: pod })
};
const WRITE_MIX = [
  ...Array(8).fill('insert'),
  ...Array(4).fill('patch'),
  ...Array(3).fill('delete'),
  ...Array(2).fill('insertTriples'),
  'clearMirrorGraph',
  'orphans'
];

const reads = [
  pod =>
    `${PREFIXES} SELECT DISTINCT ?s1 WHERE { <${container(pod)}> ldp:contains ?s1 . ?s1 as:published ?d } ORDER BY DESC(?d) ?s1 LIMIT 10`,
  pod => `${PREFIXES} SELECT (COUNT(DISTINCT ?s) AS ?c) WHERE { <${container(pod)}> ldp:contains ?s }`,
  pod =>
    `${PREFIXES} CONSTRUCT { ?s1 ?p1 ?o1 . ?o1 ?p2 ?o2 . ?o2 ?p3 ?o3 } WHERE { <${container(pod)}> ldp:contains ?s1 . ?s1 ?p1 ?o1 . OPTIONAL { FILTER(isBLANK(?o1)) ?o1 ?p2 ?o2 . OPTIONAL { FILTER(isBLANK(?o2)) ?o2 ?p3 ?o3 } } }`,
  pod => `${PREFIXES} ASK WHERE { GRAPH <${WEBACL}> { ?a acl:mode acl:Read } }`,
  pod =>
    `${PREFIXES} SELECT ?s1 WHERE { <${container(pod)}> ldp:contains ?s1 . ?s1 as:content ?v . FILTER(REGEX(STR(?v), "[cç]af[eéèêë]", "i")) }`,
  pod => `${PREFIXES} SELECT ?n WHERE { ?n a as:Note ; as:location ?l . ?l as:name ?name } ORDER BY ?n`
];

// --- Pods ------------------------------------------------------------------------------------------------------

const podNames = Array.from({ length: PODS }, (_, i) => `mirror-p${i}`);
// The Pod whose dataset is broken on the mirror. Left out of the traffic, which could delete it.
const BROKEN_POD = 'mirror-broken';
// From another container on the stopped one's volumes: Fuseki must not have the files open
const breakMirrorDataset = async () => {
  const { stdout } = await docker('inspect', '--format', '{{.Config.Image}}', MIRROR_CONTAINER);
  const script = [
    `cd "${MIRROR_BREAK_DATA}/databases/${BROKEN_POD}/Data-0001"`,
    'for f in *.idn *.dat; do n=$(wc -c < "$f"); truncate -s 0 "$f"; truncate -s "$n" "$f"; done',
    'ls -ln'
  ].join(' && ');
  await docker(
    ...['run', '--rm', '--user', '0', '--volumes-from', MIRROR_CONTAINER, '--entrypoint', 'sh'],
    ...[stdout.trim(), '-c', script]
  );
  console.log(`zeroed the storage of ${BROKEN_POD} on ${MIRROR_CONTAINER}`);
};
const createPrimaryPod = async name => {
  await primaryStore.delete(name);
  await primaryStore.create(name);
  for (let i = 0; i < 100 && !(await primaryStore.exists(name)); i++) await sleep(50);
};
// The marker every Pod gets at creation, after the mirror has registered it (services/core/dataset-provisioning.mts)
const bootstrap = (broker, name) =>
  broker.call('triplestore.update', {
    dataset: name,
    webId: 'system',
    query: `INSERT DATA { GRAPH <${WEBACL}> { <urn:semapps:dataset-bootstrap:${name}> <urn:semapps:bootstrapAt> "x" } GRAPH <${MIRROR_GRAPH}> { <urn:semapps:dataset-bootstrap:${name}> <urn:semapps:bootstrapAt> "x" } }`
  });

const startBroker = async mirror => {
  const broker = new ServiceBroker({
    nodeID: `mirror-proof-${mirror ? 'on' : 'off'}`,
    logger: { type: 'Console', options: { level: process.env.LOG_LEVEL || 'warn' } }
  });
  broker.createService({ name: 'jsonld.parser', actions: { toRDF: () => '' } });
  broker.createService({
    mixins: [TripleStoreService, TriplestoreMirrorMixin],
    settings: {
      ...PRIMARY,
      mirror: mirror
        ? {
            ...MIRROR,
            readSample: 0.25,
            copyOnStart: true,
            copyConcurrency: 4,
            sweepIntervalMs: 2000,
            summaryIntervalMs: 15000,
            timeoutMs: 5000,
            maxConcurrentReadChecks: 8
          }
        : null
    }
  });
  await broker.start();
  return broker;
};

const percentile = (values, p) => {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  return +sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))].toFixed(1);
};

// Concurrent writes and reads on the live Pods; creates and deletes Pods along the way when asked to
const traffic = async (broker, { seconds, live, lifecycle, onTick }) => {
  const latency = { write: [], read: [] };
  const counts = { writes: 0, reads: 0, created: 0, deleted: 0, errors: 0 };
  const deleted = [];
  const end = Date.now() + seconds * 1000;
  let n = 0;
  await Promise.all(
    Array.from({ length: WORKERS }, async () => {
      while (Date.now() < end) {
        n += 1;
        if (onTick) await onTick(n);
        const pod = pick(live);
        try {
          if (lifecycle && n % 1500 === 0) {
            // A new Pod, as dataset-provisioning creates one
            const name = `mirror-new${n}`;
            await createPrimaryPod(name);
            await broker.call('triplestore.mirror.datasetCreated', { dataset: name });
            await bootstrap(broker, name);
            live.push(name);
            counts.created += 1;
          } else if (lifecycle && n % 2300 === 0 && live.length > PODS / 2) {
            // A Pod deleted, as services/core/triplestore.mts deletes one
            const name = live.splice(rand(live.length), 1)[0];
            deleted.push(name);
            // As services/core/triplestore.mts deletes a Pod: on the primary and the mirror, under the Pod's lock.
            // Fuseki refuses while a read of the Pod is open, so retry as the deletion job does.
            const { mirror } = broker.getLocalService('triplestore');
            for (let attempt = 1; ; attempt++) {
              try {
                await mirror.deleted(name, () => primaryStore.delete(name));
                break;
              } catch (error) {
                if (attempt === 5) throw error;
                await sleep(1000);
              }
            }
            counts.deleted += 1;
          } else if (Math.random() < 0.5) {
            const t = performance.now();
            await writes[pick(WRITE_MIX)](broker, pod);
            latency.write.push(performance.now() - t);
            counts.writes += 1;
          } else {
            const t = performance.now();
            await broker.call('triplestore.query', { dataset: pod, webId: 'system', query: pick(reads)(pod) });
            latency.read.push(performance.now() - t);
            counts.reads += 1;
          }
        } catch (error) {
          // A Pod deleted by another worker a moment ago
          if (!deleted.includes(pod)) {
            counts.errors += 1;
            console.error(`traffic error on ${pod}: ${error.message.slice(0, 300)}`);
          }
        }
      }
    })
  );
  return {
    ...counts,
    writeP50ms: percentile(latency.write, 0.5),
    writeP95ms: percentile(latency.write, 0.95),
    readP50ms: percentile(latency.read, 0.5),
    readP95ms: percentile(latency.read, 0.95)
  };
};

const main = async () => {
  const report = { pods: PODS, seconds: SECONDS, workers: WORKERS };

  // 1. Pods that predate the mirror, filled on the primary only
  for (const name of await primaryStore.list()) if (name.startsWith('mirror-')) await primaryStore.delete(name);
  for (const name of await mirrorStore.list()) if (name.startsWith('mirror-')) await mirrorStore.delete(name);
  const initialPods = MIRROR_BREAK_DATA ? [...podNames, BROKEN_POD] : podNames;
  for (const name of initialPods) await createPrimaryPod(name);
  const off = await startBroker(false);
  for (const name of initialPods) {
    await bootstrap(off, name);
    for (let i = 0; i < 20; i++) await writes.insert(off, name);
  }

  // 2. The same traffic without the mirror, for its cost
  report.withoutMirror = await traffic(off, { seconds: Math.max(10, SECONDS / 3), live: [...podNames] });
  await off.stop();

  // 3. The mirror on, copying the Pods while traffic writes to them
  const broker = await startBroker(true);
  let restarted = false;
  let restartTask;
  const live = [...podNames];
  const restartAt = Date.now() + SECONDS * 400;
  report.withMirror = await traffic(broker, {
    seconds: SECONDS,
    live,
    lifecycle: true,
    onTick: async () => {
      if (MIRROR_CONTAINER && !restarted && Date.now() > restartAt) {
        restarted = true;
        // Without blocking: traffic keeps running while the mirror is down for a few seconds
        restartTask = (async () => {
          console.log(`stopping ${MIRROR_CONTAINER} for 5 s mid-run`);
          await docker('stop', '--timeout', '1', MIRROR_CONTAINER);
          if (MIRROR_BREAK_DATA) {
            await breakMirrorDataset();
            // Fails on the mirror, which is down, so the mirror copies the Pod again once it is back
            await writes.insert(broker, BROKEN_POD);
          }
          await sleep(5000);
          await docker('start', MIRROR_CONTAINER);
          console.log(`${MIRROR_CONTAINER} started again`);
        })();
        // Attach a handler immediately, but propagate the failure when
        // the traffic phase finishes instead of silently continuing.
        restartTask.catch(() => {});
      }
    }
  });
  if (restartTask) await restartTask;
  report.mirrorRestarted = restarted;

  // Every queued mirrored write finished, then the sweep repairs what failed
  for (const name of live) await broker.call('triplestore.mirror.settle', { dataset: name });
  let status;
  for (let i = 0; i < 90; i++) {
    // Every Pod not in sync now, without waiting out the back-off of copies that failed while the mirror was down
    await broker.call('triplestore.mirror.copyAll');
    status = await broker.call('triplestore.mirror.status');
    if (!status.notSynced.length) break;
    await sleep(1000);
  }
  report.mirror = status;
  await broker.stop();

  // 4. Every Pod read back from both stores and compared, independently of the mirror's own checks
  const primaryList = (await primaryStore.list()).filter(n => n.startsWith('mirror-'));
  const mirrorList = (await mirrorStore.list()).filter(n => n.startsWith('mirror-'));
  const mismatched = [];
  let quads = 0;
  for (const name of primaryList) {
    const a = fingerprint(parseNQuads(await primaryStore.dump(name)));
    const b = (await mirrorStore.exists(name)) ? fingerprint(parseNQuads(await mirrorStore.dump(name))) : null;
    quads += a.total;
    if (!b || !sameFingerprint(a, b)) mismatched.push(name);
  }
  const extra = mirrorList.filter(n => !primaryList.includes(n));
  report.verification = { pods: primaryList.length, quads, mismatched, extraOnMirror: extra };
  console.log(JSON.stringify(report, null, 2));
  if (process.env.OUT) fs.writeFileSync(process.env.OUT, JSON.stringify(report));

  const failures = [];
  if (mismatched.length) failures.push(`${mismatched.length} Pods differ between the stores`);
  if (extra.length) failures.push(`${extra.length} deleted Pods are still on the mirror`);
  if (status.readsDifferent) failures.push(`${status.readsDifferent} compared reads differed`);
  if (status.notSynced.length) failures.push(`${status.notSynced.length} Pods never got in sync`);
  if (status.readsCompared < 100) failures.push(`only ${status.readsCompared} reads were compared`);
  if (status.writesMirrored < 100) failures.push(`only ${status.writesMirrored} writes were mirrored`);
  if (!report.withMirror.created || !report.withMirror.deleted) failures.push('no Pod was created or deleted mid-run');
  if (report.withMirror.errors || report.withoutMirror.errors) failures.push('requests to the primary failed');
  if (MIRROR_CONTAINER && !restarted) failures.push('the mirror was not restarted');
  // The restart must have made mirrored writes fail, or the repair path went untested
  if (MIRROR_CONTAINER && !status.writesFailed) failures.push('no mirrored write failed while the mirror was down');
  if (MIRROR_BREAK_DATA && !status.recreated) failures.push('the broken dataset was not made again on the mirror');
  if (failures.length) {
    console.error(`FAILED: ${failures.join('; ')}`);
    process.exit(1);
  }
  console.log(`OK: ${primaryList.length} Pods (${quads} quads) identical on both stores`);
};

main().catch(error => {
  console.error(error);
  process.exit(1);
});
