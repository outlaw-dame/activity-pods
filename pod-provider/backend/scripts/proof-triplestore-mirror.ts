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
 * 4. With traffic stopped, every Pod is read back from both stores and compared quad for quad.
 *
 * Fails unless every Pod is identical on both stores, no compared read differed, and the Pods deleted during the run
 * are gone from the mirror.
 *
 * Usage: PRIMARY_URL=http://127.0.0.1:3040/ PRIMARY_PASSWORD=... MIRROR_URL=http://127.0.0.1:3041/
 *        MIRROR_PASSWORD=... [PODS=60] [SECONDS=60] [WORKERS=16] [MIRROR_CONTAINER=name] [OUT=file.json]
 *        node scripts/proof-triplestore-mirror.ts
 */
const { execFile } = require('child_process');
const { promisify } = require('util');
const fs = require('fs');
const assert = require('node:assert/strict');
const { ServiceBroker } = require('moleculer');
const { TripleStoreService } = require('@semapps/triplestore');
const { TriplestoreMirrorMixin } = require('../mixins/triplestore-mirror.mts');
const { createStoreClient, parseNQuads, fingerprint, sameFingerprint } = require('../utils/triplestore-mirror.mts');

/** The mirror the TriplestoreMirrorMixin attaches to the triplestore service. */
interface Mirror {
  sweep(): Promise<unknown>;
  deleted(dataset: string, remove: () => Promise<unknown>): Promise<unknown>;
  status(): { busyPods: number };
}
/** The broker methods these proof steps use; every broker here is a real Moleculer broker. */
interface Broker {
  call(action: string, params?: object): Promise<unknown>;
  getLocalService(name: string): { mirror: Mirror };
  stop(): Promise<void>;
}
/** Sweep admission control for one broker's mirror, see trackMirrorSweeps(). */
interface SweepDrain {
  close(): Promise<unknown>[];
  status(): { pending: number; admissions: number };
}
/** A container mount, as `docker inspect` reports it. */
interface DockerMount {
  Source: string;
  Destination: string;
  Type?: string;
  RW?: boolean;
}
interface Report {
  pods: number;
  seconds: number;
  workers: number;
  withoutMirror?: Awaited<ReturnType<typeof traffic>>;
  withMirror?: Awaited<ReturnType<typeof traffic>>;
  mirrorRestarted?: boolean;
  configuredFusekiGracefulStop?: Awaited<ReturnType<typeof stopFusekiGracefully>>;
  mirror?: unknown;
  mirrorBrokerDrain?: Awaited<ReturnType<typeof stopMirrorBrokerAndDrain>>;
  verification?: Awaited<ReturnType<typeof compareStores>>['verification'];
  forcedDefaultFusekiRebuild?: Awaited<ReturnType<typeof proveForcedFusekiRebuild>>;
}

const execFileAsync = promisify(execFile);
// MIRROR_CONTAINER may be unset; every step that passes it here runs only when it is set.
const docker = (...args: (string | undefined)[]) => execFileAsync('docker', args);
const env = (name: string) => {
  if (!process.env[name]) throw new Error(`${name} is required`);
  return process.env[name];
};
const PRIMARY = { url: env('PRIMARY_URL'), user: 'admin', password: env('PRIMARY_PASSWORD') };
const MIRROR = { url: env('MIRROR_URL'), user: 'admin', password: env('MIRROR_PASSWORD') };
const PODS = Number(process.env.PODS || 60);
const SECONDS = Number(process.env.SECONDS || 60);
const WORKERS = Number(process.env.WORKERS || 16);
const MIRROR_CONTAINER = process.env.MIRROR_CONTAINER;
const FUSEKI_GRACEFUL = process.env.MIRROR_FIXTURE_ENGINE === 'fuseki';
const FORCE_REBUILD = process.env.MIRROR_FORCE_REBUILD_PROOF === '1';
const FUSEKI_JETTY_CONFIG = '/mirror-proof/jetty-graceful.xml';
const PRIMARY_CONTAINER = 'mirror-primary';
const QUARANTINE_CONTAINER = 'mirror-target-quarantine';
const ORIGINAL_MIRROR_VOLUME = '/tmp/mirror-target';
const PRIMARY_VOLUME = '/tmp/mirror-primary';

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
const rand = (n: number) => Math.floor(Math.random() * n);
const pick = <T>(list: T[]) => list[rand(list.length)]!;
const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
const escape = (s: string) => s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');

// --- Data shaped like SemApps' --------------------------------------------------------------------------------

const container = (pod: string) => `${BASE}/${pod}/data/as/note`;
let serial = 0;
const noteInsert = (pod: string) => {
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
const somePodNote = async (broker: Broker, pod: string) => {
  const rows = (await broker.call('triplestore.query', {
    dataset: pod,
    webId: 'system',
    query: `${PREFIXES} SELECT ?s WHERE { <${container(pod)}> ldp:contains ?s } LIMIT 20`
  })) as { s: { value: string } }[];
  return rows.length ? pick(rows).s.value : null;
};

// SemApps' resource delete shape (blank nodes two levels down), its patch, and other updates it sends
const writes = {
  insert: async (broker: Broker, pod: string) =>
    broker.call('triplestore.update', { dataset: pod, webId: 'system', query: noteInsert(pod) }),
  patch: async (broker: Broker, pod: string) => {
    const s = await somePodNote(broker, pod);
    if (!s) return null;
    return broker.call('triplestore.update', {
      dataset: pod,
      webId: 'system',
      query: `${PREFIXES} DELETE { <${s}> as:content ?c } INSERT { <${s}> as:content "edited ${rand(1e6)}"@en } WHERE { <${s}> as:content ?c }`
    });
  },
  delete: async (broker: Broker, pod: string) => {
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
  insertTriples: async (broker: Broker, pod: string) =>
    broker.call('triplestore.insert', {
      dataset: pod,
      webId: 'system',
      graphName: MIRROR_GRAPH,
      resource: `<https://remote.example/${pod}/${rand(1e6)}> <${P.as}name> "mirrored ${rand(1e6)}" .`
    }),
  clearMirrorGraph: async (broker: Broker, pod: string) =>
    broker.call('triplestore.update', {
      dataset: pod,
      webId: 'system',
      query: `CLEAR SILENT GRAPH <${MIRROR_GRAPH}> ; INSERT DATA { GRAPH <${MIRROR_GRAPH}> { <urn:marker> <urn:at> "${Date.now()}" } }`
    }),
  orphans: async (broker: Broker, pod: string) => broker.call('triplestore.deleteOrphanBlankNodes', { dataset: pod })
};
const WRITE_MIX: (keyof typeof writes)[] = [
  ...Array(8).fill('insert'),
  ...Array(4).fill('patch'),
  ...Array(3).fill('delete'),
  ...Array(2).fill('insertTriples'),
  'clearMirrorGraph',
  'orphans'
];

const reads = [
  (pod: string) =>
    `${PREFIXES} SELECT DISTINCT ?s1 WHERE { <${container(pod)}> ldp:contains ?s1 . ?s1 as:published ?d } ORDER BY DESC(?d) ?s1 LIMIT 10`,
  (pod: string) => `${PREFIXES} SELECT (COUNT(DISTINCT ?s) AS ?c) WHERE { <${container(pod)}> ldp:contains ?s }`,
  (pod: string) =>
    `${PREFIXES} CONSTRUCT { ?s1 ?p1 ?o1 . ?o1 ?p2 ?o2 . ?o2 ?p3 ?o3 } WHERE { <${container(pod)}> ldp:contains ?s1 . ?s1 ?p1 ?o1 . OPTIONAL { FILTER(isBLANK(?o1)) ?o1 ?p2 ?o2 . OPTIONAL { FILTER(isBLANK(?o2)) ?o2 ?p3 ?o3 } } }`,
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- every query takes the Pod; this one does not use it
  (pod: string) => `${PREFIXES} ASK WHERE { GRAPH <${WEBACL}> { ?a acl:mode acl:Read } }`,
  (pod: string) =>
    `${PREFIXES} SELECT ?s1 WHERE { <${container(pod)}> ldp:contains ?s1 . ?s1 as:content ?v . FILTER(REGEX(STR(?v), "[cç]af[eéèêë]", "i")) }`,
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- every query takes the Pod; this one does not use it
  (pod: string) => `${PREFIXES} SELECT ?n WHERE { ?n a as:Note ; as:location ?l . ?l as:name ?name } ORDER BY ?n`
];

// --- Pods ------------------------------------------------------------------------------------------------------

const podNames = Array.from({ length: PODS }, (_, i) => `mirror-p${i}`);
const createPrimaryPod = async (name: string) => {
  await primaryStore.delete(name);
  await primaryStore.create(name);
  for (let i = 0; i < 100 && !(await primaryStore.exists(name)); i++) await sleep(50);
};
// The marker every Pod gets at creation, after the mirror has registered it (services/core/dataset-provisioning.mts)
const bootstrap = (broker: Broker, name: string) =>
  broker.call('triplestore.update', {
    dataset: name,
    webId: 'system',
    query: `INSERT DATA { GRAPH <${WEBACL}> { <urn:semapps:dataset-bootstrap:${name}> <urn:semapps:bootstrapAt> "x" } GRAPH <${MIRROR_GRAPH}> { <urn:semapps:dataset-bootstrap:${name}> <urn:semapps:bootstrapAt> "x" } }`
  });

// The proof hosts multiple brokers in one Node process. Observe actual
// scheduled sweep promises so the old broker cannot touch a new target after
// its shutdown. No production mirror method or timer cadence is changed.
const mirrorSweepDrains = new WeakMap<Broker, SweepDrain>();
const trackMirrorSweeps = (broker: Broker) => {
  const { mirror } = broker.getLocalService('triplestore');
  const sweep = mirror.sweep;
  const pending = new Set<Promise<unknown>>();
  let closed = false;
  let admissions = 0;
  mirror.sweep = () => {
    // A timer may fire while broker.stop() is still clearing timers.
    // Do not admit another sweep after shutdown admission has closed.
    if (closed) return Promise.resolve();
    admissions += 1;
    const task = sweep();
    if (!pending.has(task)) {
      pending.add(task);
      const untrack = () => pending.delete(task);
      task.then(untrack, untrack);
    }
    return task;
  };
  mirrorSweepDrains.set(broker, {
    close() {
      closed = true;
      return [...pending];
    },
    status: () => ({ pending: pending.size, admissions })
  });
};

const startBroker = async (mirror: boolean) => {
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
  if (mirror) trackMirrorSweeps(broker);
  await broker.start();
  return broker;
};

const percentile = (values: number[], p: number) => {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  return +sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))]!.toFixed(1);
};

// Concurrent writes and reads on the live Pods; creates and deletes Pods along the way when asked to
const traffic = async (
  broker: Broker,
  {
    seconds,
    live,
    lifecycle,
    onTick
  }: { seconds: number; live: string[]; lifecycle?: boolean; onTick?: (n: number) => Promise<void> }
) => {
  const latency = { write: [] as number[], read: [] as number[] };
  const counts = { writes: 0, reads: 0, created: 0, deleted: 0, errors: 0 };
  const deleted: string[] = [];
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
            const name = live.splice(rand(live.length), 1)[0]!;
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
            console.error(`traffic error on ${pod}: ${(error as Error).message.slice(0, 300)}`);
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

/** Read only the specific non-secret Docker metadata required by the proof. */
const inspect = async (container: string | undefined, format: string) =>
  (await docker('inspect', '--format', format, container)).stdout.trim();

/** Guard the CI-only container/process operations against targeting any other store. */
async function proofContainers() {
  const run = process.env.GITHUB_RUN_ID;
  if (
    !run ||
    !/^\d+$/.test(run) ||
    MIRROR_CONTAINER !== 'mirror-target' ||
    PRIMARY.url !== 'http://127.0.0.1:3040/' ||
    MIRROR.url !== 'http://127.0.0.1:3041/'
  )
    throw new Error('Fuseki shutdown/rebuild requires the labeled, disposable CI mirror pair');
  for (const [name, role] of [
    [PRIMARY_CONTAINER, 'primary'],
    [MIRROR_CONTAINER, 'target']
  ]) {
    const actualRole = await inspect(name, '{{index .Config.Labels "io.papel.mirror-proof.role"}}');
    const actualRun = await inspect(name, '{{index .Config.Labels "io.papel.mirror-proof.run"}}');
    assert.equal(actualRole, role);
    assert.equal(actualRun, run);
  }
  const primaryID = await inspect(PRIMARY_CONTAINER, '{{.Id}}');
  const targetID = await inspect(MIRROR_CONTAINER, '{{.Id}}');
  assert.notEqual(primaryID, targetID);
  const primaryMounts = JSON.parse(await inspect(PRIMARY_CONTAINER, '{{json .Mounts}}'));
  const targetMounts = JSON.parse(await inspect(MIRROR_CONTAINER, '{{json .Mounts}}'));
  assert(primaryMounts.some((mount: DockerMount) => mount.Source === PRIMARY_VOLUME && mount.Destination === '/data'));
  assert(!targetMounts.some((mount: DockerMount) => mount.Source === PRIMARY_VOLUME));
  const data = targetMounts.find((mount: DockerMount) => mount.Destination === '/fuseki' && mount.Type === 'bind');
  assert(
    data && (data.Source === ORIGINAL_MIRROR_VOLUME || data.Source.startsWith(`${ORIGINAL_MIRROR_VOLUME}-rebuild-`))
  );
  assert.notEqual(data.Source, PRIMARY_VOLUME);
  return { primaryID, targetID, image: await inspect(MIRROR_CONTAINER, '{{.Image}}'), targetVolume: data.Source };
}

// The pinned vendor entrypoint supervises the Java child with a shell wait
// and does not forward signals to it. Enumerate /proc inside the disposable
// container to identify exactly one Java process by the actual Java main
// class; never signal PID1, a matching shell command, or the primary here.
const FUSEKI_PROCESS = String.raw`set -eu
count=0
pid=
for proc in /proc/[0-9]*; do
  comm=$(cat "$proc/comm" 2>/dev/null || true)
  [ "$comm" = java ] || continue
  if tr '\000' '\n' < "$proc/cmdline" | grep -Fxq 'org.apache.jena.fuseki.cmd.FusekiCmd'; then
    count=$((count+1))
    pid=$(basename "$proc")
  fi
done
[ "$count" -eq 1 ] && [ "$pid" -gt 1 ]
ppid=$(awk '/^PPid:/{print $2}' "/proc/$pid/status")
pid1=$(basename "$(readlink /proc/1/exe)")
tr '\000' '\n' < /proc/1/cmdline | grep -Fxq '/docker-entrypoint.sh'
printf '%s|%s|%s\n' "$pid1" "$pid" "$ppid"
if [ "$1" = term ]; then kill -TERM "$pid"; fi
`;

/** Positive process identity evidence, optionally delivering TERM to the exact JVM. */
async function fusekiProcess(terminate = false) {
  await proofContainers();
  const { stdout } = await docker(
    'exec',
    MIRROR_CONTAINER,
    'sh',
    '-ec',
    FUSEKI_PROCESS,
    'fuseki-proof',
    terminate ? 'term' : 'inspect'
  );
  const [pid1, pid, parent] = stdout.trim().split('|');
  const result = { pid1, javaPid: Number(pid), javaParentPid: Number(parent) };
  assert.match(result.pid1, /^(bash|sh)$/);
  assert(Number.isInteger(result.javaPid) && result.javaPid > 1);
  assert.equal(result.javaParentPid, 1);
  return result;
}

/** Wait for the container itself to exit without silently sending any escalation signal. */
async function waitForContainerExit(timeoutMs: number) {
  const { stdout } = await execFileAsync('docker', ['wait', MIRROR_CONTAINER], { timeout: timeoutMs });
  const state = JSON.parse(await inspect(MIRROR_CONTAINER, '{{json .State}}'));
  assert.equal(state.Running, false);
  assert.equal(state.OOMKilled, false);
  assert.equal(Number(stdout.trim()), state.ExitCode);
  return state.ExitCode;
}

/** Verify the mounted test-only Jetty configuration was loaded by the exact container. */
async function verifyConfiguredFuseki(checkStartup = false) {
  await proofContainers();
  const cmd = JSON.parse(await inspect(MIRROR_CONTAINER, '{{json .Config.Cmd}}'));
  assert(cmd.includes(`--jetty-config=${FUSEKI_JETTY_CONFIG}`));
  const mounts = JSON.parse(await inspect(MIRROR_CONTAINER, '{{json .Mounts}}'));
  assert(mounts.some((mount: DockerMount) => mount.Destination === FUSEKI_JETTY_CONFIG && mount.RW === false));
  assert(
    mounts.some((mount: DockerMount) => mount.Destination === '/jena-fuseki/log4j2.properties' && mount.RW === false)
  );
  const xml = await docker('exec', MIRROR_CONTAINER, 'cat', FUSEKI_JETTY_CONFIG);
  assert(xml.stdout.includes('<Set name="stopAtShutdown">true</Set>'));
  assert(xml.stdout.includes('<Set name="stopTimeout">20000</Set>'));
  if (checkStartup) {
    const log = await docker('logs', '--tail', '500', MIRROR_CONTAINER);
    assert((log.stdout + log.stderr).includes(`Jetty server config file = ${FUSEKI_JETTY_CONFIG}`));
  }
}

/**
 * Verify the explicit graceful Jetty variant, deliver TERM to the JVM rather
 * than the stock shell wrapper, then wait for actual shutdown. Timeout is a
 * failure, not permission to force-kill and call it graceful.
 */
async function stopFusekiGracefully() {
  const before = await proofContainers();
  await verifyConfiguredFuseki();
  const started = Date.now();
  const signal = await fusekiProcess(true);
  const exitCode = await waitForContainerExit(30000);
  assert([0, 143].includes(exitCode), `non-graceful Fuseki termination: ${exitCode}`);
  // The test-only logger differs from the image default only in Jetty's INFO
  // level, so the actual connector and webapp stop events are observable.
  const log = await docker('logs', '--since', new Date(started).toISOString(), MIRROR_CONTAINER);
  const shutdownLog = log.stdout + log.stderr;
  const connectorStopped = /Stopped .*ServerConnector@/.test(shutdownLog);
  const webappStopped = /Stopped .*WebAppContext@/.test(shutdownLog);
  assert(connectorStopped && webappStopped, 'positive Jetty connector/webapp shutdown logs are missing');
  const after = await proofContainers();
  assert.equal(after.primaryID, before.primaryID);
  assert.equal(after.targetID, before.targetID);
  assert.equal(after.targetVolume, before.targetVolume);
  const evidence = {
    ...signal,
    signal: 'TERM to JVM',
    configuredJettyShutdown: true,
    connectorStopped,
    webappStopped,
    forcedKill: false,
    exitCode,
    ms: Date.now() - started
  };
  console.log(`verified Fuseki JVM stop ${JSON.stringify(evidence)}`);
  return evidence;
}

/** Compare all fixture datasets independently of the mirror's own counters. */
async function compareStores() {
  const primaryList: string[] = (await primaryStore.list()).filter((n: string) => n.startsWith('mirror-')).sort();
  const mirrorList: string[] = (await mirrorStore.list()).filter((n: string) => n.startsWith('mirror-')).sort();
  const mismatched: string[] = [];
  let quads = 0;
  for (const name of primaryList) {
    // eslint-disable-next-line no-await-in-loop -- bounded sequential verification, no parallel full dumps
    const a = fingerprint(parseNQuads(await primaryStore.dump(name)));
    // eslint-disable-next-line no-await-in-loop -- read the corresponding target snapshot
    const b = (await mirrorStore.exists(name)) ? fingerprint(parseNQuads(await mirrorStore.dump(name))) : null;
    quads += a.total;
    if (!b || !sameFingerprint(a, b)) mismatched.push(name);
  }
  const extraOnMirror = mirrorList.filter(n => !primaryList.includes(n));
  return { primaryList, verification: { pods: primaryList.length, quads, mismatched, extraOnMirror } };
}

/** Wait until the fresh or restarted fixture store responds to its authenticated dataset inventory. */
async function waitForMirror() {
  const deadline = Date.now() + 120000;
  while (Date.now() < deadline) {
    try {
      // eslint-disable-next-line no-await-in-loop -- startup readiness, not a write retry
      return await mirrorStore.list();
    } catch {
      // eslint-disable-next-line no-await-in-loop -- bounded readiness poll
      await sleep(1000);
    }
  }
  throw new Error('Mirror fixture did not become ready');
}

/** Start the exact same immutable local image with stock CMD and a specified disposable bind volume. */
async function startStockFuseki(image: string, volume: string) {
  assert(process.env.GITHUB_RUN_ID && /^\d+$/.test(process.env.GITHUB_RUN_ID));
  assert(volume === ORIGINAL_MIRROR_VOLUME || volume.startsWith(`${ORIGINAL_MIRROR_VOLUME}-rebuild-`));
  assert(fs.existsSync(volume));
  await execFileAsync(
    'docker',
    [
      'run',
      '--detach',
      '--name',
      MIRROR_CONTAINER,
      '--ulimit',
      'nofile=1048576:1048576',
      '--label',
      'io.papel.mirror-proof.role=target',
      '--label',
      `io.papel.mirror-proof.run=${process.env.GITHUB_RUN_ID}`,
      '--env',
      'ADMIN_PASSWORD',
      '-v',
      `${volume}:/fuseki`,
      '--publish',
      '127.0.0.1:3041:3030',
      image
    ],
    { env: { ...process.env, ADMIN_PASSWORD: MIRROR.password }, timeout: 30000 }
  );
  const actual = await proofContainers();
  assert.equal(actual.image, image);
  assert.equal(actual.targetVolume, volume);
  assert.deepEqual(JSON.parse(await inspect(MIRROR_CONTAINER, '{{json .Config.Cmd}}')), ['/jena-fuseki/fuseki-server']);
  return actual;
}

/** A uniquely identified controlled write, used only on the disposable primary/target pair. */
const recoveryMarker = (n: number) =>
  `INSERT DATA { GRAPH <urn:mirror-recovery-proof> { <urn:mirror-recovery-proof:${n}> <urn:marker> "accepted" } }`;
const recoveryWrite = (broker: Broker, dataset: string, n: number) =>
  broker.call('triplestore.update', {
    dataset,
    webId: 'system',
    query: recoveryMarker(n)
  });

/** Close fixture sweep admission, stop timers, and await all actual old sweep promises. */
async function stopMirrorBrokerAndDrain(broker: Broker) {
  // Capture the actual service before Moleculer removes it; the runtime
  // stopped callback clears timers but does not await their active promises.
  // Callers already await every explicitly submitted copy/write.
  const { mirror } = broker.getLocalService('triplestore');
  const drain = mirrorSweepDrains.get(broker);
  assert(drain);
  const active = drain!.close();
  const before = drain!.status();
  const started = Date.now();
  await broker.stop();
  // Each actual sweep awaits its coalesced copyAll work. No new sweep is
  // admitted after close, and no fresh target starts until all settle.
  await Promise.all(active);
  const after = drain!.status();
  assert.equal(after.pending, 0);
  assert.equal(after.admissions, before.admissions);
  assert.equal(mirror.status().busyPods, 0, 'old mirror still holds dataset locks after drain');
  const evidence = {
    brokerStopped: true,
    sweepAdmissionClosed: true,
    pendingAtClose: active.length,
    pendingAfterDrain: after.pending,
    busyPods: mirror.status().busyPods,
    ms: Date.now() - started
  };
  console.log(`mirror broker stopped and drained ${JSON.stringify(evidence)}`);
  return evidence;
}

/** Exercise the stock image's real crash behavior separately, then rebuild a fresh target from authority. */
async function proveForcedFusekiRebuild(priorNames: string[]) {
  const configured = await proofContainers();
  assert.equal(configured.targetVolume, ORIGINAL_MIRROR_VOLUME);
  assert(priorNames.length >= 4);
  await stopFusekiGracefully();
  await docker('rm', MIRROR_CONTAINER);
  await startStockFuseki(configured.image, configured.targetVolume);
  await waitForMirror();
  const stock = await proofContainers();
  assert.equal(stock.primaryID, configured.primaryID);
  const stockBefore = await compareStores();
  assert.deepEqual(stockBefore.primaryList, priorNames);
  assert.deepEqual(stockBefore.verification.mismatched, []);
  assert.deepEqual(stockBefore.verification.extraOnMirror, []);
  const processBefore = await fusekiProcess(false);
  await docker('kill', '--signal', 'TERM', MIRROR_CONTAINER);
  await sleep(500);
  assert.deepEqual(await fusekiProcess(false), processBefore);
  await mirrorStore.list();
  console.log('stock Fuseki PID1 TERM was not forwarded to JVM');

  const [untouched, changed, deleted, outageWitness] = priorNames as [string, string, string, string];
  const untouchedBefore = fingerprint(parseNQuads(await primaryStore.dump(untouched)));
  const added = 'mirror-recovery-fresh';
  assert(!priorNames.includes(added));
  const broker = await startBroker(true);
  const markers: number[] = [];
  const submit = (n: number) => {
    markers.push(n);
    return recoveryWrite(broker, changed, n);
  };
  // Existing primary authority, real mirror copy and a bounded set of in-flight writes.
  await broker.call('triplestore.mirror.copyAll', { force: true });
  assert.deepEqual((await broker.call('triplestore.mirror.status')).notSynced, []);
  const first = submit(1);
  const inFlight = Promise.all([first, ...Array.from({ length: 19 }, (_, i) => submit(i + 2))]);
  // eslint-disable-next-line @typescript-eslint/no-empty-function -- the rejection is awaited later
  inFlight.catch(() => {});
  await first;
  assert((await broker.call('triplestore.mirror.status')).busyPods > 0, 'no in-flight mirror work at crash');
  await docker('kill', '--signal', 'KILL', MIRROR_CONTAINER);
  const exitCode = await waitForContainerExit(30000);
  assert.equal(exitCode, 137);
  await inFlight;
  // A different synced dataset guarantees an actual failed mirrored write even
  // if the already-queued writes all reached the stock target before KILL.
  await writes.insert(broker, outageWitness);
  await broker.call('triplestore.mirror.settle', { dataset: outageWitness });
  await Promise.all([21, 22, 23].map(submit));
  await createPrimaryPod(added);
  await broker.call('triplestore.mirror.datasetCreated', { dataset: added });
  await bootstrap(broker, added);
  await broker.getLocalService('triplestore').mirror.deleted(deleted, () => primaryStore.delete(deleted));
  await broker.call('triplestore.mirror.settle', { dataset: changed });
  await broker.call('triplestore.mirror.settle', { dataset: added });
  const failed = await broker.call('triplestore.mirror.status');
  assert(failed.writesFailed > 0, 'no mirror writes failed during forced outage');
  // Exercise a real sweep against the stopped stock target; close admission
  // synchronously before it can settle, then drain it before replacement.
  // sweep() catches its actual storage error, preserving the normal semantics.
  broker.getLocalService('triplestore').mirror.sweep();
  const outageBrokerDrain = await stopMirrorBrokerAndDrain(broker);
  assert(outageBrokerDrain.pendingAtClose >= 1, 'forced proof did not drain active sweep work');

  // Leave the original stopped container and bind directory intact. No recovery,
  // journal edits, or restart of the crash-killed target is attempted.
  await docker('rename', MIRROR_CONTAINER, QUARANTINE_CONTAINER);
  const freshVolume = fs.mkdtempSync(`${ORIGINAL_MIRROR_VOLUME}-rebuild-`);
  const fresh = await startStockFuseki(configured.image, freshVolume);
  assert.equal(fresh.primaryID, configured.primaryID);
  assert.notEqual(fresh.targetID, stock.targetID);
  assert.notEqual(fresh.targetVolume, stock.targetVolume);
  assert.equal((await waitForMirror()).filter((name: string) => name.startsWith('mirror-')).length, 0);
  markers.push(24);
  await primaryStore.update(changed, recoveryMarker(24));

  // A new single broker resets the mirror identity and sync state. A forced
  // full copy proceeds while more authoritative writes enter the actual service.
  const replacement = await startBroker(true);
  const copy = replacement.call('triplestore.mirror.copyAll', { force: true });
  // eslint-disable-next-line @typescript-eslint/no-empty-function -- the rejection is awaited later
  copy.catch(() => {});
  await Promise.all(
    [25, 26, 27, 28].map(n => {
      markers.push(n);
      return recoveryWrite(replacement, changed, n);
    })
  );
  assert.equal((await copy).failed, 0);
  await replacement.call('triplestore.mirror.settle', { dataset: changed });
  assert.equal((await replacement.call('triplestore.mirror.copyAll', { force: true })).failed, 0);
  const recovered = await replacement.call('triplestore.mirror.status');
  assert.deepEqual(recovered.notSynced, []);
  assert.equal(recovered.readsDifferent, 0);
  const replacementBrokerDrain = await stopMirrorBrokerAndDrain(replacement);

  const final = await compareStores();
  assert.deepEqual(final.primaryList, [...priorNames.filter(name => name !== deleted), added].sort());
  assert.deepEqual(final.verification.mismatched, []);
  assert.deepEqual(final.verification.extraOnMirror, []);
  assert(sameFingerprint(untouchedBefore, fingerprint(parseNQuads(await primaryStore.dump(untouched)))));
  assert(!(await mirrorStore.exists(deleted)));
  assert(await mirrorStore.exists(added));
  const results = await primaryStore.query(
    changed,
    'SELECT ?s WHERE { GRAPH <urn:mirror-recovery-proof> { ?s <urn:marker> "accepted" } }',
    'application/sparql-results+json'
  );
  const observedMarkers = JSON.parse(results)
    .results.bindings.map((row: { s: { value: string } }) => row.s.value)
    .sort();
  assert.deepEqual(observedMarkers, markers.map(n => `urn:mirror-recovery-proof:${n}`).sort());
  assert.equal((await proofContainers()).primaryID, configured.primaryID);
  assert.equal(await inspect(QUARANTINE_CONTAINER, '{{.Id}}'), stock.targetID);
  assert.equal(await inspect(QUARANTINE_CONTAINER, '{{.State.Running}}'), 'false');
  assert(
    JSON.parse(await inspect(QUARANTINE_CONTAINER, '{{json .Mounts}}')).some(
      (mount: DockerMount) => mount.Source === ORIGINAL_MIRROR_VOLUME && mount.Destination === '/fuseki'
    )
  );
  assert(fs.existsSync(ORIGINAL_MIRROR_VOLUME));
  return {
    stockPID1TermNotForwarded: true,
    actualSIGKILLExit: exitCode,
    oldVolumeQuarantined: true,
    outageBrokerDrain,
    replacementBrokerDrain,
    primaryWritesAcknowledged: markers.length,
    writesFailedDuringOutage: failed.writesFailed,
    primaryUnchanged: true,
    untouchedDatasetUnchanged: true,
    newDatasetPresent: true,
    deletedDatasetAbsent: true,
    verification: final.verification
  };
}

const main = async () => {
  const report: Report = { pods: PODS, seconds: SECONDS, workers: WORKERS };
  if (FUSEKI_GRACEFUL) await verifyConfiguredFuseki(true);

  // 1. Pods that predate the mirror, filled on the primary only
  for (const name of await primaryStore.list()) if (name.startsWith('mirror-')) await primaryStore.delete(name);
  for (const name of await mirrorStore.list()) if (name.startsWith('mirror-')) await mirrorStore.delete(name);
  for (const name of podNames) await createPrimaryPod(name);
  const off = await startBroker(false);
  for (const name of podNames) {
    await bootstrap(off, name);
    for (let i = 0; i < 20; i++) await writes.insert(off, name);
  }

  // 2. The same traffic without the mirror, for its cost
  report.withoutMirror = await traffic(off, { seconds: Math.max(10, SECONDS / 3), live: [...podNames] });
  await off.stop();

  // 3. The mirror on, copying the Pods while traffic writes to them
  const broker = await startBroker(true);
  let restarted = false;
  let restartTask: Promise<void> | undefined;
  let gracefulStop: Awaited<ReturnType<typeof stopFusekiGracefully>> | undefined;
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
          // Time for a clean stop. Killed after 1 s, Fuseki 3.17 could be left with a half-written journal, and it then
          // refuses to start at all: a fault of the killed store that no mirror can repair.
          if (FUSEKI_GRACEFUL) {
            gracefulStop = await stopFusekiGracefully();
          } else {
            const stopping = Date.now();
            await docker('stop', '--timeout', '30', MIRROR_CONTAINER);
            console.log(`${MIRROR_CONTAINER} stopped after ${Date.now() - stopping} ms`);
          }
          await sleep(5000);
          await docker('start', MIRROR_CONTAINER);
          console.log(`${MIRROR_CONTAINER} started again`);
        })();
        // Attach a handler immediately, but propagate the failure when
        // the traffic phase finishes instead of silently continuing.
        // eslint-disable-next-line @typescript-eslint/no-empty-function -- the rejection is awaited later
        restartTask.catch(() => {});
      }
    }
  });
  if (restartTask) await restartTask;
  report.mirrorRestarted = restarted;
  if (FUSEKI_GRACEFUL) {
    assert(gracefulStop && !gracefulStop.forcedKill, 'configured Java shutdown was not proven');
    report.configuredFusekiGracefulStop = gracefulStop;
  }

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
  report.mirrorBrokerDrain = await stopMirrorBrokerAndDrain(broker);

  // 4. Every Pod read back from both stores and compared, independently of the mirror's own checks
  const { primaryList, verification } = await compareStores();
  const { quads, mismatched, extraOnMirror: extra } = verification;
  report.verification = verification;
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
  if (failures.length) {
    console.error(`FAILED: ${failures.join('; ')}`);
    process.exit(1);
  }
  console.log(`OK: ${primaryList.length} Pods (${quads} quads) identical on both stores`);
  if (FORCE_REBUILD) {
    assert(FUSEKI_GRACEFUL);
    report.forcedDefaultFusekiRebuild = await proveForcedFusekiRebuild(primaryList);
    console.log(JSON.stringify(report.forcedDefaultFusekiRebuild, null, 2));
    if (process.env.OUT) fs.writeFileSync(process.env.OUT, JSON.stringify(report));
  }
};

main().catch(error => {
  console.error(error);
  process.exit(1);
});
