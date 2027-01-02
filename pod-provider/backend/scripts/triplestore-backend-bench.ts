#!/usr/bin/env node
/**
 * Fuseki vs Oxigraph through the backend's own request path (research only, not loaded by the Pod provider).
 *
 * Where scripts/triplestore-migration/scale-bench.mjs sends SPARQL straight to the store, this drives the real
 * SemApps 1.3.6 LDP API actions with the production middleware chain in front of them:
 *   CacherMiddleware with the production Redis cacher (lib/indexed-redis-cacher.js), WebAclMiddleware in Pod-provider
 *   mode, and LdpWritePermissionsMiddleware (#360, on by default).
 * So every read by someone other than the Pod owner runs the WebACL checks against the store, writes clean the
 * cache, and an application's PATCH goes through the #360 Append check.
 *
 * Pods: one template Pod is written through the real LDP and WebACL services (actor, notes and their Create activities
 * in two containers, public notes readable by anyone, followers-only notes readable by 5 followers, an application
 * with an append-only data grant on the notes container, cached remote notes in the mirror graph). Its dataset is
 * dumped (Graph Store Protocol) and loaded into every other Pod with the Pod's own URIs, each Pod in its own dataset
 * created like production (Fuseki admin form, dbName + dbType=tdb2).
 *
 * Traffic: a mix of LDP requests by the owner, anonymous visitors, followers, strangers and the application.
 *   hot:  requests spread over 50 Pods (an active minority)
 *   wide: requests spread over 500 Pods (more Pods than Oxigraph keeps open at once by default: 100)
 * Each request's HTTP status is checked against what WebACL must answer (200/201/204, or 403 for a stranger).
 *
 * Usage: node scripts/triplestore-backend-bench.ts --kind fuseki|oxigraph --url http://localhost:3030/ \
 *          --password <store password> --redis redis://localhost:6379/0 --pods 1000 --resources 300 \
 *          [--container store] [--data-dir /tmp/store-data] [--duration 120] [--concurrency 16] [--out result.json]
 */
const path = require('path');
const { execFile } = require('child_process');
const { promisify } = require('util');
const { writeFile } = require('fs/promises');
const { parseArgs } = require('util');
const { ServiceBroker } = require('moleculer');
const { TripleStoreService } = require('@semapps/triplestore');
const { JsonLdService } = require('@semapps/jsonld');
const { OntologiesService, as, dc, pair } = require('@semapps/ontologies');
const { LdpService } = require('@semapps/ldp');
const { WebAclService, WebAclMiddleware, CacherMiddleware } = require('@semapps/webacl');
const { LdpWritePermissionsMiddleware } = require('../middlewares/ldp-write-permissions.mts');
const { ApdmDatasetExistGuardCacheMiddleware } = require('../middlewares/apdm-dataset-exist-guard-cache.mts');
const { fork } = require('child_process');
const {
  IndexedRedisCacher,
  CACHE_METADATA_KEY,
  INDEXED_CACHE_KIND,
  INDEXED_PREFIX_SUFFIX
} = require('../lib/indexed-redis-cacher.mts');

type Broker = import('moleculer').ServiceBroker;
type ChildProcess = import('node:child_process').ChildProcess;
/** The parts of the triplestore-migration store client (scripts/triplestore-migration/store.mjs) used here. */
interface Store {
  createDataset(name: string): Promise<void>;
  update(name: string, query: string): Promise<unknown>;
  dump(name: string): Promise<string>;
  load(name: string, nquads: string): Promise<unknown>;
  request(path: string, opts: { method?: string; ok?: number[] }): Promise<{ status: number; text: string }>;
}
interface TemplateNote {
  id: string;
  isPublic: boolean;
}
type Operation = [weight: number, label: string, expected: number, run: (name: string) => Promise<unknown>];
interface OpStats {
  latencies: number[];
  wrong: number;
}
interface TrafficResult {
  byOp: Record<string, OpStats>;
  errors: string[];
}
interface WorkerResult extends TrafficResult {
  cpuSeconds: number;
  rssMiB: number;
}
/** What a worker sends back: its traffic, ready, or a failure. */
type WorkerReply = WorkerResult & { type?: string; message?: string };
type WorkerMessage =
  | { type: 'init'; template: TemplateNote[] }
  | { type: 'run'; pods: string[]; durationMs: number; clients: number };
interface PhaseOut {
  summary?: Record<string, unknown>;
}
type PhaseRow = Record<string, unknown>;
interface BenchResult {
  kind: string | undefined;
  pods: number;
  resourcesPerPod: number;
  concurrency: number;
  phases: PhaseRow[];
  errors: string[];
  templateQuads?: number;
  templateGraphs?: Record<string, number>;
  podsLoaded?: number;
  permissionCheck?: { expected: string; got: Record<string, string> };
  failed?: string;
}

const { values: args } = parseArgs({
  options: {
    kind: { type: 'string' },
    url: { type: 'string', default: 'http://localhost:3030/' },
    user: { type: 'string', default: 'admin' },
    password: { type: 'string', default: 'admin' },
    redis: { type: 'string', default: 'redis://localhost:6379/0' },
    pods: { type: 'string', default: '1000' },
    resources: { type: 'string', default: '300' },
    container: { type: 'string' },
    'data-dir': { type: 'string' },
    hot: { type: 'string', default: '50' },
    wide: { type: 'string', default: '500' },
    duration: { type: 'string', default: '120' },
    concurrency: { type: 'string', default: '16' },
    // Backend processes sharing the Redis cache, like replicas of the Pod cell (each with --concurrency clients)
    workers: { type: 'string', default: '1' },
    // Traffic phases: how many Pods each one spreads its requests over
    spreads: { type: 'string', default: '' },
    role: { type: 'string', default: 'main' },
    'load-concurrency': { type: 'string', default: '8' },
    'load-timeout': { type: 'string', default: '7200' },
    'max-failures': { type: 'string', default: '25' },
    out: { type: 'string' }
  }
});

const BASE = 'http://localhost:3000/';
const AS = 'https://www.w3.org/ns/activitystreams';
const PODS = parseInt(args.pods, 10);
const RESOURCES = parseInt(args.resources, 10);
const CONCURRENCY = parseInt(args.concurrency, 10);
const APP = 'https://app.example/app';
const FOLLOWERS = Array.from({ length: 5 }, (_, i) => `https://remote.example/users/follower${i}`);
const STRANGER = 'https://remote.example/users/stranger';
const NOTE_PATH = '/as/note';
const ACTIVITY_PATH = '/as/activity';
const execFileAsync = promisify(execFile);
const podName = (i: number) => `u${i}`;
const webIdOf = (name: string) => `${BASE}${name}`;
const noteContainer = (name: string) => `${BASE}${name}/data${NOTE_PATH}`;
const activityContainer = (name: string) => `${BASE}${name}/data${ACTIVITY_PATH}`;

const percentile = (values: number[], p: number) => {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  return +sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))]!.toFixed(1);
};
const random = (n: number) => Math.floor(Math.random() * n);
const wait = (ms: number) => new Promise<void>(r => setTimeout(r, ms));

// ---- store container metrics (docker stats: memory without inactive page cache, CPU %) ----
const toMiB = (s: string | undefined) => {
  const m = /([\d.]+)\s*([KMG]i?B|B)/.exec(s || '');
  if (!m) return NaN;
  const unit: Record<string, number> = {
    B: 1 / 1048576,
    KiB: 1 / 1024,
    kB: 1 / 1024,
    KB: 1 / 1024,
    MiB: 1,
    MB: 1,
    GiB: 1024,
    GB: 1024
  };
  return parseFloat(m[1]!) * unit[m[2]!]!;
};
const containerStats = async (): Promise<{ memMiB?: number; limitMiB?: number; cpu?: number }> => {
  if (!args.container) return {};
  try {
    const { stdout } = await execFileAsync('docker', [
      'stats',
      '--no-stream',
      '--format',
      '{{.MemUsage}}|{{.CPUPerc}}',
      args.container
    ]);
    const [mem, cpu] = stdout.trim().split('|');
    return { memMiB: toMiB(mem.split('/')[0]), limitMiB: toMiB(mem.split('/')[1]), cpu: parseFloat(cpu) };
  } catch {
    return {};
  }
};
const containerState = async () => {
  if (!args.container) return 'n/a';
  try {
    const { stdout } = await execFileAsync('docker', [
      'inspect',
      '-f',
      'running={{.State.Running}} oomKilled={{.State.OOMKilled}} restarts={{.RestartCount}}',
      args.container
    ]);
    return stdout.trim();
  } catch {
    return 'missing';
  }
};
const diskMiB = async () => {
  if (!args['data-dir']) return null;
  try {
    const { stdout } = await execFileAsync('sudo', ['du', '-sk', args['data-dir']]);
    return Math.round(parseInt(stdout, 10) / 1024);
  } catch {
    return null;
  }
};
let sample: { peakMiB: number; cpu: number[]; backendRssPeak: number } = { peakMiB: 0, cpu: [], backendRssPeak: 0 };
let sampling = args.role === 'main';
const sampler = (async () => {
  while (sampling) {
    const s = await containerStats();
    if (s.memMiB) sample.peakMiB = Math.max(sample.peakMiB, s.memMiB);
    if (Number.isFinite(s.cpu)) sample.cpu.push(s.cpu!);
    sample.backendRssPeak = Math.max(sample.backendRssPeak, process.memoryUsage().rss / 1048576);
    await wait(1000);
  }
})();

// ---- the backend: production middleware chain over the real SemApps services ----
const startBroker = async (): Promise<Broker> => {
  const cacher = new IndexedRedisCacher({
    prefix: `action${INDEXED_PREFIX_SUFFIX}`,
    legacyPrefix: 'action',
    ttl: 2592000,
    redis: args.redis
  });
  const broker = new ServiceBroker({
    nodeID: `bench-${args.kind}-${args.role}-${process.pid}`,
    metadata: { [CACHE_METADATA_KEY]: INDEXED_CACHE_KIND },
    middlewares: [
      CacherMiddleware(cacher),
      WebAclMiddleware({ baseUrl: BASE, podProvider: true }),
      // Production default (config APDM_DATASET_EXIST_GUARD_CACHE, 30 s)
      ApdmDatasetExistGuardCacheMiddleware({ enabled: true, ttlMs: 30000 }),
      LdpWritePermissionsMiddleware({ enabled: true })
    ],
    logger: { type: 'Console', options: { level: process.env.BENCH_LOG || 'warn' } }
  });
  // eslint-disable-next-line @typescript-eslint/no-empty-function -- a stand-in API service whose routes are not served
  broker.createService({ name: 'api', actions: { addRoute() {}, removeRoute() {} } });
  // In Pod-provider mode the LDP registry waits for the accounts service; nothing here signs anyone up
  broker.createService({ name: 'auth.account' });
  // SemApps' solid-storage.getUrl (pathName 'data'); its create action is what buildTemplate does by hand
  broker.createService({
    name: 'solid-storage',
    actions: { getUrl: (ctx: { params: { webId: string } }) => `${ctx.params.webId}/data` }
  });
  broker.createService({
    mixins: [JsonLdService],
    settings: {
      baseUri: BASE,
      cachedContextFiles: [{ uri: AS, file: path.resolve(__dirname, '../config/context-as.json') }]
    }
  });
  broker.createService({ mixins: [OntologiesService], settings: { ontologies: [as, dc, pair] } });
  broker.createService({
    mixins: [TripleStoreService],
    settings: { url: args.url, user: args.user, password: args.password, mainDataset: 'settings' }
  });
  broker.createService({ mixins: [WebAclService], settings: { baseUrl: BASE, podProvider: true } });
  broker.createService({
    mixins: [LdpService],
    settings: {
      baseUrl: BASE,
      podProvider: true,
      resourcesWithContainerPath: false,
      defaultContainerOptions: { permissions: {}, newResourcesPermissions: {} }
    }
  });
  // Calls an LDP API action as the HTTP layer does and returns the status the request ends with
  broker.createService({
    name: 'probe',
    actions: {
      async run(ctx: {
        params: { action: string; params: Record<string, unknown>; meta: Record<string, unknown> };
        meta: { $statusCode?: number };
        call(action: string, params: unknown, opts: { meta: Record<string, unknown> }): Promise<unknown>;
      }) {
        const { action, params, meta } = ctx.params;
        const callMeta = { ...meta };
        try {
          await ctx.call(action, params, { meta: callMeta });
          return callMeta.$statusCode || ctx.meta.$statusCode || 200;
        } catch (e) {
          return (e as { code?: number }).code || 500;
        }
      }
    }
  });
  await broker.start();
  for (const p of [NOTE_PATH, ACTIVITY_PATH]) {
    await broker.call('ldp.registry.register', { path: p, permissions: {}, newResourcesPermissions: {} });
  }
  return broker;
};

// ---- template Pod, written through the services ----
const note = (name: string, id: number) => ({
  '@context': AS,
  type: 'Note',
  attributedTo: webIdOf(name),
  name: `Note ${id}`,
  content: `Note ${id} by ${name}: Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor.`,
  published: new Date(Date.UTC(2026, 0, 1, 0, 0, id)).toISOString(),
  to: id % 3 === 2 ? `${webIdOf(name)}/followers` : `${AS}#Public`,
  tag: { type: 'Mention', href: FOLLOWERS[id % 5], name: `@follower${id % 5}` }
});

const buildTemplate = async (broker: Broker, store: Store, name: string): Promise<TemplateNote[]> => {
  const meta = { dataset: name, webId: 'system' };
  await store.createDataset(name);
  await broker.call('ldp.container.create', { containerUri: `${BASE}${name}/data`, webId: 'system' }, { meta });
  for (const c of [noteContainer(name), activityContainer(name)]) {
    // As at signup (ldp.registry on auth.registered): created in the owner's name
    await broker.call(
      'ldp.container.createAndAttach',
      { containerUri: c, webId: webIdOf(name) },
      { meta: { dataset: name, webId: webIdOf(name) } }
    );
  }
  // The actor, readable by anyone (services/core/webid.js)
  await store.update(
    name,
    `INSERT DATA { <${webIdOf(name)}> a <${AS}#Person> ; <${AS}#preferredUsername> "${name}" ;
       <${AS}#name> "User ${name}" ; <${AS}#inbox> <${webIdOf(name)}/inbox> ; <${AS}#outbox> <${webIdOf(name)}/outbox> . }`
  );
  await broker.call(
    'webacl.resource.addRights',
    {
      resourceUri: webIdOf(name),
      additionalRights: { anon: { read: true } },
      webId: 'system'
    },
    { meta }
  );
  const notes: TemplateNote[] = [];
  for (let i = 0; i < RESOURCES; i++) {
    const owner = { dataset: name, webId: webIdOf(name) };
    const uri = await broker.call<string, object>(
      'ldp.container.post',
      {
        containerUri: noteContainer(name),
        resource: note(name, i),
        contentType: 'application/ld+json',
        webId: webIdOf(name)
      },
      { meta: owner }
    );
    const activity = await broker.call(
      'ldp.container.post',
      {
        containerUri: activityContainer(name),
        resource: { '@context': AS, type: 'Create', actor: webIdOf(name), object: uri, to: note(name, i).to },
        contentType: 'application/ld+json',
        webId: webIdOf(name)
      },
      { meta: owner }
    );
    // What setRightsHandler gives a Create and its object: anyone for public posts, the followers otherwise
    const isPublic = i % 3 !== 2;
    for (const resourceUri of [uri, activity]) {
      await broker.call(
        'webacl.resource.addRights',
        {
          resourceUri,
          additionalRights: isPublic ? { anon: { read: true } } : { user: { uri: FOLLOWERS, read: true } },
          webId: 'system'
        },
        { meta }
      );
    }
    notes.push({ id: uri.slice(`${BASE}${name}/`.length), isPublic });
  }
  // An application with an append-only data grant on the notes container (services/sai/data-authorizations.js)
  await broker.call(
    'webacl.resource.addRights',
    {
      resourceUri: noteContainer(name),
      additionalRights: {
        user: { uri: APP, read: true, append: true },
        default: { user: { uri: APP, read: true, append: true } }
      },
      webId: 'system'
    },
    { meta }
  );
  // Cached remote objects (the mirror graph)
  const mirror = Array.from(
    { length: 20 },
    (_, i) => `<https://remote.example/notes/${name}-${i}> a <${AS}#Note> ; <${AS}#content> "Remote note ${i}" ;
       <${AS}#attributedTo> <https://remote.example/users/u${i}> .`
  ).join('\n');
  await store.update(name, `INSERT DATA { GRAPH <http://semapps.org/mirror> { ${mirror} } }`);
  return notes;
};

// ---- requests through the LDP API, as the HTTP layer calls it ----
const requests = (broker: Broker, template: TemplateNote[]) => {
  const probe = (action: string, name: string, slugParts: string[], webId: string, extraMeta = {}, params = {}) =>
    broker.call('probe.run', {
      action,
      params: { username: name, slugParts, ...params },
      meta: { webId, dataset: name, headers: { accept: 'application/ld+json' }, ...extraMeta }
    });
  const noteSlug = (id: string) => id.split('/');
  const pub = template.filter(n => n.isPublic);
  const priv = template.filter(n => !n.isPublic);
  // Called with the Pod's name, which it does not need: every Pod has the same container path
  const slug: (name?: string) => string[] = () => `data${NOTE_PATH}`.split('/');
  const operations: Operation[] = [
    // [weight, label, expected status, request]
    [
      25,
      'anon GET public note',
      200,
      name => probe('ldp.api.get', name, noteSlug(pub[random(pub.length)]!.id), 'anon')
    ],
    [
      15,
      'follower GET followers-only note',
      200,
      name => probe('ldp.api.get', name, noteSlug(priv[random(priv.length)]!.id), FOLLOWERS[random(5)]!)
    ],
    [
      5,
      'stranger GET followers-only note',
      403,
      name => probe('ldp.api.get', name, noteSlug(priv[random(priv.length)]!.id), STRANGER)
    ],
    [
      5,
      'anon GET notes container (page of 20)',
      200,
      name =>
        probe(
          'ldp.api.get',
          name,
          slug(name),
          'anon',
          { headers: { accept: 'application/ld+json', prefer: 'return=representation; max-member-count="20"' } },
          { page: '1' }
        )
    ],
    [
      20,
      'owner GET note',
      200,
      name => probe('ldp.api.get', name, noteSlug(template[random(template.length)]!.id), webIdOf(name))
    ],
    [
      5,
      'owner GET notes container (page of 20)',
      200,
      name =>
        probe(
          'ldp.api.get',
          name,
          slug(name),
          webIdOf(name),
          { headers: { accept: 'application/ld+json', prefer: 'return=representation; max-member-count="20"' } },
          { page: '1' }
        )
    ],
    [
      10,
      'owner POST note',
      201,
      name =>
        probe(
          'ldp.api.post',
          name,
          slug(name),
          webIdOf(name),
          { headers: { 'content-type': 'application/ld+json' }, parser: 'json' },
          note(name, 100000 + random(1e6))
        )
    ],
    [
      10,
      'app PATCH insert (#360 Append check)',
      204,
      name => {
        const n = pub[random(pub.length)]!;
        return probe(
          'ldp.api.patch',
          name,
          noteSlug(n.id),
          APP,
          { parser: 'sparql', headers: { 'content-type': 'application/sparql-update' } },
          {
            body: `INSERT DATA { <${BASE}${name}/${n.id}> <${AS}#tag> <${BASE}${name}/tags/app${random(1e6)}> }`
          }
        );
      }
    ],
    [
      5,
      'owner PUT note',
      204,
      name => {
        const n = template[random(template.length)]!;
        return probe(
          'ldp.api.put',
          name,
          noteSlug(n.id),
          webIdOf(name),
          { headers: { 'content-type': 'application/ld+json' }, parser: 'json' },
          { ...note(name, 7), id: `${BASE}${name}/${n.id}` }
        );
      }
    ]
  ];
  return { probe, pub, priv, noteSlug, weighted: operations.flatMap(op => Array<Operation>(op[0]).fill(op)) };
};

// Requests from `clients` concurrent clients for durationMs, each to a random Pod of `pods`
const runTraffic = async (
  broker: Broker,
  template: TemplateNote[],
  pods: string[],
  durationMs: number,
  clients: number
): Promise<TrafficResult> => {
  const { weighted } = requests(broker, template);
  const byOp: Record<string, OpStats> = {};
  const errors: string[] = [];
  const end = Date.now() + durationMs;
  await Promise.all(
    Array.from({ length: clients }, async () => {
      while (Date.now() < end) {
        const [, opLabel, expected, run] = weighted[random(weighted.length)]!;
        const name = pods[random(pods.length)]!;
        const start = performance.now();
        let status: unknown;
        try {
          status = await run(name);
        } catch (e) {
          status = `error ${(e as Error).message.slice(0, 120)}`;
        }
        const entry = (byOp[opLabel] = byOp[opLabel] || { latencies: [], wrong: 0 });
        entry.latencies.push(+(performance.now() - start).toFixed(2));
        if (status !== expected) {
          entry.wrong++;
          if (errors.length < 30) errors.push(`${opLabel} on ${name}: ${status} (expected ${expected})`);
        }
      }
    })
  );
  return { byOp, errors };
};

// Same data under another Pod's URIs. The template's own name only appears as a path segment or as the username.
const rewrite = (nquads: string, from: string, to: string) =>
  nquads
    .replace(new RegExp(`(${BASE.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')})${from}(?=[/>#?])`, 'g'), `$1${to}`)
    .replace(new RegExp(`"${from}"`, 'g'), `"${to}"`)
    .replace(new RegExp(`/notes/${from}-`, 'g'), `/notes/${to}-`);

const workerMain = async () => {
  const broker = await startBroker();
  let template!: TemplateNote[];
  process.on('message', (async (m: WorkerMessage) => {
    if (m.type === 'init') {
      template = m.template;
      process.send!({ type: 'ready' });
    } else if (m.type === 'run') {
      const cpuStart = process.cpuUsage();
      try {
        const out = await runTraffic(broker, template, m.pods, m.durationMs, m.clients);
        const cpu = process.cpuUsage(cpuStart);
        process.send!({
          ...out,
          cpuSeconds: (cpu.user + cpu.system) / 1e6,
          rssMiB: process.memoryUsage().rss / 1048576
        });
      } catch (e) {
        process.send!({ type: 'error', message: String((e && (e as Error).stack) || e) });
      }
    }
  }) as NodeJS.MessageListener);
};

(args.role === 'worker'
  ? workerMain()
  : (async () => {
      const { createClient, parseNQuads } = await import('../../scripts/triplestore-migration/store.mjs');
      // store.mjs is plain JavaScript, whose inferred types read its `ok = []` default as never[]
      const store = createClient({
        url: args.url,
        user: args.user,
        password: args.password,
        kind: args.kind
      }) as unknown as Store;
      const result: BenchResult = {
        kind: args.kind,
        pods: PODS,
        resourcesPerPod: RESOURCES,
        concurrency: CONCURRENCY,
        phases: [],
        errors: []
      };
      const phase = async (label: string, fn: () => Promise<PhaseOut | undefined | void>) => {
        sample = { peakMiB: 0, cpu: [], backendRssPeak: 0 };
        const cpuStart = process.cpuUsage();
        const started = Date.now();
        const out: PhaseOut = (await fn()) || {};
        const seconds = (Date.now() - started) / 1000;
        const cpu = process.cpuUsage(cpuStart);
        const stats = await containerStats();
        const row = {
          phase: label,
          seconds: +seconds.toFixed(1),
          ...out.summary,
          storePeakMiB: sample.peakMiB ? Math.round(sample.peakMiB) : null,
          storeEndMiB: stats.memMiB ? Math.round(stats.memMiB) : null,
          storeLimitMiB: stats.limitMiB ? Math.round(stats.limitMiB) : null,
          storeCpuAvgPct: sample.cpu.length
            ? +(sample.cpu.reduce((a, b) => a + b, 0) / sample.cpu.length).toFixed(0)
            : null,
          backendCpuPct: +(((cpu.user + cpu.system) / 1e6 / seconds) * 100).toFixed(0),
          backendRssPeakMiB: Math.round(sample.backendRssPeak),
          diskMiB: await diskMiB(),
          store: await containerState()
        };
        result.phases.push(row);
        console.log(JSON.stringify(row));
        return out;
      };

      if ((await store.request('/$/datasets/settings', { method: 'GET', ok: [404] })).status === 404) {
        await store.createDataset('settings');
      }
      const broker = await startBroker();
      let ready: string[] = [];
      let template!: TemplateNote[];
      let workers: ChildProcess[] = [];
      let failed: string | null = null;
      try {
        // 1. Template Pod through the services, then every other Pod from its dump
        await phase('write the template Pod through LDP + WebACL', async () => {
          template = await buildTemplate(broker, store, podName(0));
          const quads = parseNQuads(await store.dump(podName(0)));
          const graphs: Record<string, number> = {};
          for (const q of quads) graphs[q.g || '(default)'] = (graphs[q.g || '(default)'] || 0) + 1;
          result.templateQuads = quads.length;
          result.templateGraphs = graphs;
          return { summary: { quads: quads.length, graphs: JSON.stringify(graphs) } };
        });
        const templateDump = await store.dump(podName(0));
        ready = [podName(0)];
        await phase(`create and load ${PODS} Pods`, async () => {
          const names = Array.from({ length: PODS - 1 }, (_, i) => podName(i + 1));
          const latencies: number[] = [];
          let next = 0;
          let failures = 0;
          let consecutive = 0;
          let stopped: string | null = null;
          const deadline = Date.now() + parseInt(args['load-timeout'], 10) * 1000;
          await Promise.all(
            Array.from({ length: parseInt(args['load-concurrency'], 10) }, async () => {
              while (next < names.length && !stopped) {
                if (Date.now() > deadline) {
                  stopped = 'time limit';
                  break;
                }
                const name = names[next++]!;
                const start = performance.now();
                try {
                  await store.createDataset(name);
                  await store.load(name, rewrite(templateDump, podName(0), name));
                  latencies.push(performance.now() - start);
                  ready.push(name);
                  consecutive = 0;
                } catch (e) {
                  failures++;
                  consecutive++;
                  if (result.errors.length < 30)
                    result.errors.push(`load ${name}: ${(e as Error).message.slice(0, 200)}`);
                  if (consecutive >= parseInt(args['max-failures'], 10)) stopped = `${consecutive} failures in a row`;
                }
              }
            })
          );
          return {
            summary: {
              podsLoaded: ready.length,
              failures,
              stoppedBecause: stopped,
              p50ms: percentile(latencies, 50),
              p95ms: percentile(latencies, 95)
            }
          };
        });
        result.podsLoaded = ready.length;

        // 2. Check that a loaded Pod answers like the template (statuses through WebACL)
        const { probe, pub, priv, noteSlug } = requests(broker, template);
        const check = async (name: string) => {
          const got = [
            await probe('ldp.api.get', name, noteSlug(pub[0]!.id), 'anon'),
            await probe('ldp.api.get', name, noteSlug(priv[0]!.id), 'anon'),
            await probe('ldp.api.get', name, noteSlug(priv[0]!.id), FOLLOWERS[0]!),
            await probe('ldp.api.get', name, noteSlug(priv[0]!.id), webIdOf(name))
          ];
          return got.join(',');
        };
        const sampleChecks: Record<string, string> = {};
        for (const name of [ready[0], ready[Math.floor(ready.length / 2)], ready[ready.length - 1]] as string[]) {
          sampleChecks[name] = await check(name);
        }
        result.permissionCheck = { expected: '200,403,200,200', got: sampleChecks };
        console.log('permission check', JSON.stringify(result.permissionCheck));

        const WORKERS = parseInt(args.workers, 10);
        if (WORKERS > 1) {
          // Each worker is a backend process with its own broker, sharing the Redis cache and the store
          workers = Array.from({ length: WORKERS }, () =>
            fork(__filename, [...process.argv.slice(2), '--role', 'worker'], { stdio: 'inherit' })
          );
          await Promise.all(
            workers.map(
              w =>
                new Promise<void>((resolve, reject) => {
                  w.once('message', (m: WorkerReply) =>
                    m.type === 'ready' ? resolve() : reject(new Error(JSON.stringify(m)))
                  );
                  w.once('exit', (code: number | null) => reject(new Error(`worker exited ${code}`)));
                  w.send({ type: 'init', template });
                })
            )
          );
        }
        const traffic = (pods: string[], label: string) =>
          phase(label, async () => {
            const durationMs = parseInt(args.duration, 10) * 1000;
            let parts: TrafficResult[];
            let workerCpu = 0;
            let workerRss = 0;
            if (workers.length) {
              parts = await Promise.all(
                workers.map(
                  w =>
                    new Promise<WorkerResult>((resolve, reject) => {
                      const onExit = (code: number | null) =>
                        reject(new Error(`worker exited ${code} during ${label}`));
                      w.once('exit', onExit);
                      w.once('message', (m: WorkerReply) => {
                        w.off('exit', onExit);
                        if (m.type === 'error') reject(new Error(`worker failed during ${label}: ${m.message}`));
                        else resolve(m);
                      });
                      w.send({ type: 'run', pods, durationMs, clients: CONCURRENCY });
                    })
                )
              );
              for (const part of parts as WorkerResult[]) {
                workerCpu += part.cpuSeconds;
                workerRss += part.rssMiB;
              }
            } else {
              parts = [await runTraffic(broker, template, pods, durationMs, CONCURRENCY)];
            }
            const byOp: Record<string, OpStats> = {};
            for (const part of parts) {
              for (const [k, v] of Object.entries(part.byOp)) {
                const e = (byOp[k] = byOp[k] || { latencies: [], wrong: 0 });
                for (const x of v.latencies) e.latencies.push(x);
                e.wrong += v.wrong;
              }
              for (const e of part.errors) if (result.errors.length < 30) result.errors.push(`${label} / ${e}`);
            }
            const all = Object.values(byOp).flatMap(v => v.latencies);
            const wrong = Object.values(byOp).reduce((a, v) => a + v.wrong, 0);
            return {
              summary: {
                requests: all.length,
                requestsPerSecond: +(all.length / (durationMs / 1000)).toFixed(1),
                unexpectedStatus: wrong,
                p50ms: percentile(all, 50),
                p95ms: percentile(all, 95),
                p99ms: percentile(all, 99),
                ...(workers.length && {
                  workers: workers.length,
                  workersCpuPct: +((workerCpu / (durationMs / 1000)) * 100).toFixed(0),
                  workersRssMiB: Math.round(workerRss)
                }),
                byOperation: Object.fromEntries(
                  Object.entries(byOp).map(([k, v]) => [
                    k,
                    {
                      n: v.latencies.length,
                      p50ms: percentile(v.latencies, 50),
                      p95ms: percentile(v.latencies, 95),
                      wrong: v.wrong
                    }
                  ])
                )
              }
            };
          });
        if (ready.length > 1) {
          const shuffled = [...ready].sort(() => Math.random() - 0.5);
          const spreads = (args.spreads || `${args.hot},${args.wide}`).split(',').map((n: string) => parseInt(n, 10));
          const clients = workers.length ? `${workers.length} x ${CONCURRENCY}` : `${CONCURRENCY}`;
          await phase('idle 30 s', () => wait(30000));
          for (const n of spreads) {
            const count = Math.min(n, shuffled.length);
            await traffic(shuffled.slice(0, count), `spread over ${count} Pods, ${clients} clients`);
          }
          await phase('idle 30 s', () => wait(30000));
        }
      } catch (e) {
        // Keep how far the store got: the phases so far are written below, with the failure
        failed = String((e && (e as Error).stack) || e);
        result.failed = failed;
        console.error(e);
      } finally {
        for (const w of workers) w.kill();
        sampling = false;
        await sampler;
        // eslint-disable-next-line @typescript-eslint/no-empty-function -- errors while stopping are ignored
        await broker.stop().catch(() => {});
      }
      console.table(
        result.phases.map(
          ({
            phase: p,
            seconds,
            requestsPerSecond,
            unexpectedStatus,
            p50ms,
            p95ms,
            p99ms,
            storePeakMiB,
            storeCpuAvgPct,
            backendCpuPct,
            diskMiB: d
          }) => ({
            p,
            seconds,
            requestsPerSecond,
            unexpectedStatus,
            p50ms,
            p95ms,
            p99ms,
            storePeakMiB,
            storeCpuAvgPct,
            backendCpuPct,
            d
          })
        )
      );
      if (args.out) await writeFile(args.out, JSON.stringify(result, null, 2));
      process.exit(failed ? 1 : 0);
    })()
).catch(e => {
  console.error(e);
  process.exit(1);
});
