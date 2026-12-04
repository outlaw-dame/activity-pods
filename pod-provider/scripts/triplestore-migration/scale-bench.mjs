// Many-Pods benchmark for Fuseki (our production settings) and Oxigraph (activitypods/oxigraph).
// Adapted from activitypods/oxigraph-docker bench/bench.mjs (MIT OR Apache-2.0): same data and operation mix, Pods
// created the way our Pod provider creates them (plain TDB2 dataset), plus disk usage and a record of how many Pods
// a store reached before failing instead of stopping at the first error.
//
// Usage: node scale-bench.mjs --kind fuseki|oxigraph --url http://localhost:3030 --container <name>
//          [--data-dir <host dir of the store volume>] [--datasets 1000] [--resources 300] [--active 50]
//          [--duration 120] [--concurrency 16] [--idle 45] [--out result.json]
import { execFile } from 'node:child_process';
import { writeFile } from 'node:fs/promises';
import { parseArgs, promisify } from 'node:util';
import { createClient } from './store.mjs';

const { values: args } = parseArgs({
  options: {
    kind: { type: 'string' },
    url: { type: 'string', default: 'http://localhost:3030' },
    password: { type: 'string', default: 'admin' },
    container: { type: 'string' },
    'data-dir': { type: 'string' },
    datasets: { type: 'string', default: '1000' },
    resources: { type: 'string', default: '300' },
    active: { type: 'string', default: '50' },
    duration: { type: 'string', default: '120' },
    concurrency: { type: 'string', default: '16' },
    idle: { type: 'string', default: '45' },
    'max-failures': { type: 'string', default: '25' },
    'load-timeout': { type: 'string', default: '3600' },
    out: { type: 'string' }
  }
});

const store = createClient({ url: args.url, password: args.password, kind: args.kind });
const N = parseInt(args.datasets);
const RESOURCES = parseInt(args.resources);
const CONCURRENCY = parseInt(args.concurrency);
const execFileAsync = promisify(execFile);
const names = Array.from({ length: N }, (_, i) => `bench${i}`);
const base = name => `http://localhost:3000/${name}`;
const PREFIXES = `PREFIX ldp: <http://www.w3.org/ns/ldp#>
PREFIX as: <https://www.w3.org/ns/activitystreams#>
PREFIX dc: <http://purl.org/dc/terms/>
PREFIX xsd: <http://www.w3.org/2001/XMLSchema#>
`;
const note = (name, id, date = new Date()) => {
  const uri = `<${base(name)}/data/as/note/${id}>`;
  return `${uri} a as:Note ;
    as:attributedTo <${base(name)}> ;
    as:content "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ${id}" ;
    as:name "Note ${id}" ;
    as:published "${date.toISOString()}"^^xsd:dateTime ;
    dc:created "${date.toISOString()}"^^xsd:dateTime ;
    dc:modified "${date.toISOString()}"^^xsd:dateTime ;
    dc:creator <${base(name)}> ;
    as:to <https://www.w3.org/ns/activitystreams#Public> ;
    as:tag <${base(name)}/data/tags/${id % 20}> .
  <${base(name)}/data/as/note> ldp:contains ${uri} .
`;
};
const profile = name => `<${base(name)}> a as:Person ;
    as:preferredUsername "${name}" ;
    as:name "User ${name}" ;
    as:inbox <${base(name)}/inbox> ;
    as:outbox <${base(name)}/outbox> .
  <${base(name)}/data/as/note> a ldp:Container, ldp:BasicContainer .
`;

const loadDataset = async name => {
  await store.createDataset(name);
  await store.update(name, `${PREFIXES} INSERT DATA { ${profile(name)} }`);
  for (let start = 0; start < RESOURCES; start += 50) {
    const notes = [];
    for (let i = start; i < Math.min(start + 50, RESOURCES); i++) notes.push(note(name, i));
    await store.update(name, `${PREFIXES} INSERT DATA { ${notes.join('\n')} }`);
  }
};

const random = n => Math.floor(Math.random() * n);
const operations = {
  listContainer: name =>
    store.select(
      name,
      `${PREFIXES} SELECT ?s ?p ?o WHERE { <${base(name)}/data/as/note> ldp:contains ?s . ?s ?p ?o . ?s as:published ?d } ORDER BY DESC(?d) LIMIT 200`
    ),
  getResource: name =>
    store.select(name, `${PREFIXES} SELECT ?p ?o WHERE { <${base(name)}/data/as/note/${random(RESOURCES)}> ?p ?o }`),
  createResource: name =>
    store.update(
      name,
      `${PREFIXES} INSERT DATA { ${note(name, `new-${Date.now()}-${Math.random().toString(36).slice(2)}`)} }`
    ),
  patchResource: name => {
    const uri = `<${base(name)}/data/as/note/${random(RESOURCES)}>`;
    return store.update(
      name,
      `${PREFIXES} DELETE { ${uri} dc:modified ?m } INSERT { ${uri} dc:modified "${new Date().toISOString()}"^^xsd:dateTime } WHERE { ${uri} dc:modified ?m }`
    );
  }
};
const mix = [...Array(5).fill('listContainer'), ...Array(3).fill('getResource'), 'createResource', 'patchResource'];

// Memory of the container (docker stats: cgroup usage without inactive page cache), disk of the data directory
const toMiB = s => {
  const m = s.match(/([\d.]+)\s*([KMG]i?B|B)/);
  if (!m) return NaN;
  return (
    parseFloat(m[1]) *
    { B: 1 / 1048576, KiB: 1 / 1024, kB: 1 / 1024, KB: 1 / 1024, MiB: 1, MB: 1, GiB: 1024, GB: 1024 }[m[2]]
  );
};
const memory = async () => {
  if (!args.container) return NaN;
  try {
    const { stdout } = await execFileAsync('docker', [
      'stats',
      '--no-stream',
      '--format',
      '{{.MemUsage}}',
      args.container
    ]);
    return toMiB(stdout.split('/')[0]);
  } catch {
    return NaN; // container gone (killed / out of memory)
  }
};
const running = async () => {
  if (!args.container) return true;
  try {
    const { stdout } = await execFileAsync('docker', [
      'inspect',
      '-f',
      '{{.State.Running}} {{.State.OOMKilled}} {{.RestartCount}}',
      args.container
    ]);
    return stdout.trim();
  } catch {
    return 'missing';
  }
};
const diskMiB = async () => {
  if (!args['data-dir']) return NaN;
  try {
    // Blocks really used (TDB2 files are sparse, so their apparent size is far larger than what they occupy)
    const { stdout } = await execFileAsync('sudo', ['du', '-sk', args['data-dir']]);
    return parseInt(stdout) / 1024;
  } catch {
    return NaN;
  }
};

let peak = 0;
let sampling = true;
const sampler = (async () => {
  while (sampling && args.container) {
    peak = Math.max(peak, (await memory()) || 0);
    await new Promise(r => setTimeout(r, 1000));
  }
})();
const percentile = (values, p) => {
  if (!values.length) return NaN;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))];
};

const result = { kind: args.kind, datasets: N, resources: RESOURCES, concurrency: CONCURRENCY, phases: [], errors: [] };
const phase = async (label, fn) => {
  peak = 0;
  const started = Date.now();
  const out = (await fn()) || {};
  const latencies = out.latencies;
  const seconds = (Date.now() - started) / 1000;
  const row = {
    phase: label,
    seconds: +seconds.toFixed(1),
    ops: latencies?.length ?? null,
    failures: out.failures ?? 0,
    opsPerSecond: latencies ? +(latencies.length / seconds).toFixed(1) : null,
    p50ms: latencies?.length ? +percentile(latencies, 50).toFixed(1) : null,
    p95ms: latencies?.length ? +percentile(latencies, 95).toFixed(1) : null,
    p99ms: latencies?.length ? +percentile(latencies, 99).toFixed(1) : null,
    peakMiB: peak ? Math.round(peak) : null,
    endMiB: Math.round(await memory()) || null,
    diskMiB: Math.round(await diskMiB()) || null,
    container: await running(),
    ...out.extra
  };
  result.phases.push(row);
  console.log(JSON.stringify(row));
};

// Runs worker over items with CONCURRENCY workers; stops after too many failures in a row (store saturated / dead)
const pool = async (items, worker, { deadline = Infinity } = {}) => {
  const latencies = [];
  let next = 0;
  let failures = 0;
  let consecutive = 0;
  let stopped = null;
  const ok = [];
  await Promise.all(
    Array.from({ length: CONCURRENCY }, async () => {
      while (next < items.length && !stopped) {
        if (Date.now() > deadline) {
          stopped = 'time limit';
          break;
        }
        const item = items[next++];
        const start = performance.now();
        try {
          await worker(item);
          latencies.push(performance.now() - start);
          ok.push(item);
          consecutive = 0;
        } catch (e) {
          failures++;
          consecutive++;
          if (result.errors.length < 20) result.errors.push(`${item}: ${e.message.slice(0, 200)}`);
          if (consecutive >= parseInt(args['max-failures'])) stopped = `${consecutive} failures in a row`;
        }
      }
    })
  );
  return { latencies, failures, ok, stopped };
};
const wait = seconds => new Promise(r => setTimeout(r, seconds * 1000));

result.startMiB = Math.round(await memory()) || null;
let usable = names;
await phase(`create + load ${N} Pods (${RESOURCES} resources each)`, async () => {
  const out = await pool(names, loadDataset, { deadline: Date.now() + parseInt(args['load-timeout']) * 1000 });
  usable = out.ok;
  return { ...out, extra: { podsLoaded: out.ok.length, stoppedBecause: out.stopped } };
});
result.podsLoaded = usable.length;
if (usable.length) {
  await phase(`idle ${args.idle}s`, () => wait(parseInt(args.idle)));
  const ACTIVE = Math.min(parseInt(args.active), usable.length);
  await phase(`mixed activity on ${ACTIVE} Pods for ${args.duration}s`, async () => {
    const latencies = [];
    let failures = 0;
    const end = Date.now() + parseInt(args.duration) * 1000;
    await Promise.all(
      Array.from({ length: CONCURRENCY }, async () => {
        while (Date.now() < end) {
          const name = usable[random(ACTIVE)];
          const op = mix[random(mix.length)];
          const start = performance.now();
          try {
            await operations[op](name);
            latencies.push(performance.now() - start);
          } catch (e) {
            failures++;
            if (result.errors.length < 20) result.errors.push(`${op} ${name}: ${e.message.slice(0, 200)}`);
          }
        }
      })
    );
    return { latencies, failures };
  });
  // Fan-out-like access: every Pod touched once (cold for Oxigraph past MAX_OPEN_DATASETS)
  await phase(`sweep: one container query on each of the ${usable.length} Pods`, () =>
    pool(usable, operations.listContainer)
  );
  await phase(`sweep: one write on each of the ${usable.length} Pods`, () => pool(usable, operations.createResource));
  await phase(`idle ${args.idle}s`, () => wait(parseInt(args.idle)));
}
sampling = false;
await sampler;
console.table(
  result.phases.map(({ phase: p, seconds, ops, failures, opsPerSecond, p50ms, p95ms, peakMiB, endMiB, diskMiB }) => ({
    p,
    seconds,
    ops,
    failures,
    opsPerSecond,
    p50ms,
    p95ms,
    peakMiB,
    endMiB,
    diskMiB
  }))
);
if (args.out) await writeFile(args.out, JSON.stringify(result, null, 2));
