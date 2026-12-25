// How much it costs Oxigraph to hold Pods open and to reopen them (research only). Loads N small Pod datasets
// (default graph + webacl + mirror graphs, ~2,700 quads each, like the backend bench template at 100 notes), then
// reads from K distinct Pods in random order with C concurrent clients and reports queries/s, latency and the
// server's resident memory and open-file count (from /proc of the given pid, or a docker container).
// Usage: node open-cost.mjs --url http://127.0.0.1:3040 --password pw --pods 3000 --spreads 500,2000,3000
//          [--pid <server pid> | --container <name>] [--duration 30] [--concurrency 16] [--skip-load]
import { readFile } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { parseArgs, promisify } from 'node:util';
import { createClient } from './store.mjs';

const { values: args } = parseArgs({
  options: {
    url: { type: 'string', default: 'http://127.0.0.1:3040' },
    password: { type: 'string', default: 'admin' },
    pods: { type: 'string', default: '3000' },
    spreads: { type: 'string', default: '500,2000,3000' },
    pid: { type: 'string' },
    container: { type: 'string' },
    duration: { type: 'string', default: '30' },
    concurrency: { type: 'string', default: '16' },
    'skip-load': { type: 'boolean', default: false }
  }
});
const run = promisify(execFile);
const store = createClient({ url: args.url, password: args.password, kind: 'oxigraph' });
const N = parseInt(args.pods, 10);
const name = i => `p${i}`;
const AS = 'https://www.w3.org/ns/activitystreams#';
const podQuads = n => {
  const b = `http://localhost:3000/${n}`;
  const out = [];
  for (let i = 0; i < 100; i++) {
    const s = `<${b}/data/${i}>`;
    out.push(`${s} <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <${AS}Note> .`);
    for (let k = 0; k < 14; k++) out.push(`${s} <${AS}p${k}> "value ${k} of note ${i} in ${n}" .`);
    out.push(`<${b}/data> <http://www.w3.org/ns/ldp#contains> ${s} .`);
    for (let k = 0; k < 10; k++)
      out.push(`<${b}/_acl/${i}#${k}> <http://www.w3.org/ns/auth/acl#accessTo> ${s} <http://semapps.org/webacl> .`);
  }
  for (let i = 0; i < 60; i++)
    out.push(`<https://remote.example/${n}/${i}> <${AS}content> "remote ${i}" <http://semapps.org/mirror> .`);
  return out.join('\n');
};
const stats = async () => {
  try {
    if (args.pid) {
      const status = await readFile(`/proc/${args.pid}/status`, 'utf8');
      const fds = (await run('sh', ['-c', `ls /proc/${args.pid}/fd | wc -l`])).stdout.trim();
      return { rssMiB: Math.round(parseInt(/VmRSS:\s+(\d+)/.exec(status)[1], 10) / 1024), threads: parseInt(/Threads:\s+(\d+)/.exec(status)[1], 10), fds: parseInt(fds, 10) };
    }
    if (args.container) {
      const { stdout } = await run('docker', ['exec', args.container, 'sh', '-c', 'grep -E "VmRSS|Threads" /proc/1/status; ls /proc/1/fd | wc -l']);
      const [rss, threads, fds] = stdout.trim().split('\n');
      return { rssMiB: Math.round(parseInt(/\d+/.exec(rss)[0], 10) / 1024), threads: parseInt(/\d+/.exec(threads)[0], 10), fds: parseInt(fds, 10) };
    }
  } catch {
    // The process or container may be gone; report no figures rather than fail the run
  }
  return {};
};
const pct = (v, p) => (v.length ? +[...v].sort((a, b) => a - b)[Math.min(v.length - 1, Math.floor((p / 100) * v.length))].toFixed(1) : null);

if (!args['skip-load']) {
  const t = Date.now();
  let next = 0;
  await Promise.all(
    Array.from({ length: 8 }, async () => {
      while (next < N) {
        const n = name(next++);
        await store.createDataset(n);
        await store.load(n, podQuads(n));
      }
    })
  );
  console.log(JSON.stringify({ phase: `load ${N} Pods`, seconds: (Date.now() - t) / 1000, ...(await stats()) }));
  await new Promise(r => setTimeout(r, 5000));
}
// A spread wider than the Pods there are would query missing datasets, whose fast 404s inflate the rate
for (const k of [...new Set(args.spreads.split(',').map(Number).map(k => Math.min(k, N)))]) {
  const lat = [];
  let errors = 0;
  const end = Date.now() + parseInt(args.duration, 10) * 1000;
  let peak = {};
  const sampler = (async () => {
    while (Date.now() < end) {
      const s = await stats();
      if ((s.rssMiB || 0) > (peak.rssMiB || 0)) peak = s;
      await new Promise(r => setTimeout(r, 1000));
    }
  })();
  await Promise.all(
    Array.from({ length: parseInt(args.concurrency, 10) }, async () => {
      while (Date.now() < end) {
        const n = name(Math.floor(Math.random() * k));
        const t = performance.now();
        try {
          await store.select(n, `SELECT ?p ?o WHERE { <http://localhost:3000/${n}/data/${Math.floor(Math.random() * 100)}> ?p ?o }`);
          lat.push(performance.now() - t);
        } catch {
          errors++;
        }
      }
    })
  );
  await sampler;
  console.log(JSON.stringify({ phase: `reads spread over ${k} Pods`, queriesPerSecond: Math.round(lat.length / parseInt(args.duration, 10)), p50ms: pct(lat, 50), p95ms: pct(lat, 95), p99ms: pct(lat, 99), errors, peak, end: await stats() }));
}
