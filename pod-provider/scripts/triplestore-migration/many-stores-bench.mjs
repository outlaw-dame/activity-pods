// RocksDB settings for many small stores (research only): one Oxigraph image, run in Docker with a set of
// environment variables, N Pods each written by 100 SPARQL updates (as the backend writes), then:
//   - disk per Pod;
//   - memory per open Pod, opened by a read only, then by a write;
//   - reads spread over every Pod with a third held open (reopen churn).
// Usage: node many-stores-bench.mjs --image IMAGE --label LABEL [--pods 1000] [--env K=V ...] [--out file.json]
import { execFileSync, execSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';

const { values: args } = parseArgs({
  options: {
    image: { type: 'string' },
    label: { type: 'string' },
    pods: { type: 'string', default: '1000' },
    env: { type: 'string', multiple: true, default: [] },
    out: { type: 'string' }
  }
});
const PODS = parseInt(args.pods, 10);
const NOTES = 100;
const PASSWORD = 'bench-password-long-enough';
const URL_ = 'http://127.0.0.1:3070';
const DATA = '/tmp/many-stores-data';
const auth = 'Basic ' + Buffer.from(`admin:${PASSWORD}`).toString('base64');
const sh = cmd => execSync(cmd, { stdio: ['ignore', 'pipe', 'inherit'] }).toString().trim();

const start = async extra => {
  sh('docker rm -f many-stores >/dev/null 2>&1 || true');
  const env = [...args.env, ...extra, `ADMIN_PASSWORD=${PASSWORD}`, 'FLUSH_AFTER=2', 'CLOSE_AFTER=100000'];
  execFileSync('docker', ['run', '-d', '--name', 'many-stores', '--memory', '8g', '--cpus', '2',
    '--ulimit', 'nofile=1048576:1048576', ...env.flatMap(e => ['-e', e]), '-v', `${DATA}:/data`,
    '-p', '127.0.0.1:3070:3030', args.image], { stdio: 'ignore' });
  for (let i = 0; i < 300; i++) {
    try { if ((await fetch(`${URL_}/$/ping`)).ok) return; } catch { /* not listening yet */ }
    await new Promise(r => setTimeout(r, 200));
  }
  throw new Error('store did not start');
};
const stop = () => sh('docker stop -t 30 many-stores >/dev/null && docker rm many-stores >/dev/null');
const rssMb = () => {
  const pid = sh('docker inspect -f {{.State.Pid}} many-stores');
  return parseInt(sh(`sudo awk '/^VmRSS:/ {print $2}' /proc/${pid}/status`), 10) / 1024;
};
const req = async (path, body, type, accept) => {
  const res = await fetch(URL_ + path, { method: 'POST', body, headers: { Authorization: auth, 'Content-Type': type, ...(accept ? { Accept: accept } : {}) } });
  if (!res.ok) throw new Error(`${path} ${res.status} ${await res.text()}`);
  return res;
};
const pool = async (items, n, fn) => { let i = 0; await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const k = i++; await fn(items[k]); } })); };
const AS = 'https://www.w3.org/ns/activitystreams#';
const ACL = 'http://www.w3.org/ns/auth/acl#';
const note = (pod, i) => {
  const b = `http://localhost:3000/${pod}`;
  const s = `<${b}/data/notes/${i}>`;
  return `INSERT DATA { ${s} a <${AS}Note> ; <${AS}content> "Note ${i} of ${pod}: an ordinary post of a sentence or two, the kind people write every day on a social network." ; <${AS}published> "2026-12-04T10:${String(i % 60).padStart(2, '0')}:00Z" ; <${AS}attributedTo> <${b}> ; <${AS}to> <${AS}Public> .
    <${b}/data/notes> <http://www.w3.org/ns/ldp#contains> ${s} .
    GRAPH <http://semapps.org/webacl> { <${b}/_acl/notes/${i}#Read> a <${ACL}Authorization> ; <${ACL}accessTo> ${s} ; <${ACL}agent> <${b}> ; <${ACL}mode> <${ACL}Read> . } }`;
};
const pods = Array.from({ length: PODS }, (_, i) => `p${i}`);
const ask = pod => req(`/${pod}/query`, `ASK { <http://localhost:3000/${pod}/data/notes/7> ?p ?o }`, 'application/sparql-query', 'application/sparql-results+json').then(r => r.text());

sh(`sudo rm -rf ${DATA} && mkdir -p ${DATA}`);
const out = { label: args.label, image: args.image, env: args.env, pods: PODS };
await start([`MAX_OPEN_DATASETS=${PODS + 10}`]);
const t0 = Date.now();
await pool(pods, 8, pod => req('/$/datasets', `dbName=${pod}&dbType=tdb2`, 'application/x-www-form-urlencoded'));
const writes = pods.flatMap(pod => Array.from({ length: NOTES }, (_, i) => [pod, i]));
await pool(writes, 16, ([pod, i]) => req(`/${pod}/update`, note(pod, i), 'application/sparql-update'));
out.writesPerSec = Math.round(writes.length / ((Date.now() - t0) / 1000));
out.rssAfterWritesMb = Math.round(rssMb());
await new Promise(r => setTimeout(r, 6000));
stop();
out.diskKbPerPod = Math.round(parseInt(sh(`sudo du -sk ${DATA}/databases`), 10) / PODS);

await start([`MAX_OPEN_DATASETS=${PODS + 10}`]);
await new Promise(r => setTimeout(r, 1000));
const base = rssMb();
await pool(pods, 8, ask);
await new Promise(r => setTimeout(r, 1000));
const ro = rssMb();
await pool(pods, 8, pod => req(`/${pod}/update`, `INSERT DATA { <http://localhost:3000/${pod}/x> <${AS}name> "x" }`, 'application/sparql-update'));
await new Promise(r => setTimeout(r, 1000));
const rw = rssMb();
out.kbPerOpenPodReadOnly = Math.round(((ro - base) * 1024) / PODS);
out.kbPerOpenPodReadWrite = Math.round(((rw - base) * 1024) / PODS);
stop();

await start([`MAX_OPEN_DATASETS=${Math.floor(PODS / 3)}`]);
let n = 0; let failed = 0; const lat = []; const end = Date.now() + 30000;
await Promise.all(Array.from({ length: 16 }, async () => {
  while (Date.now() < end) {
    const pod = pods[Math.floor(Math.random() * PODS)]; const s = performance.now();
    // A failed read is counted, not fatal, so a store that falls over still gets a result row
    try { await ask(pod); lat.push(performance.now() - s); n++; } catch { failed++; }
  }
}));
lat.sort((a, b) => a - b);
out.spreadReqPerSec = Math.round(n / 30);
out.spreadFailed = failed;
out.spreadP50ms = lat.length ? +lat[Math.floor(lat.length / 2)].toFixed(1) : null;
out.spreadP95ms = lat.length ? +lat[Math.floor(lat.length * 0.95)].toFixed(1) : null;
out.rssSpreadMb = Math.round(rssMb());
stop();
sh(`sudo rm -rf ${DATA}`);
console.log(JSON.stringify(out));
if (args.out) writeFileSync(args.out, JSON.stringify(out));
