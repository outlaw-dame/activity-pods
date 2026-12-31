import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { performance } from 'node:perf_hooks';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { startBullAgeRetention } from '../utils/bull-age-retention.mts';

// Narrow structural types for the exact Bull 3 fixture API; the installed
// Bull package does not ship TypeScript declarations.
interface ProofJob {
  data: { fail?: boolean };
  attemptsMade: number;
  getState(): Promise<string>;
  retry(): Promise<void>;
  remove(): Promise<void>;
  log(message: string): Promise<unknown>;
}
interface ProofMulti {
  zadd(key: string, score: number, member: string): ProofMulti;
  hset(key: string, field: string, value: number): ProofMulti;
  exec(): Promise<[Error | null, unknown][]>;
}
interface ProofClient {
  eval(...args: unknown[]): Promise<unknown>;
  multi(): ProofMulti;
  zrangebyscore(...args: (string | number)[]): Promise<string[]>;
  lrange(key: string, start: number, stop: number): Promise<string[]>;
  zadd(key: string, score: number, member: string): Promise<number>;
  hset(key: string, field: string, value: string): Promise<number>;
  hdel(key: string, field: string): Promise<number>;
  set(...args: (string | number)[]): Promise<unknown>;
  sadd(key: string, ...members: string[]): Promise<number>;
  smembers(key: string): Promise<string[]>;
  hget(key: string, field: string): Promise<string | null>;
  get(key: string): Promise<string | null>;
  exists(...keys: string[]): Promise<number>;
  zscore(key: string, member: string): Promise<string | null>;
  zrem(key: string, member: string): Promise<number>;
  del(key: string): Promise<number>;
}
interface ProofQueue {
  name: string;
  client: ProofClient;
  toKey(key: string): string;
  isReady(): Promise<unknown>;
  add(data: object, options: object): Promise<ProofJob>;
  addBulk(jobs: object[]): Promise<ProofJob[]>;
  getJob(id: string): Promise<ProofJob | null>;
  getCompletedCount(): Promise<number>;
  getFailedCount(): Promise<number>;
  process(concurrency: number, processor: (job: ProofJob) => Promise<unknown>): Promise<unknown>;
  process(processor: (job: ProofJob) => Promise<unknown>): Promise<unknown>;
  pause(local: boolean): Promise<void>;
  resume(local: boolean): Promise<void>;
  close(doNotWait?: boolean): Promise<void>;
  clean(grace: number, status: 'completed' | 'failed', limit: number): Promise<unknown>;
}
interface BullConstructor {
  new(name: string, url: string, options: { prefix: string }): ProofQueue;
}
async function mustJob(q: ProofQueue, id: string): Promise<ProofJob> {
  const job = await q.getJob(id);
  assert(job, 'missing job ' + id);
  return job;
}

const require = createRequire(import.meta.url);
const url = 'redis://127.0.0.1:6398/11';
const Bull = require('bull') as BullConstructor;
assert.equal(process.env.CI, 'true');
assert.equal(process.env.BULL_RETENTION_PROOF_DISPOSABLE, 'confirmed');
assert.equal(process.env.BULL_RETENTION_PROOF_URL, url);
assert.equal(require('bull/package.json').version, '3.29.3');
const prefix = 'bull-retention-proof-' + process.pid;
if (process.argv[2] === '--crash-after-commit') {
  const parentPrefix = process.argv[3];
  assert(parentPrefix && /^bull-retention-proof-[0-9]+$/.test(parentPrefix));
  const queue = new Bull('states', url, { prefix: parentPrefix });
  await queue.isReady();
  const proxy = {
    name: queue.name, toKey: queue.toKey.bind(queue), clean() { throw Error('unsafe fallback'); },
    client: { async eval(...args: unknown[]) {
      const response = await queue.client.eval(...args);
      assert(Array.isArray(response) && response[0] === 1, 'child must have committed one removal');
      // A real abrupt process exit immediately after Redis committed, before
      // the cleaner can account for the response or begin its next batch.
      process.exit(23);
    }}
  };
  await startBullAgeRetention({getQueue:()=>proxy,completedGraceMs:60000,failedGraceMs:60000,limit:1,maxBatches:1}).runOnce();
  throw Error('child failed to exit after committed batch');
}
const delay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
const queues: ProofQueue[] = [];
const warnings: unknown[] = [];
const logger = { warn(message: string, meta?: object) { warnings.push({ message, meta }); } };
async function until(label: string, predicate: () => Promise<boolean>) {
  const end = Date.now() + 12000;
  while (Date.now() < end) { if (await predicate()) return; await delay(25); }
  throw new Error('Timed out: ' + label);
}
async function pair(name: string) {
  const q = new Bull(name, url, { prefix });
  const worker = new Bull(name, url, { prefix });
  queues.push(q, worker);
  await q.isReady(); await worker.isReady();
  worker.process(12, async (job: ProofJob) => {
    if (job.data.fail) throw Error('fixture intentional failure');
    return { ok: true };
  });
  return { q, worker };
}
async function add(q: ProofQueue, id: string, fail = false) {
  return q.add({ fail }, { jobId: id, attempts: 1 });
}
async function age(q: ProofQueue, status: string, ids: string[], score: number) {
  const multi = q.client.multi();
  for (const id of ids) {
    multi.zadd(q.toKey(status), score, id);
    multi.hset(q.toKey(id), 'finishedOn', score);
  }
  const results = await multi.exec();
  assert(results.every(([error]: [Error | null, unknown]) => !error));
}
function retention(q: ProofQueue, options: Record<string, unknown> = {}) {
  return startBullAgeRetention({
    getQueue: () => q, completedGraceMs: 60000, failedGraceMs: 60000, logger,
    intervalMs: 600000, ...options,
  });
}
try {
  const { q, worker } = await pair('states');
  const completeIds = ['old-a','old-b','locked','recent','corrupt-double','malformed'];
  const failIds = ['legacy-race','retry-safe','failed-old','stalled-old'];
  await Promise.all([...completeIds.map(id => add(q,id)), ...failIds.map(id=>add(q,id,true))]);
  await until('real terminal jobs', async () => await q.getCompletedCount()===completeIds.length && await q.getFailedCount()===failIds.length);
  await worker.pause(true);
  const old = Date.now() - 3600000;
  await age(q,'completed',completeIds.filter(id=>id!=='recent'),old);
  await age(q,'failed',failIds,old);
  // Reproduce the exact prior race using the real Bull job API:
  // retention selected a failed id and fetched its handle, then an operator
  // reprocessed it, then old Job#remove unconditionally erased it from wait.
  const oldSelected = await q.client.zrangebyscore(q.toKey('failed'),'-inf',Date.now()-60000);
  assert(oldSelected.includes('legacy-race'));
  const staleHandle = await mustJob(q,'legacy-race');
  await (await mustJob(q,'legacy-race')).retry();
  assert.equal(await (await mustJob(q,'legacy-race')).getState(),'waiting');
  await staleHandle.remove();
  assert.equal(await q.getJob('legacy-race'),null);
  assert(!(await q.client.lrange(q.toKey('wait'),0,-1)).includes('legacy-race'));
  // Same actual reprocess before new atomic selector: must remain in wait.
  assert(oldSelected.includes('retry-safe'));
  await (await mustJob(q,'retry-safe')).retry();
  assert.equal(await (await mustJob(q,'retry-safe')).getState(),'waiting');
  // A terminal member whose score/finishedOn was refreshed no longer meets the grace.
  await age(q,'completed',['old-b'],Date.now());
  // These fixture anomalies have the exact Bull key shapes; never touch a
  // locked job or ambiguous double membership, and don't traverse malformed hashes.
  await q.client.set(q.toKey('locked:lock'),'fixture-owner','PX',60000);
  await q.client.zadd(q.toKey('failed'),old,'corrupt-double');
  await q.client.hdel(q.toKey('malformed'),'opts');
  await q.client.zadd(q.toKey('completed'),old,'ghost');
  await q.client.hdel(q.toKey('stalled-old'),'finishedOn');
  await q.client.hset(q.toKey('stalled-old'),'failedReason','job stalled more than allowable limit');
  await (await mustJob(q,'old-a')).log('fixture-only log');
  await q.client.zadd(q.toKey('priority'),1,'old-a');
  const limiterSet = q.toKey('limiter:proof:limited');
  await q.client.sadd(limiterSet,'old-a','unaffected');
  await q.client.hset(q.toKey('limiter:index'),'old-a',limiterSet);
  // A malformed limiter pointer must not allow deletion outside this queue.
  await q.client.hset(q.toKey('limiter:index'),'malformed',prefix + ':unrelated');
  await q.client.set(prefix + ':unrelated','keep');
  const c = retention(q,{limit:2,maxBatches:10});
  // Two independent cleaners can overlap without duplicating removal.
  const c2 = retention(q,{limit:2,maxBatches:10});
  const results = await Promise.all([c.runOnce(),c2.runOnce()]);
  // A concurrent offset can defer a page; a subsequent pass converges.
  results.push(await c.runOnce());
  c.stop();c2.stop();
  const completedRemoved = results.reduce((n,r)=>n+('completed' in r?r.completed:0),0);
  const failedRemoved = results.reduce((n,r)=>n+('failed' in r?r.failed:0),0);
  assert.equal(completedRemoved,2); // old-a + ghost
  assert.equal(failedRemoved,2); // failed-old + stalled-old
  assert.equal(await q.getJob('old-a'),null);
  assert.equal(await q.getJob('failed-old'),null);
  assert.equal(await q.getJob('stalled-old'),null);
  assert.equal(await q.client.zscore(q.toKey('completed'),'ghost'),null);
  assert.equal(await q.client.exists(q.toKey('old-a:logs')),0);
  assert.equal(await q.client.zscore(q.toKey('priority'),'old-a'),null);
  assert.deepEqual(await q.client.smembers(limiterSet),['unaffected']);
  assert.equal(await q.client.hget(q.toKey('limiter:index'),'old-a'),null);
  assert.equal(await q.client.get(prefix + ':unrelated'),'keep');
  for(const id of ['old-b','recent','locked','corrupt-double','malformed','retry-safe'])assert.equal(await q.client.exists(q.toKey(id)),1,id+' must survive');
  assert.equal(await (await mustJob(q,'retry-safe')).getState(),'waiting');
  assert.equal(await q.client.get(q.toKey('locked:lock')),'fixture-owner');
  // A lost cleaner acknowledgement after an actual script commit cannot
  // re-remove a later job or prevent the rest of the old work from converging.
  // The proxy only injects a lost response, not a fake Redis mutation.
  await q.client.del(q.toKey('locked:lock'));
  await q.client.hset(q.toKey('malformed'),'opts','{}');
  await q.client.hdel(q.toKey('limiter:index'),'malformed');
  await q.client.zrem(q.toKey('failed'),'corrupt-double');
  const beforeCrash=await q.getCompletedCount();
  const child=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--crash-after-commit',prefix],{timeout:15000,encoding:'utf8'});
  assert.equal(child.status,23,child.stderr);
  const lost=true;
  assert.equal(await q.getCompletedCount(),beforeCrash-1);
  const recovery=retention(q,{limit:1,maxBatches:1});
  let recovered=0;
  for(let i=0;i<4;i++){
    const pass=await recovery.runOnce();if('completed' in pass){assert(pass.completed<=1&&pass.failed<=1);recovered+=pass.completed;}
  }
  recovery.stop();
  assert.equal(recovered,2);
  for(const id of ['locked','malformed','corrupt-double'])assert.equal(await q.getJob(id),null);
  assert.equal(await (await mustJob(q,'retry-safe')).getState(),'waiting');
  assert.equal(await q.getCompletedCount(),2); // refreshed, recent
  assert.equal(await q.getFailedCount(),0);
  // Actual worker processes the retried only once after retention; the job is
  // intentionally failed again by its payload, not silently lost.
  await worker.resume(true);
  await until('retried job processed again',async()=>await q.getFailedCount()===1);
  const retried=await mustJob(q,'retry-safe');
  assert.equal(await retried.getState(),'failed');assert.equal(retried.attemptsMade,2);
  await worker.pause(true);
  // A genuinely active job has a real Bull lock, and a delayed job is not
  // eligible for terminal cleanup even when an aggressive old-age pass runs.
  const aq=new Bull('active',url,{prefix});
  const aw=new Bull('active',url,{prefix});queues.push(aq,aw);
  await aq.isReady();await aw.isReady();
  let releaseActive!:()=>void;
  const release=new Promise<void>(resolve=>{releaseActive=resolve;});
  aw.process(async()=>{await release;return 'active-completed';});
  const activeJob=await aq.add({fixture:true},{jobId:'active-fixture'});
  const delayedJob=await aq.add({fixture:true},{jobId:'delayed-fixture',delay:3600000});
  await until('genuine active lock',async()=>await activeJob.getState()==='active'&&!!(await aq.client.get(aq.toKey('active-fixture:lock'))));
  const activeCleaner=retention(aq,{now:()=>Date.now()+7200000});
  assert.deepEqual(await activeCleaner.runOnce(),{completed:0,failed:0});activeCleaner.stop();
  assert.equal(await activeJob.getState(),'active');assert.equal(await delayedJob.getState(),'delayed');
  releaseActive();
  await until('active job completed normally',async()=>await activeJob.getState()==='completed');
  // Matched actual jobs, old serial algorithm vs atomic batch. Fixture-only
  // scores are aged equally once the real workers have completed them.
  const n=500;
  const benchmark = async (name:string, atomic:boolean)=>{
    const {q:bq,worker:bw}=await pair(name);
    const ids=Array.from({length:n},(_,i)=>'sample-'+i);
    await bq.addBulk(ids.map(jobId=>({data:{fail:false},opts:{jobId}})));
    await until('benchmark terminals',async()=>await bq.getCompletedCount()===n);
    await bw.pause(true);
    await age(bq,'completed',ids,old);
    const start=performance.now();
    let removed=0;
    if(atomic){
      const cleaner=retention(bq,{limit:100,maxBatches:10});
      const pass=await cleaner.runOnce();cleaner.stop();
      assert('completed' in pass);removed=pass.completed;
    } else {
      const selected=await bq.client.zrangebyscore(bq.toKey('completed'),'-inf',Date.now()-60000,'LIMIT',0,n);
      for(const id of selected){const job=await bq.getJob(id);if(job)await job.remove();else await bq.client.zrem(bq.toKey('completed'),id);removed++;}
    }
    const ms=performance.now()-start;
    assert.equal(removed,n);assert.equal(await bq.getCompletedCount(),0);
    assert.equal(await bq.client.exists(...ids.map(id=>bq.toKey(id))),0);
    return {ms,removed};
  };
  const baseline=await benchmark('baseline',false);
  const candidate=await benchmark('atomic',true);
  console.log(JSON.stringify({bull:require('bull/package.json').version,baseline,candidate,wallSpeedup:baseline.ms/candidate.ms,
    oldRemovalLostRetry:true,newRetrySurvived:true,activeLockPreserved:true,changedScorePreserved:true,
    concurrentRemoval:{completedRemoved,failedRemoved},lostAckRecovered:lost,postLostAckCompleted:recovered,
    malformedPreservedUntilRepaired:true,ghostRemoved:true,stalledFailureRemoved:true,limiterBounded:true,
    warningCount:warnings.length},null,2));
} finally {
  // Unique fixture prefix; no database reset or other queue keys.
  for(const q of queues.reverse())await q.close(true).catch(()=>undefined);
}
