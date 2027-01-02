#!/usr/bin/env node
/**
 * Redis vs Valkey for the stream pattern the sidecar uses (research only): producers XADD, a consumer group reads
 * with XREADGROUP, and each message is deleted once acknowledged (XACK + XDEL, "delete-on-ack"), with producers
 * checking XLEN before adding (admission). Measures throughput, delivery latency and server memory.
 *
 * Phases:
 *   1. backlog: add N messages with no consumer, then report memory per message (what a burst costs while workers lag)
 *   2. drain: consumers read, acknowledge and delete the backlog
 *   3. steady: producers and consumers together for --duration seconds
 *
 * Usage: node scripts/stream-bench.ts --url redis://127.0.0.1:6379/0 [--messages 200000] [--size 1024]
 *          [--consumers 4] [--producers 4] [--batch 100] [--duration 60] [--max-len 500000] [--out result.json]
 */
const { parseArgs } = require('util');
const { writeFile } = require('fs/promises');
const Redis = require('ioredis');

// The ioredis commands this benchmark uses (ioredis 4 ships no type declarations).
interface StreamPipeline {
  xadd(...args: string[]): StreamPipeline;
  xack(...args: string[]): StreamPipeline;
  xdel(...args: string[]): StreamPipeline;
  exec(): Promise<unknown>;
}
interface RedisClient {
  info(section: string): Promise<string>;
  xlen(key: string): Promise<number>;
  pipeline(): StreamPipeline;
  xreadgroup(...args: (string | number)[]): Promise<[string, [string, string[]][]][] | null>;
}

const { values: args } = parseArgs({
  options: {
    url: { type: 'string', default: 'redis://127.0.0.1:6379/0' },
    messages: { type: 'string', default: '200000' },
    size: { type: 'string', default: '1024' },
    consumers: { type: 'string', default: '4' },
    producers: { type: 'string', default: '4' },
    batch: { type: 'string', default: '100' },
    duration: { type: 'string', default: '60' },
    'max-len': { type: 'string', default: '500000' },
    out: { type: 'string' }
  }
});
const STREAM = 'bench:inbound';
const GROUP = 'workers';
const N = parseInt(args.messages, 10);
const BATCH = parseInt(args.batch, 10);
const MAX_LEN = parseInt(args['max-len'], 10);
const payload = 'x'.repeat(parseInt(args.size, 10));
// The backlog phase has no consumers, so a backlog above the cap would wait forever for room
if (N > MAX_LEN) {
  console.error(`--messages (${N}) must not exceed --max-len (${MAX_LEN}): the backlog phase would never finish`);
  process.exit(2);
}
const percentile = (values: number[], p: number) => {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  return +sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))]!.toFixed(2);
};

const memory = async (redis: RedisClient) => {
  const info = await redis.info('memory');
  const get = (k: string) => parseInt(new RegExp(`^${k}:(\\d+)`, 'm').exec(info)?.[1] || '0', 10);
  return {
    usedMiB: +(get('used_memory') / 1048576).toFixed(1),
    rssMiB: +(get('used_memory_rss') / 1048576).toFixed(1)
  };
};

// Adds `count` messages in pipelines of BATCH, refusing (and waiting) while the stream is at MAX_LEN
const produce = async (redis: RedisClient, count: number, stop: () => boolean) => {
  let added = 0;
  let refused = 0;
  while (added < count && !stop()) {
    if ((await redis.xlen(STREAM)) >= MAX_LEN) {
      refused++;
      await new Promise(r => setTimeout(r, 5));
      continue;
    }
    const pipeline = redis.pipeline();
    const n = Math.min(BATCH, count - added);
    for (let i = 0; i < n; i++) pipeline.xadd(STREAM, '*', 't', `${Date.now()}`, 'body', payload);
    await pipeline.exec();
    added += n;
  }
  return { added, refused };
};

const consume = async (redis: RedisClient, name: string, stop: () => boolean, latencies: number[]) => {
  let handled = 0;
  while (!stop()) {
    const res = await redis.xreadgroup('GROUP', GROUP, name, 'COUNT', BATCH, 'BLOCK', 200, 'STREAMS', STREAM, '>');
    if (!res) continue;
    const entries = res[0]![1];
    const ids = entries.map(([id]) => id);
    const now = Date.now();
    for (const [, fields] of entries) latencies.push(now - parseInt(fields[1]!, 10));
    await redis
      .pipeline()
      .xack(STREAM, GROUP, ...ids)
      .xdel(STREAM, ...ids)
      .exec();
    handled += ids.length;
  }
  return handled;
};

(async () => {
  const admin = new Redis(args.url);
  const server = (await admin.info('server')).match(/^(redis_version|valkey_version|server_name):(.*)$/gm);
  await admin.del(STREAM);
  await admin.xgroup('CREATE', STREAM, GROUP, '$', 'MKSTREAM');
  const result: {
    server: unknown;
    messages: number;
    sizeBytes: number;
    phases: Record<string, unknown>[];
    baseline?: Awaited<ReturnType<typeof memory>>;
  } = { server, messages: N, sizeBytes: payload.length, phases: [] };
  const base = await memory(admin);
  result.baseline = base;

  // 1. backlog
  let t = Date.now();
  const producers = Array.from({ length: parseInt(args.producers, 10) }, () => new Redis(args.url));
  const share = Math.ceil(N / producers.length);
  await Promise.all(producers.map(p => produce(p, share, () => false)));
  const backlogSeconds = (Date.now() - t) / 1000;
  const afterBacklog = await memory(admin);
  const len = await admin.xlen(STREAM);
  result.phases.push({
    phase: `backlog of ${len} messages`,
    seconds: +backlogSeconds.toFixed(1),
    addedPerSecond: Math.round(len / backlogSeconds),
    memory: afterBacklog,
    bytesPerMessage: Math.round(((afterBacklog.usedMiB - base.usedMiB) * 1048576) / len)
  });

  // 2. drain
  t = Date.now();
  const consumers = Array.from({ length: parseInt(args.consumers, 10) }, () => new Redis(args.url));
  let drained = false;
  const watcher = (async () => {
    while (!drained && Date.now() - t < 600000) {
      await new Promise(r => setTimeout(r, 100));
      if ((await admin.xlen(STREAM)) === 0) drained = true;
    }
    drained = true;
  })();
  const drainLat: number[] = [];
  const handled = await Promise.all(consumers.map((c, i) => consume(c, `c${i}`, () => drained, drainLat)));
  await watcher;
  const drainSeconds = (Date.now() - t) / 1000;
  const total = handled.reduce((a, b) => a + b, 0);
  result.phases.push({
    phase: 'drain the backlog (read, ack, delete)',
    seconds: +drainSeconds.toFixed(1),
    handled: total,
    handledPerSecond: Math.round(total / drainSeconds),
    latencyP50ms: percentile(drainLat, 50),
    latencyP95ms: percentile(drainLat, 95),
    memory: await memory(admin),
    lengthAfter: await admin.xlen(STREAM)
  });

  // 3. steady: producers and consumers together
  const durationMs = parseInt(args.duration, 10) * 1000;
  t = Date.now();
  const stop = () => Date.now() - t > durationMs;
  let peak = 0;
  const sampler = (async () => {
    while (!stop()) {
      peak = Math.max(peak, (await memory(admin)).usedMiB);
      await new Promise(r => setTimeout(r, 1000));
    }
  })();
  const steadyLat: number[] = [];
  const [produced, consumed] = await Promise.all([
    Promise.all(producers.map(p => produce(p, Number.MAX_SAFE_INTEGER, stop))),
    Promise.all(consumers.map((c, i) => consume(c, `c${i}`, stop, steadyLat)))
  ]);
  await sampler;
  const seconds = (Date.now() - t) / 1000;
  const deliveredCount = consumed.reduce((a, b) => a + b, 0);
  result.phases.push({
    phase: `steady: ${producers.length} producers, ${consumers.length} consumers for ${args.duration} s`,
    seconds: +seconds.toFixed(1),
    addedPerSecond: Math.round(produced.reduce((a, b) => a + b.added, 0) / seconds),
    deliveredPerSecond: Math.round(deliveredCount / seconds),
    admissionRefusals: produced.reduce((a, b) => a + b.refused, 0),
    latencyP50ms: percentile(steadyLat, 50),
    latencyP95ms: percentile(steadyLat, 95),
    latencyP99ms: percentile(steadyLat, 99),
    peakUsedMiB: peak,
    lengthAtEnd: await admin.xlen(STREAM),
    memoryAtEnd: await memory(admin)
  });

  console.log(JSON.stringify(result, null, 2));
  if (args.out) await writeFile(args.out, JSON.stringify(result, null, 2));
  process.exit(0);
})().catch(e => {
  console.error(e);
  process.exit(1);
});
