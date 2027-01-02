'use strict';

// Measurement-only. Times inbound delivery of one remote post to N local Pods the way the sidecar hands
// it over today: one activitypub.inbox.post per recipient inbox, the HTTP signature already verified
// (skipSignatureValidation, the actor as webId), with bounded concurrency. Activity and object IRIs are
// deterministic per (count, sample), so two variants started from the same snapshot store the same data
// and the dataset digest can compare them.
//
// Usage: node scripts/apdm-inbound-measure.ts <manifest> <recipientCount>
// Env: APDM_INBOUND_SAMPLES (default 3), APDM_INBOUND_CONCURRENCY (default 8), APDM_INBOUND_MODE
// (per-inbox, or batch: one apdm.inbound-batch.deliver call for every inbox), SEMAPPS_REDIS_TRANSPORTER_URL.

const fs = require('fs');
const path = require('path');
const { ServiceBroker } = require('moleculer');

const REMOTE = 'https://remote.example';
const ACTOR = `${REMOTE}/users/bench`;
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';

type Broker = import('moleculer').ServiceBroker;
interface Recipient {
  inbox: string;
  username?: string;
}
interface BatchResult {
  targetInbox: string;
  status: number;
  error?: string;
}

function positiveInteger(value: unknown, fallback: number | undefined, label: string) {
  const parsed = Number(value === undefined ? fallback : value);
  if (!Number.isInteger(parsed) || parsed <= 0) throw new Error(`${label} must be a positive integer`);
  return parsed;
}

async function boundedMap<T, R>(items: T[], concurrency: number, fn: (item: T, index: number) => Promise<R>) {
  const results: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (next < items.length) {
      const index = next++;
      results[index] = await fn(items[index]!, index);
    }
  });
  await Promise.all(workers);
  return results;
}

function inboundActivity(recipientCount: number, sample: number) {
  const key = `bench-${recipientCount}-${sample}`;
  const published = new Date(Date.UTC(2026, 11, 3, 0, recipientCount % 60, sample % 60)).toISOString();
  return {
    '@context': 'https://www.w3.org/ns/activitystreams',
    id: `${REMOTE}/activities/${key}`,
    type: 'Create',
    actor: ACTOR,
    published,
    to: [PUBLIC],
    cc: [`${ACTOR}/followers`],
    object: {
      id: `${REMOTE}/notes/${key}`,
      type: 'Note',
      attributedTo: ACTOR,
      content: `Inbound fan-out benchmark ${key} #apdmbench`,
      // A hashtag gives the object a blank node, like most real posts.
      tag: [{ type: 'Hashtag', name: '#apdmbench', href: `${REMOTE}/tags/apdmbench` }],
      published,
      to: [PUBLIC],
      cc: [`${ACTOR}/followers`]
    }
  };
}

async function deliver(
  broker: Broker,
  recipients: Recipient[],
  activity: ReturnType<typeof inboundActivity>,
  concurrency: number,
  mode = 'per-inbox'
) {
  const started = process.hrtime.bigint();
  let failures: (string | null)[];
  if (mode === 'batch') {
    // One call for every recipient inbox, as the sidecar hands over copies of one activity together.
    const { results } = await broker.call<{ results: BatchResult[] }, Record<string, unknown>>(
      'apdm.inbound-batch.deliver',
      { collectionUris: recipients.map(recipient => recipient.inbox), activity },
      { meta: { webId: ACTOR, skipSignatureValidation: true } }
    );
    failures = results
      .filter(result => result.status >= 300)
      .map(result => `${result.targetInbox}: ${result.status} ${result.error || ''}`);
  } else {
    const outcomes = await boundedMap(recipients, concurrency, async recipient => {
      try {
        await broker.call(
          'activitypub.inbox.post',
          { collectionUri: recipient.inbox, ...activity },
          { meta: { webId: ACTOR, skipSignatureValidation: true } }
        );
        return null;
      } catch (error) {
        return `${recipient.username}: ${(error as Error).message}`;
      }
    });
    failures = outcomes.filter(Boolean);
  }
  const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
  return { elapsedMs, failures };
}

async function main(argv = process.argv.slice(2)) {
  const manifestPath = path.resolve(argv[0] || './measurements/apdm-p8-actors.json');
  const recipientCount = positiveInteger(argv[1], undefined, 'recipient count');
  const samples = positiveInteger(process.env.APDM_INBOUND_SAMPLES, 3, 'samples');
  const concurrency = positiveInteger(process.env.APDM_INBOUND_CONCURRENCY, 8, 'concurrency');
  const mode = process.env.APDM_INBOUND_MODE === 'batch' ? 'batch' : 'per-inbox';
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const recipients: Recipient[] = manifest.recipients.slice(0, recipientCount);
  if (recipients.length !== recipientCount || recipients.some(r => !r.inbox)) {
    throw new Error(`Manifest has fewer than ${recipientCount} recipients with an inbox`);
  }
  const broker: Broker = new ServiceBroker({
    nodeID: `apdm-inbound-runner-${process.pid}-${Date.now()}`,
    logger: false,
    transporter: process.env.SEMAPPS_REDIS_TRANSPORTER_URL || 'redis://localhost:6379/12',
    requestTimeout: 120_000,
    retryPolicy: { enabled: false }
  });
  await broker.start();
  try {
    await broker.waitForServices(
      mode === 'batch' ? ['activitypub.inbox', 'apdm.inbound-batch'] : ['activitypub.inbox'],
      120_000
    );
    // One warmup on a sample index no measured run uses, so caches and JIT are warm for every variant.
    await deliver(broker, recipients, inboundActivity(recipientCount, 0), concurrency, mode);
    for (let sample = 1; sample <= samples; sample++) {
      const result = await deliver(broker, recipients, inboundActivity(recipientCount, sample), concurrency, mode);
      process.stdout.write(
        `INBOUND mode=${mode} recipients=${recipientCount} sample=${sample} elapsedMs=${result.elapsedMs.toFixed(0)} perRecipientMs=${(
          result.elapsedMs / recipientCount
        ).toFixed(2)} failures=${result.failures.length}\n`
      );
      for (const failure of result.failures.slice(0, 3)) process.stdout.write(`INBOUND failure ${failure}\n`);
    }
  } finally {
    await broker.stop();
  }
}

if (require.main === module) {
  main().catch(error => {
    process.stderr.write(`${error.stack || error.message}\n`);
    process.exit(1);
  });
}

module.exports = { inboundActivity, boundedMap };
