'use strict';

const crypto: typeof import('crypto') = require('crypto');
const fs: typeof import('fs') = require('fs');
const path: typeof import('path') = require('path');
const { ServiceBroker } = require('moleculer');
const { RdfJSONSerializer } = require('../RdfJSONSerializer.mts');
const { awaitActorBootstrap, normalizeRunId, signupWithCandidateRetries } = require('./apdm-phase8-real-measure.ts');
const {
  AS_PUBLIC,
  buildFixtureEvidence,
  createEvidenceLatch,
  validateRemoteActorUri
} = require('./adsp-p0-remote-origin-fixture.ts');

const DEFAULT_BASE_URL = 'http://localhost:3000';
const DEFAULT_TRANSPORTER_URL = 'redis://127.0.0.1:6379/12';
const DEFAULT_READY_TIMEOUT_MS = 120_000;
const DEFAULT_EVIDENCE_TIMEOUT_MS = 120_000;
const DEFAULT_ENDPOINT_STABILITY_MS = 2_000;
const DEFAULT_ENDPOINT_POLL_MS = 100;
const CORRELATION_SCHEMA = 'adsp.p2.w3.origin-correlation.v1';
const ROOT_ACTION = 'activitypub.outbox.post';
const W3_REPLICA_COUNTS = new Set([1, 2, 4]);

/** A broker whose registry can list the endpoints of an action (Moleculer's registry, or a test fake). */
interface EndpointSource {
  registry: { getActionEndpoints(actionName: string): { count?: () => number } | null | undefined };
}
type W3Broker = import('moleculer').ServiceBroker & EndpointSource;
/** What the W3 correlation artifact records about the measured root request. */
interface CorrelationEvidence {
  requestId: unknown;
  activityId: unknown;
  moleculerNamespace: unknown;
  expectedReplicas: unknown;
}
function sleep(ms: number) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function positiveInteger(value: unknown, fallback: unknown, label: string) {
  const parsed = Number(value === undefined ? fallback : value);
  if (!Number.isInteger(parsed) || parsed <= 0) throw new Error(`${label} must be a positive integer`);
  return parsed;
}

function validateReplicaCount(value: unknown) {
  if (typeof value === 'string' && !/^(?:1|2|4)$/u.test(value)) {
    throw new Error('ADSP P2 W3 expected replicas must be one of 1, 2, or 4');
  }
  const parsed = positiveInteger(value, undefined, 'ADSP P2 W3 expected replicas');
  if (!W3_REPLICA_COUNTS.has(parsed)) throw new Error('ADSP P2 W3 expected replicas must be one of 1, 2, or 4');
  return parsed;
}

function validateNamespace(value: unknown) {
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value || /[\r\n\0]/u.test(value)) {
    throw new Error('ADSP P2 W3 Moleculer namespace must be a non-empty, whitespace-free string');
  }
  return value;
}

function createW3RunnerBroker(transporterUrl: string, runId: unknown, namespace: unknown): W3Broker {
  const normalizedNamespace = validateNamespace(namespace);
  return new ServiceBroker({
    namespace: normalizedNamespace,
    nodeID: `adsp-p2-w3-remote-origin-${normalizeRunId(runId)}-${process.pid}`,
    logger: false,
    transporter: transporterUrl,
    serializer: new RdfJSONSerializer(),
    requestTimeout: DEFAULT_READY_TIMEOUT_MS,
    retryPolicy: { enabled: false },
    registry: { preferLocal: true }
  });
}

function endpointCount(broker: EndpointSource, actionName = ROOT_ACTION) {
  return broker.registry.getActionEndpoints(actionName)?.count?.() ?? 0;
}

async function waitForExactRootEndpoints(
  broker: EndpointSource,
  expectedReplicas: unknown,
  timeoutMs: unknown,
  {
    stabilityMs = DEFAULT_ENDPOINT_STABILITY_MS,
    pollMs = DEFAULT_ENDPOINT_POLL_MS,
    now = () => Date.now(),
    sleepFn = sleep
  }: {
    stabilityMs?: unknown;
    pollMs?: unknown;
    now?: () => number;
    sleepFn?: (ms: number) => Promise<unknown>;
  } = {}
) {
  const expected = validateReplicaCount(expectedReplicas);
  const timeout = positiveInteger(timeoutMs, undefined, 'endpoint readiness timeout');
  const stability = positiveInteger(stabilityMs, DEFAULT_ENDPOINT_STABILITY_MS, 'endpoint stability window');
  const poll = positiveInteger(pollMs, DEFAULT_ENDPOINT_POLL_MS, 'endpoint readiness poll interval');
  if (typeof now !== 'function' || typeof sleepFn !== 'function') {
    throw new Error('endpoint readiness clock and sleeper must be functions');
  }

  const deadline = now() + timeout;
  let stableSince: number | null = null;
  let observed = endpointCount(broker);
  while (now() < deadline) {
    observed = endpointCount(broker);
    if (observed === expected) {
      const current = now();
      if (stableSince === null) stableSince = current;
      if (current - stableSince >= stability) return expected;
    } else {
      // Endpoint advertisement can precede completion of all service started()
      // hooks. Reset the window on any topology wobble so a pod-cell that
      // advertises briefly and then dies cannot satisfy W3 readiness.
      stableSince = null;
    }
    await sleepFn(Math.min(poll, Math.max(1, deadline - now())));
  }
  observed = endpointCount(broker);
  throw new Error(
    `Expected exactly ${expected} ${ROOT_ACTION} endpoints stable for ${stability}ms, observed ${observed}`
  );
}

function writeCorrelationEvidence(filePath: unknown, evidence: CorrelationEvidence) {
  if (!filePath) return;
  if (
    typeof filePath !== 'string' ||
    filePath.trim() !== filePath ||
    filePath.length === 0 ||
    /[\r\n\0]/u.test(filePath)
  ) {
    throw new Error('ADSP P2 W3 correlation output path must be an exact non-empty path');
  }
  const record = {
    schema: CORRELATION_SCHEMA,
    requestId: evidence.requestId,
    activityId: evidence.activityId,
    moleculerNamespace: validateNamespace(evidence.moleculerNamespace),
    expectedReplicas: validateReplicaCount(evidence.expectedReplicas)
  };
  for (const [name, value] of Object.entries(record)) {
    if (name === 'expectedReplicas') continue;
    if (typeof value !== 'string' || value.length === 0) throw new Error(`ADSP P2 W3 correlation ${name} is required`);
  }
  const outputPath = path.resolve(filePath);
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  const temporary = `${outputPath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify(record, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(temporary, outputPath);
}

async function runW3RemoteOriginFixture({
  remoteActorUri,
  namespace = process.env.ADSP_P2_NAMESPACE,
  expectedReplicas = process.env.ADSP_P2_W3_EXPECTED_REPLICAS,
  correlationOutput = process.env.ADSP_P2_W3_CORRELATION_OUTPUT,
  baseUrl = process.env.ADSP_P2_W3_BACKEND_BASE_URL || DEFAULT_BASE_URL,
  transporterUrl = process.env.SEMAPPS_REDIS_TRANSPORTER_URL || DEFAULT_TRANSPORTER_URL,
  readyTimeoutMs = positiveInteger(process.env.ADSP_P2_W3_READY_TIMEOUT_MS, DEFAULT_READY_TIMEOUT_MS, 'ready timeout'),
  evidenceTimeoutMs = positiveInteger(
    process.env.ADSP_P2_W3_EVIDENCE_TIMEOUT_MS,
    DEFAULT_EVIDENCE_TIMEOUT_MS,
    'evidence timeout'
  ),
  runId = process.env.ADSP_P2_W3_RUN_ID || `${Date.now()}`
}: {
  remoteActorUri: unknown;
  namespace?: unknown;
  expectedReplicas?: unknown;
  correlationOutput?: unknown;
  baseUrl?: string;
  transporterUrl?: string;
  readyTimeoutMs?: number;
  evidenceTimeoutMs?: number;
  runId?: string;
}) {
  const normalizedRemoteActorUri = validateRemoteActorUri(remoteActorUri);
  const normalizedNamespace = validateNamespace(namespace);
  const normalizedExpectedReplicas = validateReplicaCount(expectedReplicas);
  const broker = createW3RunnerBroker(transporterUrl, runId, normalizedNamespace);
  const senderWebIdRef: { value: string | null } = { value: null };
  const marker = `ADSP P2 W3 remote-origin ${normalizeRunId(runId)} ${crypto.randomBytes(12).toString('hex')}`;
  const latch = createEvidenceLatch(broker, { senderWebIdRef, marker, timeoutMs: evidenceTimeoutMs });

  await broker.start();
  try {
    await broker.waitForServices(['auth', 'activitypub.outbox', 'activitypub.actor'], readyTimeoutMs);
    await waitForExactRootEndpoints(broker, normalizedExpectedReplicas, readyTimeoutMs);
    const password = process.env.ADSP_P2_W3_SIGNUP_PASSWORD || `${crypto.randomBytes(24).toString('base64url')}A1!`;
    const sender: { username: string; webId: string; outbox: string } = await signupWithCandidateRetries({
      baseUrl,
      password,
      runId,
      role: 'sender'
    });
    await awaitActorBootstrap(broker, sender, 'outbox', readyTimeoutMs);
    senderWebIdRef.value = sender.webId;

    const requestId = `adsp-p2-w3-origin-${crypto.randomBytes(12).toString('hex')}`;
    latch.arm();
    const [postResult, plannedEvent] = await Promise.all([
      broker.call(
        ROOT_ACTION,
        {
          collectionUri: sender.outbox,
          type: 'Create',
          actor: sender.webId,
          to: [normalizedRemoteActorUri],
          cc: [AS_PUBLIC],
          object: { type: 'Note', content: marker }
        },
        {
          meta: { webId: sender.webId, dataset: sender.username },
          requestID: requestId
        }
      ),
      latch.promise
    ]);

    const evidence = buildFixtureEvidence({
      postResult,
      plannedEvent,
      remoteActorUri: normalizedRemoteActorUri,
      senderWebId: sender.webId
    });
    writeCorrelationEvidence(correlationOutput, {
      requestId,
      activityId: evidence.activityId,
      moleculerNamespace: normalizedNamespace,
      expectedReplicas: normalizedExpectedReplicas
    });

    // Keep stdout/parser compatibility with the strict P0 origin schema. W3
    // correlation metadata is intentionally written to a separate artifact.
    return {
      ...evidence,
      senderUsername: sender.username
    };
  } finally {
    latch.cancel();
    await broker.stop();
  }
}

async function main(argv = process.argv.slice(2)) {
  if (argv.length !== 1) {
    throw new Error('Usage: node scripts/adsp-p2-w3-remote-origin-fixture.ts <remoteActorUri>');
  }
  const result = await runW3RemoteOriginFixture({ remoteActorUri: argv[0] });
  process.stdout.write(`${JSON.stringify({ ok: true, ...result })}\n`);
}

if (require.main === module) {
  main().catch((error: Error) => {
    console.error(`[ADSP-P2-W3] ${error.stack || error.message || String(error)}`);
    process.exit(1);
  });
}

module.exports = {
  CORRELATION_SCHEMA,
  DEFAULT_ENDPOINT_STABILITY_MS,
  ROOT_ACTION,
  createW3RunnerBroker,
  endpointCount,
  runW3RemoteOriginFixture,
  validateNamespace,
  validateReplicaCount,
  waitForExactRootEndpoints,
  writeCorrelationEvidence
};
