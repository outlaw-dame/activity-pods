'use strict';

const crypto: typeof import('crypto') = require('crypto');
const fs: typeof import('fs') = require('fs');
const path: typeof import('path') = require('path');
const fetch: typeof import('node-fetch').default = require('node-fetch');
const { ServiceBroker } = require('moleculer');

type Broker = import('moleculer').ServiceBroker;

/** A benchmark actor as the manifest stores it, with the collections its bootstrap resolved. */
interface Actor {
  username: string;
  webId: string;
  [collection: string]: string;
}
/** The provisioning manifest written by `provision` and read by `measure`. */
interface Manifest {
  version?: number;
  phase?: string;
  createdAt?: string;
  runId: string;
  sender: Actor;
  recipients: Actor[];
}
/** An HTTP failure, marked ambiguous when the request may still have been applied. */
interface RequestError extends Error {
  status?: number;
  body?: { type?: string; [key: string]: unknown };
  ambiguous?: boolean;
}
/** One instrumentation record the backend appends to the measurement output. */
interface MeasurementRecord {
  phase?: string;
  requestId?: string;
  recipientCount?: unknown;
  errors?: unknown;
  [key: string]: unknown;
}
type SignupFn = (baseUrl: string, username: string, password: string) => Promise<Actor>;
const REQUIRED_RECIPIENT_COUNTS = [1, 10, 100, 200, 1000];
// Exploratory fan-out profiling may also measure 400 (the largest fixture that fits a standard
// GitHub runner's Fuseki memory); Phase 8 evidence summaries still require exactly the set above.
// 250 and 500 are steps of the Fuseki memory curve (apdm-fuseki-memory workflow).
const MEASURABLE_RECIPIENT_COUNTS = [...REQUIRED_RECIPIENT_COUNTS, 250, 400, 500];
const DEFAULT_BASE_URL = 'http://localhost:3000';
const DEFAULT_TRANSPORTER_URL = 'redis://redis:6379/12';
const DEFAULT_PROVISION_CONCURRENCY = 4;
const DEFAULT_PROVISION_BATCH_SIZE = 24;
const DEFAULT_BOOTSTRAP_CONCURRENCY = 8;
const DEFAULT_READY_TIMEOUT_MS = 120_000;
const DEFAULT_SIGNUP_TIMEOUT_MS = 900_000;
const DEFAULT_SAMPLE_TIMEOUT_MS = 900_000;
const DEFAULT_SAMPLES = 3;
const DEFAULT_WARMUPS = 1;
const DEFAULT_USERNAME_CANDIDATE_ATTEMPTS = 12;

function sleep(ms: number) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function positiveInteger(value: unknown, fallback: unknown, label: string) {
  const parsed = Number(value === undefined ? fallback : value);
  if (!Number.isInteger(parsed) || parsed <= 0) throw new Error(`${label} must be a positive integer`);
  return parsed;
}

function normalizeRunId(value: unknown) {
  const cleaned = String(value || `${Date.now()}`)
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '')
    .slice(-10);
  return `p8${cleaned || 'local'}`;
}

function createBenchmarkUsername({
  runId,
  role,
  index = 0,
  attempt = 0
}: {
  runId: unknown;
  role: string;
  index?: number;
  attempt?: number;
}) {
  const roleToken = role === 'sender' ? 's' : 'r';
  const seed = `${normalizeRunId(runId)}:${roleToken}:${index}:${attempt}`;
  const digest = crypto.createHash('sha256').update(seed).digest('hex');
  const numeric = (BigInt(`0x${digest.slice(0, 16)}`) % 10_000_000_000_000_000n).toString().padStart(16, '0');
  return `p8m${roleToken}${numeric}`;
}

function createMeasurementRequestId(manifest: { runId?: unknown } | null | undefined, label: string) {
  const runId = normalizeRunId(manifest?.runId);
  const nonce = crypto.randomBytes(8).toString('hex');
  return `apdm-p8-${runId}-${label}-${nonce}`;
}

function isUsernameNotAllowed(error: RequestError | null | undefined) {
  return Boolean(
    error &&
      Number(error.status) === 422 &&
      (error.body?.type === 'USERNAME_NOT_ALLOWED' ||
        /USERNAME_NOT_ALLOWED|username is not available/iu.test(error.message || ''))
  );
}

function readJsonLines(file: string): MeasurementRecord[] {
  if (!fs.existsSync(file)) return [];
  return fs
    .readFileSync(file, 'utf8')
    .split(/\r?\n/u)
    .map(line => line.trim())
    .filter(Boolean)
    .map(line => JSON.parse(line));
}

async function boundedMap<T, R>(
  items: T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<R>
): Promise<R[]> {
  const results = new Array(items.length);
  let cursor = 0;

  async function runWorker() {
    for (;;) {
      const index = cursor;
      cursor += 1;
      if (index >= items.length) return;
      results[index] = await worker(items[index]!, index);
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, items.length) }, () => runWorker());
  await Promise.all(workers);
  return results;
}

function chunk<T>(items: T[], size: number) {
  const chunks: T[][] = [];
  for (let index = 0; index < items.length; index += size) chunks.push(items.slice(index, index + size));
  return chunks;
}

async function requestJsonOnce(
  url: string,
  options: import('node-fetch').RequestInit,
  { timeoutMs = DEFAULT_READY_TIMEOUT_MS }: { timeoutMs?: number } = {}
) {
  let response;
  try {
    response = await fetch(url, { ...options, timeout: timeoutMs });
  } catch (error) {
    const ambiguous: RequestError = new Error(
      `Non-replayable request failed with an ambiguous result: ${(error as Error).message || String(error)}`
    );
    ambiguous.cause = error;
    ambiguous.ambiguous = true;
    throw ambiguous;
  }

  const text = await response.text();
  let body: { webId?: string; type?: string; [key: string]: unknown };
  try {
    body = JSON.parse(text);
  } catch (_error) {
    body = { raw: text };
  }

  if (!response.ok) {
    const error: RequestError = new Error(`HTTP ${response.status}: ${JSON.stringify(body)}`);
    error.status = response.status;
    error.body = body;
    if (response.status >= 500 || response.status === 408 || response.status === 429) error.ambiguous = true;
    throw error;
  }

  return body;
}

async function signup(baseUrl: string, username: string, password: string): Promise<Actor> {
  const signupTimeoutMs = positiveInteger(
    process.env.APDM_P8_SIGNUP_TIMEOUT_MS,
    DEFAULT_SIGNUP_TIMEOUT_MS,
    'signup timeout'
  );
  const body = await requestJsonOnce(
    `${baseUrl.replace(/\/$/u, '')}/auth/signup`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, email: `${username}@example.invalid`, password })
    },
    { timeoutMs: signupTimeoutMs }
  );

  if (!body.webId) throw new Error(`Signup for ${username} did not return webId`);
  return { username, webId: body.webId };
}

async function signupWithCandidateRetries({
  baseUrl,
  password,
  runId,
  role,
  index = 0,
  maxAttempts = DEFAULT_USERNAME_CANDIDATE_ATTEMPTS,
  signupFn = signup
}: {
  baseUrl: string;
  password: string;
  runId: unknown;
  role: string;
  index?: number;
  maxAttempts?: number;
  signupFn?: SignupFn;
}) {
  let lastModerationError: RequestError | undefined;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    const username = createBenchmarkUsername({ runId, role, index, attempt });
    try {
      return await signupFn(baseUrl, username, password);
    } catch (error) {
      if (!isUsernameNotAllowed(error as RequestError)) throw error;
      lastModerationError = error as RequestError;
      process.stderr.write(
        `[APDM-P8] benchmark username candidate rejected by normal moderation; regenerating role=${role} index=${index} attempt=${attempt + 1}/${maxAttempts}\n`
      );
    }
  }

  throw new Error(
    `Unable to obtain an allowed benchmark username after ${maxAttempts} candidates for role=${role} index=${index}: ${
      lastModerationError?.message || 'all candidates rejected'
    }`
  );
}

function createRemoteBroker(transporterUrl: string): Broker {
  return new ServiceBroker({
    nodeID: `apdm-p8-runner-${process.pid}-${Date.now()}`,
    logger: false,
    transporter: transporterUrl,
    requestTimeout: 120_000,
    retryPolicy: { enabled: false }
  });
}

async function waitForCollection(broker: Broker, actor: Actor, predicate: string, timeoutMs: number) {
  const deadline = Date.now() + timeoutMs;
  let lastError: Error | undefined;
  while (Date.now() < deadline) {
    try {
      const collectionUri = await broker.call<string | undefined, Record<string, unknown>>(
        'activitypub.actor.getCollectionUri',
        { actorUri: actor.webId, predicate, webId: 'system' },
        { meta: { dataset: actor.username } }
      );
      if (collectionUri) return collectionUri;
    } catch (error) {
      lastError = error as Error;
    }
    await sleep(250);
  }
  throw new Error(`Timed out waiting for ${predicate} of ${actor.webId}${lastError ? `: ${lastError.message}` : ''}`);
}

async function awaitActorBootstrap(broker: Broker, actor: Actor, predicate: string, readyTimeoutMs: number) {
  await broker.call(
    'auth.awaitBootstrapComplete',
    { webId: actor.webId },
    { meta: { dataset: actor.username, webId: actor.webId }, timeout: readyTimeoutMs * 4 }
  );
  actor[predicate] = await waitForCollection(broker, actor, predicate, readyTimeoutMs);
  return actor;
}

function readExistingManifest(manifestPath: string): Manifest | null {
  if (!fs.existsSync(manifestPath)) return null;
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (!manifest || typeof manifest.runId !== 'string' || !manifest.sender || !Array.isArray(manifest.recipients)) {
    throw new Error(`Cannot append to ${manifestPath}: not a provisioning manifest`);
  }
  return manifest;
}

async function provisionActors({
  manifestPath,
  recipientCount,
  baseUrl,
  transporterUrl,
  concurrency,
  batchSize,
  bootstrapConcurrency,
  readyTimeoutMs,
  runId,
  append = false
}: {
  manifestPath: string;
  recipientCount: number;
  baseUrl: string;
  transporterUrl: string;
  concurrency: number;
  batchSize: number;
  bootstrapConcurrency: number;
  readyTimeoutMs: number;
  runId: unknown;
  append?: boolean;
}): Promise<Manifest> {
  // append: grow an existing manifest to recipientCount instead of starting over, keeping its run ID,
  // sender and recipients (used to measure Fuseki memory at several Pod counts in one run).
  const existing = append ? readExistingManifest(manifestPath) : null;
  if (existing && existing.recipients.length >= recipientCount) return existing;
  const broker = createRemoteBroker(transporterUrl);
  await broker.start();
  try {
    await broker.waitForServices(['auth', 'activitypub.outbox', 'activitypub.actor'], readyTimeoutMs);
    const prefix = existing ? existing.runId : normalizeRunId(runId);
    const password = process.env.APDM_P8_SIGNUP_PASSWORD || 'Phase8MeasurePass123!';
    const startedAt = Date.now();

    let sender = existing?.sender;
    if (!sender) {
      sender = await signupWithCandidateRetries({ baseUrl, password, runId: prefix, role: 'sender' });
      await awaitActorBootstrap(broker, sender, 'outbox', readyTimeoutMs);
    }

    const recipients = existing ? [...existing.recipients] : [];
    const firstIndex = recipients.length + 1;
    const indexes = Array.from({ length: recipientCount - recipients.length }, (_, index) => firstIndex + index);
    let completed = recipients.length;

    for (const indexBatch of chunk(indexes, batchSize)) {
      const signedUp = await boundedMap(indexBatch, concurrency, index =>
        signupWithCandidateRetries({ baseUrl, password, runId: prefix, role: 'recipient', index })
      );

      const completedBatch = await boundedMap(signedUp, bootstrapConcurrency, actor =>
        awaitActorBootstrap(broker, actor, 'inbox', readyTimeoutMs)
      );
      recipients.push(...completedBatch);
      completed += completedBatch.length;

      const elapsedSeconds = Math.max(0.001, (Date.now() - startedAt) / 1000);
      const rate = (completed - firstIndex + 1) / elapsedSeconds;
      process.stdout.write(
        `[APDM-P8] provisioned ${completed}/${recipientCount} recipients elapsed=${elapsedSeconds.toFixed(1)}s rate=${rate.toFixed(2)}/s\n`
      );
    }

    const manifest = {
      version: 1,
      phase: 'APDM-P8-A',
      createdAt: new Date().toISOString(),
      runId: prefix,
      sender,
      recipients
    };
    fs.mkdirSync(path.dirname(manifestPath), { recursive: true });
    fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    return manifest;
  } finally {
    await broker.stop();
  }
}

async function waitForRecordCount(outputPath: string, expectedCount: number, timeoutMs: number) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const records = readJsonLines(outputPath);
    if (records.length >= expectedCount) return records;
    await sleep(100);
  }
  throw new Error(`Timed out waiting for ${expectedCount} measurement record(s) in ${outputPath}`);
}

async function waitForRecordByRequestId(outputPath: string, requestId: string, timeoutMs: number) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const record = readJsonLines(outputPath).find(candidate => candidate?.requestId === requestId);
    if (record) return record;
    await sleep(100);
  }
  throw new Error(`Timed out waiting for measurement requestId=${requestId} in ${outputPath}`);
}

function assertUsableRecord(
  record: MeasurementRecord | null | undefined,
  recipientCount: number,
  expectedRequestId?: string
) {
  if (!record || record.phase !== 'APDM-P8-A') throw new Error('Missing APDM-P8-A measurement record');
  if (expectedRequestId && record.requestId !== expectedRequestId) {
    throw new Error(`Measurement record requestId=${record.requestId} does not match ${expectedRequestId}`);
  }
  if (Number(record.recipientCount) !== recipientCount) {
    throw new Error(`Measurement record recipientCount=${record.recipientCount} does not match ${recipientCount}`);
  }
  if (Array.isArray(record.errors) && record.errors.length > 0) {
    throw new Error(`Measurement trace contains delivery/instrumentation errors: ${JSON.stringify(record.errors)}`);
  }
}

const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';

// APDM_P8_ADDRESSING=direct (default, historical Phase 8 shape): one Note addressed `to` every recipient,
// which is a direct message and also triggers per-recipient mail notifications.
// APDM_P8_ADDRESSING=followers: an ordinary public post `to` Public and `cc` the sender's followers collection,
// whose membership is set to exactly the N recipients before measuring (setup, not measured work).
function addressingMode() {
  const mode = process.env.APDM_P8_ADDRESSING || 'direct';
  if (mode !== 'direct' && mode !== 'followers') throw new Error(`Unsupported APDM_P8_ADDRESSING ${mode}`);
  return mode;
}

async function syncSenderFollowers(broker: Broker, manifest: Manifest, recipients: Actor[], readyTimeoutMs: number) {
  const followersUri = await waitForCollection(broker, manifest.sender, 'followers', readyTimeoutMs);
  const rows = await broker.call<{ item?: { value?: string } }[] | null, Record<string, unknown>>(
    'triplestore.query',
    {
      query: `SELECT ?item WHERE { <${followersUri}> <https://www.w3.org/ns/activitystreams#items> ?item }`,
      accept: 'application/json',
      dataset: manifest.sender.username,
      webId: 'system'
    },
    { timeout: readyTimeoutMs }
  );
  const current = new Set((rows || []).map(row => row.item && row.item.value).filter(Boolean) as string[]);
  const wanted = new Set(recipients.map(recipient => recipient.webId));
  let added = 0;
  let removed = 0;
  for (const itemUri of current) {
    if (!wanted.has(itemUri)) {
      await broker.call(
        'activitypub.collection.remove',
        { collectionUri: followersUri, itemUri },
        { meta: { webId: 'system' } }
      );
      removed += 1;
    }
  }
  for (const itemUri of wanted) {
    if (!current.has(itemUri)) {
      await broker.call(
        'activitypub.collection.add',
        { collectionUri: followersUri, itemUri },
        { meta: { webId: 'system' } }
      );
      added += 1;
    }
  }
  process.stdout.write(`[APDM-P8] followers of sender set to ${wanted.size} (added ${added}, removed ${removed})\n`);
  return followersUri;
}

async function postMeasuredActivity(
  broker: Broker,
  manifest: Manifest,
  recipients: Actor[],
  label: string,
  followersUri?: string
) {
  const requestId = createMeasurementRequestId(manifest, label);
  const addressing = followersUri
    ? { to: [AS_PUBLIC], cc: [followersUri] }
    : { to: recipients.map(recipient => recipient.webId) };
  const result = await broker.call<{ id?: string } | null, Record<string, unknown>>(
    'activitypub.outbox.post',
    {
      collectionUri: manifest.sender.outbox,
      type: 'Create',
      actor: manifest.sender.webId,
      ...addressing,
      // A hashtag gives the post a blank node, like most real posts (tags, mentions, attachments), so the
      // stored-data check covers writes that carry blank nodes.
      object: {
        type: 'Note',
        content: `APDM Phase 8 local fan-out measurement ${label} #apdmbench`,
        tag: [{ type: 'Hashtag', name: '#apdmbench' }]
      }
    },
    {
      meta: { webId: manifest.sender.webId, dataset: manifest.sender.username },
      requestID: requestId
    }
  );
  if (!result || !result.id) throw new Error(`Outbox post ${label} did not return a persisted Activity`);
  return { requestId, result };
}

async function measure({
  manifestPath,
  recipientCount,
  samples,
  warmups,
  outputPath,
  transporterUrl,
  readyTimeoutMs,
  sampleTimeoutMs
}: {
  manifestPath: string;
  recipientCount: number;
  samples: number;
  warmups: number;
  outputPath: string;
  transporterUrl: string;
  readyTimeoutMs: number;
  sampleTimeoutMs: number;
}) {
  if (!MEASURABLE_RECIPIENT_COUNTS.includes(recipientCount)) {
    throw new Error(`recipientCount must be one of ${MEASURABLE_RECIPIENT_COUNTS.join(', ')}`);
  }
  if (process.env.SEMAPPS_APDM_PHASE8_INSTRUMENTATION_ENABLED !== 'true') {
    throw new Error('SEMAPPS_APDM_PHASE8_INSTRUMENTATION_ENABLED must be true for measurement');
  }
  const configuredCount = Number(process.env.SEMAPPS_APDM_PHASE8_RECIPIENT_COUNT);
  if (configuredCount !== recipientCount) {
    throw new Error(
      `Configured instrumentation recipient count ${configuredCount} does not match runner count ${recipientCount}`
    );
  }

  const manifest: Manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (!manifest.sender || !Array.isArray(manifest.recipients) || manifest.recipients.length < recipientCount) {
    throw new Error(`Actor manifest does not contain ${recipientCount} recipients`);
  }
  const recipients = manifest.recipients.slice(0, recipientCount);

  const broker = createRemoteBroker(transporterUrl);
  await broker.start();
  try {
    await broker.waitForServices(['activitypub.outbox', 'activitypub.actor'], readyTimeoutMs);
    const followersUri =
      addressingMode() === 'followers'
        ? await syncSenderFollowers(broker, manifest, recipients, readyTimeoutMs)
        : undefined;
    fs.rmSync(outputPath, { force: true });

    for (let index = 0; index < warmups; index += 1) {
      const { requestId } = await postMeasuredActivity(
        broker,
        manifest,
        recipients,
        `warmup-${recipientCount}-${index + 1}`,
        followersUri
      );
      const record = await waitForRecordByRequestId(outputPath, requestId, sampleTimeoutMs);
      assertUsableRecord(record, recipientCount, requestId);
    }

    fs.rmSync(outputPath, { force: true });

    const expectedRequestIds: string[] = [];
    for (let index = 0; index < samples; index += 1) {
      const { requestId } = await postMeasuredActivity(
        broker,
        manifest,
        recipients,
        `sample-${recipientCount}-${index + 1}`,
        followersUri
      );
      expectedRequestIds.push(requestId);
      const record = await waitForRecordByRequestId(outputPath, requestId, sampleTimeoutMs);
      assertUsableRecord(record, recipientCount, requestId);
      process.stdout.write(`[APDM-P8] completed sample ${index + 1}/${samples} at N=${recipientCount}\n`);
    }

    const records = readJsonLines(outputPath);
    if (records.length !== samples) {
      throw new Error(`Expected exactly ${samples} measured records at N=${recipientCount}, found ${records.length}`);
    }
    records.forEach((record, index) => assertUsableRecord(record, recipientCount, expectedRequestIds[index]));
    return records;
  } finally {
    await broker.stop();
  }
}

async function main(argv = process.argv.slice(2)) {
  const command = argv[0];
  const baseUrl = process.env.APDM_P8_BACKEND_BASE_URL || DEFAULT_BASE_URL;
  const transporterUrl = process.env.SEMAPPS_REDIS_TRANSPORTER_URL || DEFAULT_TRANSPORTER_URL;
  const readyTimeoutMs = positiveInteger(
    process.env.APDM_P8_READY_TIMEOUT_MS,
    DEFAULT_READY_TIMEOUT_MS,
    'ready timeout'
  );

  if (command === 'provision') {
    const manifestPath = path.resolve(argv[1] || './measurements/apdm-p8-actors.json');
    const recipientCount = positiveInteger(argv[2], 1000, 'recipient count');
    const concurrency = positiveInteger(
      process.env.APDM_P8_PROVISION_CONCURRENCY,
      DEFAULT_PROVISION_CONCURRENCY,
      'provision concurrency'
    );
    const batchSize = positiveInteger(
      process.env.APDM_P8_PROVISION_BATCH_SIZE,
      DEFAULT_PROVISION_BATCH_SIZE,
      'provision batch size'
    );
    const bootstrapConcurrency = positiveInteger(
      process.env.APDM_P8_BOOTSTRAP_CONCURRENCY,
      DEFAULT_BOOTSTRAP_CONCURRENCY,
      'bootstrap concurrency'
    );
    const manifest = await provisionActors({
      manifestPath,
      recipientCount,
      baseUrl,
      transporterUrl,
      concurrency,
      batchSize,
      bootstrapConcurrency,
      readyTimeoutMs,
      runId: process.env.APDM_P8_RUN_ID,
      append: process.env.APDM_P8_PROVISION_APPEND === 'true'
    });
    process.stdout.write(
      `${JSON.stringify({ ok: true, command, manifestPath, recipients: manifest.recipients.length, sender: manifest.sender.webId })}\n`
    );
    return;
  }

  if (command === 'measure') {
    const manifestPath = path.resolve(argv[1] || './measurements/apdm-p8-actors.json');
    const recipientCount = positiveInteger(argv[2], undefined, 'recipient count');
    const samples = positiveInteger(process.env.APDM_P8_SAMPLES, DEFAULT_SAMPLES, 'samples');
    const warmups = positiveInteger(process.env.APDM_P8_WARMUPS, DEFAULT_WARMUPS, 'warmups');
    const sampleTimeoutMs = positiveInteger(
      process.env.APDM_P8_SAMPLE_TIMEOUT_MS,
      DEFAULT_SAMPLE_TIMEOUT_MS,
      'sample timeout'
    );
    const outputPath = path.resolve(
      process.env.SEMAPPS_APDM_PHASE8_INSTRUMENTATION_OUTPUT || `./measurements/apdm-p8-${recipientCount}.jsonl`
    );
    const records = await measure({
      manifestPath,
      recipientCount,
      samples,
      warmups,
      outputPath,
      transporterUrl,
      readyTimeoutMs,
      sampleTimeoutMs
    });
    process.stdout.write(
      `${JSON.stringify({ ok: true, command, recipientCount, samples: records.length, outputPath })}\n`
    );
    return;
  }

  throw new Error(
    'Usage: node scripts/apdm-phase8-real-measure.ts provision <manifest> [maxRecipients] | measure <manifest> <recipientCount>'
  );
}

if (require.main === module) {
  main().catch((error: Error) => {
    console.error(`[APDM-P8] ${error.stack || error.message || String(error)}`);
    process.exit(1);
  });
}

module.exports = {
  REQUIRED_RECIPIENT_COUNTS,
  assertUsableRecord,
  awaitActorBootstrap,
  boundedMap,
  chunk,
  createBenchmarkUsername,
  createMeasurementRequestId,
  isUsernameNotAllowed,
  normalizeRunId,
  positiveInteger,
  postMeasuredActivity,
  provisionActors,
  readExistingManifest,
  readJsonLines,
  requestJsonOnce,
  signupWithCandidateRetries,
  waitForRecordByRequestId,
  waitForRecordCount
};
