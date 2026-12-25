#!/usr/bin/env node
/**
 * Railway deploys for CI: put an exact image digest on each service, deploy the
 * services one at a time in the order given, wait for each to come up, and
 * read back a deployment's logs.
 *
 * The same file lives in outlaw-dame/activity-pods (scripts/deploy/railway.mjs)
 * and outlaw-dame/mastopod-federation-architecture (deploy/railway/railway.mjs).
 * Keep the two copies identical.
 *
 * Commands
 *   node railway.mjs deploy --plan plan.json [--out result.json]
 *   node railway.mjs logs (--deployment <id> | --service <id> --environment <id>)
 *                         [--filter text] [--limit n] [--out file.json]
 *     With --service, reads the service's newest running deployment in that
 *     environment (or the newest of any status if none is running) and says
 *     which one it read.
 *   node railway.mjs ensure-secrets --environment <id> --names NAME:hex,NAME:hex [--record VAR]
 *     Creates each listed environment-wide (shared) variable that does not
 *     exist at all, with a fresh random value (hex = 32 random bytes as 64 hex
 *     characters). A name that exists, even empty or with a value the API
 *     won't show (a sealed variable), is never touched. Every name this command
 *     creates is then recorded in a plain shared variable (--record, default
 *     DEPLOY_SECRETS_CREATED; give each workflow its own so two running at once
 *     can't overwrite each other's list), so a secret sealed later is still
 *     known to exist.
 *     If the variables can't be read, nothing is created. Values are made here
 *     and sent straight to Railway, so they appear in no log, chat or file.
 *     Services use them as ${{shared.NAME}}.
 *
 * plan.json
 *   { "environmentId": "<uuid>",
 *     "services": [ { "label": "pod-backend", "serviceId": "<uuid>",
 *                     "image": "ghcr.io/outlaw-dame/name@sha256:<64 hex>" } ] }
 *
 * Environment
 *   RAILWAY_TOKEN             project token for exactly one Railway environment
 *                             (sent as Project-Access-Token)
 *   RAILWAY_API_URL           default https://backboard.railway.com/graphql/v2
 *   RAILWAY_IMAGE_PREFIX      images must start with this; default ghcr.io/outlaw-dame/
 *   RAILWAY_DEPLOY_TIMEOUT_MS per-service wait; default 900000 (15 min)
 *   RAILWAY_POLL_MS           status poll interval; default 10000
 *   RAILWAY_SETTLE_MS         after the last service is up, wait this long and
 *                             check every deployment is still running (catches a
 *                             service with no health check that crashes after
 *                             start); default 90000, 0 turns it off
 *   RAILWAY_ROLLBACK_ON_FAILURE=true
 *                             on a failed service, put the previous image back on
 *                             every service this run changed and redeploy them
 *                             (only digest-pinned images under the prefix)
 *
 * Safety
 *   - Only digest-pinned images under RAILWAY_IMAGE_PREFIX are accepted, so a
 *     tag that moves later can never be what runs.
 *   - The token must belong to the plan's environment (checked with the
 *     projectToken query), so a staging token can't deploy production or the
 *     other way round.
 *   - Before anything changes, the API schema is checked for every field this
 *     script uses; a Railway API change stops the run instead of half-deploying.
 *   - The token is never printed. Errors carry Railway's message only.
 */

import { randomBytes } from 'node:crypto';
import { readFile, writeFile, appendFile } from 'node:fs/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';

export const DEFAULT_API_URL = 'https://backboard.railway.com/graphql/v2';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DIGEST = /@sha256:[0-9a-f]{64}$/;
const TERMINAL_OK = new Set(['SUCCESS']);
const TERMINAL_BAD = new Set(['FAILED', 'CRASHED', 'REMOVED', 'SKIPPED']);

export class RailwayError extends Error {
  constructor(message, { retryable = false, ambiguous = false } = {}) {
    super(message);
    this.name = 'RailwayError';
    this.retryable = retryable;
    this.ambiguous = ambiguous;
  }
}

export function validatePlan(plan, { imagePrefix = 'ghcr.io/outlaw-dame/' } = {}) {
  if (!plan || typeof plan !== 'object') throw new Error('plan must be a JSON object');
  if (typeof plan.environmentId !== 'string' || !UUID.test(plan.environmentId)) {
    throw new Error('plan.environmentId must be a Railway environment id (uuid)');
  }
  if (!Array.isArray(plan.services) || plan.services.length === 0) {
    throw new Error('plan.services must list at least one service');
  }
  const seen = new Set();
  for (const [index, service] of plan.services.entries()) {
    const where = `plan.services[${index}]`;
    if (!service || typeof service !== 'object') throw new Error(`${where} must be an object`);
    if (typeof service.label !== 'string' || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(service.label)) {
      throw new Error(`${where}.label must be lowercase letters, digits and hyphens`);
    }
    if (typeof service.serviceId !== 'string' || !UUID.test(service.serviceId)) {
      throw new Error(`${where}.serviceId must be a Railway service id (uuid)`);
    }
    if (seen.has(service.serviceId)) throw new Error(`${where}.serviceId appears twice`);
    seen.add(service.serviceId);
    if (typeof service.image !== 'string' || !service.image.startsWith(imagePrefix) || !DIGEST.test(service.image)) {
      throw new Error(`${where}.image must start with ${imagePrefix} and be pinned by @sha256 digest`);
    }
  }
  return plan;
}

export class RailwayClient {
  constructor({ token, apiUrl = DEFAULT_API_URL, fetchImpl = globalThis.fetch, retries = 4, baseDelayMs = 1000 }) {
    if (!token) throw new Error('RAILWAY_TOKEN is not set');
    this.token = token;
    this.apiUrl = apiUrl;
    this.fetchImpl = fetchImpl;
    this.retries = retries;
    this.baseDelayMs = baseDelayMs;
  }

  async #once(query, variables) {
    let response;
    try {
      response = await this.fetchImpl(this.apiUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'project-access-token': this.token },
        body: JSON.stringify({ query, variables }),
        signal: AbortSignal.timeout(30_000)
      });
    } catch (error) {
      // The request may or may not have reached Railway.
      throw new RailwayError(`Railway API unreachable: ${error?.name || 'error'}`, { retryable: true, ambiguous: true });
    }
    if (response.status === 429 || response.status >= 500) {
      throw new RailwayError(`Railway API HTTP ${response.status}`, { retryable: true, ambiguous: response.status >= 500 });
    }
    let payload;
    try {
      payload = await response.json();
    } catch {
      throw new RailwayError(`Railway API HTTP ${response.status} with a body that is not JSON`, { retryable: response.ok, ambiguous: response.ok });
    }
    if (Array.isArray(payload?.errors) && payload.errors.length > 0) {
      const message = payload.errors.map(e => String(e?.message || 'error')).join('; ').slice(0, 500);
      // A timeout may have happened after the change was made, so it is ambiguous:
      // non-idempotent calls are then resolved by looking, never by retrying.
      const timedOut = /timeout|timed out/i.test(message);
      throw new RailwayError(`Railway API: ${message}`, {
        retryable: timedOut || /rate limit|try again/i.test(message),
        ambiguous: timedOut || /try again/i.test(message)
      });
    }
    if (!response.ok) throw new RailwayError(`Railway API HTTP ${response.status}`);
    return payload.data;
  }

  /** Queries and idempotent mutations: retried with backoff and jitter. */
  async request(query, variables = {}, { idempotent = true } = {}) {
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.#once(query, variables);
      } catch (error) {
        const canRetry = error instanceof RailwayError && error.retryable && (idempotent || !error.ambiguous);
        if (!canRetry || attempt >= this.retries) throw error;
        const delay = this.baseDelayMs * 2 ** attempt + Math.floor(Math.random() * this.baseDelayMs);
        await sleep(delay);
      }
    }
  }
}

const INTROSPECT = `query {
  q: __type(name: "Query") { fields { name args { name } } }
  m: __type(name: "Mutation") { fields { name args { name } } }
  u: __type(name: "ServiceInstanceUpdateInput") { inputFields { name } }
  s: __type(name: "ServiceSourceInput") { inputFields { name } }
}`;

/** Every field this script relies on. A missing one means the API moved. */
export async function checkSchema(client) {
  const data = await client.request(INTROSPECT);
  const has = (type, field, args = []) => {
    const found = data?.[type]?.fields?.find(f => f.name === field);
    return Boolean(found) && args.every(a => found.args.some(x => x.name === a));
  };
  const missing = [];
  if (!has('q', 'projectToken')) missing.push('Query.projectToken');
  if (!has('q', 'serviceInstance', ['serviceId', 'environmentId'])) missing.push('Query.serviceInstance');
  if (!has('q', 'deployment', ['id'])) missing.push('Query.deployment');
  if (!has('q', 'deploymentLogs', ['deploymentId'])) missing.push('Query.deploymentLogs');
  if (!has('q', 'deployments', ['input'])) missing.push('Query.deployments');
  if (!has('m', 'serviceInstanceUpdate', ['serviceId', 'environmentId', 'input'])) missing.push('Mutation.serviceInstanceUpdate');
  if (!has('m', 'serviceInstanceDeployV2', ['serviceId', 'environmentId'])) missing.push('Mutation.serviceInstanceDeployV2');
  if (!data?.u?.inputFields?.some(f => f.name === 'source')) missing.push('ServiceInstanceUpdateInput.source');
  if (!data?.s?.inputFields?.some(f => f.name === 'image')) missing.push('ServiceSourceInput.image');
  if (missing.length) throw new RailwayError(`Railway API schema no longer has: ${missing.join(', ')}. Nothing was changed.`);
}

export async function assertTokenEnvironment(client, environmentId) {
  const data = await client.request('query { projectToken { projectId environmentId } }');
  const actual = data?.projectToken?.environmentId;
  if (actual !== environmentId) {
    throw new RailwayError('RAILWAY_TOKEN belongs to a different Railway environment than this plan. Nothing was changed.');
  }
  return data.projectToken;
}

export async function currentImage(client, serviceId, environmentId) {
  const data = await client.request(
    'query($serviceId: String!, $environmentId: String!) { serviceInstance(serviceId: $serviceId, environmentId: $environmentId) { source { image } } }',
    { serviceId, environmentId }
  );
  return data?.serviceInstance?.source?.image ?? null;
}

export async function setImage(client, serviceId, environmentId, image) {
  await client.request(
    'mutation($serviceId: String!, $environmentId: String!, $input: ServiceInstanceUpdateInput!) { serviceInstanceUpdate(serviceId: $serviceId, environmentId: $environmentId, input: $input) }',
    { serviceId, environmentId, input: { source: { image } } }
  );
  const now = await currentImage(client, serviceId, environmentId);
  if (now !== image) {
    throw new RailwayError(
      `Railway did not apply the new image (it reports ${now ?? 'none'}). Check the environment for staged changes.`
    );
  }
}

export async function recentDeployments(client, serviceId, environmentId, first = 1) {
  const data = await client.request(
    'query($input: DeploymentListInput!, $first: Int) { deployments(input: $input, first: $first) { edges { node { id status createdAt } } } }',
    { input: { serviceId, environmentId }, first }
  );
  return (data?.deployments?.edges ?? []).map(e => e?.node).filter(Boolean);
}

export async function latestDeployment(client, serviceId, environmentId) {
  return (await recentDeployments(client, serviceId, environmentId, 1))[0] ?? null;
}

/** The newest deployment that is running (SUCCESS), else the newest of any status. */
export async function runningDeployment(client, serviceId, environmentId) {
  const recent = await recentDeployments(client, serviceId, environmentId, 10);
  return recent.find(d => d.status === 'SUCCESS') ?? recent[0] ?? null;
}

/**
 * Start one deployment. A lost response cannot prove whether the mutation
 * committed or whether another operator created the observed deployment.
 * Do not replay or adopt a deployment solely by its recency. Reconcile
 * externally before another mutation or automatic rollback.
 */
export async function startDeployment(client, serviceId, environmentId) {
  const mutation =
    'mutation($serviceId: String!, $environmentId: String!) { serviceInstanceDeployV2(serviceId: $serviceId, environmentId: $environmentId) }';
  const before = (await latestDeployment(client, serviceId, environmentId))?.id ?? null;
  try {
    const data = await client.request(mutation, { serviceId, environmentId }, { idempotent: false });
    const id = data?.serviceInstanceDeployV2;
    if (typeof id !== 'string' || !id) throw new RailwayError('Railway did not return a deployment id', { ambiguous: true });
    return id;
  } catch (error) {
    if (!(error instanceof RailwayError) || !error.ambiguous) throw error;
    // A read can aid reconciliation, but it cannot establish causality.
    let observed = null;
    try {
      observed = (await latestDeployment(client, serviceId, environmentId))?.id ?? null;
    } catch {
      // Failure to read is not evidence that the deploy was rejected.
    }
    const safeId = id => typeof id === 'string' && /^[a-zA-Z0-9-]{1,128}$/.test(id) ? id : 'unknown';
    throw new RailwayError(
      `Ambiguous deployment start; no retry or automatic rollback. Previous deployment: ${safeId(before)}; observed deployment: ${safeId(observed)}. Reconcile service state in Railway before retrying.`,
      { ambiguous: true }
    );
  }
}

export async function waitForDeployment(client, deploymentId, { timeoutMs = 900_000, pollMs = 10_000, onStatus } = {}) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    const data = await client.request('query($id: String!) { deployment(id: $id) { id status } }', { id: deploymentId });
    const status = data?.deployment?.status ?? 'UNKNOWN';
    if (status !== last) {
      onStatus?.(status);
      last = status;
    }
    if (TERMINAL_OK.has(status)) return status;
    if (TERMINAL_BAD.has(status)) throw new RailwayError(`deployment ${deploymentId} ended ${status}`);
    await sleep(pollMs);
  }
  throw new RailwayError(`deployment ${deploymentId} still ${last} after ${Math.round(timeoutMs / 1000)} s`);
}

export async function deployPlan(client, plan, options = {}) {
  const {
    timeoutMs = 900_000,
    pollMs = 10_000,
    rollbackOnFailure = false,
    log = console.log,
    imagePrefix = 'ghcr.io/outlaw-dame/',
    settleMs = 90_000
  } = options;
  validatePlan(plan, { imagePrefix });
  await checkSchema(client);
  await assertTokenEnvironment(client, plan.environmentId);

  const results = [];
  const changed = [];
  for (const service of plan.services) {
    const result = { label: service.label, serviceId: service.serviceId, image: service.image, previousImage: null };
    results.push(result);
    try {
      result.previousImage = await currentImage(client, service.serviceId, plan.environmentId);
      if (result.previousImage !== service.image) {
        // Counted as changed before the call: the update may land even if its answer is lost.
        changed.push(result);
        await setImage(client, service.serviceId, plan.environmentId, service.image);
      }
      log(`${service.label}: deploying ${service.image}`);
      result.deploymentId = await startDeployment(client, service.serviceId, plan.environmentId);
      result.status = await waitForDeployment(client, result.deploymentId, {
        timeoutMs,
        pollMs,
        onStatus: status => log(`${service.label}: ${status}`)
      });
    } catch (error) {
      result.status = 'FAILED';
      result.error = error.message;
      log(`${service.label}: ${error.message}`);
      // The first request might still be running; rollback is also a mutation.
      if (rollbackOnFailure && !error.ambiguous) await rollback(client, plan.environmentId, changed, { timeoutMs, pollMs, log, imagePrefix });
      if (error.ambiguous) result.requiresReconciliation = true;
      const failure = new RailwayError(`${service.label} did not deploy: ${error.message}`, { ambiguous: Boolean(error.ambiguous) });
      failure.results = results;
      throw failure;
    }
  }

  // A service with no health check reports SUCCESS as soon as it starts. Wait,
  // then make sure every deployment from this run is still up.
  if (settleMs > 0) {
    log(`waiting ${Math.round(settleMs / 1000)} s, then checking every service is still running`);
    await sleep(settleMs);
    const down = [];
    for (const result of results) {
      let status;
      try {
        const data = await client.request('query($id: String!) { deployment(id: $id) { id status } }', { id: result.deploymentId });
        status = data?.deployment?.status ?? 'UNKNOWN';
      } catch (error) {
        // Not knowing is not running: treat it like a failure, so it is rolled
        // back and the earlier images are kept in the results.
        status = `UNKNOWN (${error.message})`;
      }
      if (!TERMINAL_OK.has(status)) {
        result.status = status;
        down.push(`${result.label} is ${status}`);
      }
    }
    if (down.length) {
      log(`not running after start: ${down.join(', ')}`);
      if (rollbackOnFailure) await rollback(client, plan.environmentId, changed, { timeoutMs, pollMs, log, imagePrefix });
      const failure = new RailwayError(`not running after start: ${down.join(', ')}`);
      failure.results = results;
      throw failure;
    }
  }
  return results;
}

/** An image that may be put back: digest-pinned and from our own registry path. */
export function isRestorableImage(image, imagePrefix = 'ghcr.io/outlaw-dame/') {
  return typeof image === 'string' && image.startsWith(imagePrefix) && DIGEST.test(image);
}

async function rollback(client, environmentId, changed, { timeoutMs, pollMs, log, imagePrefix }) {
  for (const result of [...changed].reverse()) {
    if (!result.previousImage) {
      log(`${result.label}: no earlier image to go back to`);
      continue;
    }
    if (!isRestorableImage(result.previousImage, imagePrefix)) {
      result.rollbackError = 'earlier image is not digest-pinned under the allowed prefix';
      log(`${result.label}: not rolled back, the earlier image is not a digest-pinned ${imagePrefix} image; fix it by hand`);
      continue;
    }
    try {
      log(`${result.label}: rolling back to ${result.previousImage}`);
      await setImage(client, result.serviceId, environmentId, result.previousImage);
      const id = await startDeployment(client, result.serviceId, environmentId);
      await waitForDeployment(client, id, { timeoutMs, pollMs });
      result.rolledBack = true;
    } catch (error) {
      result.rollbackError = error.message;
      log(`${result.label}: rollback failed: ${error.message}`);
      if (error.ambiguous) {
        result.requiresReconciliation = true;
        log('Rollback stopped: reconcile ambiguous deployment before any further mutation');
        break;
      }
    }
  }
}

const SECRET_FORMATS = {
  hex: () => randomBytes(32).toString('hex')
};

/** Parses "NAME:hex,NAME2:hex". Names are upper-case variable names. */
export function parseSecretSpecs(raw) {
  const specs = String(raw || '')
    .split(',')
    .map(item => item.trim())
    .filter(Boolean)
    .map(item => {
      const [name, format = 'hex'] = item.split(':');
      if (!/^[A-Z][A-Z0-9_]{2,63}$/.test(name)) throw new Error(`bad secret name: ${name}`);
      if (!Object.hasOwn(SECRET_FORMATS, format)) throw new Error(`bad secret format for ${name}: ${format}`);
      return { name, format };
    });
  if (specs.length === 0) throw new Error('--names lists no secrets');
  if (new Set(specs.map(s => s.name)).size !== specs.length) throw new Error('--names lists a secret twice');
  return specs;
}

/**
 * Creates missing shared variables with random values. Returns, per name,
 * whether it was created or kept; never returns or logs a value.
 */
export async function ensureSecrets(client, environmentId, specs, { record = CREATED_MARKER } = {}) {
  if (!UUID.test(environmentId)) throw new Error('environment must be a Railway environment id (uuid)');
  if (!/^[A-Z][A-Z0-9_]{2,63}$/.test(record)) throw new Error(`bad --record name: ${record}`);
  if (specs.some(s => s.name === record)) throw new Error('--record cannot also be a secret name');
  const data = await client.request(`query {
    q: __type(name: "Query") { fields { name args { name } } }
    m: __type(name: "Mutation") { fields { name args { name } } }
    i: __type(name: "VariableUpsertInput") { inputFields { name } }
  }`);
  const fieldArgs = (type, name) => data?.[type]?.fields?.find(f => f.name === name)?.args?.map(a => a.name) ?? null;
  const inputs = data?.i?.inputFields?.map(f => f.name) ?? [];
  const varArgs = fieldArgs('q', 'variables');
  const missingApi = [];
  if (!varArgs || !['projectId', 'environmentId'].every(a => varArgs.includes(a))) missingApi.push('Query.variables');
  if (!fieldArgs('m', 'variableUpsert')) missingApi.push('Mutation.variableUpsert');
  // skipDeploys is required: without it every new variable would redeploy services mid-run.
  for (const f of ['projectId', 'environmentId', 'name', 'value', 'skipDeploys']) if (!inputs.includes(f)) missingApi.push(`VariableUpsertInput.${f}`);
  if (missingApi.length) throw new RailwayError(`Railway API schema no longer has: ${missingApi.join(', ')}. Nothing was changed.`);

  const { projectId } = await assertTokenEnvironment(client, environmentId);
  const current = await client.request(
    'query($projectId: String!, $environmentId: String!) { variables(projectId: $projectId, environmentId: $environmentId) }',
    { projectId, environmentId }
  );
  const existing = current?.variables;
  // Fail closed: if the variables can't be read as a map, nothing may be created,
  // or every existing secret would be replaced.
  if (!existing || typeof existing !== 'object' || Array.isArray(existing)) {
    throw new RailwayError('Railway did not return the environment variables as a map. Nothing was changed.');
  }
  const recordedRaw = existing[record];
  const recorded = new Set(
    typeof recordedRaw === 'string' ? recordedRaw.split(',').map(n => n.trim()).filter(Boolean) : []
  );
  const results = [];
  for (const { name, format } of specs) {
    // Present at all (even empty, or a sealed value the API hides) or created by
    // an earlier run: never touched.
    if (Object.hasOwn(existing, name) || recorded.has(name)) {
      results.push({ name, action: 'kept' });
      continue;
    }
    // Write the secret first and record it only after Railway confirmed the
    // write. A secret whose record is lost still shows up as existing next time;
    // a record written before a failed secret write would hide the gap forever.
    // (The upsert is idempotent: a retry sends the same value.)
    await upsert(client, { projectId, environmentId, name, value: SECRET_FORMATS[format]() });
    recorded.add(name);
    await upsert(client, { projectId, environmentId, name: record, value: [...recorded].sort().join(',') });
    results.push({ name, action: 'created' });
  }
  return results;
}

export const CREATED_MARKER = 'DEPLOY_SECRETS_CREATED';

async function upsert(client, fields) {
  await client.request('mutation($input: VariableUpsertInput!) { variableUpsert(input: $input) }', {
    input: { ...fields, skipDeploys: true }
  });
}

export async function deploymentLogs(client, deploymentId, { filter = '', limit = 1000 } = {}) {
  const data = await client.request(
    'query($deploymentId: String!, $filter: String, $limit: Int) { deploymentLogs(deploymentId: $deploymentId, filter: $filter, limit: $limit) { timestamp message severity } }',
    { deploymentId, filter: filter || null, limit }
  );
  return Array.isArray(data?.deploymentLogs) ? data.deploymentLogs : [];
}

function parseArgs(argv) {
  const [command, ...rest] = argv;
  const args = { command };
  for (let i = 0; i < rest.length; i += 2) {
    const key = rest[i];
    if (!key?.startsWith('--') || rest[i + 1] === undefined) throw new Error(`bad argument: ${key ?? ''}`);
    args[key.slice(2)] = rest[i + 1];
  }
  return args;
}

async function summary(markdown) {
  if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, markdown + '\n');
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const client = new RailwayClient({
    token: process.env.RAILWAY_TOKEN,
    apiUrl: process.env.RAILWAY_API_URL || DEFAULT_API_URL
  });
  if (args.command === 'deploy') {
    if (!args.plan) throw new Error('deploy needs --plan');
    const plan = JSON.parse(await readFile(args.plan, 'utf8'));
    let results;
    try {
      results = await deployPlan(client, plan, {
        timeoutMs: Number(process.env.RAILWAY_DEPLOY_TIMEOUT_MS) || 900_000,
        pollMs: Number(process.env.RAILWAY_POLL_MS) || 10_000,
        rollbackOnFailure: process.env.RAILWAY_ROLLBACK_ON_FAILURE === 'true',
        imagePrefix: process.env.RAILWAY_IMAGE_PREFIX || 'ghcr.io/outlaw-dame/',
        settleMs: process.env.RAILWAY_SETTLE_MS === undefined ? 90_000 : Number(process.env.RAILWAY_SETTLE_MS) || 0
      });
    } catch (error) {
      results = error.results || [];
      if (args.out) await writeFile(args.out, JSON.stringify(results, null, 2));
      await summary(table(results));
      throw error;
    }
    if (args.out) await writeFile(args.out, JSON.stringify(results, null, 2));
    await summary(table(results));
    return;
  }
  if (args.command === 'logs') {
    let deploymentId = args.deployment;
    if (!deploymentId && args.service && args.environment) {
      if (!UUID.test(args.service) || !UUID.test(args.environment)) throw new Error('--service and --environment must be uuids');
      const found = await runningDeployment(client, args.service, args.environment);
      if (!found) throw new Error('that service has no deployment in that environment');
      deploymentId = found.id;
      // Says which deployment was read, so a report on a failed or new one isn't taken for the live one.
      console.error(`reading deployment ${found.id} (${found.status}, created ${found.createdAt})`);
      await summary(`Read deployment \`${found.id}\` (${found.status}, created ${found.createdAt}).`);
    }
    if (!deploymentId) throw new Error('logs needs --deployment, or --service with --environment');
    const lines = await deploymentLogs(client, deploymentId, {
      filter: args.filter,
      limit: Math.min(5000, Number(args.limit) || 1000)
    });
    const text = JSON.stringify(lines, null, 2);
    if (args.out) await writeFile(args.out, text);
    else process.stdout.write(text + '\n');
    return;
  }
  if (args.command === 'ensure-secrets') {
    if (!args.environment || !args.names) throw new Error('ensure-secrets needs --environment and --names');
    const results = await ensureSecrets(client, args.environment, parseSecretSpecs(args.names), {
      ...(args.record ? { record: args.record } : {})
    });
    for (const r of results) console.log(`${r.name}: ${r.action}`);
    await summary(`Shared secrets: ${results.map(r => `${r.name} ${r.action}`).join(', ')}`);
    return;
  }
  throw new Error('usage: railway.mjs deploy --plan plan.json [--out result.json] | logs --deployment id [--filter text] | ensure-secrets --environment id --names NAME:hex,...');
}

function table(results) {
  const rows = results.map(
    r => `| ${r.label} | \`${r.image.split('@')[1]?.slice(0, 19) ?? ''}\` | ${r.status ?? 'not started'}${r.rolledBack ? ' (rolled back)' : ''} |`
  );
  return ['| Service | Image digest | Result |', '| --- | --- | --- |', ...rows].join('\n');
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  main().catch(error => {
    console.error(`::error::${error.message}`);
    process.exit(1);
  });
}
