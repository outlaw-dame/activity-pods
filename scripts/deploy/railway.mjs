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
 *     With --service, reads the service's latest deployment in that environment.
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
 *   RAILWAY_ROLLBACK_ON_FAILURE=true
 *                             on a failed service, put the previous image back on
 *                             every service this run changed and redeploy them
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
      throw new RailwayError(`Railway API HTTP ${response.status} with a body that is not JSON`, { retryable: response.ok });
    }
    if (Array.isArray(payload?.errors) && payload.errors.length > 0) {
      const message = payload.errors.map(e => String(e?.message || 'error')).join('; ').slice(0, 500);
      throw new RailwayError(`Railway API: ${message}`, { retryable: /rate limit|timeout|try again/i.test(message) });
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

export async function latestDeployment(client, serviceId, environmentId) {
  const data = await client.request(
    'query($input: DeploymentListInput!) { deployments(input: $input, first: 1) { edges { node { id status createdAt } } } }',
    { input: { serviceId, environmentId } }
  );
  return data?.deployments?.edges?.[0]?.node ?? null;
}

/** Starts one deployment. Not blindly retried: a lost answer is resolved by looking. */
export async function startDeployment(client, serviceId, environmentId, { startedAfter = Date.now() } = {}) {
  const mutation =
    'mutation($serviceId: String!, $environmentId: String!) { serviceInstanceDeployV2(serviceId: $serviceId, environmentId: $environmentId) }';
  try {
    const data = await client.request(mutation, { serviceId, environmentId }, { idempotent: false });
    const id = data?.serviceInstanceDeployV2;
    if (typeof id !== 'string' || !id) throw new RailwayError('Railway did not return a deployment id');
    return id;
  } catch (error) {
    if (!(error instanceof RailwayError) || !error.ambiguous) throw error;
    // The deploy may have started. Use it if so, rather than starting a second one.
    await sleep(3000);
    const latest = await latestDeployment(client, serviceId, environmentId);
    if (latest && Date.parse(latest.createdAt) >= startedAfter - 5000) return latest.id;
    const data = await client.request(mutation, { serviceId, environmentId }, { idempotent: false });
    return data.serviceInstanceDeployV2;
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
    imagePrefix = 'ghcr.io/outlaw-dame/'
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
      if (rollbackOnFailure) await rollback(client, plan.environmentId, changed, { timeoutMs, pollMs, log });
      const failure = new RailwayError(`${service.label} did not deploy: ${error.message}`);
      failure.results = results;
      throw failure;
    }
  }
  return results;
}

async function rollback(client, environmentId, changed, { timeoutMs, pollMs, log }) {
  for (const result of [...changed].reverse()) {
    if (!result.previousImage) {
      log(`${result.label}: no earlier image to go back to`);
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
    }
  }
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
        imagePrefix: process.env.RAILWAY_IMAGE_PREFIX || 'ghcr.io/outlaw-dame/'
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
      deploymentId = (await latestDeployment(client, args.service, args.environment))?.id;
      if (!deploymentId) throw new Error('that service has no deployment in that environment');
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
  throw new Error('usage: railway.mjs deploy --plan plan.json [--out result.json] | logs --deployment id [--filter text]');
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
