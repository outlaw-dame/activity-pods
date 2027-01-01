'use strict';

const fs = require('node:fs');
const os = require('node:os');
const { spawn } = require('node:child_process');
const path = require('node:path');
const dotenvFlow = require('dotenv-flow');
const { createMoleculerFabricConfig } = require('../config/moleculer-fabric');
const { assertNativeProtectedStorageReleased } = require('../services/utils/atproto-production-release-gate.mts');
const { ensurePersistentUploads } = require('../utils/persistent-uploads.mts');

function resolveMoleculerRunner() {
  // Moleculer 0.14 exports its public package entry but does not export the
  // internal `moleculer/bin/moleculer-runner.js` subpath under Node's package
  // exports rules. Resolve the public entry first, then locate the CLI shipped
  // inside that same installed package without asking Node to resolve a blocked
  // package subpath.
  const packageEntry = require.resolve('moleculer');
  const runner = path.join(path.dirname(packageEntry), 'bin', 'moleculer-runner.js');
  if (!fs.existsSync(runner)) {
    throw new Error(`Unable to locate Moleculer runner beside public package entry: ${runner}`);
  }
  return runner;
}

/** Release only the supervisor IPC reference when no broker child remains. */
function disconnectCompletedSupervisorChannel(supervisor = process) {
  if (supervisor.connected && typeof supervisor.disconnect === 'function') supervisor.disconnect();
}

function childExitCode(code, signal) {
  if (signal) {
    const signalNumber = os.constants.signals[signal];
    return Number.isInteger(signalNumber) ? 128 + signalNumber : 1;
  }
  return Number.isInteger(code) ? code : 1;
}

// Only fabric settings are needed before the broker loads its normal config.
// Never promote other dotenv values to shell variables: config/config.js
// distinguishes preexisting env from file settings for store credential roles.
const FABRIC_ENV_KEYS = [
  'SEMAPPS_MOLECULER_MODE',
  'SEMAPPS_MOLECULER_SERVICE_GROUP',
  'SEMAPPS_MOLECULER_NODE_ID',
  'SEMAPPS_MOLECULER_NAMESPACE',
  'SEMAPPS_REDIS_TRANSPORTER_URL',
  'SEMAPPS_MOLECULER_HEARTBEAT_INTERVAL',
  'SEMAPPS_MOLECULER_HEARTBEAT_TIMEOUT',
  'NODEID'
];

/**
 * Resolve only the fabric settings with the same dotenv order as config/config.js.
 * @param {object} [env] Parent shell environment.
 * @param {string} [backendDir] Directory used by the child runner.
 * @returns {object} Independent fabric environment, with shell values taking precedence.
 */
function resolveFabricEnvironment(env = process.env, backendDir = path.resolve(__dirname, '..')) {
  const resolved = { ...env };
  // Match the existing role-isolated disposable process exception; do not
  // read its .env.test (which could contain unrelated admin credentials).
  if (env.NODE_ENV === 'test' && env.PAPER_LOCAL_POD_DATA_PASSWORD !== undefined) return resolved;
  let parsed;
  try {
    const files = dotenvFlow.listFiles(backendDir, { node_env: env.NODE_ENV }).filter(file => fs.existsSync(file));
    parsed = dotenvFlow.parse(files);
  } catch {
    throw new Error('Unable to load Moleculer fabric settings from dotenv files');
  }
  for (const key of FABRIC_ENV_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(resolved, key) && Object.prototype.hasOwnProperty.call(parsed, key)) {
      resolved[key] = parsed[key];
    }
  }
  return resolved;
}

/**
 * Preserve the validated fabric identity when starting the separate broker process.
 * @param {object} fabric Resolved fabric settings.
 * @param {object} [env] Parent shell environment (not the parsed dotenv settings).
 * @param {object} [effectiveEnv] Fabric settings resolved for the parent.
 * @returns {object} Independent child environment.
 */
function createFabricChildEnvironment(fabric, env = process.env, effectiveEnv = env) {
  const childEnv = { ...env };
  // The runner loads its own config in a new process. Preserve the validated
  // process identity of a transported broker so the startup metadata and
  // actual registry agree. The untransported default needs no override.
  if (fabric.transporter || effectiveEnv.NODEID?.trim()) {
    childEnv.SEMAPPS_MOLECULER_NODE_ID = fabric.nodeID;
  }
  // The upstream runner interprets legacy NODEID itself, including coercing
  // numeric strings and booleans. It has already been validated above. Keep
  // the shell key present but empty when it was configured so a lower-priority
  // dotenv file cannot reintroduce the legacy override in the child.
  if (Object.prototype.hasOwnProperty.call(effectiveEnv, 'NODEID')) childEnv.NODEID = '';
  return childEnv;
}

function run() {
  // Do not start any replica with experimental managed-ATProto storage/SAI
  // flags while ordinary SemApps SPARQL credentials can bypass the fence.
  assertNativeProtectedStorageReleased();
  // Uploaded files must survive redeploys (POD_UPLOADS_DIR, set in the image).
  ensurePersistentUploads();
  const backendDir = path.resolve(__dirname, '..');
  const effectiveEnv = resolveFabricEnvironment(process.env, backendDir);
  const fabric = createMoleculerFabricConfig(effectiveEnv);
  const runner = resolveMoleculerRunner();
  const args = [runner];

  if (process.argv.includes('--repl')) args.push('--repl');
  if (process.argv.includes('--hot')) args.push('--hot');
  args.push(...fabric.servicePatterns);

  process.stdout.write(
    `${JSON.stringify({
      event: 'moleculer_fabric_start',
      mode: fabric.mode,
      nodeID: fabric.nodeID,
      namespace: fabric.namespace || null,
      serviceGroup: fabric.serviceGroup,
      servicePatterns: fabric.servicePatterns
    })}\n`
  );

  const child = spawn(process.execPath, args, {
    cwd: backendDir,
    env: createFabricChildEnvironment(fabric, process.env, effectiveEnv),
    stdio: 'inherit'
  });

  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.on(signal, () => {
      if (!child.killed) child.kill(signal);
    });
  }

  child.on('error', error => {
    console.error('Failed to start Moleculer fabric runner', error);
    process.exitCode = 1;
    // A spawn failure with no PID is terminal. A failed signal/other error
    // on an existing child must not disconnect the supervisor prematurely.
    if (child.pid === undefined) disconnectCompletedSupervisorChannel();
  });

  child.on('exit', (code, signal) => {
    // Do not re-signal this process while our SIGINT/SIGTERM handlers are
    // installed. Node suppresses the default signal termination behavior when
    // a listener exists, which can leave a launcher alive after its broker
    // child has died. Preserve conventional shell exit status instead.
    process.exitCode = childExitCode(code, signal);
    // PM2's child IPC pipe can remain referenced after the broker has exited.
    // Close it only now, allowing natural event-loop exit with the status
    // above. Never force process.exit or disconnect an active broker child.
    disconnectCompletedSupervisorChannel();
  });

  return child;
}

if (require.main === module) run();

module.exports = { childExitCode, createFabricChildEnvironment, disconnectCompletedSupervisorChannel, resolveFabricEnvironment, resolveMoleculerRunner, run };
