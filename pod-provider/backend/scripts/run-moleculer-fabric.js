'use strict';

const fs = require('node:fs');
const os = require('node:os');
const { spawn } = require('node:child_process');
const path = require('node:path');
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

function childExitCode(code, signal) {
  if (signal) {
    const signalNumber = os.constants.signals[signal];
    return Number.isInteger(signalNumber) ? 128 + signalNumber : 1;
  }
  return Number.isInteger(code) ? code : 1;
}

/**
 * Preserve the validated fabric identity when starting the separate broker process.
 * @param {object} fabric Resolved fabric settings.
 * @param {object} [env] Parent environment.
 * @returns {object} Independent child environment.
 */
function createFabricChildEnvironment(fabric, env = process.env) {
  const childEnv = { ...env };
  // The runner loads its own config in a new process. Preserve the validated
  // process identity of a transported broker so the startup metadata and
  // actual registry agree. Do not pin the untransported default: a local
  // .env loaded by the child can still opt into transport.
  if (fabric.transporter || env.NODEID?.trim()) {
    childEnv.SEMAPPS_MOLECULER_NODE_ID = fabric.nodeID;
  }
  // The upstream runner interprets legacy NODEID itself, including coercing
  // numeric strings and booleans. It has already been validated above; use
  // the canonical value rather than re-applying an unvalidated override.
  delete childEnv.NODEID;
  return childEnv;
}

function run() {
  // Do not start any replica with experimental managed-ATProto storage/SAI
  // flags while ordinary SemApps SPARQL credentials can bypass the fence.
  assertNativeProtectedStorageReleased();
  // Uploaded files must survive redeploys (POD_UPLOADS_DIR, set in the image).
  ensurePersistentUploads();
  const fabric = createMoleculerFabricConfig();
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
    cwd: path.resolve(__dirname, '..'),
    env: createFabricChildEnvironment(fabric),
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
  });

  child.on('exit', (code, signal) => {
    // Do not re-signal this process while our SIGINT/SIGTERM handlers are
    // installed. Node suppresses the default signal termination behavior when
    // a listener exists, which can leave a launcher alive after its broker
    // child has died. Preserve conventional shell exit status instead.
    process.exitCode = childExitCode(code, signal);
  });

  return child;
}

if (require.main === module) run();

module.exports = { childExitCode, createFabricChildEnvironment, resolveMoleculerRunner, run };
