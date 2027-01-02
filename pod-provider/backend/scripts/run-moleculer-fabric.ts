'use strict';

const fs: typeof import('node:fs') = require('node:fs');
const os: typeof import('node:os') = require('node:os');
const { spawn }: typeof import('node:child_process') = require('node:child_process');
const path: typeof import('node:path') = require('node:path');
const dotenvFlow: DotenvFlow = require('dotenv-flow');
const {
  createMoleculerFabricConfig
}: { createMoleculerFabricConfig(env: NodeJS.ProcessEnv): FabricSettings } = require('../config/moleculer-fabric');
const {
  assertNativeProtectedStorageReleased
}: typeof import('../services/utils/atproto-production-release-gate.mts') = require('../services/utils/atproto-production-release-gate.mts');
const {
  ensurePersistentUploads
}: typeof import('../utils/persistent-uploads.mts') = require('../utils/persistent-uploads.mts');

type ChildProcess = import('node:child_process').ChildProcess;

/** The parts of dotenv-flow (which ships no types) this launcher uses. */
interface DotenvFlow {
  listFiles(dirname: string, options: { node_env: string | undefined }): string[];
  parse(files: string[]): Record<string, string>;
}

/** The settings of config/moleculer-fabric.js's createMoleculerFabricConfig that this launcher reads. */
interface FabricSettings {
  mode: string;
  serviceGroup: string;
  nodeID: string;
  namespace: string | undefined;
  transporter: string | undefined;
  servicePatterns: string[];
}

function resolveMoleculerRunner(): string {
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

function childExitCode(code: number | null, signal: NodeJS.Signals | string | null): number {
  if (signal) {
    const signalNumber = os.constants.signals[signal as NodeJS.Signals];
    return Number.isInteger(signalNumber) ? 128 + signalNumber : 1;
  }
  return Number.isInteger(code) ? (code as number) : 1;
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
 * @param env Parent shell environment.
 * @param backendDir Directory used by the child runner.
 * @returns Independent fabric environment, with shell values taking precedence.
 */
function resolveFabricEnvironment(
  env: NodeJS.ProcessEnv = process.env,
  backendDir: string = path.resolve(__dirname, '..')
): NodeJS.ProcessEnv {
  const resolved = { ...env };
  // Match the existing role-isolated disposable process exception; do not
  // read its .env.test (which could contain unrelated admin credentials).
  if (env.NODE_ENV === 'test' && env.PAPER_LOCAL_POD_DATA_PASSWORD !== undefined) return resolved;
  let parsed: Record<string, string>;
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
 * @param fabric Resolved fabric settings.
 * @param env Parent shell environment (not the parsed dotenv settings).
 * @param effectiveEnv Fabric settings resolved for the parent.
 * @returns Independent child environment.
 */
function createFabricChildEnvironment(
  fabric: Pick<FabricSettings, 'transporter' | 'nodeID'>,
  env: NodeJS.ProcessEnv = process.env,
  effectiveEnv: NodeJS.ProcessEnv = env
): NodeJS.ProcessEnv {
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

function run(): ChildProcess {
  // Do not start any replica with experimental managed-ATProto storage/SAI
  // flags while ordinary SemApps SPARQL credentials can bypass the fence.
  assertNativeProtectedStorageReleased();
  // Uploaded files must survive redeploys (POD_UPLOADS_DIR, set in the image).
  ensurePersistentUploads();
  const backendDir = path.resolve(__dirname, '..');
  const effectiveEnv = resolveFabricEnvironment(process.env, backendDir);
  const fabric = createMoleculerFabricConfig(effectiveEnv);
  const runner = resolveMoleculerRunner();
  const args: string[] = [runner];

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

  for (const signal of ['SIGINT', 'SIGTERM'] as const) {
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

module.exports = { childExitCode, createFabricChildEnvironment, resolveFabricEnvironment, resolveMoleculerRunner, run };
