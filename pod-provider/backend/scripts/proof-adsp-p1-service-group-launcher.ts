'use strict';

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { ServiceBroker } = require('moleculer');
const { RdfJSONSerializer } = require('../RdfJSONSerializer.mts');

const backendDir = path.resolve(__dirname, '..');
const redisUrl = process.env.SEMAPPS_REDIS_TRANSPORTER_URL || 'redis://127.0.0.1:6379';
const namespace = process.env.ADSP_P1_NAMESPACE || `adsp-p1-launcher-${process.pid}-${Date.now()}`;
const probeNodeID = 'p1-launcher-probe';

type ChildProcess = import('node:child_process').ChildProcess;
// Moleculer's typings leave out the registry's getActionEndpoints().
type Broker = import('moleculer').ServiceBroker & {
  registry: {
    getActionEndpoints(action: string): { endpoints?: { isAvailable: boolean; id: string }[] } | null | undefined;
  };
};
type SingleProbe = ReturnType<typeof launchSingleProbe>;

function waitForExit(
  child: ChildProcess,
  timeoutMs = 10000
): Promise<{ code: number | null; signal: NodeJS.Signals | null }> {
  if (child.exitCode !== null || child.signalCode !== null) {
    return Promise.resolve({ code: child.exitCode, signal: child.signalCode });
  }
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('Timed out waiting for launcher to exit')), timeoutMs);
    child.once('exit', (code, signal) => {
      clearTimeout(timeout);
      resolve({ code, signal });
    });
    child.once('error', error => {
      clearTimeout(timeout);
      reject(error);
    });
  });
}

async function stopLauncher(launcher: ChildProcess, stderr: string) {
  if (launcher.exitCode !== null || launcher.signalCode !== null) return;
  const exitPromise = waitForExit(launcher);
  launcher.kill('SIGTERM');
  const exit = await exitPromise.catch((error: Error) => ({ error: error.message }));
  if ((exit as { error?: string }).error) {
    launcher.kill('SIGKILL');
    throw new Error(`${(exit as { error?: string }).error}; stderr=${stderr}`);
  }
}

async function waitForLaunchedService(
  caller: Broker,
  launcher: ChildProcess,
  getOutput: () => { stdout: string; stderr: string }
) {
  const serviceReady = caller
    .waitForServices('adsp.p1.rdfProbe', 15000)
    .then((): { kind: 'ready' } => ({ kind: 'ready' }));
  const launcherExit = waitForExit(launcher, 16000)
    .then((exit): { kind: 'exit'; exit: typeof exit } => ({ kind: 'exit', exit }))
    .catch((): { kind: 'still-running' } => ({ kind: 'still-running' }));

  let result;
  try {
    result = await Promise.race([serviceReady, launcherExit]);
  } catch (error) {
    const output = getOutput();
    throw new Error(
      `Timed out discovering launched probe: ${(error as Error).message}\nlauncher stdout:\n${output.stdout}\nlauncher stderr:\n${output.stderr}`
    );
  }

  if (result.kind === 'exit') {
    const output = getOutput();
    throw new Error(
      `Launcher exited before advertising probe (code=${result.exit.code}, signal=${result.exit.signal}).\nlauncher stdout:\n${output.stdout}\nlauncher stderr:\n${output.stderr}`
    );
  }
  if (result.kind !== 'ready') {
    const output = getOutput();
    throw new Error(
      `Launcher remained alive without advertising probe.\nlauncher stdout:\n${output.stdout}\nlauncher stderr:\n${output.stderr}`
    );
  }
}

async function main() {
  let stdout = '';
  let stderr = '';
  const launcher = spawn(process.execPath, ['scripts/run-moleculer-fabric.js'], {
    cwd: backendDir,
    env: {
      ...process.env,
      NODE_ENV: 'test',
      SEMAPPS_MOLECULER_MODE: 'distributed',
      SEMAPPS_MOLECULER_NODE_ID: probeNodeID,
      SEMAPPS_MOLECULER_NAMESPACE: namespace,
      SEMAPPS_MOLECULER_SERVICE_GROUP: 'p1-probe',
      SEMAPPS_REDIS_TRANSPORTER_URL: redisUrl,
      SEMAPPS_MOLECULER_LOCALITY_TELEMETRY_ENABLED: 'false'
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  launcher.stdout.on('data', (chunk: Buffer) => {
    stdout += chunk.toString();
  });
  launcher.stderr.on('data', (chunk: Buffer) => {
    stderr += chunk.toString();
  });

  const caller = new ServiceBroker({
    nodeID: 'p1-launcher-caller',
    namespace,
    transporter: redisUrl,
    serializer: new RdfJSONSerializer(),
    logger: false,
    registry: { preferLocal: true }
  });

  try {
    await caller.start();
    await waitForLaunchedService(caller, launcher, () => ({ stdout, stderr }));

    const inventory = await caller.call('adsp.p1.rdfProbe.inventory', {}, { timeout: 5000 });
    if (inventory.servedBy !== probeNodeID) {
      throw new Error(`Expected inventory from ${probeNodeID}, got ${inventory.servedBy}`);
    }

    const services = inventory.services || [];
    const required = ['adsp.p1.rdfProbe', 'adsp.p1.localityProbe'];
    for (const service of required) {
      if (!services.includes(service)) {
        throw new Error(`Selected p1-probe group did not load ${service}: ${JSON.stringify(services)}`);
      }
    }

    const forbiddenPrefixes = ['api', 'ldp', 'activitypub', 'auth', 'triplestore', 'webacl', 'webid', 'solid'];
    const leaked = services.filter((service: string) =>
      forbiddenPrefixes.some(prefix => service === prefix || service.startsWith(`${prefix}.`))
    );
    if (leaked.length > 0) {
      throw new Error(`p1-probe launcher loaded production services: ${JSON.stringify(leaked)}`);
    }

    const startupLine = stdout.split(/\r?\n/u).find(line => line.includes('"event":"moleculer_fabric_start"'));
    if (!startupLine) throw new Error(`Launcher did not emit fabric start metadata. stdout=${stdout}`);
    const startup = JSON.parse(startupLine);
    if (
      startup.mode !== 'distributed' ||
      startup.nodeID !== probeNodeID ||
      startup.namespace !== namespace ||
      startup.serviceGroup !== 'p1-probe'
    ) {
      throw new Error(`Launcher start metadata drifted: ${startupLine}`);
    }
    if (JSON.stringify(startup.servicePatterns) !== JSON.stringify(['p1-fixtures/services/*.service.js'])) {
      throw new Error(`Launcher used unexpected service patterns: ${JSON.stringify(startup.servicePatterns)}`);
    }

    process.stdout.write(
      `${JSON.stringify(
        {
          ok: true,
          nodeID: probeNodeID,
          namespace,
          serviceGroup: startup.serviceGroup,
          servicePatterns: startup.servicePatterns,
          loadedServices: services,
          productionServicesLoaded: leaked,
          independentGroupStart: true
        },
        null,
        2
      )}\n`
    );
  } finally {
    await caller.stop().catch(() => undefined);
    await stopLauncher(launcher, stderr);
  }
}

const SINGLE_ACTION = 'adsp.p1.rdfProbe.inventory';
const SINGLE_ID_PATTERN = /^pod-provider-[0-9a-f-]{36}$/;

/**
 * Start an actual P1 launcher with either the previous identity or an implicit generated one.
 * @param {string} testNamespace Isolated proof namespace.
 * @param {string} [fileIdentity] Optional dotenv identity kind ('legacy' or 'explicit').
 * @returns {object} Child and captured diagnostics.
 */
function launchSingleProbe(testNamespace: string, fileIdentity?: string) {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    NODE_ENV: 'test',
    SEMAPPS_MOLECULER_MODE: 'single',
    SEMAPPS_MOLECULER_NAMESPACE: testNamespace,
    SEMAPPS_MOLECULER_SERVICE_GROUP: 'p1-probe',
    SEMAPPS_REDIS_TRANSPORTER_URL: redisUrl,
    SEMAPPS_MOLECULER_LOCALITY_TELEMETRY_ENABLED: 'false'
  };
  delete env.SEMAPPS_MOLECULER_NODE_ID;
  delete env.NODEID;
  // Real shell transporter plus file-defined identity is the compatibility
  // boundary under test. Use an exclusive, unique, synthetic dotenv file and
  // remove it on teardown; do not overwrite any existing environment file.
  // Both explicit and legacy forms represent the prior fixed identity.
  let dotenvPath: string | undefined;
  if (fileIdentity) {
    env.NODE_ENV = `p1-fabric-${process.pid}-${Date.now()}-${fileIdentity}`;
    dotenvPath = path.join(backendDir, `.env.${env.NODE_ENV}.local`);
    const variable = fileIdentity === 'legacy' ? 'NODEID' : 'SEMAPPS_MOLECULER_NODE_ID';
    fs.writeFileSync(dotenvPath, `${variable}=pod-provider\n`, { flag: 'wx', mode: 0o600 });
  }
  const child = spawn(process.execPath, ['scripts/run-moleculer-fabric.js'], {
    cwd: backendDir,
    env,
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk: Buffer) => {
    stdout += chunk.toString();
  });
  child.stderr.on('data', (chunk: Buffer) => {
    stderr += chunk.toString();
  });
  return {
    child,
    dotenvPath,
    get stdout() {
      return stdout;
    },
    get stderr() {
      return stderr;
    }
  };
}

/**
 * Read the current eligible endpoints for the fixture action.
 * @param {object} broker The caller broker.
 * @returns {string[]} Sorted available node IDs.
 */
function availableSingleNodes(broker: Broker) {
  return (broker.registry.getActionEndpoints(SINGLE_ACTION)?.endpoints || [])
    .filter(endpoint => endpoint.isAvailable)
    .map(endpoint => endpoint.id)
    .sort();
}

/**
 * Wait for a bounded registry convergence window without replaying RPCs.
 * @param {object} broker The caller broker.
 * @param {string[]} expected Expected available nodes.
 * @param {number} [timeoutMs] Convergence deadline in milliseconds.
 */
async function waitForSingleNodes(broker: Broker, expected: string[], timeoutMs = 15000) {
  const expectedJson = JSON.stringify([...expected].sort());
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (JSON.stringify(availableSingleNodes(broker)) === expectedJson) return;
    // eslint-disable-next-line no-await-in-loop -- poll one registry snapshot at a time
    await new Promise(resolve => {
      setTimeout(resolve, 50);
    });
  }
  throw new Error(
    `Single-mode registry mismatch: expected ${expectedJson}, observed ${JSON.stringify(availableSingleNodes(broker))}`
  );
}

/**
 * Confirm launcher diagnostics and genuine registry/action identity agree.
 * @param {object} broker The caller broker.
 * @param {object} probe Child and captured diagnostics.
 * @param {string} expectedNamespace Expected isolated namespace.
 * @param {boolean} legacyIdentity Whether to expect the previous fixed ID.
 * @returns {Promise<string>} Actual broker process identity.
 */
async function readSingleStartup(
  broker: Broker,
  probe: SingleProbe,
  expectedNamespace: string,
  legacyIdentity: boolean
) {
  const deadline = Date.now() + 15000;
  let startup;
  while (Date.now() < deadline) {
    if (probe.child.exitCode !== null || probe.child.signalCode !== null) {
      throw new Error(
        `Single-mode launcher exited before ready: ${probe.child.exitCode}/${probe.child.signalCode}\n${probe.stderr}`
      );
    }
    const line = probe.stdout.split(/\r?\n/u).find(value => value.includes('"event":"moleculer_fabric_start"'));
    if (line) startup = JSON.parse(line);
    if (startup && availableSingleNodes(broker).includes(startup.nodeID)) break;
    // eslint-disable-next-line no-await-in-loop -- poll one registry snapshot at a time
    await new Promise(resolve => {
      setTimeout(resolve, 50);
    });
  }
  if (!startup || !availableSingleNodes(broker).includes(startup.nodeID)) {
    throw new Error(`Single-mode launcher was not discoverable\n${probe.stdout}\n${probe.stderr}`);
  }
  if (
    startup.mode !== 'single' ||
    startup.namespace !== expectedNamespace ||
    startup.serviceGroup !== 'p1-probe' ||
    (legacyIdentity ? startup.nodeID !== 'pod-provider' : !SINGLE_ID_PATTERN.test(startup.nodeID))
  ) {
    throw new Error(`Unexpected single-mode start metadata: ${JSON.stringify(startup)}`);
  }
  // The actual registered broker must be the same ID the launcher logged,
  // not a second ID generated during the child's config load.
  const inventory = await broker.call<{ servedBy: string; services: string[] }, object>(
    SINGLE_ACTION,
    {},
    { nodeID: startup.nodeID, timeout: 5000 }
  );

  if (inventory.servedBy !== startup.nodeID || !inventory.services.includes('adsp.p1.rdfProbe')) {
    throw new Error('Launcher and actual broker identity disagree');
  }
  return startup.nodeID;
}

/** Qualify old/new transported single-process identity and read-only operator RPC. */
async function proveTransportedSingleOverlap() {
  // An isolated non-default namespace makes these real Redis RPCs safe for
  // parallel CI. Unit tests prove absent namespaces are left absent.
  const testNamespace = `${namespace}-single`;
  const caller = new ServiceBroker({
    nodeID: `p1-single-caller-${process.pid}`,
    namespace: testNamespace,
    transporter: redisUrl,
    serializer: new RdfJSONSerializer(),
    logger: false,
    registry: { preferLocal: true, strategy: 'RoundRobin' }
  });
  const probes: SingleProbe[] = [];
  const launch = (fileIdentity?: string) => {
    const probe = launchSingleProbe(testNamespace, fileIdentity);
    probes.push(probe);
    return probe;
  };
  const operatorCall = async () => {
    // eslint-disable-next-line import-x/extensions -- Node's ESM loader requires the explicit .mjs suffix
    const { callProviderAction } = await import('./staging/provider-cluster.mjs');
    return callProviderAction({
      service: 'adsp.p1.rdfProbe',
      action: 'inventory',
      params: {},
      env: {
        SEMAPPS_REDIS_TRANSPORTER_URL: redisUrl,
        SEMAPPS_MOLECULER_NAMESPACE: testNamespace
      }
    });
  };
  try {
    await caller.start();
    const legacy = launch('legacy');
    const legacyID = await readSingleStartup(caller, legacy, testNamespace, true);
    if ((await operatorCall()).servedBy !== legacyID) throw new Error('Operator RPC lost file-defined legacy identity');
    await stopLauncher(legacy.child, legacy.stderr);
    if (legacy.child.exitCode !== 0) throw new Error('File-defined legacy broker did not stop gracefully');
    await waitForSingleNodes(caller, []);
    const old = launch('explicit');
    const oldID = await readSingleStartup(caller, old, testNamespace, true);
    if ((await operatorCall()).servedBy !== oldID)
      throw new Error('Existing operator RPC could not reach fixed identity');
    const first = launch();
    const firstID = await readSingleStartup(caller, first, testNamespace, false);
    await waitForSingleNodes(caller, [oldID, firstID]);
    const served = [];
    for (let i = 0; i < 8; i += 1) {
      // eslint-disable-next-line no-await-in-loop -- sequential calls qualify round-robin selection
      const value = await caller.call(SINGLE_ACTION, {}, { timeout: 5000 });
      served.push(value.servedBy);
    }
    if (served.filter(id => id === oldID).length !== 4 || served.filter(id => id === firstID).length !== 4) {
      throw new Error(`Unexpected overlap routing: ${JSON.stringify(served)}`);
    }
    if (old.child.exitCode !== null || first.child.exitCode !== null) throw new Error('A concurrent launcher exited');
    await stopLauncher(old.child, old.stderr);
    if (old.child.exitCode !== 0) throw new Error('Fixed identity broker did not stop gracefully');
    await waitForSingleNodes(caller, [firstID]);
    if ((await operatorCall()).servedBy !== firstID) throw new Error('Operator RPC lost its service after replacement');
    // Two implicit replacements must not reuse each other's process IDs.
    const second = launch();
    const secondID = await readSingleStartup(caller, second, testNamespace, false);
    if (secondID === firstID) throw new Error('A generated process ID was reused');
    await waitForSingleNodes(caller, [firstID, secondID]);
    if (first.child.exitCode !== null || second.child.exitCode !== null) throw new Error('A generated launcher exited');
    await stopLauncher(first.child, first.stderr);
    if (first.child.exitCode !== 0) throw new Error('First generated broker did not stop gracefully');
    await waitForSingleNodes(caller, [secondID]);
    if ((await operatorCall()).servedBy !== secondID) throw new Error('Operator RPC lost the latest service');
    process.stdout.write(
      `${JSON.stringify(
        {
          ok: true,
          proof: 'transported-single-process-identity',
          legacyID: oldID,
          dotenvLegacyAndExplicitIdentity: true,
          generatedIDs: [firstID, secondID],
          oldAndNewRemoteCalls: { legacy: 4, first: 4 },
          gracefulLeaveAndRegistryConvergence: true,
          finalOperatorRpc: true,
          claimScope: 'real read-only RPC and process identity only; no multi-writer or exactly-once event guarantee'
        },
        null,
        2
      )}\n`
    );
  } finally {
    await caller.stop().catch(() => undefined);
    await Promise.all(
      probes.map(async probe => {
        try {
          await stopLauncher(probe.child, probe.stderr);
        } finally {
          if (probe.dotenvPath) fs.rmSync(probe.dotenvPath, { force: true });
        }
      })
    );
  }
}

main()
  .then(proveTransportedSingleOverlap)
  .catch(error => {
    console.error(error);
    process.exitCode = 1;
  });
