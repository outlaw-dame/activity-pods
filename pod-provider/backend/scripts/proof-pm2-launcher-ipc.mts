import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const exec = promisify(execFile);
const docker = (...args: string[]) => exec('docker', args, { timeout: 30000, maxBuffer: 4 * 1024 * 1024 });
const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));
const runId = process.env.GITHUB_RUN_ID || '';
const image = process.env.PM2_IPC_PROOF_IMAGE || '';
const tempRoot = process.env.RUNNER_TEMP || '';
if (!/^\d+$/.test(runId) || !tempRoot || !/^ghcr\.io\/outlaw-dame\/activitypods-backend@sha256:[a-f0-9]{64}$/.test(image)) {
  throw new Error('PM2 IPC proof requires a disposable hosted CI runner and pinned image');
}
const prefix = `pm2-ipc-proof-${runId}-${process.pid.toString(36)}`;
const network = prefix;
const database = `${prefix}-valkey`;
const backend = resolve(import.meta.dirname, '..');
const temp = mkdtempSync(join(tempRoot, 'pm2-ipc-proof-'));
const workers = new Set<string>();
interface Worker {
  name: string;
  directory: string;
  candidate: boolean;
  supervisor: boolean;
}

const wait = async (label: string, check: () => boolean | Promise<boolean>, timeoutMs = 25000) => {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await check()) return;
    await sleep(50);
  }
  throw new Error(`Timed out: ${label}`);
};
const marker = (worker: Worker, name: string) => join(worker.directory, name);
const read = (worker: Worker, name: string) => existsSync(marker(worker, name)) ? readFileSync(marker(worker, name), 'utf8').trim() : '';
const processes = async (worker: Worker) => (await docker('exec', worker.name, 'ps', '-o', 'pid,ppid,args')).stdout;
const logs = async (worker: Worker) => {
  const result = await docker('logs', worker.name);
  return result.stdout + result.stderr;
};
const forced = (log: string) => /sending SIGKILL|still alive after .*ms/i.test(log);
const brokerStopped = (log: string) => /ServiceBroker is stopped/.test(log);
const pids = (worker: Worker) => read(worker, 'ready').split('\n').filter(Boolean);
const ipcEvents = (worker: Worker) => read(worker, 'ipc-events').split('\n').filter(Boolean).map(line => JSON.parse(line));
const launcherDisconnects = (worker: Worker) => ipcEvents(worker).filter(event => event.launcherInvocation === true);

async function start(name: string, mode: string, candidate: boolean, supervisor = true): Promise<Worker> {
  const worker = { name: `${prefix}-${name}`, directory: join(temp, name), candidate, supervisor };
  workers.add(worker.name);
  mkdirSync(worker.directory, { mode: 0o777 });
  const wrapper = join(temp, 'pm2-ipc-proof.service.js');
  writeFileSync(wrapper, "module.exports = require('../../tests/fixtures/pm2-ipc-proof.fixture.mts').default;\n");
  // Read-only observer of the actual PM2 child IPC channel. It adds no
  // signal/message listeners, no timers, no ref/unref/disconnect itself, and
  // records only booleans from the launcher process (never credentials).
  const observer = join(temp, 'pm2-ipc-observer.cjs');
  writeFileSync(observer, `const fs = require('node:fs');
if (process.env.PM2_IPC_PROOF_DIR === '/pm2-ipc-proof' && /ProcessContainerFork\\.js$/.test(process.argv[1] || '') && /run-moleculer-fabric\\.js$/.test(process.env.pm_exec_path || '')) {
  const dir = '/pm2-ipc-proof';
  fs.appendFileSync(dir + '/ipc-ready', JSON.stringify({ connected: process.connected === true, channel: Boolean(process.channel) }) + '\\n');
  const original = process.disconnect;
  if (typeof original === 'function') process.disconnect = function (...args) {
    fs.appendFileSync(dir + '/ipc-events', JSON.stringify({ launcherInvocation: (new Error().stack || '').includes('disconnectCompletedSupervisorChannel'), connected: process.connected === true, stopped: fs.existsSync(dir + '/stop-finished'), terminalTriggered: fs.existsSync(dir + '/terminal-trigger') }) + '\\n');
    return original.apply(this, args);
  };
}\n`);
  const mounts = [
    '--volume', `${wrapper}:/app/backend/p1-fixtures/services/pm2-ipc-proof.service.js:ro`,
    '--volume', `${join(backend, 'tests/fixtures/pm2-ipc-proof.fixture.mts')}:/app/backend/tests/fixtures/pm2-ipc-proof.fixture.mts:ro`,
    '--volume', `${observer}:/app/backend/tests/fixtures/pm2-ipc-observer.cjs:ro`,
    '--volume', `${worker.directory}:/pm2-ipc-proof`
  ];
  // The baseline remains the immutable #873 launcher from the published
  // runtime. The candidate binds only its local launcher, not PM2 or config.
  if (candidate) mounts.push('--volume', `${join(backend, 'scripts/run-moleculer-fabric.js')}:/app/backend/scripts/run-moleculer-fabric.js:ro`);
  const env = {
    NODE_ENV: 'test', SEMAPPS_AVAILABLE_LOCALES: 'en', SEMAPPS_DEFAULT_LOCALE: 'en',
    SEMAPPS_AUTH_RESERVED_USER_NAMES: 'admin', PAPER_LOCAL_POD_DATA_PASSWORD: 'fixture-only',
    SEMAPPS_HOME_URL: 'https://pm2-ipc-proof.invalid/', SEMAPPS_MOLECULER_MODE: 'distributed',
    SEMAPPS_MOLECULER_SERVICE_GROUP: 'p1-probe', SEMAPPS_MOLECULER_NODE_ID: name,
    SEMAPPS_MOLECULER_NAMESPACE: prefix, SEMAPPS_MOLECULER_LOCALITY_TELEMETRY_ENABLED: 'false',
    SEMAPPS_REDIS_TRANSPORTER_URL: 'redis://pm2-ipc-valkey:6379',
    PM2_IPC_PROOF_DIR: '/pm2-ipc-proof', PM2_IPC_PROOF_MODE: mode,
    ...(supervisor ? { NODE_OPTIONS: '--require=/app/backend/tests/fixtures/pm2-ipc-observer.cjs' } : {})
  };
  await docker('run', '--detach', '--name', worker.name, '--network', network, '--label', `io.papel.pm2-ipc-proof=${prefix}`,
    ...Object.entries(env).flatMap(([key, value]) => ['--env', `${key}=${value}`]),
    ...mounts, ...(supervisor ? [] : ['--entrypoint', 'node']), image,
    ...(supervisor ? [] : ['scripts/run-moleculer-fabric.js']));
  await wait(`${name} broker active`, () => pids(worker).length === 1 && Number(read(worker, 'ticks')) >= 3);
  const theTree = await processes(worker);
  assert.match(theTree, /run-moleculer-fabric.js/);
  assert.match(theTree, /moleculer-runner.js/);
  if (supervisor) {
    const cmd = (await docker('inspect', '--format', '{{.Path}} {{json .Args}}', worker.name)).stdout;
    assert.match(cmd, /pm2-runtime.*ecosystem.config.js/);
    const version = (await docker('exec', worker.name, 'node', '-e', 'const p=require("/opt/pod-supervisor/node_modules/pm2/package.json");const c=require("/opt/pod-supervisor/node_modules/pm2/constants.js");console.log(JSON.stringify({version:p.version,signal:c.KILL_SIGNAL,timeout:c.KILL_TIMEOUT}))')).stdout;
    assert.deepEqual(JSON.parse(version.trim()), { version: '7.1.4', signal: 'SIGINT', timeout: 1600 });
    assert.deepEqual(JSON.parse(read(worker, 'ipc-ready').split('\n')[0]!), { connected: true, channel: true });
    assert.equal(launcherDisconnects(worker).length, 0, 'launcher disconnected IPC before child termination');
  }
  return worker;
}

async function waitExit(worker: Worker) {
  const { stdout } = await docker('wait', worker.name);
  const state = JSON.parse((await docker('inspect', '--format', '{{json .State}}', worker.name)).stdout);
  assert.equal(state.Running, false);
  assert.equal(state.OOMKilled, false);
  assert.equal(state.ExitCode, Number(stdout.trim()));
  return state.ExitCode as number;
}

async function stop(worker: Worker, signal = 'TERM') {
  const before = Date.now();
  await docker('kill', '--signal', signal, worker.name);
  const exitCode = await waitExit(worker);
  const elapsedMs = Date.now() - before;
  const log = await logs(worker);
  return {
    exitCode, elapsedMs, forced: forced(log), brokerStopped: brokerStopped(log),
    fixtureStopEntered: read(worker, 'stop-entered') === '1',
    fixtureStopFinished: read(worker, 'stop-finished') === '1',
    launcherDisconnects: launcherDisconnects(worker)
  };
}

async function verifyAbnormalUnderPm2(mode: 'exit' | 'signal', expectedCode: number) {
  const worker = await start(`candidate-${mode}`, mode, true);
  const firstPid = pids(worker)[0];
  const tick = Number(read(worker, 'ticks'));
  await wait('live child continues working before terminal event', () => Number(read(worker, 'ticks')) >= tick + 5);
  assert.deepEqual(pids(worker), [firstPid], 'launcher disconnected or restarted before child exit');
  assert(!(await logs(worker)).includes('exited with code'));
  assert.equal(launcherDisconnects(worker).length, 0);
  writeFileSync(marker(worker, 'go'), '1');
  await wait(`PM2 reports actual child exit ${expectedCode}`, async () => new RegExp(`App \\[backend:0\\] exited with code \\[${expectedCode}\\]`).test(await logs(worker)));
  await wait('ordinary PM2 restart starts distinct broker', () => pids(worker).length === 2 && Number(read(worker, 'ticks')) >= 3);
  const restartedPid = pids(worker)[1];
  assert.notEqual(restartedPid, firstPid);
  assert(!forced(await logs(worker)), 'unexpected supervisor force before manual stop');
  const abnormalIpc = launcherDisconnects(worker);
  assert.equal(abnormalIpc.length, 1);
  assert(abnormalIpc[0].connected && abnormalIpc[0].terminalTriggered);
  const final = await stop(worker);
  assert(final.brokerStopped && final.fixtureStopFinished && !final.forced && final.exitCode === 0);
  assert.equal(final.launcherDisconnects.length, 2);
  assert(final.launcherDisconnects[1].connected && final.launcherDisconnects[1].stopped);
  return { expectedCode, observedPm2ExitCode: true, activeChildPreserved: true, restartedDistinctBroker: true, abnormalIpc, final };
}

async function verifyDirect(mode: 'exit' | 'signal', expectedCode: number) {
  const worker = await start(`direct-${mode}`, mode, true, false);
  writeFileSync(marker(worker, 'go'), '1');
  const exitCode = await waitExit(worker);
  assert.equal(exitCode, expectedCode);
  return { expectedCode, exitCode, noSupervisorIpc: true };
}

async function main() {
  await docker('network', 'create', '--internal', '--label', `io.papel.pm2-ipc-proof=${prefix}`, network);
  await docker('run', '--detach', '--name', database, '--network', network, '--network-alias', 'pm2-ipc-valkey',
    '--label', `io.papel.pm2-ipc-proof=${prefix}`,
    'valkey/valkey:9.1.5-alpine@sha256:c2047d12bffb8c00e1aafbb2b64322250bc3ca09a3da7e0cb740d678969e94bc');
  await wait('Valkey ready', async () => (await docker('exec', database, 'valkey-cli', 'PING').catch(() => ({ stdout: '' }))).stdout.trim() === 'PONG');

  // The unchanged launcher was observed both forced and unforced after
  // complete broker shutdown in the earlier exact reconciler runtime proofs.
  // Record repeated A/B distributions rather than assuming every baseline
  // attempt is forced. Independently observe the actual IPC release call.
  const baselineStops = [];
  const termStops = [];
  for (let i = 0; i < 3; i += 1) {
    const baseline = await start(`baseline-idle-${i}`, 'idle', false);
    const baselineStop = await stop(baseline);
    assert(baselineStop.brokerStopped && baselineStop.fixtureStopFinished);
    assert.equal(baselineStop.launcherDisconnects.length, 0);
    baselineStops.push(baselineStop);
    const term = await start(`candidate-term-${i}`, 'idle', true);
    const termStop = await stop(term, 'TERM');
    assert(termStop.brokerStopped && termStop.fixtureStopFinished && !termStop.forced && termStop.exitCode === 0);
    assert.equal(termStop.launcherDisconnects.length, 1);
    assert(termStop.launcherDisconnects[0].connected && termStop.launcherDisconnects[0].stopped);
    termStops.push(termStop);
  }
  const interrupt = await start('candidate-int', 'idle', true);
  const interruptStop = await stop(interrupt, 'INT');
  assert(interruptStop.brokerStopped && interruptStop.fixtureStopFinished && !interruptStop.forced && interruptStop.exitCode === 0);
  assert.equal(interruptStop.launcherDisconnects.length, 1);
  assert(interruptStop.launcherDisconnects[0].connected && interruptStop.launcherDisconnects[0].stopped);

  const nonzero = await verifyAbnormalUnderPm2('exit', 23);
  const killed = await verifyAbnormalUnderPm2('signal', 137);
  const directNonzero = await verifyDirect('exit', 23);
  const directKilled = await verifyDirect('signal', 137);

  // An unfinished real broker must still respect stock PM2's forced cap.
  // This synthetic stop hook is held deliberately; the launcher must not
  // disconnect while its child is still in the middle of broker.stop().
  const slow = await start('candidate-overrun', 'hold', true);
  const slowStop = await stop(slow);
  assert(slowStop.forced && slowStop.fixtureStopEntered && !slowStop.fixtureStopFinished && !slowStop.brokerStopped);
  assert(slowStop.elapsedMs >= 1000 && slowStop.elapsedMs < 10000);

  console.log(JSON.stringify({
    proof: 'actual-pm2-launcher-ipc-lifecycle', pm2: '7.1.4', unchangedKillTimeoutMs: 1600,
    baselineStops, baselineForced: baselineStops.filter(stop => stop.forced).length,
    candidateTermStops: termStops, candidateForced: termStops.filter(stop => stop.forced).length,
    candidateIntStop: interruptStop, nonzero, killed,
    directNonzero, directKilled, candidateForcedOverrun: slowStop,
    claimScope: 'actual PM2 runtime and launcher process lifecycle; synthetic broker service only'
  }, null, 2));
}

let success = false;
try {
  await main();
  success = true;
} finally {
  for (const name of workers) {
    if (!success) {
      const log = await docker('logs', '--tail', '140', name).catch(() => null);
      if (log) console.log(`${name}\n${log.stdout}${log.stderr}`);
    }
    await docker('rm', '-f', name).catch(() => undefined);
  }
  await docker('rm', '-f', database).catch(() => undefined);
  await docker('network', 'rm', network).catch(() => undefined);
  rmSync(temp, { recursive: true, force: true });
}
