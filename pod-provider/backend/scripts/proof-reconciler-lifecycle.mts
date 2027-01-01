import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtempSync, mkdirSync, readdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';

const exec = promisify(execFile);
const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));
const runId = process.env.GITHUB_RUN_ID || '';
const image = process.env.RECON_PROOF_IMAGE || '';
const tempRoot = process.env.RUNNER_TEMP || '';
if (!/^\d+$/.test(runId) || !tempRoot || !/^ghcr\.io\/outlaw-dame\/activitypods-backend@sha256:[a-f0-9]{64}$/.test(image)) {
  throw new Error('Lifecycle proof requires a disposable hosted CI runner and pinned backend image');
}
const prefix = `recon-proof-${runId}-${process.pid.toString(36)}`;
const network = prefix;
const database = `${prefix}-valkey`;
const repo = resolve(import.meta.dirname, '../../..');
const temp = mkdtempSync(join(tempRoot, 'recon-proof-'));
const workers = new Set<string>();
const diagnostics = new Map<string, { pid: string; directory: string }>();
const brokerPids = new Map<string, string>();
const expectedAccount = 'urn:recon-proof:account:001';
const key = (suffix: string) => `${prefix}:${suffix}`;
const nodeKey = (node: string, suffix: string) => key(`${node}:${suffix}`);
const docker = (...args: string[]) => exec('docker', args, { timeout: 30000, maxBuffer: 4 * 1024 * 1024 });
const valkey = async (...args: string[]) => (await docker('exec', database, 'valkey-cli', '--raw', ...args)).stdout.trim();
const get = (suffix: string) => valkey('GET', key(suffix));
const accountCursor = () => get('cursor');
const lease = () => get('lease');
const rmKeys = async (...suffixes: string[]) => valkey('DEL', ...suffixes.map(key));
const wait = async (label: string, condition: () => Promise<boolean>, timeout = 25000) => {
  const until = Date.now() + timeout;
  while (Date.now() < until) {
    if (await condition()) return;
    await sleep(50);
  }
  throw new Error(`Timed out: ${label}`);
};
const expectJSON = async (node: string, suffix: string) => JSON.parse(await valkey('GET', nodeKey(node, suffix)));

async function startWorker(node: string, wrap = false) {
  const container = `${prefix}-${node}`;
  workers.add(container);
  const backend = join(repo, 'pod-provider/backend');
  const mounts: string[] = [];
  for (const name of ['reconciler', 'controller', 'account', 'actor', 'activity', 'collection', 'outbox', 'triplestore']) {
    const wrapper = join(temp, `recon-proof-${name}.service.js`);
    writeFileSync(wrapper, `module.exports = require('../../tests/fixtures/reconciler-lifecycle-proof.fixture.mts').schemas[${JSON.stringify(name)}];\n`);
    mounts.push('--volume', `${wrapper}:/app/backend/p1-fixtures/services/recon-proof-${name}.service.js:ro`);
  }
  const mount = (source: string, destination: string) => mounts.push('--volume', `${join(backend, source)}:/app/backend/${destination}:ro`);
  mount('tests/fixtures/reconciler-lifecycle-proof.fixture.mts', 'tests/fixtures/reconciler-lifecycle-proof.fixture.mts');
  mount('services/activitypub-delivery-reconciler.service.mts', 'services/activitypub-delivery-reconciler.service.mts');
  mount('scripts/run-moleculer-fabric.js', 'scripts/run-moleculer-fabric.js');
  mount('config/moleculer-fabric.js', 'config/moleculer-fabric.js');
  mount('moleculer.config.js', 'moleculer.config.js');
  const diagnosticDirectory = node === 'prior' ? join(temp, 'prior-reports') : null;
  if (diagnosticDirectory) {
    mkdirSync(diagnosticDirectory, { mode: 0o777 });
    mounts.push('--volume', `${diagnosticDirectory}:/tmp/recon-proof-reports`);
  }
  const env = {
    NODE_ENV: 'test', SEMAPPS_AVAILABLE_LOCALES: 'en', SEMAPPS_DEFAULT_LOCALE: 'en',
    SEMAPPS_AUTH_RESERVED_USER_NAMES: 'admin', PAPER_LOCAL_POD_DATA_PASSWORD: 'fixture-only',
    SEMAPPS_HOME_URL: 'https://recon-proof.invalid/', SEMAPPS_MOLECULER_MODE: 'distributed',
    SEMAPPS_MOLECULER_SERVICE_GROUP: 'p1-probe', SEMAPPS_MOLECULER_NODE_ID: node,
    SEMAPPS_MOLECULER_NAMESPACE: prefix, SEMAPPS_MOLECULER_LOCALITY_TELEMETRY_ENABLED: 'false',
    SEMAPPS_REDIS_TRANSPORTER_URL: 'redis://reconciler-valkey:6379',
    RECON_PROOF_QUEUE_URL: 'redis://reconciler-valkey:6379', RECON_PROOF_PREFIX: prefix,
    RECON_PROOF_NODE: node, RECON_PROOF_WRAP: wrap ? '1' : '0',
    ...(diagnosticDirectory ? { NODE_OPTIONS: '--report-on-signal --report-signal=SIGUSR2 --report-directory=/tmp/recon-proof-reports --report-exclude-env --report-exclude-network' } : {})
  };
  await docker('run', '--detach', '--name', container, '--network', network, '--label', `io.papel.reconciler-proof=${prefix}`,
    ...Object.entries(env).flatMap(([name, value]) => ['--env', `${name}=${value}`]), ...mounts, image);
  await wait(`${node} ready`, async () => (await valkey('GET', nodeKey(node, 'ready'))) === '1');
  const supervisor = (await docker('exec', container, 'node', '-e', 'const p=require("/opt/pod-supervisor/node_modules/pm2/package.json");const c=require("/opt/pod-supervisor/node_modules/pm2/constants.js");console.log(JSON.stringify({version:p.version,signal:c.KILL_SIGNAL,timeout:c.KILL_TIMEOUT}))')).stdout;
  const settings = JSON.parse(supervisor.trim());
  assert.deepEqual(settings, { version: '7.1.4', signal: 'SIGINT', timeout: 1600 });
  const cmd = (await docker('inspect', '--format', '{{.Path}} {{json .Args}}', container)).stdout;
  assert.match(cmd, /pm2-runtime.*ecosystem.config.js/);
  const processes = (await docker('exec', container, 'ps', '-o', 'pid,ppid,args')).stdout;
  assert.match(processes, /run-moleculer-fabric.js/);
  const brokerRows = processes.split('\n').filter(line => /node .*moleculer-runner\.js/.test(line));
  assert.equal(brokerRows.length, 1, 'could not identify actual broker process');
  const brokerPid = brokerRows[0]!.trim().split(/\s+/)[0]!;
  assert.match(brokerPid, /^[1-9]\d*$/);
  brokerPids.set(container, brokerPid);
  if (diagnosticDirectory) {
    const launcherRows = processes.split('\n').filter(line => /node .*run-moleculer-fabric\.js/.test(line));
    assert.equal(launcherRows.length, 1, 'could not identify launcher for diagnostic report');
    const pid = launcherRows[0]!.trim().split(/\s+/)[0]!;
    assert.match(pid, /^[1-9]\d*$/);
    diagnostics.set(container, { pid, directory: diagnosticDirectory });
  }
  return container;
}

async function authorizeRun(node: string, allow = false) {
  if (allow) await valkey('SET', nodeKey(node, 'allow'), '1');
  await valkey('SET', nodeKey(node, 'run'), '1');
  await wait(`${node} entered account`, async () => (await valkey('GET', nodeKey(node, 'entered'))) === expectedAccount);
}
const unblock = (node: string) => valkey('SET', nodeKey(node, 'allow'), '1');
const result = async (node: string) => {
  await wait(`${node} result`, async () => Boolean(await valkey('GET', nodeKey(node, 'result'))));
  return expectJSON(node, 'result');
};
function rootStopInvocations(log: string) {
  const observations = [...log.matchAll(/RECON_PROOF_ROOT_STOP (\d+) sameTask=(true|false)/g)];
  assert(observations.every(match => match[2] === 'true'), 'actual broker stop returned different promises');
  return Math.max(0, ...observations.map(match => Number(match[1])));
}

async function stopWorker(container: string, node: string, releaseBarrierDuringStop = false) {
  const started = Date.now();
  await docker('kill', '--signal', 'TERM', container);
  if (releaseBarrierDuringStop) {
    await wait('actual reconciler stop admission closed', async () => (await valkey('GET', nodeKey(node, 'reconciler-stop-entered'))) === '1', 1000);
    assert(await lease(), 'active lease released before admitted work settled');
    const brokerPid = brokerPids.get(container);
    assert(brokerPid);
    // A second signal to the verified broker process while the first service
    // stop is pending must enter the same ROOT stop promise, not invoke the
    // service again. Both original PM2 tree/launcher signals remain intact.
    const priorLog = await docker('logs', container);
    const beforeRootStops = rootStopInvocations(priorLog.stdout + priorLog.stderr);
    assert(beforeRootStops >= 1);
    await docker('exec', container, 'kill', '-TERM', brokerPid);
    await wait('another actual root stop invocation', async () => {
      const log = await docker('logs', container);
      return rootStopInvocations(log.stdout + log.stderr) > beforeRootStops;
    }, 1000);
    assert.equal(Number(await valkey('GET', nodeKey(node, 'reconciler-stop-invocations'))), 1);
    await unblock(node);
  }
  // Once the broker has actually stopped, inspect only the remaining launcher
  // in this disposable container. A Node diagnostic report excludes env and
  // networking; only active handle types/flags are returned, never the report.
  const diagnostic = diagnostics.get(container);
  if (diagnostic) {
    const until = Date.now() + 1200;
    while (Date.now() < until) {
      const partial = await docker('logs', '--tail', '60', container);
      if (/ServiceBroker is stopped/.test(partial.stdout + partial.stderr)) {
        await docker('exec', container, 'kill', '-USR2', diagnostic.pid).catch(() => undefined);
        break;
      }
      await sleep(20);
    }
  }
  const { stdout } = await docker('wait', container);
  const elapsedMs = Date.now() - started;
  const state = JSON.parse((await docker('inspect', '--format', '{{json .State}}', container)).stdout);
  const log = await docker('logs', container);
  const forced = /sending SIGKILL|still alive after .*ms/i.test(log.stdout + log.stderr);
  const brokerStopped = /ServiceBroker is stopped/.test(log.stdout + log.stderr);
  let activeReferencedHandles: unknown[] = [];
  if (diagnostic) {
    const reports = readdirSync(diagnostic.directory).filter(name => name.endsWith('.json'));
    if (reports.length) {
      const report = JSON.parse(readFileSync(join(diagnostic.directory, reports[0]!), 'utf8'));
      assert(!report.environmentVariables || Object.keys(report.environmentVariables).length === 0, 'diagnostic report unexpectedly contains environment variables');
      activeReferencedHandles = (report.libuv || []).filter((handle: { is_active: boolean; is_referenced: boolean }) => handle.is_active && handle.is_referenced)
        .map((handle: { type: string; fd?: number; stdio?: string }) => ({ type: handle.type, fd: handle.fd, stdio: handle.stdio }));
    }
  }
  const stopEntered = Boolean(await valkey('GET', nodeKey(node, 'stop-entered')));
  const stopFinished = Boolean(await valkey('GET', nodeKey(node, 'stop-finished')));
  const reconcilerStopEntered = Boolean(await valkey('GET', nodeKey(node, 'reconciler-stop-entered')));
  const reconcilerDrained = Boolean(await valkey('GET', nodeKey(node, 'reconciler-stop-drained')));
  const reconcilerStopInvocations = Number(await valkey('GET', nodeKey(node, 'reconciler-stop-invocations')) || 0);
  const brokerStopInvocations = rootStopInvocations(log.stdout + log.stderr);
  assert(brokerStopInvocations >= 1, 'actual broker stop was not observed');
  assert.equal(reconcilerStopInvocations, 1, 'actual service stopped more or less than once');
  assert.equal(state.Running, false);
  assert.equal(state.OOMKilled, false);
  assert.equal(Number(stdout.trim()), state.ExitCode);
  return { elapsedMs, forced, brokerStopped, stopEntered, stopFinished, reconcilerStopEntered, reconcilerDrained, reconcilerStopInvocations, brokerStopInvocations, exitCode: state.ExitCode, activeReferencedHandles };
}

async function expireDisposableLease(expected: string) {
  assert(expected);
  assert.equal(await lease(), expected);
  // Inject expiration only on this isolated fixture key rather than
  // waiting two minutes. This is not a production TTL configuration change.
  assert.equal(await valkey('PEXPIRE', key('lease'), '100'), '1');
  await wait('disposable lease expiration', async () => !(await lease()), 3000);
}

async function main() {
  await docker('network', 'create', '--internal', '--label', `io.papel.reconciler-proof=${prefix}`, network);
  await docker('run', '--detach', '--name', database, '--network', network, '--network-alias', 'reconciler-valkey',
    '--label', `io.papel.reconciler-proof=${prefix}`,
    'valkey/valkey:9.1.5-alpine@sha256:c2047d12bffb8c00e1aafbb2b64322250bc3ca09a3da7e0cb740d678969e94bc',
    'valkey-server', '--bind', '0.0.0.0', '--appendonly', 'yes', '--appendfsync', 'always', '--save', '');
  await wait('Valkey ready', async () => (await valkey('PING').catch(() => '')) === 'PONG');
  assert.match((await docker('exec', database, 'valkey-server', '--version')).stdout, /v=9\.1\.5/);


  // The exact baseline proved the prior owner could advance the successor's
  // cursor. Repeat the same adverse sequence against the corrected service.
  const a = await startWorker('prior');
  const b = await startWorker('successor');
  await authorizeRun('prior');
  const prior = await lease();
  assert(prior && !(await accountCursor()));
  await expireDisposableLease(prior);
  await authorizeRun('successor');
  const successor = await lease();
  assert(successor && successor !== prior);
  await unblock('prior');
  const priorResult = await result('prior');
  assert.equal(priorResult.ok, false);
  assert.match(priorResult.error, /lease lost before cursor checkpoint/);
  assert(!(await accountCursor()), 'stale owner advanced the successor cursor');
  assert.equal(await lease(), successor, 'stale release removed successor lease');
  await unblock('successor');
  assert((await result('successor')).ok);
  assert.equal(await accountCursor(), expectedAccount);
  assert(!(await lease()));
  assert.equal(await valkey('SCARD', key('handoff-ids')), '1');
  const idleStop = await stopWorker(a, 'prior');
  assert(idleStop.stopEntered && idleStop.stopFinished && idleStop.brokerStopped && idleStop.reconcilerDrained);
  if (idleStop.forced) assert(idleStop.activeReferencedHandles.length > 0, 'forced idle launcher did not produce diagnostic evidence');
  await stopWorker(b, 'successor');

  // The same atomic fence protects a wraparound deletion. An existing
  // checkpoint must survive the prior owner's interrupted null-cursor write.
  await rmKeys('cursor', 'handoff-attempts', 'handoff-ids');
  const checkpoint = 'urn:recon-proof:account:000';
  await valkey('SET', key('cursor'), checkpoint);
  const wrapPrior = await startWorker('wrap-prior', true);
  const wrapSuccessor = await startWorker('wrap-successor');
  await authorizeRun('wrap-prior');
  await expireDisposableLease(await lease());
  await authorizeRun('wrap-successor');
  const wrapLease = await lease();
  await unblock('wrap-prior');
  assert.equal((await result('wrap-prior')).ok, false);
  assert.equal(await accountCursor(), checkpoint, 'stale wraparound deleted successor cursor');
  assert.equal(await lease(), wrapLease);
  await unblock('wrap-successor');
  assert((await result('wrap-successor')).ok);
  assert.equal(await accountCursor(), expectedAccount);
  await stopWorker(wrapPrior, 'wrap-prior');
  await stopWorker(wrapSuccessor, 'wrap-successor');

  // Prove the real scheduled heartbeat both rejects the prior token and
  // extends the current owner's lease, with the actual 120s TTL/40s cadence.
  await rmKeys('cursor', 'handoff-attempts', 'handoff-ids');
  const staleRenew = await startWorker('stale-renew');
  const activeRenew = await startWorker('active-renew');
  await authorizeRun('stale-renew');
  await expireDisposableLease(await lease());
  await authorizeRun('active-renew');
  const renewedToken = await lease();
  await wait('current lease ages below 100s', async () => Number(await valkey('PTTL', key('lease'))) < 100000, 40000);
  const agedTtl = Number(await valkey('PTTL', key('lease')));
  assert(agedTtl > 0 && agedTtl < 100000);
  await wait('actual prior renewal refusal', async () => {
    const log = await docker('logs', '--tail', '100', staleRenew);
    return /renewal ownership mismatch/.test(log.stdout + log.stderr);
  }, 60000);
  await unblock('stale-renew');
  assert.equal((await result('stale-renew')).ok, false);
  assert(!(await accountCursor()));
  assert.equal(await valkey('SCARD', key('handoff-ids')), '0', 'lost owner admitted a handoff after observed renewal refusal');
  assert.equal(await lease(), renewedToken);
  await wait('current owner actually extends its lease', async () => Number(await valkey('PTTL', key('lease'))) > 110000, 60000);
  const renewedTtl = Number(await valkey('PTTL', key('lease')));
  assert(renewedTtl > 110000);
  assert.equal(await lease(), renewedToken);
  await unblock('active-renew');
  assert((await result('active-renew')).ok);
  await wait('actual renewal stats', async () => Boolean(await valkey('GET', nodeKey('active-renew', 'stats'))));
  const renewalStats = await expectJSON('active-renew', 'stats');
  assert(renewalStats.leaseRenewals >= 1);
  assert.equal(renewalStats.leaseLosses, 0);
  assert.equal(await valkey('SCARD', key('handoff-ids')), '1');
  assert.equal(await accountCursor(), expectedAccount);
  assert(!(await lease()));
  await stopWorker(staleRenew, 'stale-renew');
  await stopWorker(activeRenew, 'active-renew');

  // Gracefully drain the actual service's admitted work before closing
  // its Redis client. The supervisor may still force the idle launcher
  // due to its separately observed IPC handle; that is not a broker failure.
  await rmKeys('cursor', 'handoff-attempts', 'handoff-ids');
  const draining = await startWorker('draining');
  await authorizeRun('draining');
  const gracefulDrain = await stopWorker(draining, 'draining', true);
  assert(gracefulDrain.reconcilerDrained && gracefulDrain.brokerStopped && gracefulDrain.stopFinished);
  assert(gracefulDrain.brokerStopInvocations >= 2, 'real simultaneous root stops were not exercised');
  assert.equal(gracefulDrain.reconcilerStopInvocations, 1);
  assert(!(await lease()), 'drained run did not release its own lease');
  assert(!(await accountCursor()), 'shutdown advanced an interrupted checkpoint');
  assert.equal(await valkey('SCARD', key('handoff-ids')), '0');
  const afterDrain = await startWorker('after-drain');
  await authorizeRun('after-drain', true);
  assert((await result('after-drain')).ok);
  assert.equal(await valkey('GET', nodeKey('after-drain', 'seen-cursor')), 'null');
  assert.equal(await accountCursor(), expectedAccount);
  assert.equal(await valkey('SCARD', key('handoff-ids')), '1');
  await stopWorker(afterDrain, 'after-drain');

  // Forced interruption uses the actual service's active-account drain,
  // not an added slow test stop hook. The real stock supervisor cap wins.
  await rmKeys('cursor', 'handoff-attempts', 'handoff-ids');
  const interrupted = await startWorker('interrupted');
  await authorizeRun('interrupted');
  const interruptedLease = await lease();
  assert(interruptedLease);
  const forcedStop = await stopWorker(interrupted, 'interrupted');
  assert(forcedStop.forced && forcedStop.reconcilerStopEntered && !forcedStop.reconcilerDrained && !forcedStop.brokerStopped);
  assert(forcedStop.elapsedMs >= 1000 && forcedStop.elapsedMs < 10000);
  assert.equal(await lease(), interruptedLease);
  assert(!(await accountCursor()), 'forced interruption advanced cursor');
  assert.equal(await valkey('SCARD', key('handoff-ids')), '0');
  await expireDisposableLease(interruptedLease);
  const resumed = await startWorker('resumed');
  await authorizeRun('resumed', true);
  assert((await result('resumed')).ok);
  assert.equal(await valkey('GET', nodeKey('resumed', 'seen-cursor')), 'null');
  assert.equal(await accountCursor(), expectedAccount);
  assert.equal(await valkey('SCARD', key('handoff-ids')), '1');
  assert(!(await lease()));
  await stopWorker(resumed, 'resumed');

  console.log(JSON.stringify({
    proof: 'token-fenced-reconciler-lifecycle', actualPm2Version: '7.1.4', defaultKillSignal: 'SIGINT',
    defaultKillTimeoutMs: 1600, valkeyVersion: '9.1.5', staleCursorAdvanceRejected: true,
    staleCursorDeleteRejected: true, successorLeasePreserved: true, staleRenewalRejected: true,
    actualRenewal: { agedTtl, renewedTtl, renewals: renewalStats.leaseRenewals },
    idleStop, gracefulDrain, forcedStop, interruptedCursorUnchanged: true,
    gracefulAndForcedSuccessorResume: true, syntheticHandoffIds: 1, leaseExpiryFaultInjected: true,
    claimScope: 'actual supervisor/launcher, reconciler run/account loop, Valkey lease and cursor; synthetic RDF/planner/handoff boundary only'
  }, null, 2));

}

let success = false;
try {
  await main();
  success = true;
} finally {
  for (const name of workers) {
    if (!success) {
      const logs = await docker('logs', '--tail', '100', name).catch(() => null);
      if (logs) console.log(`${name}\n${logs.stdout}${logs.stderr}`);
    }
    await docker('rm', '-f', name).catch(() => undefined);
  }
  await docker('rm', '-f', database).catch(() => undefined);
  await docker('network', 'rm', network).catch(() => undefined);
  rmSync(temp, { recursive: true, force: true });
}
