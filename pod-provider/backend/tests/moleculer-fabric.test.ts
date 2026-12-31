const {
  DEFAULT_DISTRIBUTED_HEARTBEAT_INTERVAL,
  DEFAULT_DISTRIBUTED_HEARTBEAT_TIMEOUT,
  createMoleculerFabricConfig,
  coalesceMoleculerBrokerLifecycle,
  resolveHeartbeatPolicy,
  resolveServicePatterns,
  validateRedisTransporterUrl
} = require('../config/moleculer-fabric');
const {
  childExitCode,
  createFabricChildEnvironment,
  disconnectCompletedSupervisorChannel,
  resolveFabricEnvironment
} = require('../scripts/run-moleculer-fabric');
const fs = require('node:fs');
const os = require('node:os');
const { RdfJSONSerializer } = require('../RdfJSONSerializer.mts');
const { ServiceBroker } = require('moleculer');
const path = require('node:path');
const glob = require('glob');
const dockerEcosystem = require('../../docker/ecosystem.config');

describe('ADSP P1 Moleculer fabric configuration', () => {
  test('single-process defaults preserve the native pod-provider identity and full service cell', () => {
    const config = createMoleculerFabricConfig({});

    expect(config.mode).toBe('single');
    expect(config.nodeID).toBe('pod-provider');
    expect(config.namespace).toBeUndefined();
    expect(config.transporter).toBeUndefined();
    expect(config.heartbeatInterval).toBeUndefined();
    expect(config.heartbeatTimeout).toBeUndefined();
    expect(config.registry).toEqual({ preferLocal: true });
    expect(config.serializer).toBeInstanceOf(RdfJSONSerializer);
    expect(config.serviceGroup).toBe('pod-cell');
    expect(config.servicePatterns).toEqual(['services/*.{js,mts}', 'services/!(utils)/**/*.{js,mts}']);
  });

  test('production runner globs load real service schemas, never utility helpers', () => {
    const config = createMoleculerFabricConfig({});
    const cwd = path.resolve(__dirname, '..');
    const loaded = new Set<string>(
      config.servicePatterns.flatMap((pattern: string): string[] => glob.sync(pattern, { cwd, nodir: true }))
    );
    expect(loaded.size).toBeGreaterThan(40);
    expect(loaded.has('services/collective-consent-fence.service.mts')).toBe(true);
    expect(loaded.has('services/collective-reservations.service.mts')).toBe(true);
    expect(loaded.has('services/sai/access-authorizations.mts')).toBe(true);
    expect(loaded.has('services/core/auth.mts')).toBe(true);
    expect(loaded.has('services/utils/collective-release-gate.mts')).toBe(false);
    expect(loaded.has('services/utils/collective-consent-recovery.mts')).toBe(false);
    expect([...loaded].some(x => x.startsWith('services/utils/'))).toBe(false);
    // Services written in TypeScript (.mts) load alongside JavaScript ones, at the
    // root and in subdirectories; nothing else under services/ is a service.
    expect(loaded.has('services/blocked-collection-sharing-api.service.mts')).toBe(true);
    expect(loaded.has('services/solid/storage.mts')).toBe(true);
    // Validate the exact glob selection without importing unrelated runtime
    // services into Jest (some contain ESM/native startup dependencies).
    // The Moleculer runner itself uses glob.sync from the same dependency.
    expect([...loaded].every(x => x.endsWith('.js') || x.endsWith('.mts'))).toBe(true);
    for (const file of [
      'services/collective-consent-fence.service.mts',
      'services/collective-reservations.service.mts',
      'services/collective-reservations-api.service.mts',
      'services/collective-provisioning-leases.service.mts'
    ]) {
      // TypeScript services: Moleculer's loader reads the default export.
      const schema = require(path.join(cwd, file)).default;
      expect(typeof schema.name).toBe('string');
      expect(schema.name.length).toBeGreaterThan(0);
    }
    // Moleculer's loader takes a module's default export when it has one
    // (ServiceBroker.loadService); a TypeScript service's default export is the
    // same schema as its named export.
    const tsService = require(path.join(cwd, 'services/blocked-collection-sharing-api.service.mts'));
    expect(tsService.default).toBe(tsService.BlockedCollectionSharingApiService);
    expect(tsService.default.name).toBe('blocked-collection-sharing-api');
  });

  test('serializer and local-first registry policy are transport-independent', () => {
    const withoutTransport = createMoleculerFabricConfig({});
    const withTransport = createMoleculerFabricConfig({
      SEMAPPS_REDIS_TRANSPORTER_URL: 'redis://127.0.0.1:6379'
    });

    expect(withoutTransport.serializer).toBeInstanceOf(RdfJSONSerializer);
    expect(withTransport.serializer).toBeInstanceOf(RdfJSONSerializer);
    expect(withoutTransport.registry.preferLocal).toBe(true);
    expect(withTransport.registry.preferLocal).toBe(true);
  });

  test('implicit single-mode Redis transport has a unique process identity without changing the default namespace', () => {
    const env = { SEMAPPS_REDIS_TRANSPORTER_URL: 'redis://127.0.0.1:6379' };
    const a = createMoleculerFabricConfig(env);
    const b = createMoleculerFabricConfig(env);
    expect(a.nodeID).toMatch(/^pod-provider-[0-9a-f-]{36}$/);
    expect(b.nodeID).toMatch(/^pod-provider-[0-9a-f-]{36}$/);
    expect(a.nodeID).not.toBe(b.nodeID);
    for (const config of [a, b]) {
      expect(config.mode).toBe('single');
      expect(config.namespace).toBeUndefined();
      expect(config.transporter).toBe(env.SEMAPPS_REDIS_TRANSPORTER_URL);
      expect(config.serviceGroup).toBe('pod-cell');
      expect(config.registry).toEqual({ preferLocal: true });
      expect(config.heartbeatTimeout).toBeUndefined();
    }
    // The actual runner is a separate process: it must receive the exact
    // identity recorded by the parent launcher, without mutating parent env.
    const child = createFabricChildEnvironment(a, env);
    expect(child.SEMAPPS_MOLECULER_NODE_ID).toBe(a.nodeID);
    expect(createMoleculerFabricConfig(child).nodeID).toBe(a.nodeID);
    expect(env).toEqual({ SEMAPPS_REDIS_TRANSPORTER_URL: 'redis://127.0.0.1:6379' });
    expect(createFabricChildEnvironment(createMoleculerFabricConfig({}), {})).toEqual({});
  });

  test('explicit node identity, including compatible legacy NODEID, is preserved and conflicts are refused', () => {
    const redis = { SEMAPPS_REDIS_TRANSPORTER_URL: 'redis://127.0.0.1:6379' };
    const explicit = { ...redis, SEMAPPS_MOLECULER_NODE_ID: 'explicit-owner' };
    expect(createMoleculerFabricConfig(explicit).nodeID).toBe('explicit-owner');
    const legacy = { ...redis, NODEID: 'legacy-owner' };
    const legacyConfig = createMoleculerFabricConfig(legacy);
    expect(legacyConfig.nodeID).toBe('legacy-owner');
    const child = createFabricChildEnvironment(legacyConfig, legacy);
    expect(child.NODEID).toBe('');
    expect(child.SEMAPPS_MOLECULER_NODE_ID).toBe('legacy-owner');
    expect(createMoleculerFabricConfig(child).nodeID).toBe('legacy-owner');
    expect(createMoleculerFabricConfig({ ...explicit, NODEID: 'explicit-owner' }).nodeID).toBe('explicit-owner');
    expect(() => createMoleculerFabricConfig({ ...explicit, NODEID: 'different-owner' })).toThrow(/Conflicting/);
    expect(() => createMoleculerFabricConfig({ NODEID: 'bad id' })).toThrow(/Moleculer node ID/);
    // A legacy-only identity cannot satisfy the existing distributed mode
    // requirement to opt into a unique explicit SEMAPPS_* identity.
    expect(() =>
      createMoleculerFabricConfig({
        ...legacy,
        SEMAPPS_MOLECULER_MODE: 'distributed',
        SEMAPPS_MOLECULER_NAMESPACE: 'proof'
      })
    ).toThrow(/requires SEMAPPS_MOLECULER_NODE_ID/);
  });

  test('dotenv identity precedence is resolved without promoting unrelated file configuration into the child shell', () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'moleculer-fabric-env-'));
    try {
      fs.writeFileSync(
        path.join(directory, '.env.defaults'),
        'SEMAPPS_MOLECULER_NAMESPACE=file-default\nNODEID=legacy-default\nSEMAPPS_TRIPLESTORE_PASSWORD=fixture-only\n'
      );
      fs.writeFileSync(path.join(directory, '.env'), 'SEMAPPS_MOLECULER_NODE_ID=file-base\n');
      fs.writeFileSync(path.join(directory, '.env.local'), 'SEMAPPS_MOLECULER_NODE_ID=file-local\n');
      fs.writeFileSync(path.join(directory, '.env.production'), 'SEMAPPS_MOLECULER_NODE_ID=file-production\n');
      fs.writeFileSync(
        path.join(directory, '.env.production.local'),
        'SEMAPPS_MOLECULER_NODE_ID=file-final\nNODEID=file-final\n'
      );
      const shell = {
        NODE_ENV: 'production',
        SEMAPPS_MOLECULER_NAMESPACE: 'shell-namespace',
        SEMAPPS_REDIS_TRANSPORTER_URL: 'redis://127.0.0.1:6379'
      };
      const snapshot = { ...shell };
      const effective = resolveFabricEnvironment(shell, directory);
      const fabric = createMoleculerFabricConfig(effective);
      expect(fabric.nodeID).toBe('file-final');
      expect(fabric.namespace).toBe('shell-namespace');
      expect(effective.SEMAPPS_TRIPLESTORE_PASSWORD).toBeUndefined();
      const child = createFabricChildEnvironment(fabric, shell, effective);
      expect(child.SEMAPPS_MOLECULER_NODE_ID).toBe('file-final');
      expect(child.NODEID).toBe('');
      expect(child.SEMAPPS_TRIPLESTORE_PASSWORD).toBeUndefined();
      expect(shell).toEqual(snapshot);
      expect(createMoleculerFabricConfig(resolveFabricEnvironment(child, directory)).nodeID).toBe('file-final');
      const explicit = { ...shell, SEMAPPS_MOLECULER_NODE_ID: 'shell-owner', NODEID: 'shell-owner' };
      expect(createMoleculerFabricConfig(resolveFabricEnvironment(explicit, directory)).nodeID).toBe('shell-owner');
      expect(() =>
        createMoleculerFabricConfig(
          resolveFabricEnvironment({ ...shell, SEMAPPS_MOLECULER_NODE_ID: 'other' }, directory)
        )
      ).toThrow(/Conflicting/);
      // The role-isolated process must not load .env files at all.
      const roleEnv = { ...shell, NODE_ENV: 'test', PAPER_LOCAL_POD_DATA_PASSWORD: 'fixture-role' };
      expect(resolveFabricEnvironment(roleEnv, directory)).toEqual(roleEnv);
      expect(createMoleculerFabricConfig(resolveFabricEnvironment(roleEnv, directory)).nodeID).toMatch(
        /^pod-provider-[0-9a-f-]{36}$/
      );
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  test('file-defined legacy NODEID is preserved and cannot be reapplied by the upstream runner', () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'moleculer-fabric-legacy-'));
    try {
      fs.writeFileSync(path.join(directory, '.env'), 'NODEID=file-legacy\n');
      const shell = { SEMAPPS_REDIS_TRANSPORTER_URL: 'redis://127.0.0.1:6379' };
      const effective = resolveFabricEnvironment(shell, directory);
      const fabric = createMoleculerFabricConfig(effective);
      expect(fabric.nodeID).toBe('file-legacy');
      const child = createFabricChildEnvironment(fabric, shell, effective);
      expect(child.NODEID).toBe('');
      expect(child.SEMAPPS_MOLECULER_NODE_ID).toBe('file-legacy');
      expect(createMoleculerFabricConfig(resolveFabricEnvironment(child, directory)).nodeID).toBe('file-legacy');
      const blocked = { ...shell, NODEID: '' };
      const blockedEffective = resolveFabricEnvironment(blocked, directory);
      const implicit = createMoleculerFabricConfig(blockedEffective);
      const implicitChild = createFabricChildEnvironment(implicit, blocked, blockedEffective);
      expect(implicit.nodeID).toMatch(/^pod-provider-[0-9a-f-]{36}$/);
      expect(implicitChild.NODEID).toBe('');
      expect(createMoleculerFabricConfig(resolveFabricEnvironment(implicitChild, directory)).nodeID).toBe(implicit.nodeID);
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  test('Redis transporter URLs accept only explicit Redis schemes', () => {
    expect(validateRedisTransporterUrl('redis://127.0.0.1:6379/12')).toBe('redis://127.0.0.1:6379/12');
    expect(validateRedisTransporterUrl('rediss://redis.example.test:6380/12')).toBe(
      'rediss://redis.example.test:6380/12'
    );
    expect(validateRedisTransporterUrl('  redis://redis:6379  ')).toBe('redis://redis:6379');
    expect(validateRedisTransporterUrl('')).toBeUndefined();

    for (const value of ['Redis', 'not-a-url', 'nats://127.0.0.1:4222', 'http://redis:6379', 'redis:///12']) {
      expect(() => validateRedisTransporterUrl(value)).toThrow(/redis:\/\/ or rediss:\/\//);
    }
  });

  test('distributed mode requires an explicit unique node ID', () => {
    expect(() =>
      createMoleculerFabricConfig({
        SEMAPPS_MOLECULER_MODE: 'distributed',
        SEMAPPS_MOLECULER_NAMESPACE: 'prod-fabric',
        SEMAPPS_REDIS_TRANSPORTER_URL: 'redis://127.0.0.1:6379'
      })
    ).toThrow(/requires SEMAPPS_MOLECULER_NODE_ID/);

    expect(() =>
      createMoleculerFabricConfig({
        SEMAPPS_MOLECULER_MODE: 'distributed',
        SEMAPPS_MOLECULER_NODE_ID: 'pod-provider',
        SEMAPPS_MOLECULER_NAMESPACE: 'prod-fabric',
        SEMAPPS_REDIS_TRANSPORTER_URL: 'redis://127.0.0.1:6379'
      })
    ).toThrow(/requires a unique node ID/);
  });

  test('distributed mode requires an explicit namespace and transporter', () => {
    expect(() =>
      createMoleculerFabricConfig({
        SEMAPPS_MOLECULER_MODE: 'distributed',
        SEMAPPS_MOLECULER_NODE_ID: 'pod-provider-a',
        SEMAPPS_REDIS_TRANSPORTER_URL: 'redis://127.0.0.1:6379'
      })
    ).toThrow(/requires SEMAPPS_MOLECULER_NAMESPACE/);

    expect(() =>
      createMoleculerFabricConfig({
        SEMAPPS_MOLECULER_MODE: 'distributed',
        SEMAPPS_MOLECULER_NODE_ID: 'pod-provider-a',
        SEMAPPS_MOLECULER_NAMESPACE: 'prod-fabric'
      })
    ).toThrow(/requires SEMAPPS_REDIS_TRANSPORTER_URL/);
  });

  test('distributed mode rejects a non-Redis transporter before broker startup', () => {
    expect(() =>
      createMoleculerFabricConfig({
        SEMAPPS_MOLECULER_MODE: 'distributed',
        SEMAPPS_MOLECULER_NODE_ID: 'pod-provider-a',
        SEMAPPS_MOLECULER_NAMESPACE: 'prod-fabric',
        SEMAPPS_REDIS_TRANSPORTER_URL: 'nats://127.0.0.1:4222'
      })
    ).toThrow(/redis:\/\/ or rediss:\/\//);
  });

  test('distributed mode uses a bounded heartbeat policy with recovery margin', () => {
    const common = {
      SEMAPPS_MOLECULER_MODE: 'distributed',
      SEMAPPS_MOLECULER_NODE_ID: 'pod-provider-a',
      SEMAPPS_MOLECULER_NAMESPACE: 'prod-fabric',
      SEMAPPS_REDIS_TRANSPORTER_URL: 'redis://127.0.0.1:6379'
    };
    const config = createMoleculerFabricConfig(common);

    expect(config.heartbeatInterval).toBe(DEFAULT_DISTRIBUTED_HEARTBEAT_INTERVAL);
    expect(config.heartbeatTimeout).toBe(DEFAULT_DISTRIBUTED_HEARTBEAT_TIMEOUT);
    expect(config.heartbeatInterval).toBe(5);
    expect(config.heartbeatTimeout).toBe(10);

    expect(
      resolveHeartbeatPolicy('distributed', {
        SEMAPPS_MOLECULER_HEARTBEAT_INTERVAL: '4',
        SEMAPPS_MOLECULER_HEARTBEAT_TIMEOUT: '8'
      })
    ).toEqual({ heartbeatInterval: 4, heartbeatTimeout: 8 });
  });

  test('distributed heartbeat overrides fail closed before they can violate the recovery contract', () => {
    const invalid = [
      { SEMAPPS_MOLECULER_HEARTBEAT_INTERVAL: '0', SEMAPPS_MOLECULER_HEARTBEAT_TIMEOUT: '10' },
      { SEMAPPS_MOLECULER_HEARTBEAT_INTERVAL: '5.5', SEMAPPS_MOLECULER_HEARTBEAT_TIMEOUT: '10' },
      { SEMAPPS_MOLECULER_HEARTBEAT_INTERVAL: '10', SEMAPPS_MOLECULER_HEARTBEAT_TIMEOUT: '10' },
      { SEMAPPS_MOLECULER_HEARTBEAT_INTERVAL: '6', SEMAPPS_MOLECULER_HEARTBEAT_TIMEOUT: '10' },
      { SEMAPPS_MOLECULER_HEARTBEAT_INTERVAL: '5', SEMAPPS_MOLECULER_HEARTBEAT_TIMEOUT: '13' }
    ];

    for (const env of invalid) {
      expect(() => resolveHeartbeatPolicy('distributed', env)).toThrow(/heartbeat/i);
    }

    expect(resolveHeartbeatPolicy('single', invalid[4])).toEqual({
      heartbeatInterval: undefined,
      heartbeatTimeout: undefined
    });
  });

  test('two distinct distributed node identities are accepted in the same namespace', () => {
    const common = {
      SEMAPPS_MOLECULER_MODE: 'distributed',
      SEMAPPS_MOLECULER_NAMESPACE: 'prod-fabric',
      SEMAPPS_REDIS_TRANSPORTER_URL: 'redis://127.0.0.1:6379'
    };
    const a = createMoleculerFabricConfig({ ...common, SEMAPPS_MOLECULER_NODE_ID: 'pod-provider-a' });
    const b = createMoleculerFabricConfig({ ...common, SEMAPPS_MOLECULER_NODE_ID: 'pod-provider-b' });

    expect(a.nodeID).not.toBe(b.nodeID);
    expect(a.namespace).toBe(b.namespace);
    expect(a.registry.preferLocal).toBe(true);
    expect(b.registry.preferLocal).toBe(true);
    expect(a.heartbeatInterval).toBe(5);
    expect(a.heartbeatTimeout).toBe(10);
    expect(b.heartbeatInterval).toBe(5);
    expect(b.heartbeatTimeout).toBe(10);
  });

  test('invalid fabric identifiers and unknown service groups fail closed', () => {
    expect(() => createMoleculerFabricConfig({ SEMAPPS_MOLECULER_NODE_ID: 'bad id' })).toThrow(/Moleculer node ID/);
    expect(() => createMoleculerFabricConfig({ SEMAPPS_MOLECULER_NAMESPACE: 'bad namespace!' })).toThrow(
      /Moleculer namespace/
    );
    expect(() => createMoleculerFabricConfig({ SEMAPPS_MOLECULER_SERVICE_GROUP: 'unknown' })).toThrow(
      /Unsupported Moleculer service group/
    );
  });

  test('the P1 probe group is isolated from the production service tree', () => {
    expect(resolveServicePatterns('p1-probe')).toEqual(['p1-fixtures/services/*.service.js']);
  });

  test('an ATProto repository shard process loads only the repository service', () => {
    expect(resolveServicePatterns('atproto-repo')).toEqual(['services/core/atproto-repo.service.mts']);
    expect(createMoleculerFabricConfig({ SEMAPPS_MOLECULER_SERVICE_GROUP: 'atproto-repo' }).serviceGroup).toBe(
      'atproto-repo'
    );
  });

  test('launcher maps child signal termination to conventional process exit status without self-signalling', () => {
    expect(childExitCode(0, null)).toBe(0);
    expect(childExitCode(null, 'SIGINT')).toBe(130);
    expect(childExitCode(null, 'SIGTERM')).toBe(143);
    expect(childExitCode(null, 'SIGKILL')).toBe(137);
    expect(childExitCode(null, 'UNKNOWN_SIGNAL')).toBe(1);
  });

  test('completed launcher releases supervisor IPC once and keeps direct CLI exit unchanged', () => {
    const supervisor = { connected: true, disconnect: jest.fn(() => { supervisor.connected = false; }) };
    disconnectCompletedSupervisorChannel(supervisor);
    disconnectCompletedSupervisorChannel(supervisor);
    expect(supervisor.disconnect).toHaveBeenCalledTimes(1);
    expect(() => disconnectCompletedSupervisorChannel({})).not.toThrow();
  });

  test('actual broker stop is coalesced in-flight and after completed shutdown', async () => {
    const broker = new ServiceBroker({
      logger: false,
      skipProcessEventRegistration: true,
      created: coalesceMoleculerBrokerLifecycle
    });
    let entered!: () => void;
    const enteredStop = new Promise<void>(resolve => { entered = resolve; });
    let release!: () => void;
    const stopBarrier = new Promise<void>(resolve => { release = resolve; });
    const stopped = jest.fn(async () => {
      entered();
      await stopBarrier;
    });
    broker.createService({ name: 'lifecycle-proof', stopped });
    await broker.start();
    const first = broker.stop();
    const second = broker.stop();
    expect(second).toBe(first);
    await enteredStop;
    expect(stopped).toHaveBeenCalledTimes(1);
    release();
    await Promise.all([first, second]);
    expect(broker.stop()).toBe(first);
    await broker.stop();
    expect(stopped).toHaveBeenCalledTimes(1);
  });

  test('explicit new start reopens only a settled lifecycle and preserves original promise error', async () => {
    let reject!: (error: Error) => void;
    const failedStop = new Promise<void>((_resolve, fail) => { reject = fail; });
    const successfulStop = Promise.resolve();
    const nativeStop = jest.fn().mockReturnValueOnce(failedStop).mockReturnValueOnce(successfulStop);
    const startResult = Promise.resolve('started');
    const nativeStart = jest.fn(() => startResult);
    const broker = { start: nativeStart, stop: nativeStop };
    coalesceMoleculerBrokerLifecycle(broker);
    const first = broker.stop();
    expect(broker.stop()).toBe(first);
    const waitingStart = broker.start();
    expect(nativeStart).not.toHaveBeenCalled();
    const error = new Error('native stop failure');
    const firstRejected = expect(first).rejects.toBe(error);
    const startRejected = expect(waitingStart).rejects.toBe(error);
    reject(error);
    await Promise.all([firstRejected, startRejected]);
    expect(broker.stop()).toBe(first);
    expect(nativeStop).toHaveBeenCalledTimes(1);
    // The caller explicitly starts a new attempt after the failed old lifecycle;
    // we preserve native start without promising that Moleculer can restart.
    expect(broker.start()).toBe(startResult);
    await startResult;
    expect(nativeStart).toHaveBeenCalledTimes(1);
    expect(broker.stop()).toBe(successfulStop);
    expect(broker.stop()).toBe(successfulStop);
    expect(nativeStop).toHaveBeenCalledTimes(2);
  });

  test('explicit new start waits for successful previous stop and opens one new shutdown', async () => {
    let finish!: () => void;
    const firstNativeStop = new Promise<void>(resolve => { finish = resolve; });
    const secondNativeStop = Promise.resolve();
    const nativeStop = jest.fn().mockReturnValueOnce(firstNativeStop).mockReturnValueOnce(secondNativeStop);
    const nativeStart = jest.fn(async () => 'started');
    const broker = { start: nativeStart, stop: nativeStop };
    coalesceMoleculerBrokerLifecycle(broker);
    const first = broker.stop();
    expect(broker.stop()).toBe(first);
    const starting = broker.start();
    expect(nativeStart).not.toHaveBeenCalled();
    finish();
    await expect(starting).resolves.toBe('started');
    expect(nativeStart).toHaveBeenCalledTimes(1);
    const second = broker.stop();
    expect(second).toBe(secondNativeStop);
    await second;
    expect(broker.stop()).toBe(second);
    expect(nativeStop).toHaveBeenCalledTimes(2);
  });

  test('Docker PM2 startup cannot bypass the validated fabric launcher', () => {
    expect(dockerEcosystem.apps).toHaveLength(1);
    const backend = dockerEcosystem.apps[0];
    expect(backend.script).toBe('./scripts/run-moleculer-fabric.js');
    expect(backend.interpreter).toBe('node');
    expect(String(backend.args || '')).not.toMatch(/services\//u);
    expect(String(backend.args || '')).not.toMatch(/moleculer-runner/u);
  });
});
