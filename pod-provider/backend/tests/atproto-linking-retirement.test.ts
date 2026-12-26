jest.mock(
  'moleculer',
  () => ({
    Errors: {
      MoleculerError: class MoleculerError extends Error {
        declare code: number;
        declare type: string;
        constructor(message: string, code: number, type: string) {
          super(message);
          this.code = code;
          this.type = type;
        }
      }
    }
  }),
  { virtual: true }
);
jest.mock(
  'moleculer-web',
  () => ({
    Errors: {
      UnAuthorizedError: class UnAuthorizedError extends Error {
        declare type: string;
        declare code: number;
        constructor(type: string, data: unknown, message: string) {
          super(message);
          this.type = type;
          this.code = 401;
        }
      },
      ERR_INVALID_TOKEN: 'ERR_INVALID_TOKEN'
    }
  }),
  { virtual: true }
);

const {
  AtprotoLinkingRetirementService: serviceDefinition
} = require('../services/core/atproto-linking-retirement.service.mts');

interface DetachResult {
  canonicalAccountId: string;
  detached?: boolean;
  reason?: string | null;
  moderationSyncCleared?: boolean;
}

interface SkippedAccount {
  canonicalAccountId: string;
  reason: string;
}

type Binding = ReturnType<typeof binding>;

interface BindingPage {
  items: Binding[];
  nextCursor: string | null;
}

interface ServiceOptions {
  detach?: (params: { canonicalAccountId: string }) => unknown;
  migrationState?: (params: { canonicalAccountId: string }) => unknown;
  clearSync?: (params: unknown) => unknown;
  resolvePds?: (params: { did: string }) => unknown;
  settings?: Record<string, unknown>;
}

// The route's onBeforeCall guard, as the service registers it.
interface InternalRoute {
  onBeforeCall(
    ctx: { meta: Record<string, unknown> },
    route: InternalRoute,
    req: { headers: Record<string, string> }
  ): void;
}

type ErrorWithType = Error & { type?: string; code?: number };

function binding(id: string, extra: Record<string, unknown> = {}) {
  return {
    canonicalAccountId: `https://pod.example/${id}`,
    webId: `https://pod.example/${id}`,
    atprotoDid: `did:plc:${id}`,
    atprotoSource: 'local',
    atprotoManaged: true,
    updatedAt: '2026-12-01T00:00:00.000Z',
    ...extra
  };
}

function createService(pages: BindingPage[], options: ServiceOptions = {}) {
  const {
    detach = ({ canonicalAccountId }) => ({ detached: true, previousDid: `did:plc:${canonicalAccountId.slice(-1)}` }),
    migrationState = () => 'none',
    clearSync = () => ({ cleared: true }),
    resolvePds = () => ({ pdsUrl: 'https://elsewhere.example' }),
    settings = { ...serviceDefinition.settings, managedPdsUrl: 'https://pds.ours.example' }
  } = options;
  // Moleculer action params, recorded as the service sent them.
  const calls: [action: string, params: any][] = [];
  const ctx = {
    meta: {},
    call: jest.fn(async (action: string, params: any) => {
      calls.push([action, params]);
      if (action === 'identitybindings.list') {
        const index = params.since ? Number(params.since) : 0;
        return pages[index];
      }
      if (action === 'identitybindings.detachExternalAtproto') return detach(params);
      if (action === 'atproto-migration.getMigrationStatus') {
        const answer = migrationState(params);
        return answer && typeof answer === 'object'
          ? { canonicalAccountId: params.canonicalAccountId, ...answer }
          : { canonicalAccountId: params.canonicalAccountId, migrationState: answer };
      }
      if (action === 'user-settings-api.clearAtprotoSyncConfigInternal') return clearSync(params);
      if (action === 'atproto-verification.resolvePdsEndpoint') return resolvePds(params);
      throw new Error(`unexpected call ${action}`);
    })
  };
  const logger = { info: jest.fn(), warn: jest.fn() };
  const service = { settings, logger, ...serviceDefinition.methods };
  const run = (name: string, params: Record<string, unknown> = {}) =>
    serviceDefinition.actions[name].handler.call(service, { ...ctx, params });
  service.actions = Object.fromEntries(
    Object.keys(serviceDefinition.actions).map(name => [name, jest.fn(params => run(name, params))])
  );
  const callsTo = (action: string) => calls.filter(([a]) => a === action);
  return { run, calls, callsTo, logger, service };
}

const pages = [
  { items: [binding('a'), binding('b', { atprotoSource: 'external', atprotoManaged: false })], nextCursor: '1' },
  { items: [binding('c', { atprotoManaged: false }), binding('d')], nextCursor: null }
];

describe('atproto-linking-retirement scan and dry run', () => {
  test('count pages through every binding, reports skips and changes nothing', async () => {
    const { run, callsTo } = createService(pages, {
      detach: () => {
        throw new Error('must not detach');
      },
      migrationState: ({ canonicalAccountId }) => (canonicalAccountId.endsWith('/c') ? 'repo_imported' : 'none')
    });
    const result = await run('count');
    expect(result).toEqual({
      dryRun: true,
      linkedCount: 2,
      detachableCount: 1,
      canonicalAccountIds: ['https://pod.example/b', 'https://pod.example/c'],
      skipped: [{ canonicalAccountId: 'https://pod.example/c', reason: 'migration_in_progress' }]
    });
    expect(callsTo('identitybindings.detachExternalAtproto')).toHaveLength(0);
    expect(callsTo('user-settings-api.clearAtprotoSyncConfigInternal')).toHaveLength(0);
    expect(callsTo('identitybindings.list')).toHaveLength(2);
  });

  test('the scan keeps one entry per account when the index repeats it', async () => {
    const repeated = [
      { items: [binding('b', { atprotoSource: 'external' })], nextCursor: '1' },
      { items: [binding('b', { atprotoSource: 'external', updatedAt: '2026-12-02T00:00:00.000Z' })], nextCursor: null }
    ];
    const { run, callsTo } = createService(repeated);
    expect((await run('count')).canonicalAccountIds).toEqual(['https://pod.example/b']);
    await run('detachAll', { confirm: true });
    expect(callsTo('identitybindings.detachExternalAtproto')).toHaveLength(1);
  });

  test('isLinked recognises external or unmanaged bindings only', () => {
    const { isLinked } = serviceDefinition.methods;
    expect(isLinked(binding('x'))).toBe(false);
    expect(isLinked(binding('x', { atprotoSource: 'external' }))).toBe(true);
    expect(isLinked(binding('x', { atprotoManaged: false }))).toBe(true);
    expect(isLinked(null)).toBe(false);
  });
});

describe('atproto-linking-retirement detach', () => {
  test('detaches linked bindings, logs each one and clears the stored moderation sync sign-in', async () => {
    const { run, callsTo, logger } = createService(pages);
    const result = await run('detachAll', { confirm: true });
    expect(result).toEqual({
      dryRun: false,
      linkedCount: 2,
      detachedCount: 2,
      remainingCount: 0,
      hasMore: false,
      nextCursor: null,
      results: [
        { canonicalAccountId: 'https://pod.example/b', detached: true, reason: null, moderationSyncCleared: true },
        { canonicalAccountId: 'https://pod.example/c', detached: true, reason: null, moderationSyncCleared: true }
      ]
    });
    expect(callsTo('user-settings-api.clearAtprotoSyncConfigInternal').map(([, p]) => p)).toEqual([
      { webId: 'https://pod.example/b' },
      { webId: 'https://pod.example/c' }
    ]);
    expect(logger.info).toHaveBeenCalledWith('[AtprotoLinkingRetirement] detached', {
      canonicalAccountId: 'https://pod.example/b',
      previousDid: 'did:plc:b'
    });
  });

  test('never detaches an account whose move is under way', async () => {
    const { run, callsTo } = createService(pages, {
      migrationState: ({ canonicalAccountId }) => (canonicalAccountId.endsWith('/b') ? 'activated' : 'completed')
    });
    const result = await run('detachAll', { confirm: true });
    expect(result.results[0]).toEqual({
      canonicalAccountId: 'https://pod.example/b',
      detached: false,
      reason: 'migration_in_progress'
    });
    expect(result.detachedCount).toBe(1);
    expect(callsTo('identitybindings.detachExternalAtproto').map(([, p]) => p.canonicalAccountId)).toEqual([
      'https://pod.example/c'
    ]);
  });

  test.each(['none', 'completed'])('migration state %s allows a detach', async state => {
    const { run } = createService(pages, { migrationState: () => state });
    expect((await run('detachAll', { confirm: true })).detachedCount).toBe(2);
  });

  test.each([
    ['pending', null],
    ['repo_imported', null],
    ['blobs_migrated', null],
    ['preferences_migrated', null]
  ])('a move that failed from %s, before any outside change, allows a detach', async (from, confirmedAt) => {
    const { run } = createService(pages, {
      migrationState: () => ({ migrationState: 'failed', migrationFailedFromState: from, confirmedAt })
    });
    expect((await run('detachAll', { confirm: true })).detachedCount).toBe(2);
  });

  test.each([
    [{ migrationState: 'rolled_back', migrationRolledBackFromState: 'repo_imported' }, null],
    [{ migrationState: 'rolled_back', migrationRolledBackFromState: 'preferences_migrated' }, null],
    [{ migrationState: 'rolled_back' }, 'migration_rollback_unresolved'],
    [
      { migrationState: 'rolled_back', migrationRolledBackFromState: 'identity_updated' },
      'migration_rollback_unresolved'
    ],
    [
      {
        migrationState: 'rolled_back',
        migrationRolledBackFromState: 'preferences_migrated',
        confirmedAt: '2026-12-04T00:00:00Z'
      },
      'migration_rollback_unresolved'
    ]
  ])('a rolled-back move is detached only when it never changed the identity: %p', async (answer, reason) => {
    const { run } = createService(pages, { migrationState: () => answer });
    const result = await run('detachAll', { confirm: true });
    expect(result.results.map((r: DetachResult) => r.reason)).toEqual([reason, reason]);
  });

  test('an identity that already points at our PDS is skipped, even with no move record', async () => {
    const { run, callsTo } = createService(pages, {
      migrationState: () => 'none',
      resolvePds: ({ did }) => ({
        pdsUrl: did.endsWith(':b') ? 'https://PDS.ours.example/' : 'https://elsewhere.example'
      })
    });
    const result = await run('detachAll', { confirm: true });
    expect(result.results.map((r: DetachResult) => [r.canonicalAccountId.slice(-1), r.reason])).toEqual([
      ['b', 'identity_points_here'],
      ['c', null]
    ]);
    expect(callsTo('identitybindings.detachExternalAtproto')).toHaveLength(1);
  });

  test('an identity that cannot be read is skipped', async () => {
    const { run } = createService(pages, {
      resolvePds: () => {
        throw Object.assign(new Error('plc down'), { type: 'ATPROTO_DID_DOCUMENT_NOT_FOUND' });
      }
    });
    const result = await run('detachAll', { confirm: true });
    expect(result.results.map((r: DetachResult) => r.reason)).toEqual(['identity_unverified', 'identity_unverified']);
  });

  test('without our PDS URL nothing is detached', async () => {
    const { run } = createService(pages, { settings: { ...serviceDefinition.settings, managedPdsUrl: '' } });
    const result = await run('detachAll', { confirm: true });
    expect(result.results.map((r: DetachResult) => r.reason)).toEqual(['managed_pds_unknown', 'managed_pds_unknown']);
  });

  test('a failed retry keeps the furthest step an earlier attempt reached', async () => {
    const { run } = createService(pages, {
      migrationState: () => ({
        migrationState: 'failed',
        migrationFailedFromState: 'pending',
        migrationHighestStep: 'identity_updated'
      })
    });
    const result = await run('detachAll', { confirm: true });
    expect(result.results.map((r: DetachResult) => r.reason)).toEqual([
      'migration_failed_unresolved',
      'migration_failed_unresolved'
    ]);
  });

  test.each([
    [{ migrationState: 'failed' }],
    [{ migrationState: 'failed', migrationFailedFromState: null }],
    [
      {
        migrationState: 'failed',
        migrationFailedFromState: 'preferences_migrated',
        confirmedAt: '2026-12-04T00:00:00Z'
      }
    ],
    [{ migrationState: 'failed', migrationFailedFromState: 'identity_updated' }],
    [{ migrationState: 'failed', migrationFailedFromState: 'activated' }]
  ])('a failed move that may have changed the identity is skipped: %p', async answer => {
    const { run, callsTo } = createService(pages, { migrationState: () => answer });
    const result = await run('detachAll', { confirm: true });
    expect(result.detachedCount).toBe(0);
    expect(result.results.map((r: DetachResult) => r.reason)).toEqual([
      'migration_failed_unresolved',
      'migration_failed_unresolved'
    ]);
    expect(callsTo('identitybindings.detachExternalAtproto')).toHaveLength(0);
  });

  test('skips every account when the migration state cannot be read', async () => {
    const { run, callsTo, logger } = createService(pages, {
      migrationState: () => {
        const error: ErrorWithType = new Error('Service not found');
        error.type = 'SERVICE_NOT_FOUND';
        throw error;
      }
    });
    const result = await run('detachAll', { confirm: true });
    expect(result.detachedCount).toBe(0);
    expect(result.results.map((r: DetachResult) => r.reason)).toEqual([
      'migration_status_unknown',
      'migration_status_unknown'
    ]);
    expect(callsTo('identitybindings.detachExternalAtproto')).toHaveLength(0);
    expect(logger.warn).toHaveBeenCalledWith('[AtprotoLinkingRetirement] migration status unavailable', {
      canonicalAccountId: 'https://pod.example/b',
      reason: 'SERVICE_NOT_FOUND'
    });
    const dryRun = await run('count');
    expect(dryRun.detachableCount).toBe(0);
    expect(dryRun.skipped.map((s: SkippedAccount) => s.reason)).toEqual([
      'migration_status_unknown',
      'migration_status_unknown'
    ]);
  });

  test('a migration answer without a state counts as unknown', async () => {
    const { run } = createService(pages, { migrationState: () => undefined });
    const result = await run('detachAll', { confirm: true });
    expect(result.results.map((r: DetachResult) => r.reason)).toEqual([
      'migration_status_unknown',
      'migration_status_unknown'
    ]);
  });

  test('reports failures and refusals without stopping, and logs them', async () => {
    const { run, logger, callsTo } = createService(pages, {
      detach: ({ canonicalAccountId }) => {
        if (canonicalAccountId.endsWith('/c')) {
          const error: ErrorWithType = new Error('fenced');
          error.type = 'IDENTITY_BINDING_FENCED_LEGACY_MUTATION_FORBIDDEN';
          throw error;
        }
        return { detached: false, reason: 'not_external' };
      }
    });
    const result = await run('detachAll', { confirm: true });
    expect(result.detachedCount).toBe(0);
    expect(result.results).toEqual([
      { canonicalAccountId: 'https://pod.example/b', detached: false, reason: 'not_external' },
      {
        canonicalAccountId: 'https://pod.example/c',
        detached: false,
        reason: 'IDENTITY_BINDING_FENCED_LEGACY_MUTATION_FORBIDDEN'
      }
    ]);
    expect(logger.warn).toHaveBeenCalledWith('[AtprotoLinkingRetirement] detach failed', {
      canonicalAccountId: 'https://pod.example/c',
      reason: 'IDENTITY_BINDING_FENCED_LEGACY_MUTATION_FORBIDDEN'
    });
    expect(callsTo('user-settings-api.clearAtprotoSyncConfigInternal')).toHaveLength(0);
  });

  test('a failure to clear the moderation sync config does not undo or fail the detach', async () => {
    const { run, logger } = createService(pages, {
      clearSync: () => {
        const error: ErrorWithType = new Error('ldp down');
        error.code = 503;
        throw error;
      }
    });
    const result = await run('detachAll', { confirm: true });
    expect(result.detachedCount).toBe(2);
    expect(result.results.every((r: DetachResult) => r.moderationSyncCleared === false)).toBe(true);
    expect(logger.warn).toHaveBeenCalledWith('[AtprotoLinkingRetirement] moderation sync config not cleared', {
      canonicalAccountId: 'https://pod.example/b',
      reason: 503
    });
  });

  test('limit stops after that many detach attempts and reports what is left', async () => {
    const many = [
      {
        items: ['p', 'q', 'r', 's'].map(id => binding(id, { atprotoSource: 'external' })),
        nextCursor: null
      }
    ];
    const { run, callsTo } = createService(many, {
      migrationState: ({ canonicalAccountId }) => (canonicalAccountId.endsWith('/p') ? 'pending' : 'none')
    });
    const result = await run('detachAll', { confirm: true, limit: 2 });
    // p is skipped (move under way) and does not use up the limit
    expect(result.results.map((r: DetachResult) => [r.canonicalAccountId.slice(-1), r.reason])).toEqual([
      ['p', 'migration_in_progress'],
      ['q', null],
      ['r', null]
    ]);
    expect(result.detachedCount).toBe(2);
    expect(result.remainingCount).toBe(1);
    expect(result.hasMore).toBe(true);
    expect(result.nextCursor).toBe('https://pod.example/r');
    expect(callsTo('identitybindings.detachExternalAtproto')).toHaveLength(2);
  });

  test('a failing account cannot hold every batch: the cursor moves past it', async () => {
    // q always fails to detach and so stays linked; the others detach.
    const linkedIds = new Set(['q', 'p', 'r']);
    const pagesNow = () => [
      { items: [...linkedIds].map(id => binding(id, { atprotoSource: 'external' })), nextCursor: null }
    ];
    let current = pagesNow();
    const { run } = createService(new Proxy([], { get: (_, k) => current[k as keyof typeof current] }), {
      detach: ({ canonicalAccountId }) => {
        const id = canonicalAccountId.slice(-1);
        if (id === 'q') return { detached: false, reason: 'fenced' };
        linkedIds.delete(id);
        return { detached: true };
      }
    });

    const first = await run('detachAll', { confirm: true, limit: 1 });
    expect(first.results.map((r: DetachResult) => r.canonicalAccountId.slice(-1))).toEqual(['p']);
    current = pagesNow();
    const second = await run('detachAll', { confirm: true, limit: 1, after: first.nextCursor });
    expect(second.results.map((r: DetachResult) => [r.canonicalAccountId.slice(-1), r.detached])).toEqual([
      ['q', false]
    ]);
    expect(second.nextCursor).toBe('https://pod.example/q');
    current = pagesNow();
    const third = await run('detachAll', { confirm: true, limit: 1, after: second.nextCursor });
    expect(third.results.map((r: DetachResult) => [r.canonicalAccountId.slice(-1), r.detached])).toEqual([['r', true]]);
    expect(third.hasMore).toBe(false);
    expect(third.nextCursor).toBeNull();
    expect([...linkedIds]).toEqual(['q']);
  });
});

describe('atproto-linking-retirement HTTP handlers', () => {
  test('the HTTP detach route refuses without an explicit confirm', async () => {
    const { run, service } = createService(pages);
    await expect(run('detachHttp', {})).rejects.toMatchObject({ type: 'CONFIRM_REQUIRED', code: 400 });
    await expect(run('detachHttp', { confirm: 'true' })).rejects.toMatchObject({ type: 'CONFIRM_REQUIRED' });
    expect(service.actions.detachAll).not.toHaveBeenCalled();
  });

  test('the HTTP detach route runs the detach on confirm and passes a valid limit through', async () => {
    const { run, service } = createService(pages);
    const result = await run('detachHttp', { confirm: true });
    expect(result.detachedCount).toBe(2);
    expect(service.actions.detachAll).toHaveBeenLastCalledWith({ confirm: true }, expect.anything());

    await run('detachHttp', { confirm: true, limit: 5 });
    expect(service.actions.detachAll).toHaveBeenLastCalledWith({ confirm: true, limit: 5 }, expect.anything());
    await run('detachHttp', { confirm: true, limit: '1000' });
    expect(service.actions.detachAll).toHaveBeenLastCalledWith({ confirm: true, limit: 1000 }, expect.anything());
    await run('detachHttp', { confirm: true, limit: 5, after: 'https://pod.example/b' });
    expect(service.actions.detachAll).toHaveBeenLastCalledWith(
      { confirm: true, limit: 5, after: 'https://pod.example/b' },
      expect.anything()
    );
  });

  test.each([5, {}, 'x'.repeat(2049)])('the HTTP detach route rejects after %p', async after => {
    const { run, service } = createService(pages);
    await expect(run('detachHttp', { confirm: true, after })).rejects.toMatchObject({ type: 'INVALID_INPUT' });
    expect(service.actions.detachAll).not.toHaveBeenCalled();
  });

  test.each([0, 1001, -1, 2.5, 'ten', '5x', true, {}])('the HTTP detach route rejects limit %p', async limit => {
    const { run, service } = createService(pages);
    await expect(run('detachHttp', { confirm: true, limit })).rejects.toMatchObject({
      type: 'INVALID_INPUT',
      code: 400
    });
    expect(service.actions.detachAll).not.toHaveBeenCalled();
  });

  test('the HTTP count route is the dry run', async () => {
    const { run, callsTo } = createService(pages);
    const result = await run('countHttp');
    expect(result.dryRun).toBe(true);
    expect(callsTo('identitybindings.detachExternalAtproto')).toHaveLength(0);
  });

  test('detachAll declares the confirm and limit parameters', () => {
    expect(serviceDefinition.actions.detachAll.params).toEqual({
      confirm: { type: 'equal', value: true, strict: true },
      limit: { type: 'number', integer: true, min: 1, max: 1000, optional: true },
      after: { type: 'string', min: 1, max: 2048, optional: true }
    });
  });
});

describe('atproto-linking-retirement route auth', () => {
  async function registeredRoute(bearerToken: string) {
    let route: InternalRoute | undefined;
    const service = {
      settings: { ...serviceDefinition.settings, bearerToken },
      logger: { info: jest.fn(), warn: jest.fn() },
      broker: {
        call: jest.fn(async (action: string, params: { route: InternalRoute }) => {
          if (action === 'api.addRoute') route = params.route;
        })
      },
      ...serviceDefinition.methods
    };
    await serviceDefinition.started.call(service);
    // Every test reads the route, so each would fail if started() had not registered one.
    return { route: route!, service };
  }

  test('the route is internal, unauthenticated by the API layer and guarded by onBeforeCall', async () => {
    const { route } = await registeredRoute('secret-token');
    expect(route).toMatchObject({
      path: '/api/internal/atproto/linking-retirement',
      authorization: false,
      authentication: false,
      aliases: {
        'GET /': 'atproto-linking-retirement.countHttp',
        'POST /': 'atproto-linking-retirement.detachHttp'
      }
    });
  });

  test.each([
    ['missing', {}],
    ['wrong', { authorization: 'Bearer secret-tokeX' }],
    ['wrong length', { authorization: 'Bearer secret' }],
    ['wrong scheme', { authorization: 'Basic secret-token' }]
  ])('onBeforeCall rejects a %s token', async (_label, headers) => {
    const { route } = await registeredRoute('secret-token');
    const ctx: { meta: Record<string, unknown> } = { meta: {} };
    expect(() => route.onBeforeCall(ctx, route, { headers })).toThrow(
      expect.objectContaining({ type: 'ERR_INVALID_TOKEN', code: 401 })
    );
    expect(ctx.meta.$responseHeaders).toBeUndefined();
  });

  test('onBeforeCall accepts the right token and marks the response uncacheable', async () => {
    const { route } = await registeredRoute('secret-token');
    const ctx: { meta: Record<string, unknown> } = { meta: {} };
    route.onBeforeCall(ctx, route, { headers: { authorization: 'Bearer secret-token' } });
    expect(ctx.meta.$responseHeaders).toEqual({ 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
  });

  test('with no token configured every request is rejected', async () => {
    const { route, service } = await registeredRoute('');
    expect(service.logger.warn).toHaveBeenCalled();
    expect(() => route.onBeforeCall({ meta: {} }, route, { headers: { authorization: 'Bearer ' } })).toThrow(
      expect.objectContaining({ type: 'ERR_INVALID_TOKEN' })
    );
  });

  test('accepts the same internal tokens as the repair API, in the same order', () => {
    const saved = { ...process.env };
    try {
      delete process.env.ACTIVITYPODS_TOKEN;
      delete process.env.INTERNAL_API_TOKEN;
      process.env.SIDECAR_TOKEN = 'sidecar-token';
      jest.isolateModules(() => {
        expect(
          require('../services/core/atproto-linking-retirement.service.mts').AtprotoLinkingRetirementService.settings
            .bearerToken
        ).toBe('sidecar-token');
      });
      process.env.INTERNAL_API_TOKEN = 'internal-token';
      jest.isolateModules(() => {
        expect(
          require('../services/core/atproto-linking-retirement.service.mts').AtprotoLinkingRetirementService.settings
            .bearerToken
        ).toBe('internal-token');
      });
      process.env.ACTIVITYPODS_TOKEN = 'activitypods-token';
      jest.isolateModules(() => {
        expect(
          require('../services/core/atproto-linking-retirement.service.mts').AtprotoLinkingRetirementService.settings
            .bearerToken
        ).toBe('activitypods-token');
      });
    } finally {
      process.env = saved;
    }
  });

  test('token comparison is exact', () => {
    const { safeTokenEquals, parseBearerToken } = serviceDefinition.methods;
    expect(safeTokenEquals('secret-token', 'secret-token')).toBe(true);
    expect(safeTokenEquals('secret-token', 'secret-tokeX')).toBe(false);
    expect(safeTokenEquals('', '')).toBe(false);
    expect(parseBearerToken('Bearer abc')).toBe('abc');
    expect(parseBearerToken('Basic abc')).toBe(null);
  });
});
