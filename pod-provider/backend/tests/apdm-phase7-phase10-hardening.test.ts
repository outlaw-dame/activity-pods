'use strict';

const {
  LOCAL_CONTEXT_SYMBOL_KEY,
  LOCAL_DELIVERY_SCOPE_RUNNER_SYMBOL_KEY,
  PHASE7_CONTEXT_AWARE_LOOKUP,
  PHASE7_JOB_DISPATCH,
  PHASE10_SCOPE_DISPATCH,
  PHASE10_JOB_DISPATCH,
  patchOutboxSource
} = require('../scripts/patch-semapps-activitypub-local-delivery.ts');
const {
  ApdmLocalDeliveryDatasetExistMemoMiddleware: createPhase10Middleware
} = require('../middlewares/apdm-local-delivery-dataset-exist-memo.mts');
const {
  ALICE,
  ACTIVITY_ID,
  pristine,
  patchedChain,
  loadPatchedModule,
  createOutboxHarness,
  callsTo
} = require('./support/apdm-semapps-1.3.6');

const BOB = 'https://pod.example/bob';

// The Phase 10 middleware publishes its scope runner on globalThis under a registered symbol.
type ScopeRunner = (callback: () => unknown) => unknown;
const scopeGlobals = globalThis as unknown as Record<symbol, ScopeRunner | undefined>;

describe('APDM Phase 7 and Phase 10 adversarial hardening (SemApps 1.3.6)', () => {
  test('Phase 7 rejects marker-preserving drift in the reviewed context-reuse shape', () => {
    const patched = patchOutboxSource(pristine('outbox')).source;
    const driftedLookup = patched.replace(
      PHASE7_CONTEXT_AWARE_LOOKUP,
      PHASE7_CONTEXT_AWARE_LOOKUP.replace('apdmRecipientDataset.length > 0', 'apdmRecipientDataset')
    );
    expect(() => patchOutboxSource(driftedLookup)).toThrow(/context-aware account lookup/u);
    const driftedJob = patched.replace(
      PHASE7_JOB_DISPATCH,
      PHASE7_JOB_DISPATCH.replace('? { recipientUri, activity, apdmRecipientDataset }', '? { recipientUri, activity }')
    );
    expect(() => patchOutboxSource(driftedJob)).toThrow(/job dataset hand-off/u);
    const retryTrust = patched.replace('!job.attemptsMade && ', '');
    expect(() => patchOutboxSource(retryTrust)).toThrow(/first-attempt-only job dataset/u);
  });

  test('Phase 10 rejects marker-preserving drift in the exact localPost scope dispatches', () => {
    const patched = patchOutboxSource(pristine('outbox')).source;
    expect(() =>
      patchOutboxSource(
        patched.replace(
          PHASE10_SCOPE_DISPATCH,
          PHASE10_SCOPE_DISPATCH.replace(
            'this.localPost(localRecipients, activity));',
            'this.localPost(localRecipients));'
          )
        )
      )
    ).toThrow(/scope dispatch/u);
    expect(() =>
      patchOutboxSource(
        patched.replace(
          PHASE10_JOB_DISPATCH,
          PHASE10_JOB_DISPATCH.replace('await phase10LocalDeliveryJobScopeRunner', 'phase10LocalDeliveryJobScopeRunner')
        )
      )
    ).toThrow(/job scope dispatch/u);
  });

  test('Phase 7 integrity checks accept the fully patched postinstall artifact on repeated lifecycle runs', () => {
    const full = patchedChain().outbox;
    const rerun = patchOutboxSource(full);
    expect(rerun.changed).toBe(false);
    expect(rerun.source).toBe(full);
  });

  test('Phase 7 falls back to the authoritative account lookup when cached dataset context is invalid', async () => {
    const outbox = loadPatchedModule('outbox', patchedChain().outbox);
    const { service, calls } = createOutboxHarness(outbox, {
      respond: { 'auth.account.findByWebId': () => ({ username: 'fresh-dataset' }) }
    });
    const activity = { id: ACTIVITY_ID, actor: ALICE, type: 'Create' };
    Object.defineProperty(activity, Symbol.for(LOCAL_CONTEXT_SYMBOL_KEY), {
      value: new Map([[BOB, { dataset: '' }]]),
      configurable: true,
      enumerable: false
    });
    await service.localPost([BOB], activity);
    expect(callsTo(calls, 'auth.account.findByWebId')).toHaveLength(1);
    expect(callsTo(calls, 'ldp.remote.store')[0].params.dataset).toBe('fresh-dataset');
    expect((activity as Record<symbol, unknown>)[Symbol.for(LOCAL_CONTEXT_SYMBOL_KEY)]).toBeUndefined();
  });

  test('Phase 10 runner wraps the direct localPost call and each localPost job', async () => {
    const key = Symbol.for(LOCAL_DELIVERY_SCOPE_RUNNER_SYMBOL_KEY);
    const outbox = loadPatchedModule('outbox', patchedChain().outbox);
    const scopes: string[] = [];
    scopeGlobals[key] = (callback: () => unknown) => {
      scopes.push('enter');
      return callback();
    };
    try {
      const { service, calls } = createOutboxHarness(outbox);
      await outbox.queues.localPost.process.call(service, {
        data: { recipientUri: BOB, activity: { id: ACTIVITY_ID, actor: ALICE }, apdmRecipientDataset: 'bob' },
        attemptsMade: 0
      });
      expect(scopes).toEqual(['enter']);
      expect(callsTo(calls, 'activitypub.side-effects.processInbox')).toHaveLength(1);
    } finally {
      delete scopeGlobals[key];
    }
  });

  test('Phase 10 refuses to overwrite an already-owned process-global scope runner', () => {
    const key = Symbol.for(LOCAL_DELIVERY_SCOPE_RUNNER_SYMBOL_KEY);
    const previous = scopeGlobals[key];
    const foreignRunner = (callback: () => unknown) => callback();
    scopeGlobals[key] = foreignRunner;

    try {
      expect(() => createPhase10Middleware({ enabled: true })).toThrow(/already installed/u);
      expect(scopeGlobals[key]).toBe(foreignRunner);
    } finally {
      if (previous === undefined) delete scopeGlobals[key];
      else scopeGlobals[key] = previous;
    }
  });

  test('Phase 10 enabled runner validates callbacks and releases only its own global seam', () => {
    const key = Symbol.for(LOCAL_DELIVERY_SCOPE_RUNNER_SYMBOL_KEY);
    const middleware = createPhase10Middleware({ enabled: true });
    const runner = scopeGlobals[key];

    expect(typeof runner).toBe('function');
    expect(() => runner!(null as unknown as () => unknown)).toThrow(/requires a callback/u);
    middleware.dispose();
    expect(scopeGlobals[key]).toBeUndefined();
  });
});
