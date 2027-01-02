'use strict';

const fs = require('fs');
const path = require('path');

const {
  EXPECTED_VERSION,
  PATCH_MARKER,
  PHASE8_COMPLETION_MARKER,
  PHASE10_SCOPE_MARKER,
  LOCAL_CONTEXT_SYMBOL_KEY,
  LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY,
  PHASE7_CONTEXT_AWARE_LOOKUP,
  findPackageRoot,
  locateOutboxSource,
  patchOutboxSource
} = require('../scripts/patch-semapps-activitypub-local-delivery.ts');
const { assertSupportedSemappsOutboxShape } = require('../lib/activitypub-service-with-delivery-strategy.mts');
const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch.ts');
const {
  ALICE,
  ACTIVITY_ID,
  pristine,
  patchedChain,
  loadPatchedModule,
  createOutboxHarness,
  outboxShapeFromSource,
  callsTo
} = require('./support/apdm-semapps-1.3.6');

const BOB = 'https://pod.example/bob';
const CAROL = 'https://pod.example/carol';
const REMOTE = 'https://remote.example/users/dan';

// What the outbox harness records: broker calls, queued jobs and emitted events.
interface HarnessCall {
  action: string;
  params: Record<string, unknown>;
}
interface HarnessJob {
  queue: string;
  name: string;
  data: { recipientUri?: string; apdmRecipientDataset?: string; activity: { id: string } };
}
type LocalDeliveryObserver = (phase: string, activity: { id: string }) => void;
// The instrumentation reads its observer from globalThis under a registered symbol.
const observerSlots = globalThis as unknown as Record<symbol, LocalDeliveryObserver | undefined>;

function withNodeEnv(value: string, fn: () => unknown) {
  const previous = process.env.NODE_ENV;
  process.env.NODE_ENV = value;
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      process.env.NODE_ENV = previous;
    });
}

const flush = () => new Promise(resolve => setImmediate(resolve));

describe('APDM Phase 7 SemApps 1.3.6 local delivery patch', () => {
  // The patched SemApps outbox service schema, loaded at run time.
  let outbox: ReturnType<typeof loadPatchedModule>;
  beforeAll(() => {
    outbox = loadPatchedModule('outbox', patchedChain().outbox);
  });

  test('published dependency is pinned to the version the patch was reviewed against', () => {
    const packageJson = JSON.parse(fs.readFileSync(`${findPackageRoot()}/package.json`, 'utf8'));
    expect(EXPECTED_VERSION).toBe('1.3.6');
    expect(packageJson.version).toBe(EXPECTED_VERSION);
  });

  test('production Docker image copies the lifecycle patcher before yarn install', () => {
    const dockerfile = fs.readFileSync(path.resolve(__dirname, '../../docker/backend.dockerfile'), 'utf8');
    const patcherCopy = dockerfile.indexOf('ADD backend/scripts/patch-semapps-activitypub-local-delivery.ts');
    const install = dockerfile.indexOf('RUN yarn install --frozen-lockfile --non-interactive && yarn cache clean');
    expect(patcherCopy).toBeGreaterThan(-1);
    expect(install).toBeGreaterThan(patcherCopy);
  });

  test('patches the pristine 1.3.6 outbox once, as valid ES module syntax, and is idempotent', () => {
    const once = patchOutboxSource(pristine('outbox'));
    expect(once.changed).toBe(true);
    expect(() => assertModuleSyntax(once.source, 'test')).not.toThrow();
    expect(once.source).toContain(PHASE7_CONTEXT_AWARE_LOOKUP);
    expect(once.source).toContain('? { recipientUri, activity, apdmRecipientDataset }');
    expect(once.source).toContain('!job.attemptsMade &&');
    expect(once.source).not.toContain('this.localPost(localRecipients, activity, localRecipientContexts)');
    const twice = patchOutboxSource(once.source);
    expect(twice.changed).toBe(false);
    expect(twice.source).toBe(once.source);
  });

  test('delivery-strategy startup guard accepts the pristine and the fully patched outbox shapes', () => {
    expect(() => assertSupportedSemappsOutboxShape(outboxShapeFromSource(outbox, pristine('outbox')))).not.toThrow();
    expect(() => assertSupportedSemappsOutboxShape(outboxShapeFromSource(outbox, patchedChain().outbox))).not.toThrow();
  });

  test('job path: one localPost job per local recipient carrying its dataset, no self-delivery, remote jobs kept', async () => {
    const { service, calls, jobs, ctx } = createOutboxHarness(outbox, { recipients: [ALICE, BOB, CAROL, REMOTE] });
    await withNodeEnv('production', () =>
      outbox.actions.post.handler.call(
        service,
        ctx({ collectionUri: `${ALICE}/outbox`, '@context': 'ctx', type: 'Note' })
      )
    );
    expect(callsTo(calls, 'auth.account.findByWebId').map((call: HarnessCall) => call.params.webId)).toEqual([
      BOB,
      CAROL
    ]);
    expect(jobs.filter((job: HarnessJob) => job.queue === 'remotePost').map((job: HarnessJob) => job.name)).toEqual([
      REMOTE
    ]);
    const localJobs = jobs.filter((job: HarnessJob) => job.queue === 'localPost');
    expect(
      localJobs.map((job: HarnessJob) => [job.name, job.data.recipientUri, job.data.apdmRecipientDataset])
    ).toEqual([
      [BOB, BOB, 'bob'],
      [CAROL, CAROL, 'carol']
    ]);
    expect(localJobs[0].data.activity.id).toBe(ACTIVITY_ID);
    expect(Object.getOwnPropertySymbols(localJobs[0].data.activity)).toEqual([]);
  });

  test('job path: a pod-less (non podProvider) post carries no dataset', async () => {
    const { service, jobs, ctx } = createOutboxHarness(outbox, { podProvider: false, recipients: [BOB] });
    await withNodeEnv('production', () =>
      outbox.actions.post.handler.call(
        service,
        ctx({ collectionUri: `${ALICE}/outbox`, '@context': 'ctx', type: 'Note' })
      )
    );
    expect(jobs.find((job: HarnessJob) => job.queue === 'localPost').data).not.toHaveProperty('apdmRecipientDataset');
  });

  test('a localPost job reuses the dataset on its first attempt only and never on a retry', async () => {
    const activity = { id: ACTIVITY_ID, type: 'Create', actor: ALICE };
    for (const [attemptsMade, lookups] of [
      [0, 0],
      [undefined, 0],
      [1, 1]
    ] as [number | undefined, number][]) {
      const { service, calls } = createOutboxHarness(outbox);
      await outbox.queues.localPost.process.call(service, {
        data: { recipientUri: BOB, activity, apdmRecipientDataset: 'bob' },
        attemptsMade
      });
      expect(callsTo(calls, 'auth.account.findByWebId')).toHaveLength(lookups);
      const store = callsTo(calls, 'ldp.remote.store')[0];
      expect(store.params.dataset).toBe('bob');
      const processInbox = callsTo(calls, 'activitypub.side-effects.processInbox')[0];
      expect(processInbox.params.recipients).toEqual([BOB]);
      expect(processInbox.params.apdmRecipientDatasets).toEqual(lookups === 0 ? { [BOB]: 'bob' } : undefined);
    }
  });

  test('addToLocalInbox ignores an empty or non-string dataset and a pod-less configuration', async () => {
    const activity = { id: ACTIVITY_ID, type: 'Create', actor: ALICE };
    for (const [dataset, podProvider] of [
      ['', true],
      [42, true],
      ['bob', false]
    ]) {
      const { service, calls } = createOutboxHarness(outbox, { podProvider });
      await service.addToLocalInbox(BOB, activity, dataset);
      expect(callsTo(calls, 'auth.account.findByWebId')).toHaveLength(1);
    }
  });

  test('direct path: localPost reuses every resolved dataset and removes the private context first', async () => {
    const { service, calls, emitted, ctx } = createOutboxHarness(outbox, { recipients: [BOB, CAROL] });
    let returned;
    await withNodeEnv('test', async () => {
      returned = await outbox.actions.post.handler.call(
        service,
        ctx({ collectionUri: `${ALICE}/outbox`, '@context': 'ctx', type: 'Note' })
      );
      expect(returned[Symbol.for(LOCAL_CONTEXT_SYMBOL_KEY)]).toBeUndefined();
      await flush();
    });
    // Two lookups in outbox.post, none in delivery.
    expect(callsTo(calls, 'auth.account.findByWebId')).toHaveLength(2);
    expect(callsTo(calls, 'ldp.remote.store').map((call: HarnessCall) => call.params.dataset)).toEqual([
      'bob',
      'carol'
    ]);
    expect(callsTo(calls, 'activitypub.side-effects.processInbox')[0].params.apdmRecipientDatasets).toEqual({
      [BOB]: 'bob',
      [CAROL]: 'carol'
    });
    expect(
      emitted.some(
        ([event, payload]: [string, { local?: boolean }]) =>
          event === 'activitypub.inbox.received' && payload.local === true
      )
    ).toBe(true);
  });

  test('legacy direct localPost caller (no context) keeps the original account lookup', async () => {
    const { service, calls } = createOutboxHarness(outbox);
    const result = await service.localPost([BOB], { id: ACTIVITY_ID, type: 'Create', actor: ALICE });
    expect(result).toEqual({ success: [BOB], failures: [] });
    expect(callsTo(calls, 'auth.account.findByWebId')).toHaveLength(1);
  });

  test('Phase 8 observer sees localPost start and finish without changing its result', async () => {
    const key = Symbol.for(LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY);
    const seen: [string, string][] = [];
    observerSlots[key] = (phase, activity) => {
      seen.push([phase, activity.id]);
      throw new Error('instrumentation must not break delivery');
    };
    try {
      const { service } = createOutboxHarness(outbox);
      await expect(service.localPost([BOB], { id: ACTIVITY_ID, actor: ALICE })).resolves.toEqual({
        success: [BOB],
        failures: []
      });
      await service.localPostToRecipient(CAROL, { id: ACTIVITY_ID, actor: ALICE }, 'carol');
      expect(seen).toEqual([
        ['start', ACTIVITY_ID],
        ['finish', ACTIVITY_ID],
        ['start', ACTIVITY_ID],
        ['finish', ACTIVITY_ID]
      ]);
    } finally {
      delete observerSlots[key];
    }
  });

  test('installed outbox artifact carries the Phase 7/8/10 seams (after the postinstall chain)', () => {
    const source = fs.readFileSync(locateOutboxSource(), 'utf8');
    expect(source).toContain(PATCH_MARKER);
    expect(source).toContain(PHASE8_COMPLETION_MARKER);
    expect(source).toContain(PHASE10_SCOPE_MARKER);
    expect(source).toContain(PHASE7_CONTEXT_AWARE_LOOKUP);
  });

  test('fails closed when the SemApps outbox contract drifts', () => {
    expect(() => patchOutboxSource('export default {};')).toThrow(/no longer matches the expected 1\.3\.6 contract/u);
    const drifted = pristine('outbox').replace(
      "this.createJob('localPost', recipientUri, { recipientUri, activity }, localQueueOptions);",
      "this.createJob('localPost', recipientUri, { activity, recipientUri }, localQueueOptions);"
    );
    expect(() => patchOutboxSource(drifted)).toThrow(/no longer matches/u);
  });
});
