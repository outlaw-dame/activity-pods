import Redis from 'ioredis';
import { ActivityPubDeliveryReconcilerService } from '../../services/activitypub-delivery-reconciler.service.mts';

const prefix = process.env.RECON_PROOF_PREFIX || '';
const node = process.env.RECON_PROOF_NODE || '';
const url = process.env.RECON_PROOF_QUEUE_URL || '';
if (process.env.NODE_ENV !== 'test' || !/^recon-proof-\d+-[a-z0-9]+$/.test(prefix) ||
    !/^[a-z][a-z0-9-]+$/.test(node) || url !== 'redis://reconciler-valkey:6379') {
  throw new Error('Reconciler lifecycle proof requires its isolated CI fixture');
}

const key = (suffix: string) => `${prefix}:${suffix}`;
const nodeKey = (suffix: string) => key(`${node}:${suffix}`);
const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));
const control = new Redis(url, { lazyConnect: true, maxRetriesPerRequest: 1, enableReadyCheck: true });
let timer: ReturnType<typeof setInterval> | null = null;
let invoked = false;
let runningTask: Promise<void> | null = null;
let observedStopTask: Promise<void> | null = null;
let fixtureStopTask: Promise<void> | null = null;
let controllerStopTask: Promise<void> | null = null;
let stopInvocations = 0;

const actual = ActivityPubDeliveryReconcilerService;
const account = { '@id': 'urn:recon-proof:account:001', webId: 'https://recon-proof.invalid/account', username: 'proof' };
const fixtureReconciler = {
  ...actual,
  settings: {
    ...actual.settings, enabled: true, baseUri: 'https://recon-proof.invalid/',
    queueServiceUrl: url, intervalMs: 60000, initialDelayMs: 600000,
    accountBatchSize: process.env.RECON_PROOF_WRAP === '1' ? 2 : 1, concurrency: 1, accountsDataset: 'proof-settings',
    accountCursorKey: key('cursor'), reconciliationLockKey: key('lease'),
    blindSnapshotPrefix: key('blind:')
  },
  methods: {
    ...actual.methods,
    // The actual service owns the lease, cursor, run action and stop lifecycle.
    // Only the RDF read/remote handoff boundary is replaced with a controlled
    // fixture, which cannot contact a third party or create real deliveries.
    async listAccountPage(_ctx: unknown, { cursor }: { cursor: string | null }) {
      await control.set(nodeKey('seen-cursor'), JSON.stringify(cursor));
      return { accounts: [account], nextCursor: account['@id'] };
    },
    async resolveLocalOutboxUri() {
      return 'https://recon-proof.invalid/account/outbox';
    },
    async listOutboxActivityPage() {
      const published = new Date().toISOString();
      return { rows: [{ activityUri: { value: 'urn:recon-proof:activity:001' }, published: { value: published } }], nextCursor: null };
    },
    async reconcileActivity() {
      await control.set(nodeKey('entered'), account['@id']);
      // Hold the actual account scan at its planner boundary. The real
      // reconcileAccount method still decides whether to admit a handoff.
      while (!(await control.get(nodeKey('allow')))) await sleep(20);
      return { activityId: 'urn:recon-proof:activity:001' };
    }
  },
  stopped(this: ThisParameterType<typeof actual.stopped>) {
    // Pass each actual stop invocation through to the service. Simultaneous
    // signals must coalesce to the same promise; only observer writes are
    // serialized here so they cannot introduce a second Redis close race.
    const draining = actual.stopped.call(this);
    stopInvocations += 1;
    if (observedStopTask && observedStopTask !== draining) throw new Error('real service did not coalesce stop');
    observedStopTask = draining;
    if (!fixtureStopTask) {
      fixtureStopTask = (async () => {
        await control.set(nodeKey('reconciler-stop-entered'), '1');
        await draining;
        await control.set(nodeKey('reconciler-stop-drained'), '1');
      })();
    }
    if (control.status !== 'ready') return fixtureStopTask;
    return control.set(nodeKey('reconciler-stop-invocations'), String(stopInvocations))
      .then(() => fixtureStopTask);
  }
};

const stub = (name: string) => ({ name });
const controller = {
  name: 'reconciler-lifecycle-control',
  dependencies: ['activitypub-delivery-reconciler'],
  async started(this: { broker: { call: (action: string, params: object, opts: object) => Promise<unknown>; stop: () => Promise<unknown> } }) {
    // Observe every actual root stop invocation without changing its result.
    // The broker's production lifecycle hook must return the same task for
    // overlapping signals, while service stopped is invoked exactly once.
    const nativeStop = this.broker.stop.bind(this.broker);
    let observedRootTask: Promise<unknown> | null = null;
    let rootInvocations = 0;
    this.broker.stop = () => {
      const task = nativeStop();
      rootInvocations += 1;
      const sameTask = !observedRootTask || observedRootTask === task;
      process.stdout.write(`RECON_PROOF_ROOT_STOP ${rootInvocations} sameTask=${sameTask}\n`);
      if (!sameTask) throw new Error('actual broker stop did not coalesce overlapping root invocations');
      observedRootTask = task;
      return task;
    };
    await control.connect();
    await control.set(nodeKey('ready'), '1');
    timer = setInterval(() => {
      if (invoked) return;
      void control.get(nodeKey('run')).then(async value => {
        if (!value || invoked) return;
        invoked = true;
        runningTask = (async () => {
          try {
            const result = await this.broker.call('activitypub-delivery-reconciler.run', {}, { timeout: 0, meta: { webId: 'system' } });
            await control.set(nodeKey('result'), JSON.stringify({ ok: true, result }));
          } catch (error) {
            await control.set(nodeKey('result'), JSON.stringify({ ok: false, error: (error as Error).message }));
          }
          const stats = await this.broker.call('activitypub-delivery-reconciler.getStats', {}, { timeout: 500 });
          await control.set(nodeKey('stats'), JSON.stringify(stats));
        })();
        await runningTask.catch(() => undefined);
      }).catch(() => undefined);
    }, 20);
  },
  stopped() {
    if (controllerStopTask) return controllerStopTask;
    if (timer) clearInterval(timer);
    controllerStopTask = (async () => {
      await control.set(nodeKey('stop-entered'), '1');
      // Keep the observer available until the actual service drain settles.
      // No synthetic delay is added in the forced test.
      while (!(await control.get(nodeKey('reconciler-stop-drained')))) await sleep(20);
      if (runningTask) await runningTask.catch(() => undefined);
      await control.set(nodeKey('stop-finished'), '1');
      await control.quit();
    })();
    return controllerStopTask;
  }
};

export const schemas: Record<string, unknown> = {
  reconciler: fixtureReconciler, controller,
  account: stub('auth.account'), actor: stub('activitypub.actor'),
  activity: {
    name: 'activitypub.activity',
    actions: { get: () => ({ id: 'urn:recon-proof:activity:001', published: new Date().toISOString() }) }
  },
  collection: stub('activitypub.collection'),
  outbox: {
    name: 'activitypub.outbox',
    actions: {
      async enqueueDeliveryHandoff(ctx: { params: { deliveryPlan: { activityId: string } } }) {
        await control.incr(key('handoff-attempts'));
        await control.sadd(key('handoff-ids'), ctx.params.deliveryPlan.activityId);
        return { accepted: true };
      }
    }
  },
  triplestore: stub('triplestore')
};
