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
  async stopped(this: ThisParameterType<typeof actual.stopped>) {
    // Observe the actual service stop promise without replacing its behavior.
    const draining = actual.stopped.call(this);
    await control.set(nodeKey('reconciler-stop-entered'), '1');
    await draining;
    await control.set(nodeKey('reconciler-stop-drained'), '1');
  }
};

const stub = (name: string) => ({ name });
const controller = {
  name: 'reconciler-lifecycle-control',
  dependencies: ['activitypub-delivery-reconciler'],
  async started(this: { broker: { call: (action: string, params: object, opts: object) => Promise<unknown> } }) {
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
  async stopped() {
    if (timer) clearInterval(timer);
    await control.set(nodeKey('stop-entered'), '1');
    // This fixture keeps its own observer client available until the actual
    // service's drain settles. In the forced test no synthetic delay is added.
    while (!(await control.get(nodeKey('reconciler-stop-drained')))) await sleep(20);
    if (runningTask) await runningTask.catch(() => undefined);
    await control.set(nodeKey('stop-finished'), '1');
    await control.quit();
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
