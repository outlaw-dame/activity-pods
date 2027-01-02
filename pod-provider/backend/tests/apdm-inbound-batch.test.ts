'use strict';

import type { Context, ServiceBroker as MoleculerBroker } from 'moleculer';

const { ServiceBroker } = require('moleculer');
const { ApdmInboundBatchService: BatchService } = require('../services/apdm-inbound-batch.service.mts');
const {
  InternalActivityPubBridgeApiService: bridge
} = require('../services/internal-activitypub-bridge-api.service.mts');

const REGISTRY = Symbol.for('semapps-atproto.apdm.merged-local-delivery');
const synchronizerFingerprint = (() => {
  const { FINGERPRINT_FN } = require('../scripts/patch-semapps-activitypub-combined-local-write.ts');
  // eslint-disable-next-line no-new-func
  return new Function(`${FINGERPRINT_FN} return apdmFingerprint;`)();
})();
// The stub services read free-form params and meta.
type Ctx = Context<any, any>;

interface InboundEntry {
  resource: Record<string, unknown>;
  fingerprint: string;
  recipients: Set<string>;
  delivered: Set<string>;
  apdmInboundRefs: number;
}

// The merged-delivery registry lives on globalThis under a registered symbol.
const registryHost = globalThis as unknown as { [REGISTRY]?: Map<string, InboundEntry> };

interface DeliveryResult {
  targetInbox: string;
  status: number;
  error?: string;
}

interface BatchOutcome {
  batched?: boolean;
  results: DeliveryResult[];
}

interface BrokerOptions {
  accounts?: Record<string, { deletedAt?: string }>;
  missing?: string[];
  batchAccounts?: boolean;
  merge?: boolean;
  combined?: boolean;
}

// Each recorded call is its name followed by the details that call logs.
type RecordedCall = [name: string, ...details: any[]];

const ACTOR = 'https://remote.example/users/carol';
const pod = (name: string) => `http://localhost:3000/${name}`;
const inbox = (name: string) => `${pod(name)}/inbox`;
const ACTIVITY = {
  '@context': 'https://www.w3.org/ns/activitystreams',
  id: 'https://remote.example/activities/1',
  type: 'Create',
  actor: ACTOR,
  object: { id: 'https://remote.example/notes/1', type: 'Note', content: 'hi' }
};

// accounts: name -> { deletedAt? } ; missing: inbox names whose collection does not exist
async function startBroker({
  accounts = {},
  missing = [],
  batchAccounts = true,
  merge = false,
  combined = true
}: BrokerOptions = {}) {
  const calls: RecordedCall[] = [];
  const broker = new ServiceBroker({ logger: false });
  broker.createService(BatchService);
  broker.createService({
    name: 'ldp.resource',
    // Like SemApps' ldp.resource before-hook: guess the dataset from the URI when none is set. Moleculer
    // merges this ctx.meta back into the caller, so a caller that does not set its own dataset per call
    // would carry the first Pod's dataset into the next call.
    hooks: {
      before: {
        '*'(ctx: Ctx) {
          if (!ctx.meta.dataset) ctx.meta.dataset = new URL(ctx.params.resourceUri).pathname.split('/')[1];
        }
      }
    },
    actions: {
      exist: (ctx: Ctx) =>
        !missing.some(name => ctx.params.resourceUri === inbox(name)) &&
        ctx.meta.dataset === new URL(ctx.params.resourceUri).pathname.split('/')[1]
    }
  });
  broker.createService({
    name: 'activitypub.collection',
    actions: {
      getOwner: (ctx: Ctx) => ctx.params.collectionUri.replace(/\/inbox$/u, ''),
      exist: () => true,
      add: (ctx: Ctx) => calls.push(['collection.add', ctx.params.collectionUri, ctx.meta.dataset])
    }
  });
  const account = (webId: string) => {
    const name = webId.split('/').pop()!;
    return accounts[name] ? { webId, username: name, ...accounts[name] } : null;
  };
  broker.createService({
    name: 'apdm.local-write',
    actions: {
      findAccountsByWebIds(ctx: Ctx) {
        calls.push(['findAccountsByWebIds', ctx.params.webIds.length]);
        if (!batchAccounts) return {};
        return Object.fromEntries(
          ctx.params.webIds.map((webId: string) => [webId, account(webId)]).filter(([, a]: [string, unknown]) => a)
        );
      },
      storeAndLink(ctx: Ctx) {
        calls.push(['storeAndLink', ctx.params.webId, ctx.params.dataset, ctx.params.collectionUris[0]]);
        return { handled: combined };
      }
    }
  });
  broker.createService({
    name: 'auth.account',
    actions: {
      findByWebId(ctx: Ctx) {
        calls.push(['findByWebId', ctx.params.webId]);
        return account(ctx.params.webId);
      }
    }
  });
  broker.createService({
    name: 'activitypub.side-effects',
    actions: {
      processInbox(ctx: Ctx) {
        calls.push(['processInbox', [...ctx.params.recipients], { ...ctx.params.apdmRecipientDatasets }]);
        const entry = registryHost[REGISTRY] && registryHost[REGISTRY].get(ctx.params.activity.id);
        // Same condition as the patched SemApps synchronizer: the entry must carry the fingerprint of the
        // exact activity being processed (FINGERPRINT_FN in the combined-local-write patch).
        if (merge && entry && entry.fingerprint === synchronizerFingerprint(ctx.params.activity)) {
          for (const recipient of ctx.params.recipients) entry.delivered.add(recipient);
        }
      }
    }
  });
  broker.createService({
    name: 'activitypub.activity',
    actions: {
      getContainerUri: (ctx: Ctx) => `${ctx.params.webId}/data/as/activity`,
      attach: (ctx: Ctx) => calls.push(['activity.attach', ctx.params.webId])
    }
  });
  broker.createService({
    name: 'ldp.remote',
    actions: { store: (ctx: Ctx) => calls.push(['remote.store', ctx.params.webId, ctx.meta.dataset]) }
  });
  broker.createService({
    name: 'activitypub.inbox',
    actions: { post: (ctx: Ctx) => calls.push(['inbox.post', ctx.params.collectionUri]) }
  });
  broker.createService({
    name: 'events-spy',
    events: { 'activitypub.inbox.received': (ctx: Ctx) => calls.push(['received', ctx.params.recipients]) }
  });
  await broker.start();
  return { broker, calls };
}

const deliver = (
  broker: MoleculerBroker,
  names: string[],
  meta: { webId: string; skipSignatureValidation?: boolean } = { webId: ACTOR, skipSignatureValidation: true }
): Promise<BatchOutcome> =>
  broker.call('apdm.inbound-batch.deliver', { collectionUris: names.map(inbox), activity: ACTIVITY }, { meta });
const named = (calls: RecordedCall[], name: string) => calls.filter(call => call[0] === name);

describe('inbound batch delivery', () => {
  const previousEnv = { ...process.env };
  afterEach(() => {
    process.env = { ...previousEnv };
    delete registryHost[REGISTRY];
  });

  test('one account lookup and one side-effects job for every inbox, one write per Pod', async () => {
    const { broker, calls } = await startBroker({ accounts: { bob: {}, alice: {}, dan: {} } });
    try {
      const { results } = await deliver(broker, ['bob', 'alice', 'dan']);
      expect(results.map(r => r.status)).toEqual([202, 202, 202]);
      expect(named(calls, 'findAccountsByWebIds')).toEqual([['findAccountsByWebIds', 3]]);
      expect(named(calls, 'findByWebId')).toHaveLength(0);
      const jobs = named(calls, 'processInbox');
      expect(jobs).toHaveLength(1);
      expect(jobs[0]![1].sort()).toEqual([pod('alice'), pod('bob'), pod('dan')]);
      expect(jobs[0]![2]).toEqual({ [pod('alice')]: 'alice', [pod('bob')]: 'bob', [pod('dan')]: 'dan' });
      expect(
        named(calls, 'storeAndLink')
          .map(c => c[2])
          .sort()
      ).toEqual(['alice', 'bob', 'dan']);
      expect(named(calls, 'storeAndLink').every(([, webId, , collection]) => collection === `${webId}/inbox`)).toBe(
        true
      );
      await new Promise(resolve => setTimeout(resolve, 10));
      expect(
        named(calls, 'received')
          .map(c => c[1][0])
          .sort()
      ).toEqual([pod('alice'), pod('bob'), pod('dan')]);
      expect(registryHost[REGISTRY]!.has(ACTIVITY.id)).toBe(false);
    } finally {
      await broker.stop();
    }
  });

  test('each inbox is checked in its own dataset, however many inboxes the batch has', async () => {
    const names = Array.from({ length: 40 }, (_, i) => `user${i}`);
    const { broker, calls } = await startBroker({ accounts: Object.fromEntries(names.map(name => [name, {}])) });
    try {
      const { results } = await deliver(broker, names);
      expect(results.filter(r => r.status !== 202)).toEqual([]);
      expect(named(calls, 'processInbox')[0]![1]).toHaveLength(40);
      expect(named(calls, 'storeAndLink')).toHaveLength(40);
    } finally {
      await broker.stop();
    }
  });

  test('each inbox gets inbox.post outcomes: missing inbox 404, deleted account 410, unknown account 404', async () => {
    const { broker, calls } = await startBroker({
      accounts: { bob: {}, gone: { deletedAt: '2026-12-01' } },
      missing: ['nope']
    });
    try {
      const { results } = await deliver(broker, ['bob', 'nope', 'gone', 'stranger']);
      expect(Object.fromEntries(results.map(r => [r.targetInbox.split('/')[3], r.status]))).toEqual({
        bob: 202,
        nope: 404,
        gone: 410,
        stranger: 404
      });
      expect(named(calls, 'processInbox')[0]![1]).toEqual([pod('bob')]);
      expect(named(calls, 'storeAndLink')).toHaveLength(1);
    } finally {
      await broker.stop();
    }
  });

  test('accounts the batched lookup does not resolve are looked up one by one', async () => {
    const { broker, calls } = await startBroker({ accounts: { bob: {}, alice: {} }, batchAccounts: false });
    try {
      const { results } = await deliver(broker, ['bob', 'alice']);
      expect(results.map(r => r.status)).toEqual([202, 202]);
      expect(named(calls, 'findByWebId')).toHaveLength(2);
    } finally {
      await broker.stop();
    }
  });

  test('a Create stored with its object by the synchronizer is not written again', async () => {
    const { broker, calls } = await startBroker({ accounts: { bob: {}, alice: {} }, merge: true });
    try {
      await deliver(broker, ['bob', 'alice']);
      expect(named(calls, 'storeAndLink')).toHaveLength(0);
      expect(named(calls, 'remote.store')).toHaveLength(0);
    } finally {
      await broker.stop();
    }
  });

  test('an inbound entry for another body with the same id is never joined', async () => {
    // The sender chooses the id: an entry left by another delivery of a different body must not be shared.
    const foreign: InboundEntry = {
      resource: { id: ACTIVITY.id, type: 'Create' },
      fingerprint: synchronizerFingerprint({ ...ACTIVITY, object: { ...ACTIVITY.object, content: 'other body' } }),
      recipients: new Set(),
      delivered: new Set(),
      apdmInboundRefs: 1
    };
    registryHost[REGISTRY] = new Map([[ACTIVITY.id, foreign]]);
    const { broker, calls } = await startBroker({ accounts: { bob: {} }, merge: true });
    try {
      await deliver(broker, ['bob']);
      expect(foreign.recipients.size).toBe(0);
      expect(foreign.apdmInboundRefs).toBe(1);
      expect(named(calls, 'storeAndLink')).toHaveLength(1);
    } finally {
      await broker.stop();
    }
  });

  test('when the combined write declines, the upstream steps run in that Pod', async () => {
    const { broker, calls } = await startBroker({ accounts: { bob: {} }, combined: false });
    try {
      await deliver(broker, ['bob']);
      expect(calls.filter(c => ['remote.store', 'activity.attach', 'collection.add'].includes(c[0]))).toEqual([
        ['remote.store', pod('bob'), 'bob'],
        ['activity.attach', pod('bob')],
        ['collection.add', inbox('bob'), 'bob']
      ]);
    } finally {
      await broker.stop();
    }
  });

  test('APDM_INBOUND_COMBINED_WRITE=false stores batched copies with the upstream steps', async () => {
    process.env.APDM_INBOUND_COMBINED_WRITE = 'false';
    const { broker, calls } = await startBroker({ accounts: { bob: {}, alice: {} }, merge: true });
    try {
      const { results } = await deliver(broker, ['bob', 'alice']);
      expect(results.map(r => r.status)).toEqual([202, 202]);
      expect(named(calls, 'processInbox')).toHaveLength(1);
      expect(named(calls, 'storeAndLink')).toHaveLength(0);
      expect(named(calls, 'remote.store')).toHaveLength(2);
      expect(named(calls, 'activity.attach')).toHaveLength(2);
      expect(named(calls, 'collection.add')).toHaveLength(2);
    } finally {
      await broker.stop();
    }
  });

  test('the kill switch hands each inbox to activitypub.inbox.post', async () => {
    process.env.APDM_INBOUND_BATCH = 'false';
    const { broker, calls } = await startBroker({ accounts: { bob: {}, alice: {} } });
    try {
      const { batched, results } = await deliver(broker, ['bob', 'alice']);
      expect(batched).toBe(false);
      expect(results.map(r => r.status)).toEqual([202, 202]);
      expect(named(calls, 'inbox.post').map(c => c[1])).toEqual([inbox('bob'), inbox('alice')]);
      expect(named(calls, 'processInbox')).toHaveLength(0);
    } finally {
      await broker.stop();
    }
  });

  test('refuses an unverified actor or an actor other than the activity actor', async () => {
    const { broker } = await startBroker({ accounts: { bob: {} } });
    try {
      await expect(deliver(broker, ['bob'], { webId: ACTOR })).rejects.toThrow('verified actor');
      await expect(
        deliver(broker, ['bob'], { webId: 'https://other.example/x', skipSignatureValidation: true })
      ).rejects.toThrow('Activity actor');
    } finally {
      await broker.stop();
    }
  });
});

describe('bridge receiveInbound with targetInboxes', () => {
  function service() {
    return {
      settings: { maxActivityBytes: 262144, localInboxOrigins: 'http://localhost:3000' },
      logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() },
      ...bridge.methods
    };
  }
  const params = (extra: Record<string, unknown>) => ({
    activity: ACTIVITY,
    verifiedActorUri: ACTOR,
    receivedAt: Date.now(),
    remoteIp: '203.0.113.10',
    ...extra
  });

  test('answers each inbox, keyed by the URL as sent; untrusted URLs get 400 without a call', async () => {
    const ctx = {
      params: params({ targetInboxes: [inbox('bob'), 'https://evil.example/inbox', inbox('alice')] }),
      meta: {} as Record<string, unknown>,
      call: jest.fn().mockResolvedValue({
        results: [
          { targetInbox: inbox('bob'), status: 202 },
          { targetInbox: inbox('alice'), status: 410, error: 'gone' }
        ]
      })
    };
    const result = await bridge.actions.receiveInbound.handler.call(service(), ctx);
    expect(ctx.meta.$statusCode).toBe(200);
    expect(ctx.call).toHaveBeenCalledWith(
      'apdm.inbound-batch.deliver',
      { collectionUris: [inbox('bob'), inbox('alice')], activity: ACTIVITY },
      { meta: { webId: ACTOR, skipSignatureValidation: true } }
    );
    expect(result.batch).toBe(true);
    expect(result.success).toBe(false);
    expect(Object.fromEntries(result.results.map((r: DeliveryResult) => [r.targetInbox, r.status]))).toEqual({
      'https://evil.example/inbox': 400,
      [inbox('bob')]: 202,
      [inbox('alice')]: 410
    });
  });

  test('a failed batch call fails every trusted inbox with its status', async () => {
    const error = Object.assign(new Error('boom'), { code: 503 });
    const ctx = {
      params: params({ targetInboxes: [inbox('bob')] }),
      meta: {} as Record<string, unknown>,
      call: jest.fn().mockRejectedValue(error)
    };
    const result = await bridge.actions.receiveInbound.handler.call(service(), ctx);
    expect(result.results).toEqual([{ targetInbox: inbox('bob'), status: 503, error: 'boom' }]);
  });

  test('rejects an empty or oversized list', async () => {
    for (const targetInboxes of [[], new Array(1001).fill(inbox('bob'))]) {
      const ctx = { params: params({ targetInboxes }), meta: {} as Record<string, unknown>, call: jest.fn() };
      const result = await bridge.actions.receiveInbound.handler.call(service(), ctx);
      expect(ctx.meta.$statusCode).toBe(400);
      expect(result.error).toBe('invalid_request');
    }
  });
});
