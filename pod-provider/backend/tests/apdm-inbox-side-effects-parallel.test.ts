'use strict';

jest.mock('@semapps/crypto', () => ({ credentialsContext: [] }));

const {
  patchSideEffects,
  patchOutbox,
  MARKER,
  ENV,
  OUTBOX_AFTER,
  OUTBOX_RECIPIENT_AFTER
} = require('../scripts/patch-semapps-activitypub-inbox-side-effects.ts');
const { patchOutboxSource } = require('../scripts/patch-semapps-activitypub-local-delivery.ts');
const { patchPhase9OutboxSource } = require('../scripts/patch-semapps-activitypub-local-delivery-phase9.ts');
const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch.ts');
const {
  pristine,
  patchedChain,
  loadPatchedModule,
  createOutboxHarness,
  callsTo
} = require('./support/apdm-semapps-1.3.6');

const delay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

interface ServiceOptions {
  failLookupFor?: string;
  processorError?: string;
}

interface InboxProcessorRun {
  processor: { key: string };
  recipientUri: string;
  dataset: string;
  activity: unknown;
}

type InboxJob = ReturnType<typeof job>;
type InboxHandler = (ctx: { params: Record<string, unknown> }) => Promise<unknown>;

function makeService({ failLookupFor, processorError }: ServiceOptions = {}) {
  const lookups: string[] = [];
  const order: string[] = [];
  let inFlight = 0;
  let maxInFlight = 0;
  const processors = ['a', 'b', 'c'].map(key => ({ key, actionName: `p.${key}`, boxTypes: ['inbox'], matcher: '*' }));
  processors.push({ key: 'outboxOnly', actionName: 'p.o', boxTypes: ['outbox'], matcher: '*' });
  const active = new Map();
  const service = {
    settings: { podProvider: true },
    processors,
    logger: { info() {}, warn() {}, error() {} },
    broker: {
      call: jest.fn(async (name, params) => {
        if (name !== 'auth.account.findDatasetByWebId') throw new Error(`unexpected ${name}`);
        lookups.push(params.webId);
        await delay(1);
        if (params.webId === failLookupFor) throw new Error('accounts dataset unavailable');
        return `ds:${params.webId}`;
      })
    },
    async runInboxProcessor({ processor, recipientUri, dataset, activity }: InboxProcessorRun) {
      if (!active.has(recipientUri)) {
        active.set(recipientUri, 0);
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
      }
      order.push(`${recipientUri}:${processor.key}:${dataset}`);
      await delay(2);
      active.set(recipientUri, active.get(recipientUri) + 1);
      if (active.get(recipientUri) === 3) inFlight -= 1;
      if (processorError && processor.key === 'b' && recipientUri === processorError) {
        return { match: true, error: new Error('handler failed'), dereferencedActivity: activity };
      }
      return { match: true, result: 'ok', dereferencedActivity: activity };
    }
  };
  return { service, lookups, order, stats: () => ({ maxInFlight }) };
}

function job(recipients: string[], apdmRecipientDatasets?: Record<string, string>) {
  const logs: string[] = [];
  return {
    data: {
      activity: { id: 'https://pod.example/alice/data/act/1', type: 'Create' },
      recipients,
      apdmRecipientDatasets
    },
    log: (line: string) => logs.push(line),
    logs
  };
}

const RECIPIENTS = Array.from({ length: 12 }, (_, i) => `https://pod.example/u${i}`);

describe('side-effects processInbox parallel patch', () => {
  let processJob: (job: InboxJob) => Promise<unknown>;
  // SemApps declares the action either as a bare handler or as { handler }.
  let processInboxAction: InboxHandler & { handler?: InboxHandler };
  beforeAll(() => {
    const schema = loadPatchedModule('sideEffects', patchedChain().sideEffects);
    processJob = schema.queues.processInbox.process;
    processInboxAction = schema.actions.processInbox;
  });
  afterEach(() => {
    delete process.env[ENV];
    delete process.env.APDM_LOCAL_DELIVERY_CONCURRENCY;
  });

  test('kill switch (off) keeps the upstream serial loop and per-recipient lookups', async () => {
    process.env[ENV] = 'off';
    const { service, lookups, order, stats } = makeService();
    const known = Object.fromEntries(RECIPIENTS.map(uri => [uri, `known:${uri}`]));
    await expect(processJob.call(service, job(RECIPIENTS, known))).resolves.toMatchObject({
      executionTime: expect.any(String)
    });
    expect(lookups).toEqual(RECIPIENTS);
    expect(stats().maxInFlight).toBe(1);
    expect(order).toEqual(RECIPIENTS.flatMap(uri => ['a', 'b', 'c'].map(key => `${uri}:${key}:ds:${uri}`)));
  });

  test('bounded concurrency, known datasets reused, unknown ones looked up, processor order kept', async () => {
    process.env[ENV] = '4';
    const { service, lookups, order, stats } = makeService();
    const known = Object.fromEntries(RECIPIENTS.slice(1).map(uri => [uri, `known:${uri}`]));
    const theJob = job(RECIPIENTS, known);
    await processJob.call(service, theJob);
    expect(lookups).toEqual([RECIPIENTS[0]]);
    expect(stats().maxInFlight).toBeGreaterThan(1);
    expect(stats().maxInFlight).toBeLessThanOrEqual(4);
    for (const uri of RECIPIENTS) {
      const expectedDataset = uri === RECIPIENTS[0] ? `ds:${uri}` : `known:${uri}`;
      expect(order.filter(line => line.startsWith(`${uri}:`))).toEqual(
        ['a', 'b', 'c'].map(key => `${uri}:${key}:${expectedDataset}`)
      );
    }
    expect(theJob.logs.filter(line => line.startsWith('SUCCESS'))).toHaveLength(RECIPIENTS.length * 3);
  });

  test('processor errors are still collected and reported once all recipients ran', async () => {
    process.env[ENV] = '4';
    const { service, order } = makeService({ processorError: RECIPIENTS[2] });
    await expect(processJob.call(service, job(RECIPIENTS))).rejects.toThrow(/Error with the processor\(s\) b/u);
    expect(order).toHaveLength(RECIPIENTS.length * 3);
  });

  test('an unexpected exception stops new recipients, waits for in-flight ones and is rethrown', async () => {
    process.env[ENV] = '2';
    const { service, lookups } = makeService({ failLookupFor: RECIPIENTS[1] });
    const consoleError = jest.spyOn(console, 'error').mockImplementation(() => {});
    await expect(processJob.call(service, job(RECIPIENTS))).rejects.toThrow('accounts dataset unavailable');
    consoleError.mockRestore();
    expect(lookups.length).toBeLessThan(RECIPIENTS.length);
  });

  test('on by default, bounded like inbox delivery', async () => {
    for (const [delivery, expectedMax] of [
      [undefined, 4],
      ['2', 2],
      ['1', 1]
    ] as const) {
      if (delivery === undefined) delete process.env.APDM_LOCAL_DELIVERY_CONCURRENCY;
      else process.env.APDM_LOCAL_DELIVERY_CONCURRENCY = delivery;
      const { service, lookups, stats } = makeService();
      await processJob.call(service, job(RECIPIENTS, { [RECIPIENTS[0]!]: 'known' }));
      expect(lookups).toEqual(RECIPIENTS.slice(1));
      expect(stats().maxInFlight).toBe(expectedMax);
    }
  });

  test('kill-switch and invalid values fall back to the upstream path', async () => {
    for (const value of ['off', 'false', '0', '-1', 'abc']) {
      process.env[ENV] = value;
      const { service, lookups, stats } = makeService();
      await processJob.call(service, job(RECIPIENTS.slice(0, 3), { [RECIPIENTS[0]!]: 'known' }));
      expect(lookups).toEqual(RECIPIENTS.slice(0, 3));
      expect(stats().maxInFlight).toBe(1);
    }
  });

  test('the action forwards known datasets into the job only when given as an object', async () => {
    const created: unknown[] = [];
    const service = {
      createJob: async (queue: string, id: string, data: unknown) => {
        created.push(data);
        return { finished: async () => undefined };
      }
    };
    const handler = processInboxAction.handler || processInboxAction;
    await handler.call(service, {
      params: { activity: { id: 'x' }, recipients: ['r'], apdmRecipientDatasets: { r: 'd' } }
    });
    await handler.call(service, {
      params: { activity: { id: 'x' }, recipients: ['r'], apdmRecipientDatasets: ['bad'] }
    });
    await handler.call(service, { params: { activity: { id: 'x' }, recipients: ['r'] } });
    expect(created).toEqual([
      { activity: { id: 'x' }, recipients: ['r'], apdmRecipientDatasets: { r: 'd' } },
      { activity: { id: 'x' }, recipients: ['r'] },
      { activity: { id: 'x' }, recipients: ['r'] }
    ]);
  });

  test('outbox hands the localPost job dataset to processInbox unless the kill switch is set', async () => {
    const outbox = loadPatchedModule('outbox', patchedChain().outbox);
    const bob = 'https://pod.example/bob';
    for (const [value, expected] of [
      [undefined, { [bob]: 'bob' }],
      ['3', { [bob]: 'bob' }],
      ['off', undefined]
    ] as const) {
      if (value === undefined) delete process.env[ENV];
      else process.env[ENV] = value;
      const { service, calls } = createOutboxHarness(outbox);
      await service.localPostToRecipient(
        bob,
        { id: 'https://pod.example/alice/data/act/1', actor: 'https://pod.example/alice' },
        'bob'
      );
      const [call] = callsTo(calls, 'activitypub.side-effects.processInbox');
      expect(call.params.recipients).toEqual([bob]);
      expect(call.params.apdmRecipientDatasets).toEqual(expected);
    }
  });

  test('patches are exact, idempotent, valid ES modules and refuse drifted sources', () => {
    const sideEffects = pristine('sideEffects');
    const outbox = patchPhase9OutboxSource(patchOutboxSource(pristine('outbox')).source).source;
    expect(sideEffects).not.toContain(MARKER);
    const once = patchSideEffects(sideEffects);
    expect(once.changed).toBe(true);
    expect(() => assertModuleSyntax(once.source, 'test')).not.toThrow();
    expect(patchSideEffects(once.source).changed).toBe(false);
    const outboxOnce = patchOutbox(outbox);
    expect(outboxOnce.source).toContain(OUTBOX_AFTER);
    expect(outboxOnce.source).toContain(OUTBOX_RECIPIENT_AFTER);
    expect(() => assertModuleSyntax(outboxOnce.source, 'test')).not.toThrow();
    expect(patchOutbox(outboxOnce.source).changed).toBe(false);
    expect(patchOutbox(patchedChain().outbox).changed).toBe(false);
    expect(() =>
      patchSideEffects(sideEffects.replace('for (const recipientUri of recipients) {', 'for (const r of recipients) {'))
    ).toThrow(/changed; refusing patch/u);
    expect(() => patchSideEffects(once.source.replace('apdmConcurrencyRaw', 'x'))).toThrow(/drifted/u);
    expect(() => patchOutbox(pristine('outbox'))).toThrow(/APDM-P7/u);
  });
});
