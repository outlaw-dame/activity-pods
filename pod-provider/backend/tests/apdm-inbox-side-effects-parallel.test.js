'use strict';

const fs = require('fs');
const path = require('path');
const Module = require('module');

const {
  patchSideEffects,
  patchOutbox,
  MARKER,
  ENV,
  ACTION_BEFORE,
  ACTION_AFTER,
  LOOP_BEFORE,
  LOOP_AFTER,
  OUTBOX_BEFORE,
  OUTBOX_AFTER
} = require('../scripts/patch-semapps-activitypub-inbox-side-effects');

const SUBSERVICES = path.join(
  path.dirname(require.resolve('@semapps/activitypub/package.json')),
  'services',
  'activitypub',
  'subservices'
);

function loadPatchedSideEffects() {
  const file = path.join(SUBSERVICES, 'side-effects.js');
  let source = fs.readFileSync(file, 'utf8');
  if (!source.includes(MARKER)) source = patchSideEffects(source).source;
  const localModule = { exports: {} };
  // Evaluate with this test's `process` so the runtime flag is observable under Jest's sandbox.
  // eslint-disable-next-line no-new-func
  const realRequire = Module.createRequire(file);
  // @semapps/crypto pulls ESM-only key libraries; the job loop under test does not use it.
  const stubbedRequire = id => (id === '@semapps/crypto' ? { credentialsContext: [] } : realRequire(id));
  new Function('require', 'module', 'exports', 'process', source)(
    stubbedRequire,
    localModule,
    localModule.exports,
    process
  );
  return localModule.exports;
}

const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

function makeService({ failLookupFor, processorError } = {}) {
  const lookups = [];
  const order = [];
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
    async runInboxProcessor({ processor, recipientUri, dataset, activity }) {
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

function job(recipients, apdmRecipientDatasets) {
  const logs = [];
  return {
    data: {
      activity: { id: 'https://pod.example/alice/data/act/1', type: 'Create' },
      recipients,
      apdmRecipientDatasets
    },
    log: line => logs.push(line),
    logs
  };
}

const RECIPIENTS = Array.from({ length: 12 }, (_, i) => `https://pod.example/u${i}`);

describe('side-effects processInbox parallel patch', () => {
  let processJob;
  let processInboxAction;
  beforeAll(() => {
    const schema = loadPatchedSideEffects();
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
    ]) {
      if (delivery === undefined) delete process.env.APDM_LOCAL_DELIVERY_CONCURRENCY;
      else process.env.APDM_LOCAL_DELIVERY_CONCURRENCY = delivery;
      const { service, lookups, stats } = makeService();
      await processJob.call(service, job(RECIPIENTS, { [RECIPIENTS[0]]: 'known' }));
      expect(lookups).toEqual(RECIPIENTS.slice(1));
      expect(stats().maxInFlight).toBe(expectedMax);
    }
  });

  test('kill-switch and invalid values fall back to the upstream path', async () => {
    for (const value of ['off', 'false', '0', '-1', 'abc']) {
      process.env[ENV] = value;
      const { service, lookups, stats } = makeService();
      await processJob.call(service, job(RECIPIENTS.slice(0, 3), { [RECIPIENTS[0]]: 'known' }));
      expect(lookups).toEqual(RECIPIENTS.slice(0, 3));
      expect(stats().maxInFlight).toBe(1);
    }
  });

  test('the action forwards known datasets into the job only when given as an object', async () => {
    const created = [];
    const service = {
      createJob: async (queue, id, data) => {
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

  test('patches are exact, idempotent and refuse drifted sources', () => {
    // node_modules may already be patched by postinstall; recover the pinned upstream text.
    const sideEffects = fs
      .readFileSync(path.join(SUBSERVICES, 'side-effects.js'), 'utf8')
      .replace(ACTION_AFTER, () => ACTION_BEFORE)
      .replace(LOOP_AFTER, () => LOOP_BEFORE);
    const outbox = fs
      .readFileSync(path.join(SUBSERVICES, 'outbox.js'), 'utf8')
      .replace(OUTBOX_AFTER, () => OUTBOX_BEFORE);
    expect(sideEffects).not.toContain(MARKER);
    expect(outbox).not.toContain(MARKER);
    const once = patchSideEffects(sideEffects);
    expect(once.changed).toBe(true);
    expect(patchSideEffects(once.source).changed).toBe(false);
    const outboxOnce = patchOutbox(outbox);
    expect(outboxOnce.source).toContain(OUTBOX_AFTER);
    expect(patchOutbox(outboxOnce.source).changed).toBe(false);
    expect(() =>
      patchSideEffects(sideEffects.replace('for (const recipientUri of recipients) {', 'for (const r of recipients) {'))
    ).toThrow(/changed; refusing patch/u);
    expect(() => patchSideEffects(once.source.replace('apdmConcurrencyRaw', 'x'))).toThrow(/drifted/u);
    expect(() =>
      patchOutbox(outbox.replaceAll("Symbol.for('semapps-atproto.apdm.local-recipient-contexts')", 'X'))
    ).toThrow(/APDM-P7/u);
  });
});
