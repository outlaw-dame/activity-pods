'use strict';

const fs: typeof import('fs') = require('fs');
const os: typeof import('os') = require('os');
const path: typeof import('path') = require('path');

const { createFanoutCallPathProfile, joinPath, safeShapeText } = require('../lib/apdm-fanout-call-path-profile.mts');

const OBSERVER_KEY = Symbol.for('semapps-atproto.apdm-p8.local-delivery-observer');
// The profile installs its local-delivery observer on globalThis under OBSERVER_KEY while enabled.
const observerSlots = globalThis as unknown as Record<symbol, ((phase: string, activity: unknown) => void) | undefined>;

// The Moleculer context fields the profile reads; params are whatever each fake action receives.
interface TestContext {
  id: string;
  parentID?: string;
  requestID?: string;
  params: any;
}
type TestHandler = (ctx: TestContext) => Promise<unknown>;

// One JSON line of the profile's output.
interface ProfileRecord {
  actions: { path: string; count: number }[];
  queries: { operation: string; path: string; count: number; errorCount?: number }[];
  [field: string]: unknown;
}

function tempOutput() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'apdm-fanout-profile-'));
  return path.join(directory, 'profile.jsonl');
}

function readRecords(outputPath: string): ProfileRecord[] {
  return fs
    .readFileSync(outputPath, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(line => JSON.parse(line));
}

describe('APDM local fan-out call-path profile', () => {
  test('is a no-op when disabled', () => {
    const profile = createFanoutCallPathProfile({ enabled: false });
    expect(profile.middleware).toBeNull();
    expect(observerSlots[OBSERVER_KEY]).toBeUndefined();
  });

  test('bounds path depth from the root side', () => {
    expect(joinPath('', 'a', 3)).toBe('a');
    expect(joinPath('a>b', 'c', 3)).toBe('a>b>c');
    expect(joinPath('a>b>c', 'd', 3)).toBe('…>c>d');
  });

  test('shape text contains no IRIs, literals or angle brackets', () => {
    const text = safeShapeText(
      'SELECT ?s WHERE { <https://pod.example/alice/inbox> <http://www.w3.org/ns/ldp#contains> ?s . FILTER(?x = "secret") }'
    );
    expect(text).not.toMatch(/https?:/u);
    expect(text).not.toMatch(/[<>]/u);
    expect(text).not.toMatch(/secret/u);
    expect(text).toMatch(/^SELECT/u);
  });

  test('records full action paths across detached local delivery without touching contexts', async () => {
    const outputPath = tempOutput();
    const profile = createFanoutCallPathProfile({ enabled: true, outputPath, recipientCount: 2, variant: 'unit' });
    const wrap = (name: string, handler: TestHandler): TestHandler => profile.middleware.localAction(handler, { name });

    const query = wrap('triplestore.query', async ctx => ({ ok: ctx.params.query.length }));
    const update = wrap('triplestore.update', async () => true);
    // SemApps adapter-style broker.call: no parentID/caller metadata.
    const resourceGet = wrap('ldp.resource.get', async () =>
      query({ id: `q-${Math.random()}`, params: { query: 'SELECT ?p WHERE { <https://a.example/x> ?p ?o }' } })
    );
    const collectionAdd = wrap('activitypub.collection.add', async ctx => {
      await resourceGet({ id: `${ctx.id}-get`, parentID: ctx.id, params: {} });
      await update({
        id: `${ctx.id}-upd`,
        parentID: ctx.id,
        params: { query: 'INSERT DATA { <https://a.example/x> <https://a.example/p> "v" }' }
      });
      return true;
    });

    const deliveryDone: Promise<void>[] = [];
    const root = wrap('activitypub.outbox.post', async ctx => {
      const observer = observerSlots[OBSERVER_KEY]!;
      observer('start', {});
      // detached, like SemApps localPost
      const detached = (async () => {
        await Promise.all(
          ['r1', 'r2'].map(recipient => collectionAdd({ id: `${recipient}-add`, parentID: ctx.id, params: {} }))
        );
        observer('finish', {});
      })();
      deliveryDone.push(detached);
      return { id: 'activity' };
    });

    const params = { activity: 'unchanged' };
    const result = await root({ id: 'root', requestID: 'req', params });
    expect(result).toEqual({ id: 'activity' });
    await Promise.all(deliveryDone);
    profile.dispose();

    const [record] = readRecords(outputPath) as [ProfileRecord];
    expect(params).toEqual({ activity: 'unchanged' });
    expect(record.variant).toBe('unit');
    expect(record.recipientCount).toBe(2);
    expect(record.totalTriplestoreCalls).toBe(4);
    expect(record.droppedPaths).toBe(0);
    const byPath = Object.fromEntries(record.actions.map(entry => [entry.path, entry.count]));
    expect(byPath['activitypub.outbox.post']).toBe(1);
    expect(byPath['activitypub.outbox.post>activitypub.collection.add']).toBe(2);
    expect(byPath['activitypub.outbox.post>activitypub.collection.add>ldp.resource.get>triplestore.query']).toBe(2);
    expect(byPath['activitypub.outbox.post>activitypub.collection.add>triplestore.update']).toBe(2);
    const selects = record.queries.find(entry => entry.operation === 'select');
    expect(selects).toMatchObject({
      count: 2,
      path: 'activitypub.outbox.post>activitypub.collection.add>ldp.resource.get>triplestore.query'
    });
    const artifact = fs.readFileSync(outputPath, 'utf8');
    expect(artifact).not.toMatch(/https?:/u);
    expect(artifact).not.toMatch(/"v"/u);
    expect(observerSlots[OBSERVER_KEY]).toBeUndefined();
  });

  test('does not record actions outside an outbox.post trace', async () => {
    const outputPath = tempOutput();
    const profile = createFanoutCallPathProfile({ enabled: true, outputPath });
    const query = profile.middleware.localAction(async () => 'r', { name: 'triplestore.query' });
    await expect(query({ id: 'x', params: { query: 'ASK {}' } })).resolves.toBe('r');
    profile.dispose();
    expect(fs.existsSync(outputPath)).toBe(false);
  });

  test('propagates handler errors unchanged and still finalizes', async () => {
    const outputPath = tempOutput();
    const profile = createFanoutCallPathProfile({ enabled: true, outputPath });
    const failing = profile.middleware.localAction(
      async () => {
        throw new Error('boom');
      },
      { name: 'triplestore.update' }
    );
    const root = profile.middleware.localAction(
      async (ctx: TestContext) => {
        await failing({ id: 'f', parentID: ctx.id, params: { query: 'DELETE WHERE { ?s ?p ?o }' } }).catch(() => {});
        throw new Error('root failure');
      },
      { name: 'activitypub.outbox.post' }
    );
    await expect(root({ id: 'root', params: {} })).rejects.toThrow('root failure');
    profile.dispose();
    const [record] = readRecords(outputPath) as [ProfileRecord];
    const updateEntry = record.queries.find(entry => entry.operation === 'delete');
    expect(updateEntry).toMatchObject({ count: 1, errorCount: 1 });
  });
  test('attributes work done in a side-effects queue job to the enqueuing action', async () => {
    const outputPath = tempOutput();
    const profile = createFanoutCallPathProfile({ enabled: true, outputPath });
    const wrap = (name: string, handler: TestHandler): TestHandler => profile.middleware.localAction(handler, { name });
    const lookup = wrap('auth.account.findDatasetByWebId', async () => 'alice');

    // A Bull-style queue: the job runs later, outside the enqueuing async context.
    let pendingJob: { data: { recipients: string[] }; resolve: (value: unknown) => void } | undefined;
    const schema = {
      name: 'activitypub.side-effects',
      queues: {
        processInbox: {
          name: '*',
          concurrency: 5,
          async process(
            this: { marker?: string } | undefined,
            job: { data: { recipients: string[] } }
          ): Promise<{ ok: boolean; self: string | undefined }> {
            for (const recipient of job.data.recipients) await lookup({ id: `l-${recipient}`, params: {} });
            return { ok: true, self: this && this.marker };
          }
        }
      }
    };
    profile.middleware.serviceCreating({}, schema);
    const service = { marker: 'svc' };
    const processInbox = wrap(
      'activitypub.side-effects.processInbox',
      ctx =>
        new Promise(resolve => {
          pendingJob = { data: ctx.params, resolve };
        })
    );
    const root = wrap('activitypub.outbox.post', async ctx => {
      const done = processInbox({
        id: 'pi',
        parentID: ctx.id,
        params: { activity: { id: 'act-1' }, recipients: ['a', 'b'] }
      });
      return done;
    });

    const rootPromise = root({ id: 'root', params: {} });
    await new Promise(resolve => setImmediate(resolve));
    // Run the job from a fresh async context, as Bull does.
    const jobResult = await new Promise(resolve =>
      setImmediate(() => resolve(schema.queues.processInbox.process.call(service, { data: pendingJob!.data })))
    );
    expect(jobResult).toEqual({ ok: true, self: 'svc' });
    pendingJob!.resolve(jobResult);
    await rootPromise;
    profile.dispose();

    const [record] = readRecords(outputPath) as [ProfileRecord];
    const byPath = Object.fromEntries(record.actions.map(entry => [entry.path, entry.count]));
    expect(byPath['activitypub.outbox.post>activitypub.side-effects.processInbox>job:processInbox']).toBe(1);
    expect(
      byPath[
        'activitypub.outbox.post>activitypub.side-effects.processInbox>job:processInbox>auth.account.findDatasetByWebId'
      ]
    ).toBe(2);
  });
});
