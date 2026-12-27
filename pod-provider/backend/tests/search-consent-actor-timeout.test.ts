import type { ServiceBroker as Broker } from 'moleculer';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { ServiceBroker } = require('moleculer');
const { createPhase8Tier1Instrumentation } = require('../lib/apdm-phase8-tier1-instrumentation.mts');
const { OutboxEmitterService } = require('../services/outbox-emitter.service.mts');
const { readSearchConsentActor } = require('../utils/search-consent-actor.mts');

const ACTOR = 'https://pods.example/alice';
const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

/** The delivery observation the emitter hands the sidecar, as far as this test reads it. */
interface Observation {
  meta: { isPublicIndexable?: boolean };
}

describe('reading the author profile for search consent', () => {
  test("SemApps' false for a failed read is tried again, then unknown rather than no consent", async () => {
    const recovering = jest.fn().mockResolvedValueOnce(false).mockResolvedValue({ id: ACTOR, indexable: true });
    await expect(readSearchConsentActor(recovering, ACTOR)).resolves.toEqual({
      actor: { id: ACTOR, indexable: true },
      unavailable: false
    });
    expect(recovering).toHaveBeenCalledTimes(2);

    const failing = jest.fn().mockResolvedValue(false);
    const onUnavailable = jest.fn();
    await expect(readSearchConsentActor(failing, ACTOR, onUnavailable)).resolves.toEqual({
      actor: null,
      unavailable: true
    });
    expect(failing).toHaveBeenCalledTimes(3);
    expect(onUnavailable).toHaveBeenCalledTimes(1);
  });

  // The ADSP P2 node-loss run: with one of four Pod cells gone, a profile read took over a second. The emitter gave
  // up on it, which put timeouts in the post's trace and kept a searchable post out of search.
  test('a committed post waits for a profile that takes over a second to read', async () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'search-consent-actor-'));
    const outputPath = path.join(directory, 'trace.jsonl');
    const instrumentation = createPhase8Tier1Instrumentation({ enabled: true, recipientCount: 0, outputPath });
    const broker: Broker = new ServiceBroker({ logger: false, middlewares: [instrumentation.middleware] });
    let observed: (event: Observation) => void;
    const observation = new Promise<Observation>(resolve => {
      observed = resolve;
    });
    const read = jest.fn(async () => {
      await sleep(1300);
      return { id: ACTOR, indexable: true };
    });
    broker.createService({ name: 'ldp.resource', actions: { get: read } });
    broker.createService({
      name: 'activitypub.actor',
      actions: {
        // As SemApps' own action does for a local actor.
        async get(ctx) {
          try {
            return await ctx.call('ldp.resource.get', { resourceUri: ctx.params.actorUri });
          } catch {
            return false;
          }
        }
      }
    });
    broker.createService({
      ...OutboxEmitterService,
      dependencies: [],
      settings: { ...OutboxEmitterService.settings, remoteDeliveryMode: 'native' },
      methods: {
        ...OutboxEmitterService.methods,
        deliverObservationToSidecar: async (event: Observation) => observed(event)
      }
    });
    broker.createService({
      name: 'activitypub.outbox',
      actions: {
        async post(ctx) {
          const activity = {
            id: `${ACTOR}/activities/1`,
            type: 'Create',
            actor: ACTOR,
            to: [AS_PUBLIC],
            object: { id: `${ACTOR}/notes/1`, type: 'Note', content: 'hello' }
          };
          ctx.emit('activitypub.outbox.posted', { activity });
          // Keeps the trace open, as local delivery does.
          await observation;
          return activity;
        }
      }
    });

    try {
      await broker.start();
      await broker.call('activitypub.outbox.post', {}, { meta: { dataset: 'alice' } });
      const event = await observation;
      const trace = JSON.parse(fs.readFileSync(outputPath, 'utf8'));
      expect(trace.errors).toEqual([]);
      expect(read).toHaveBeenCalledTimes(1);
      expect(event.meta.isPublicIndexable).toBe(true);
    } finally {
      await broker.stop();
      instrumentation.dispose();
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });
});
