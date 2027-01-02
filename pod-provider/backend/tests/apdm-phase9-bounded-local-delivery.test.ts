'use strict';

const fs = require('fs');
const path = require('path');
const { patchOutboxSource, locateOutboxSource } = require('../scripts/patch-semapps-activitypub-local-delivery.ts');
const {
  PHASE9_CONCURRENCY_MARKER,
  PHASE9_C4_DEFAULT_MARKER,
  PHASE9_JOB_CONCURRENCY_MARKER,
  LOCAL_DELIVERY_CONCURRENCY_ENV,
  DEFAULT_LOCAL_DELIVERY_CONCURRENCY,
  INVALID_LOCAL_DELIVERY_CONCURRENCY_FALLBACK,
  MAX_LOCAL_DELIVERY_CONCURRENCY,
  MAX_LOCAL_DELIVERY_JOB_CONCURRENCY,
  PROMOTED_PHASE9_CONCURRENCY_BLOCK,
  JOB_CONCURRENCY_AFTER,
  resolveLocalDeliveryConcurrency,
  resolveLocalDeliveryJobConcurrency,
  patchPhase9OutboxSource
} = require('../scripts/patch-semapps-activitypub-local-delivery-phase9.ts');
const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch.ts');
const { pristine, patchedChain, loadPatchedModule } = require('./support/apdm-semapps-1.3.6');

// The part of the patched SemApps outbox service schema these tests use.
interface OutboxSchema {
  methods: Record<string, (...args: any[]) => unknown>;
  queues: { localPost: { concurrency: number } };
}

interface OutboxMethods {
  localPost(recipients: string[], activity: unknown): Promise<{ success: string[]; failures: string[] }>;
}

interface HarnessOptions {
  failFor?: (uri: string) => boolean;
  slow?: (uri: string) => boolean;
}

function createActivity(id: string) {
  return {
    id: `https://pod.example/activities/${id}`,
    type: 'Create',
    actor: 'https://pod.example/sender',
    object: `https://pod.example/objects/${id}`
  };
}

const delay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

function createConcurrencyHarness(
  outbox: OutboxSchema,
  { failFor = () => false, slow = () => false }: HarnessOptions = {}
) {
  let active = 0;
  let maximum = 0;
  const starts: string[] = [];
  const service = {
    settings: { podProvider: true },
    logger: { info() {}, error: jest.fn(), warn: jest.fn() },
    broker: {
      call: jest.fn(async (action, params) => {
        if (action === 'auth.account.findByWebId') return { username: params.webId.split('/').pop() };
        if (action === 'activitypub.actor.getCollectionUri') {
          active += 1;
          maximum = Math.max(maximum, active);
          starts.push(params.actorUri);
          await delay(slow(params.actorUri) ? 12 : failFor(params.actorUri) ? 1 : 8);
          active -= 1;
          if (failFor(params.actorUri)) throw new Error('injected recipient failure');
          return `${params.actorUri}/inbox`;
        }
        return undefined;
      }),
      emit: jest.fn(),
      getLocalService: () => undefined
    }
  };
  for (const [name, fn] of Object.entries(outbox.methods))
    (service as Record<string, unknown>)[name] = fn.bind(service);
  // The loop above copies the outbox methods, localPost among them, onto the service.
  return { service: service as typeof service & OutboxMethods, starts, maximum: () => maximum };
}

describe('APDM Phase 9 bounded local delivery concurrency (SemApps 1.3.6)', () => {
  let outbox: OutboxSchema;
  beforeAll(() => {
    outbox = loadPatchedModule('outbox', patchedChain().outbox);
  });
  afterEach(() => {
    delete process.env[LOCAL_DELIVERY_CONCURRENCY_ENV];
  });

  test('unset configuration uses measured c4 while invalid explicit values fail safe to serial one', () => {
    expect(DEFAULT_LOCAL_DELIVERY_CONCURRENCY).toBe(4);
    expect(INVALID_LOCAL_DELIVERY_CONCURRENCY_FALLBACK).toBe(1);
    for (const resolve of [resolveLocalDeliveryConcurrency, resolveLocalDeliveryJobConcurrency]) {
      expect(resolve(undefined)).toBe(4);
      expect(resolve('')).toBe(4);
      expect(resolve('1')).toBe(1);
      expect(resolve('3')).toBe(3);
      for (const invalid of ['0', '-1', '1.5', ' 4', 'four', '01']) expect(resolve(invalid)).toBe(1);
    }
    expect(resolveLocalDeliveryConcurrency('999')).toBe(MAX_LOCAL_DELIVERY_CONCURRENCY);
    expect(resolveLocalDeliveryJobConcurrency('999')).toBe(MAX_LOCAL_DELIVERY_JOB_CONCURRENCY);
    expect(MAX_LOCAL_DELIVERY_JOB_CONCURRENCY).toBe(4);
  });

  test('fresh patch layers on the reviewed Phase 7/8 source and embeds the c4 markers', () => {
    expect(() => patchPhase9OutboxSource(pristine('outbox'))).toThrow(/predecessor marker/u);
    const phase7 = patchOutboxSource(pristine('outbox')).source;
    const once = patchPhase9OutboxSource(phase7);
    expect(once.changed).toBe(true);
    expect(() => assertModuleSyntax(once.source, 'test')).not.toThrow();
    for (const marker of [PHASE9_CONCURRENCY_MARKER, PHASE9_C4_DEFAULT_MARKER, PHASE9_JOB_CONCURRENCY_MARKER]) {
      expect(once.source.split(marker)).toHaveLength(2);
    }
    expect(once.source).toContain(PROMOTED_PHASE9_CONCURRENCY_BLOCK);
    expect(once.source).toContain(JOB_CONCURRENCY_AFTER);
    expect(once.source).not.toContain('concurrency: 1,');
    expect(patchPhase9OutboxSource(once.source)).toEqual({ source: once.source, changed: false });
  });

  test('production image supplies both patchers before dependency installation', () => {
    const dockerfile = fs.readFileSync(path.resolve(__dirname, '../../docker/backend.dockerfile'), 'utf8');
    const p7 = dockerfile.indexOf('ADD backend/scripts/patch-semapps-activitypub-local-delivery.ts');
    const p9 = dockerfile.indexOf('ADD backend/scripts/patch-semapps-activitypub-local-delivery-phase9.ts');
    const install = dockerfile.indexOf('RUN yarn install --frozen-lockfile --non-interactive && yarn cache clean');
    expect(p7).toBeGreaterThan(-1);
    expect(p9).toBeGreaterThan(p7);
    expect(install).toBeGreaterThan(p9);
  });

  test('localPost job queue concurrency follows the environment when the service is created', () => {
    for (const [configured, expected] of [
      [undefined, 4],
      ['', 4],
      ['1', 1],
      ['2', 2],
      ['9', 4],
      ['broken', 1]
    ] as const) {
      if (configured === undefined) delete process.env[LOCAL_DELIVERY_CONCURRENCY_ENV];
      else process.env[LOCAL_DELIVERY_CONCURRENCY_ENV] = configured;
      expect(outbox.queues.localPost.concurrency).toBe(expected);
    }
  });

  test('direct localPost: configured concurrency is a real in-flight ceiling', async () => {
    process.env[LOCAL_DELIVERY_CONCURRENCY_ENV] = '3';
    const recipients = Array.from({ length: 12 }, (_, i) => `https://pod.example/user-${i}`);
    const harness = createConcurrencyHarness(outbox);
    await expect(harness.service.localPost(recipients, createActivity('bounded'))).resolves.toEqual({
      success: recipients,
      failures: []
    });
    expect(harness.maximum()).toBe(3);
  });

  test('direct localPost: unset environment applies concurrency four', async () => {
    const recipients = Array.from({ length: 8 }, (_, i) => `https://pod.example/default-${i}`);
    const harness = createConcurrencyHarness(outbox);
    await harness.service.localPost(recipients, createActivity('default-c4'));
    expect(harness.maximum()).toBe(4);
  });

  test('direct localPost: explicit one and malformed configuration preserve serial execution', async () => {
    const recipients = ['https://pod.example/a', 'https://pod.example/b', 'https://pod.example/c'];
    for (const configured of ['1', 'broken']) {
      process.env[LOCAL_DELIVERY_CONCURRENCY_ENV] = configured;
      const harness = createConcurrencyHarness(outbox);
      await expect(harness.service.localPost(recipients, createActivity(`serial-${configured}`))).resolves.toEqual({
        success: recipients,
        failures: []
      });
      expect(harness.maximum()).toBe(1);
      expect(harness.starts).toEqual(recipients);
    }
  });

  test('direct localPost: out-of-order completion and failures still return recipient-order results', async () => {
    process.env[LOCAL_DELIVERY_CONCURRENCY_ENV] = '4';
    const recipients = [
      'https://pod.example/slow-success',
      'https://pod.example/fast-failure',
      'https://pod.example/fast-success',
      'https://pod.example/slow-failure'
    ];
    const harness = createConcurrencyHarness(outbox, {
      failFor: uri => uri.includes('failure'),
      slow: uri => uri.includes('slow')
    });
    await expect(harness.service.localPost(recipients, createActivity('ordered'))).resolves.toEqual({
      success: ['https://pod.example/slow-success', 'https://pod.example/fast-success'],
      failures: ['https://pod.example/fast-failure', 'https://pod.example/slow-failure']
    });
    expect(harness.service.logger.warn).toHaveBeenCalledTimes(2);
  });

  test('installed pinned SemApps artifact contains the Phase 9 markers (after the postinstall chain)', () => {
    const source = fs.readFileSync(locateOutboxSource(), 'utf8');
    expect(source).toContain(PHASE9_CONCURRENCY_MARKER);
    expect(source).toContain(PHASE9_C4_DEFAULT_MARKER);
    expect(source).toContain(PHASE9_JOB_CONCURRENCY_MARKER);
  });
});
