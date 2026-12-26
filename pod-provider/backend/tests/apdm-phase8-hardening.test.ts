'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY,
  LOCAL_DELIVERY_RESULT_OBSERVER_SYMBOL_KEY,
  createPhase8Tier1Instrumentation,
  evidenceFusekiPath,
  normalizeUrl
} = require('../lib/apdm-phase8-tier1-instrumentation.mts');

type LocalDeliveryObserver = (phase: string, activity: unknown, error?: Error) => void;
type LocalDeliveryResultObserver = (activity: unknown, result: unknown) => void;

// The instrumentation installs its observers on globalThis under registered symbols.
const observerSlots = globalThis as unknown as Record<symbol, unknown>;

describe('APDM Phase 8 hardening', () => {
  test('chains and restores pre-existing local delivery observers', async () => {
    const completionKey = Symbol.for(LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY);
    const resultKey = Symbol.for(LOCAL_DELIVERY_RESULT_OBSERVER_SYMBOL_KEY);
    const previousCompletion = jest.fn();
    const previousResult = jest.fn();
    observerSlots[completionKey] = previousCompletion;
    observerSlots[resultKey] = previousResult;
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'apdm-p8-chain-'));
    const instrumentation = createPhase8Tier1Instrumentation({
      enabled: true,
      outputPath: path.join(directory, 'measurement.jsonl'),
      recipientCount: 1
    });
    try {
      const completion = observerSlots[completionKey] as LocalDeliveryObserver;
      const result = observerSlots[resultKey] as LocalDeliveryResultObserver;
      const root = instrumentation.middleware.localAction(
        async () => {
          completion('start', {});
          result({}, { success: ['synthetic-recipient'], failures: [] });
          completion('finish', {});
          return true;
        },
        { name: 'activitypub.outbox.post' }
      );
      await expect(root({ id: 'root', requestID: 'request-chain' })).resolves.toBe(true);
      expect(previousCompletion).toHaveBeenCalledTimes(2);
      expect(previousResult).toHaveBeenCalledTimes(1);
    } finally {
      instrumentation.dispose();
      expect(observerSlots[completionKey]).toBe(previousCompletion);
      expect(observerSlots[resultKey]).toBe(previousResult);
      delete observerSlots[completionKey];
      delete observerSlots[resultKey];
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  test('observer failures never replace delivery results', async () => {
    const completionKey = Symbol.for(LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY);
    observerSlots[completionKey] = () => {
      throw new Error('observer-private-value');
    };
    const reported: string[] = [];
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'apdm-p8-observer-error-'));
    const instrumentation = createPhase8Tier1Instrumentation({
      enabled: true,
      outputPath: path.join(directory, 'measurement.jsonl'),
      onInstrumentationError: (error: Error) => reported.push(error.name)
    });
    try {
      const observer = observerSlots[completionKey] as LocalDeliveryObserver;
      const root = instrumentation.middleware.localAction(
        async () => {
          observer('start', {});
          observer('finish', {});
          return 'delivered';
        },
        { name: 'activitypub.outbox.post' }
      );
      await expect(root({ id: 'root-observer' })).resolves.toBe('delivered');
      expect(reported).toEqual(['Error', 'Error']);
    } finally {
      instrumentation.dispose();
      delete observerSlots[completionKey];
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  test('artifact errors never serialize arbitrary exception messages', async () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'apdm-p8-private-error-'));
    const outputPath = path.join(directory, 'measurement.jsonl');
    const instrumentation = createPhase8Tier1Instrumentation({ enabled: true, outputPath });
    try {
      const child = instrumentation.middleware.localAction(
        async () => {
          throw new Error('PRIVATE_RESOURCE_MARKER');
        },
        { name: 'ldp.resource.get' }
      );
      const root = instrumentation.middleware.localAction(async () => child({ id: 'child' }), {
        name: 'activitypub.outbox.post'
      });
      await expect(root({ id: 'root-private', requestID: 'request-private' })).rejects.toThrow(
        'PRIVATE_RESOURCE_MARKER'
      );
      const artifact = fs.readFileSync(outputPath, 'utf8');
      expect(artifact).not.toContain('PRIVATE_RESOURCE_MARKER');
      const record = JSON.parse(artifact.trim());
      expect(
        record.errors.some((error: Record<string, unknown>) => Object.prototype.hasOwnProperty.call(error, 'message'))
      ).toBe(false);
    } finally {
      instrumentation.dispose();
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  test('redacts dynamic Fuseki dataset names while preserving mechanism route shape', () => {
    const rootTarget = normalizeUrl('http://fuseki:3030/');
    expect(evidenceFusekiPath(normalizeUrl('http://fuseki:3030/private-user/query'), [rootTarget])).toBe(
      '/:dataset/query'
    );
    expect(evidenceFusekiPath(normalizeUrl('http://fuseki:3030/$/datasets/private-user'), [rootTarget])).toBe(
      '/$/datasets/:dataset'
    );
    const configured = normalizeUrl('http://fuseki:3030/settings');
    expect(evidenceFusekiPath(normalizeUrl('http://fuseki:3030/settings/query'), [rootTarget, configured])).toBe(
      '/settings/query'
    );
    // A Fuseki base behind a path prefix still has its dataset names redacted.
    const prefixed = normalizeUrl('http://fuseki:3030/triplestore/');
    expect(evidenceFusekiPath(normalizeUrl('http://fuseki:3030/triplestore/alice/query'), [prefixed])).toBe(
      '/triplestore/:dataset/query'
    );
    expect(evidenceFusekiPath(normalizeUrl('http://fuseki:3030/triplestore/$/datasets/alice'), [prefixed])).toBe(
      '/triplestore/$/datasets/:dataset'
    );
  });

  test('unbalanced or unknown completion observer events invalidate the trace', async () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'apdm-p8-balance-'));
    const outputPath = path.join(directory, 'measurement.jsonl');
    const instrumentation = createPhase8Tier1Instrumentation({ enabled: true, outputPath });
    try {
      const observer = observerSlots[Symbol.for(LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY)] as LocalDeliveryObserver;
      const root = instrumentation.middleware.localAction(
        async () => {
          observer('finish', {});
          observer('unexpected', {});
          return true;
        },
        { name: 'activitypub.outbox.post' }
      );
      await expect(root({ id: 'root-balance', requestID: 'request-balance' })).resolves.toBe(true);
      const record = JSON.parse(fs.readFileSync(outputPath, 'utf8').trim());
      expect(record.errors).toContainEqual({ source: 'detached-local-delivery-observer-unbalanced' });
      expect(record.errors).toContainEqual({ source: 'detached-local-delivery-observer-unknown-phase' });
    } finally {
      instrumentation.dispose();
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  test('rejects ambiguous duplicate Fuseki HTTP probe ownership and restores cleanly', () => {
    const first = createPhase8Tier1Instrumentation({ enabled: true, fusekiBase: 'http://127.0.0.1:3030/' });
    try {
      expect(() => createPhase8Tier1Instrumentation({ enabled: true, fusekiBase: 'http://127.0.0.1:3030/' })).toThrow(
        /already installed/u
      );
    } finally {
      first.dispose();
    }
    const second = createPhase8Tier1Instrumentation({ enabled: true, fusekiBase: 'http://127.0.0.1:3030/' });
    expect(() => second.dispose()).not.toThrow();
  });
});
