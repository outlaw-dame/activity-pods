'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY,
  LOCAL_DELIVERY_RESULT_OBSERVER_SYMBOL_KEY,
  createPhase8Tier1Instrumentation
} = require('../lib/apdm-phase8-tier1-instrumentation.mts');
const {
  PHASE8_RESULT_MARKER,
  PHASE8_RECIPIENT_MARKER,
  locateOutboxSource
} = require('../scripts/patch-semapps-activitypub-local-delivery.ts');
const {
  ALICE,
  ACTIVITY_ID,
  patchedChain,
  loadPatchedModule,
  createOutboxHarness
} = require('./support/apdm-semapps-1.3.6');

type LocalDeliveryObserver = (phase: string, activity: unknown, error?: Error) => void;
type LocalDeliveryResultObserver = (activity: unknown, result: unknown) => void;

// The instrumentation installs its observers on globalThis under registered symbols.
const observerSlots = globalThis as unknown as Record<
  symbol,
  LocalDeliveryObserver | LocalDeliveryResultObserver | undefined
>;

function readRecord(file: string) {
  return JSON.parse(fs.readFileSync(file, 'utf8').trim());
}

describe('APDM Phase 8 partial local delivery accounting', () => {
  test('the patched SemApps 1.3.6 outbox exposes the batch and per-recipient observation seams', () => {
    const source = patchedChain().outbox;
    expect(source).toContain(PHASE8_RESULT_MARKER);
    expect(source).toContain(PHASE8_RECIPIENT_MARKER);
    expect(source).toContain(LOCAL_DELIVERY_RESULT_OBSERVER_SYMBOL_KEY);
    expect(source).toContain('phase8LocalDeliveryResultObserver(activityToPost, phase8LocalDeliveryResult)');
    expect(source).toContain("phase8LocalDeliveryObserver('finish', activityToPost, phase8LocalDeliveryError)");
    expect(source).toContain("phase8RecipientObserver('finish', activityToPost, phase8RecipientError)");
  });

  test('installed pinned SemApps outbox exposes the seams (after the postinstall chain)', () => {
    const source = fs.readFileSync(locateOutboxSource(), 'utf8');
    expect(source).toContain(PHASE8_RESULT_MARKER);
    expect(source).toContain(PHASE8_RECIPIENT_MARKER);
  });

  test('a localPost job reports one recipient result, or finish with the error it rethrows for Bull to retry', async () => {
    const outbox = loadPatchedModule('outbox', patchedChain().outbox);
    const observerKey = Symbol.for(LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY);
    const resultKey = Symbol.for(LOCAL_DELIVERY_RESULT_OBSERVER_SYMBOL_KEY);
    const seen: unknown[][] = [];
    const observer: LocalDeliveryObserver = (phase, activity, error) =>
      seen.push([phase, error ? error.message : undefined]);
    const resultObserver: LocalDeliveryResultObserver = (activity, result) => seen.push(['result', result]);
    observerSlots[observerKey] = observer;
    observerSlots[resultKey] = resultObserver;
    try {
      const bob = 'https://pod.example/bob';
      const ok = createOutboxHarness(outbox);
      await ok.service.localPostToRecipient(bob, { id: ACTIVITY_ID, actor: ALICE }, 'bob');
      const failing = createOutboxHarness(outbox, {
        respond: {
          'activitypub.side-effects.processInbox': () => {
            throw new Error('processor failed');
          }
        }
      });
      await expect(failing.service.localPostToRecipient(bob, { id: ACTIVITY_ID, actor: ALICE }, 'bob')).rejects.toThrow(
        'processor failed'
      );
      expect(seen).toEqual([
        ['start', undefined],
        ['result', { success: [bob], failures: [] }],
        ['finish', undefined],
        ['start', undefined],
        ['finish', 'processor failed']
      ]);
    } finally {
      delete observerSlots[observerKey];
      delete observerSlots[resultKey];
    }
  });

  test('a caught per-recipient localPost failure makes the trace unusable without serializing recipient identifiers', async () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'apdm-p8-partial-'));
    const outputPath = path.join(directory, 'measurement.jsonl');
    const instrumentation = createPhase8Tier1Instrumentation({
      enabled: true,
      outputPath,
      recipientCount: 10,
      caseLabel: 'partial-local-delivery'
    });

    try {
      const completionObserver = observerSlots[Symbol.for(LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY)] as LocalDeliveryObserver;
      const resultObserver = observerSlots[
        Symbol.for(LOCAL_DELIVERY_RESULT_OBSERVER_SYMBOL_KEY)
      ] as LocalDeliveryResultObserver;
      const root = instrumentation.middleware.localAction(
        async () => {
          const activity = { id: 'https://pod.example/activities/partial' };
          completionObserver('start', activity);
          resultObserver(activity, {
            success: ['https://pod.example/ok'],
            failures: ['https://pod.example/failed']
          });
          completionObserver('finish', activity);
          return 'root-returned';
        },
        { name: 'activitypub.outbox.post' }
      );

      await expect(root({ id: 'root-partial', requestID: 'request-partial' })).resolves.toBe('root-returned');
      const artifactText = fs.readFileSync(outputPath, 'utf8');
      const record = readRecord(outputPath);
      expect(record.errors).toContainEqual({
        source: 'detached-local-delivery-partial',
        failureCount: 1
      });
      expect(artifactText).not.toContain('pod.example/failed');
      expect(artifactText).not.toContain('pod.example/ok');
    } finally {
      instrumentation.dispose();
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });
});
