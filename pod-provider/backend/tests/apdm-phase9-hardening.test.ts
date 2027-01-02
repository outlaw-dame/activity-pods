'use strict';

const fs = require('fs');
const { locateOutboxSource } = require('../scripts/patch-semapps-activitypub-local-delivery.ts');
const {
  PROMOTED_PHASE9_CONCURRENCY_BLOCK,
  PHASE9_WORKER_BLOCK,
  JOB_CONCURRENCY_AFTER,
  patchPhase9OutboxSource
} = require('../scripts/patch-semapps-activitypub-local-delivery-phase9.ts');
const { patchedChain } = require('./support/apdm-semapps-1.3.6');

describe('APDM Phase 9 patch hardening (SemApps 1.3.6)', () => {
  const full = () => patchedChain().outbox;

  test('the fully patched artifact matches the exact configuration and worker blocks and re-verifies', () => {
    const source = full();
    expect(source).toContain(PROMOTED_PHASE9_CONCURRENCY_BLOCK);
    expect(source).toContain(PHASE9_WORKER_BLOCK);
    expect(source).toContain(JOB_CONCURRENCY_AFTER);
    expect(patchPhase9OutboxSource(source)).toEqual({ source, changed: false });
  });

  test('marker-preserving concurrency-policy drift fails closed', () => {
    const source = full();
    expect(() => patchPhase9OutboxSource(source.replace('? 4\n                : Number.isSafeInteger', '? 8\n                : Number.isSafeInteger'))).toThrow(
      /drifted promoted concurrency/u
    );
    expect(() => patchPhase9OutboxSource(source.replace('Math.min(localDeliveryConcurrencyParsed, 32)', 'Math.min(localDeliveryConcurrencyParsed, 64)'))).toThrow(
      /drifted promoted concurrency/u
    );
    expect(() => patchPhase9OutboxSource(source.replace('Math.min(Number(apdmLocalDeliveryConcurrencyRaw), 4)', 'Math.min(Number(apdmLocalDeliveryConcurrencyRaw), 32)'))).toThrow(
      /localPost job concurrency/u
    );
  });

  test('marker-preserving worker and ordering drift fails closed', () => {
    const source = full();
    expect(() =>
      patchPhase9OutboxSource(
        source.replace(
          'const workerCount = Math.min(localDeliveryConcurrency, recipients.length);',
          'const workerCount = recipients.length;'
        )
      )
    ).toThrow(/worker shape/u);
    expect(() =>
      patchPhase9OutboxSource(
        source.replace(
          'const success = successResults.filter(recipientUri => recipientUri !== undefined);',
          'const success = successResults.reverse().filter(recipientUri => recipientUri !== undefined);'
        )
      )
    ).toThrow(/worker shape/u);
  });

  test('a half applied Phase 9 artifact is refused', () => {
    const source = full().replace('APDM-P9_BOUNDED_LOCAL_DELIVERY_JOB_CONCURRENCY', 'X');
    expect(() => patchPhase9OutboxSource(source)).toThrow(/half applied/u);
  });

  test('installed artifact re-verifies (after the postinstall chain)', () => {
    const source = fs.readFileSync(locateOutboxSource(), 'utf8');
    expect(patchPhase9OutboxSource(source)).toEqual({ source, changed: false });
  });
});
