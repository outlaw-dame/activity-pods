'use strict';

const { analyzeVariant } = require('../scripts/apdm-fanout-profile-report.ts');

// One action costing exactly 5 calls per recipient. At N=100 only one of three samples has a profile;
// the unprofiled samples must not count as zero calls.
function sample(count: number, requestId: string, profiled: boolean) {
  return {
    p8: { requestId, elapsedMs: count, cpuUserMs: 1, cpuSystemMs: 0, actionCount: 1, fuseki: { requestCount: 1 } },
    profile: profiled
      ? {
          requestId,
          totalTriplestoreCalls: 5 * count,
          droppedPaths: 0,
          droppedContexts: 0,
          actions: [{ path: 'activitypub.outbox.post>ldp.remote.store', count: 5 * count, totalDurationMs: count }],
          queries: [],
          shapes: {}
        }
      : null
  };
}

test('per-recipient costs ignore samples without a call-path profile', () => {
  const loaded = {
    variant: 'all',
    cases: [
      { count: 1, samples: [sample(1, 'a', true), sample(1, 'b', true), sample(1, 'c', true)] },
      { count: 100, samples: [sample(100, 'd', true), sample(100, 'e', false), sample(100, 'f', false)] }
    ]
  };
  const result = analyzeVariant(loaded);
  const store = result.actionNames.find((item: { key: string }) => item.key === 'ldp.remote.store');
  expect(store.perRecipientCalls).toBeCloseTo(5);
});
