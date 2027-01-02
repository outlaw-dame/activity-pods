'use strict';

const fs = require('fs');
const {
  PHASE10_SCOPE_MARKER,
  PHASE10_JOB_SCOPE_MARKER,
  LOCAL_DELIVERY_SCOPE_RUNNER_SYMBOL_KEY,
  locateOutboxSource,
  patchOutboxSource
} = require('../scripts/patch-semapps-activitypub-local-delivery.ts');
const { pristine } = require('./support/apdm-semapps-1.3.6');

describe('APDM Phase 10 pinned local-delivery scope seam (SemApps 1.3.6)', () => {
  test('patch adds the optional seams exactly once, keeps both upstream fallbacks and remains idempotent', () => {
    const once = patchOutboxSource(pristine('outbox'));
    const twice = patchOutboxSource(once.source);

    expect(once.changed).toBe(true);
    expect(once.source.split(`Symbol.for('${LOCAL_DELIVERY_SCOPE_RUNNER_SYMBOL_KEY}')`)).toHaveLength(3);
    expect(once.source).toContain('phase10LocalDeliveryScopeRunner(() => this.localPost(localRecipients, activity));');
    expect(once.source).toContain('else {\n                            this.localPost(localRecipients, activity);\n                        }');
    expect(once.source).toContain(
      'await phase10LocalDeliveryJobScopeRunner(() => this.localPostToRecipient(recipientUri, activity, apdmRecipientDataset));'
    );
    expect(once.source).toContain(
      'else {\n                    await this.localPostToRecipient(recipientUri, activity, apdmRecipientDataset);\n                }'
    );
    expect(once.source.split(PHASE10_SCOPE_MARKER)).toHaveLength(2);
    expect(once.source.split(PHASE10_JOB_SCOPE_MARKER)).toHaveLength(2);
    expect(twice.changed).toBe(false);
    expect(twice.source).toBe(once.source);
  });

  test('a half applied Phase 10 artifact is refused', () => {
    const once = patchOutboxSource(pristine('outbox')).source;
    expect(() => patchOutboxSource(once.replace(PHASE10_JOB_SCOPE_MARKER, 'X'))).toThrow(/half applied/u);
  });

  test('installed SemApps artifact contains the optional runners (after the postinstall chain)', () => {
    const source = fs.readFileSync(locateOutboxSource(), 'utf8');
    expect(source).toContain(PHASE10_SCOPE_MARKER);
    expect(source).toContain(PHASE10_JOB_SCOPE_MARKER);
  });
});
