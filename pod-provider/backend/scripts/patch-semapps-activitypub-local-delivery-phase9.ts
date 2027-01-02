'use strict';

// APDM Phase 9: bounded local delivery concurrency (@semapps/activitypub 1.3.6 outbox.js).
//
// Env APDM_LOCAL_DELIVERY_CONCURRENCY: unset/empty -> 4 (the measured c4 default), a positive integer
// -> that value (clamped), anything else -> 1 (serial, the upstream behaviour).
//
// SemApps 1.3.6 has two local delivery paths, both bounded here:
//  1. Per-recipient Bull jobs (production, upstream cef5afa1): queues.localPost upstream runs with
//     concurrency 1 "to spare the triplestore". The env now sets that concurrency, clamped to
//     MAX_LOCAL_DELIVERY_JOB_CONCURRENCY = 4. Why 4: every localPost job waits, inside
//     localPostToRecipient, for an activitypub.side-effects.processInbox job, and that queue runs at
//     most 5 jobs at once per process (its own comment: several must run at once or a processor that
//     posts to an outbox halts the queue). Up to 4 local delivery jobs therefore always leave one
//     processInbox slot for inbound deliveries and nested side effects. Nothing awaits a localPost job,
//     so no value can deadlock, but a higher one would only hold every processInbox slot hostage.
//  2. The direct localPost(recipients, activity) call (no queue, or NODE_ENV=test, which the fan-out
//     benchmark compose file uses): the serial per-recipient loop becomes a bounded worker pool
//     (same as the 1.1.4 Phase 9 patch, max 32), with results kept in recipient order. Side effects
//     already ran for every recipient in one processInbox job before this loop, so it holds no
//     processInbox slot.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const {
  assertModuleSyntax,
  countOccurrences,
  locatePinnedFile,
  replaceExactlyOnce: replaceExactlyOnceShared,
  writeIfChanged
} = require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;
const {
  EXPECTED_PACKAGE,
  EXPECTED_VERSION,
  RELATIVE_PATH,
  PATCH_MARKER,
  PHASE8_COMPLETION_MARKER,
  PHASE8_RESULT_MARKER
} = require('./patch-semapps-activitypub-local-delivery.ts') as Record<
  | 'EXPECTED_PACKAGE'
  | 'EXPECTED_VERSION'
  | 'RELATIVE_PATH'
  | 'PATCH_MARKER'
  | 'PHASE8_COMPLETION_MARKER'
  | 'PHASE8_RESULT_MARKER',
  string
>;

const LABEL = '[APDM-P9]';
const PHASE9_CONCURRENCY_MARKER = 'APDM-P9_BOUNDED_LOCAL_DELIVERY_CONCURRENCY';
const PHASE9_C4_DEFAULT_MARKER = 'APDM-P9_DEFAULT_LOCAL_DELIVERY_CONCURRENCY_C4';
const PHASE9_JOB_CONCURRENCY_MARKER = 'APDM-P9_BOUNDED_LOCAL_DELIVERY_JOB_CONCURRENCY';
const LOCAL_DELIVERY_CONCURRENCY_ENV = 'APDM_LOCAL_DELIVERY_CONCURRENCY';
const DEFAULT_LOCAL_DELIVERY_CONCURRENCY = 4;
const INVALID_LOCAL_DELIVERY_CONCURRENCY_FALLBACK = 1;
const MAX_LOCAL_DELIVERY_CONCURRENCY = 32;
const MAX_LOCAL_DELIVERY_JOB_CONCURRENCY = 4;

function resolveConcurrency(value: unknown, max: number): number {
  if (value === undefined || value === null || value === '') return DEFAULT_LOCAL_DELIVERY_CONCURRENCY;
  if (typeof value !== 'string' || !/^[1-9]\d*$/u.test(value)) return INVALID_LOCAL_DELIVERY_CONCURRENCY_FALLBACK;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1) return INVALID_LOCAL_DELIVERY_CONCURRENCY_FALLBACK;
  return Math.min(parsed, max);
}

// Direct localPost path (reference implementation of the embedded block below).
function resolveLocalDeliveryConcurrency(value: unknown): number {
  return resolveConcurrency(value, MAX_LOCAL_DELIVERY_CONCURRENCY);
}

// queues.localPost concurrency (reference implementation of the embedded expression below).
function resolveLocalDeliveryJobConcurrency(value: unknown): number {
  return resolveConcurrency(value, MAX_LOCAL_DELIVERY_JOB_CONCURRENCY);
}

// ---------------------------------------------------------------------------------------------
// Direct localPost path (applied on the Phase 7/8 text)
// ---------------------------------------------------------------------------------------------
const RESULT_ARRAYS_BEFORE = `            const success = [];
            const failures = [];`;
const PROMOTED_PHASE9_CONCURRENCY_BLOCK = `            const successResults = new Array(recipients.length); // ${PHASE9_CONCURRENCY_MARKER}; ${PHASE9_C4_DEFAULT_MARKER}
            const failureResults = new Array(recipients.length);
            const localDeliveryConcurrencyRaw = process.env.${LOCAL_DELIVERY_CONCURRENCY_ENV};
            const localDeliveryConcurrencyParsed = typeof localDeliveryConcurrencyRaw === 'string' && /^[1-9]\\d*$/u.test(localDeliveryConcurrencyRaw)
                ? Number(localDeliveryConcurrencyRaw)
                : NaN;
            const localDeliveryConcurrency = localDeliveryConcurrencyRaw === undefined || localDeliveryConcurrencyRaw === ''
                ? ${DEFAULT_LOCAL_DELIVERY_CONCURRENCY}
                : Number.isSafeInteger(localDeliveryConcurrencyParsed) && localDeliveryConcurrencyParsed >= 1
                    ? Math.min(localDeliveryConcurrencyParsed, ${MAX_LOCAL_DELIVERY_CONCURRENCY})
                    : ${INVALID_LOCAL_DELIVERY_CONCURRENCY_FALLBACK};`;

const LOOP_START_BEFORE = `            for (const recipientUri of recipients) {
                try {
                    await this.addToLocalInbox(recipientUri, activityToPost, localRecipientContexts instanceof Map`;
const LOOP_START_AFTER = `            const deliverRecipient = async (recipientUri, recipientIndex) => {
                try {
                    await this.addToLocalInbox(recipientUri, activityToPost, localRecipientContexts instanceof Map`;
const SUCCESS_BEFORE = '                    success.push(recipientUri);';
const SUCCESS_AFTER = '                    successResults[recipientIndex] = recipientUri;';
const PHASE9_WORKER_BLOCK = `            let nextRecipientIndex = 0;
            const workerCount = Math.min(localDeliveryConcurrency, recipients.length);
            const workers = Array.from({ length: workerCount }, async () => {
                while (true) {
                    const recipientIndex = nextRecipientIndex;
                    nextRecipientIndex += 1;
                    if (recipientIndex >= recipients.length)
                        return;
                    await deliverRecipient(recipients[recipientIndex], recipientIndex);
                }
            });
            await Promise.all(workers);
            const success = successResults.filter(recipientUri => recipientUri !== undefined);
            const failures = failureResults.filter(recipientUri => recipientUri !== undefined);`;
const LOOP_END_BEFORE = `                    failures.push(recipientUri);
                }
            }
            this.broker.emit('activitypub.inbox.received', { activity: activityToPost, recipients, local: true });`;
const LOOP_END_AFTER = `                    failureResults[recipientIndex] = recipientUri;
                }
            };
${PHASE9_WORKER_BLOCK}
            this.broker.emit('activitypub.inbox.received', { activity: activityToPost, recipients, local: true });`;

// ---------------------------------------------------------------------------------------------
// queues.localPost (pristine text)
// ---------------------------------------------------------------------------------------------
const JOB_CONCURRENCY_BEFORE = `        localPost: {
            name: '*',
            // One at a time, to spare the triplestore when an activity is sent to many local actors
            concurrency: 1,`;
const JOB_CONCURRENCY_AFTER = `        localPost: {
            name: '*',
            // ${PHASE9_JOB_CONCURRENCY_MARKER}: ${LOCAL_DELIVERY_CONCURRENCY_ENV} (default ${DEFAULT_LOCAL_DELIVERY_CONCURRENCY}, invalid ${INVALID_LOCAL_DELIVERY_CONCURRENCY_FALLBACK}) local
            // deliveries at once, at most ${MAX_LOCAL_DELIVERY_JOB_CONCURRENCY}: each one waits for a processInbox job (5 at once per process),
            // so one processInbox slot always stays free for inbound deliveries and nested side effects.
            // A getter, so the environment is read when the service is created, not when this module loads.
            get concurrency() {
                const apdmLocalDeliveryConcurrencyRaw = process.env.${LOCAL_DELIVERY_CONCURRENCY_ENV};
                return apdmLocalDeliveryConcurrencyRaw === undefined || apdmLocalDeliveryConcurrencyRaw === ''
                    ? ${DEFAULT_LOCAL_DELIVERY_CONCURRENCY}
                    : /^[1-9]\\d*$/u.test(apdmLocalDeliveryConcurrencyRaw) && Number.isSafeInteger(Number(apdmLocalDeliveryConcurrencyRaw))
                        ? Math.min(Number(apdmLocalDeliveryConcurrencyRaw), ${MAX_LOCAL_DELIVERY_JOB_CONCURRENCY})
                        : ${INVALID_LOCAL_DELIVERY_CONCURRENCY_FALLBACK};
            },`;

function replaceExactlyOnce(source: string, needle: string, replacement: string, label: string) {
  return replaceExactlyOnceShared(source, needle, replacement, `${LABEL} ${label}:`);
}

function assertPhase9WorkerShape(source: string) {
  for (const marker of [
    PATCH_MARKER,
    PHASE8_COMPLETION_MARKER,
    PHASE8_RESULT_MARKER,
    PHASE9_CONCURRENCY_MARKER,
    PHASE9_C4_DEFAULT_MARKER,
    PHASE9_JOB_CONCURRENCY_MARKER
  ]) {
    if (!source.includes(marker)) {
      throw new Error(`[APDM-P9] Existing Phase 9 artifact is missing predecessor/marker ${marker}`);
    }
  }
  for (const marker of [PHASE9_CONCURRENCY_MARKER, PHASE9_C4_DEFAULT_MARKER, PHASE9_JOB_CONCURRENCY_MARKER]) {
    if (countOccurrences(source, marker) !== 1) {
      throw new Error(`[APDM-P9] Existing Phase 9 artifact has unsupported marker count for ${marker}`);
    }
  }
  if (countOccurrences(source, PROMOTED_PHASE9_CONCURRENCY_BLOCK) !== 1) {
    throw new Error('[APDM-P9] Existing Phase 9 marker has drifted promoted concurrency configuration');
  }
  if (countOccurrences(source, JOB_CONCURRENCY_AFTER) !== 1 || source.includes(JOB_CONCURRENCY_BEFORE)) {
    throw new Error('[APDM-P9] Existing Phase 9 marker has drifted localPost job concurrency');
  }
  if (countOccurrences(source, PHASE9_WORKER_BLOCK) !== 1) {
    throw new Error('[APDM-P9] Existing Phase 9 marker has unsupported worker shape');
  }
  if (
    countOccurrences(source, 'successResults[recipientIndex] = recipientUri;') !== 1 ||
    countOccurrences(source, 'failureResults[recipientIndex] = recipientUri;') !== 1
  ) {
    throw new Error('[APDM-P9] Existing Phase 9 marker has unsupported result aggregation shape');
  }
  if (source.includes('success.push(recipientUri);') || source.includes('failures.push(recipientUri);')) {
    throw new Error('[APDM-P9] Existing Phase 9 artifact retained legacy unordered aggregation');
  }
}

function patchPhase9OutboxSource(source: string) {
  const markers = [PHASE9_CONCURRENCY_MARKER, PHASE9_C4_DEFAULT_MARKER, PHASE9_JOB_CONCURRENCY_MARKER].map(marker =>
    source.includes(marker)
  );
  if (markers.every(Boolean)) {
    assertPhase9WorkerShape(source);
    return { source, changed: false };
  }
  if (markers.some(Boolean)) throw new Error('[APDM-P9] Existing Phase 9 artifact is half applied');
  for (const marker of [PATCH_MARKER, PHASE8_COMPLETION_MARKER, PHASE8_RESULT_MARKER]) {
    if (!source.includes(marker)) throw new Error(`[APDM-P9] Required predecessor marker ${marker} is missing`);
  }
  let patched = source;
  patched = replaceExactlyOnce(
    patched,
    RESULT_ARRAYS_BEFORE,
    PROMOTED_PHASE9_CONCURRENCY_BLOCK,
    'local delivery result arrays'
  );
  patched = replaceExactlyOnce(patched, LOOP_START_BEFORE, LOOP_START_AFTER, 'local recipient loop start');
  patched = replaceExactlyOnce(patched, SUCCESS_BEFORE, SUCCESS_AFTER, 'local recipient success aggregation');
  patched = replaceExactlyOnce(patched, LOOP_END_BEFORE, LOOP_END_AFTER, 'local recipient loop completion');
  patched = replaceExactlyOnce(patched, JOB_CONCURRENCY_BEFORE, JOB_CONCURRENCY_AFTER, 'localPost queue concurrency');
  assertPhase9WorkerShape(patched);
  return { source: patched, changed: true };
}

function applyPatch() {
  const { file: outboxFile } = locatePinnedFile(EXPECTED_PACKAGE, RELATIVE_PATH, {
    label: LABEL,
    expectedVersion: EXPECTED_VERSION
  });
  const originalSource = fs.readFileSync(outboxFile, 'utf8');
  const result = patchPhase9OutboxSource(originalSource);
  assertModuleSyntax(result.source, LABEL);
  writeIfChanged(outboxFile, originalSource, result.source);
  process.stdout.write(
    `[APDM-P9] ${result.changed ? 'patched' : 'verified'} bounded local delivery concurrency (default ${DEFAULT_LOCAL_DELIVERY_CONCURRENCY}, invalid fallback ${INVALID_LOCAL_DELIVERY_CONCURRENCY_FALLBACK}, max ${MAX_LOCAL_DELIVERY_CONCURRENCY} direct / ${MAX_LOCAL_DELIVERY_JOB_CONCURRENCY} per-recipient jobs)\n`
  );
  return { outboxFile, changed: result.changed, source: result.source };
}

if (require.main === module) applyPatch();

module.exports = {
  PHASE9_CONCURRENCY_MARKER,
  PHASE9_C4_DEFAULT_MARKER,
  PHASE9_JOB_CONCURRENCY_MARKER,
  LOCAL_DELIVERY_CONCURRENCY_ENV,
  DEFAULT_LOCAL_DELIVERY_CONCURRENCY,
  INVALID_LOCAL_DELIVERY_CONCURRENCY_FALLBACK,
  MAX_LOCAL_DELIVERY_CONCURRENCY,
  MAX_LOCAL_DELIVERY_JOB_CONCURRENCY,
  PROMOTED_PHASE9_CONCURRENCY_BLOCK,
  PHASE9_WORKER_BLOCK,
  JOB_CONCURRENCY_BEFORE,
  JOB_CONCURRENCY_AFTER,
  occurrenceCount: countOccurrences,
  resolveLocalDeliveryConcurrency,
  resolveLocalDeliveryJobConcurrency,
  assertPhase9WorkerShape,
  patchPhase9OutboxSource,
  applyPatch
};
