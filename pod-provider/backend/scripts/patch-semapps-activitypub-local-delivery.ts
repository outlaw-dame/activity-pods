'use strict';

// APDM Phase 7 / 8 / 10 seams in the SemApps ActivityPub outbox (@semapps/activitypub 1.3.6,
// dist/services/activitypub/subservices/outbox.js).
//
// Since 1.2.5 (upstream cef5afa1) outbox.post resolves each local recipient's account and then, when a
// jobs queue exists and NODE_ENV !== 'test', creates ONE Bull job per local recipient:
//   createJob('localPost', recipientUri, { recipientUri, activity }, localQueueOptions)
// processed by queues.localPost -> localPostToRecipient -> processInbox + addToLocalInbox, where
// addToLocalInbox looks the same account up again. Without a queue (and under NODE_ENV=test) it still
// calls localPost(recipients, activity) without waiting, which does the same per recipient.
//
// Phase 7 (APDM-P7_LOCAL_RECIPIENT_CONTEXT_REUSE): the dataset outbox.post resolved for each local
// recipient is handed to the delivery so addToLocalInbox does not run auth.account.findByWebId again:
//  - job path: the job data carries apdmRecipientDataset; only the job's FIRST attempt uses it, a Bull
//    retry looks the account up again exactly like upstream;
//  - direct path: the recipient -> { dataset } map is attached to the Activity as a non-enumerable
//    Symbol property and removed by localPost before anything else runs (never stored or serialized).
//  An absent or invalid dataset falls back to the upstream lookup.
// Phase 8 (APDM-P8_LOCAL_DELIVERY_COMPLETION_OBSERVER / _RESULT_OBSERVER / _RECIPIENT_OBSERVER):
// optional process-global measurement observers around localPost (one start/finish/result per batch)
// and around localPostToRecipient (one start/finish per job, result { success: [recipient] } on success).
// Observer errors are swallowed; they never affect delivery.
// Phase 10 (APDM-P10_LOCAL_DELIVERY_SCOPE_RUNNER / _JOB_SCOPE_RUNNER): when the optional global scope
// runner is installed, the direct localPost call and each localPost job run inside it.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const path: typeof import('path') = require('path');
const {
  SEMAPPS_VERSION,
  assertModuleSyntax,
  countOccurrences,
  locatePinnedFile,
  replaceExactlyOnce: replaceExactlyOnceShared,
  writeIfChanged
} = require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const EXPECTED_PACKAGE = '@semapps/activitypub';
const EXPECTED_VERSION = SEMAPPS_VERSION;
const RELATIVE_PATH = 'services/activitypub/subservices/outbox.js';
const PATCH_MARKER = 'APDM-P7_LOCAL_RECIPIENT_CONTEXT_REUSE';
const PHASE8_COMPLETION_MARKER = 'APDM-P8_LOCAL_DELIVERY_COMPLETION_OBSERVER';
const PHASE8_RESULT_MARKER = 'APDM-P8_LOCAL_DELIVERY_RESULT_OBSERVER';
const PHASE8_RECIPIENT_MARKER = 'APDM-P8_LOCAL_DELIVERY_RECIPIENT_OBSERVER';
const PHASE10_SCOPE_MARKER = 'APDM-P10_LOCAL_DELIVERY_SCOPE_RUNNER';
const PHASE10_JOB_SCOPE_MARKER = 'APDM-P10_LOCAL_DELIVERY_JOB_SCOPE_RUNNER';
const LOCAL_CONTEXT_SYMBOL_KEY = 'semapps-atproto.apdm.local-recipient-contexts';
const LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY = 'semapps-atproto.apdm-p8.local-delivery-observer';
const LOCAL_DELIVERY_RESULT_OBSERVER_SYMBOL_KEY = 'semapps-atproto.apdm-p8.local-delivery-result-observer';
const LOCAL_DELIVERY_SCOPE_RUNNER_SYMBOL_KEY = 'semapps-atproto.apdm-p10.local-delivery-scope-runner';

const LABEL = '[APDM-P7]';
const OBSERVER_SWALLOW = `catch (_instrumentationError) {
                    // APDM measurement hooks must never affect local delivery.
                }`;

// ---------------------------------------------------------------------------------------------
// Pristine 1.3.6 anchors (exact text, 4-space compiled indentation)
// ---------------------------------------------------------------------------------------------
const P7_DECLARATION_BEFORE = `                const localRecipients = [];
                const remoteRecipients = [];`;
const PHASE7_CONTEXT_DECLARATION = `                const localRecipients = [];
                const localRecipientContexts = new Map(); // ${PATCH_MARKER}
                const remoteRecipients = [];`;

const P7_INSERTION_BEFORE = `                        if (account) {
                            localRecipients.push(recipientUri);
                        }`;
const PHASE7_CONTEXT_INSERTION = `                        if (account) {
                            localRecipients.push(recipientUri);
                            localRecipientContexts.set(recipientUri, {
                                dataset: this.settings.podProvider ? account.username : undefined
                            });
                        }`;

const P7_DISPATCH_BEFORE = `                        for (const recipientUri of localRecipients) {
                            this.createJob('localPost', recipientUri, { recipientUri, activity }, localQueueOptions);
                        }
                    }
                    else {
                        // Call directly (but without waiting)
                        this.localPost(localRecipients, activity);
                    }`;
const PHASE7_CONTEXT_PROPERTY = `                        Object.defineProperty(activity, Symbol.for('${LOCAL_CONTEXT_SYMBOL_KEY}'), {
                            value: localRecipientContexts,
                            configurable: true,
                            enumerable: false
                        });`;
const PHASE7_JOB_DISPATCH = `                        for (const recipientUri of localRecipients) {
                            // ${PATCH_MARKER}: the job's first attempt reuses the dataset resolved above.
                            const apdmRecipientDataset = localRecipientContexts.get(recipientUri)?.dataset;
                            this.createJob('localPost', recipientUri, typeof apdmRecipientDataset === 'string' && apdmRecipientDataset.length > 0
                                ? { recipientUri, activity, apdmRecipientDataset }
                                : { recipientUri, activity }, localQueueOptions);
                        }`;
const PHASE7_DIRECT_DISPATCH_TAIL = `                        this.localPost(localRecipients, activity);
                    }`;
const PHASE7_DISPATCH_AFTER = `${PHASE7_JOB_DISPATCH}
                    }
                    else {
                        // Call directly (but without waiting)
${PHASE7_CONTEXT_PROPERTY}
${PHASE7_DIRECT_DISPATCH_TAIL}`;

const P7_LOCALPOST_BEFORE = `        async localPost(recipients, activityToPost) {
            const success = [];`;
const PHASE7_CONTEXT_EXTRACTION_BODY = `            const localRecipientContextKey = Symbol.for('${LOCAL_CONTEXT_SYMBOL_KEY}');
            const localRecipientContexts = activityToPost && typeof activityToPost === 'object'
                ? activityToPost[localRecipientContextKey]
                : undefined;
            if (activityToPost && typeof activityToPost === 'object') {
                delete activityToPost[localRecipientContextKey];
            }`;
const PHASE7_CONTEXT_EXTRACTION = `        async localPost(recipients, activityToPost) {
${PHASE7_CONTEXT_EXTRACTION_BODY}
            const success = [];`;

const P7_LOCALPOST_ADD_BEFORE = `                    await this.addToLocalInbox(recipientUri, activityToPost);
                    success.push(recipientUri);`;
const PHASE7_LOCALPOST_ADD = `                    await this.addToLocalInbox(recipientUri, activityToPost, localRecipientContexts instanceof Map ? localRecipientContexts.get(recipientUri)?.dataset : undefined);
                    success.push(recipientUri);`;

const P7_RECIPIENT_SIGNATURE_BEFORE = '        async localPostToRecipient(recipientUri, activityToPost) {';
const PHASE7_RECIPIENT_SIGNATURE =
  '        async localPostToRecipient(recipientUri, activityToPost, apdmRecipientDataset) {';
const P7_RECIPIENT_ADD_BEFORE = `            await this.addToLocalInbox(recipientUri, activityToPost);
            this.broker.emit('activitypub.inbox.received', {`;
const PHASE7_RECIPIENT_ADD = `            await this.addToLocalInbox(recipientUri, activityToPost, apdmRecipientDataset);
            this.broker.emit('activitypub.inbox.received', {`;

const P7_ADD_BEFORE = `        async addToLocalInbox(recipientUri, activityToPost) {
            // Leave the capability separate because we don't want to store it.
            const { capability, ...activity } = activityToPost;
            const account = await this.broker.call('auth.account.findByWebId', { webId: recipientUri });`;
const PHASE7_CONTEXT_AWARE_LOOKUP = `        async addToLocalInbox(recipientUri, activityToPost, apdmRecipientDataset) {
            // Leave the capability separate because we don't want to store it.
            const { capability, ...activity } = activityToPost;
            // ${PATCH_MARKER}: reuse the dataset outbox.post resolved; otherwise look the account up as upstream.
            const account = this.settings.podProvider && typeof apdmRecipientDataset === 'string' && apdmRecipientDataset.length > 0
                ? { username: apdmRecipientDataset }
                : await this.broker.call('auth.account.findByWebId', { webId: recipientUri });`;

const P7_JOB_BEFORE = `                const { recipientUri, activity } = job.data;
                // @ts-expect-error TS(2339): Property 'localPostToRecipient' does not exist on type '{ name: string; ... Remove this comment to see the full error message
                await this.localPostToRecipient(recipientUri, activity);`;
const PHASE7_JOB_CALL =
  '                await this.localPostToRecipient(recipientUri, activity, apdmRecipientDataset);';
const PHASE7_JOB = `                const { recipientUri, activity } = job.data;
                // ${PATCH_MARKER}: only the first attempt trusts the dataset resolved by outbox.post; a retry looks it up again.
                const apdmRecipientDataset = !job.attemptsMade && typeof job.data.apdmRecipientDataset === 'string' && job.data.apdmRecipientDataset.length > 0
                    ? job.data.apdmRecipientDataset
                    : undefined;
                // @ts-expect-error TS(2339): Property 'localPostToRecipient' does not exist on type '{ name: string; ... Remove this comment to see the full error message
${PHASE7_JOB_CALL}`;

// ---------------------------------------------------------------------------------------------
// Phase 8 (applied on the Phase 7 text)
// ---------------------------------------------------------------------------------------------
const PHASE8_START_BEFORE = `        async localPost(recipients, activityToPost) {
            const localRecipientContextKey = Symbol.for('${LOCAL_CONTEXT_SYMBOL_KEY}');`;
const PHASE8_START = `        async localPost(recipients, activityToPost) {
            const phase8LocalDeliveryObserver = globalThis[Symbol.for('${LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY}')]; // ${PHASE8_COMPLETION_MARKER}
            const phase8LocalDeliveryResultObserver = globalThis[Symbol.for('${LOCAL_DELIVERY_RESULT_OBSERVER_SYMBOL_KEY}')]; // ${PHASE8_RESULT_MARKER}
            let phase8LocalDeliveryError;
            if (typeof phase8LocalDeliveryObserver === 'function') {
                try {
                    phase8LocalDeliveryObserver('start', activityToPost);
                }
                ${OBSERVER_SWALLOW}
            }
            try {
            const localRecipientContextKey = Symbol.for('${LOCAL_CONTEXT_SYMBOL_KEY}');`;
const PHASE8_END_BEFORE = `            this.broker.emit('activitypub.inbox.received', { activity: activityToPost, recipients, local: true });
            return { success, failures };
        },`;
const PHASE8_END = `            this.broker.emit('activitypub.inbox.received', { activity: activityToPost, recipients, local: true });
            const phase8LocalDeliveryResult = { success, failures };
            if (typeof phase8LocalDeliveryResultObserver === 'function') {
                try {
                    phase8LocalDeliveryResultObserver(activityToPost, phase8LocalDeliveryResult);
                }
                ${OBSERVER_SWALLOW}
            }
            return phase8LocalDeliveryResult;
            }
            catch (error) {
                phase8LocalDeliveryError = error;
                throw error;
            }
            finally {
                if (typeof phase8LocalDeliveryObserver === 'function') {
                    try {
                        phase8LocalDeliveryObserver('finish', activityToPost, phase8LocalDeliveryError);
                    }
                    catch (_instrumentationError) {
                        // APDM measurement hooks must never affect local delivery.
                    }
                }
            }
        },`;

const PHASE8_RECIPIENT_START = `${PHASE7_RECIPIENT_SIGNATURE}
            const phase8RecipientObserver = globalThis[Symbol.for('${LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY}')]; // ${PHASE8_RECIPIENT_MARKER}
            const phase8RecipientResultObserver = globalThis[Symbol.for('${LOCAL_DELIVERY_RESULT_OBSERVER_SYMBOL_KEY}')];
            let phase8RecipientError;
            if (typeof phase8RecipientObserver === 'function') {
                try {
                    phase8RecipientObserver('start', activityToPost);
                }
                ${OBSERVER_SWALLOW}
            }
            try {`;
const PHASE8_RECIPIENT_END_BEFORE = `            this.broker.emit('activitypub.inbox.received', {
                activity: activityToPost,
                recipients: [recipientUri],
                local: true
            });
        },`;
const PHASE8_RECIPIENT_END = `            this.broker.emit('activitypub.inbox.received', {
                activity: activityToPost,
                recipients: [recipientUri],
                local: true
            });
            if (typeof phase8RecipientResultObserver === 'function') {
                try {
                    phase8RecipientResultObserver(activityToPost, { success: [recipientUri], failures: [] });
                }
                ${OBSERVER_SWALLOW}
            }
            }
            catch (error) {
                phase8RecipientError = error;
                throw error;
            }
            finally {
                if (typeof phase8RecipientObserver === 'function') {
                    try {
                        phase8RecipientObserver('finish', activityToPost, phase8RecipientError);
                    }
                    catch (_instrumentationError) {
                        // APDM measurement hooks must never affect local delivery.
                    }
                }
            }
        },`;

// ---------------------------------------------------------------------------------------------
// Phase 10 (applied on the Phase 7 text)
// ---------------------------------------------------------------------------------------------
const PHASE10_SCOPE_DISPATCH = `                        const phase10LocalDeliveryScopeRunner = globalThis[Symbol.for('${LOCAL_DELIVERY_SCOPE_RUNNER_SYMBOL_KEY}')]; // ${PHASE10_SCOPE_MARKER}
                        if (typeof phase10LocalDeliveryScopeRunner === 'function') {
                            phase10LocalDeliveryScopeRunner(() => this.localPost(localRecipients, activity));
                        }
                        else {
                            this.localPost(localRecipients, activity);
                        }
                    }`;
const PHASE10_JOB_DISPATCH = `                const phase10LocalDeliveryJobScopeRunner = globalThis[Symbol.for('${LOCAL_DELIVERY_SCOPE_RUNNER_SYMBOL_KEY}')]; // ${PHASE10_JOB_SCOPE_MARKER}
                if (typeof phase10LocalDeliveryJobScopeRunner === 'function') {
                    await phase10LocalDeliveryJobScopeRunner(() => this.localPostToRecipient(recipientUri, activity, apdmRecipientDataset));
                }
                else {
                    await this.localPostToRecipient(recipientUri, activity, apdmRecipientDataset);
                }`;

// Declaration, job dispatch, addToLocalInbox lookup and job processor each carry the marker once.
const PHASE7_MARKER_COUNT = 4;

// Text that only exists in the pristine artifact; any of them after patching means drift.
const PRISTINE_ONLY = [
  P7_DECLARATION_BEFORE,
  P7_INSERTION_BEFORE,
  P7_DISPATCH_BEFORE,
  P7_LOCALPOST_ADD_BEFORE,
  P7_RECIPIENT_ADD_BEFORE,
  P7_ADD_BEFORE,
  P7_JOB_BEFORE
];

function replaceExactlyOnce(source: string, needle: string, replacement: string, label: string, phase = 'P7') {
  return replaceExactlyOnceShared(source, needle, replacement, `[APDM-${phase}] ${label}:`);
}

function assertSingleton(source: string, value: string, label: string, phase = 'P7'): void {
  const count = countOccurrences(source, value);
  if (count !== 1) {
    throw new Error(`[APDM-${phase}] Existing patch has unsupported ${label} count/shape (${count})`);
  }
}

function isOutboxCandidate(source: string) {
  return (
    source.includes('export default OutboxService;') &&
    countOccurrences(source, "const account = await ctx.call('auth.account.findByWebId', { webId: recipientUri });") ===
      1 &&
    countOccurrences(
      source,
      "this.createJob('localPost', recipientUri, { recipientUri, activity }, localQueueOptions);"
    ) === 1 &&
    countOccurrences(source, 'this.localPost(localRecipients, activity);') === 1 &&
    source.includes('async localPostToRecipient(recipientUri, activityToPost) {') &&
    source.includes('activitypub.side-effects.processInbox')
  );
}

function assertPhase7PatchShape(source: string) {
  const markerCount = countOccurrences(source, PATCH_MARKER);
  if (markerCount !== PHASE7_MARKER_COUNT) {
    throw new Error(`[APDM-P7] Existing patch has unsupported Phase 7 marker count/shape (${markerCount})`);
  }
  for (const [value, label] of [
    [PHASE7_CONTEXT_DECLARATION, 'local recipient context declaration'],
    [PHASE7_CONTEXT_INSERTION, 'validated local recipient context insertion'],
    [PHASE7_JOB_DISPATCH, 'per-recipient job dataset hand-off'],
    [PHASE7_CONTEXT_PROPERTY, 'Activity-bound context property'],
    [PHASE7_CONTEXT_EXTRACTION_BODY, 'localPost context extraction/removal'],
    [PHASE7_LOCALPOST_ADD.split('\n')[0]!.trim(), 'localPost context-aware inbox delivery'],
    [PHASE7_RECIPIENT_SIGNATURE, 'localPostToRecipient dataset parameter'],
    [PHASE7_RECIPIENT_ADD.split('\n')[0]!.trim(), 'localPostToRecipient context-aware inbox delivery'],
    [PHASE7_CONTEXT_AWARE_LOOKUP, 'context-aware account lookup'],
    [PHASE7_JOB.split('\n').slice(0, 5).join('\n'), 'first-attempt-only job dataset']
  ] as [value: string, label: string][]) {
    assertSingleton(source, value, label);
  }
  for (const pristine of PRISTINE_ONLY) {
    if (source.includes(pristine)) throw new Error('[APDM-P7] Existing patch drifted: pristine anchor still present');
  }
}

function assertPhase8Shape(source: string) {
  assertSingleton(source, PHASE8_COMPLETION_MARKER, 'Phase 8 completion marker', 'P8');
  assertSingleton(source, PHASE8_RESULT_MARKER, 'Phase 8 result marker', 'P8');
  assertSingleton(source, PHASE8_RECIPIENT_MARKER, 'Phase 8 recipient marker', 'P8');
  assertSingleton(source, "phase8LocalDeliveryObserver('start', activityToPost);", 'batch start observer', 'P8');
  assertSingleton(
    source,
    "phase8LocalDeliveryObserver('finish', activityToPost, phase8LocalDeliveryError);",
    'batch finish observer',
    'P8'
  );
  assertSingleton(
    source,
    'phase8LocalDeliveryResultObserver(activityToPost, phase8LocalDeliveryResult);',
    'batch result observer',
    'P8'
  );
  assertSingleton(source, PHASE8_RECIPIENT_START, 'recipient start observer', 'P8');
  assertSingleton(source, PHASE8_RECIPIENT_END, 'recipient finish/result observer', 'P8');
}

function assertPhase10ScopeShape(source: string) {
  assertSingleton(source, PHASE10_SCOPE_MARKER, 'Phase 10 scope marker', 'P10');
  assertSingleton(source, PHASE10_SCOPE_DISPATCH, 'reviewed localPost scope dispatch', 'P10');
  assertSingleton(source, PHASE10_JOB_SCOPE_MARKER, 'Phase 10 job scope marker', 'P10');
  assertSingleton(source, PHASE10_JOB_DISPATCH, 'reviewed localPost job scope dispatch', 'P10');
}

function patchOutboxSource(source: string) {
  let patched = source;
  let changed = false;

  if (!patched.includes(PATCH_MARKER)) {
    if (!isOutboxCandidate(patched)) {
      throw new Error(`[APDM-P7] SemApps outbox artifact no longer matches the expected ${EXPECTED_VERSION} contract`);
    }
    patched = replaceExactlyOnce(
      patched,
      P7_DECLARATION_BEFORE,
      PHASE7_CONTEXT_DECLARATION,
      'local recipient declaration'
    );
    patched = replaceExactlyOnce(
      patched,
      P7_INSERTION_BEFORE,
      PHASE7_CONTEXT_INSERTION,
      'validated local recipient insertion'
    );
    patched = replaceExactlyOnce(patched, P7_DISPATCH_BEFORE, PHASE7_DISPATCH_AFTER, 'local delivery dispatch');
    patched = replaceExactlyOnce(
      patched,
      P7_LOCALPOST_BEFORE,
      PHASE7_CONTEXT_EXTRACTION,
      'localPost context extraction'
    );
    patched = replaceExactlyOnce(patched, P7_LOCALPOST_ADD_BEFORE, PHASE7_LOCALPOST_ADD, 'localPost inbox delivery');
    patched = replaceExactlyOnce(
      patched,
      P7_RECIPIENT_SIGNATURE_BEFORE,
      PHASE7_RECIPIENT_SIGNATURE,
      'localPostToRecipient signature'
    );
    patched = replaceExactlyOnce(
      patched,
      P7_RECIPIENT_ADD_BEFORE,
      PHASE7_RECIPIENT_ADD,
      'localPostToRecipient inbox delivery'
    );
    patched = replaceExactlyOnce(patched, P7_ADD_BEFORE, PHASE7_CONTEXT_AWARE_LOOKUP, 'addToLocalInbox account lookup');
    patched = replaceExactlyOnce(patched, P7_JOB_BEFORE, PHASE7_JOB, 'localPost job dataset');
    changed = true;
  }
  assertPhase7PatchShape(patched);

  const phase8Markers = [PHASE8_COMPLETION_MARKER, PHASE8_RESULT_MARKER, PHASE8_RECIPIENT_MARKER].map(m =>
    patched.includes(m)
  );
  if (phase8Markers.some(Boolean) && !phase8Markers.every(Boolean)) {
    throw new Error('[APDM-P8] Existing Phase 8 observation seams are half applied');
  }
  if (!phase8Markers[0]) {
    patched = replaceExactlyOnce(patched, PHASE8_START_BEFORE, PHASE8_START, 'localPost start observer', 'P8');
    patched = replaceExactlyOnce(patched, PHASE8_END_BEFORE, PHASE8_END, 'localPost completion/result observer', 'P8');
    patched = replaceExactlyOnce(
      patched,
      PHASE7_RECIPIENT_SIGNATURE,
      PHASE8_RECIPIENT_START,
      'localPostToRecipient start observer',
      'P8'
    );
    patched = replaceExactlyOnce(
      patched,
      PHASE8_RECIPIENT_END_BEFORE,
      PHASE8_RECIPIENT_END,
      'localPostToRecipient completion observer',
      'P8'
    );
    changed = true;
  }
  assertPhase8Shape(patched);

  const phase10Markers = [PHASE10_SCOPE_MARKER, PHASE10_JOB_SCOPE_MARKER].map(m => patched.includes(m));
  if (phase10Markers[0] !== phase10Markers[1]) {
    throw new Error('[APDM-P10] Existing Phase 10 scope seams are half applied');
  }
  if (!phase10Markers[0]) {
    patched = replaceExactlyOnce(
      patched,
      PHASE7_DIRECT_DISPATCH_TAIL,
      PHASE10_SCOPE_DISPATCH,
      'localPost scope dispatch',
      'P10'
    );
    patched = replaceExactlyOnce(patched, PHASE7_JOB_CALL, PHASE10_JOB_DISPATCH, 'localPost job scope dispatch', 'P10');
    changed = true;
  }
  assertPhase10ScopeShape(patched);

  return { source: patched, changed };
}

function findPackageRoot() {
  return locatePinnedFile(EXPECTED_PACKAGE, RELATIVE_PATH, { label: LABEL }).root;
}

function locateOutboxSource() {
  return locatePinnedFile(EXPECTED_PACKAGE, RELATIVE_PATH, { label: LABEL }).file;
}

function applyPatch() {
  const { root: packageRoot, file: outboxFile } = locatePinnedFile(EXPECTED_PACKAGE, RELATIVE_PATH, { label: LABEL });
  const originalSource = fs.readFileSync(outboxFile, 'utf8');
  const result = patchOutboxSource(originalSource);
  assertModuleSyntax(result.source, LABEL);
  writeIfChanged(outboxFile, originalSource, result.source);
  process.stdout.write(
    `[APDM] ${result.changed ? 'patched' : 'verified'} ${path.relative(packageRoot, outboxFile)} (Phase 7 context reuse, Phase 8 observation, Phase 10 scope seams)\n`
  );
  return { packageRoot, outboxFile, changed: result.changed, source: result.source };
}

if (require.main === module) applyPatch();

module.exports = {
  EXPECTED_PACKAGE,
  EXPECTED_VERSION,
  RELATIVE_PATH,
  PATCH_MARKER,
  PHASE8_COMPLETION_MARKER,
  PHASE8_RESULT_MARKER,
  PHASE8_RECIPIENT_MARKER,
  PHASE10_SCOPE_MARKER,
  PHASE10_JOB_SCOPE_MARKER,
  LOCAL_CONTEXT_SYMBOL_KEY,
  LOCAL_DELIVERY_OBSERVER_SYMBOL_KEY,
  LOCAL_DELIVERY_RESULT_OBSERVER_SYMBOL_KEY,
  LOCAL_DELIVERY_SCOPE_RUNNER_SYMBOL_KEY,
  PHASE7_CONTEXT_DECLARATION,
  PHASE7_CONTEXT_INSERTION,
  PHASE7_CONTEXT_PROPERTY,
  PHASE7_JOB_DISPATCH,
  PHASE7_CONTEXT_EXTRACTION_BODY,
  PHASE7_CONTEXT_EXTRACTION,
  PHASE7_CONTEXT_AWARE_LOOKUP,
  PHASE7_JOB,
  PHASE8_RECIPIENT_START,
  PHASE8_RECIPIENT_END,
  PHASE10_SCOPE_DISPATCH,
  PHASE10_JOB_DISPATCH,
  occurrenceCount: countOccurrences,
  isOutboxCandidate,
  assertPhase7PatchShape,
  assertPhase8Shape,
  assertPhase10ScopeShape,
  findPackageRoot,
  locateOutboxSource,
  patchOutboxSource,
  applyPatch
};
