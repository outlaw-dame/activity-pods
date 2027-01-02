'use strict';

// SemApps ActivityPub 1.3.6 local delivery runs activitypub.side-effects.processInbox before storing the
// activity in each local inbox. The processInbox job calls auth.account.findDatasetByWebId (a CONSTRUCT
// on the accounts dataset) for every recipient, although outbox.post resolved the same accounts moments
// earlier, and its recipient loop is strictly serial.
//
// Two delivery paths exist since upstream cef5afa1 (see patch-semapps-activitypub-local-delivery.ts):
//  - per-recipient localPost jobs (production): localPostToRecipient calls processInbox for ONE recipient.
//    This patch passes the dataset the job carries (Phase 7) as apdmRecipientDatasets, so the job skips
//    its account lookup. The recipient concurrency below is moot there (one recipient per job); the
//    number of jobs in flight is bounded by the localPost queue concurrency (Phase 9).
//  - direct localPost(recipients, activity) (no queue, or NODE_ENV=test): one processInbox job for all
//    recipients. This patch passes every dataset outbox.post resolved, and the job processes recipients
//    with at most APDM_INBOX_SIDE_EFFECTS_CONCURRENCY (default: APDM_LOCAL_DELIVERY_CONCURRENCY, itself
//    default 4) in flight. Each recipient's processors still run one after another in priority order.
//
// Kill switch: APDM_INBOX_SIDE_EFFECTS_CONCURRENCY=off (or any value that is not a positive integer)
// restores the upstream serial loop and the per-recipient lookup, and outbox stops passing datasets.
// Failure semantics are kept: processor errors are collected and reported exactly as upstream; an
// unexpected exception stops further recipients from starting, waits for those in flight and is
// rethrown (upstream stops at the same point because its loop is sequential).

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const PACKAGE = '@semapps/activitypub';
const VERSION = SEMAPPS_VERSION;
const SIDE_EFFECTS_PATH = 'services/activitypub/subservices/side-effects.js';
const OUTBOX_PATH = 'services/activitypub/subservices/outbox.js';
const MARKER = 'APDM_INBOX_SIDE_EFFECTS_PARALLEL_V2';
const ENV = 'APDM_INBOX_SIDE_EFFECTS_CONCURRENCY';
const LABEL = '[APDM side-effects]';

const ENABLED_EXPRESSION = `(process.env.${ENV} === undefined ||
                process.env.${ENV} === '' ||
                /^[1-9]\\d*$/u.test(process.env.${ENV}))`;

const ACTION_BEFORE = `                const { activity, recipients } = ctx.params;
                const job = await this.createJob('processInbox', activity.id, { activity, recipients }, queueOptions);`;

const ACTION_AFTER = `                const { activity, recipients, apdmRecipientDatasets } = ctx.params; // ${MARKER}
                const job = await this.createJob('processInbox', activity.id, apdmRecipientDatasets && typeof apdmRecipientDatasets === 'object' && !Array.isArray(apdmRecipientDatasets)
                    ? { activity, recipients, apdmRecipientDatasets }
                    : { activity, recipients }, queueOptions);`;

const LOOP_BEFORE = `                try {
                    // Process activity for each recipient and activity handler.
                    for (const recipientUri of recipients) {
                        // @ts-expect-error TS(2339): Property 'logger' does not exist on type '{ name: ... Remove this comment to see the full error message
                        this.logger.info(\`Processing activity \${activity.id} received in the inbox of \${recipientUri}...\`);
                        job.log(\`Processing activity for recipient \${recipientUri}...\`);
                        // @ts-expect-error TS(2339): Property 'settings' does not exist on type '{ name... Remove this comment to see the full error message
                        const dataset = this.settings.podProvider
                            ? // @ts-expect-error TS(2339): Property 'broker' does not exist on type '{ name: ... Remove this comment to see the full error message
                                await this.broker.call('auth.account.findDatasetByWebId', { webId: recipientUri })
                            : undefined;
                        // @ts-expect-error TS(2339): Property 'fetch' does not exist on type '{ name: s... Remove this comment to see the full error message
                        const fetcher = (resourceUri) => this.fetch(resourceUri, recipientUri, dataset);
                        // @ts-expect-error TS(2551): Property 'processors' does not exist on type '{ na... Remove this comment to see the full error message
                        for (const processor of this.processors) {
                            if (processor.boxTypes.includes('inbox')) {
                                let error;
                                let match;
                                let result;
                                // @ts-expect-error TS(2339): Property 'runInboxProcessor' does not exist on typ... Remove this comment to see the full error message
                                ({ error, match, result, dereferencedActivity } = await this.runInboxProcessor({
                                    processor,
                                    recipientUri,
                                    dataset,
                                    fetcher,
                                    activity
                                }));
                                if (match && error) {
                                    job.log(\`ERROR \${processor.key} (\${processor.actionName}): \${error.message}\`);
                                    errors.push(processor.key);
                                }
                                else if (match && result) {
                                    job.log(\`SUCCESS \${processor.key} (\${processor.actionName}): \${typeof result === 'object' ? JSON.stringify(result) : result}\`);
                                }
                                else {
                                    job.log(\`SKIP \${processor.key} (\${processor.actionName})\`);
                                }
                            }
                        }
                    }
                }
                catch (error) {`;

const LOOP_AFTER = `                try {
                    // Process activity for each recipient and activity handler.
                    // ${MARKER}: optional bounded concurrency across recipients and reuse of known datasets.
                    const apdmConcurrencyRaw = process.env.${ENV};
                    const apdmDeliveryRaw = process.env.APDM_LOCAL_DELIVERY_CONCURRENCY;
                    const apdmEnabled = apdmConcurrencyRaw === undefined ||
                        apdmConcurrencyRaw === '' ||
                        /^[1-9]\\d*$/u.test(apdmConcurrencyRaw);
                    const apdmConcurrency = !apdmEnabled
                        ? 1
                        : /^[1-9]\\d*$/u.test(apdmConcurrencyRaw || '')
                            ? Math.min(Number(apdmConcurrencyRaw), 32)
                            : apdmDeliveryRaw === undefined || apdmDeliveryRaw === ''
                                ? 4
                                : /^[1-9]\\d*$/u.test(apdmDeliveryRaw)
                                    ? Math.min(Number(apdmDeliveryRaw), 32)
                                    : 1;
                    const apdmKnownDatasets = apdmEnabled &&
                        job.data.apdmRecipientDatasets &&
                        typeof job.data.apdmRecipientDatasets === 'object' &&
                        !Array.isArray(job.data.apdmRecipientDatasets)
                        ? job.data.apdmRecipientDatasets
                        : undefined;
                    const processRecipient = async (recipientUri) => {
                        this.logger.info(\`Processing activity \${activity.id} received in the inbox of \${recipientUri}...\`);
                        job.log(\`Processing activity for recipient \${recipientUri}...\`);
                        const knownDataset = apdmKnownDatasets && Object.prototype.hasOwnProperty.call(apdmKnownDatasets, recipientUri)
                            ? apdmKnownDatasets[recipientUri]
                            : undefined;
                        const dataset = this.settings.podProvider
                            ? typeof knownDataset === 'string' && knownDataset.length > 0
                                ? knownDataset
                                : await this.broker.call('auth.account.findDatasetByWebId', { webId: recipientUri })
                            : undefined;
                        const fetcher = (resourceUri) => this.fetch(resourceUri, recipientUri, dataset);
                        for (const processor of this.processors) {
                            if (processor.boxTypes.includes('inbox')) {
                                let error;
                                let match;
                                let result;
                                ({ error, match, result, dereferencedActivity } = await this.runInboxProcessor({
                                    processor,
                                    recipientUri,
                                    dataset,
                                    fetcher,
                                    activity
                                }));
                                if (match && error) {
                                    job.log(\`ERROR \${processor.key} (\${processor.actionName}): \${error.message}\`);
                                    errors.push(processor.key);
                                }
                                else if (match && result) {
                                    job.log(\`SUCCESS \${processor.key} (\${processor.actionName}): \${typeof result === 'object' ? JSON.stringify(result) : result}\`);
                                }
                                else {
                                    job.log(\`SKIP \${processor.key} (\${processor.actionName})\`);
                                }
                            }
                        }
                    };
                    if (apdmConcurrency <= 1) {
                        for (const recipientUri of recipients) {
                            await processRecipient(recipientUri);
                        }
                    }
                    else {
                        let apdmNextIndex = 0;
                        let apdmFirstError;
                        let apdmFailed = false;
                        const apdmWorker = async () => {
                            while (!apdmFailed) {
                                const index = apdmNextIndex;
                                apdmNextIndex += 1;
                                if (index >= recipients.length)
                                    return;
                                try {
                                    await processRecipient(recipients[index]);
                                }
                                catch (e) {
                                    if (!apdmFailed) {
                                        apdmFailed = true;
                                        apdmFirstError = e;
                                    }
                                }
                            }
                        };
                        await Promise.all(Array.from({ length: Math.min(apdmConcurrency, recipients.length) }, () => apdmWorker()));
                        if (apdmFailed)
                            throw apdmFirstError;
                    }
                }
                catch (error) {`;

// Direct localPost path (after Phase 7/8/9): hand every dataset resolved by outbox.post to the job.
const OUTBOX_BEFORE = `                await this.broker.call('activitypub.side-effects.processInbox', { activity: activityToPost, recipients });`;

const OUTBOX_AFTER = `                // ${MARKER}: hand the datasets resolved by outbox.post to the side-effects job.
                const apdmRecipientDatasets = {};
                if (this.settings.podProvider &&
                    localRecipientContexts instanceof Map &&
                    ${ENABLED_EXPRESSION}) {
                    for (const [recipientUri, context] of localRecipientContexts) {
                        if (context && typeof context.dataset === 'string' && context.dataset.length > 0) {
                            apdmRecipientDatasets[recipientUri] = context.dataset;
                        }
                    }
                }
                await this.broker.call('activitypub.side-effects.processInbox', Object.keys(apdmRecipientDatasets).length > 0
                    ? { activity: activityToPost, recipients, apdmRecipientDatasets }
                    : { activity: activityToPost, recipients });`;

// Per-recipient job path (after Phase 7): hand the dataset the localPost job carries.
const OUTBOX_RECIPIENT_BEFORE = `            await this.broker.call('activitypub.side-effects.processInbox', {
                activity: activityToPost,
                recipients: [recipientUri]
            });`;

const OUTBOX_RECIPIENT_AFTER = `            // ${MARKER}: hand the dataset this localPost job carries to the side-effects job.
            await this.broker.call('activitypub.side-effects.processInbox', this.settings.podProvider &&
                typeof apdmRecipientDataset === 'string' &&
                apdmRecipientDataset.length > 0 &&
                ${ENABLED_EXPRESSION}
                ? { activity: activityToPost, recipients: [recipientUri], apdmRecipientDatasets: { [recipientUri]: apdmRecipientDataset } }
                : {
                    activity: activityToPost,
                    recipients: [recipientUri]
                });`;

function replaceOnce(source: string, before: string, after: string, label: string) {
  if (countOccurrences(source, before) !== 1) throw new Error(`${LABEL} Pinned ${label} changed; refusing patch`);
  return source.replace(before, () => after);
}

function patchSideEffects(source: string) {
  if (source.includes(MARKER)) {
    if (
      source.includes(ACTION_BEFORE) ||
      source.includes(LOOP_BEFORE) ||
      countOccurrences(source, ACTION_AFTER) !== 1 ||
      countOccurrences(source, LOOP_AFTER) !== 1 ||
      countOccurrences(source, MARKER) !== 2
    ) {
      throw new Error('Pinned side-effects processInbox patch drifted');
    }
    return { source, changed: false };
  }
  if (!source.includes('export default ActivitypubSideEffectsSchema;')) {
    throw new Error(`${LABEL} Pinned side-effects artifact changed; refusing patch`);
  }
  let result = replaceOnce(source, ACTION_BEFORE, ACTION_AFTER, 'side-effects processInbox action');
  result = replaceOnce(result, LOOP_BEFORE, LOOP_AFTER, 'side-effects processInbox job');
  return { source: result, changed: true };
}

function patchOutbox(source: string) {
  if (source.includes(MARKER)) {
    if (
      source.includes(OUTBOX_BEFORE) ||
      source.includes(OUTBOX_RECIPIENT_BEFORE) ||
      countOccurrences(source, OUTBOX_AFTER) !== 1 ||
      countOccurrences(source, OUTBOX_RECIPIENT_AFTER) !== 1 ||
      countOccurrences(source, MARKER) !== 2
    ) {
      throw new Error('Pinned outbox processInbox patch drifted');
    }
    return { source, changed: false };
  }
  if (
    !source.includes("Symbol.for('semapps-atproto.apdm.local-recipient-contexts')") ||
    !source.includes('async localPostToRecipient(recipientUri, activityToPost, apdmRecipientDataset) {')
  ) {
    throw new Error('Outbox local recipient contexts (APDM-P7) missing; apply the local delivery patches first');
  }
  let result = replaceOnce(source, OUTBOX_BEFORE, OUTBOX_AFTER, 'outbox localPost processInbox call');
  result = replaceOnce(
    result,
    OUTBOX_RECIPIENT_BEFORE,
    OUTBOX_RECIPIENT_AFTER,
    'outbox localPostToRecipient processInbox call'
  );
  return { source: result, changed: true };
}

function applyPatch() {
  const results = (
    [
      [SIDE_EFFECTS_PATH, patchSideEffects],
      [OUTBOX_PATH, patchOutbox]
    ] as [string, (source: string) => { source: string; changed: boolean }][]
  ).map(([relativePath, patch]) => {
    const { file } = locatePinnedFile(PACKAGE, relativePath, { label: LABEL, expectedVersion: VERSION });
    const original = fs.readFileSync(file, 'utf8');
    const result = patch(original);
    assertModuleSyntax(result.source, LABEL);
    return { file, original, ...result };
  });
  // Write only after both files validated, so a refusal never leaves one half applied.
  for (const result of results) writeIfChanged(result.file, result.original, result.source);
  process.stdout.write(
    `[APDM] ${results.some(r => r.changed) ? 'patched' : 'verified'} side-effects processInbox (default ON, ${ENV}=off opts out)\n`
  );
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the original text is not returned
  return results.map(({ original, ...rest }) => rest);
}

if (require.main === module) applyPatch();
module.exports = {
  MARKER,
  ENV,
  ACTION_BEFORE,
  ACTION_AFTER,
  LOOP_BEFORE,
  LOOP_AFTER,
  OUTBOX_BEFORE,
  OUTBOX_AFTER,
  OUTBOX_RECIPIENT_BEFORE,
  OUTBOX_RECIPIENT_AFTER,
  patchSideEffects,
  patchOutbox,
  applyPatch
};
