'use strict';

// SemApps ActivityPub 1.1.4 local delivery (outbox localPost) first awaits
// activitypub.side-effects.processInbox for ALL local recipients, and only then starts the
// bounded-concurrency per-recipient inbox delivery. processInbox runs one Bull job whose loop is
// strictly serial: for every recipient it calls auth.account.findDatasetByWebId (a CONSTRUCT on
// the accounts dataset, already done by outbox.post moments earlier) and then every inbox
// processor's matcher/handler, one recipient after another. For a post to N followers that is
// N serial account lookups plus N x processors, before the first follower receives anything.
//
// By default the patched code below is ON, bounded like inbox delivery (APDM_LOCAL_DELIVERY_
// CONCURRENCY, default 4). APDM_INBOX_SIDE_EFFECTS_CONCURRENCY=<1..32> sets the bound explicitly;
// =off (or false / 0) is the kill switch and restores the upstream serial loop; any other value
// also falls back to upstream. When on, the patched code:
//   1. passes the datasets that outbox.post already resolved for its local recipients to the job
//      (recipient URI -> account username), so the job skips its per-recipient account lookup
//      whenever a dataset is known; unknown recipients still use the upstream lookup;
//   2. processes recipients with at most that many in flight. Each recipient's processors still run
//      one after another in registration order, with the same matcher, handler, fetcher and logs.
// Failure semantics are kept: processor errors are collected and reported exactly as upstream; an
// unexpected exception stops further recipients from starting, waits for those in flight and is
// rethrown (upstream stops at the same point because its loop is sequential).
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const PACKAGE = '@semapps/activitypub';
const VERSION = '1.1.4';
const MARKER = 'APDM_INBOX_SIDE_EFFECTS_PARALLEL_V2';
const ENV = 'APDM_INBOX_SIDE_EFFECTS_CONCURRENCY';

const ACTION_BEFORE = `    async processInbox(ctx) {
      const { activity, recipients } = ctx.params;

      const job = await this.createJob(
        'processInbox',
        activity.id,
        { activity, recipients },`;

const ACTION_AFTER = `    async processInbox(ctx) {
      const { activity, recipients, apdmRecipientDatasets } = ctx.params; // ${MARKER}

      const job = await this.createJob(
        'processInbox',
        activity.id,
        apdmRecipientDatasets && typeof apdmRecipientDatasets === 'object' && !Array.isArray(apdmRecipientDatasets)
          ? { activity, recipients, apdmRecipientDatasets }
          : { activity, recipients },`;

const LOOP_BEFORE = `        try {
          // Process activity for each recipient and activity handler.
          for (const recipientUri of recipients) {
            this.logger.info(\`Processing activity \${activity.id} received in the inbox of \${recipientUri}...\`);
            job.log(\`Processing activity for recipient \${recipientUri}...\`);

            const dataset = this.settings.podProvider
              ? await this.broker.call('auth.account.findDatasetByWebId', { webId: recipientUri })
              : undefined;
            const fetcher = resourceUri => this.fetch(resourceUri, recipientUri, dataset);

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
                } else if (match && result) {
                  job.log(
                    \`SUCCESS \${processor.key} (\${processor.actionName}): \${
                      typeof result === 'object' ? JSON.stringify(result) : result
                    }\`
                  );
                } else {
                  job.log(\`SKIP \${processor.key} (\${processor.actionName})\`);
                }
              }
            }
          }
        } catch (error) {`;

const LOOP_AFTER = `        try {
          // Process activity for each recipient and activity handler.
          // ${MARKER}: optional bounded concurrency across recipients and reuse of known datasets.
          const apdmConcurrencyRaw = process.env.${ENV};
          const apdmDeliveryRaw = process.env.APDM_LOCAL_DELIVERY_CONCURRENCY;
          const apdmEnabled =
            apdmConcurrencyRaw === undefined ||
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
          const apdmKnownDatasets =
            apdmEnabled &&
            job.data.apdmRecipientDatasets &&
            typeof job.data.apdmRecipientDatasets === 'object' &&
            !Array.isArray(job.data.apdmRecipientDatasets)
              ? job.data.apdmRecipientDatasets
              : undefined;
          const processRecipient = async recipientUri => {
            this.logger.info(\`Processing activity \${activity.id} received in the inbox of \${recipientUri}...\`);
            job.log(\`Processing activity for recipient \${recipientUri}...\`);

            const knownDataset =
              apdmKnownDatasets && Object.prototype.hasOwnProperty.call(apdmKnownDatasets, recipientUri)
                ? apdmKnownDatasets[recipientUri]
                : undefined;
            const dataset = this.settings.podProvider
              ? typeof knownDataset === 'string' && knownDataset.length > 0
                ? knownDataset
                : await this.broker.call('auth.account.findDatasetByWebId', { webId: recipientUri })
              : undefined;
            const fetcher = resourceUri => this.fetch(resourceUri, recipientUri, dataset);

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
                } else if (match && result) {
                  job.log(
                    \`SUCCESS \${processor.key} (\${processor.actionName}): \${
                      typeof result === 'object' ? JSON.stringify(result) : result
                    }\`
                  );
                } else {
                  job.log(\`SKIP \${processor.key} (\${processor.actionName})\`);
                }
              }
            }
          };

          if (apdmConcurrency <= 1) {
            for (const recipientUri of recipients) {
              await processRecipient(recipientUri);
            }
          } else {
            let apdmNextIndex = 0;
            let apdmFirstError;
            let apdmFailed = false;
            const apdmWorker = async () => {
              while (!apdmFailed) {
                const index = apdmNextIndex;
                apdmNextIndex += 1;
                if (index >= recipients.length) return;
                try {
                  await processRecipient(recipients[index]);
                } catch (e) {
                  if (!apdmFailed) {
                    apdmFailed = true;
                    apdmFirstError = e;
                  }
                }
              }
            };
            await Promise.all(
              Array.from({ length: Math.min(apdmConcurrency, recipients.length) }, () => apdmWorker())
            );
            if (apdmFailed) throw apdmFirstError;
          }
        } catch (error) {`;

const OUTBOX_BEFORE = `        await this.broker.call('activitypub.side-effects.processInbox', { activity: activityToPost, recipients });`;

const OUTBOX_AFTER = `        // ${MARKER}: hand the datasets resolved by outbox.post to the side-effects job.
        const apdmRecipientDatasets = {};
        if (
          this.settings.podProvider &&
          localRecipientContexts instanceof Map &&
          (process.env.${ENV} === undefined ||
            process.env.${ENV} === '' ||
            /^[1-9]\\d*$/u.test(process.env.${ENV}))
        ) {
          for (const [recipientUri, context] of localRecipientContexts) {
            if (context && typeof context.dataset === 'string' && context.dataset.length > 0) {
              apdmRecipientDatasets[recipientUri] = context.dataset;
            }
          }
        }
        await this.broker.call(
          'activitypub.side-effects.processInbox',
          Object.keys(apdmRecipientDatasets).length > 0
            ? { activity: activityToPost, recipients, apdmRecipientDatasets }
            : { activity: activityToPost, recipients }
        );`;

function replaceOnce(source, before, after, label) {
  if (source.split(before).length !== 2) throw new Error(`Pinned ${label} changed; refusing patch`);
  return source.replace(before, () => after);
}

function patchSideEffects(source) {
  if (source.includes(MARKER)) {
    if (
      source.includes(ACTION_BEFORE) ||
      source.includes(LOOP_BEFORE) ||
      !source.includes(ACTION_AFTER) ||
      !source.includes(LOOP_AFTER)
    ) {
      throw new Error('Pinned side-effects processInbox patch drifted');
    }
    new vm.Script(source);
    return { source, changed: false };
  }
  let result = replaceOnce(source, ACTION_BEFORE, ACTION_AFTER, 'side-effects processInbox action');
  result = replaceOnce(result, LOOP_BEFORE, LOOP_AFTER, 'side-effects processInbox job');
  new vm.Script(result);
  return { source: result, changed: true };
}

function patchOutbox(source) {
  if (source.includes(MARKER)) {
    if (source.includes(OUTBOX_BEFORE) || !source.includes(OUTBOX_AFTER)) {
      throw new Error('Pinned outbox processInbox patch drifted');
    }
    new vm.Script(source);
    return { source, changed: false };
  }
  if (!source.includes("Symbol.for('semapps-atproto.apdm.local-recipient-contexts')")) {
    throw new Error('Outbox local recipient contexts (APDM-P7) missing; apply the local delivery patches first');
  }
  const result = replaceOnce(source, OUTBOX_BEFORE, OUTBOX_AFTER, 'outbox localPost processInbox call');
  new vm.Script(result);
  return { source: result, changed: true };
}

function applyPatch() {
  let root = path.dirname(require.resolve(PACKAGE));
  while (root !== path.dirname(root)) {
    const manifest = path.join(root, 'package.json');
    if (fs.existsSync(manifest)) {
      const pkg = JSON.parse(fs.readFileSync(manifest, 'utf8'));
      if (pkg.name === PACKAGE) {
        if (pkg.version !== VERSION) throw new Error('Unexpected SemApps ActivityPub version');
        const dir = path.join(root, 'services', 'activitypub', 'subservices');
        const results = [
          ['side-effects.js', patchSideEffects],
          ['outbox.js', patchOutbox]
        ].map(([name, patch]) => {
          const file = path.join(dir, name);
          const result = patch(fs.readFileSync(file, 'utf8'));
          return { file, ...result };
        });
        // Write only after both files validated, so a refusal never leaves one half applied.
        for (const result of results) if (result.changed) fs.writeFileSync(result.file, result.source, 'utf8');
        process.stdout.write(
          `[APDM] ${results.some(r => r.changed) ? 'patched' : 'verified'} side-effects processInbox (default ON, ${ENV}=off opts out)\n`
        );
        return results;
      }
    }
    root = path.dirname(root);
  }
  throw new Error('Cannot locate pinned SemApps ActivityPub');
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
  patchSideEffects,
  patchOutbox,
  applyPatch
};
