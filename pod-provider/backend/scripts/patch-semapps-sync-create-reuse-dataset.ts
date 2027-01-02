'use strict';

// SemApps sync 1.3.6 (dist/services/synchronizer.js): the synchronizer's Create inbox handler
// (ActivityPods services/sharing/synchronizer.mts, podProvider mode) stores the post's object in every
// local follower's Pod. For each follower it first calls isValid(), which runs
// auth.account.findByWebId only to confirm the follower has a local account, then ldp.remote.store
// without a dataset, which runs auth.account.findByWebId again to find the follower's dataset. Both are
// CONSTRUCT queries on the accounts dataset, and the side-effects job already resolved that same
// account: it calls every inbox processor with ctx.meta = { webId: recipientUri, dataset }.
//
// By default (kill switch: APDM_SYNC_REUSE_RECIPIENT_DATASET=false), when ctx.meta.webId is this recipient
// and ctx.meta.dataset is a non-empty string, the Create handler treats the recipient as valid (its
// account was just resolved) and passes that dataset to ldp.remote.store. Otherwise it runs the
// upstream checks. replicatePublicVisibility (upstream db91c60b), the update/delete handlers and every
// other behaviour are unchanged.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const PACKAGE = '@semapps/sync';
const VERSION = SEMAPPS_VERSION;
const RELATIVE_PATH = 'services/synchronizer.js';
const MARKER = 'APDM_SYNC_CREATE_REUSE_DATASET_V2';
const ENV = 'APDM_SYNC_REUSE_RECIPIENT_DATASET';
const LABEL = '[APDM sync]';

const TS_SETTINGS =
  "// @ts-expect-error TS(2339): Property 'settings' does not exist on type '{ matc... Remove this comment to see the full error message";

const BEFORE = `            async onReceive(ctx, activity, recipientUri) {
                // @ts-expect-error TS(2339): Property 'isValid' does not exist on type '{ match... Remove this comment to see the full error message
                if (await this.isValid(activity, recipientUri)) {
                    for (let resource of arrayOf(activity.object)) {
                        const resourceUri = typeof resource === 'string' ? resource : resource['@id'] || resource.id;
                        // Ignore if the resource is on the same server
                        // @ts-expect-error TS(2339): Property 'isLocal' does not exist on type '{ match... Remove this comment to see the full error message
                        if (!this.isLocal(resourceUri, recipientUri)) {
                            resource = await ctx.call('ldp.remote.store', typeof resource === 'string'
                                ? {
                                    resourceUri: resource,
                                    ${TS_SETTINGS}
                                    mirrorGraph: this.settings.mirrorGraph,
                                    webId: recipientUri
                                }
                                : {
                                    resource: { '@context': activity['@context'], ...resource },
                                    ${TS_SETTINGS}
                                    mirrorGraph: this.settings.mirrorGraph,
                                    webId: recipientUri
                                });
`;

const AFTER = `            async onReceive(ctx, activity, recipientUri) {
                // ${MARKER}: reuse the recipient dataset the side-effects job already resolved.
                const apdmDataset = process.env.${ENV} !== 'false' &&
                    this.settings.podProvider &&
                    ctx &&
                    ctx.meta &&
                    ctx.meta.webId === recipientUri &&
                    typeof ctx.meta.dataset === 'string' &&
                    ctx.meta.dataset.length > 0
                    ? ctx.meta.dataset
                    : undefined;
                const apdmDatasetParam = apdmDataset ? { dataset: apdmDataset } : {};
                // @ts-expect-error TS(2339): Property 'isValid' does not exist on type '{ match... Remove this comment to see the full error message
                if (apdmDataset || (await this.isValid(activity, recipientUri))) {
                    for (let resource of arrayOf(activity.object)) {
                        const resourceUri = typeof resource === 'string' ? resource : resource['@id'] || resource.id;
                        // Ignore if the resource is on the same server
                        // @ts-expect-error TS(2339): Property 'isLocal' does not exist on type '{ match... Remove this comment to see the full error message
                        if (!this.isLocal(resourceUri, recipientUri)) {
                            resource = await ctx.call('ldp.remote.store', typeof resource === 'string'
                                ? {
                                    resourceUri: resource,
                                    ${TS_SETTINGS}
                                    mirrorGraph: this.settings.mirrorGraph,
                                    webId: recipientUri,
                                    ...apdmDatasetParam
                                }
                                : {
                                    resource: { '@context': activity['@context'], ...resource },
                                    ${TS_SETTINGS}
                                    mirrorGraph: this.settings.mirrorGraph,
                                    webId: recipientUri,
                                    ...apdmDatasetParam
                                });
`;

// The combined local write patch (applied later) inserts its block between these two halves, so the
// verifier pins each half instead of the whole replacement.
const SPLIT_LINE = '                        if (!this.isLocal(resourceUri, recipientUri)) {\n';
const AFTER_HEAD = AFTER.slice(0, AFTER.indexOf(SPLIT_LINE) + SPLIT_LINE.length);
const AFTER_TAIL = AFTER.slice(AFTER.indexOf(SPLIT_LINE) + SPLIT_LINE.length);

// Upstream db91c60b: the Create handler replicates the public visibility right after storing.
const CREATE_REPLICATE = `                            // @ts-expect-error TS(2339): Property 'replicatePublicVisibility' does not exist on type '{ matc...
                            await this.replicatePublicVisibility(ctx, activity, resourceUri, recipientUri);
`;

function patchSynchronizer(source: string) {
  if (source.includes(MARKER)) {
    if (
      source.includes(BEFORE) ||
      countOccurrences(source, AFTER_HEAD) !== 1 ||
      countOccurrences(source, AFTER_TAIL) !== 1 ||
      source.indexOf(AFTER_HEAD) > source.indexOf(AFTER_TAIL) ||
      countOccurrences(source, MARKER) !== 1
    ) {
      throw new Error('Pinned synchronizer Create dataset patch drifted');
    }
    return { source, changed: false };
  }
  if (
    countOccurrences(source, BEFORE) !== 1 ||
    countOccurrences(source, BEFORE + CREATE_REPLICATE) !== 1 ||
    !source.includes('async isValid(activity, recipientUri) {')
  ) {
    throw new Error('Pinned synchronizer Create handler changed; refusing patch');
  }
  return { source: source.replace(BEFORE, () => AFTER), changed: true };
}

function applyPatch() {
  const { file } = locatePinnedFile(PACKAGE, RELATIVE_PATH, { label: LABEL, expectedVersion: VERSION });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchSynchronizer(original);
  assertModuleSyntax(result.source, LABEL);
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `[APDM] ${result.changed ? 'patched' : 'verified'} synchronizer Create dataset reuse (default ON, ${ENV}=false opts out)\n`
  );
  return { file, ...result };
}

if (require.main === module) applyPatch();
module.exports = { MARKER, ENV, BEFORE, AFTER, AFTER_HEAD, AFTER_TAIL, patchSynchronizer, applyPatch };
