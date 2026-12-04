'use strict';

// SemApps sync 1.1.4: the synchronizer's Create inbox handler (ActivityPods services/sharing/
// synchronizer.js, podProvider mode) stores the post's object in every local follower's Pod. For
// each follower it first calls isValid(), which runs auth.account.findByWebId only to confirm the
// follower has a local account, then ldp.remote.store without a dataset, which runs
// auth.account.findByWebId again to find the follower's dataset. Both are CONSTRUCT queries on the
// accounts dataset, and the side-effects job already resolved that same account: it calls every
// inbox processor with ctx.meta = { webId: recipientUri, dataset }.
//
// By default (kill switch: APDM_SYNC_REUSE_RECIPIENT_DATASET=false), when ctx.meta.webId is this recipient
// and ctx.meta.dataset is a non-empty string, the Create handler treats the recipient as valid (its
// account was just resolved) and passes that dataset to ldp.remote.store. Otherwise it runs the
// upstream checks. The update/delete handlers and every other behaviour are unchanged.
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const PACKAGE = '@semapps/sync';
const VERSION = '1.1.4';
const MARKER = 'APDM_SYNC_CREATE_REUSE_DATASET_V2';
const ENV = 'APDM_SYNC_REUSE_RECIPIENT_DATASET';

const BEFORE = `      async onReceive(ctx, activity, recipientUri) {
        if (await this.isValid(activity, recipientUri)) {
          for (let resource of arrayOf(activity.object)) {
            const resourceUri = typeof resource === 'string' ? resource : resource['@id'] || resource.id;

            // Ignore if the resource is on the same server
            if (!this.isLocal(resourceUri, recipientUri)) {
              resource = await ctx.call(
                'ldp.remote.store',
                typeof resource === 'string'
                  ? {
                      resourceUri: resource,
                      mirrorGraph: this.settings.mirrorGraph,
                      webId: recipientUri
                    }
                  : {
                      resource: { '@context': activity['@context'], ...resource },
                      mirrorGraph: this.settings.mirrorGraph,
                      webId: recipientUri
                    }
              );
`;

const AFTER = `      async onReceive(ctx, activity, recipientUri) {
        // ${MARKER}: reuse the recipient dataset the side-effects job already resolved.
        const apdmDataset =
          process.env.${ENV} !== 'false' &&
          this.settings.podProvider &&
          ctx &&
          ctx.meta &&
          ctx.meta.webId === recipientUri &&
          typeof ctx.meta.dataset === 'string' &&
          ctx.meta.dataset.length > 0
            ? ctx.meta.dataset
            : undefined;
        const apdmDatasetParam = apdmDataset ? { dataset: apdmDataset } : {};
        if (apdmDataset || (await this.isValid(activity, recipientUri))) {
          for (let resource of arrayOf(activity.object)) {
            const resourceUri = typeof resource === 'string' ? resource : resource['@id'] || resource.id;

            // Ignore if the resource is on the same server
            if (!this.isLocal(resourceUri, recipientUri)) {
              resource = await ctx.call(
                'ldp.remote.store',
                typeof resource === 'string'
                  ? {
                      resourceUri: resource,
                      mirrorGraph: this.settings.mirrorGraph,
                      webId: recipientUri,
                      ...apdmDatasetParam
                    }
                  : {
                      resource: { '@context': activity['@context'], ...resource },
                      mirrorGraph: this.settings.mirrorGraph,
                      webId: recipientUri,
                      ...apdmDatasetParam
                    }
              );
`;

function patchSynchronizer(source) {
  if (source.includes(MARKER)) {
    if (source.includes(BEFORE) || !source.includes(AFTER) || source.split(MARKER).length !== 2) {
      throw new Error('Pinned synchronizer Create dataset patch drifted');
    }
    new vm.Script(source);
    return { source, changed: false };
  }
  if (source.split(BEFORE).length !== 2 || !source.includes('async isValid(activity, recipientUri) {')) {
    throw new Error('Pinned synchronizer Create handler changed; refusing patch');
  }
  const result = source.replace(BEFORE, () => AFTER);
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
        if (pkg.version !== VERSION) throw new Error('Unexpected SemApps sync version');
        const file = path.join(root, 'services', 'synchronizer.js');
        const result = patchSynchronizer(fs.readFileSync(file, 'utf8'));
        if (result.changed) fs.writeFileSync(file, result.source, 'utf8');
        process.stdout.write(
          `[APDM] ${result.changed ? 'patched' : 'verified'} synchronizer Create dataset reuse (default ON, ${ENV}=false opts out)\n`
        );
        return result;
      }
    }
    root = path.dirname(root);
  }
  throw new Error('Cannot locate pinned SemApps sync');
}

if (require.main === module) applyPatch();
module.exports = { MARKER, ENV, BEFORE, AFTER, patchSynchronizer, applyPatch };
