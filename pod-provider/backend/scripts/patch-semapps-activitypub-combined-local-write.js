'use strict';

// SemApps ActivityPub 1.1.4 local delivery stores a post's activity in each local follower's Pod
// with three calls (activitypub.collection.add, ldp.remote.store, activitypub.activity.attach),
// which cost about seven Fuseki round trips per follower. With this patch (default ON, kill switch
// APDM_COMBINED_LOCAL_WRITE=false) deliverRecipient first asks apdm.local-write.storeAndLink to do
// the same writes with one probe and one SPARQL update, with the same events. The synchronizer's
// Create handler (SemApps sync 1.1.4, after the dataset reuse patch) does the same for the post's
// object: ldp.remote.store plus ldp.container.attach into the type's container. storeAndLink declines
// (before writing) anything but the common case, and the upstream calls then run unchanged.
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const PACKAGE = '@semapps/activitypub';
const VERSION = '1.1.4';
const MARKER = 'APDM_COMBINED_LOCAL_WRITE_V1';
const ENV = 'APDM_COMBINED_LOCAL_WRITE';

const BEFORE = `          // Attach activity to the inbox of the recipient
          await this.broker.call(
            'activitypub.collection.add',
            {
              collectionUri: recipientInbox,
              item: activity
            },
            { meta: { dataset } }
          );

          if (this.settings.podProvider) {
            // Store the activity in the dataset of the recipient
            await this.broker.call('ldp.remote.store', {
              resource: objectIdToCurrent(activity),
              mirrorGraph: false, // Store in default graph as activity may not be public
              keepInSync: false, // Activities are immutable
              webId: recipientUri,
              dataset
            });

            await this.broker.call(
              'activitypub.activity.attach',
              {
                resourceUri: activity.id,
                webId: recipientUri
              },
              { meta: { dataset } }
            );
          }

`;

const AFTER = `          // ${MARKER}: one probe and one SPARQL update when the activity is new in this Pod.
          let apdmCombinedHandled = false;
          if (
            this.settings.podProvider &&
            process.env.${ENV} !== 'false' &&
            typeof this.broker.getLocalService === 'function' &&
            this.broker.getLocalService('apdm.local-write')
          ) {
            const apdmResource = objectIdToCurrent(activity);
            const apdmActivitiesContainerUri =
              apdmResource && (apdmResource.id || apdmResource['@id']) === activity.id
                ? await this.broker.call(
                    'activitypub.activity.getContainerUri',
                    { webId: recipientUri },
                    { meta: { dataset } }
                  )
                : undefined;
            if (apdmActivitiesContainerUri) {
              const apdmResult = await this.broker.call(
                'apdm.local-write.storeAndLink',
                {
                  resource: apdmResource,
                  webId: recipientUri,
                  dataset,
                  collectionUris: [recipientInbox],
                  containerUris: [apdmActivitiesContainerUri]
                },
                { meta: { dataset } }
              );
              apdmCombinedHandled = Boolean(apdmResult && apdmResult.handled);
            }
          }

          if (!apdmCombinedHandled) {
            // Attach activity to the inbox of the recipient
            await this.broker.call(
              'activitypub.collection.add',
              {
                collectionUri: recipientInbox,
                item: activity
              },
              { meta: { dataset } }
            );

            if (this.settings.podProvider) {
              // Store the activity in the dataset of the recipient
              await this.broker.call('ldp.remote.store', {
                resource: objectIdToCurrent(activity),
                mirrorGraph: false, // Store in default graph as activity may not be public
                keepInSync: false, // Activities are immutable
                webId: recipientUri,
                dataset
              });

              await this.broker.call(
                'activitypub.activity.attach',
                {
                  resourceUri: activity.id,
                  webId: recipientUri
                },
                { meta: { dataset } }
              );
            }

          }
`;

const SYNC_PACKAGE = '@semapps/sync';
const SYNC_BEFORE = `            // Ignore if the resource is on the same server
            if (!this.isLocal(resourceUri, recipientUri)) {
              resource = await ctx.call(
                'ldp.remote.store',
                typeof resource === 'string'
                  ? {
                      resourceUri: resource,
                      mirrorGraph: this.settings.mirrorGraph,
                      webId: recipientUri,
                      ...apdmDatasetParam
`;

const SYNC_AFTER = `            // Ignore if the resource is on the same server
            if (!this.isLocal(resourceUri, recipientUri)) {
              // ${MARKER}: one probe and one SPARQL update when the object is new in this Pod.
              if (
                apdmDataset &&
                resource &&
                typeof resource === 'object' &&
                process.env.${ENV} !== 'false' &&
                !this.settings.mirrorGraph &&
                !(activity.target && this.settings.synchronizeContainers) &&
                this.settings.attachToLocalContainers &&
                this.settings.podProvider &&
                typeof this.broker.getLocalService === 'function' &&
                this.broker.getLocalService('apdm.local-write')
              ) {
                const apdmResource = { '@context': activity['@context'], ...resource };
                const [apdmContainerUri] = await ctx.call('type-registrations.findContainersUris', {
                  type: apdmResource['@type'] || apdmResource.type,
                  webId: recipientUri
                });
                if (apdmContainerUri) {
                  const apdmResult = await ctx.call('apdm.local-write.storeAndLink', {
                    resource: apdmResource,
                    webId: recipientUri,
                    dataset: apdmDataset,
                    collectionUris: [],
                    containerUris: [apdmContainerUri]
                  });
                  if (apdmResult && apdmResult.handled) continue;
                }
              }
              resource = await ctx.call(
                'ldp.remote.store',
                typeof resource === 'string'
                  ? {
                      resourceUri: resource,
                      mirrorGraph: this.settings.mirrorGraph,
                      webId: recipientUri,
                      ...apdmDatasetParam
`;

function patchSynchronizer(source) {
  if (source.includes(MARKER)) {
    if (source.includes(SYNC_BEFORE) || !source.includes(SYNC_AFTER)) {
      throw new Error('Pinned synchronizer combined local write patch drifted');
    }
    new vm.Script(source);
    return { source, changed: false };
  }
  if (source.split(SYNC_BEFORE).length !== 2) {
    throw new Error('Pinned synchronizer Create handler changed (apply the dataset reuse patch first); refusing patch');
  }
  const result = source.replace(SYNC_BEFORE, () => SYNC_AFTER);
  new vm.Script(result);
  return { source: result, changed: true };
}

function patchOutbox(source) {
  if (source.includes(MARKER)) {
    if (source.includes(BEFORE) || !source.includes(AFTER))
      throw new Error('Pinned outbox combined local write patch drifted');
    new vm.Script(source);
    return { source, changed: false };
  }
  if (source.split(BEFORE).length !== 2) throw new Error('Pinned outbox deliverRecipient changed; refusing patch');
  const result = source.replace(BEFORE, () => AFTER);
  new vm.Script(result);
  return { source: result, changed: true };
}

function packageRoot(name, version) {
  let root = path.dirname(require.resolve(name));
  while (root !== path.dirname(root)) {
    const manifest = path.join(root, 'package.json');
    if (fs.existsSync(manifest)) {
      const pkg = JSON.parse(fs.readFileSync(manifest, 'utf8'));
      if (pkg.name === name) {
        if (pkg.version !== version) throw new Error(`Unexpected ${name} version`);
        return root;
      }
    }
    root = path.dirname(root);
  }
  throw new Error(`Cannot locate pinned ${name}`);
}

function applyPatch() {
  const targets = [
    [path.join(packageRoot(PACKAGE, VERSION), 'services', 'activitypub', 'subservices', 'outbox.js'), patchOutbox],
    [path.join(packageRoot(SYNC_PACKAGE, VERSION), 'services', 'synchronizer.js'), patchSynchronizer]
  ];
  const results = targets.map(([file, patch]) => ({ file, ...patch(fs.readFileSync(file, 'utf8')) }));
  // Write only after both files validated, so a refusal never leaves one half applied.
  for (const result of results) if (result.changed) fs.writeFileSync(result.file, result.source, 'utf8');
  process.stdout.write(
    `[APDM] ${results.some(r => r.changed) ? 'patched' : 'verified'} combined local write in outbox and synchronizer (default ON, ${ENV}=false opts out)\n`
  );
  return results;
}

if (require.main === module) applyPatch();
module.exports = { MARKER, ENV, BEFORE, AFTER, SYNC_BEFORE, SYNC_AFTER, patchOutbox, patchSynchronizer, applyPatch };
