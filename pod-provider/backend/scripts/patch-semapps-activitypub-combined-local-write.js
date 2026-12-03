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
const MARKER = 'APDM_COMBINED_LOCAL_WRITE_V2';
const ENV = 'APDM_COMBINED_LOCAL_WRITE';
const MERGE_MARKER = 'APDM_MERGED_LOCAL_DELIVERY_V1';
const MERGE_ENV = 'APDM_MERGE_LOCAL_DELIVERY';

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
              try {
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
              } catch (apdmError) {
                // Same as the inbound paths: a failed combined write falls back to the upstream steps.
                this.logger.warn('Combined local write for ' + activity.id + ' failed, storing it step by step: ' + apdmError.message);
              }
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
                try {
                const [apdmContainerUri] = await ctx.call('type-registrations.findContainersUris', {
                  type: apdmResource['@type'] || apdmResource.type,
                  webId: recipientUri
                });
                if (apdmContainerUri) {
                  // ${MERGE_MARKER}: when this Pod is also a local delivery target of the post, store the
                  // post's activity (inbox item, activities container) in the same update as its object.
                  const apdmMergeRegistry = globalThis[Symbol.for('semapps-atproto.apdm.merged-local-delivery')];
                  const apdmPending =
                    process.env.${MERGE_ENV} !== 'false' && apdmMergeRegistry instanceof Map
                      ? apdmMergeRegistry.get(activity.id)
                      : undefined;
                  if (apdmPending && apdmPending.recipients.has(recipientUri) && !apdmPending.delivered.has(recipientUri)) {
                    const apdmInboxUri = await ctx.call(
                      'activitypub.actor.getCollectionUri',
                      { actorUri: recipientUri, predicate: 'inbox', webId: 'system' },
                      { meta: { dataset: apdmDataset } }
                    );
                    const apdmActivitiesContainerUri = await ctx.call(
                      'activitypub.activity.getContainerUri',
                      { webId: recipientUri },
                      { meta: { dataset: apdmDataset } }
                    );
                    if (apdmInboxUri && apdmActivitiesContainerUri) {
                      const apdmMerged = await ctx.call('apdm.local-write.storeAndLinkMany', {
                        webId: recipientUri,
                        dataset: apdmDataset,
                        items: [
                          { resource: apdmResource, collectionUris: [], containerUris: [apdmContainerUri] },
                          {
                            resource: apdmPending.resource,
                            collectionUris: [apdmInboxUri],
                            containerUris: [apdmActivitiesContainerUri]
                          }
                        ]
                      });
                      if (apdmMerged && apdmMerged.handled) {
                        apdmPending.delivered.add(recipientUri);
                        continue;
                      }
                    }
                  }
                  const apdmResult = await ctx.call('apdm.local-write.storeAndLink', {
                    resource: apdmResource,
                    webId: recipientUri,
                    dataset: apdmDataset,
                    collectionUris: [],
                    containerUris: [apdmContainerUri]
                  });
                  if (apdmResult && apdmResult.handled) continue;
                }
                } catch (apdmError) {
                  // A failed combined write falls back to the upstream ldp.remote.store below.
                  this.logger.warn('Combined local write for ' + resourceUri + ' failed, storing it step by step: ' + apdmError.message);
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

const ACCOUNT_MARKER = 'APDM_BATCH_ACCOUNT_LOOKUP_V1';
const ACCOUNT_ENV = 'APDM_BATCH_ACCOUNT_LOOKUP';
const ACCOUNT_BEFORE = `      for (const recipientUri of recipients) {
        if (this.isLocalActor(recipientUri)) {
          const account = await ctx.call('auth.account.findByWebId', { webId: recipientUri });
`;

const ACCOUNT_AFTER = `      // ${ACCOUNT_MARKER}: one query for the accounts of all local recipients.
      let apdmAccounts = {};
      if (
        this.settings.podProvider &&
        process.env.${ACCOUNT_ENV} !== 'false' &&
        typeof this.broker.getLocalService === 'function' &&
        this.broker.getLocalService('apdm.local-write')
      ) {
        const apdmLocalUris = recipients.filter(recipientUri => this.isLocalActor(recipientUri));
        if (apdmLocalUris.length > 0) {
          try {
            apdmAccounts =
              (await ctx.call('apdm.local-write.findAccountsByWebIds', { webIds: apdmLocalUris })) || {};
          } catch (e) {
            this.logger.warn(\`Batched account lookup failed, looking accounts up one by one: \${e.message}\`);
            apdmAccounts = {};
          }
        }
      }
      for (const recipientUri of recipients) {
        if (this.isLocalActor(recipientUri)) {
          const account = Object.prototype.hasOwnProperty.call(apdmAccounts, recipientUri)
            ? apdmAccounts[recipientUri]
            : await ctx.call('auth.account.findByWebId', { webId: recipientUri });
`;

const LDP_PACKAGE = '@semapps/ldp';
const CACHE_MARKER = 'APDM_REMOTE_STORED_CONTAINER_HINT_V1';
const CACHE_BEFORE = `    async 'ldp.remote.stored'(ctx) {
      const { resourceUri, dataset } = ctx.params;
      await this.actions.invalidateResource({ resourceUri, dataset }, { parentCtx: ctx });
    },
`;

const CACHE_AFTER = `    async 'ldp.remote.stored'(ctx) {
      const { resourceUri, dataset } = ctx.params;
      // ${CACHE_MARKER}: a resource stored by apdm.local-write.storeAndLink was new in this Pod and is
      // contained exactly in apdmContainerUris, so skip the ldp:contains lookup (same keys cleaned).
      if (this.broker.cacher && Array.isArray(ctx.params.apdmContainerUris)) {
        await this.broker.cacher.clean(\`ldp.resource.get:\${resourceUri}**\`);
        await this.broker.cacher.clean(\`ldp.resource.getTypes:\${resourceUri}**\`);
        for (const containerUri of ctx.params.apdmContainerUris) {
          await this.actions.invalidateContainer({ containerUri }, { parentCtx: ctx });
        }
        return;
      }
      await this.actions.invalidateResource({ resourceUri, dataset }, { parentCtx: ctx });
    },
`;

function replaceOnce(source, before, after, label) {
  if (source.split(before).length !== 2) throw new Error(`Pinned ${label} changed; refusing patch`);
  const result = source.replace(before, () => after);
  new vm.Script(result);
  return result;
}

function patchCache(source) {
  if (source.includes(CACHE_MARKER)) {
    if (source.includes(CACHE_BEFORE) || !source.includes(CACHE_AFTER))
      throw new Error('Pinned LDP cache hint patch drifted');
    new vm.Script(source);
    return { source, changed: false };
  }
  return { source: replaceOnce(source, CACHE_BEFORE, CACHE_AFTER, 'LDP cache remote.stored handler'), changed: true };
}

const MERGE_EDITS = [
  [
    `      // Leave the capability separate because we don't want to store it.
      const { capability, ...activity } = activityToPost;
`,
    `      // Leave the capability separate because we don't want to store it.
      const { capability, ...activity } = activityToPost;
      // ${MERGE_MARKER}: let the synchronizer store this activity together with the post's object.
      const apdmMergeRegistryKey = Symbol.for('semapps-atproto.apdm.merged-local-delivery');
      let apdmMergeEntry;
      if (
        this.settings.podProvider &&
        process.env.${MERGE_ENV} !== 'false' &&
        process.env.${ENV} !== 'false' &&
        typeof this.broker.getLocalService === 'function' &&
        this.broker.getLocalService('apdm.local-write') &&
        activity &&
        typeof activity.id === 'string'
      ) {
        if (!(globalThis[apdmMergeRegistryKey] instanceof Map)) globalThis[apdmMergeRegistryKey] = new Map();
        const apdmMergeResource = objectIdToCurrent(activity);
        if (
          apdmMergeResource &&
          (apdmMergeResource.id || apdmMergeResource['@id']) === activity.id &&
          !globalThis[apdmMergeRegistryKey].has(activity.id)
        ) {
          apdmMergeEntry = { resource: apdmMergeResource, recipients: new Set(recipients), delivered: new Set() };
          globalThis[apdmMergeRegistryKey].set(activity.id, apdmMergeEntry);
        }
      }
`,
    'localPost capability split'
  ],
  [
    `      const deliverRecipient = async (recipientUri, recipientIndex) => {
        try {
`,
    `      const deliverRecipient = async (recipientUri, recipientIndex) => {
        try {
          // ${MERGE_MARKER}: already stored with the post's object by the synchronizer.
          // (splice, so the Phase 9 shape check still sees one successResults assignment)
          if (apdmMergeEntry && apdmMergeEntry.delivered.has(recipientUri)) {
            successResults.splice(recipientIndex, 1, recipientUri);
            return;
          }
`,
    'localPost deliverRecipient start'
  ],
  [
    `      const failures = failureResults.filter(recipientUri => recipientUri !== undefined);
`,
    `      const failures = failureResults.filter(recipientUri => recipientUri !== undefined);
      if (apdmMergeEntry) globalThis[apdmMergeRegistryKey].delete(activity.id); // ${MERGE_MARKER}
`,
    'localPost results'
  ]
];

function patchOutbox(source) {
  const edits = [
    [BEFORE, AFTER, 'outbox deliverRecipient'],
    [ACCOUNT_BEFORE, ACCOUNT_AFTER, 'outbox.post local recipient lookup'],
    ...MERGE_EDITS
  ];
  const markers = [MARKER, ACCOUNT_MARKER, MERGE_MARKER].map(marker => source.includes(marker));
  if (markers.every(Boolean)) {
    // BEFORE and ACCOUNT_BEFORE do not occur inside their AFTER text, so finding them means drift.
    if (
      source.includes(BEFORE) ||
      source.includes(ACCOUNT_BEFORE) ||
      edits.some(([, after]) => !source.includes(after))
    )
      throw new Error('Pinned outbox combined local write patch drifted');
    new vm.Script(source);
    return { source, changed: false };
  }
  if (markers.some(Boolean)) throw new Error('Pinned outbox combined local write patch drifted (half applied)');
  if (source.split(BEFORE).length !== 2) throw new Error('Pinned outbox deliverRecipient changed; refusing patch');
  let result = source;
  for (const [before, after, label] of edits) result = replaceOnce(result, before, after, label);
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
    [path.join(packageRoot(SYNC_PACKAGE, VERSION), 'services', 'synchronizer.js'), patchSynchronizer],
    [path.join(packageRoot(LDP_PACKAGE, VERSION), 'services', 'cache', 'index.js'), patchCache]
  ];
  const results = targets.map(([file, patch]) => ({ file, ...patch(fs.readFileSync(file, 'utf8')) }));
  // Write only after both files validated, so a refusal never leaves one half applied.
  for (const result of results) if (result.changed) fs.writeFileSync(result.file, result.source, 'utf8');
  process.stdout.write(
    `[APDM] ${results.some(r => r.changed) ? 'patched' : 'verified'} combined local write in outbox, synchronizer and LDP cache (default ON, ${ENV}=false / ${ACCOUNT_ENV}=false / ${MERGE_ENV}=false opt out)\n`
  );
  return results;
}

if (require.main === module) applyPatch();
module.exports = {
  MERGE_MARKER,
  MERGE_ENV,
  MERGE_EDITS,
  MARKER,
  ENV,
  BEFORE,
  AFTER,
  SYNC_BEFORE,
  SYNC_AFTER,
  ACCOUNT_MARKER,
  ACCOUNT_ENV,
  ACCOUNT_BEFORE,
  ACCOUNT_AFTER,
  CACHE_MARKER,
  CACHE_BEFORE,
  CACHE_AFTER,
  patchOutbox,
  patchSynchronizer,
  patchCache,
  applyPatch
};
