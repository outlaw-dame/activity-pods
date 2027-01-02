'use strict';

// APDM combined local write on SemApps 1.3.6.
//
// SemApps ActivityPub 1.3.6 stores a post's activity in each local follower's Pod (outbox
// addToLocalInbox, used by both the per-recipient localPost jobs and the direct localPost call) with
// three calls (activitypub.collection.add, ldp.remote.store, activitypub.activity.attach), about seven
// Fuseki round trips per follower. With this patch (default ON, kill switch APDM_COMBINED_LOCAL_WRITE=false)
// addToLocalInbox first asks apdm.local-write.storeAndLink to do the same writes with one probe and one
// SPARQL update, with the same events. Transient activities (id with '#') are never stored, as upstream.
// The synchronizer's Create handler (SemApps sync 1.3.6, after the dataset reuse patch) does the same for
// the post's object: ldp.remote.store plus ldp.container.attach into the type's container, then the
// upstream replicatePublicVisibility (db91c60b). storeAndLink declines (before writing) anything but the
// common case, and the upstream calls then run unchanged.
//
// Also:
//  - APDM_BATCH_ACCOUNT_LOOKUP_V1 (kill switch APDM_BATCH_ACCOUNT_LOOKUP=false): outbox.post resolves the
//    accounts of all its local recipients in one query instead of one findByWebId per recipient. The
//    sender itself is skipped, as upstream skips self-delivery (e3452f05).
//  - APDM_MERGED_LOCAL_DELIVERY_V1 (kill switch APDM_MERGE_LOCAL_DELIVERY=false): while side effects run,
//    the activity is registered so that the synchronizer stores a Create's object AND the activity (inbox
//    item, activities container) in one update; the inbox delivery then skips that recipient. The direct
//    localPost call registers one entry for all its recipients; each per-recipient localPost job joins or
//    creates a shared, counted entry (apdmLocalRefs) that the last job of the activity removes.
//  - APDM_REMOTE_STORED_CONTAINER_HINT_V1 (@semapps/ldp 1.3.6 cache): an ldp.remote.stored event carrying
//    apdmContainerUris (only storeAndLink sends it) cleans the resource's caches with the 1.3.6 key format
//    (cleanCacheByUri, e27459c4), including ldp.remote.getStored (c1b7939e), and skips the ldp:contains
//    lookup, since the resource is new and its containers are invalidated by ldp.container.attached.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const PACKAGE = '@semapps/activitypub';
const VERSION = SEMAPPS_VERSION;
const OUTBOX_PATH = 'services/activitypub/subservices/outbox.js';
const MARKER = 'APDM_COMBINED_LOCAL_WRITE_V2';
const ENV = 'APDM_COMBINED_LOCAL_WRITE';
const MERGE_MARKER = 'APDM_MERGED_LOCAL_DELIVERY_V1';
// APDM_PUBLIC_READ_IN_COMBINED_WRITE_V1 (kill switch APDM_PUBLIC_READ_IN_COMBINED_WRITE=false): a public post's
// object copied into a Pod gets its anonymous read right in the combined write, instead of the separate
// webacl.resource.addRights that upstream replicatePublicVisibility makes afterwards.
const PUBLIC_READ_MARKER = 'APDM_PUBLIC_READ_IN_COMBINED_WRITE_V1';
const PUBLIC_READ_ENV = 'APDM_PUBLIC_READ_IN_COMBINED_WRITE';
// Canonical JSON of an activity without its top-level capability. A merged-delivery entry is keyed by the
// activity id, which a remote sender controls, so every user of an entry must present the same body.
const FINGERPRINT_FN =
  "const apdmFingerprint = apdmValue => { const apdmNorm = v => (Array.isArray(v) ? v.map(apdmNorm) : v && typeof v === 'object' ? Object.keys(v).sort().reduce((o, k) => { o[k] = apdmNorm(v[k]); return o; }, {}) : v); const { capability: _apdmFpCapability, ...apdmFpRest } = apdmValue || {}; return JSON.stringify(apdmNorm(JSON.parse(JSON.stringify(apdmFpRest)))); };";
const MERGE_ENV = 'APDM_MERGE_LOCAL_DELIVERY';
const MERGE_REGISTRY_SYMBOL_KEY = 'semapps-atproto.apdm.merged-local-delivery';
const LABEL = '[APDM combined write]';

const MERGE_ENABLED_CONDITION = `this.settings.podProvider &&
                process.env.${MERGE_ENV} !== 'false' &&
                process.env.${ENV} !== 'false' &&
                typeof this.broker.getLocalService === 'function' &&
                this.broker.getLocalService('apdm.local-write') &&
                activityToPost &&
                typeof activityToPost.id === 'string' &&
                !activityToPost.id.includes('#')`;

// ---------------------------------------------------------------------------------------------
// outbox addToLocalInbox (pristine 1.3.6 text)
// ---------------------------------------------------------------------------------------------
const BEFORE = `            if (activity.id && !activity.id.includes('#')) {
                // Attach activity to the inbox of the recipient
                await this.broker.call('activitypub.collection.add', {
                    collectionUri: recipientInbox,
                    item: activity
                }, { meta: { dataset } });
                if (this.settings.podProvider) {
                    // Store the activity in the dataset of the recipient
                    await this.broker.call('ldp.remote.store', {
                        resource: objectIdToCurrent(activity),
                        mirrorGraph: false, // Store in default graph as activity may not be public
                        keepInSync: false, // Activities are immutable
                        webId: recipientUri,
                        dataset
                    });
                    await this.broker.call('activitypub.activity.attach', {
                        resourceUri: activity.id,
                        webId: recipientUri
                    }, { meta: { dataset } });
                }
            }
`;

const AFTER = `            if (activity.id && !activity.id.includes('#')) {
                // ${MARKER}: one probe and one SPARQL update when the activity is new in this Pod.
                let apdmCombinedHandled = false;
                if (this.settings.podProvider &&
                    process.env.${ENV} !== 'false' &&
                    typeof this.broker.getLocalService === 'function' &&
                    this.broker.getLocalService('apdm.local-write')) {
                    const apdmResource = objectIdToCurrent(activity);
                    const apdmActivitiesContainerUri = apdmResource && (apdmResource.id || apdmResource['@id']) === activity.id
                        ? await this.broker.call('activitypub.activity.getContainerUri', { webId: recipientUri }, { meta: { dataset } })
                        : undefined;
                    if (apdmActivitiesContainerUri) {
                        try {
                            const apdmResult = await this.broker.call('apdm.local-write.storeAndLink', {
                                resource: apdmResource,
                                webId: recipientUri,
                                dataset,
                                collectionUris: [recipientInbox],
                                containerUris: [apdmActivitiesContainerUri]
                            }, { meta: { dataset } });
                            apdmCombinedHandled = Boolean(apdmResult && apdmResult.handled);
                        }
                        catch (apdmError) {
                            // Same as the inbound paths: a failed combined write falls back to the upstream steps.
                            this.logger.warn('Combined local write for ' + activity.id + ' failed, storing it step by step: ' + apdmError.message);
                        }
                    }
                }
                if (!apdmCombinedHandled) {
                    // Attach activity to the inbox of the recipient
                    await this.broker.call('activitypub.collection.add', {
                        collectionUri: recipientInbox,
                        item: activity
                    }, { meta: { dataset } });
                    if (this.settings.podProvider) {
                        // Store the activity in the dataset of the recipient
                        await this.broker.call('ldp.remote.store', {
                            resource: objectIdToCurrent(activity),
                            mirrorGraph: false, // Store in default graph as activity may not be public
                            keepInSync: false, // Activities are immutable
                            webId: recipientUri,
                            dataset
                        });
                        await this.broker.call('activitypub.activity.attach', {
                            resourceUri: activity.id,
                            webId: recipientUri
                        }, { meta: { dataset } });
                    }
                }
            }
`;

// ---------------------------------------------------------------------------------------------
// outbox.post local recipient lookup (pristine 1.3.6 text)
// ---------------------------------------------------------------------------------------------
const ACCOUNT_MARKER = 'APDM_BATCH_ACCOUNT_LOOKUP_V1';
const ACCOUNT_ENV = 'APDM_BATCH_ACCOUNT_LOOKUP';
const ACCOUNT_BEFORE = `                for (const recipientUri of recipients) {
                    // Actors shouldn't have their own activities delivered to themselves (ActivityPub 7.1)
                    if (recipientUri === activity.actor)
                        continue;
                    if (this.isLocalActor(recipientUri)) {
                        const account = await ctx.call('auth.account.findByWebId', { webId: recipientUri });
`;

const ACCOUNT_AFTER = `                // ${ACCOUNT_MARKER}: one query for the accounts of all local recipients.
                let apdmAccounts = {};
                if (this.settings.podProvider &&
                    process.env.${ACCOUNT_ENV} !== 'false' &&
                    typeof this.broker.getLocalService === 'function' &&
                    this.broker.getLocalService('apdm.local-write')) {
                    const apdmLocalUris = recipients.filter(recipientUri => recipientUri !== activity.actor && this.isLocalActor(recipientUri));
                    if (apdmLocalUris.length > 0) {
                        try {
                            apdmAccounts = (await ctx.call('apdm.local-write.findAccountsByWebIds', { webIds: apdmLocalUris })) || {};
                        }
                        catch (e) {
                            this.logger.warn(\`Batched account lookup failed, looking accounts up one by one: \${e.message}\`);
                            apdmAccounts = {};
                        }
                    }
                }
                for (const recipientUri of recipients) {
                    // Actors shouldn't have their own activities delivered to themselves (ActivityPub 7.1)
                    if (recipientUri === activity.actor)
                        continue;
                    if (this.isLocalActor(recipientUri)) {
                        const account = Object.prototype.hasOwnProperty.call(apdmAccounts, recipientUri)
                            ? apdmAccounts[recipientUri]
                            : await ctx.call('auth.account.findByWebId', { webId: recipientUri });
`;

// ---------------------------------------------------------------------------------------------
// Merged delivery: direct localPost path (applied on the Phase 7/8/9 text)
// ---------------------------------------------------------------------------------------------
/** One exact replacement: before (exactly once in the file), after, and its name in errors. */
type Edit = [before: string, after: string, label: string];
const MERGE_EDITS: Edit[] = [
  [
    `            const successResults = new Array(recipients.length); // `,
    `            // ${MERGE_MARKER}: let the synchronizer store this activity together with the post's object.
            const apdmMergeRegistryKey = Symbol.for('${MERGE_REGISTRY_SYMBOL_KEY}');
            let apdmMergeEntry;
            if (${MERGE_ENABLED_CONDITION}) {
                if (!(globalThis[apdmMergeRegistryKey] instanceof Map))
                    globalThis[apdmMergeRegistryKey] = new Map();
                const { capability: _apdmMergeCapability, ...apdmMergeActivity } = activityToPost;
                const apdmMergeResource = objectIdToCurrent(apdmMergeActivity);
                if (apdmMergeResource &&
                    (apdmMergeResource.id || apdmMergeResource['@id']) === activityToPost.id &&
                    !globalThis[apdmMergeRegistryKey].has(activityToPost.id)) {
                    // Only a delivery of this exact activity body may use the entry (see the synchronizer).
                    ${FINGERPRINT_FN}
                    apdmMergeEntry = { resource: apdmMergeResource, fingerprint: apdmFingerprint(activityToPost), recipients: new Set(recipients), delivered: new Set() };
                    globalThis[apdmMergeRegistryKey].set(activityToPost.id, apdmMergeEntry);
                }
            }
            const successResults = new Array(recipients.length); // `,
    'localPost merge registration'
  ],
  [
    `            const deliverRecipient = async (recipientUri, recipientIndex) => {
                try {
`,
    `            const deliverRecipient = async (recipientUri, recipientIndex) => {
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
    `            const failures = failureResults.filter(recipientUri => recipientUri !== undefined);
`,
    `            const failures = failureResults.filter(recipientUri => recipientUri !== undefined);
            if (apdmMergeEntry && globalThis[apdmMergeRegistryKey].get(activityToPost.id) === apdmMergeEntry)
                globalThis[apdmMergeRegistryKey].delete(activityToPost.id); // ${MERGE_MARKER}
`,
    'localPost results'
  ],
  // Per-recipient localPost job path (applied on the Phase 7/8 and side-effects text).
  [
    `            // Throws if a processor failed (e.g. the announced object could not be cached)
`,
    `            // ${MERGE_MARKER}: per-recipient job; jobs of the same activity share one counted entry.
            const apdmMergeRegistryKey = Symbol.for('${MERGE_REGISTRY_SYMBOL_KEY}');
            let apdmMergeEntry;
            if (${MERGE_ENABLED_CONDITION}) {
                if (!(globalThis[apdmMergeRegistryKey] instanceof Map))
                    globalThis[apdmMergeRegistryKey] = new Map();
                const { capability: _apdmMergeCapability, ...apdmMergeActivity } = activityToPost;
                const apdmMergeResource = objectIdToCurrent(apdmMergeActivity);
                const apdmMergeExisting = globalThis[apdmMergeRegistryKey].get(activityToPost.id);
                // Only jobs of this exact activity body share an entry; anything else delivers on its own.
                ${FINGERPRINT_FN}
                const apdmMergeFingerprint = apdmFingerprint(activityToPost);
                if (apdmMergeExisting && Number.isInteger(apdmMergeExisting.apdmLocalRefs) && apdmMergeExisting.fingerprint === apdmMergeFingerprint) {
                    apdmMergeEntry = apdmMergeExisting;
                }
                else if (!apdmMergeExisting && apdmMergeResource && (apdmMergeResource.id || apdmMergeResource['@id']) === activityToPost.id) {
                    apdmMergeEntry = { resource: apdmMergeResource, fingerprint: apdmMergeFingerprint, recipients: new Set(), delivered: new Set(), apdmLocalRefs: 0 };
                    globalThis[apdmMergeRegistryKey].set(activityToPost.id, apdmMergeEntry);
                }
                if (apdmMergeEntry) {
                    apdmMergeEntry.recipients.add(recipientUri);
                    apdmMergeEntry.apdmLocalRefs += 1;
                }
            }
            try {
            // Throws if a processor failed (e.g. the announced object could not be cached)
`,
    'localPostToRecipient merge registration'
  ],
  [
    `            await this.addToLocalInbox(recipientUri, activityToPost, apdmRecipientDataset);
`,
    `            if (!(apdmMergeEntry && apdmMergeEntry.delivered.has(recipientUri))) // ${MERGE_MARKER}
                await this.addToLocalInbox(recipientUri, activityToPost, apdmRecipientDataset);
            }
            finally {
                if (apdmMergeEntry) {
                    apdmMergeEntry.apdmLocalRefs -= 1;
                    if (apdmMergeEntry.apdmLocalRefs <= 0 && globalThis[apdmMergeRegistryKey].get(activityToPost.id) === apdmMergeEntry)
                        globalThis[apdmMergeRegistryKey].delete(activityToPost.id);
                }
            }
`,
    'localPostToRecipient merged inbox delivery'
  ]
];

// ---------------------------------------------------------------------------------------------
// @semapps/sync synchronizer (applied on the dataset reuse patch)
// ---------------------------------------------------------------------------------------------
const SYNC_PACKAGE = '@semapps/sync';
const SYNC_PATH = 'services/synchronizer.js';
const SYNC_BEFORE = `                        if (!this.isLocal(resourceUri, recipientUri)) {
                            resource = await ctx.call('ldp.remote.store', typeof resource === 'string'
                                ? {
                                    resourceUri: resource,
                                    // @ts-expect-error TS(2339): Property 'settings' does not exist on type '{ matc... Remove this comment to see the full error message
                                    mirrorGraph: this.settings.mirrorGraph,
                                    webId: recipientUri,
                                    ...apdmDatasetParam
`;

const SYNC_AFTER = `                        if (!this.isLocal(resourceUri, recipientUri)) {
                            // ${MARKER}: one probe and one SPARQL update when the object is new in this Pod.
                            let apdmStored = false;
                            let apdmPublicReadStored = false;
                            if (apdmDataset &&
                                resource &&
                                typeof resource === 'object' &&
                                process.env.${ENV} !== 'false' &&
                                !this.settings.mirrorGraph &&
                                !(activity.target && this.settings.synchronizeContainers) &&
                                this.settings.attachToLocalContainers &&
                                this.settings.podProvider &&
                                typeof this.broker.getLocalService === 'function' &&
                                this.broker.getLocalService('apdm.local-write')) {
                                const apdmResource = { '@context': activity['@context'], ...resource };
                                try {
                                    // ${PUBLIC_READ_MARKER}: the anonymous read right that replicatePublicVisibility adds
                                    // with webacl.resource.addRights (about 15 triplestore calls) goes in the same update.
                                    const apdmPublicRead = process.env.${PUBLIC_READ_ENV} !== 'false' &&
                                        (await ctx.call('activitypub.activity.isPublic', { activity })) === true;
                                    const [apdmContainerUri] = await ctx.call('type-registrations.findContainersUris', {
                                        type: apdmResource['@type'] || apdmResource.type,
                                        webId: recipientUri
                                    });
                                    if (apdmContainerUri) {
                                        // ${MERGE_MARKER}: when this Pod is also a local delivery target of the post, store the
                                        // post's activity (inbox item, activities container) in the same update as its object.
                                        const apdmMergeRegistry = globalThis[Symbol.for('${MERGE_REGISTRY_SYMBOL_KEY}')];
                                        const apdmPending = process.env.${MERGE_ENV} !== 'false' && apdmMergeRegistry instanceof Map
                                            ? apdmMergeRegistry.get(activity.id)
                                            : undefined;
                                        // The entry is keyed by an id the sender chooses, so use it only for this exact activity body.
                                        ${FINGERPRINT_FN}
                                        if (apdmPending &&
                                            typeof apdmPending.fingerprint === 'string' &&
                                            apdmPending.fingerprint === apdmFingerprint(activity) &&
                                            apdmPending.recipients.has(recipientUri) &&
                                            !apdmPending.delivered.has(recipientUri)) {
                                            const apdmInboxUri = await ctx.call('activitypub.actor.getCollectionUri', { actorUri: recipientUri, predicate: 'inbox', webId: 'system' }, { meta: { dataset: apdmDataset } });
                                            const apdmActivitiesContainerUri = await ctx.call('activitypub.activity.getContainerUri', { webId: recipientUri }, { meta: { dataset: apdmDataset } });
                                            if (apdmInboxUri && apdmActivitiesContainerUri) {
                                                const apdmMerged = await ctx.call('apdm.local-write.storeAndLinkMany', {
                                                    webId: recipientUri,
                                                    dataset: apdmDataset,
                                                    items: [
                                                        { resource: apdmResource, collectionUris: [], containerUris: [apdmContainerUri], publicRead: apdmPublicRead },
                                                        {
                                                            resource: apdmPending.resource,
                                                            collectionUris: [apdmInboxUri],
                                                            containerUris: [apdmActivitiesContainerUri]
                                                        }
                                                    ]
                                                });
                                                if (apdmMerged && apdmMerged.handled) {
                                                    apdmPending.delivered.add(recipientUri);
                                                    apdmStored = true;
                                                    apdmPublicReadStored = apdmPublicRead;
                                                }
                                            }
                                        }
                                        if (!apdmStored) {
                                            const apdmResult = await ctx.call('apdm.local-write.storeAndLink', {
                                                resource: apdmResource,
                                                webId: recipientUri,
                                                dataset: apdmDataset,
                                                collectionUris: [],
                                                containerUris: [apdmContainerUri],
                                                publicRead: apdmPublicRead
                                            });
                                            apdmStored = Boolean(apdmResult && apdmResult.handled);
                                            apdmPublicReadStored = apdmStored && apdmPublicRead;
                                        }
                                    }
                                }
                                catch (apdmError) {
                                    // A failed combined write falls back to the upstream ldp.remote.store below.
                                    this.logger.warn('Combined local write for ' + resourceUri + ' failed, storing it step by step: ' + apdmError.message);
                                }
                            }
                            if (apdmStored) {
                                // Stored and attached to its container. The public read right is already in the same
                                // update (${PUBLIC_READ_MARKER}); otherwise replicate the public visibility as upstream does.
                                if (!apdmPublicReadStored) {
                                    // @ts-expect-error TS(2339): Property 'replicatePublicVisibility' does not exist on type '{ matc...
                                    await this.replicatePublicVisibility(ctx, activity, resourceUri, recipientUri);
                                }
                                continue;
                            }
                            resource = await ctx.call('ldp.remote.store', typeof resource === 'string'
                                ? {
                                    resourceUri: resource,
                                    // @ts-expect-error TS(2339): Property 'settings' does not exist on type '{ matc... Remove this comment to see the full error message
                                    mirrorGraph: this.settings.mirrorGraph,
                                    webId: recipientUri,
                                    ...apdmDatasetParam
`;

// ---------------------------------------------------------------------------------------------
// @semapps/ldp cache (pristine 1.3.6 text)
// ---------------------------------------------------------------------------------------------
const LDP_PACKAGE = '@semapps/ldp';
const CACHE_PATH = 'services/cache/index.js';
const CACHE_MARKER = 'APDM_REMOTE_STORED_CONTAINER_HINT_V1';
const CACHE_IMPORT = 'import { cleanCacheByUri } from "../../utils.js";';
const CACHE_BEFORE = `        'ldp.remote.stored': {
            async handler(ctx) {
                const { resourceUri, dataset } = ctx.params;
                await this.actions.invalidateResource({ resourceUri, dataset }, { parentCtx: ctx });
            }
        },
`;

const CACHE_AFTER = `        'ldp.remote.stored': {
            async handler(ctx) {
                const { resourceUri, dataset } = ctx.params;
                // ${CACHE_MARKER}: a resource stored by apdm.local-write.storeAndLink was new in this Pod and is
                // contained exactly in apdmContainerUris, so skip the ldp:contains lookup (same keys cleaned).
                if (this.broker.cacher && Array.isArray(ctx.params.apdmContainerUris)) {
                    await cleanCacheByUri(this.broker.cacher, 'ldp.resource.get', resourceUri);
                    await cleanCacheByUri(this.broker.cacher, 'ldp.resource.getTypes', resourceUri);
                    await cleanCacheByUri(this.broker.cacher, 'ldp.remote.getStored', resourceUri);
                    for (const containerUri of ctx.params.apdmContainerUris) {
                        await this.actions.invalidateContainer({ containerUri }, { parentCtx: ctx });
                    }
                    return;
                }
                await this.actions.invalidateResource({ resourceUri, dataset }, { parentCtx: ctx });
            }
        },
`;

// The pristine invalidateResource we mirror; refuse if upstream changed what it cleans.
const CACHE_INVALIDATE_RESOURCE = `                    await cleanCacheByUri(this.broker.cacher, 'ldp.resource.get', resourceUri);
                    await cleanCacheByUri(this.broker.cacher, 'ldp.resource.getTypes', resourceUri);
                    await cleanCacheByUri(this.broker.cacher, 'ldp.remote.getStored', resourceUri);
                    // Also invalidate the cache of the containers containing the resource`;

function replaceOnce(source: string, before: string, after: string, label: string) {
  if (countOccurrences(source, before) !== 1) throw new Error(`${LABEL} Pinned ${label} changed; refusing patch`);
  return source.replace(before, () => after);
}

function patchCache(source: string) {
  if (source.includes(CACHE_MARKER)) {
    if (
      source.includes(CACHE_BEFORE) ||
      countOccurrences(source, CACHE_AFTER) !== 1 ||
      countOccurrences(source, CACHE_MARKER) !== 1
    )
      throw new Error('Pinned LDP cache hint patch drifted');
    return { source, changed: false };
  }
  if (countOccurrences(source, CACHE_IMPORT) !== 1 || countOccurrences(source, CACHE_INVALIDATE_RESOURCE) !== 1) {
    throw new Error(`${LABEL} Pinned LDP cache invalidation changed; refusing patch`);
  }
  return { source: replaceOnce(source, CACHE_BEFORE, CACHE_AFTER, 'LDP cache remote.stored handler'), changed: true };
}

function patchSynchronizer(source: string) {
  if (source.includes(MARKER)) {
    if (source.includes(SYNC_BEFORE) || countOccurrences(source, SYNC_AFTER) !== 1) {
      throw new Error('Pinned synchronizer combined local write patch drifted');
    }
    return { source, changed: false };
  }
  if (countOccurrences(source, SYNC_BEFORE) !== 1 || !source.includes('APDM_SYNC_CREATE_REUSE_DATASET_V2')) {
    throw new Error('Pinned synchronizer Create handler changed (apply the dataset reuse patch first); refusing patch');
  }
  return { source: source.replace(SYNC_BEFORE, () => SYNC_AFTER), changed: true };
}

const OUTBOX_PREDECESSORS = [
  'APDM-P7_LOCAL_RECIPIENT_CONTEXT_REUSE',
  'APDM-P9_BOUNDED_LOCAL_DELIVERY_CONCURRENCY',
  'APDM_INBOX_SIDE_EFFECTS_PARALLEL_V2'
];
// One merged-delivery marker per MERGE_EDITS entry (2 registrations, batch skip, batch cleanup, per-recipient skip).
const MERGE_MARKER_COUNT = 5;

function patchOutbox(source: string) {
  const edits: Edit[] = [
    [BEFORE, AFTER, 'outbox addToLocalInbox'],
    [ACCOUNT_BEFORE, ACCOUNT_AFTER, 'outbox.post local recipient lookup'],
    ...MERGE_EDITS
  ];
  const markers = [MARKER, ACCOUNT_MARKER, MERGE_MARKER].map(marker => source.includes(marker));
  if (markers.every(Boolean)) {
    // BEFORE and ACCOUNT_BEFORE do not occur inside their AFTER text, so finding them means drift.
    if (
      source.includes(BEFORE) ||
      source.includes(ACCOUNT_BEFORE) ||
      edits.some(([, after]) => countOccurrences(source, after) !== 1) ||
      countOccurrences(source, MERGE_MARKER) !== MERGE_MARKER_COUNT
    )
      throw new Error('Pinned outbox combined local write patch drifted');
    return { source, changed: false };
  }
  if (markers.some(Boolean)) throw new Error('Pinned outbox combined local write patch drifted (half applied)');
  for (const predecessor of OUTBOX_PREDECESSORS) {
    if (!source.includes(predecessor)) {
      throw new Error(`${LABEL} outbox predecessor ${predecessor} missing; apply the local delivery patches first`);
    }
  }
  let result = source;
  for (const [before, after, label] of edits) result = replaceOnce(result, before, after, label);
  if (countOccurrences(result, MERGE_MARKER) !== MERGE_MARKER_COUNT) {
    throw new Error(`${LABEL} unexpected merged delivery marker count`);
  }
  return { source: result, changed: true };
}

function applyPatch() {
  const targets: [string, string, (source: string) => { source: string; changed: boolean }][] = [
    [PACKAGE, OUTBOX_PATH, patchOutbox],
    [SYNC_PACKAGE, SYNC_PATH, patchSynchronizer],
    [LDP_PACKAGE, CACHE_PATH, patchCache]
  ];
  const results = targets.map(([pkg, relativePath, patch]) => {
    const { file } = locatePinnedFile(pkg, relativePath, { label: LABEL, expectedVersion: VERSION });
    const original = fs.readFileSync(file, 'utf8');
    const result = patch(original);
    assertModuleSyntax(result.source, LABEL);
    return { file, original, ...result };
  });
  // Write only after all three files validated, so a refusal never leaves one half applied.
  for (const result of results) writeIfChanged(result.file, result.original, result.source);
  process.stdout.write(
    `[APDM] ${results.some(r => r.changed) ? 'patched' : 'verified'} combined local write in outbox, synchronizer and LDP cache (default ON, ${ENV}=false / ${ACCOUNT_ENV}=false / ${MERGE_ENV}=false opt out)\n`
  );
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the original text is not returned
  return results.map(({ original, ...rest }) => rest);
}

if (require.main === module) applyPatch();
module.exports = {
  PUBLIC_READ_MARKER,
  PUBLIC_READ_ENV,
  MERGE_MARKER,
  FINGERPRINT_FN,
  MERGE_ENV,
  MERGE_EDITS,
  MERGE_REGISTRY_SYMBOL_KEY,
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
