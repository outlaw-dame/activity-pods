'use strict';

// Inbound delivery (activitypub.inbox.post, which the sidecar calls once per local recipient inbox) stores
// the remote activity in the recipient's Pod with three calls (ldp.remote.store with its WebACL rights,
// activitypub.activity.attach, activitypub.collection.add), each a chain of SPARQL round trips, after the
// side effects have stored the activity's object with another write.
//
// With this patch (default ON, kill switch APDM_INBOUND_COMBINED_WRITE=false; it also follows
// APDM_COMBINED_LOCAL_WRITE and APDM_MERGE_LOCAL_DELIVERY):
//  - before the side effects run, inbox.post registers the activity in the merged-delivery registry for
//    this recipient, so the synchronizer stores a Create's object and the activity in one update (the
//    same path a local post's followers take);
//  - otherwise (other activity types, or when the merged write declines) the activity is stored with
//    apdm.local-write.storeAndLink: one probe and one update with the same triples and events;
//  - when neither applies, the three upstream calls run unchanged.
// Several inbox.post calls for the same activity (one per local recipient) share one registry entry,
// counted, and the last one removes it. An entry registered by a local post is left alone.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const PACKAGE = '@semapps/activitypub';
const VERSION = SEMAPPS_VERSION;
const RELATIVE_PATH = 'services/activitypub/subservices/inbox.js';
const MARKER = 'APDM_INBOUND_COMBINED_WRITE_V1';
// Same canonical-body fingerprint as patch-semapps-activitypub-combined-local-write.ts uses.
const { FINGERPRINT_FN } = require('./patch-semapps-activitypub-combined-local-write.ts') as { FINGERPRINT_FN: string };
const ENV = 'APDM_INBOUND_COMBINED_WRITE';
const LABEL = '[APDM inbound write]';

const SIDE_EFFECTS_BEFORE = `                try {
                    await this.broker.call('activitypub.side-effects.processInbox', { activity, recipients: [inboxOwner] });
                }
                catch (e) {
                    // If some processors failed, log error message but don't stop
                    // @ts-expect-error TS(18046): 'e' is of type 'unknown'.
                    this.logger.error(e.message);
                }
`;

const SIDE_EFFECTS_AFTER = `                // ${MARKER}: let the synchronizer store a Create's object and this activity in one update.
                const apdmInboundEnabled = this.settings.podProvider &&
                    process.env.${ENV} !== 'false' &&
                    process.env.APDM_COMBINED_LOCAL_WRITE !== 'false' &&
                    typeof this.broker.getLocalService === 'function' &&
                    Boolean(this.broker.getLocalService('apdm.local-write')) &&
                    typeof activity.id === 'string' &&
                    !activity.id.includes('#');
                const apdmRegistryKey = Symbol.for('semapps-atproto.apdm.merged-local-delivery');
                let apdmInboundEntry;
                if (apdmInboundEnabled && process.env.APDM_MERGE_LOCAL_DELIVERY !== 'false') {
                    if (!(globalThis[apdmRegistryKey] instanceof Map))
                        globalThis[apdmRegistryKey] = new Map();
                    const apdmExisting = globalThis[apdmRegistryKey].get(activity.id);
                    const apdmResource = objectIdToCurrent(activity);
                    // The id is the sender's choice: only deliveries of this exact body share an entry.
                    ${FINGERPRINT_FN}
                    const apdmInboundFingerprint = apdmFingerprint(activity);
                    if (apdmExisting && Number.isInteger(apdmExisting.apdmInboundRefs) && apdmExisting.fingerprint === apdmInboundFingerprint) {
                        apdmInboundEntry = apdmExisting;
                    }
                    else if (!apdmExisting && apdmResource && (apdmResource.id || apdmResource['@id']) === activity.id) {
                        apdmInboundEntry = { resource: apdmResource, fingerprint: apdmInboundFingerprint, recipients: new Set(), delivered: new Set(), apdmInboundRefs: 0 };
                        globalThis[apdmRegistryKey].set(activity.id, apdmInboundEntry);
                    }
                    if (apdmInboundEntry) {
                        apdmInboundEntry.recipients.add(inboxOwner);
                        apdmInboundEntry.apdmInboundRefs += 1;
                    }
                }
                const apdmReleaseInbound = () => {
                    if (!apdmInboundEntry)
                        return;
                    apdmInboundEntry.apdmInboundRefs -= 1;
                    if (apdmInboundEntry.apdmInboundRefs <= 0 && globalThis[apdmRegistryKey].get(activity.id) === apdmInboundEntry) {
                        globalThis[apdmRegistryKey].delete(activity.id);
                    }
                };
${SIDE_EFFECTS_BEFORE}`;

const STORE_BEFORE = `                if (activity.id && !activity.id.includes('#')) {
                    // Save the remote activity in the local triple store
                    await ctx.call('ldp.remote.store', {`;

const STORE_AFTER = `                // ${MARKER}: already stored with its object by the synchronizer, or stored here in one update.
                let apdmInboundStored = Boolean(apdmInboundEntry && apdmInboundEntry.delivered.has(inboxOwner));
                if (!apdmInboundStored && apdmInboundEnabled) {
                    try {
                        const apdmResource = objectIdToCurrent(activity);
                        const apdmActivitiesContainerUri = apdmResource && (apdmResource.id || apdmResource['@id']) === activity.id
                            ? await ctx.call('activitypub.activity.getContainerUri', { webId: inboxOwner })
                            : undefined;
                        if (apdmActivitiesContainerUri) {
                            const apdmResult = await ctx.call('apdm.local-write.storeAndLink', {
                                resource: apdmResource,
                                webId: inboxOwner,
                                dataset: ctx.meta.dataset,
                                collectionUris: [collectionUri],
                                containerUris: [apdmActivitiesContainerUri]
                            });
                            apdmInboundStored = Boolean(apdmResult && apdmResult.handled);
                        }
                    }
                    catch (e) {
                        this.logger.warn(\`Combined inbound write for \${activity.id} failed, storing it step by step: \${e.message}\`);
                    }
                }
                apdmReleaseInbound();
                if (apdmInboundStored) {
                    // Stored, attached and added to the inbox with the same triples and events.
                }
                else if (activity.id && !activity.id.includes('#')) {
                    // Save the remote activity in the local triple store
                    await ctx.call('ldp.remote.store', {`;

function replaceOnce(source: string, before: string, after: string, label: string) {
  if (countOccurrences(source, before) !== 1) throw new Error(`Pinned ${label} changed; refusing patch`);
  return source.replace(before, () => after);
}

function patchInbox(source: string) {
  if (source.includes(MARKER)) {
    for (const [before, after, label] of [
      [SIDE_EFFECTS_BEFORE, SIDE_EFFECTS_AFTER, 'inbox side effects'],
      [STORE_BEFORE, STORE_AFTER, 'inbox store']
    ] as [before: string, after: string, label: string][]) {
      if (
        countOccurrences(source, after) !== 1 ||
        countOccurrences(source, before) !== (after.includes(before) ? 1 : 0)
      ) {
        throw new Error(`Pinned ${label} patch drifted`);
      }
    }
    if (countOccurrences(source, MARKER) !== 2) throw new Error('Pinned inbox patch drifted');
    return { source, changed: false };
  }
  if (!source.includes('export default InboxService;') || !source.includes('import { objectIdToCurrent')) {
    throw new Error('Pinned inbox artifact changed; refusing patch');
  }
  let result = replaceOnce(source, SIDE_EFFECTS_BEFORE, SIDE_EFFECTS_AFTER, 'inbox side effects');
  result = replaceOnce(result, STORE_BEFORE, STORE_AFTER, 'inbox store');
  return { source: result, changed: true };
}

function applyPatch() {
  const { file } = locatePinnedFile(PACKAGE, RELATIVE_PATH, { label: LABEL, expectedVersion: VERSION });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchInbox(original);
  assertModuleSyntax(result.source, LABEL);
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `[APDM] ${result.changed ? 'patched' : 'verified'} combined inbound write (default ON, ${ENV}=false opts out)\n`
  );
  return { file, ...result };
}

if (require.main === module) applyPatch();
module.exports = {
  MARKER,
  ENV,
  SIDE_EFFECTS_BEFORE,
  SIDE_EFFECTS_AFTER,
  STORE_BEFORE,
  STORE_AFTER,
  patchInbox,
  applyPatch
};
