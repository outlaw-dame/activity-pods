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
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const PACKAGE = '@semapps/activitypub';
const VERSION = '1.1.4';
const MARKER = 'APDM_INBOUND_COMBINED_WRITE_V1';
const ENV = 'APDM_INBOUND_COMBINED_WRITE';

const SIDE_EFFECTS_BEFORE = `      try {
        await this.broker.call('activitypub.side-effects.processInbox', { activity, recipients: [inboxOwner] });
      } catch (e) {
        // If some processors failed, log error message but don't stop
        this.logger.error(e.message);
      }
`;

const SIDE_EFFECTS_AFTER = `      // ${MARKER}: let the synchronizer store a Create's object and this activity in one update.
      const apdmInboundEnabled =
        this.settings.podProvider &&
        process.env.${ENV} !== 'false' &&
        process.env.APDM_COMBINED_LOCAL_WRITE !== 'false' &&
        typeof this.broker.getLocalService === 'function' &&
        Boolean(this.broker.getLocalService('apdm.local-write')) &&
        typeof activity.id === 'string' &&
        !activity.id.includes('#');
      const apdmRegistryKey = Symbol.for('semapps-atproto.apdm.merged-local-delivery');
      let apdmInboundEntry;
      if (apdmInboundEnabled && process.env.APDM_MERGE_LOCAL_DELIVERY !== 'false') {
        if (!(globalThis[apdmRegistryKey] instanceof Map)) globalThis[apdmRegistryKey] = new Map();
        const apdmExisting = globalThis[apdmRegistryKey].get(activity.id);
        const apdmResource = objectIdToCurrent(activity);
        if (apdmExisting && Number.isInteger(apdmExisting.apdmInboundRefs)) {
          apdmInboundEntry = apdmExisting;
        } else if (!apdmExisting && apdmResource && (apdmResource.id || apdmResource['@id']) === activity.id) {
          apdmInboundEntry = { resource: apdmResource, recipients: new Set(), delivered: new Set(), apdmInboundRefs: 0 };
          globalThis[apdmRegistryKey].set(activity.id, apdmInboundEntry);
        }
        if (apdmInboundEntry) {
          apdmInboundEntry.recipients.add(inboxOwner);
          apdmInboundEntry.apdmInboundRefs += 1;
        }
      }
      const apdmReleaseInbound = () => {
        if (!apdmInboundEntry) return;
        apdmInboundEntry.apdmInboundRefs -= 1;
        if (apdmInboundEntry.apdmInboundRefs <= 0 && globalThis[apdmRegistryKey].get(activity.id) === apdmInboundEntry) {
          globalThis[apdmRegistryKey].delete(activity.id);
        }
      };

      try {
        await this.broker.call('activitypub.side-effects.processInbox', { activity, recipients: [inboxOwner] });
      } catch (e) {
        // If some processors failed, log error message but don't stop
        this.logger.error(e.message);
      }
`;

const STORE_BEFORE = `      if (activity.id && !activity.id.includes('#')) {
        // Save the remote activity in the local triple store
        await ctx.call('ldp.remote.store', {`;

const STORE_AFTER = `      // ${MARKER}: already stored with its object by the synchronizer, or stored here in one update.
      let apdmInboundStored = Boolean(apdmInboundEntry && apdmInboundEntry.delivered.has(inboxOwner));
      if (!apdmInboundStored && apdmInboundEnabled) {
        try {
          const apdmResource = objectIdToCurrent(activity);
          const apdmActivitiesContainerUri =
            apdmResource && (apdmResource.id || apdmResource['@id']) === activity.id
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
        } catch (e) {
          this.logger.warn(\`Combined inbound write for \${activity.id} failed, storing it step by step: \${e.message}\`);
        }
      }
      apdmReleaseInbound();
      if (apdmInboundStored) {
        // Stored, attached and added to the inbox with the same triples and events.
      } else if (activity.id && !activity.id.includes('#')) {
        // Save the remote activity in the local triple store
        await ctx.call('ldp.remote.store', {`;

function replaceOnce(source, before, after, label) {
  if (source.split(before).length !== 2) throw new Error(`Pinned ${label} changed; refusing patch`);
  return source.replace(before, () => after);
}

function patchInbox(source) {
  if (source.includes(MARKER)) {
    for (const [before, after, label] of [
      [SIDE_EFFECTS_BEFORE, SIDE_EFFECTS_AFTER, 'inbox side effects'],
      [STORE_BEFORE, STORE_AFTER, 'inbox store']
    ]) {
      if (!source.includes(after) || source.split(before).length !== 1 + (after.includes(before) ? 1 : 0)) {
        throw new Error(`Pinned ${label} patch drifted`);
      }
    }
    new vm.Script(source);
    return { source, changed: false };
  }
  let result = replaceOnce(source, SIDE_EFFECTS_BEFORE, SIDE_EFFECTS_AFTER, 'inbox side effects');
  result = replaceOnce(result, STORE_BEFORE, STORE_AFTER, 'inbox store');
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
        const file = path.join(root, 'services', 'activitypub', 'subservices', 'inbox.js');
        const result = patchInbox(fs.readFileSync(file, 'utf8'));
        if (result.changed) fs.writeFileSync(file, result.source, 'utf8');
        process.stdout.write(
          `[APDM] ${result.changed ? 'patched' : 'verified'} combined inbound write (default ON, ${ENV}=false opts out)\n`
        );
        return result;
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
  SIDE_EFFECTS_BEFORE,
  SIDE_EFFECTS_AFTER,
  STORE_BEFORE,
  STORE_AFTER,
  patchInbox,
  applyPatch
};
