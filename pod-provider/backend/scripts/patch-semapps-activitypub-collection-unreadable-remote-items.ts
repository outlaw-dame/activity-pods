'use strict';

// SemApps ActivityPub 1.3.6 reads each item of a dereferenced collection page (an inbox page, for one) with
// ldp.resource.get, and skips an item only when that read fails with 404 or 403. Any other failure fails the
// whole page. An inbox holds the ids of activities other servers sent, and several servers do not serve those
// ids: PeerTube answers 406 for /accepts/follows/<n> and WAFRN 401 for its follow and post activities. So once
// a Pod followed a PeerTube channel or a WAFRN user, every read of the inbox page holding that Accept failed,
// in the Pod's own apps too.
//
// With this patch (default ON, kill switch APDM_COLLECTION_SKIP_UNREADABLE_REMOTE_ITEMS=false) an item on
// another server that cannot be read is skipped like a 404, with a debug log. A failure to read an item on the
// collection's own server still fails the page, so a local storage error is never hidden.
//
// Some servers (Bonfire, WAFRN) serve their posts only to signed readers, and a page is read for whoever asks
// for it, so a reply they sent to a Pod was dropped from that post's replies and conversation for every reader.
// Before skipping such an item, the page now takes the copy the Pod stored when the item was delivered, and
// lists it when that copy is addressed to the public. A copy that is not public is never listed, so a page
// shows no more than a reader could read from the item's own server.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[APDM]';
const PACKAGE = '@semapps/activitypub';
const VERSION = SEMAPPS_VERSION;
const MARKER = 'APDM_COLLECTION_SKIP_UNREADABLE_REMOTE_ITEMS_V2';
const ENV = 'APDM_COLLECTION_SKIP_UNREADABLE_REMOTE_ITEMS';
const GET_PATH = 'services/activitypub/subservices/collection/actions/get.js';

const BEFORE = `                    if (e.code === 404 || e.code === 403) {
                        ctx.broker.logger.debug(\`Item not found with URI: \${itemUri}\`);
                    }
                    else {
                        throw e;
                    }
`;

const AFTER = `                    if (e.code === 404 || e.code === 403) {
                        ctx.broker.logger.debug(\`Item not found with URI: \${itemUri}\`);
                    }
                    else if (process.env.${ENV} !== 'false' && apdmIsOtherServerItem(itemUri, ctx.params.resourceUri)) {
                        // ${MARKER}: another server that does not serve this id must not fail the whole page. The
                        // Pod's stored copy is listed instead when it is public.
                        const apdmStored = await apdmPublicStoredCopy(ctx, itemUri);
                        if (apdmStored) {
                            selectedItems.push(apdmStored);
                        }
                        else {
                            ctx.broker.logger.debug(\`Skipping item that its server did not serve (\${e.code || e.message}): \${itemUri}\`);
                        }
                    }
                    else {
                        throw e;
                    }
`;

const HELPER_ANCHOR = `async function selectAndDereferenceItems(`;

const HELPER = `// ${MARKER}: whether an item lives on another server than the collection.
function apdmIsOtherServerItem(itemUri, collectionUri) {
    try {
        return new URL(itemUri).origin !== new URL(collectionUri).origin;
    }
    catch {
        return false;
    }
}
const APDM_PUBLIC = ['https://www.w3.org/ns/activitystreams#Public', 'as:Public', 'Public'];
// The copy of an item on another server that the Pod stored when it was delivered, when it is addressed to the
// public; otherwise null.
async function apdmPublicStoredCopy(ctx, itemUri) {
    try {
        const service = ctx.service;
        const dataset = service && typeof service.getCollectionDataset === 'function'
            ? service.getCollectionDataset(ctx.params.resourceUri)
            : undefined;
        const stored = await ctx.call('ldp.remote.getStored', { resourceUri: itemUri, accept: MIME_TYPES.JSON, webId: 'system' }, { meta: dataset ? { dataset, webId: 'system' } : { webId: 'system' } });
        if (!stored || typeof stored !== 'object' || Array.isArray(stored) || (stored.id || stored['@id']) !== itemUri)
            return null;
        const audience = [].concat(stored.to || [], stored.cc || [], stored.audience || []).map(value => value && typeof value === 'object' ? value.id || value['@id'] : value);
        if (!audience.some(value => APDM_PUBLIC.includes(value)))
            return null;
        const { '@context': apdmIgnoredContext, ...item } = stored;
        return item;
    }
    catch {
        return null;
    }
}
async function selectAndDereferenceItems(`;

function patchGet(source: string) {
  if (source.includes(MARKER)) {
    if (
      source.includes(BEFORE) ||
      countOccurrences(source, AFTER) !== 1 ||
      countOccurrences(source, HELPER) !== 1 ||
      countOccurrences(source, MARKER) !== 2
    ) {
      throw new Error('Pinned collection get unreadable-remote-items patch drifted');
    }
    assertModuleSyntax(source, `${LABEL} activitypub.collection.get`);
    return { source, changed: false };
  }
  if (countOccurrences(source, BEFORE) !== 1 || countOccurrences(source, HELPER_ANCHOR) !== 1) {
    throw new Error('Pinned activitypub.collection.get changed; refusing unreadable-remote-items patch');
  }
  const result = source.replace(BEFORE, () => AFTER).replace(HELPER_ANCHOR, () => HELPER);
  assertModuleSyntax(result, `${LABEL} activitypub.collection.get`);
  return { source: result, changed: true };
}

function applyPatch() {
  const { file } = locatePinnedFile(PACKAGE, GET_PATH, { label: LABEL });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchGet(original);
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `${LABEL} ${result.changed ? 'patched' : 'verified'} collection pages skip unreadable items on other servers (default ON, ${ENV}=false opts out)\n`
  );
  return { file, changed: result.changed };
}

if (require.main === module) applyPatch();
module.exports = {
  PACKAGE,
  VERSION,
  MARKER,
  ENV,
  GET_PATH,
  BEFORE,
  AFTER,
  HELPER_ANCHOR,
  HELPER,
  patchGet,
  applyPatch
};
