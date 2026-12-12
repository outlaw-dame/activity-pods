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
const fs = require('fs');
const {
  SEMAPPS_VERSION,
  assertModuleSyntax,
  countOccurrences,
  locatePinnedFile,
  writeIfChanged
} = require('./lib/semapps-dist-patch');

const LABEL = '[APDM]';
const PACKAGE = '@semapps/activitypub';
const VERSION = SEMAPPS_VERSION;
const MARKER = 'APDM_COLLECTION_SKIP_UNREADABLE_REMOTE_ITEMS_V1';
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
                        // ${MARKER}: another server that does not serve this id must not fail the whole page.
                        ctx.broker.logger.debug(\`Skipping item that its server did not serve (\${e.code || e.message}): \${itemUri}\`);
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
async function selectAndDereferenceItems(`;

function patchGet(source) {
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
