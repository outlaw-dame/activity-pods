'use strict';

// SemApps ActivityPub 1.3.6 answers a remote Follow with an Accept whose object is the received Follow
// (activitypub.follow), but activitypub.outbox.post persists the activity and reads it back before delivering
// it, and the read-back gives the Follow, which the Pod does not store, as a bare URI. So the Accept other
// servers receive says only `"object": "<their follow id>"`. Mastodon looks that id up, but servers that read
// the embedded Follow do nothing with it: WAFRN (queueProcessors/processors/accept.ts) only marks a follow
// accepted when `object.type === 'Follow'`, so a WAFRN user's follow of a Pod stayed pending forever. Mastodon
// itself sends the whole Follow in its Accepts and Rejects.
//
// With this patch (default ON, kill switch APDM_EMBED_ANSWERED_FOLLOW=false) the Accept or Reject that is
// delivered and handed to the sidecar carries the Follow it answers, exactly as the outbox post received it,
// when the read-back reduced it to that Follow's id. It is applied after the outbox side effects, so what is
// stored and every side effect stay as they were; only the outgoing copy changes.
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
const MARKER = 'APDM_EMBED_ANSWERED_FOLLOW_V1';
const ENV = 'APDM_EMBED_ANSWERED_FOLLOW';
const OUTBOX_PATH = 'services/activitypub/subservices/outbox.js';

const PERSIST_BEFORE = `                    let { capability, ...activityToPersist } = activity;
`;

const PERSIST_AFTER = `                    let { capability, ...activityToPersist } = activity;
                    // ${MARKER}: the object as posted, before the read-back below can reduce it to its id.
                    var apdmPostedObject = activityToPersist.object;
`;

const SIDE_EFFECTS_BEFORE = `                    // TODO unprocess objects
                    throw e;
                }
`;

const SIDE_EFFECTS_AFTER = `                    // TODO unprocess objects
                    throw e;
                }
                // ${MARKER}: deliver an Accept or Reject with the Follow it answers, as Mastodon does, when the
                // read-back reduced that Follow to its id. Storage and side effects above are unchanged.
                if (process.env.${ENV} !== 'false' &&
                    typeof apdmPostedObject !== 'undefined' &&
                    apdmPostedObject && typeof apdmPostedObject === 'object' && !Array.isArray(apdmPostedObject) &&
                    typeof activity.object === 'string' &&
                    (apdmPostedObject.id || apdmPostedObject['@id']) === activity.object &&
                    arrayOf(getType(activity)).some(type => type === 'Accept' || type === 'Reject') &&
                    arrayOf(getType(apdmPostedObject)).includes('Follow')) {
                    const { '@context': apdmIgnoredContext, ...apdmAnsweredFollow } = apdmPostedObject;
                    activity = { ...activity, object: apdmAnsweredFollow };
                }
`;

function patchOutbox(source) {
  const anchors = [
    [PERSIST_BEFORE, PERSIST_AFTER],
    [SIDE_EFFECTS_BEFORE, SIDE_EFFECTS_AFTER]
  ];
  if (source.includes(MARKER)) {
    for (const [before, after] of anchors) {
      if (countOccurrences(source, after) !== 1) throw new Error('Pinned outbox embed-answered-follow patch drifted');
      // The SIDE_EFFECTS anchor is a prefix of its replacement, so only the replacement is checked for it.
      if (before === PERSIST_BEFORE && countOccurrences(source, before) !== 1) {
        throw new Error('Pinned outbox embed-answered-follow patch drifted');
      }
    }
    if (countOccurrences(source, MARKER) !== 2) throw new Error('Pinned outbox embed-answered-follow patch drifted');
    assertModuleSyntax(source, `${LABEL} activitypub.outbox.post`);
    return { source, changed: false };
  }
  let result = source;
  for (const [before, after] of anchors) {
    if (countOccurrences(result, before) !== 1) {
      throw new Error('Pinned activitypub.outbox.post changed; refusing embed-answered-follow patch');
    }
    result = result.replace(before, () => after);
  }
  assertModuleSyntax(result, `${LABEL} activitypub.outbox.post`);
  return { source: result, changed: true };
}

function applyPatch() {
  const { file } = locatePinnedFile(PACKAGE, OUTBOX_PATH, { label: LABEL });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchOutbox(original);
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `${LABEL} ${result.changed ? 'patched' : 'verified'} answered Follow embedded in delivered Accept/Reject (default ON, ${ENV}=false opts out)\n`
  );
  return { file, changed: result.changed };
}

if (require.main === module) applyPatch();
module.exports = {
  PACKAGE,
  VERSION,
  MARKER,
  ENV,
  OUTBOX_PATH,
  PERSIST_BEFORE,
  PERSIST_AFTER,
  SIDE_EFFECTS_BEFORE,
  SIDE_EFFECTS_AFTER,
  patchOutbox,
  applyPatch
};
