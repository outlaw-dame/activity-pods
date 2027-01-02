'use strict';

// An app may post a Note to the outbox by itself, and SemApps ActivityPub 1.3.6 then wraps it in a Create
// (activitypub.object.wrap). It moves the note's `to` and `cc` to the Create, where ActivityPub 6.2.1 has the server
// copy them. The stored note then says nothing of its audience, and whoever reads it by its address, rather than
// receiving the Create, can't tell that it is public: Mastodon and others drop such a note when they fetch it, and
// Paper's Popular posts and thread backfill leave it out. A note sent inside a Create keeps its own `to` and `cc`.
//
// With this patch (default ON, kill switch APDM_KEEP_OBJECT_AUDIENCE=false) a wrapped object keeps them too. Who is
// delivered to and who may read are decided from the Create, as before. Objects stored earlier are not changed.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[APDM]';
const PACKAGE = '@semapps/activitypub';
const VERSION = SEMAPPS_VERSION;
const MARKER = 'APDM_KEEP_OBJECT_AUDIENCE_V1';
const ENV = 'APDM_KEEP_OBJECT_AUDIENCE';
const OBJECT_PATH = 'services/activitypub/subservices/object.js';

const BEFORE = `                    const { to, cc, '@id': id, ...object } = activity;
`;

const AFTER = `${BEFORE}                    // ${MARKER}: the Create gets a copy of the audience; the object keeps its own (ActivityPub 6.2.1).
                    if (process.env.${ENV} !== 'false') {
                        if (to !== undefined)
                            object.to = to;
                        if (cc !== undefined)
                            object.cc = cc;
                    }
`;

function patchObject(source: string) {
  if (source.includes(MARKER)) {
    if (countOccurrences(source, AFTER) !== 1 || countOccurrences(source, MARKER) !== 1) {
      throw new Error('Pinned activitypub.object.wrap patch drifted');
    }
    assertModuleSyntax(source, `${LABEL} activitypub.object.wrap`);
    return { source, changed: false };
  }
  if (countOccurrences(source, BEFORE) !== 1) {
    throw new Error('Pinned activitypub.object.wrap changed; refusing keep-object-audience patch');
  }
  const result = source.replace(BEFORE, () => AFTER);
  assertModuleSyntax(result, `${LABEL} activitypub.object.wrap`);
  return { source: result, changed: true };
}

function applyPatch() {
  const { file } = locatePinnedFile(PACKAGE, OBJECT_PATH, { label: LABEL });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchObject(original);
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `${LABEL} ${result.changed ? 'patched' : 'verified'} audience kept on an object posted without its Create (default ON, ${ENV}=false opts out)\n`
  );
  return { file, changed: result.changed };
}

if (require.main === module) applyPatch();
module.exports = { PACKAGE, VERSION, MARKER, ENV, OBJECT_PATH, BEFORE, AFTER, patchObject, applyPatch };
