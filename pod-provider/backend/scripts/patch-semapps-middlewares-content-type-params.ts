'use strict';

// SemApps 1.3.6 reads a request's body only when its Content-Type, parameters included, negotiates to a type it
// knows. `application/ld+json; profile="https://www.w3.org/ns/activitystreams"` (the type the ActivityPub
// specification says a POST to an inbox MUST carry) and `application/activity+json; charset=utf-8` do not: the
// negotiator matches parameters too, so the body was left unread. GoToSocial and Pixelfed send the first, so
// every activity they delivered reached the inbox with no actor and was refused (401 INVALID_ACTOR), and no
// follow, reply or unfollow from them was ever taken.
//
// With this patch (default ON, kill switch APDM_CONTENT_TYPE_PARAMS=false) the media type is negotiated without
// its parameters, as RFC 9110 defines a media type, in parseJson and negotiateContentType. Accept headers, where
// the q parameter matters, are untouched.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[APDM]';
const PACKAGE = '@semapps/middlewares';
const VERSION = SEMAPPS_VERSION;
const MARKER = 'APDM_CONTENT_TYPE_WITHOUT_PARAMS_V1';
const ENV = 'APDM_CONTENT_TYPE_PARAMS';
const INDEX_PATH = 'dist/index.js';

const HELPER_BEFORE = `const negotiateContentType = (req, res, next) => {`;
const HELPER_AFTER = `// ${MARKER}: a media type is matched without its parameters (profile, charset).
const apdmMediaType = (contentType) => process.env.${ENV} !== 'false' && typeof contentType === 'string'
    ? contentType.split(';')[0].trim()
    : contentType;
const negotiateContentType = (req, res, next) => {`;

const NEGOTIATE_BEFORE = `            req.$ctx.meta.headers['content-type'] = negotiateTypeMime(req.$ctx.meta.headers['content-type']);`;
const NEGOTIATE_AFTER = `            req.$ctx.meta.headers['content-type'] = negotiateTypeMime(apdmMediaType(req.$ctx.meta.headers['content-type'])); // ${MARKER}`;

const PARSE_JSON_BEFORE = `            mimeType = negotiateTypeMime(req.$ctx.meta.headers['content-type']);`;
const PARSE_JSON_AFTER = `            mimeType = negotiateTypeMime(apdmMediaType(req.$ctx.meta.headers['content-type'])); // ${MARKER}`;

const REPLACEMENTS: [before: string, after: string][] = [
  [HELPER_BEFORE, HELPER_AFTER],
  [NEGOTIATE_BEFORE, NEGOTIATE_AFTER],
  [PARSE_JSON_BEFORE, PARSE_JSON_AFTER]
];

function patchIndex(source: string) {
  if (source.includes(MARKER)) {
    if (countOccurrences(source, MARKER) !== 3 || !REPLACEMENTS.every(([, after]) => source.includes(after))) {
      throw new Error(`${LABEL} @semapps/middlewares ${INDEX_PATH} has drifted from the ${MARKER} patch`);
    }
    return { source, changed: false };
  }
  let patched = source;
  for (const [before, after] of REPLACEMENTS) {
    if (countOccurrences(patched, before) !== 1) {
      throw new Error(`${LABEL} @semapps/middlewares ${INDEX_PATH} does not match ${VERSION}; refusing to patch`);
    }
    patched = patched.replace(before, after);
  }
  assertModuleSyntax(patched, LABEL);
  return { source: patched, changed: true };
}

function applyPatch() {
  const { file } = locatePinnedFile(PACKAGE, INDEX_PATH.replace(/^dist\//u, ''), { label: LABEL });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchIndex(original);
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `${LABEL} ${result.changed ? 'patched' : 'verified'} request media types read without parameters (default ON, ${ENV}=false opts out)\n`
  );
  return { file, changed: result.changed };
}

if (require.main === module) applyPatch();

module.exports = {
  PACKAGE,
  VERSION,
  MARKER,
  ENV,
  INDEX_PATH,
  HELPER_BEFORE,
  HELPER_AFTER,
  NEGOTIATE_BEFORE,
  NEGOTIATE_AFTER,
  PARSE_JSON_BEFORE,
  PARSE_JSON_AFTER,
  patchIndex,
  applyPatch
};
