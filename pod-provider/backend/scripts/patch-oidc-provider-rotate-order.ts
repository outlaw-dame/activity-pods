'use strict';

// When node-oidc-provider 8.5.1 replaces a refresh token during a renewal, it marks the old token used
// (refreshToken.consume()) before it saves the new one. If that save fails, the app gets a 500 and keeps only the
// old token, which is already used: its retry looks like a reused token, and oidc-provider revokes the whole sign-in
// (invalid_grant). One failed write, such as a refused or interrupted Redis call, ends a person's sign-in for good.
// That is what happened to Memory's sign-in on staging on Dec 27, 2026: a 500 at 14:02 UTC, then invalid_grant on
// the retry at 14:06.
//
// With this patch (default ON, no opt-out) the old token is marked used only once its replacement is saved. A failed
// save then leaves the old token working, and the app's retry renews normally. Two renewals racing with the same
// token behave as upstream: both pass the "already used" check before either marks it.
//
// Applied after patch-oidc-provider-solid-token.ts, whose edits it does not touch.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const path: typeof import('path') = require('path');
const { assertModuleSyntax, assertPinnedVersion, countOccurrences, locatePackageRoot, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[oidc-provider]';
const PACKAGE = 'oidc-provider';
const VERSION = '8.5.1';
const MARKER = 'APODS_OIDC_REFRESH_SAVE_BEFORE_CONSUME_V1';
const REFRESH_TOKEN_PATH = 'lib/actions/grants/refresh_token.js';

const CONSUME_BEFORE = `    await refreshToken.consume();
    ctx.oidc.entity('RotatedRefreshToken', refreshToken);

    refreshToken = new RefreshToken({
`;
const CONSUME_AFTER = `    // ${MARKER}: the replaced token is marked used only once its replacement is saved, so a failed
    // save leaves the app's token working instead of ending the sign-in as a reuse on the retry.
    const replacedRefreshToken = refreshToken;
    ctx.oidc.entity('RotatedRefreshToken', refreshToken);

    refreshToken = new RefreshToken({
`;
const SAVE_BEFORE = `    ctx.oidc.entity('RefreshToken', refreshToken);
    refreshTokenValue = await refreshToken.save();
  }
`;
const SAVE_AFTER = `    ctx.oidc.entity('RefreshToken', refreshToken);
    refreshTokenValue = await refreshToken.save();
    await replacedRefreshToken.consume();
  }
`;
const EDITS = [
  { before: CONSUME_BEFORE, after: CONSUME_AFTER },
  { before: SAVE_BEFORE, after: SAVE_AFTER }
];

function applyEdits(source: string): string {
  let result = source;
  for (const { before, after } of EDITS) {
    const found = countOccurrences(result, before);
    if (found !== 1) {
      throw new Error(`${LABEL} Pinned refresh token rotation changed (found ${found} anchors, expected 1)`);
    }
    result = result.replace(before, () => after);
  }
  return result;
}

// The source before this patch, from a file in either state. Throws on any other shape.
function unpatchSource(source: string): string {
  if (!source.includes(MARKER)) return source;
  let result = source;
  for (const { before, after } of [...EDITS].reverse()) {
    if (countOccurrences(result, after) !== 1) {
      throw new Error(`${LABEL} Pinned refresh token rotation patch drifted; refusing to continue`);
    }
    result = result.replace(after, () => before);
  }
  if (result.includes(MARKER) || applyEdits(result) !== source) {
    throw new Error(`${LABEL} Pinned refresh token rotation patch drifted; refusing to continue`);
  }
  return result;
}

function patchRefreshToken(source: string): { source: string; changed: boolean } {
  const result = applyEdits(unpatchSource(source));
  if (result === source) {
    assertModuleSyntax(source, `${LABEL} refresh token rotation`);
    return { source, changed: false };
  }
  assertModuleSyntax(result, `${LABEL} refresh token rotation`);
  return { source: result, changed: true };
}

function applyPatch({ root }: { root?: string } = {}): { source: string; changed: boolean } {
  let packageRoot = root;
  if (!packageRoot) {
    const located = locatePackageRoot(PACKAGE);
    assertPinnedVersion(PACKAGE, located.manifest, VERSION, LABEL);
    packageRoot = located.root;
  }
  const file = path.join(packageRoot, REFRESH_TOKEN_PATH);
  if (!fs.existsSync(file)) throw new Error(`${LABEL} Missing pinned artifact ${PACKAGE}/${REFRESH_TOKEN_PATH}`);
  const original = fs.readFileSync(file, 'utf8');
  const result = patchRefreshToken(original);
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `${LABEL} ${result.changed ? 'patched' : 'verified'} refresh token rotation saves before it consumes ` +
      `(${MARKER}) in ${PACKAGE}@${VERSION}\n`
  );
  return result;
}

if (require.main === module) applyPatch();
module.exports = {
  PACKAGE,
  VERSION,
  MARKER,
  REFRESH_TOKEN_PATH,
  EDITS,
  unpatchSource,
  patchRefreshToken,
  applyPatch
};
