'use strict';

// Narrow, fail-closed compatibility repair for pinned SemApps Solid 1.3.6 (both bugs are still present
// there; SemApps `next` fixes them in ee62c974/df78b4a8, so drop this script when moving to 1.4).
// No alternate account bootstrap, event emission, storage writer or synthetic resource.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const PACKAGE = '@semapps/solid';
const VERSION = SEMAPPS_VERSION;
const MARKER = 'APODS_SOLID_BOOTSTRAP_DEPENDENCY_BARRIER_V1';
const WAIT_OLD = 'while (!indexUri || attempts > 30);';
const WAIT_NEW = 'while (!indexUri && attempts <= 30);';
const LOOKUP_MARKER = 'APODS_SOLID_PRIVATE_INDEX_LOOKUP_BARRIER_V2';
// A separate ldp.container.created listener can poll before preferences
// exists, not just the auth.registered listener creating the private index.
const LOOKUP_OLD = 'const { type, webId } = ctx.params;';
const LOOKUP_NEW = `${LOOKUP_OLD}\n                // ${LOOKUP_MARKER}\n                if (type === 'private') await ctx.call('solid-preferences-file.waitForResourceCreation', { webId });`;
const CREATE_OLD = 'await this.actions.createPrivateIndex({ webId }, { parentCtx: ctx });';
const CREATE_NEW = `// ${MARKER}: preferences creation is a separate auth.registered handler.\n        // Do not dereference it before its actual persisted resource exists.\n        await ctx.call('solid-preferences-file.waitForResourceCreation', { webId });\n        ${CREATE_OLD}`;

function occurrences(source: string, needle: string) {
  return source.split(needle).length - 1;
}

function patchLookup(source: string) {
  const start = source.indexOf('waitForIndexCreation:');
  const end = source.indexOf('awaitCreateComplete:', start);
  if (start < 0 || end < start) throw new Error('Pinned SemApps type-index lookup action changed');
  const action = source.slice(start, end);
  if (occurrences(action, LOOKUP_OLD) !== 1 || !action.includes(WAIT_NEW))
    throw new Error('Pinned SemApps private index lookup changed; refusing patch');
  return source.slice(0, start) + action.replace(LOOKUP_OLD, () => LOOKUP_NEW) + source.slice(end);
}

function patchTypeIndexes(source: string) {
  if (source.includes(MARKER)) {
    if (
      occurrences(source, MARKER) !== 1 ||
      occurrences(source, CREATE_NEW) !== 1 ||
      occurrences(source, WAIT_NEW) !== 1 ||
      occurrences(source, WAIT_OLD) !== 0
    ) {
      throw new Error('Existing SemApps Solid bootstrap repair drifted');
    }
    // Upgrade an existing V1 patch in place without duplicating its event guard.
    if (source.includes(LOOKUP_MARKER)) {
      if (occurrences(source, LOOKUP_MARKER) !== 1 || occurrences(source, LOOKUP_NEW) !== 1)
        throw new Error('Existing SemApps private index lookup repair drifted');
      return { source, changed: false };
    }
    return { source: patchLookup(source), changed: true };
  }
  if (source.includes(LOOKUP_MARKER)) throw new Error('Incomplete SemApps private index lookup repair');
  if (
    occurrences(source, CREATE_OLD) !== 1 ||
    occurrences(source, WAIT_OLD) !== 1 ||
    !source.includes("'auth.registered'") ||
    !source.includes('createPublicIndex') ||
    !source.includes('createPrivateIndex') ||
    !source.includes('waitForIndexCreation')
  ) {
    throw new Error('Pinned SemApps Solid type-indexes implementation changed; refusing patch');
  }
  const patched = source.replace(CREATE_OLD, () => CREATE_NEW).replace(WAIT_OLD, () => WAIT_NEW);
  return { source: patchLookup(patched), changed: true };
}

function applyPatch() {
  const { file } = locatePinnedFile(PACKAGE, 'services/type-index/type-indexes.js', { label: '[Solid bootstrap]' });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchTypeIndexes(original);
  assertModuleSyntax(result.source, '[Solid bootstrap]');
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `[Solid bootstrap] ${result.changed ? 'patched' : 'verified'} pinned type-index dependency barrier\n`
  );
  return result;
}

if (require.main === module) applyPatch();
module.exports = {
  VERSION,
  MARKER,
  WAIT_OLD,
  WAIT_NEW,
  CREATE_OLD,
  CREATE_NEW,
  LOOKUP_MARKER,
  LOOKUP_OLD,
  LOOKUP_NEW,
  patchTypeIndexes,
  applyPatch
};
