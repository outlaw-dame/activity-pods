'use strict';

// SemApps LDP single-resource readiness must not loop forever.
// The upstream loop continues while attempts > 30, even if the resource is absent.
// Still present in @semapps/ldp 1.3.6; fixed upstream on `next` (4268c6b9), so
// drop this script when moving to SemApps 1.4.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const { assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;
const fs: typeof import('fs') = require('fs');

const PACKAGE = '@semapps/ldp';
const RELATIVE_PATH = 'mixins/single-resource-container.js';
const MARKER = 'APODS_SINGLE_RESOURCE_BOUNDED_WAIT_V1';
const BEFORE = '} while (!resource || attempts > 30);';
const AFTER = '} while (!resource && attempts <= 30);';

function patchSingleResource(source: string) {
  if (source.includes(MARKER)) {
    if (!source.includes(AFTER) || source.includes(BEFORE) || countOccurrences(source, MARKER) !== 1) {
      throw new Error('Pinned single-resource readiness repair drifted');
    }
    return { source, changed: false };
  }
  if (
    countOccurrences(source, BEFORE) !== 1 ||
    !source.includes('waitForResourceCreation') ||
    !source.includes('Resource still had not been created after 30s')
  ) {
    throw new Error('Pinned single-resource readiness implementation changed; refusing patch');
  }
  return { source: source.replace(BEFORE, () => `${AFTER} // ${MARKER}`), changed: true };
}

function applyPatch() {
  const { file } = locatePinnedFile(PACKAGE, RELATIVE_PATH, { label: '[Solid bootstrap]' });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchSingleResource(original);
  assertModuleSyntax(result.source, '[Solid bootstrap]');
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `[Solid bootstrap] ${result.changed ? 'patched' : 'verified'} bounded single-resource readiness\n`
  );
  return result;
}

if (require.main === module) applyPatch();
module.exports = { MARKER, BEFORE, AFTER, PACKAGE, RELATIVE_PATH, patchSingleResource, applyPatch };
