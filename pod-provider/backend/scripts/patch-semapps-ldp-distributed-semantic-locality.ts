'use strict';

// ldp.registry.register expands a container's acceptedTypes through
// ctx.call('jsonld.parser.expandTypes'). In distributed Moleculer mode
// (SEMAPPS_MOLECULER_MODE=distributed) that call may be balanced to another node whose ontology
// registry differs, so this patch expands with the local jsonld.parser service in that mode only.
// Other modes keep the upstream ctx.call. Still present in @semapps/ldp 1.3.6
// (dist/services/registry/actions/register.js).

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, replaceExactlyOnce, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[ADSP-P2]';
const EXPECTED_PACKAGE = '@semapps/ldp';
const EXPECTED_VERSION = SEMAPPS_VERSION;
const PATCH_MARKER = 'ADSP-P2_DISTRIBUTED_LDP_SEMANTIC_LOCALITY';
const RELATIVE_PATH = 'services/registry/actions/register.js';
const SCHEMA_ANCHOR = 'const Schema = {';
const MARKER_LINE = `${SCHEMA_ANCHOR}\n    // ${PATCH_MARKER}`;
const ORIGINAL_EXPANSION =
  "options.acceptedTypes && (await ctx.call('jsonld.parser.expandTypes', { types: options.acceptedTypes }))";
const REPLACEMENT_EXPANSION = `options.acceptedTypes &&
                (process.env.SEMAPPS_MOLECULER_MODE === 'distributed'
                    ? await (() => {
                        const service = this.broker.getLocalService('jsonld.parser');
                        if (!service?.actions?.expandTypes)
                            throw new Error('[ADSP-P2] Local jsonld.parser is not ready');
                        return service.actions.expandTypes({ types: options.acceptedTypes }, { parentCtx: ctx });
                    })()
                    : await ctx.call('jsonld.parser.expandTypes', { types: options.acceptedTypes }))`;
const PATCHED_FRAGMENTS = [
  "process.env.SEMAPPS_MOLECULER_MODE === 'distributed'",
  "this.broker.getLocalService('jsonld.parser')",
  'service.actions.expandTypes({ types: options.acceptedTypes }, { parentCtx: ctx })',
  "ctx.call('jsonld.parser.expandTypes', { types: options.acceptedTypes })"
];
const CONTEXT = ['this.registeredContainers[options.name] = options', 'options.acceptedTypes =\n            '];

function contractError() {
  return new Error(
    `${LABEL} ldp.registry.register no longer matches the pinned SemApps v${SEMAPPS_VERSION} contract; refusing patch`
  );
}

function assertContext(source: string) {
  if (CONTEXT.some(fragment => countOccurrences(source, fragment) !== 1)) throw contractError();
}

// Already patched: the exact rewrite is in place once and the upstream expansion is gone. The marker
// may be missing (older runs), but if it is present it must be there exactly once.
function isAlreadyPatched(source: string) {
  const markers = countOccurrences(source, PATCH_MARKER);
  if (markers > 1 || (markers === 1 && countOccurrences(source, MARKER_LINE) !== 1)) return false;
  return countOccurrences(source, REPLACEMENT_EXPANSION) === 1 && !source.includes(ORIGINAL_EXPANSION);
}

function addPatchMarker(source: string) {
  if (source.includes(PATCH_MARKER)) return source;
  return replaceExactlyOnce(source, SCHEMA_ANCHOR, MARKER_LINE, `${LABEL} register.js Schema anchor`);
}

function patchRegisterSource(source: string) {
  if (isAlreadyPatched(source)) {
    assertContext(source);
    return { source, changed: false };
  }
  if (source.includes(PATCH_MARKER)) throw contractError();
  assertContext(source);
  if (countOccurrences(source, ORIGINAL_EXPANSION) !== 1 || countOccurrences(source, SCHEMA_ANCHOR) !== 1) {
    throw contractError();
  }
  const replaced = replaceExactlyOnce(
    source,
    ORIGINAL_EXPANSION,
    REPLACEMENT_EXPANSION,
    `${LABEL} acceptedTypes expansion`
  );
  return { source: addPatchMarker(replaced), changed: true };
}

function applyPatch() {
  const { file } = locatePinnedFile(EXPECTED_PACKAGE, RELATIVE_PATH, { label: LABEL });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchRegisterSource(original);
  assertModuleSyntax(result.source, LABEL);
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `${LABEL} Distributed LDP semantic locality ${result.changed ? 'patched' : 'verified'}; patched ${result.changed ? 1 : 0}\n`
  );
  return { file, ...result };
}

if (require.main === module) applyPatch();

module.exports = {
  EXPECTED_PACKAGE,
  EXPECTED_VERSION,
  PATCH_MARKER,
  RELATIVE_PATH,
  ORIGINAL_EXPANSION,
  REPLACEMENT_EXPANSION,
  PATCHED_FRAGMENTS,
  isAlreadyPatched,
  addPatchMarker,
  patchRegisterSource,
  applyPatch
};
