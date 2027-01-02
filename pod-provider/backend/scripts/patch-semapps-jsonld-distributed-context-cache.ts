'use strict';

// In distributed Moleculer mode every node keeps its own in-memory ontology
// registry, so a shared cacher must not serve one node's jsonld.context.get /
// getLocal result to another node. This turns `cache: true` into
// `cache: <not distributed>` on both context actions.
// Still needed in @semapps/jsonld 1.3.6: both actions still declare `cache: true`.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[ADSP-P2]';
const EXPECTED_PACKAGE = '@semapps/jsonld';
const EXPECTED_VERSION = SEMAPPS_VERSION;
const PATCH_MARKER = 'ADSP-P2_DISTRIBUTED_JSONLD_CONTEXT_CACHE';
const ORIGINAL_CACHE_DECLARATION = 'cache: true';
const PATCHED_CACHE_DECLARATION = "cache: process.env.SEMAPPS_MOLECULER_MODE === 'distributed' ? false : true";
// Exact top-level schema property line in the 1.3.6 compiled output (4-space indent).
const ORIGINAL_CACHE_LINE = `    ${ORIGINAL_CACHE_DECLARATION},\n`;
const PATCHED_CACHE_LINE = `    ${PATCHED_CACHE_DECLARATION}, // ${PATCH_MARKER}\n`;

/** A compiled action file: the action's name, its path under dist/, and strings its pinned source contains. */
interface ActionContract {
  name: string;
  relativePath: string;
  signatures: string[];
}

const ACTION_CONTRACTS: ActionContract[] = [
  {
    name: 'jsonld.context.get',
    relativePath: 'services/context/actions/get.js',
    signatures: ["ctx.call('ontologies.list')", 'this.actions.getLocal', 'export default Schema;']
  },
  {
    name: 'jsonld.context.getLocal',
    relativePath: 'services/context/actions/getLocal.js',
    signatures: [
      "ctx.call('ontologies.list')",
      'Object.fromEntries',
      "ctx.call('jsonld.context.parse'",
      'export default Schema;'
    ]
  }
];

function matchesActionContract(source: string, contract: ActionContract): boolean {
  return contract.signatures.every(signature => source.includes(signature));
}

function patchContextActionSource(source: string, contract: ActionContract) {
  if (!matchesActionContract(source, contract)) {
    throw new Error(`${LABEL} ${contract.name} no longer matches the pinned SemApps context-action contract`);
  }

  if (source.includes(PATCH_MARKER)) {
    if (
      countOccurrences(source, PATCH_MARKER) !== 1 ||
      countOccurrences(source, PATCHED_CACHE_LINE) !== 1 ||
      source.includes(ORIGINAL_CACHE_DECLARATION)
    ) {
      throw new Error(`${LABEL} ${contract.name} contains the patch marker without the expected cache declaration`);
    }
    return { source, changed: false };
  }

  const cacheCount = countOccurrences(source, ORIGINAL_CACHE_DECLARATION);
  const lineCount = countOccurrences(source, ORIGINAL_CACHE_LINE);
  if (cacheCount !== 1 || lineCount !== 1) {
    throw new Error(
      `${LABEL} Expected exactly one ${ORIGINAL_CACHE_DECLARATION} declaration in ${contract.name}, found ${cacheCount} (${lineCount} as the pinned schema line)`
    );
  }

  return { source: source.replace(ORIGINAL_CACHE_LINE, () => PATCHED_CACHE_LINE), changed: true };
}

function applyPatch() {
  // Check every file before writing any, so a drifted file never leaves the package half patched.
  const planned = ACTION_CONTRACTS.map(contract => {
    const { file } = locatePinnedFile(EXPECTED_PACKAGE, contract.relativePath, { label: LABEL });
    const originalSource = fs.readFileSync(file, 'utf8');
    const result = patchContextActionSource(originalSource, contract);
    assertModuleSyntax(result.source, `${LABEL} ${contract.name}`);
    return { contract, file, originalSource, result };
  });
  const results = planned.map(({ contract, file, originalSource, result }) => {
    writeIfChanged(file, originalSource, result.source);
    return { contract: contract.name, file, changed: result.changed };
  });

  const changed = results.filter(result => result.changed).length;
  process.stdout.write(
    `${LABEL} Distributed JSON-LD context cache isolation ${changed ? 'patched' : 'verified'} for ${results.length} pinned action(s); patched ${changed}\n`
  );

  return { results };
}

if (require.main === module) applyPatch();

module.exports = {
  EXPECTED_PACKAGE,
  EXPECTED_VERSION,
  PATCH_MARKER,
  ORIGINAL_CACHE_DECLARATION,
  PATCHED_CACHE_DECLARATION,
  ORIGINAL_CACHE_LINE,
  PATCHED_CACHE_LINE,
  ACTION_CONTRACTS,
  matchesActionContract,
  patchContextActionSource,
  applyPatch
};
