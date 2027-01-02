'use strict';

// In distributed Moleculer mode every node keeps its own in-memory ontology
// registry (`this.ontologies`), so a shared cacher must not serve one node's
// ontology lookups to another. Turns `cache: true` into `cache: <not distributed>`
// on the five cached ontology actions of @semapps/ontologies 1.3.6.
//
// findNamespace / findPrefix (present since 1.1.4) only query prefix.cc and
// declare no cache, so they cannot leak per-node registry state. They are
// verified to stay uncached (read-only check) instead of being patched.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[ADSP-P2]';
const EXPECTED_PACKAGE = '@semapps/ontologies';
const EXPECTED_VERSION = SEMAPPS_VERSION;
const PATCH_MARKER = 'ADSP-P2_DISTRIBUTED_ONTOLOGY_CACHE';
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
    name: 'ontologies.list',
    relativePath: 'actions/list.js',
    signatures: ['Object.values(this.ontologies)', 'export default Schema;']
  },
  {
    name: 'ontologies.get',
    relativePath: 'actions/get.js',
    signatures: ['this.ontologies[prefix]', 'uri.startsWith(o.namespace)', 'export default Schema;']
  },
  {
    name: 'ontologies.getPrefixes',
    relativePath: 'actions/getPrefixes.js',
    signatures: ['this.actions.list', 'Object.fromEntries', 'export default Schema;']
  },
  {
    name: 'ontologies.getRdfPrefixes',
    relativePath: 'actions/getRdfPrefixes.js',
    signatures: ['this.actions.list', 'PREFIX ${ontology.prefix}', 'export default Schema;']
  },
  {
    name: 'ontologies.prefixToUri',
    relativePath: 'actions/prefixToUri.js',
    signatures: ['this.actions.get({ prefix })', 'No ontology found with prefix', 'export default Schema;']
  }
];

// Actions that must stay uncached; any cache declaration here needs a review.
const UNCACHED_ACTION_CONTRACTS: ActionContract[] = [
  {
    name: 'ontologies.findNamespace',
    relativePath: 'actions/findNamespace.js',
    signatures: ['http://prefix.cc/${prefix}.file.json', 'export default Schema;']
  },
  {
    name: 'ontologies.findPrefix',
    relativePath: 'actions/findPrefix.js',
    signatures: ['http://prefix.cc/?q=', 'export default Schema;']
  }
];

function matchesActionContract(source: string, contract: ActionContract): boolean {
  return contract.signatures.every(signature => source.includes(signature));
}

function locateActionSource(contract: ActionContract): string {
  const { file } = locatePinnedFile(EXPECTED_PACKAGE, contract.relativePath, { label: LABEL });
  const source = fs.readFileSync(file, 'utf8');
  if (!matchesActionContract(source, contract)) {
    throw new Error(
      `${LABEL} ${contract.name} at dist/${contract.relativePath} no longer matches the pinned ${EXPECTED_PACKAGE}@${EXPECTED_VERSION} contract`
    );
  }
  return file;
}

function patchOntologyActionSource(source: string, contract: ActionContract) {
  if (!matchesActionContract(source, contract)) {
    throw new Error(`${LABEL} ${contract.name} no longer matches the pinned SemApps ontology-action contract`);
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

function verifyUncachedActionSource(source: string, contract: ActionContract) {
  if (!matchesActionContract(source, contract)) {
    throw new Error(`${LABEL} ${contract.name} no longer matches the pinned SemApps ontology-action contract`);
  }
  if (/\bcache\s*:/u.test(source)) {
    throw new Error(
      `${LABEL} ${contract.name} now declares a cache; review distributed cache isolation before patching`
    );
  }
  return { source, changed: false };
}

function applyPatch() {
  // Check every file (including the uncached actions) before writing any, so drift never leaves the
  // package half patched.
  for (const contract of UNCACHED_ACTION_CONTRACTS) {
    const file = locateActionSource(contract);
    verifyUncachedActionSource(fs.readFileSync(file, 'utf8'), contract);
  }
  const planned = ACTION_CONTRACTS.map(contract => {
    const file = locateActionSource(contract);
    const originalSource = fs.readFileSync(file, 'utf8');
    const result = patchOntologyActionSource(originalSource, contract);
    assertModuleSyntax(result.source, `${LABEL} ${contract.name}`);
    return { contract, file, originalSource, result };
  });
  const results = planned.map(({ contract, file, originalSource, result }) => {
    writeIfChanged(file, originalSource, result.source);
    return { contract: contract.name, file, changed: result.changed };
  });

  const changed = results.filter(result => result.changed).length;
  process.stdout.write(
    `${LABEL} Distributed ontology cache isolation ${changed ? 'patched' : 'verified'} for ${results.length} pinned action(s); patched ${changed}; ${UNCACHED_ACTION_CONTRACTS.length} uncached action(s) verified\n`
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
  UNCACHED_ACTION_CONTRACTS,
  matchesActionContract,
  locateActionSource,
  patchOntologyActionSource,
  verifyUncachedActionSource,
  applyPatch
};
