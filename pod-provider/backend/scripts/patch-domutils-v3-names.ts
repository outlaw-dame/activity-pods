'use strict';

// domutils 4.1.0 fixed GHSA-42h4-gpjh-8xhf (removeSubsets() burns CPU on many nested nodes) and
// GHSA-67qx-9g9r-35qr (getFeed() multiplies media objects), with the other nested-document fixes up to 4.0.2.
// Nothing below 4.1.0 has the fix, and the Pod's HTML parsers (htmlparser2 6 to 10, cheerio, css-select) all
// ask for domutils 2 or 3, so package.json forces domutils 4.1.2 everywhere (`resolutions` `**/domutils`,
// `overrides` `domutils`).
//
// domutils 4 dropped six names that domutils 3 only re-exported from domhandler (isTag, isCDATA, isText,
// isComment, isDocument, hasChildren; deprecated there in favour of domhandler itself). css-select 5 and
// cheerio-select still call them through domutils, so cheerio (juice's email inlining, cas) failed with
// "adapter.isTag is not a function". This patch adds those six re-exports back to domutils 4's entry point,
// taken from the domhandler that domutils 4 itself depends on. Nothing else in domutils changes, so the fixed
// code stays exactly as published.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const path: typeof import('path') = require('path');
const { countOccurrences, writeIfChanged } = require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[APDM]';
const PACKAGE = 'domutils';
const VERSION = '4.1.2';
const MARKER = 'APDM_DOMUTILS_V3_NAMES_V1';
const NAMES = ['isTag', 'isCDATA', 'isText', 'isComment', 'isDocument', 'hasChildren'];
const ENTRY = 'dist/index.js';
const TYPES = 'dist/index.d.ts';
const LINE = `export { ${NAMES.join(', ')} } from "domhandler"; // ${MARKER}`;
const LAST_EXPORT = 'export * from "./traversal.js";';
const LAST_TYPES_EXPORT = 'export * from "./traversal.js";';

function patchSource(source: string, label: string): { source: string; changed: boolean } {
  if (source.includes(MARKER)) {
    if (countOccurrences(source, MARKER) !== 1 || !source.includes(LINE)) {
      throw new Error(`${LABEL} ${label} has drifted from the ${MARKER} patch`);
    }
    return { source, changed: false };
  }
  const anchor = label.endsWith('.d.ts') ? LAST_TYPES_EXPORT : LAST_EXPORT;
  if (countOccurrences(source, anchor) !== 1) {
    throw new Error(`${LABEL} ${label} does not match domutils ${VERSION}; refusing to patch`);
  }
  return { source: source.replace(anchor, `${anchor}\n${LINE}`), changed: true };
}

/** Every installed domutils, wherever a package keeps its own copy. */
function locateCopies(root = path.join(__dirname, '..', 'node_modules')) {
  const found: string[] = [];
  const walk = (dir: string, depth: number): void => {
    if (depth > 8 || !fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.name === '.bin') continue;
      const full = path.join(dir, entry.name);
      if (entry.name === PACKAGE && fs.existsSync(path.join(full, 'package.json'))) found.push(full);
      if (entry.name.startsWith('@')) walk(full, depth);
      else walk(path.join(full, 'node_modules'), depth + 1);
    }
  };
  walk(root, 0);
  return found;
}

function applyPatch(root?: string): { file: string; changed: boolean }[] {
  const results: { file: string; changed: boolean }[] = [];
  for (const dir of locateCopies(root)) {
    const manifest: { version?: string } = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
    if (manifest.version !== VERSION) {
      throw new Error(
        `${LABEL} ${PACKAGE}@${manifest.version} at ${dir}: expected only the forced ${VERSION} (check resolutions)`
      );
    }
    for (const relative of [ENTRY, TYPES]) {
      const file = path.join(dir, relative);
      if (!fs.existsSync(file)) {
        if (relative === ENTRY) throw new Error(`${LABEL} ${file} is missing`);
        continue;
      }
      const original = fs.readFileSync(file, 'utf8');
      const result = patchSource(original, `${PACKAGE}/${relative}`);
      writeIfChanged(file, original, result.source);
      results.push({ file, changed: result.changed });
    }
  }
  if (results.length === 0) throw new Error(`${LABEL} found no ${PACKAGE} copy to patch`);
  process.stdout.write(
    `${LABEL} ${results.some(r => r.changed) ? 'patched' : 'verified'} domutils ${VERSION} keeps the domutils 3 names css-select and cheerio use (${results.length} files)\n`
  );
  return results;
}

if (require.main === module) applyPatch(process.argv[2]);

module.exports = { PACKAGE, VERSION, MARKER, NAMES, LINE, patchSource, locateCopies, applyPatch };
