'use strict';

const fs = require('fs');
const { SEMAPPS_VERSION, locatePinnedFile } = require('../scripts/lib/semapps-dist-patch.ts');

// Phase 10 memoises triplestore.dataset.exist within one local-delivery scope. That is
// only safe while exist is a read: it must never create, delete or change a dataset.
// SemApps 1.3.6 (bd70818d) added a per-process cache of positive answers to the same
// action; it is still a read of Fuseki and a boolean result. The guard-cache middleware
// clears that cache before every check that reaches Fuseki (see
// middlewares/apdm-dataset-exist-guard-cache.mts), so a dataset deleted on another node
// is not reported as existing.
const EXPECTED_PACKAGE = '@semapps/triplestore';
const RELATIVE_PATH = 'subservices/dataset.js';

function extractDatasetExistBlock(source: string) {
  const startMarker = '        exist: {\n';
  const start = source.indexOf(startMarker);
  if (start === -1) throw new Error('Pinned SemApps dataset service no longer exposes an exist action');
  if (source.indexOf(startMarker, start + 1) !== -1)
    throw new Error('Pinned SemApps dataset service declares exist twice');
  const end = source.indexOf('\n        },\n', start);
  if (end === -1) throw new Error('Could not isolate pinned SemApps dataset.exist action boundary');
  return source.slice(start, end);
}

function readPinnedDatasetService() {
  const { manifest, file } = locatePinnedFile(EXPECTED_PACKAGE, RELATIVE_PATH, { label: '[APDM-P10]' });
  return { manifest, source: fs.readFileSync(file, 'utf8') };
}

describe('APDM Phase 10 pinned SemApps dataset.exist contract', () => {
  test('exist is still a read of Fuseki that returns a boolean', () => {
    const { manifest, source } = readPinnedDatasetService();
    expect(manifest.version).toBe(SEMAPPS_VERSION);
    expect(source).toContain("name: 'triplestore.dataset'");

    const existBlock = extractDatasetExistBlock(source);
    expect(existBlock).toContain('const { dataset } = ctx.params;');
    expect(existBlock).toContain('if (this.existingDatasets.has(dataset))\n                    return true;');
    expect(existBlock).toContain(
      "fetch(urlJoin(this.settings.url, '$/datasets/', dataset), {\n                    headers: this.headers\n                })"
    );
    expect(existBlock).toContain(
      'if (response.status === 200) {\n                    this.existingDatasets.add(dataset);\n                    return true;\n                }'
    );
    expect(existBlock).toContain('return false;');
    // No request method other than the default GET, no body, and no other action called.
    expect(existBlock).not.toMatch(/method\s*:/u);
    expect(existBlock).not.toMatch(/body\s*:/u);
    expect(existBlock).not.toMatch(/ctx\.call|broker\.call|this\.actions\./u);
  });

  test('the upstream positive cache is only filled by exist and only emptied by delete', () => {
    const { source } = readPinnedDatasetService();
    const adds = source.split('this.existingDatasets.add(').length - 1;
    const deletes = source.split('this.existingDatasets.delete(').length - 1;
    expect(adds).toBe(1);
    expect(deletes).toBe(1);
    expect(extractDatasetExistBlock(source)).toContain('this.existingDatasets.add(dataset)');
  });

  test('extractor isolates exist and excludes the neighbouring list action', () => {
    const source = [
      "        name: 'triplestore.dataset',",
      '        exist: {',
      '            async handler(ctx) {',
      '                const { dataset } = ctx.params;',
      "                return (await fetch(urlJoin(this.settings.url, '$/datasets/', dataset))).status === 200;",
      '            }',
      '        },',
      '        list: {',
      "            async handler() { return fetch('/datasets', { method: 'POST' }); }",
      '        },',
      ''
    ].join('\n');

    const block = extractDatasetExistBlock(source);
    expect(block).toContain('status === 200');
    expect(block).not.toContain("method: 'POST'");
  });

  test('extractor refuses a second exist declaration', () => {
    const one = '        exist: {\n            async handler() { return true; }\n        },\n';
    expect(() => extractDatasetExistBlock(one + one)).toThrow('declares exist twice');
  });
});

module.exports = { extractDatasetExistBlock };
