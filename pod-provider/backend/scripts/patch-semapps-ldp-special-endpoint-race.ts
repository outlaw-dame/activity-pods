'use strict';

// SpecialEndpointMixin.started() does exist-then-create on its endpoint resource in the shared
// settings dataset. Several full ActivityPods replicas starting together can all see "absent" and
// race to create it; the losers crash on SemApps' "A resource already exist with URI ..." error.
// This patch suppresses only that exact conflict for this endpoint URI, and only after a fresh
// authoritative existence read proves another replica created it. Every other error stays fatal.
// Still present in @semapps/ldp 1.3.6 (dist/mixins/special-endpoint.js).

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, replaceExactlyOnce, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[ADSP-P2]';
const EXPECTED_PACKAGE = '@semapps/ldp';
const EXPECTED_VERSION = SEMAPPS_VERSION;
const RELATIVE_PATH = 'mixins/special-endpoint.js';
const PATCH_MARKER = 'ADSP-P2_IDEMPOTENT_SPECIAL_ENDPOINT_STARTUP';

// Exact create call of the pinned 1.3.6 compiled started() (12-space statement indent).
const CREATE_CALL = `await this.broker.call('ldp.resource.create', {
                resource: {
                    id: this.endpointUrl,
                    ...this.settings.endpoint.initialData
                },
                contentType: MIME_TYPES.JSON,
                webId: 'system'
            }, { meta: { dataset: this.settings.settingsDataset, skipEmitEvent: true, skipObjectsWatcher: true } });`;

const CREATE_BEFORE = `        if (!endpointExist) {
            ${CREATE_CALL}
        }
`;

const PATCH_REVALIDATION_CONTRACT = `const adspP2IsCreateConflict = error &&
                    error.code === 400 &&
                    error.type === 'BAD_REQUEST' &&
                    error.message === \`A resource already exist with URI \${this.endpointUrl}\`;
                if (!adspP2IsCreateConflict)
                    throw error;
                const adspP2EndpointExistsAfterCreateRace = await this.broker.call('ldp.resource.exist', { resourceUri: this.endpointUrl, webId: 'system' }, { meta: { dataset: this.settings.settingsDataset } });
                if (!adspP2EndpointExistsAfterCreateRace)
                    throw error;`;

const CREATE_AFTER = `        if (!endpointExist) {
            /* ${PATCH_MARKER} */
            try {
                ${CREATE_CALL.replace(/\n {12}/gu, '\n                ')}
            }
            catch (error) {
                // Multiple full ActivityPods replicas may start against the same shared LDP dataset.
                // The upstream special-endpoint mixin uses an exist-then-create sequence, so two
                // replicas can both observe absence and race to create the same canonical endpoint.
                // Suppress only SemApps' exact already-exists conflict for this URI, and only after
                // a fresh authoritative existence read proves another replica completed the resource.
                // Permission, transport, validation, timeout, and all other failures remain fatal.
                ${PATCH_REVALIDATION_CONTRACT}
                this.logger.info(\`[ADSP-P2] Special endpoint already initialized by another replica: \${this.endpointUrl}\`);
            }
        }
`;

// Context that must surround the anchor (once each) for the repair to keep its meaning.
const CONTEXT = [
  'this.endpointUrl = urlJoin(this.settings.baseUrl, this.settings.endpoint.path);',
  "const endpointExist = await this.broker.call('ldp.resource.exist', { resourceUri: this.endpointUrl, webId: 'system' }, { meta: { dataset: this.settings.settingsDataset } });",
  'async started() {'
];

function isSpecialEndpointCandidate(source: string) {
  return (
    CONTEXT.every(fragment => countOccurrences(source, fragment) === 1) && countOccurrences(source, CREATE_BEFORE) === 1
  );
}

function isPatchedSpecialEndpointCandidate(source: string) {
  return (
    countOccurrences(source, PATCH_MARKER) === 1 &&
    CONTEXT.every(fragment => countOccurrences(source, fragment) === 1) &&
    countOccurrences(source, CREATE_AFTER) === 1 &&
    countOccurrences(source, PATCH_REVALIDATION_CONTRACT) === 1 &&
    !source.includes(CREATE_BEFORE)
  );
}

function assertParsableJavaScript(source: string, filename = 'special-endpoint.js') {
  assertModuleSyntax(source, `${LABEL} Refusing to write syntactically invalid patched ${filename}:`);
}

function patchSpecialEndpointSource(source: string) {
  if (source.includes(PATCH_MARKER)) {
    if (!isPatchedSpecialEndpointCandidate(source)) {
      throw new Error(`${LABEL} Existing special-endpoint patch marker no longer matches the reviewed repair contract`);
    }
    assertParsableJavaScript(source);
    return { source, changed: false };
  }
  if (!isSpecialEndpointCandidate(source)) {
    throw new Error(
      `${LABEL} SemApps special-endpoint artifact no longer matches the expected v${SEMAPPS_VERSION} contract; refusing patch`
    );
  }
  const patchedSource = replaceExactlyOnce(
    source,
    CREATE_BEFORE,
    CREATE_AFTER,
    `${LABEL} special-endpoint create call`
  );
  if (!isPatchedSpecialEndpointCandidate(patchedSource)) {
    throw new Error(`${LABEL} Generated special-endpoint patch does not satisfy the reviewed repair contract`);
  }
  assertParsableJavaScript(patchedSource);
  return { source: patchedSource, changed: true };
}

function applyPatch() {
  const { file } = locatePinnedFile(EXPECTED_PACKAGE, RELATIVE_PATH, { label: LABEL });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchSpecialEndpointSource(original);
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `${LABEL} ${result.changed ? 'patched' : 'verified'} ${RELATIVE_PATH}: concurrent special-endpoint startup is idempotent\n`
  );
  return { file, ...result };
}

if (require.main === module) applyPatch();

module.exports = {
  EXPECTED_PACKAGE,
  EXPECTED_VERSION,
  RELATIVE_PATH,
  PATCH_MARKER,
  PATCH_REVALIDATION_CONTRACT,
  CREATE_BEFORE,
  CREATE_AFTER,
  assertParsableJavaScript,
  isPatchedSpecialEndpointCandidate,
  isSpecialEndpointCandidate,
  patchSpecialEndpointSource,
  applyPatch
};
