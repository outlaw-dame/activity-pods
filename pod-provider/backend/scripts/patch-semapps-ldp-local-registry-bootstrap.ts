'use strict';

// ControlledContainerMixin.started() registers its container through
// this.broker.call('ldp.registry.register'). In distributed Moleculer mode that call can be balanced
// to another node, or reach a local registry before the ontologies/jsonld context are ready
// ("Could not expand ..." / "No registered ontology found for resourceType ..."), which aborts
// startup. This patch makes the registration use the local ldp.registry service and retries only
// those transient semantic-bootstrap errors for at most 30 s; every other error stays fatal.
// No upstream equivalent in @semapps/ldp 1.3.6 (dist/mixins/controlled-container.js).

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, replaceExactlyOnce, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[ADSP-P2]';
const PACKAGE = '@semapps/ldp';
const EXPECTED_PACKAGE = PACKAGE;
const EXPECTED_VERSION = SEMAPPS_VERSION;
const RELATIVE_PATH = 'mixins/controlled-container.js';
const ACTION_NAME = 'ldp.registry.register';
const PATCH_MARKER = 'ADSP-P2_LOCAL_LDP_REGISTRY_BOOTSTRAP';
const LOCAL_READY_TIMEOUT_MS = 30000;
const LOCAL_READY_POLL_MS = 25;
const ONTOLOGY_PENDING_PATTERN =
  /(?:Could not expand (?:all types|predicate)|No registered ontology found for resourceType)/u;

// Exact params object of the pinned 1.3.6 compiled call (8-space statement indent).
const REGISTER_PARAMS = `{
            path,
            name: this.name,
            controlledActions: {
                post: \`\${this.name}.post\`,
                list: \`\${this.name}.list\`,
                get: \`\${this.name}.get\`,
                getHeaderLinks: \`\${this.name}.getHeaderLinks\`,
                create: \`\${this.name}.create\`,
                patch: \`\${this.name}.patch\`,
                put: \`\${this.name}.put\`,
                delete: \`\${this.name}.delete\`,
                ...this.settings.controlledActions
            },
            ...rest
        }`;

const BEFORE = `        const registration = await this.broker.call('${ACTION_NAME}', ${REGISTER_PARAMS});
`;

const AFTER = `        let registration; // ${PATCH_MARKER}
        let adspP2LastBootstrapError;
        const adspP2LocalBootstrapDeadline = Date.now() + ${LOCAL_READY_TIMEOUT_MS};
        do {
            try {
                const adspP2LocalRegistry = this.broker.getLocalService('ldp.registry');
                if (!adspP2LocalRegistry || !adspP2LocalRegistry.actions || typeof adspP2LocalRegistry.actions.register !== 'function') {
                    throw new Error('[ADSP-P2] Local ldp.registry service is not ready');
                }
                registration = await adspP2LocalRegistry.actions.register(${REGISTER_PARAMS});
                if (!registration || typeof registration !== 'object') {
                    throw new Error('[ADSP-P2] Local ldp.registry.register returned no registration object');
                }
            }
            catch (error) {
                adspP2LastBootstrapError = error;
                const adspP2Message = String(error && error.message ? error.message : error);
                const adspP2BootstrapPending = adspP2Message.includes('[ADSP-P2] Local ldp.registry service is not ready') ||
                    ${ONTOLOGY_PENDING_PATTERN.toString()}.test(adspP2Message);
                if (!adspP2BootstrapPending || Date.now() >= adspP2LocalBootstrapDeadline)
                    throw error;
                await new Promise(resolve => setTimeout(resolve, ${LOCAL_READY_POLL_MS}));
            }
        } while (!registration);
        if (!registration)
            throw adspP2LastBootstrapError || new Error('[ADSP-P2] Local LDP bootstrap did not produce a registration');
`;

// Context that must still surround the anchor for the patch to keep its meaning.
const CONTEXT = [
  "dependencies: ['ldp'],",
  'const { path, controlledActions, ...rest } = this.settings;',
  'if (!path)\n            this.settings.path = registration.path;',
  'waitForContainerCreation: {'
];

function assertContext(source: string) {
  for (const fragment of CONTEXT) {
    if (countOccurrences(source, fragment) !== 1) {
      throw new Error(
        `${LABEL} SemApps ControlledContainer artifact no longer matches the expected v${SEMAPPS_VERSION} contract; refusing patch`
      );
    }
  }
}

function patchControlledContainerSource(source: string) {
  if (source.includes(PATCH_MARKER)) {
    if (
      countOccurrences(source, PATCH_MARKER) !== 1 ||
      countOccurrences(source, AFTER) !== 1 ||
      source.includes(BEFORE) ||
      source.includes(`this.broker.call('${ACTION_NAME}'`)
    ) {
      throw new Error(`${LABEL} Existing ControlledContainer local bootstrap patch drifted`);
    }
    assertContext(source);
    return { source, changed: false };
  }
  assertContext(source);
  if (countOccurrences(source, ACTION_NAME) !== 1) {
    throw new Error(
      `${LABEL} Expected exactly one ${ACTION_NAME} occurrence in ControlledContainer artifact; refusing patch`
    );
  }
  const patched = replaceExactlyOnce(
    source,
    BEFORE,
    AFTER,
    `${LABEL} SemApps ControlledContainer artifact no longer matches the expected v${SEMAPPS_VERSION} contract; refusing patch:`
  );
  return { source: patched, changed: true };
}

function applyPatch() {
  const { file } = locatePinnedFile(PACKAGE, RELATIVE_PATH, { label: LABEL });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchControlledContainerSource(original);
  assertModuleSyntax(result.source, LABEL);
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `${LABEL} ${result.changed ? 'patched' : 'verified'} ${RELATIVE_PATH}: controlled-container bootstrap waits for local semantic readiness\n`
  );
  return { file, ...result };
}

if (require.main === module) applyPatch();

module.exports = {
  PACKAGE,
  EXPECTED_PACKAGE,
  EXPECTED_VERSION,
  RELATIVE_PATH,
  ACTION_NAME,
  PATCH_MARKER,
  LOCAL_READY_TIMEOUT_MS,
  LOCAL_READY_POLL_MS,
  ONTOLOGY_PENDING_PATTERN,
  BEFORE,
  AFTER,
  patchControlledContainerSource,
  applyPatch
};
