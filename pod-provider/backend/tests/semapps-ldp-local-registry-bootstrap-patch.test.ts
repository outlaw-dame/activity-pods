'use strict';

const fs = require('fs');
const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch.ts');
const {
  EXPECTED_VERSION,
  PATCH_MARKER,
  BEFORE,
  AFTER,
  ONTOLOGY_PENDING_PATTERN,
  patchControlledContainerSource,
  applyPatch
} = require('../scripts/patch-semapps-ldp-local-registry-bootstrap.ts');

// Same shape as @semapps/ldp 1.3.6 dist/mixins/controlled-container.js (ESM, compiled TS).
const FIXTURE = `import { MIME_TYPES } from '@semapps/mime-types';
import { delay, getParentContainerUri } from "../utils.js";
const Schema = {
    settings: {
        path: null,
        controlledActions: {},
    },
    dependencies: ['ldp'],
    async started() {
        const { path, controlledActions, ...rest } = this.settings;
        const registration = await this.broker.call('ldp.registry.register', {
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
        });
        // If no path was defined in the settings, set the automatically generated path (so that it can be used below)
        if (!path)
            this.settings.path = registration.path;
    },
    actions: {
        waitForContainerCreation: {
            async handler(ctx) {
                await delay(1000);
            }
        }
    }
};
export default Schema;
`;

describe('ADSP P2 SemApps LDP local bootstrap patch', () => {
  test('uses only the local registry, retries semantic bootstrap readiness, guards the result, and is idempotent', () => {
    expect(EXPECTED_VERSION).toBe('1.3.6');
    const first = patchControlledContainerSource(FIXTURE);
    expect(first.changed).toBe(true);
    expect(first.source).toContain(PATCH_MARKER);
    expect(first.source).toContain(AFTER);
    expect(first.source).not.toContain(BEFORE);
    expect(first.source).toContain("this.broker.getLocalService('ldp.registry')");
    expect(first.source).toContain('adspP2LocalRegistry.actions.register({');
    expect(first.source).not.toContain("this.broker.call('ldp.registry.register'");
    expect(first.source).toContain('Could not expand (?:all types|predicate)');
    expect(first.source).toContain('Local ldp.registry.register returned no registration object');
    expect(first.source).toContain('Date.now() + 30000');
    expect(first.source).toContain('if (!path)\n            this.settings.path = registration.path;');
    expect(() => assertModuleSyntax(first.source)).not.toThrow();

    const second = patchControlledContainerSource(first.source);
    expect(second.changed).toBe(false);
    expect(second.source).toBe(first.source);
  });

  test('retries only the explicit SemApps missing-ontology expansion condition', () => {
    expect(ONTOLOGY_PENDING_PATTERN.test('Could not expand all types (as:Note).')).toBe(true);
    expect(ONTOLOGY_PENDING_PATTERN.test('Could not expand predicate (as:foo).')).toBe(true);
    expect(ONTOLOGY_PENDING_PATTERN.test('Fuseki refused the write')).toBe(false);
    expect(ONTOLOGY_PENDING_PATTERN.test('Validation failed')).toBe(false);
  });

  test('fails closed if the pinned ControlledContainer semantic shape drifts', () => {
    expect(() => patchControlledContainerSource("this.broker.call('ldp.registry.register', {})")).toThrow(
      /no longer matches the expected v1\.3\.6 contract/u
    );
    // Params object changed upstream: the exact anchor is gone.
    expect(() => patchControlledContainerSource(FIXTURE.replace('            name: this.name,\n', ''))).toThrow(
      /refusing patch/u
    );
    // A second registration call somewhere in the file.
    const duplicate = FIXTURE.replace(
      'export default Schema;',
      "export const again = () => this.broker.call('ldp.registry.register', {});\nexport default Schema;"
    );
    expect(() => patchControlledContainerSource(duplicate)).toThrow(/exactly one ldp\.registry\.register occurrence/u);
  });

  test('fails closed when an existing marker drifts', () => {
    const patched = patchControlledContainerSource(FIXTURE).source;
    expect(() => patchControlledContainerSource(patched.replace('Date.now() + 30000', 'Date.now() + 300000'))).toThrow(
      /drifted/u
    );
    expect(() => patchControlledContainerSource(`${patched}\n// ${PATCH_MARKER}\n`)).toThrow(/drifted/u);
  });

  test('the installed pinned SemApps artifact has local semantic bootstrap retry after postinstall', () => {
    const result = applyPatch();
    expect(result.changed).toBe(false);
    const source = fs.readFileSync(result.file, 'utf8');
    expect(source).toContain(PATCH_MARKER);
    expect(source).toContain(AFTER);
    expect(source).not.toContain(BEFORE);
  });
});
