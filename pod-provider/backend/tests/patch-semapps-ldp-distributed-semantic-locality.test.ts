'use strict';

const fs = require('fs');
const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch.ts');
const {
  PATCH_MARKER,
  ORIGINAL_EXPANSION,
  REPLACEMENT_EXPANSION,
  patchRegisterSource,
  applyPatch
} = require('../scripts/patch-semapps-ldp-distributed-semantic-locality.ts');

const CONTRACT_ERROR = /ldp\.registry\.register no longer matches the pinned SemApps v1\.3\.6 contract/u;

// Same shape as @semapps/ldp 1.3.6 dist/services/registry/actions/register.js (ESM, compiled TS).
function fixture() {
  return `import urlJoin from 'url-join';
import { arrayOf } from "../../../utils.js";
const Schema = {
    visibility: 'public',
    async handler(ctx) {
        let options = { ...this.settings.defaultOptions, ...ctx.params };
        options.acceptedTypes =
            options.acceptedTypes && (await ctx.call('jsonld.parser.expandTypes', { types: options.acceptedTypes }));
        // Save the options
        this.registeredContainers[options.name] = options;
        return options;
    }
};
export default Schema;
`;
}

describe('ADSP P2 distributed LDP semantic locality patch', () => {
  test('routes accepted-type expansion to local parser only in distributed mode', () => {
    const result = patchRegisterSource(fixture());
    expect(result.changed).toBe(true);
    expect(result.source).toContain(PATCH_MARKER);
    expect(result.source).toContain(REPLACEMENT_EXPANSION);
    expect(result.source).not.toContain(ORIGINAL_EXPANSION);
    expect(result.source).toContain("process.env.SEMAPPS_MOLECULER_MODE === 'distributed'");
    expect(result.source).toContain("this.broker.getLocalService('jsonld.parser')");
    expect(result.source).toContain('service.actions.expandTypes');
    expect(result.source).toContain("ctx.call('jsonld.parser.expandTypes'");
    expect(() => assertModuleSyntax(result.source)).not.toThrow();
  });

  test('is idempotent', () => {
    const first = patchRegisterSource(fixture());
    const second = patchRegisterSource(first.source);
    expect(first.changed).toBe(true);
    expect(second.changed).toBe(false);
    expect(second.source).toBe(first.source);
  });

  test('recognizes a markerless artifact that already contains the distributed rewrite', () => {
    const first = patchRegisterSource(fixture());
    const markerless = first.source.replace(`// ${PATCH_MARKER}`, '');
    const second = patchRegisterSource(markerless);
    expect(second.changed).toBe(false);
    expect(second.source).toBe(markerless);
  });

  test('still fails closed on partial or structurally drifted rewrites', () => {
    const first = patchRegisterSource(fixture());
    const markerlessPartial = first.source
      .replace(`// ${PATCH_MARKER}`, '')
      .replace("this.broker.getLocalService('jsonld.parser')", "this.broker.getLocalService('jsonld.context')");
    expect(() => patchRegisterSource(markerlessPartial)).toThrow(CONTRACT_ERROR);

    const markedPartial = first.source.replace(
      "this.broker.getLocalService('jsonld.parser')",
      "this.broker.getLocalService('jsonld.context')"
    );
    expect(() => patchRegisterSource(markedPartial)).toThrow(CONTRACT_ERROR);
  });

  test('fails closed on structural drift', () => {
    expect(() => patchRegisterSource('const Schema = {};')).toThrow(CONTRACT_ERROR);
    const doubled = fixture().replace(
      '        return options;',
      `        options.other = ${ORIGINAL_EXPANSION};\n        return options;`
    );
    expect(() => patchRegisterSource(doubled)).toThrow(CONTRACT_ERROR);
  });

  test('postinstall applied patch to installed version-locked SemApps LDP', () => {
    const result = applyPatch();
    expect(result.changed).toBe(false);
    const source = fs.readFileSync(result.file, 'utf8');
    expect(source).toContain(PATCH_MARKER);
    expect(source).toContain(REPLACEMENT_EXPANSION);
    expect(source).not.toContain(ORIGINAL_EXPANSION);
  });
});
