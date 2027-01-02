'use strict';

// The patch script is CommonJS, so its exports carry no types; these are the ones this test uses.
interface ActionContract {
  name: string;
  relativePath: string;
  signatures: string[];
}

const {
  EXPECTED_VERSION,
  PATCH_MARKER,
  PATCHED_CACHE_DECLARATION,
  PATCHED_CACHE_LINE,
  ACTION_CONTRACTS,
  matchesActionContract,
  patchContextActionSource
} = require('../scripts/patch-semapps-jsonld-distributed-context-cache.ts') as {
  EXPECTED_VERSION: string;
  PATCH_MARKER: string;
  PATCHED_CACHE_DECLARATION: string;
  PATCHED_CACHE_LINE: string;
  ACTION_CONTRACTS: [ActionContract, ActionContract];
  matchesActionContract: (source: string, contract: ActionContract) => boolean;
  patchContextActionSource: (source: string, contract: ActionContract) => { source: string; changed: boolean };
};

// Same shape as @semapps/jsonld 1.3.6 dist/services/context/actions/{get,getLocal}.js (ESM).
function fixture(contractName: string) {
  if (contractName === 'jsonld.context.get') {
    return `const Schema = {
    visibility: 'public',
    cache: true,
    async handler(ctx) {
        let context = [];
        const ontologies = await ctx.call('ontologies.list');
        for (const ontology of ontologies) {
            if (ontology.preserveContextUri === true) {
                context = context.concat(ontology.jsonldContext);
            }
        }
        const localContext = await this.actions.getLocal({}, { parentCtx: ctx });
        if (Object.keys(localContext['@context']).length > 0) {
            context = context.concat(this.settings.localContextUri);
        }
        return context;
    }
};
export default Schema;
//# sourceMappingURL=get.js.map`;
  }

  return `const Schema = {
    visibility: 'public',
    cache: true,
    async handler(ctx) {
        let context = [];
        let ontologies = await ctx.call('ontologies.list');
        // Do not include ontologies which want to preserve their context URI
        ontologies = ontologies.filter((ont) => ont.preserveContextUri !== true);
        for (const ontology of ontologies) {
            if (ontology.jsonldContext) {
                context = [].concat(ontology.jsonldContext, context);
            }
        }
        const prefixes = Object.fromEntries(ontologies.map((ont) => [ont.prefix, ont.namespace]));
        context = await ctx.call('jsonld.context.parse', {
            context: [...context, prefixes]
        });
        return {
            '@context': context
        };
    }
};
export default Schema;
//# sourceMappingURL=getLocal.js.map`;
}

describe('ADSP P2 distributed JSON-LD context cache patch', () => {
  test('is pinned to SemApps 1.3.6 dist artifacts', () => {
    expect(EXPECTED_VERSION).toBe('1.3.6');
    expect(ACTION_CONTRACTS.map(contract => contract.relativePath)).toEqual([
      'services/context/actions/get.js',
      'services/context/actions/getLocal.js'
    ]);
  });

  test.each(ACTION_CONTRACTS)('recognizes the pinned $name artifact', contract => {
    expect(matchesActionContract(fixture(contract.name), contract)).toBe(true);
  });

  test('does not confuse jsonld.context.get with getLocal', () => {
    expect(matchesActionContract(fixture('jsonld.context.get'), ACTION_CONTRACTS[1])).toBe(false);
  });

  test.each(ACTION_CONTRACTS)('disables $name caching only in distributed mode', contract => {
    const patched = patchContextActionSource(fixture(contract.name), contract);
    expect(patched.changed).toBe(true);
    expect(patched.source).toContain(PATCHED_CACHE_DECLARATION);
    expect(patched.source).toContain(PATCHED_CACHE_LINE);
    expect(patched.source).toContain(PATCH_MARKER);
    expect(patched.source).not.toContain('cache: true');
    expect(patched.source).toContain("process.env.SEMAPPS_MOLECULER_MODE === 'distributed' ? false : true");
  });

  test.each(ACTION_CONTRACTS)('is idempotent for $name', contract => {
    const first = patchContextActionSource(fixture(contract.name), contract);
    const second = patchContextActionSource(first.source, contract);
    expect(first.changed).toBe(true);
    expect(second.changed).toBe(false);
    expect(second.source).toBe(first.source);
  });

  test('fails closed when an action no longer matches the pinned structure', () => {
    expect(() => patchContextActionSource('const Schema = { cache: true };', ACTION_CONTRACTS[0])).toThrow(
      /no longer matches the pinned SemApps context-action contract/u
    );
  });

  test('fails closed when the pinned action exposes multiple cache declarations', () => {
    const source = `${fixture('jsonld.context.get')}\nconst other = { cache: true };`;
    expect(() => patchContextActionSource(source, ACTION_CONTRACTS[0])).toThrow(
      /Expected exactly one cache: true declaration/u
    );
  });

  test('fails closed when the cache declaration is no longer the pinned schema line', () => {
    const source = fixture('jsonld.context.get').replace('    cache: true,\n', '    cache: true, ttl: 5,\n');
    expect(() => patchContextActionSource(source, ACTION_CONTRACTS[0])).toThrow(/as the pinned schema line/u);
  });

  test('fails closed when the marker is present without the patched declaration', () => {
    const first = patchContextActionSource(fixture('jsonld.context.get'), ACTION_CONTRACTS[0]);
    const drifted = first.source.replace(PATCHED_CACHE_DECLARATION, 'cache: true');
    expect(() => patchContextActionSource(drifted, ACTION_CONTRACTS[0])).toThrow(
      /patch marker without the expected cache declaration/u
    );
  });
});
