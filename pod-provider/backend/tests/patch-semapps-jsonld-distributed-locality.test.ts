'use strict';

const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch.ts');
const {
  EXPECTED_VERSION,
  PATCH_MARKER,
  ARTIFACTS,
  patchContextGet,
  patchContextGetLocal,
  patchParser,
  patchDocumentLoader
} = require('../scripts/patch-semapps-jsonld-distributed-locality.ts');
const contextCache = require('../scripts/patch-semapps-jsonld-distributed-context-cache.ts');

// Same shape as @semapps/jsonld 1.3.6 dist/services/** (ESM, 4-space indent,
// single-statement `if` bodies on the next line without braces).
const fixtures = {
  contextGet: `const Schema = {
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
`,
  contextGetLocal: `const Schema = {
    visibility: 'public',
    cache: true,
    async handler(ctx) {
        let context = [];
        let ontologies = await ctx.call('ontologies.list');
        ontologies = ontologies.filter((ont) => ont.preserveContextUri !== true);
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
`,
  parser: `import jsonld from 'jsonld';
import { JsonLdParser } from 'jsonld-streaming-parser';
const JsonldParserSchema = {
    name: 'jsonld.parser',
    dependencies: ['jsonld.document-loader'],
    async started() {
        this.jsonld = jsonld;
        this.jsonld.documentLoader = (url, options) => this.broker.call('jsonld.document-loader.loadWithCache', { url, options });
        this.jsonLdParser = new JsonLdParser({
            documentLoader: {
                load: url => this.broker.call('jsonld.document-loader.loadWithCache', { url }).then(context => context.document)
            }
        });
    },
    actions: {
        expandPredicate: {
            async handler(ctx) {
                let { predicate, context } = ctx.params;
                // If no context is provided, use default context
                if (!context)
                    context = await ctx.call('jsonld.context.get');
                return context;
            }
        },
        expandTypes: {
            async handler(ctx) {
                let { types, context } = ctx.params;
                // If no context is provided, use default context
                if (!context)
                    context = await ctx.call('jsonld.context.get');
                return context;
            }
        }
    }
};
export default JsonldParserSchema;
`,
  documentLoader: `import LRU from 'lru-cache';
const cache = new LRU({ max: 500 });
const JsonldDocumentLoaderSchema = {
    name: 'jsonld.document-loader',
    actions: {
        loadWithCache: {
            async handler(ctx) {
                const { url, options } = ctx.params;
                if (url === this.settings.localContextUri) {
                    return {
                        contextUrl: null,
                        documentUrl: url,
                        document: await ctx.call('jsonld.context.getLocal')
                    };
                }
                return cache.get(url);
            }
        }
    }
};
export default JsonldDocumentLoaderSchema;
`
};

interface PatchResult {
  source: string;
  changed: boolean;
}
type Patcher = (source: string) => PatchResult;

const patchers: [name: string, patcher: Patcher, key: keyof typeof fixtures][] = [
  ['context get', patchContextGet, 'contextGet'],
  ['context getLocal', patchContextGetLocal, 'contextGetLocal'],
  ['parser', patchParser, 'parser'],
  ['document loader', patchDocumentLoader, 'documentLoader']
];

describe('ADSP P2 distributed JSON-LD semantic locality patch', () => {
  test('is pinned to SemApps 1.3.6 dist artifacts', () => {
    expect(EXPECTED_VERSION).toBe('1.3.6');
    expect(Object.values<{ relativePath: string }>(ARTIFACTS).map(artifact => artifact.relativePath)).toEqual([
      'services/context/actions/get.js',
      'services/context/actions/getLocal.js',
      'services/parser/index.js',
      'services/document-loader/index.js'
    ]);
  });

  test('keeps context ontology lookup local in distributed mode', () => {
    const result = patchContextGet(fixtures.contextGet);
    expect(result.changed).toBe(true);
    expect(result.source).toContain(`const Schema = {\n    // ${PATCH_MARKER}\n`);
    expect(result.source).toContain("getLocalService('ontologies')");
    expect(result.source).toContain(": await ctx.call('ontologies.list')");
  });

  test('keeps getLocal ontology and parse operations local', () => {
    const result = patchContextGetLocal(fixtures.contextGetLocal);
    expect(result.source).toContain(PATCH_MARKER);
    expect(result.source).toContain("getLocalService('ontologies')");
    expect(result.source).toContain('this.actions.parse({ context: [...context, prefixes] }, { parentCtx: ctx })');
    expect(result.source).toContain(": await ctx.call('jsonld.context.parse'");
  });

  test('keeps parser context and document-loader dependencies local', () => {
    const result = patchParser(fixtures.parser);
    expect(result.source).toContain(PATCH_MARKER);
    expect(result.source).toContain("getLocalService('jsonld.document-loader')");
    expect(result.source).toContain("getLocalService('jsonld.context')");
    expect(result.source).toContain(": this.broker.call('jsonld.document-loader.loadWithCache', { url, options })");
    expect(result.source).toContain(
      ": this.broker.call('jsonld.document-loader.loadWithCache', { url }).then(context => context.document)"
    );
    expect(result.source.split("context = await ctx.call('jsonld.context.get');")).toHaveLength(3);
    expect(result.source).not.toMatch(/if \(!context\)\n/u);
  });

  test('keeps local-context document loading on local context service', () => {
    const result = patchDocumentLoader(fixtures.documentLoader);
    expect(result.source).toContain(PATCH_MARKER);
    expect(result.source).toContain("getLocalService('jsonld.context')");
    expect(result.source).toContain(": await ctx.call('jsonld.context.getLocal')");
  });

  test.each(patchers)('%s patch is idempotent and emits valid ES module syntax', (_name, patcher, key) => {
    const first = patcher(fixtures[key]);
    const second = patcher(first.source);
    expect(first.changed).toBe(true);
    expect(second.changed).toBe(false);
    expect(second.source).toBe(first.source);
    expect(() => assertModuleSyntax(first.source)).not.toThrow();
  });

  test('composes with the context-cache patch in postinstall order and stays idempotent', () => {
    const [getContract, getLocalContract] = contextCache.ACTION_CONTRACTS;
    for (const [contract, patcher, key] of [
      [getContract, patchContextGet, 'contextGet'],
      [getLocalContract, patchContextGetLocal, 'contextGetLocal']
    ] as const) {
      const cached = contextCache.patchContextActionSource(fixtures[key], contract);
      const local = patcher(cached.source);
      expect(cached.changed).toBe(true);
      expect(local.changed).toBe(true);
      expect(local.source).toContain(contextCache.PATCHED_CACHE_LINE);
      expect(local.source).toContain(PATCH_MARKER);
      expect(() => assertModuleSyntax(local.source)).not.toThrow();
      expect(contextCache.patchContextActionSource(local.source, contract)).toEqual({
        source: local.source,
        changed: false
      });
      expect(patcher(local.source)).toEqual({ source: local.source, changed: false });
      // The two patches touch disjoint anchors, so either order yields the same bytes.
      const reversed = contextCache.patchContextActionSource(patcher(fixtures[key]).source, contract);
      expect(reversed.source).toBe(local.source);
    }
  });

  test('recognizes a markerless getLocal artifact that already contains the distributed rewrite', () => {
    const first = patchContextGetLocal(fixtures.contextGetLocal);
    const markerless = first.source.replace(`    // ${PATCH_MARKER}\n`, '');
    expect(markerless).not.toContain(PATCH_MARKER);
    const revalidated = patchContextGetLocal(markerless);
    expect(revalidated.changed).toBe(false);
    expect(revalidated.source).toBe(markerless);
  });

  test('fails closed when parser contract drifts', () => {
    expect(() => patchParser('const JsonldParserSchema = {};')).toThrow(
      /jsonld\.parser no longer matches the pinned SemApps contract/u
    );
  });

  test('fails closed when the 1.1.4 single-line context lookup shape reappears', () => {
    const drifted = fixtures.parser.replace(
      "if (!context)\n                    context = await ctx.call('jsonld.context.get');",
      "if (!context) context = await ctx.call('jsonld.context.get');"
    );
    expect(() => patchParser(drifted)).toThrow(/context lookup anchor drifted/u);
  });

  test('fails closed when the getLocal parse call changes shape', () => {
    const drifted = fixtures.contextGetLocal.replace(
      'context: [...context, prefixes]',
      'context: [prefixes, ...context]'
    );
    expect(() => patchContextGetLocal(drifted)).toThrow(/parse anchor drifted/u);
  });

  test('refuses partially patched artifacts', () => {
    const first = patchContextGetLocal(fixtures.contextGetLocal);
    const partial = first.source.replace(`    // ${PATCH_MARKER}\n`, '').replace(
      /context = process\.env[\s\S]*?\}\);/u,
      `context = await ctx.call('jsonld.context.parse', {
            context: [...context, prefixes]
        });`
    );
    expect(() => patchContextGetLocal(partial)).toThrow(/partially patched/u);
  });

  test('refuses a patch marker without the distributed rewrite', () => {
    const forged = fixtures.documentLoader.replace(
      'const JsonldDocumentLoaderSchema = {',
      `const JsonldDocumentLoaderSchema = {\n    // ${PATCH_MARKER}`
    );
    expect(() => patchDocumentLoader(forged)).toThrow(/patch marker without the distributed rewrite/u);
  });
});
