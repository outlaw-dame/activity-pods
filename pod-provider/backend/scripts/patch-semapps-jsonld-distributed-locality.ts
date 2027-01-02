'use strict';

// In distributed Moleculer mode the JSON-LD context chain (ontologies.list ->
// jsonld.context.get/getLocal/parse -> jsonld.document-loader -> jsonld.parser)
// must resolve on the local node, because each node holds its own ontology
// registry. Outside distributed mode the upstream ctx.call/broker.call paths
// are kept unchanged.
// Still needed in @semapps/jsonld 1.3.6: all four call sites still go through
// the broker. Runs after patch-semapps-jsonld-distributed-context-cache.ts,
// which edits the `cache:` line of the same two context action files.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[ADSP-P2]';
const EXPECTED_PACKAGE = '@semapps/jsonld';
const EXPECTED_VERSION = SEMAPPS_VERSION;
const PATCH_MARKER = 'ADSP-P2_DISTRIBUTED_JSONLD_LOCALITY';

const ONTOLOGIES_LIST_NEEDLE = "await ctx.call('ontologies.list')";
const ONTOLOGIES_LIST_REPLACEMENT = `process.env.SEMAPPS_MOLECULER_MODE === 'distributed'
            ? await (() => {
                const service = this.broker.getLocalService('ontologies');
                if (!service?.actions?.list)
                    throw new Error('[ADSP-P2] Local ontologies.list is not ready');
                return service.actions.list({}, { parentCtx: ctx });
            })()
            : await ctx.call('ontologies.list')`;

const CONTEXT_PARSE_NEEDLE = `        context = await ctx.call('jsonld.context.parse', {
            context: [...context, prefixes]
        });`;
const CONTEXT_PARSE_REPLACEMENT = `        context = process.env.SEMAPPS_MOLECULER_MODE === 'distributed'
            ? await this.actions.parse({ context: [...context, prefixes] }, { parentCtx: ctx })
            : await ctx.call('jsonld.context.parse', {
                context: [...context, prefixes]
            });`;

const PARSER_LOADER_NEEDLE = "this.broker.call('jsonld.document-loader.loadWithCache', { url, options })";
const PARSER_LOADER_REPLACEMENT = `process.env.SEMAPPS_MOLECULER_MODE === 'distributed'
            ? (() => {
                const service = this.broker.getLocalService('jsonld.document-loader');
                if (!service?.actions?.loadWithCache)
                    throw new Error('[ADSP-P2] Local jsonld.document-loader is not ready');
                return service.actions.loadWithCache({ url, options });
            })()
            : this.broker.call('jsonld.document-loader.loadWithCache', { url, options })`;

const PARSER_STREAMING_NEEDLE =
  "this.broker.call('jsonld.document-loader.loadWithCache', { url }).then(context => context.document)";
const PARSER_STREAMING_REPLACEMENT = `process.env.SEMAPPS_MOLECULER_MODE === 'distributed'
                    ? (() => {
                        const service = this.broker.getLocalService('jsonld.document-loader');
                        if (!service?.actions?.loadWithCache)
                            throw new Error('[ADSP-P2] Local jsonld.document-loader is not ready');
                        return service.actions.loadWithCache({ url }).then(context => context.document);
                    })()
                    : this.broker.call('jsonld.document-loader.loadWithCache', { url }).then(context => context.document)`;

// 1.3.6 compiles the single-statement `if` onto two lines (expandPredicate + expandTypes).
const PARSER_CONTEXT_NEEDLE = `if (!context)
                    context = await ctx.call('jsonld.context.get');`;
const PARSER_CONTEXT_REPLACEMENT = `if (!context) {
                    if (process.env.SEMAPPS_MOLECULER_MODE === 'distributed') {
                        const service = this.broker.getLocalService('jsonld.context');
                        if (!service?.actions?.get)
                            throw new Error('[ADSP-P2] Local jsonld.context is not ready');
                        context = await service.actions.get({}, { parentCtx: ctx });
                    }
                    else {
                        context = await ctx.call('jsonld.context.get');
                    }
                }`;

const LOADER_LOCAL_CONTEXT_NEEDLE = "document: await ctx.call('jsonld.context.getLocal')";
const LOADER_LOCAL_CONTEXT_REPLACEMENT = `document: process.env.SEMAPPS_MOLECULER_MODE === 'distributed'
                            ? await (() => {
                                const service = this.broker.getLocalService('jsonld.context');
                                if (!service?.actions?.getLocal)
                                    throw new Error('[ADSP-P2] Local jsonld.context is not ready');
                                return service.actions.getLocal({}, { parentCtx: ctx });
                            })()
                            : await ctx.call('jsonld.context.getLocal')`;

/** One rewrite: every occurrence of needle (exactly count of them) becomes replacement. */
interface ArtifactEdit {
  name: string;
  needle: string;
  replacement: string;
  count: number;
}
/** A compiled file of the package and its rewrites. */
interface Artifact {
  name: string;
  relativePath: string;
  schemaNeedle: string;
  signatures: string[];
  edits: ArtifactEdit[];
}

const ARTIFACTS = {
  contextGet: {
    name: 'jsonld.context.get',
    relativePath: 'services/context/actions/get.js',
    schemaNeedle: 'const Schema = {',
    signatures: ['this.actions.getLocal', 'export default Schema;'],
    edits: [
      { name: 'ontologies.list', needle: ONTOLOGIES_LIST_NEEDLE, replacement: ONTOLOGIES_LIST_REPLACEMENT, count: 1 }
    ]
  },
  contextGetLocal: {
    name: 'jsonld.context.getLocal',
    relativePath: 'services/context/actions/getLocal.js',
    schemaNeedle: 'const Schema = {',
    signatures: ['Object.fromEntries', 'export default Schema;'],
    edits: [
      { name: 'ontologies.list', needle: ONTOLOGIES_LIST_NEEDLE, replacement: ONTOLOGIES_LIST_REPLACEMENT, count: 1 },
      { name: 'parse', needle: CONTEXT_PARSE_NEEDLE, replacement: CONTEXT_PARSE_REPLACEMENT, count: 1 }
    ]
  },
  parser: {
    name: 'jsonld.parser',
    relativePath: 'services/parser/index.js',
    schemaNeedle: 'const JsonldParserSchema = {',
    signatures: ["name: 'jsonld.parser'", 'export default JsonldParserSchema;'],
    edits: [
      { name: 'document loader', needle: PARSER_LOADER_NEEDLE, replacement: PARSER_LOADER_REPLACEMENT, count: 1 },
      {
        name: 'streaming document loader',
        needle: PARSER_STREAMING_NEEDLE,
        replacement: PARSER_STREAMING_REPLACEMENT,
        count: 1
      },
      { name: 'context lookup', needle: PARSER_CONTEXT_NEEDLE, replacement: PARSER_CONTEXT_REPLACEMENT, count: 2 }
    ]
  },
  documentLoader: {
    name: 'jsonld.document-loader',
    relativePath: 'services/document-loader/index.js',
    schemaNeedle: 'const JsonldDocumentLoaderSchema = {',
    signatures: ['url === this.settings.localContextUri', 'export default JsonldDocumentLoaderSchema;'],
    edits: [
      {
        name: 'local context',
        needle: LOADER_LOCAL_CONTEXT_NEEDLE,
        replacement: LOADER_LOCAL_CONTEXT_REPLACEMENT,
        count: 1
      }
    ]
  }
};

function editState(source: string, edit: ArtifactEdit, artifactName: string): 'pristine' | 'patched' {
  const rewritten = countOccurrences(source, edit.replacement);
  const needles = countOccurrences(source, edit.needle);
  const needlesInsideRewrite = edit.replacement.includes(edit.needle)
    ? countOccurrences(edit.replacement, edit.needle)
    : 0;
  if (rewritten === 0 && needles === edit.count) return 'pristine';
  if (rewritten === edit.count && needles === edit.count * needlesInsideRewrite) return 'patched';
  throw new Error(
    `${LABEL} ${artifactName} ${edit.name} anchor drifted (expected ${edit.count}, found ${needles} pinned and ${rewritten} rewritten); refusing patch`
  );
}

function patchArtifact(source: string, artifact: Artifact) {
  if (!artifact.signatures.every(signature => source.includes(signature))) {
    throw new Error(`${LABEL} ${artifact.name} no longer matches the pinned SemApps contract`);
  }
  const states = artifact.edits.map(edit => editState(source, edit, artifact.name));
  const markers = countOccurrences(source, PATCH_MARKER);

  if (states.every(state => state === 'patched')) {
    // Markerless but fully rewritten artifacts are accepted as already patched.
    if (markers > 1) throw new Error(`${LABEL} ${artifact.name} carries the patch marker ${markers} times`);
    return { source, changed: false };
  }
  if (!states.every(state => state === 'pristine')) {
    throw new Error(`${LABEL} ${artifact.name} is partially patched; refusing patch`);
  }
  if (markers !== 0) {
    throw new Error(`${LABEL} ${artifact.name} carries the patch marker without the distributed rewrite`);
  }
  if (countOccurrences(source, artifact.schemaNeedle) !== 1) {
    throw new Error(`${LABEL} ${artifact.name} expected exactly one ${artifact.schemaNeedle} declaration`);
  }

  let patched = source;
  for (const edit of artifact.edits) {
    patched = patched.split(edit.needle).join(edit.replacement);
  }
  patched = patched.replace(artifact.schemaNeedle, () => `${artifact.schemaNeedle}\n    // ${PATCH_MARKER}`);
  return { source: patched, changed: true };
}

const patchContextGet = (source: string) => patchArtifact(source, ARTIFACTS.contextGet);
const patchContextGetLocal = (source: string) => patchArtifact(source, ARTIFACTS.contextGetLocal);
const patchParser = (source: string) => patchArtifact(source, ARTIFACTS.parser);
const patchDocumentLoader = (source: string) => patchArtifact(source, ARTIFACTS.documentLoader);

const TARGETS: [Artifact, (source: string) => { source: string; changed: boolean }][] = [
  [ARTIFACTS.contextGet, patchContextGet],
  [ARTIFACTS.contextGetLocal, patchContextGetLocal],
  [ARTIFACTS.parser, patchParser],
  [ARTIFACTS.documentLoader, patchDocumentLoader]
];

function applyPatch() {
  // Check every file before writing any, so a drifted file never leaves the package half patched.
  const planned = TARGETS.map(([artifact, patcher]) => {
    const { file } = locatePinnedFile(EXPECTED_PACKAGE, artifact.relativePath, { label: LABEL });
    const original = fs.readFileSync(file, 'utf8');
    const result = patcher(original);
    assertModuleSyntax(result.source, `${LABEL} ${artifact.name}`);
    return { artifact, file, original, result };
  });
  const results = planned.map(({ artifact, file, original, result }) => {
    writeIfChanged(file, original, result.source);
    return { name: artifact.name, file, changed: result.changed };
  });
  const changed = results.filter(r => r.changed).length;
  process.stdout.write(
    `${LABEL} Distributed JSON-LD semantic locality ${changed ? 'patched' : 'verified'} for ${results.length} pinned artifact(s); patched ${changed}\n`
  );
  return { results };
}

if (require.main === module) applyPatch();

module.exports = {
  EXPECTED_PACKAGE,
  EXPECTED_VERSION,
  PATCH_MARKER,
  ARTIFACTS,
  patchArtifact,
  patchContextGet,
  patchContextGetLocal,
  patchParser,
  patchDocumentLoader,
  applyPatch
};
