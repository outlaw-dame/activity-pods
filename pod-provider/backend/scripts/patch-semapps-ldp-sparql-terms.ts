'use strict';

// SemApps LDP 1.3.6 builds the SPARQL of every LDP write (create, put, patch) from the parsed body, in
// dist/services/resource/methods.js. Two things in it produced queries a standards-strict store refuses:
//
// 1. JSON-LD terms the context does not define. The ActivityStreams context maps undefined terms through
//    "@vocab": "_:", and jsonld-streaming-parser hands back `type: 'Hashtag'` as the named node `_:Hashtag`.
//    nodeToString wrote it as the IRI <_:Hashtag>. Fuseki stored that IRI; Oxigraph rejects the whole update
//    (400), so a post whose tags or attachments carry an undefined type was not saved at all. JSON-LD itself
//    reads `_:` as a blank node label, and JSON-LD to RDF drops blank-node predicates, so this patch drops any
//    quad that names a `_:` term as an IRI, the same way an undefined property is already dropped. Defined
//    terms are untouched; utils/media-jsonld-terms.mts defines the types the pod writes on purpose.
// 2. Literal escaping. Plain strings escaped only the single quote, language-tagged strings nothing, typed
//    literals nothing. A backslash then started an escape: text ending in `\` (or with `\'` inside a tagged
//    string) broke the query on every store, and `\n` written as two characters came back as a newline.
//    The patch escapes backslashes first, then the quote character the form uses.
//
// Default ON; APDM_LDP_SPARQL_TERMS=false restores the original behaviour.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[APDM]';
const PACKAGE = '@semapps/ldp';
const VERSION = SEMAPPS_VERSION;
const MARKER = 'APDM_LDP_SPARQL_TERMS_V1';
const ENV = 'APDM_LDP_SPARQL_TERMS';
const METHODS_PATH = 'services/resource/methods.js';

const PARSE_BEFORE = `        if (contentType === MIME_TYPES.JSON) {
            // @ts-expect-error
            return await this.broker.call('jsonld.parser.toQuads', { input: body });
        }
`;

const PARSE_AFTER = `        if (contentType === MIME_TYPES.JSON) {
            // @ts-expect-error
            const apdmQuads = await this.broker.call('jsonld.parser.toQuads', { input: body });
            if (process.env.${ENV} === 'false')
                return apdmQuads;
            // ${MARKER}: an undefined JSON-LD term comes back as a named node "_:term"; it is no IRI, so drop it
            const apdmIsVocabBlank = (term) => term && term.termType === 'NamedNode' && typeof term.value === 'string' && term.value.startsWith('_:');
            const apdmKept = apdmQuads.filter((quad) => !(apdmIsVocabBlank(quad.subject) || apdmIsVocabBlank(quad.predicate) || apdmIsVocabBlank(quad.object)));
            if (apdmKept.length !== apdmQuads.length) {
                const apdmTerms = [...new Set(apdmQuads.flatMap((quad) => [quad.subject, quad.predicate, quad.object]).filter(apdmIsVocabBlank).map((term) => term.value))];
                this.logger.debug(\`Dropped \${apdmQuads.length - apdmKept.length} triple(s) naming undefined JSON-LD terms: \${apdmTerms.slice(0, 10).join(', ')}\`);
            }
            return apdmKept;
        }
`;

const LITERAL_BEFORE = `            case 'Literal':
                if (node.datatype.value === 'http://www.w3.org/2001/XMLSchema#string') {
                    // Use triple quotes SPARQL notation to allow new lines and double quotes
                    // See https://www.w3.org/TR/sparql11-query/#QSynLiterals
                    return \`'''\${node.value?.replace(/'/g, "\\\\'")}'''\`;
                }
                else if (node.datatype.value === 'http://www.w3.org/1999/02/22-rdf-syntax-ns#langString') {
                    return \`'''\${node.value}'''@\${node.language}\`;
                }
                else {
                    return \`"\${node.value}"^^<\${node.datatype.value}>\`;
                }
`;

const LITERAL_AFTER = `            case 'Literal':
                if (process.env.${ENV} !== 'false') {
                    // ${MARKER}: escape backslashes before quotes, in every literal form
                    const apdmEscape = (value, quote) => String(value ?? '').replace(/\\\\/g, '\\\\\\\\').replace(quote === "'" ? /'/g : /"/g, quote === "'" ? "\\\\'" : '\\\\"');
                    if (node.datatype.value === 'http://www.w3.org/2001/XMLSchema#string')
                        return \`'''\${apdmEscape(node.value, "'")}'''\`;
                    if (node.datatype.value === 'http://www.w3.org/1999/02/22-rdf-syntax-ns#langString')
                        return \`'''\${apdmEscape(node.value, "'")}'''@\${node.language}\`;
                    // a short "..." string may not hold a raw line break, so those are escaped too
                    return \`"\${apdmEscape(node.value, '"').replace(/\\n/g, '\\\\n').replace(/\\r/g, '\\\\r')}"^^<\${node.datatype.value}>\`;
                }
                if (node.datatype.value === 'http://www.w3.org/2001/XMLSchema#string') {
                    // Use triple quotes SPARQL notation to allow new lines and double quotes
                    // See https://www.w3.org/TR/sparql11-query/#QSynLiterals
                    return \`'''\${node.value?.replace(/'/g, "\\\\'")}'''\`;
                }
                else if (node.datatype.value === 'http://www.w3.org/1999/02/22-rdf-syntax-ns#langString') {
                    return \`'''\${node.value}'''@\${node.language}\`;
                }
                else {
                    return \`"\${node.value}"^^<\${node.datatype.value}>\`;
                }
`;

function patchMethods(source: string) {
  if (source.includes(MARKER)) {
    if (
      source.includes(PARSE_BEFORE) ||
      countOccurrences(source, PARSE_AFTER) !== 1 ||
      countOccurrences(source, LITERAL_AFTER) !== 1
    ) {
      throw new Error('Pinned LDP SPARQL terms patch drifted');
    }
    assertModuleSyntax(source, `${LABEL} ldp resource methods`);
    return { source, changed: false };
  }
  if (countOccurrences(source, PARSE_BEFORE) !== 1) throw new Error('Pinned bodyToTriples changed; refusing patch');
  if (countOccurrences(source, LITERAL_BEFORE) !== 1) throw new Error('Pinned nodeToString changed; refusing patch');
  const result = source.replace(PARSE_BEFORE, () => PARSE_AFTER).replace(LITERAL_BEFORE, () => LITERAL_AFTER);
  assertModuleSyntax(result, `${LABEL} ldp resource methods`);
  return { source: result, changed: true };
}

function applyPatch() {
  const { file } = locatePinnedFile(PACKAGE, METHODS_PATH, { label: LABEL });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchMethods(original);
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `${LABEL} ${result.changed ? 'patched' : 'verified'} LDP SPARQL terms and literal escaping (default ON, ${ENV}=false opts out)\n`
  );
  return { file, changed: result.changed };
}

if (require.main === module) applyPatch();
module.exports = {
  PACKAGE,
  VERSION,
  MARKER,
  ENV,
  METHODS_PATH,
  PARSE_BEFORE,
  PARSE_AFTER,
  LITERAL_BEFORE,
  LITERAL_AFTER,
  patchMethods,
  applyPatch
};
