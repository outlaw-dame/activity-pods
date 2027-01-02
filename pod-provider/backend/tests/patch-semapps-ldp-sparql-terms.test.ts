'use strict';

// The LDP layer's SPARQL must parse on a standards-strict store (Oxigraph). See
// scripts/patch-semapps-ldp-sparql-terms.ts for what the patch changes and why.
const {
  MARKER,
  ENV,
  PARSE_BEFORE,
  LITERAL_BEFORE,
  patchMethods
} = require('../scripts/patch-semapps-ldp-sparql-terms.ts');

// The two pinned regions of @semapps/ldp 1.3.6 dist/services/resource/methods.js, in a module of the same shape.
const PINNED_SOURCE = `import { MIME_TYPES } from '@semapps/mime-types';
export default {
    // @ts-expect-error
    async bodyToTriples(body, contentType) {
${PARSE_BEFORE}        throw new Error('not JSON');
    },
    nodeToString(node) {
        switch (node.termType) {
            case 'Variable':
                return \`?\${node.value}\`;
            case 'NamedNode':
                return \`<\${node.value}>\`;
${LITERAL_BEFORE}            default:
                throw new Error(\`Unknown node type: \${node.termType}\`);
        }
    },
};
`;

interface Term {
  termType: string;
  value: string;
  datatype?: Term;
  language?: string;
}

interface Quad {
  subject: Term;
  predicate: Term;
  object: Term;
}

// The two methods the pinned module defines.
interface PatchedMethods {
  bodyToTriples(this: unknown, body: unknown, contentType: string): Promise<Quad[]>;
  nodeToString(node: Term): string;
}

// Load a module of that shape as an object, without an ESM loader.
const load = (source: string) => {
  const module = {} as { exports: PatchedMethods };
  new Function(
    'MIME_TYPES',
    'module',
    source.replace(/^import .*$/m, '').replace('export default', 'module.exports =')
  )({ JSON: 'application/ld+json' }, module);
  return module.exports;
};

const named = (value: string): Term => ({ termType: 'NamedNode', value });
const blank = (value: string): Term => ({ termType: 'BlankNode', value });
const XSD_STRING = named('http://www.w3.org/2001/XMLSchema#string');
const LANG_STRING = named('http://www.w3.org/1999/02/22-rdf-syntax-ns#langString');
const literal = (value: string, datatype = XSD_STRING, language = ''): Term => ({
  termType: 'Literal',
  value,
  datatype,
  language
});
const RDF_TYPE = named('http://www.w3.org/1999/02/22-rdf-syntax-ns#type');
const AS = 'https://www.w3.org/ns/activitystreams#';

describe('LDP SPARQL terms and literal escaping patch', () => {
  afterEach(() => {
    delete process.env[ENV];
  });

  test('applies once to the pinned source and verifies on a second run', () => {
    const first = patchMethods(PINNED_SOURCE);
    expect(first.changed).toBe(true);
    expect(first.source.split(MARKER).length - 1).toBe(2);
    const second = patchMethods(first.source);
    expect(second.changed).toBe(false);
    expect(second.source).toBe(first.source);
  });

  test('refuses a source whose pinned regions changed', () => {
    expect(() => patchMethods(PINNED_SOURCE.replace("'jsonld.parser.toQuads'", "'jsonld.parser.other'"))).toThrow(
      /refusing patch/
    );
  });

  const patched = () => load(patchMethods(PINNED_SOURCE).source);

  test('drops quads that name an undefined JSON-LD term as an IRI, keeps the rest', async () => {
    const methods = patched();
    const note = named('https://pod.example/alice/data/n1');
    const tag = blank('b0');
    const quads = [
      { subject: note, predicate: RDF_TYPE, object: named(`${AS}Note`) },
      { subject: note, predicate: named(`${AS}tag`), object: tag },
      { subject: tag, predicate: RDF_TYPE, object: named('_:Hashtag') },
      { subject: tag, predicate: named('_:unknownProperty'), object: literal('x') },
      { subject: tag, predicate: named(`${AS}name`), object: literal('#a') }
    ];
    const self = { broker: { call: async () => quads }, logger: { debug: jest.fn() } };
    const kept = await methods.bodyToTriples.call(self, {}, 'application/ld+json');
    expect(kept).toHaveLength(3);
    expect(
      kept.some(q =>
        [q.subject, q.predicate, q.object].some(t => t.value.startsWith('_:') && t.termType === 'NamedNode')
      )
    ).toBe(false);
    expect(self.logger.debug).toHaveBeenCalledWith(expect.stringContaining('_:Hashtag'));
  });

  test('keeps every quad when switched off', async () => {
    process.env[ENV] = 'false';
    const methods = patched();
    const quads = [{ subject: blank('b0'), predicate: RDF_TYPE, object: named('_:Hashtag') }];
    const self = { broker: { call: async () => quads }, logger: { debug: jest.fn() } };
    expect(await methods.bodyToTriples.call(self, {}, 'application/ld+json')).toHaveLength(1);
  });

  test.each([
    ['a backslash at the end', literal('ends with \\'), "'''ends with \\\\'''"],
    ['a backslash before n', literal('a\\nb'), "'''a\\\\nb'''"],
    ['a quote at the end', literal("end'"), "'''end\\''''"],
    ['a tagged string with a backslash and a quote', literal("it's \\", LANG_STRING, 'en'), "'''it\\'s \\\\'''@en"],
    [
      'a typed literal with a double quote',
      literal('a"b', named('http://example.test/dt')),
      '"a\\"b"^^<http://example.test/dt>'
    ],
    [
      'a typed literal with line breaks',
      literal('a\nb\rc', named('http://example.test/dt')),
      '"a\\nb\\rc"^^<http://example.test/dt>'
    ]
  ])('escapes %s', (_label, node, expected) => {
    expect(patched().nodeToString(node)).toBe(expected);
  });

  test('leaves the original escaping when switched off', () => {
    process.env[ENV] = 'false';
    expect(patched().nodeToString(literal('ends with \\'))).toBe("'''ends with \\'''");
  });
});
