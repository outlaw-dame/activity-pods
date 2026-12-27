/**
 * Attachment fields ActivityStreams does not define must survive storage.
 * The pod stores JSON-LD as RDF; with context-as.json's "@vocab": "_:",
 * undefined keys become blank-node predicates and JSON-LD to RDF drops them.
 * This checks blurhash and digestMultibase against the context the pod
 * builds from its registered ontologies (services/core/ontologies.mts).
 */
const path = require('path');

jest.mock('../config/config', () => ({ AUTH_ACCOUNTS_DATASET: 'settings' }));

const jsonld = require('jsonld');
const { ProviderOntologiesService: ontologies } = require('../services/core/ontologies.mts');
const { mediaTerms } = require('../utils/media-jsonld-terms.mts');

const AS = 'https://www.w3.org/ns/activitystreams';
const asContext = require('../config/context-as.json');

// A registered ontology, as ProviderOntologiesService lists them.
interface Ontology {
  prefix: string;
  namespace: string;
  preserveContextUri?: boolean;
  jsonldContext?: unknown;
}
// A node of a compacted JSON-LD document.
type JsonLdNode = Record<string, any>;
// The GIF note below, its one attachment open to other keys.
interface GifNote {
  '@context': unknown;
  id: string;
  type: string;
  attachment: [Record<string, unknown>];
}

// As @semapps/jsonld's context.get: the AS context URI plus the merged contexts
// and prefixes of every registered ontology that does not keep its own URI.
const podContext = (ontologyList: Ontology[]) => {
  const local: Record<string, unknown> = {};
  for (const ontology of ontologyList) {
    if (ontology.preserveContextUri) continue;
    local[ontology.prefix] = ontology.namespace;
    if (ontology.jsonldContext && typeof ontology.jsonldContext === 'object')
      Object.assign(local, ontology.jsonldContext);
  }
  return [AS, local];
};

const documentLoader = async (url: string) => {
  if (url === AS) return { contextUrl: null, documentUrl: url, document: asContext };
  throw new Error(`unexpected context fetch: ${url}`);
};

const note = (context: unknown) => ({
  '@context': context,
  id: 'https://pod.example/alice/data/as/note/n1',
  type: 'Note',
  attachment: [
    {
      type: 'Image',
      url: 'https://pod.example/alice/data/semapps/file/photo.png',
      mediaType: 'image/webp',
      width: 640,
      blurhash: 'LEHV6nWB2yk8pyo0adR*.7kCMdnj',
      digestMultibase: 'zQmYbWjGCcHg9fDBJrkn9ns5JuyhWt8Z6CzK2wT8dFYWfuP'
    }
  ]
});

const storedPredicates = async (context: unknown) => {
  const quads = await jsonld.toRDF(note(context), { format: 'application/n-quads', documentLoader });
  return quads;
};

describe('media attachment terms', () => {
  const registered: Ontology[] = ontologies.settings.ontologies;

  test('the pod registers the media terms', () => {
    expect(registered).toContain(mediaTerms);
  });

  test('without them, blurhash and digestMultibase are lost when stored', async () => {
    const quads = await storedPredicates(podContext(registered.filter(o => o !== mediaTerms)));
    expect(quads).not.toContain('blurhash');
    expect(quads).not.toContain('digestMultibase');
    expect(quads).toContain(`<${AS}#width>`);
  });

  test('with them, both are stored and read back under the keys Mastodon reads', async () => {
    const context = podContext(registered);
    const quads = await storedPredicates(context);
    expect(quads).toContain('<http://joinmastodon.org/ns#blurhash> "LEHV6nWB2yk8pyo0adR*.7kCMdnj"');
    expect(quads).toContain(
      '<https://w3id.org/security#digestMultibase> "zQmYbWjGCcHg9fDBJrkn9ns5JuyhWt8Z6CzK2wT8dFYWfuP"^^<https://w3id.org/security#multibase>'
    );

    const back = await jsonld.compact(await jsonld.fromRDF(quads, { format: 'application/n-quads' }), context, {
      documentLoader
    });
    const attachment = (back['@graph'] || [back]).find((node: JsonLdNode) => node.type === 'Image');
    expect(attachment.blurhash).toBe('LEHV6nWB2yk8pyo0adR*.7kCMdnj');
    expect(attachment.digestMultibase).toBe('zQmYbWjGCcHg9fDBJrkn9ns5JuyhWt8Z6CzK2wT8dFYWfuP');
  });

  // A GIF the media pipeline published as a silent MP4 goes out as a Video
  // with presentation "gif"; the federation sidecar reads it for Bluesky.
  const gifNote = (context: unknown): GifNote => ({
    '@context': context,
    id: 'https://pod.example/alice/data/as/note/n2',
    type: 'Note',
    attachment: [
      {
        type: 'Video',
        url: 'https://pod.example/alice/data/semapps/file/dance.gif',
        mediaType: 'video/mp4',
        presentation: 'gif',
        icon: { type: 'Image', url: 'https://media.example/media/abc/preview.webp' }
      }
    ]
  });
  const PRESENTATION = '<http://activitypods.org/ns/core#presentation>';

  test('without the term, presentation is lost when stored', async () => {
    const quads = await jsonld.toRDF(gifNote(podContext(registered.filter(o => o !== mediaTerms))), {
      format: 'application/n-quads',
      documentLoader
    });
    expect(quads).not.toContain('presentation');
    expect(quads).not.toContain('"gif"');
  });

  test('presentation is stored as a plain string in the apods namespace and read back under its key', async () => {
    const context = podContext(registered);
    const quads = await jsonld.toRDF(gifNote(context), { format: 'application/n-quads', documentLoader });
    expect(quads).toMatch(new RegExp(`${PRESENTATION} "gif" \\.`));
    expect(quads).toContain(`<${AS}#icon>`);

    const back = await jsonld.compact(await jsonld.fromRDF(quads, { format: 'application/n-quads' }), context, {
      documentLoader
    });
    const video = (back['@graph'] || [back]).find((node: JsonLdNode) => node.type === 'Video');
    expect(video.presentation).toBe('gif');
    expect(video.mediaType).toBe('video/mp4');
  });

  test("the sidecar's apods:presentation spelling means the same predicate", async () => {
    const doc = gifNote(podContext(registered));
    const [attachment] = doc.attachment;
    delete attachment.presentation;
    attachment['apods:presentation'] = 'gif';
    const quads = await jsonld.toRDF(doc, { format: 'application/n-quads', documentLoader });
    expect(quads).toMatch(new RegExp(`${PRESENTATION} "gif" \\.`));
  });

  // Tag and attachment types the AS context leaves out. Undefined, the type became the IRI <_:Hashtag>, which
  // Oxigraph refuses, so the whole post failed to save.
  test.each([
    [
      'Hashtag',
      { tag: [{ type: 'Hashtag', name: '#cats', href: 'https://pod.example/tags/cats' }] },
      `<${AS}#Hashtag>`
    ],
    ['Emoji', { tag: [{ type: 'Emoji', name: ':blob:' }] }, '<http://joinmastodon.org/ns#Emoji>'],
    ['PropertyValue', { attachment: [{ type: 'PropertyValue', name: 'Site' }] }, '<http://schema.org#PropertyValue>']
  ])('%s is stored as its real type IRI and read back under its key', async (type, extra, iri) => {
    const context = podContext(registered);
    const doc = { '@context': context, id: 'https://pod.example/alice/data/as/note/n3', type: 'Note', ...extra };
    const quads = await jsonld.toRDF(doc, { format: 'application/n-quads', documentLoader });
    expect(quads).toContain(`<http://www.w3.org/1999/02/22-rdf-syntax-ns#type> ${iri} .`);

    const back = await jsonld.compact(await jsonld.fromRDF(quads, { format: 'application/n-quads' }), context, {
      documentLoader
    });
    expect((back['@graph'] || [back]).some((node: JsonLdNode) => node.type === type)).toBe(true);
  });

  test('no other registered ontology already claims the toot prefix', () => {
    expect(registered.filter(o => o.prefix === 'toot')).toEqual([mediaTerms]);
    expect(path.basename(require.resolve('../utils/media-jsonld-terms.mts'))).toBe('media-jsonld-terms.mts');
  });
});
