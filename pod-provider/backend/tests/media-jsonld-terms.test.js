/**
 * Attachment fields ActivityStreams does not define must survive storage.
 * The pod stores JSON-LD as RDF; with context-as.json's "@vocab": "_:",
 * undefined keys become blank-node predicates and JSON-LD to RDF drops them.
 * This checks blurhash and digestMultibase against the context the pod
 * builds from its registered ontologies (services/core/ontologies.js).
 */
const path = require('path');

jest.mock('../config/config', () => ({ AUTH_ACCOUNTS_DATASET: 'settings' }));

const jsonld = require('jsonld');
const ontologies = require('../services/core/ontologies');
const { mediaTerms } = require('../utils/media-jsonld-terms');

const AS = 'https://www.w3.org/ns/activitystreams';
const asContext = require('../config/context-as.json');

// As @semapps/jsonld's context.get: the AS context URI plus the merged contexts
// and prefixes of every registered ontology that does not keep its own URI.
const podContext = ontologyList => {
  const local = {};
  for (const ontology of ontologyList) {
    if (ontology.preserveContextUri) continue;
    local[ontology.prefix] = ontology.namespace;
    if (ontology.jsonldContext && typeof ontology.jsonldContext === 'object') Object.assign(local, ontology.jsonldContext);
  }
  return [AS, local];
};

const documentLoader = async url => {
  if (url === AS) return { contextUrl: null, documentUrl: url, document: asContext };
  throw new Error(`unexpected context fetch: ${url}`);
};

const note = context => ({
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

const storedPredicates = async context => {
  const quads = await jsonld.toRDF(note(context), { format: 'application/n-quads', documentLoader });
  return quads;
};

describe('media attachment terms', () => {
  const registered = ontologies.settings.ontologies;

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
    expect(quads).toContain('<https://w3id.org/security#digestMultibase> "zQmYbWjGCcHg9fDBJrkn9ns5JuyhWt8Z6CzK2wT8dFYWfuP"^^<https://w3id.org/security#multibase>');

    const back = await jsonld.compact(await jsonld.fromRDF(quads, { format: 'application/n-quads' }), context, {
      documentLoader
    });
    const attachment = (back['@graph'] || [back]).find(node => node.type === 'Image');
    expect(attachment.blurhash).toBe('LEHV6nWB2yk8pyo0adR*.7kCMdnj');
    expect(attachment.digestMultibase).toBe('zQmYbWjGCcHg9fDBJrkn9ns5JuyhWt8Z6CzK2wT8dFYWfuP');
  });

  test('no other registered ontology already claims the toot prefix', () => {
    expect(registered.filter(o => o.prefix === 'toot')).toEqual([mediaTerms]);
    expect(path.basename(require.resolve('../utils/media-jsonld-terms'))).toBe('media-jsonld-terms.js');
  });
});
