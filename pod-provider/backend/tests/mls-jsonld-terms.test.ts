/**
 * MLS in ActivityPub types and terms must survive storage. With context-as.json's "@vocab": "_:", an undefined
 * type becomes <_:KeyPackage> (which Oxigraph refuses) and undefined keys (encoding, ciphersuite) are dropped.
 * This checks them against the context the pod builds from its registered ontologies, and against the spec's
 * own context URI, which the pod serves from config/context-mls.json.
 */
jest.mock('../config/config', () => ({ AUTH_ACCOUNTS_DATASET: 'settings' }));

const jsonld = require('jsonld');
const { ProviderOntologiesService: ontologies } = require('../services/core/ontologies.mts');
const { mlsTerms, MLS_CONTEXT_URI, MLS_NS } = require('../utils/mls-jsonld-terms.mts');

const AS = 'https://www.w3.org/ns/activitystreams';
const asContext = require('../config/context-as.json');
const mlsContext = require('../config/context-mls.json');

interface Ontology {
  prefix: string;
  namespace: string;
  preserveContextUri?: boolean;
  jsonldContext?: unknown;
}

const podContext = (ontologyList: Ontology[]): [typeof AS, Record<string, unknown>] => {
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
  if (url === MLS_CONTEXT_URI) return { contextUrl: null, documentUrl: url, document: mlsContext };
  throw new Error(`unexpected context fetch: ${url}`);
};

const keyPackage = (context: unknown) => ({
  '@context': context,
  id: 'https://pod.example/alice/data/mls-key-packages/kp1',
  type: ['Object', 'KeyPackage'],
  attributedTo: 'https://pod.example/alice',
  mediaType: 'message/mls',
  encoding: 'base64',
  ciphersuite: 'MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519',
  content: 'AAEC'
});

const privateMessage = (context: unknown) => ({
  '@context': context,
  id: 'https://pod.example/alice/data/mls-messages/m1',
  type: 'PrivateMessage',
  attributedTo: 'https://pod.example/alice',
  to: 'https://remote.example/users/bob',
  mediaType: 'message/mls',
  encoding: 'base64',
  content: 'AAEC'
});

// A JSON-LD document.
const toQuads = (doc: object): Promise<string> => jsonld.toRDF(doc, { format: 'application/n-quads', documentLoader });

describe('MLS in ActivityPub terms', () => {
  const registered = ontologies.settings.ontologies;

  test('the pod registers the MLS terms', () => {
    expect(registered).toContain(mlsTerms);
  });

  test('the served context file defines the same terms as the registered ontology', () => {
    expect(mlsContext['@context']).toEqual(mlsTerms.jsonldContext);
  });

  test('none of the MLS terms is already defined by another registered ontology', () => {
    const others = podContext(registered.filter((o: Ontology) => o !== mlsTerms))[1];
    for (const key of Object.keys(mlsTerms.jsonldContext)) {
      if (key === 'mls') continue;
      expect(others[key]).toBeUndefined();
    }
  });

  test('without them, KeyPackage becomes a blank-node type and its fields are lost', async () => {
    const quads = await toQuads(keyPackage(podContext(registered.filter((o: Ontology) => o !== mlsTerms))));
    expect(quads).not.toContain(`<${MLS_NS}KeyPackage>`);
    expect(quads).not.toContain('ciphersuite');
  });

  for (const [name, context] of [
    ['the pod context', () => podContext(registered)],
    ['the spec context URI', () => [AS, MLS_CONTEXT_URI]]
  ] satisfies [name: string, context: () => unknown][]) {
    test(`with ${name}, a KeyPackage keeps its type, encoding and ciphersuite`, async () => {
      const quads = await toQuads(keyPackage(context()));
      expect(quads).toContain(`<http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <${MLS_NS}KeyPackage>`);
      expect(quads).toContain(`<${MLS_NS}encoding> "base64"`);
      expect(quads).toContain(`<${MLS_NS}ciphersuite> "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"`);
      expect(quads).not.toContain('<_:');
    });

    test(`with ${name}, a PrivateMessage keeps its type and is read back under the spec names`, async () => {
      const quads = await toQuads(privateMessage(context()));
      expect(quads).toContain(`<${MLS_NS}PrivateMessage>`);
      const back = await jsonld.compact(
        await jsonld.fromRDF(quads, { format: 'application/n-quads' }),
        [AS, MLS_CONTEXT_URI],
        {
          documentLoader
        }
      );
      expect(back.type).toBe('PrivateMessage');
      expect(back.encoding).toBe('base64');
      expect(back.mediaType).toBe('message/mls');
    });
  }

  test('keyPackages and messages on an actor are links', async () => {
    const quads = await toQuads({
      '@context': podContext(registered),
      id: 'https://pod.example/alice',
      type: 'Person',
      keyPackages: 'https://pod.example/alice/keyPackages',
      messages: 'https://pod.example/alice/messages'
    });
    expect(quads).toContain(`<${MLS_NS}keyPackages> <https://pod.example/alice/keyPackages>`);
    expect(quads).toContain(`<${MLS_NS}messages> <https://pod.example/alice/messages>`);
  });
});
