/**
 * JSON-LD terms of the W3C SocialCG "MLS in ActivityPub" spec (the end-to-end
 * encrypted direct messages that Bonfire and Emissary implement), registered as
 * an ontology so they are part of every context the pod uses
 * (services/core/ontologies.mts).
 *
 * Without them the pod's context maps these keys to `_:` blank-node predicates
 * (context-as.json has "@vocab": "_:"): `encoding`, `ciphersuite` and the
 * actor's `keyPackages` and `messages` were silently dropped when stored, and a
 * `type` of PrivateMessage became the IRI <_:PrivateMessage>, which Oxigraph
 * refuses (the whole write fails).
 *
 * The same terms, as the spec's context document defines them, are cached
 * locally in config/context-mls.json (services/core/jsonld.mts), so a document
 * that names https://purl.archive.org/socialweb/mls is read without a remote
 * fetch.
 */
export const MLS_NS = 'https://purl.archive.org/socialweb/mls#';
export const MLS_CONTEXT_URI = 'https://purl.archive.org/socialweb/mls';

export const mlsTerms = {
  prefix: 'mls',
  namespace: MLS_NS,
  jsonldContext: {
    mls: MLS_NS,
    PublicMessage: 'mls:PublicMessage',
    PrivateMessage: 'mls:PrivateMessage',
    KeyPackage: 'mls:KeyPackage',
    GroupInfo: 'mls:GroupInfo',
    Welcome: 'mls:Welcome',
    Topology: 'mls:Topology',
    FullMesh: 'mls:FullMesh',
    encoding: 'mls:encoding',
    ciphersuite: 'mls:ciphersuite',
    keyPackages: { '@id': 'mls:keyPackages', '@type': '@id' },
    messages: { '@id': 'mls:messages', '@type': '@id' },
    conversation: { '@id': 'mls:conversation', '@type': '@id' },
    topology: { '@id': 'mls:topology', '@type': '@vocab' }
  }
};
