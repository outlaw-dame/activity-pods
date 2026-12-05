'use strict';

/**
 * JSON-LD terms for media attachment fields that ActivityStreams does not
 * define, registered as an ontology so they are part of every context the
 * pod uses (services/core/ontologies.js).
 *
 * Without them the pod's context maps these keys to `_:` blank-node
 * predicates (context-as.json has "@vocab": "_:"), and JSON-LD to RDF drops
 * such triples: a post's `blurhash` and `digestMultibase`, and the same
 * fields the media pipeline writes on a file, were silently lost when stored,
 * so other servers never received them.
 *
 *   blurhash         Mastodon's placeholder hash (toot:blurhash), the
 *                    spelling Mastodon, Pleroma/Akkoma and Misskey read
 *   digestMultibase  FEP-1311 / Data Integrity hash of the delivered bytes
 *
 * focalPoint (toot:focalPoint) is an ordered pair that Mastodon defines as an
 * RDF list; it is left out until list storage is verified on both triple
 * stores.
 */
const TOOT = 'http://joinmastodon.org/ns#';
const SEC = 'https://w3id.org/security#';

const mediaTerms = {
  prefix: 'toot',
  namespace: TOOT,
  jsonldContext: {
    toot: TOOT,
    blurhash: 'toot:blurhash',
    digestMultibase: { '@id': `${SEC}digestMultibase`, '@type': `${SEC}multibase` }
  }
};

module.exports = { mediaTerms, TOOT };
