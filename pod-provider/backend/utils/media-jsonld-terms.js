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
 *   presentation     "gif" on a Video: an animated GIF the media pipeline
 *                    published as a short silent MP4, to be shown like a GIF
 *                    (autoplay, muted, looping, no controls). In the pod's
 *                    own apods: namespace; the federation sidecar reads it
 *                    to set `presentation: "gif"` on Bluesky video embeds.
 *
 * focalPoint (toot:focalPoint) is an ordered pair that Mastodon defines as an
 * RDF list; it is left out until list storage is verified on both triple
 * stores.
 */
const TOOT = 'http://joinmastodon.org/ns#';
const SEC = 'https://w3id.org/security#';
const APODS = 'http://activitypods.org/ns/core#';
const PRESENTATION = `${APODS}presentation`;

const mediaTerms = {
  prefix: 'toot',
  namespace: TOOT,
  jsonldContext: {
    toot: TOOT,
    blurhash: 'toot:blurhash',
    digestMultibase: { '@id': `${SEC}digestMultibase`, '@type': `${SEC}multibase` },
    // A plain string ("gif"); no @type, so it is stored as xsd:string.
    presentation: { '@id': PRESENTATION }
  }
};

module.exports = { mediaTerms, TOOT, PRESENTATION };
