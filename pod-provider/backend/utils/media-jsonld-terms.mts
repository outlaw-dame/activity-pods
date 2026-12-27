/**
 * JSON-LD terms for media attachment fields that ActivityStreams does not
 * define, registered as an ontology so they are part of every context the
 * pod uses (services/core/ontologies.mts).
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
 *   subtitleLanguage A video's or sound's captions, one entry for each
 *                    language: identifier, automaticallyGenerated and the
 *                    WebVTT file as a Link. Spelled as PeerTube does
 *
 * The same toot: prefix also carries the actor's discoverable and indexable
 * flags (the Discoverable setting on the public profile), and featured, the
 * collection of the actor's pinned posts.
 *
 * It also names the tag and attachment types the pod writes that the
 * ActivityStreams context leaves out (Hashtag, Emoji, PropertyValue), so they
 * are stored as their real IRIs.
 *
 * focalPoint (toot:focalPoint) is an ordered pair that Mastodon defines as an
 * RDF list; it is left out until list storage is verified on both triple
 * stores.
 */
export const TOOT = 'http://joinmastodon.org/ns#';
const SEC = 'https://w3id.org/security#';
const AS = 'https://www.w3.org/ns/activitystreams#';
const SCHEMA = 'http://schema.org#';
const APODS = 'http://activitypods.org/ns/core#';
export const PRESENTATION = `${APODS}presentation`;

export const mediaTerms = {
  prefix: 'toot',
  namespace: TOOT,
  jsonldContext: {
    toot: TOOT,
    blurhash: 'toot:blurhash',
    // Actor search consent (Mastodon's spellings). Without these the Discoverable setting on the public profile
    // would map to a blank-node predicate and be dropped when stored.
    discoverable: { '@id': 'toot:discoverable', '@type': 'http://www.w3.org/2001/XMLSchema#boolean' },
    indexable: { '@id': 'toot:indexable', '@type': 'http://www.w3.org/2001/XMLSchema#boolean' },
    // The actor's pinned posts (Mastodon's spelling). Without @type @id the collection URI would be read as a
    // string, and Mastodon would not find the collection a pin is added to.
    featured: { '@id': 'toot:featured', '@type': '@id' },
    // The hashtags the actor shows on their profile (services/activitypub-featured-tags.service.mts).
    featuredTags: { '@id': 'toot:featuredTags', '@type': '@id' },
    digestMultibase: { '@id': `${SEC}digestMultibase`, '@type': `${SEC}multibase` },
    // A plain string ("gif"); no @type, so it is stored as xsd:string.
    presentation: { '@id': PRESENTATION },
    subtitleLanguage: { '@id': 'http://schema.org/subtitleLanguage' },
    identifier: { '@id': 'http://schema.org/identifier' },
    automaticallyGenerated: {
      '@id': 'https://joinpeertube.org/ns#automaticallyGenerated',
      '@type': 'http://www.w3.org/2001/XMLSchema#boolean'
    },
    // Types the pod writes that the ActivityStreams context does not define. Undefined, a `type` value becomes
    // `_:Hashtag` through the context's "@vocab": "_:", which the LDP layer sent to the store as the IRI
    // <_:Hashtag>: Fuseki stored it, Oxigraph refuses the whole write. Spelled as Mastodon's context spells them.
    Hashtag: `${AS}Hashtag`,
    Emoji: 'toot:Emoji',
    PropertyValue: `${SCHEMA}PropertyValue`
  }
};
