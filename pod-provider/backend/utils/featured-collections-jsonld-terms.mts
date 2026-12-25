/**
 * FEP-7aa9 (featured collections, Mastodon 4.6 "Collections", Bluesky-style starter packs) JSON-LD terms,
 * registered as an ontology so they are part of every context the pod uses (services/core/ontologies.mts).
 *
 * Spelled exactly as Mastodon's app/helpers/context_helper.rb does (featured_collections,
 * feature_authorizations, actor_featured_collections). Without them an actor's featuredCollections would be served
 * under its full IRI, and Mastodon looks for the compact `featuredCollections` key; the types would map through
 * the ActivityStreams context's "@vocab": "_:" and be dropped.
 *
 * discoverable (toot:discoverable) and Hashtag (as:Hashtag) are already defined by utils/media-jsonld-terms.mts.
 * The starter packs' own resources are stored with lib/starter-packs.mts's context, which spreads these terms.
 */
export const FEP7AA9_NS = 'https://w3id.org/fep/7aa9#';

export const featuredCollectionsJsonldTerms = Object.freeze({
  FeaturedCollection: `${FEP7AA9_NS}FeaturedCollection`,
  FeaturedItem: `${FEP7AA9_NS}FeaturedItem`,
  FeatureRequest: `${FEP7AA9_NS}FeatureRequest`,
  FeatureAuthorization: `${FEP7AA9_NS}FeatureAuthorization`,
  topic: Object.freeze({ '@id': `${FEP7AA9_NS}topic`, '@type': '@id' }),
  featuredObject: Object.freeze({ '@id': `${FEP7AA9_NS}featuredObject`, '@type': '@id' }),
  featureAuthorization: Object.freeze({ '@id': `${FEP7AA9_NS}featureAuthorization`, '@type': '@id' }),
  featuredCollections: Object.freeze({ '@id': `${FEP7AA9_NS}featuredCollections`, '@type': '@id' })
});

export const featuredCollectionsTerms = {
  prefix: 'fep7aa9',
  namespace: FEP7AA9_NS,
  jsonldContext: featuredCollectionsJsonldTerms
};
