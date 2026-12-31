/**
 * The JSON-LD term for the address a post had before its author moved here, registered as an ontology so it is part of
 * every context the Pod uses (services/core/ontologies.mts).
 *
 * Named as in the W3C community group's data portability draft (LOLA, "previously"), which has not given the term an
 * address yet; until then it is one of ours. The value is the earlier address alone. Whoever acts on it has to check
 * it: the earlier post's author must name this post's author as the account it moved to, or as another of its own.
 */
export const PREVIOUSLY_PREDICATE = 'http://activitypods.org/ns/core#previously';

export const oldPostsTerms = {
  prefix: 'previously-at',
  namespace: PREVIOUSLY_PREDICATE,
  jsonldContext: Object.freeze({
    previously: Object.freeze({ '@id': PREVIOUSLY_PREDICATE, '@type': '@id' })
  })
};
