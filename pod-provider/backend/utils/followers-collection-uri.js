'use strict';

/**
 * True when a collection URI can be a SemApps followers collection.
 *
 * SemApps (1.1.4 through 1.3.6) creates every local followers collection through
 * activitypub.collections-registry.createAndAttachCollection with
 * followersCollectionOptions.path '/followers', i.e. urlJoin(actorUri, '/followers'),
 * and that is the only writer of the as:followers link that
 * activitypub.collection.getOwner({ collectionKey: 'followers' }) reads. A collection
 * whose path does not end in /followers therefore has no followers owner, so the
 * owner lookup (one SPARQL query per collection.added event) can be skipped.
 */
function isPossibleFollowersCollectionUri(collectionUri) {
  if (typeof collectionUri !== 'string') return false;
  try {
    const { pathname } = new URL(collectionUri);
    return pathname.replace(/\/+$/u, '').endsWith('/followers');
  } catch {
    return false;
  }
}

module.exports = { isPossibleFollowersCollectionUri };
