const {
  AS_PUBLIC,
  getIndexableValue,
  getSearchableBy,
  normalizeActorSearchConsentForOutput,
  resolvePublicSearchConsent
} = require('../utils/search-consent.mts');

describe('search consent utilities', () => {
  test('treats empty searchableBy arrays as semantically undefined', () => {
    expect(getSearchableBy({ searchableBy: [] })).toEqual([]);
  });

  test('gives object searchableBy precedence over actor indexable', () => {
    const consent = resolvePublicSearchConsent(
      {
        type: 'Note',
        to: [AS_PUBLIC],
        searchableBy: 'https://example.com/users/alice'
      },
      {
        attributedToActor: {
          id: 'https://example.com/users/bob',
          indexable: true
        }
      }
    );

    expect(consent.source).toBe('object_searchableBy');
    expect(consent.isPublic).toBe(false);
    expect(consent.objectSearchableBy).toEqual(['https://example.com/users/alice']);
  });

  test('inherits actor searchableBy when object omits the property', () => {
    const consent = resolvePublicSearchConsent(
      {
        type: 'Note',
        to: [AS_PUBLIC]
      },
      {
        attributedToActor: {
          id: 'https://example.com/users/alice',
          searchableBy: AS_PUBLIC
        }
      }
    );

    expect(consent.source).toBe('actor_searchableBy');
    expect(consent.isPublic).toBe(true);
  });

  test('falls back to actor indexable when searchableBy is absent', () => {
    const consent = resolvePublicSearchConsent(
      {
        type: 'Note',
        to: [AS_PUBLIC]
      },
      {
        attributedToActor: {
          id: 'https://example.com/users/alice',
          indexable: true
        }
      }
    );

    expect(consent.source).toBe('actor_indexable');
    expect(consent.isPublic).toBe(true);
    expect(consent.actorIndexable).toBe(true);
  });

  test('fails closed for public indexing when no explicit signal is present', () => {
    const consent = resolvePublicSearchConsent({
      type: 'Note',
      to: [AS_PUBLIC]
    });

    expect(consent.source).toBe('none');
    expect(consent.isPublic).toBe(false);
    expect(consent.explicitlySet).toBe(false);
  });

  test('global search honors account opt-out tags even when a post grants public search', () => {
    for (const actor of [
      { indexable: true, noindex: true },
      { indexable: false, summary: 'Writer #NoAI' },
      { indexable: true, summary: '<p>#NoIndex</p>' },
      { indexable: true, tag: [{ type: 'Hashtag', name: '#NoBots' }] },
      { indexable: true, summary: '#NoSearch #NoScrape' },
    ]) {
      expect(resolvePublicSearchConsent({ to: [AS_PUBLIC], searchableBy: AS_PUBLIC }, { attributedToActor: actor }))
        .toMatchObject({ isPublic: false, explicitlySet: true, policyOptOut: true });
    }
  });

  test("a post's own searchableBy goes before its author's account setting (FEP-268d)", () => {
    const post = { to: [AS_PUBLIC], searchableBy: AS_PUBLIC };
    for (const actor of [{ indexable: false }, { 'toot:indexable': false }, { indexable: false, discoverable: false }]) {
      for (const localActor of [true, false]) {
        const opts = { attributedToActor: actor, localActor };
        expect(resolvePublicSearchConsent(post, opts)).toMatchObject({ isPublic: true, explicitlySet: true, source: 'object_searchableBy' });
        // Without a choice of its own, or with a narrower one, the post stays out.
        expect(resolvePublicSearchConsent({ to: [AS_PUBLIC] }, opts).isPublic).toBe(false);
        expect(resolvePublicSearchConsent({ ...post, searchableBy: 'https://example.com/users/alice' }, opts).isPublic).toBe(false);
        expect(resolvePublicSearchConsent({ ...post, content: '#NoIndex' }, opts)).toMatchObject({ isPublic: false, policyOptOut: true });
      }
    }
  });

  test('a failed local lookup is unknown, and only an opt-out is a refusal', () => {
    const post = { to: [AS_PUBLIC] };
    const failed = { localActor: true, actorUnavailable: true };
    expect(resolvePublicSearchConsent(post, failed)).toMatchObject({ isPublic: false, explicitlySet: false, unresolved: true });
    expect(resolvePublicSearchConsent({ ...post, content: '#NoIndex' }, failed)).toMatchObject({ policyOptOut: true });
    expect(resolvePublicSearchConsent({ ...post, content: '#NoIndex' }, failed).unresolved).toBeUndefined();
    expect(resolvePublicSearchConsent(post, { localActor: true }).unresolved).toBeUndefined();
  });

  test('requires a current local actor lookup and honors its provider discovery switch', () => {
    const object = { to: [AS_PUBLIC], searchableBy: AS_PUBLIC };
    expect(resolvePublicSearchConsent(object, { localActor: true })).toMatchObject({ isPublic: false, explicitlySet: false });
    expect(resolvePublicSearchConsent({ to: [AS_PUBLIC] }, { localActor: true, attributedToActor: { indexable: true, discoverable: false } }))
      .toMatchObject({ isPublic: false, actorDiscoverable: false, policyOptOut: true });
    expect(resolvePublicSearchConsent(object, { attributedToActor: { indexable: true, discoverable: false } }))
      .toMatchObject({ isPublic: true, actorDiscoverable: false });
    expect(resolvePublicSearchConsent(object, { localActor: true, attributedToActor: { indexable: true, summary: '#NoIndexingExample' } }))
      .toMatchObject({ isPublic: true, explicitlySet: true });
  });

  test('normalizes remote actor output and defaults missing consent to indexable false', () => {
    const actor = normalizeActorSearchConsentForOutput({
      id: 'https://example.com/users/alice',
      type: 'Person',
      preferredUsername: 'alice',
      '@context': ['https://www.w3.org/ns/activitystreams']
    });

    expect(actor.searchableBy).toBeUndefined();
    expect(actor.indexable).toBe(false);
    expect(Array.isArray(actor['@context'])).toBe(true);
    expect(actor['@context']).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          toot: 'http://joinmastodon.org/ns#',
          indexable: 'toot:indexable'
        })
      ])
    );
  });

  test('keeps explicit actor indexable values', () => {
    expect(getIndexableValue({ indexable: true })).toBe(true);
    expect(getIndexableValue({ 'http://joinmastodon.org/ns#indexable': false })).toBe(false);
  });
});
