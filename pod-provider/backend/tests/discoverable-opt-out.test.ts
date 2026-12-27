const jsonld = require('jsonld');
const { normalizeActorSearchConsentForOutput } = require('../utils/search-consent.mts');
const { SearchConsentMiddleware, isLocalActorDocument } = require('../middlewares/search-consent.mts');
const { enrichDeliveryPlanObservation } = require('../lib/activitypub-phase5-observation-handoff.mts');
const { mediaTerms } = require('../utils/media-jsonld-terms.mts');

const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const BASE = 'https://pod.example/';

const person = (id: string, extra: Record<string, unknown> = {}) => ({
  '@context': ['https://www.w3.org/ns/activitystreams'],
  id,
  type: 'Person',
  preferredUsername: 'alice',
  ...extra
});

async function throughMiddleware(actor: Record<string, unknown>) {
  const middleware = SearchConsentMiddleware({ baseUrl: BASE });
  const handler = middleware.localAction(async () => actor, { name: 'activitypub.actor.get' });
  return handler({ params: {}, meta: {}, call: jest.fn() });
}

describe('Discoverable is opt-out for our own accounts', () => {
  test('a local account that never set it is discoverable and indexable', () => {
    const actor = normalizeActorSearchConsentForOutput(person('https://pod.example/alice'), { local: true });
    expect(actor.discoverable).toBe(true);
    expect(actor.indexable).toBe(true);
    expect(actor['@context']).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ discoverable: 'toot:discoverable', indexable: 'toot:indexable' })
      ])
    );
  });

  test('turning Discoverable off turns indexing off too', () => {
    for (const discoverable of [false, 'false']) {
      const actor = normalizeActorSearchConsentForOutput(
        person('https://pod.example/alice', { discoverable, indexable: true }),
        { local: true }
      );
      expect(actor.discoverable).toBe(false);
      expect(actor.indexable).toBe(false);
    }
  });

  test('an explicit indexable false on a local account stays false', () => {
    const actor = normalizeActorSearchConsentForOutput(person('https://pod.example/alice', { indexable: false }), {
      local: true
    });
    expect(actor.indexable).toBe(false);
    expect(actor.discoverable).toBe(true);
  });

  test('remote actors keep the FEP-5feb default and their own two values', () => {
    const silent = normalizeActorSearchConsentForOutput(person('https://remote.example/users/bob'));
    expect(silent.indexable).toBe(false);
    expect(silent.discoverable).toBeUndefined();

    const split = normalizeActorSearchConsentForOutput(
      person('https://remote.example/users/bob', { indexable: true, discoverable: false })
    );
    expect(split.indexable).toBe(true);
    expect(split.discoverable).toBe(false);
  });

  test('the middleware treats only actors on our own origin as local', async () => {
    expect(isLocalActorDocument({ id: 'https://pod.example/alice' }, BASE)).toBe(true);
    expect(isLocalActorDocument({ id: 'https://pod.example.evil/alice' }, BASE)).toBe(false);
    expect(isLocalActorDocument({ id: 'https://remote.example/alice' }, BASE)).toBe(false);
    expect(isLocalActorDocument({ id: 'https://pod.example/alice' }, undefined)).toBe(false);

    const local = await throughMiddleware(person('https://pod.example/alice'));
    expect(local.indexable).toBe(true);
    expect(local.discoverable).toBe(true);
    const remote = await throughMiddleware(person('https://remote.example/users/bob'));
    expect(remote.indexable).toBe(false);
  });

  test('a public post by a local account that never set it reaches the relay gate as indexable', async () => {
    const actor = await throughMiddleware(person('https://pod.example/alice'));
    const deliveryPlan = {
      actorUri: 'https://pod.example/alice',
      activity: {
        type: 'Create',
        actor: 'https://pod.example/alice',
        to: [AS_PUBLIC],
        object: { id: 'https://pod.example/alice/notes/1', type: 'Note', to: [AS_PUBLIC] }
      },
      meta: { visibility: 'public', isPublicActivity: true }
    };
    const service = { broker: { call: jest.fn().mockResolvedValue(actor) }, logger: { warn: jest.fn() } };
    const enriched = await enrichDeliveryPlanObservation(service, deliveryPlan);
    expect(enriched.meta.isPublicIndexable).toBe(true);
    expect(enriched.meta.searchConsent.actorDiscoverable).toBe(true);
  });

  test("the pod's context stores the setting as toot:discoverable and toot:indexable booleans", async () => {
    const doc = {
      '@context': [{ as: 'https://www.w3.org/ns/activitystreams#', '@vocab': '_:' }, mediaTerms.jsonldContext],
      '@id': 'https://pod.example/alice',
      discoverable: false,
      indexable: false
    };
    const quads = await jsonld.toRDF(doc, { format: 'application/n-quads' });
    expect(quads).toContain(
      '<https://pod.example/alice> <http://joinmastodon.org/ns#discoverable> "false"^^<http://www.w3.org/2001/XMLSchema#boolean> .'
    );
    expect(quads).toContain(
      '<https://pod.example/alice> <http://joinmastodon.org/ns#indexable> "false"^^<http://www.w3.org/2001/XMLSchema#boolean> .'
    );
  });
});
