const { getDiscoverableValue } = require('../utils/search-consent.mts');
const { enrichDeliveryPlanObservation } = require('../lib/activitypub-phase5-observation-handoff.mts');

const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';

function plan() {
  return {
    actorUri: 'https://pod.example/alice',
    activity: {
      id: 'https://pod.example/alice/activities/1',
      type: 'Create',
      actor: 'https://pod.example/alice',
      to: [AS_PUBLIC],
      object: { id: 'https://pod.example/alice/notes/1', type: 'Note', to: [AS_PUBLIC] }
    },
    meta: { visibility: 'public', isPublicActivity: true }
  };
}

function serviceWithActor(actor: Record<string, unknown>) {
  return { broker: { call: jest.fn().mockResolvedValue(actor) }, logger: { warn: jest.fn() } };
}

describe('relay discovery consent', () => {
  test('reads toot:discoverable in its compact, prefixed and expanded forms', () => {
    expect(getDiscoverableValue({ discoverable: false })).toBe(false);
    expect(getDiscoverableValue({ 'toot:discoverable': true })).toBe(true);
    expect(getDiscoverableValue({ 'http://joinmastodon.org/ns#discoverable': 'false' })).toBe(false);
    expect(getDiscoverableValue({})).toBeNull();
    expect(getDiscoverableValue(null)).toBeNull();
  });

  test('the handoff carries the author discoverable setting beside indexable consent', async () => {
    const enriched = await enrichDeliveryPlanObservation(
      serviceWithActor({ id: 'https://pod.example/alice', indexable: true, discoverable: false }),
      plan()
    );
    expect(enriched.meta.isPublicIndexable).toBe(true);
    expect(enriched.meta.searchConsent.actorDiscoverable).toBe(false);
  });

  test('an author with no indexable consent is not public-indexable, so relays skip the post', async () => {
    const enriched = await enrichDeliveryPlanObservation(serviceWithActor({ id: 'https://pod.example/alice' }), plan());
    expect(enriched.meta.isPublicIndexable).toBe(false);
    expect(enriched.meta.searchConsent.actorDiscoverable).toBeNull();
  });

  test('a failed actor lookup leaves consent unknown and off', async () => {
    const service = { broker: { call: jest.fn().mockRejectedValue(new Error('down')) }, logger: { warn: jest.fn() } };
    const enriched = await enrichDeliveryPlanObservation(service, plan());
    expect(enriched.meta.isPublicIndexable).toBe(false);
    expect(enriched.meta.searchConsent.actorDiscoverable).toBeNull();
    expect(enriched.meta.searchConsent.unresolved).toBe(true);
  });
});
