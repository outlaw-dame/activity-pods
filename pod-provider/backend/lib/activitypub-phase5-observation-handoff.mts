import { enqueueDeliveryHandoff } from '../utils/activitypub-delivery-handoff.mts';
import type { DeliveryPlan, HandoffService } from '../utils/activitypub-delivery-handoff.mts';
import { getDiscoverableValue, resolvePublicSearchConsent } from '../utils/search-consent.mts';
import { readSearchConsentActor } from '../utils/search-consent-actor.mts';
import type { ConsentActorLookup } from '../utils/search-consent-actor.mts';

/** The part of a Moleculer service the observation handoff uses, besides what the durable handoff needs. */
export interface ObservationHandoffService extends HandoffService {
  broker?: { call?: (action: string, params?: object, options?: object) => unknown } | null;
  logger?: { warn?: (message: string, data?: unknown) => void } | null;
}

export function activityObject(deliveryPlan: { activity?: unknown } | null | undefined): unknown {
  const activity = deliveryPlan?.activity as { object?: unknown } | null | undefined;
  return activity?.object && typeof activity.object === 'object' && !Array.isArray(activity.object)
    ? activity.object
    : activity;
}

export async function enrichDeliveryPlanObservation(
  service: ObservationHandoffService | null | undefined,
  deliveryPlan: DeliveryPlan
): Promise<DeliveryPlan> {
  if (!deliveryPlan?.meta || typeof deliveryPlan.meta !== 'object' || Array.isArray(deliveryPlan.meta)) {
    throw new Error('Phase 5 durable observation requires Delivery Plan metadata');
  }

  const broker = service?.broker;
  const { actor: attributedToActor, unavailable }: ConsentActorLookup =
    typeof broker?.call === 'function' && typeof deliveryPlan.actorUri === 'string'
      ? await readSearchConsentActor(
          (action, params, options) => broker.call!(action, params, options),
          deliveryPlan.actorUri,
          error =>
            service?.logger?.warn?.('Failed to resolve actor search consent for durable ActivityPub handoff', {
              actorUri: deliveryPlan.actorUri,
              error: error instanceof Error ? error.message : String(error)
            })
        )
      : { actor: null, unavailable: false };

  const searchConsent = resolvePublicSearchConsent(activityObject(deliveryPlan), {
    attributedToActor,
    actorUnavailable: unavailable
  });
  deliveryPlan.meta = {
    ...deliveryPlan.meta,
    isPublicIndexable: deliveryPlan.meta.isPublicActivity === true && searchConsent.isPublic,
    // The sidecar keeps posts of a discoverable: false author off relays.
    searchConsent: { ...searchConsent, actorDiscoverable: getDiscoverableValue(attributedToActor) }
  };
  return deliveryPlan;
}

export async function enqueueDeliveryHandoffWithObservation(
  service: ObservationHandoffService,
  deliveryPlan: DeliveryPlan
): Promise<string> {
  await enrichDeliveryPlanObservation(service, deliveryPlan);
  return enqueueDeliveryHandoff(service, deliveryPlan);
}
