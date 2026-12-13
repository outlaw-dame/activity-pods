import { enqueueDeliveryHandoff } from '../utils/activitypub-delivery-handoff.mts';
import type { DeliveryPlan, HandoffService } from '../utils/activitypub-delivery-handoff.mts';
import { getDiscoverableValue, resolvePublicSearchConsent } from '../utils/search-consent.mts';

/** The part of a Moleculer service the observation handoff uses, besides what the durable handoff needs. */
export interface ObservationHandoffService extends HandoffService {
  broker?: { call?: (action: string, params?: object) => unknown } | null;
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

  let attributedToActor: unknown = null;
  if (typeof service?.broker?.call === 'function') {
    try {
      attributedToActor = await service.broker.call('activitypub.actor.get', {
        actorUri: deliveryPlan.actorUri,
        webId: 'system'
      });
    } catch (error) {
      service.logger?.warn?.('Failed to resolve actor search consent for durable ActivityPub handoff', {
        actorUri: deliveryPlan.actorUri,
        error: error instanceof Error ? error.message : String(error)
      });
    }
  }

  const searchConsent = resolvePublicSearchConsent(activityObject(deliveryPlan), { attributedToActor });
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
