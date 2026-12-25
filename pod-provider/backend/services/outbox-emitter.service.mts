/**
 * ActivityPods Outbox Event Emitter Service
 */
import { ulid } from 'ulid';
import { retryWithBackoff } from '../utils/backoff.mts';
import { validateDeliveryPlanV1 } from '../utils/activitypub-delivery-plan.mts';
import type { DeliveryPlanV1, DeliveryVisibility } from '../utils/activitypub-delivery-plan.mts';
import { resolvePublicSearchConsent } from '../utils/search-consent.mts';
import type { PublicSearchConsent } from '../utils/search-consent.mts';
import { BACKGROUND_ATTEMPT_TIMEOUT_MS, readSearchConsentActor } from '../utils/search-consent-actor.mts';
import { extractHashtagsFromText } from '../utils/hashtags.mts';
import { bridgeForPostedActivity } from '../utils/protocol-bridge-metadata.mts';
import type { ProtocolBridgeMetadata } from '../utils/protocol-bridge-metadata.mts';
import { resolvePhase6ObservationConfig } from '../lib/activitypub-phase6-observation-config.mts';
import { embedSelfActor } from '../utils/embed-self-actor.mts';

// Embed the actor in its own profile Update when handing it on (off switch: SEMAPPS_ACTOR_PROFILE_UPDATE=false).
const EMBED_SELF_ACTOR = process.env.SEMAPPS_ACTOR_PROFILE_UPDATE !== 'false';

/** The observation settings, as resolvePhase6ObservationConfig answers them. */
interface ObservationConfig {
  remoteDeliveryMode: 'native' | 'external';
  sidecarObservationWebhookUrl: string;
  sidecarToken: string;
  observationWebhookRetries: number;
  observationWebhookTimeoutMs: number;
}

const observationConfig = resolvePhase6ObservationConfig({
  remoteDeliveryMode: process.env.SEMAPPS_ACTIVITYPUB_REMOTE_DELIVERY_MODE || 'native',
  sidecarObservationWebhookUrl:
    process.env.SIDECAR_OBSERVATION_WEBHOOK_URL || 'http://fedify-sidecar:8080/webhook/outbox-observation',
  // Unit suites load this service without deployment secrets. The synthetic
  // test-only value never escapes NODE_ENV=test; production native mode still
  // fails closed if SIDECAR_TOKEN is absent.
  sidecarToken: process.env.SIDECAR_TOKEN || (process.env.NODE_ENV === 'test' ? 'apdm-test-sidecar-token' : ''),
  observationWebhookRetries: process.env.OBSERVATION_WEBHOOK_RETRIES,
  observationWebhookTimeoutMs: process.env.OBSERVATION_WEBHOOK_TIMEOUT_MS
}) as ObservationConfig;

/** An activity or object, as the handlers and the methods read them (JSON-LD). */
type Activity = Record<string, unknown> & {
  id?: string;
  '@id'?: string;
  type?: string;
  '@type'?: string;
  actor?: string | { id?: string };
  object?: unknown;
  to?: unknown;
  cc?: unknown;
  content?: unknown;
};
/** An ap.outbox.committed.v1 event, as buildCommittedEvent builds it. */
interface CommittedEvent {
  schema: string;
  eventId: string;
  timestamp: string;
  actorUri: string | null;
  podDataset: unknown;
  activityId: string | undefined;
  objectId: unknown;
  activityType: string | undefined;
  activity: Activity;
  deliveryTargets: { targetDomain: string; inboxUrl: string; sharedInboxUrl?: string }[];
  meta: Record<string, unknown>;
  /**
   * Present when the activity is the Pod's copy of an action its user made on ATProto (posted by
   * internal-atproto-bridge-api): the sidecar then does not project it back to ATProto.
   */
  bridge?: ProtocolBridgeMetadata;
}
/** What buildCommittedEvent builds an event from. */
interface CommittedEventInput {
  activity: Activity;
  actorUri: string | null;
  deliveryTargets: CommittedEvent['deliveryTargets'];
  visibility: DeliveryVisibility | string;
  isPublicActivity: boolean;
  searchConsent: PublicSearchConsent;
  deliveryPlanIntentId?: string;
  bridge?: ProtocolBridgeMetadata | null;
}
/** An error of the observation webhook, with whether to retry it. */
type WebhookError = Error & { retryable?: boolean };
/** The parts of a Moleculer Context the handlers and the methods use. */
interface EmitterContext {
  params: { activity: Activity; deliveryPlan: DeliveryPlanV1 };
  meta?: { podDataset?: unknown } & Record<string, unknown>;
  call: (action: string, params: Record<string, unknown>, options?: Record<string, unknown>) => Promise<unknown>;
  emit: (event: string, payload: CommittedEvent) => void;
}
/** The parts of the service the handlers and the methods use. */
interface EmitterServiceThis {
  settings: ObservationConfig;
  logger: {
    debug: (message: string) => void;
    warn: (message: string, details: Record<string, unknown>) => void;
    error: (message: string, details: Record<string, unknown>) => void;
  };
  buildCommittedEvent: (ctx: EmitterContext, input: CommittedEventInput) => Promise<CommittedEvent>;
  deliverObservationToSidecar: (event: CommittedEvent) => Promise<void>;
  extractObjectId: (activity: Activity) => unknown;
  isDeleteOrTombstone: (activity: Activity) => boolean;
  determineVisibility: (activity: Activity) => string;
  buildSearchConsent: (ctx: EmitterContext, activity: Activity, actorUri: string | null) => Promise<PublicSearchConsent>;
  extractMetadataHashtags: (activity: Activity) => string[];
}

export const OutboxEmitterService = {
  name: 'outbox-emitter',
  dependencies: ['activitypub.outbox'],
  settings: observationConfig,
  events: {
    'activitypub.outbox.posted': {
      async handler(this: EmitterServiceThis, ctx: EmitterContext) {
        if (this.settings.remoteDeliveryMode === 'external') {
          this.logger.debug('Ignoring raw outbox.posted routing event in APDM external mode');
          return;
        }
        const { activity } = ctx.params;
        const actorUri = typeof activity.actor === 'string' ? activity.actor : activity.actor?.id || null;
        const visibility = this.determineVisibility(activity);
        const isPublicActivity = visibility === 'public' || visibility === 'unlisted';
        const searchConsent = await this.buildSearchConsent(ctx, activity, actorUri);
        const event = await this.buildCommittedEvent(ctx, {
          activity,
          actorUri,
          deliveryTargets: [],
          visibility,
          isPublicActivity,
          searchConsent,
          // SemApps emits outbox.posted from the outbox.post context, so the caller's meta reaches this handler.
          bridge: bridgeForPostedActivity(ctx.meta, activity)
        });
        ctx.emit('outbox.event.ready', event);
        await this.deliverObservationToSidecar(event);
      }
    },
    'activitypub.outbox.remote-delivery.handoff-queued': {
      async handler(this: EmitterServiceThis, ctx: EmitterContext) {
        if (this.settings.remoteDeliveryMode !== 'external') return;
        const { activity, deliveryPlan } = ctx.params;
        if (!validateDeliveryPlanV1(deliveryPlan)) throw new Error('Refusing invalid ap.delivery-plan.v1 payload');
        if (deliveryPlan.activityId !== (activity.id || activity['@id'])) {
          throw new Error('Delivery Plan activityId does not match emitted Activity');
        }
        const actorUri = deliveryPlan.actorUri;
        const visibility = deliveryPlan.meta.visibility;
        const isPublicActivity = deliveryPlan.meta.isPublicActivity;
        const searchConsent = await this.buildSearchConsent(ctx, activity, actorUri);
        const deliveryTargets = deliveryPlan.remoteRecipients.map(target => ({
          targetDomain: target.targetDomain,
          inboxUrl: target.inboxUrl,
          ...(target.sharedInboxUrl ? { sharedInboxUrl: target.sharedInboxUrl } : {})
        }));
        const event = await this.buildCommittedEvent(ctx, {
          activity,
          actorUri,
          deliveryTargets,
          visibility,
          isPublicActivity,
          searchConsent,
          deliveryPlanIntentId: deliveryPlan.intentId,
          bridge: bridgeForPostedActivity(ctx.meta, activity)
        });
        ctx.emit('outbox.event.ready', event);
      }
    }
  },
  methods: {
    async buildCommittedEvent(
      this: EmitterServiceThis,
      ctx: EmitterContext,
      { activity, actorUri, deliveryTargets, visibility, isPublicActivity, searchConsent, deliveryPlanIntentId, bridge }: CommittedEventInput
    ): Promise<CommittedEvent> {
      const objectId = this.extractObjectId(activity);
      if (EMBED_SELF_ACTOR) {
        activity = await embedSelfActor(activity, actorUri, typeof ctx?.call === 'function' ? ctx.call.bind(ctx) : undefined);
      }
      return {
        schema: 'ap.outbox.committed.v1',
        eventId: ulid(),
        timestamp: new Date().toISOString(),
        actorUri,
        podDataset: ctx.meta?.podDataset,
        activityId: activity.id || activity['@id'],
        objectId,
        activityType: activity.type || activity['@type'],
        activity,
        deliveryTargets,
        meta: {
          isPublicActivity,
          isPublicIndexable: visibility === 'public' && searchConsent.isPublic &&
            searchConsent.explicitlySet && searchConsent.policyOptOut !== true,
          isDeleteOrTombstone: this.isDeleteOrTombstone(activity),
          visibility,
          searchConsent,
          hashtags: this.extractMetadataHashtags(activity),
          ...(deliveryPlanIntentId ? { deliveryPlanIntentId } : {})
        },
        ...(bridge ? { bridge } : {})
      };
    },
    async deliverObservationToSidecar(this: EmitterServiceThis, event: CommittedEvent) {
      // The bridge metadata goes top-level (the sidecar's ActivityPub source events read `bridge`) and also in
      // meta, which the sidecar carries unchanged through its outbox intent queue into the Stream1 event.
      const payload = {
        actorUri: event.actorUri,
        activityId: event.activityId,
        activity: event.activity,
        meta: event.bridge ? { ...event.meta, protocolBridge: event.bridge } : event.meta,
        ...(event.bridge ? { bridge: event.bridge } : {})
      };
      const expectedIntentId = `apdm-observation:${event.eventId}`;
      try {
        await retryWithBackoff(async () => {
          const headers = {
            'Content-Type': 'application/json',
            'X-Event-Id': event.eventId,
            'X-Event-Schema': event.schema,
            Authorization: `Bearer ${this.settings.sidecarToken}`
          };
          const response = await fetch(this.settings.sidecarObservationWebhookUrl, {
            method: 'POST',
            headers,
            body: JSON.stringify(payload),
            signal: AbortSignal.timeout(this.settings.observationWebhookTimeoutMs)
          });
          if (response.status !== 202) {
            const error: WebhookError = new Error(`Sidecar observation webhook returned ${response.status}; expected durable 202 acceptance`);
            error.retryable = response.status === 429 || response.status >= 500;
            throw error;
          }
          let acknowledgement: { accepted?: unknown; intentId?: unknown; jobCount?: unknown; observationOnly?: unknown } | null;
          try {
            acknowledgement = (await response.json()) as typeof acknowledgement;
          } catch {
            const error: WebhookError = new Error('Sidecar observation webhook returned an invalid acknowledgement body');
            error.retryable = true;
            throw error;
          }
          if (
            !acknowledgement ||
            acknowledgement.accepted !== true ||
            acknowledgement.intentId !== expectedIntentId ||
            acknowledgement.jobCount !== 0 ||
            acknowledgement.observationOnly !== true
          ) {
            const error: WebhookError = new Error('Sidecar observation webhook acknowledgement did not confirm the exact durable zero-target observation intent');
            error.retryable = true;
            throw error;
          }
        }, {
          maxRetries: Math.max(0, this.settings.observationWebhookRetries - 1),
          baseDelayMs: 250,
          maxDelayMs: 5000,
          retryIf: (error: unknown) => (error as WebhookError).retryable !== false
        });
      } catch (error) {
        this.logger.error('Failed to deliver native observation to sidecar after retries', {
          eventId: event.eventId,
          activityId: event.activityId,
          error: (error as Error).message
        });
      }
    },
    extractObjectId(activity: Activity) {
      const object = activity.object as string | Activity | null | undefined;
      if (!object) return null;
      if (typeof object === 'string') return object;
      return object.id || object['@id'] || null;
    },
    isDeleteOrTombstone(activity: Activity) {
      const type = activity.type || activity['@type'];
      return type === 'Delete' || type === 'Tombstone' || (type === 'Undo' && (activity.object as Activity | undefined)?.type === 'Announce');
    },
    determineVisibility(activity: Activity) {
      const publicAddress = 'https://www.w3.org/ns/activitystreams#Public';
      const to = Array.isArray(activity.to) ? activity.to : [activity.to];
      const cc = Array.isArray(activity.cc) ? activity.cc : [activity.cc];
      if (to.includes(publicAddress) || to.includes('as:Public')) return 'public';
      if (cc.includes(publicAddress) || cc.includes('as:Public')) return 'unlisted';
      if (to.some(r => (r as string | null | undefined)?.endsWith('/followers'))) return 'followers';
      return 'direct';
    },
    async buildSearchConsent(this: EmitterServiceThis, ctx: EmitterContext, activity: Activity, actorUri: string | null) {
      const obj = activity.object && typeof activity.object === 'object' ? activity.object : activity;
      if (!actorUri || typeof ctx.call !== 'function') {
        return resolvePublicSearchConsent(obj, { attributedToActor: null, localActor: true });
      }
      // Local profile consent must come from the exact provider actor. Ordinary delivery is independent.
      const { actor, unavailable } = await readSearchConsentActor(
        (action, params, options) => ctx.call(action, params, options),
        actorUri,
        error =>
          this.logger.warn('Failed to resolve actor search consent for outbox event', {
            actorUri,
            error: (error as Error).message
          }),
        BACKGROUND_ATTEMPT_TIMEOUT_MS
      );
      return resolvePublicSearchConsent(obj, { attributedToActor: actor, localActor: true, actorUnavailable: unavailable });
    },
    extractMetadataHashtags(activity: Activity) {
      const obj = (activity.object && typeof activity.object === 'object' ? activity.object : activity) as Activity;
      return extractHashtagsFromText(obj.content || '');
    }
  }
};

// Moleculer's service loader reads the default export.
export default OutboxEmitterService;
