import { startBullAgeRetention } from './bull-age-retention.mts';
import type {
  BullAgeRetention,
  BullAgeRetentionOptions,
  RetentionLogger,
  RetentionQueue
} from './bull-age-retention.mts';
import { MAX_AUTOMATIC_RECONCILIATION_LOOKBACK_MS } from './activitypub-delivery-reconciliation-policy.mts';

export interface DeliveryHandoffSettings {
  remoteDeliveryMode?: unknown;
  queueServiceUrl?: unknown;
  deliveryHandoffUrl?: unknown;
  deliveryHandoffToken?: unknown;
  deliveryHandoffTimeoutMs?: unknown;
}

/** Settings once assertDurableHandoffConfigured() has accepted them. */
interface CheckedHandoffSettings {
  deliveryHandoffUrl: string;
  deliveryHandoffToken: string;
  deliveryHandoffTimeoutMs: number;
}

export interface DeliveryPlanTarget {
  inboxUrl: unknown;
  sharedInboxUrl?: unknown;
  targetDomain: unknown;
}

export interface DeliveryPlan {
  schema?: unknown;
  intentId: string;
  actorUri?: unknown;
  activityId?: unknown;
  activity?: unknown;
  remoteRecipients: DeliveryPlanTarget[];
  meta?: Record<string, unknown>;
}

export interface SidecarOutboxPayload {
  actorUri: unknown;
  activityId: unknown;
  activity: unknown;
  remoteTargets: (Record<string, unknown> & { apdmAuthority: { schema: unknown; intentId: string } })[];
  meta: Record<string, unknown>;
}

export interface DeliveryHandoffQueueOptions {
  attempts?: number;
  backoff?: { type: string; delay: number };
}

export interface HandoffService {
  settings?: DeliveryHandoffSettings | null;
  createJob(
    queue: string,
    name: string,
    data: { deliveryPlan: DeliveryPlan },
    options: Record<string, unknown>
  ): unknown;
}

export interface HandoffJob {
  data?: { deliveryPlan?: DeliveryPlan | null } | null;
  progress?: unknown;
}

export interface HandoffAcceptance {
  status: 'accepted';
  deliveryPlanIntentId: string;
  sidecarIntentId: string;
  jobCount: unknown;
}

type FetchLike = (
  url: string,
  init: { method: string; headers: Record<string, string>; body: string; signal: AbortSignal }
) => Promise<{ status: number; json(): Promise<unknown> }>;

export interface RetentionService {
  getQueue(name: string): RetentionQueue;
  logger?: RetentionLogger | null;
}

export const DELIVERY_HANDOFF_QUEUE = 'deliveryHandoff';
export const DELIVERY_HANDOFF_JOB_NAME = 'apdm-delivery-handoff-v1';

export const DELIVERY_HANDOFF_QUEUE_OPTIONS: DeliveryHandoffQueueOptions =
  process.env.NODE_ENV === 'test'
    ? {}
    : {
        // No removeOnComplete here on purpose. Bull 3 (moleculer-bull 0.2) ignored the
        // old { age: 259200 } object, so every job stayed in Redis forever. A count
        // limit would be wrong too: the reconciler re-enqueues Delivery Plans inside
        // its lookback window (up to 48 h) and relies on the completed job with the
        // same jobId to drop the duplicate. Completed and failed jobs are removed by
        // age instead, by startDeliveryHandoffRetention below (72 h / 7 days).
        attempts: 12,
        backoff: { type: 'exponential', delay: 30000 }
      };

export function parseConfiguredHandoffUrl(value: unknown): URL | null {
  if (typeof value !== 'string' || value.length === 0 || value !== value.trim() || value.includes('#')) return null;
  try {
    const parsed = new URL(value);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function assertExternalHandoffAuthority(settings: DeliveryHandoffSettings | null | undefined): void {
  const mode = String(settings?.remoteDeliveryMode || 'native')
    .trim()
    .toLowerCase();
  if (mode !== 'external') {
    throw new Error('APDM durable sidecar handoff requires external remote delivery authority');
  }
}

export function assertDurableHandoffConfigured(
  settings: DeliveryHandoffSettings | null | undefined
): asserts settings is DeliveryHandoffSettings & CheckedHandoffSettings {
  assertExternalHandoffAuthority(settings);
  if (!settings || typeof settings.queueServiceUrl !== 'string' || settings.queueServiceUrl.trim().length === 0) {
    throw new Error('APDM external delivery requires SEMAPPS_QUEUE_SERVICE_URL for durable handoff');
  }
  if (!parseConfiguredHandoffUrl(settings.deliveryHandoffUrl)) {
    throw new Error(
      'APDM sidecar durable outbox handoff URL must be an exact credential-free HTTP(S) URL without fragments or whitespace padding'
    );
  }
  if (
    typeof settings.deliveryHandoffToken !== 'string' ||
    settings.deliveryHandoffToken.length === 0 ||
    settings.deliveryHandoffToken !== settings.deliveryHandoffToken.trim()
  ) {
    throw new Error(
      'APDM external delivery requires a nonblank unpadded SIDECAR_TOKEN for authenticated durable handoff'
    );
  }
  if (
    !Number.isInteger(settings.deliveryHandoffTimeoutMs) ||
    (settings.deliveryHandoffTimeoutMs as number) < 100 ||
    (settings.deliveryHandoffTimeoutMs as number) > 60000
  ) {
    throw new Error('APDM durable handoff timeout must be an integer between 100 and 60000 milliseconds');
  }
}

export function toSidecarOutboxPayload(deliveryPlan: DeliveryPlan): SidecarOutboxPayload {
  const apdmAuthority = {
    schema: deliveryPlan.schema,
    intentId: deliveryPlan.intentId
  };

  return {
    actorUri: deliveryPlan.actorUri,
    activityId: deliveryPlan.activityId,
    activity: deliveryPlan.activity,
    remoteTargets: deliveryPlan.remoteRecipients.map(target => ({
      inboxUrl: target.inboxUrl,
      ...(target.sharedInboxUrl ? { sharedInboxUrl: target.sharedInboxUrl } : {}),
      targetDomain: target.targetDomain,
      // Phase 6 wire proof: the sidecar target normalizer rejects legacy raw
      // routing submissions that do not carry one consistent Delivery Plan
      // authority marker across every target. This is transport metadata only;
      // it is not added to ap.delivery-plan.v1 itself.
      apdmAuthority
    })),
    meta: {
      ...deliveryPlan.meta,
      deliveryPlanIntentId: deliveryPlan.intentId,
      deliveryPlanSchema: deliveryPlan.schema
    }
  };
}

export async function enqueueDeliveryHandoff(service: HandoffService, deliveryPlan: DeliveryPlan): Promise<string> {
  assertDurableHandoffConfigured(service.settings);
  if (!deliveryPlan || typeof deliveryPlan.intentId !== 'string' || deliveryPlan.intentId.length === 0) {
    throw new Error('Durable ActivityPub handoff requires a Delivery Plan intentId');
  }

  // moleculer-bull createJob(queue, name, data, opts) passes the second
  // argument to Bull as the job *name*. Dedupe/uniqueness is controlled by
  // opts.jobId, so the deterministic Delivery Plan ID must live there.
  const options = {
    ...DELIVERY_HANDOFF_QUEUE_OPTIONS,
    jobId: deliveryPlan.intentId
  };
  const result = service.createJob(DELIVERY_HANDOFF_QUEUE, DELIVERY_HANDOFF_JOB_NAME, { deliveryPlan }, options);
  await Promise.resolve(result);
  return deliveryPlan.intentId;
}

export async function processDeliveryHandoffJob(
  service: HandoffService,
  job: HandoffJob | null | undefined,
  fetchImpl: FetchLike = fetch
): Promise<HandoffAcceptance> {
  // Recheck the authority on every execution, not only when the job was
  // created. A one-switch rollback to native must stop stale external queue
  // entries from producing sidecar federation while SemApps native delivery is
  // authoritative.
  assertDurableHandoffConfigured(service.settings);
  const deliveryPlan = job?.data?.deliveryPlan;
  const intentId = deliveryPlan?.intentId;
  if (typeof intentId !== 'string' || intentId.length === 0) {
    throw new Error('Delivery handoff job is missing deliveryPlan.intentId');
  }

  const response = await fetchImpl(service.settings.deliveryHandoffUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${service.settings.deliveryHandoffToken}`,
      'X-APDM-Intent-Id': intentId
    },
    body: JSON.stringify(toSidecarOutboxPayload(deliveryPlan as DeliveryPlan)),
    signal: AbortSignal.timeout(service.settings.deliveryHandoffTimeoutMs)
  });

  if (response.status !== 202) {
    throw new Error(`Sidecar durable outbox handoff returned ${response.status}; expected durable 202 acceptance`);
  }

  let acknowledgement: { accepted?: unknown; intentId?: unknown; jobCount?: unknown } | null;
  try {
    acknowledgement = (await response.json()) as typeof acknowledgement;
  } catch {
    throw new Error('Sidecar durable outbox handoff returned an invalid acknowledgement body');
  }

  if (!acknowledgement || acknowledgement.accepted !== true || typeof acknowledgement.intentId !== 'string') {
    throw new Error('Sidecar durable outbox handoff acknowledgement did not confirm Redis acceptance');
  }
  if (acknowledgement.intentId !== intentId) {
    throw new Error(
      'Sidecar durable outbox handoff acknowledgement intentId does not match the Delivery Plan intentId'
    );
  }

  if (typeof (job as HandoffJob).progress === 'function')
    (job as { progress: (value: number) => unknown }).progress(100);
  return {
    status: 'accepted',
    deliveryPlanIntentId: intentId,
    sidecarIntentId: acknowledgement.intentId,
    jobCount: acknowledgement.jobCount
  };
}

// Completed handoff jobs deduplicate reconciler re-enqueues by jobId, so they
// must outlive the longest allowed reconciliation lookback (48 h) with margin.
export const DELIVERY_HANDOFF_COMPLETED_RETENTION_MS = 72 * 60 * 60 * 1000;
export const DELIVERY_HANDOFF_FAILED_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;
export const DELIVERY_HANDOFF_RETENTION_INTERVAL_MS = 10 * 60 * 1000;

if (DELIVERY_HANDOFF_COMPLETED_RETENTION_MS <= MAX_AUTOMATIC_RECONCILIATION_LOOKBACK_MS) {
  throw new Error('Delivery handoff completed-job retention must exceed the maximum reconciliation lookback');
}

export function startDeliveryHandoffRetention(
  service: RetentionService,
  options: Partial<BullAgeRetentionOptions> = {}
): BullAgeRetention {
  return startBullAgeRetention({
    getQueue: () => service.getQueue(DELIVERY_HANDOFF_QUEUE),
    completedGraceMs: DELIVERY_HANDOFF_COMPLETED_RETENTION_MS,
    failedGraceMs: DELIVERY_HANDOFF_FAILED_RETENTION_MS,
    intervalMs: DELIVERY_HANDOFF_RETENTION_INTERVAL_MS,
    logger: service.logger,
    ...options
  });
}
