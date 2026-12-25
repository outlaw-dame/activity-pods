import { MIME_TYPES } from '@semapps/mime-types';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import {
  DELIVERY_PLAN_SCHEMA,
  computeDeliveryPlanIntentId,
  determineActivityVisibility,
  getExplicitConcreteRecipientUris,
  hasSenderFollowersAudience,
  isActorFollowersAddress,
  normalizeDeliveryTargetDomain,
  parseDeliveryEndpointUrl,
  sanitizeDeliveryActivity,
  validateDeliveryPlanV1
} from './activitypub-delivery-plan.mts';
import { toFederationWireActivity } from './activitypub-federation-wire.mts';
import { resolvePublicSearchConsent } from './search-consent.mts';
import { readSearchConsentActor } from './search-consent-actor.mts';
import type { ConsentActorLookup } from './search-consent-actor.mts';
import { embedSelfActor } from './embed-self-actor.mts';

// An actor's Update of itself goes out with the public actor embedded (off switch: SEMAPPS_ACTOR_PROFILE_UPDATE=false).
const EMBED_SELF_ACTOR = process.env.SEMAPPS_ACTOR_PROFILE_UPDATE !== 'false';
import type {
  DeliveryPlanV1,
  DeliveryVisibility,
  LocalDeliveryTarget,
  RemoteDeliveryTarget
} from './activitypub-delivery-plan.mts';

type JsonObject = Record<string, unknown>;
/** The part of a Moleculer context the planner uses. */
export interface PlannerContext {
  call(action: string, params?: object, options?: object): Promise<unknown> | unknown;
}
export type LocalCollection = 'followers' | 'inbox' | 'outbox';
export interface LocalCollectionInput {
  actorUri: unknown;
  dataset: unknown;
  collection: unknown;
}
export interface DeliveryIntentInput {
  activityId: unknown;
  actorUri: unknown;
  localRecipientUris?: unknown[];
  remoteRecipientUris?: unknown[];
}
export interface BuildDeliveryPlanOptions {
  activity: unknown;
  localRecipientUris?: unknown[];
  remoteRecipientUris?: unknown[];
  localRecipientAccounts?: unknown;
  localDeliveryTargets?: unknown;
  remoteDeliveryTargets?: unknown;
  podProvider?: unknown;
  concurrency?: number;
  /** Only fresh committed outbox plans capture provider consent. */
  captureSearchConsent?: boolean;
}
interface LocalAccount {
  username?: unknown;
  dataset?: unknown;
}

export const DEFAULT_TARGET_RESOLUTION_CONCURRENCY = 10;
export const DEFAULT_LOCAL_TARGET_CACHE_MAX_ENTRIES = 4096;
export const DEFAULT_REMOTE_TARGET_CACHE_MAX_ENTRIES = 4096;
const LOCAL_COLLECTION_QUERIES = Object.freeze({
  followers: Object.freeze({
    prefix: 'PREFIX as: <https://www.w3.org/ns/activitystreams#>',
    predicate: 'as:followers'
  }),
  inbox: Object.freeze({
    prefix: 'PREFIX ldp: <http://www.w3.org/ns/ldp#>',
    predicate: 'ldp:inbox'
  }),
  outbox: Object.freeze({
    prefix: 'PREFIX as: <https://www.w3.org/ns/activitystreams#>',
    predicate: 'as:outbox'
  })
});

export function normalizeActorUri(value: unknown): unknown {
  if (typeof value === 'string' && value.length > 0) return value;
  if (value && typeof value === 'object') return (value as JsonObject).id || (value as JsonObject)['@id'] || null;
  return null;
}

function normalizeAddress(value: unknown): unknown {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object' && !Array.isArray(value)) return (value as JsonObject).id || (value as JsonObject)['@id'] || null;
  return null;
}

export function addressValues(value: unknown): string[] {
  const values: unknown[] = Array.isArray(value) ? value : [value];
  return values.map(normalizeAddress).filter((item): item is string => typeof item === 'string');
}

export function isFollowersCollectionUri(value: unknown): boolean {
  if (typeof value !== 'string' || value.length === 0) return false;
  try {
    return new URL(value).pathname.replace(/\/+$/u, '').endsWith('/followers');
  } catch {
    return false;
  }
}

export function determineVisibility(activity: unknown): DeliveryVisibility {
  return determineActivityVisibility(activity);
}

export async function mapWithConcurrency<Item, Result>(items: readonly Item[], concurrency: number | undefined,
  mapper: (item: Item, index: number) => Promise<Result> | Result): Promise<Result[]> {
  const normalizedConcurrency = Math.max(1, Math.floor(concurrency || 1));
  const output = new Array<Result>(items.length);
  let nextIndex = 0;

  async function worker(): Promise<void> {
    while (true) {
      const index = nextIndex;
      nextIndex += 1;
      if (index >= items.length) return;
      output[index] = await mapper(items[index]!, index);
    }
  }

  const workerCount = Math.min(normalizedConcurrency, Math.max(items.length, 1));
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return output;
}

export function createDeliveryIntentId({ activityId, actorUri, localRecipientUris, remoteRecipientUris }: DeliveryIntentInput): string {
  return computeDeliveryPlanIntentId({ activityId, actorUri, localRecipientUris, remoteRecipientUris });
}

export async function resolveLocalActorCollectionUri(ctx: PlannerContext, { actorUri, dataset, collection }: LocalCollectionInput): Promise<string> {
  if (typeof actorUri !== 'string' || actorUri.length === 0) {
    throw new Error(`Local ${collection || 'collection'} resolution requires an actor URI`);
  }
  if (typeof dataset !== 'string' || dataset.length === 0) {
    throw new Error(`Local ${collection || 'collection'} resolution requires a dataset for ${actorUri}`);
  }
  if (!Object.prototype.hasOwnProperty.call(LOCAL_COLLECTION_QUERIES, collection as PropertyKey)) {
    throw new Error(`Unsupported local ActivityPub collection predicate ${collection}`);
  }
  const querySpec = LOCAL_COLLECTION_QUERIES[collection as LocalCollection];

  const bindingName = `${collection as LocalCollection}Uri`;
  const actorIri: unknown = sanitizeSparqlQuery`<${actorUri}>`;
  const query = `
    ${querySpec.prefix}
    SELECT DISTINCT ?${bindingName}
    WHERE {
      ${actorIri} ${querySpec.predicate} ?${bindingName} .
    }
    LIMIT 2
  `;
  const rows = await ctx.call('triplestore.query', {
    query,
    accept: MIME_TYPES.SPARQL_JSON,
    dataset,
    webId: 'system'
  });
  const collectionUris = (Array.isArray(rows) ? rows : [])
    .map((row: Record<string, { value?: unknown } | undefined> | null | undefined) => row?.[bindingName]?.value)
    .filter((value): value is string => typeof value === 'string' && value.length > 0);

  if (collectionUris.length !== 1) {
    throw new Error(
      collectionUris.length === 0
        ? `Unable to resolve safe local ${collection} for ${actorUri}`
        : `Unable to resolve unambiguous local ${collection} for ${actorUri}`
    );
  }

  const collectionUri = collectionUris[0]!;
  if (!parseDeliveryEndpointUrl(collectionUri)) {
    throw new Error(`Unable to resolve safe local ${collection} for ${actorUri}`);
  }
  return collectionUri;
}

export async function resolveLocalFollowersUri(ctx: PlannerContext, actorUri: unknown, dataset: unknown): Promise<string> {
  return resolveLocalActorCollectionUri(ctx, { actorUri, dataset, collection: 'followers' });
}

export async function resolveLocalInboxUri(ctx: PlannerContext, actorUri: unknown, dataset: unknown): Promise<string> {
  return resolveLocalActorCollectionUri(ctx, { actorUri, dataset, collection: 'inbox' });
}

export async function resolveLocalOutboxUri(ctx: PlannerContext, actorUri: unknown, dataset: unknown): Promise<string> {
  return resolveLocalActorCollectionUri(ctx, { actorUri, dataset, collection: 'outbox' });
}

export function localDatasetForAccount(actorUri: unknown, podProvider: unknown, accountInput: unknown): string {
  const account = accountInput as LocalAccount | null | undefined;
  if (!account) throw new Error(`Unable to resolve local ActivityPub account for ${actorUri}`);
  const dataset = podProvider ? account.username : account.username || account.dataset;
  if (typeof dataset !== 'string' || dataset.length === 0) {
    throw new Error(`Unable to resolve local dataset for ${actorUri}`);
  }
  return dataset;
}

export function normalizeLocalDeliveryTarget(actorUri: string, dataset: string, targetInput: unknown): LocalDeliveryTarget {
  const target = targetInput as JsonObject | null | undefined;
  if (
    !target ||
    typeof target !== 'object' ||
    Array.isArray(target) ||
    target.actorUri !== actorUri ||
    target.dataset !== dataset
  ) {
    throw new Error(`Cached local delivery target does not match ${actorUri} in dataset ${dataset}`);
  }
  if (typeof target.inboxUri !== 'string' || !parseDeliveryEndpointUrl(target.inboxUri)) {
    throw new Error(`Cached local delivery target has invalid inbox for ${actorUri}`);
  }
  return { actorUri, dataset, inboxUri: target.inboxUri };
}

export async function resolveLocalDeliveryTarget(ctx: PlannerContext, actorUri: string, podProvider: unknown, preResolvedAccount?: unknown): Promise<LocalDeliveryTarget> {
  const account =
    preResolvedAccount === undefined
      ? await ctx.call('auth.account.findByWebId', { webId: actorUri })
      : preResolvedAccount;
  const dataset = localDatasetForAccount(actorUri, podProvider, account);
  const inboxUri = await resolveLocalInboxUri(ctx, actorUri, dataset);
  return { actorUri, dataset, inboxUri };
}

export async function resolveLocalDeliveryTargetWithCache(
  ctx: PlannerContext,
  actorUri: string,
  podProvider: unknown,
  preResolvedAccount: unknown,
  localDeliveryTargets: unknown,
  maxEntries: unknown = DEFAULT_LOCAL_TARGET_CACHE_MAX_ENTRIES
): Promise<LocalDeliveryTarget> {
  const account =
    preResolvedAccount === undefined
      ? await ctx.call('auth.account.findByWebId', { webId: actorUri })
      : preResolvedAccount;
  const dataset = localDatasetForAccount(actorUri, podProvider, account);

  if (localDeliveryTargets instanceof Map && localDeliveryTargets.has(actorUri)) {
    try {
      return normalizeLocalDeliveryTarget(actorUri, dataset, localDeliveryTargets.get(actorUri));
    } catch {
      localDeliveryTargets.delete(actorUri);
    }
  }

  const inboxUri = await resolveLocalInboxUri(ctx, actorUri, dataset);
  const target = { actorUri, dataset, inboxUri };
  if (localDeliveryTargets instanceof Map) {
    const boundedMaxEntries = Math.max(0, Math.floor(Number(maxEntries) || 0));
    if (localDeliveryTargets.size < boundedMaxEntries) {
      localDeliveryTargets.set(actorUri, Object.freeze({ ...target }));
    }
  }
  return target;
}

function parseRemoteDeliveryUrl(value: unknown, actorUri: string, label: string): URL {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`Unable to resolve remote ${label} for ${actorUri}`);
  }
  const parsed = parseDeliveryEndpointUrl(value);
  if (!parsed) {
    throw new Error(`Resolved invalid remote ${label} URL for ${actorUri}`);
  }
  return parsed;
}

export function normalizeRemoteDeliveryTarget(actorUri: string, targetInput: unknown): RemoteDeliveryTarget {
  const target = targetInput as JsonObject | null | undefined;
  if (!target || typeof target !== 'object' || Array.isArray(target) || target.actorUri !== actorUri) {
    throw new Error(`Cached remote delivery target does not match ${actorUri}`);
  }

  const inbox = parseRemoteDeliveryUrl(target.inboxUrl, actorUri, 'inbox');
  const rawSharedInboxUrl = target.sharedInboxUrl;
  let sharedInboxUrl: string | undefined;
  let deliveryUrl = inbox;
  if (rawSharedInboxUrl !== undefined && rawSharedInboxUrl !== null && rawSharedInboxUrl !== '') {
    const sharedInbox = parseRemoteDeliveryUrl(rawSharedInboxUrl, actorUri, 'shared inbox');
    sharedInboxUrl = sharedInbox.toString();
    deliveryUrl = sharedInbox;
  }

  const targetDomain = normalizeDeliveryTargetDomain(deliveryUrl.hostname);
  if (!targetDomain) {
    throw new Error(`Resolved invalid remote delivery hostname for ${actorUri}`);
  }

  return {
    actorUri,
    inboxUrl: inbox.toString(),
    ...(sharedInboxUrl ? { sharedInboxUrl } : {}),
    targetDomain
  };
}

// Remote actor documents are fetched on behalf of the sending actor, so the fetch can be signed:
// servers with authorized fetch (GoToSocial, Bonfire) refuse unsigned actor GETs.
function remoteFetchAuthority(signingActorUri: unknown): string {
  return typeof signingActorUri === 'string' && /^https?:\/\//u.test(signingActorUri) ? signingActorUri : 'system';
}

export async function resolveRemoteDeliveryTarget(
  ctx: PlannerContext,
  actorUri: string,
  signingActorUri?: unknown
): Promise<RemoteDeliveryTarget> {
  const actor = await ctx.call('activitypub.actor.get', { actorUri, webId: remoteFetchAuthority(signingActorUri) }) as
    { inbox?: unknown; endpoints?: { sharedInbox?: unknown } } | null | undefined;
  return normalizeRemoteDeliveryTarget(actorUri, {
    actorUri,
    inboxUrl: actor && actor.inbox,
    sharedInboxUrl: actor?.endpoints?.sharedInbox
  });
}

export async function resolveRemoteDeliveryTargetWithCache(
  ctx: PlannerContext,
  actorUri: string,
  remoteDeliveryTargets: unknown,
  maxEntries: unknown = DEFAULT_REMOTE_TARGET_CACHE_MAX_ENTRIES,
  signingActorUri?: unknown
): Promise<RemoteDeliveryTarget> {
  if (!(remoteDeliveryTargets instanceof Map)) return resolveRemoteDeliveryTarget(ctx, actorUri, signingActorUri);

  if (remoteDeliveryTargets.has(actorUri)) {
    try {
      return normalizeRemoteDeliveryTarget(actorUri, remoteDeliveryTargets.get(actorUri));
    } catch {
      remoteDeliveryTargets.delete(actorUri);
    }
  }

  const target = await resolveRemoteDeliveryTarget(ctx, actorUri, signingActorUri);
  const boundedMaxEntries = Math.max(0, Math.floor(Number(maxEntries) || 0));
  if (remoteDeliveryTargets.size < boundedMaxEntries) {
    remoteDeliveryTargets.set(actorUri, Object.freeze({ ...target }));
  }
  return target;
}

export function assertConcreteRecipientUris(recipientUris: readonly unknown[], classification: string, actorUri: unknown): void {
  const followersCollection = recipientUris.find(uri => isActorFollowersAddress(uri, actorUri));
  if (followersCollection) {
    throw new Error(
      `ActivityPub Delivery Plan received unresolved ${classification} followers collection ${followersCollection}`
    );
  }
}

export function assertSourceRecipientCoverage(activity: unknown, localRecipientUris: readonly unknown[], remoteRecipientUris: readonly unknown[]): void {
  if (hasSenderFollowersAudience(activity)) {
    throw new Error(
      'ActivityPub Delivery Plan cannot safely infer sender followers from the audience field; authoritative audience expansion is required before external delivery'
    );
  }

  const plannedRecipients = new Set([...localRecipientUris, ...remoteRecipientUris]);
  const omittedRecipient = getExplicitConcreteRecipientUris(activity).find(uri => !plannedRecipients.has(uri));
  if (omittedRecipient) {
    throw new Error(`ActivityPub Delivery Plan omitted explicitly addressed recipient ${omittedRecipient}`);
  }
}

/** Attach a consent observation to a newly committed local content plan.
 * If the bounded provider actor lookup keeps failing, consent is marked
 * unresolved: nothing new is indexed and nothing indexed is removed.
 * Federation and Stream1 observation go on. Never derive a new grant from a
 * historical/reconstructed Delivery Plan. */
async function captureCommittedSearchConsent(
  ctx: PlannerContext, activity: unknown, actorUri: string, visibility: DeliveryVisibility
): Promise<Pick<DeliveryPlanV1['meta'], 'searchConsent' | 'isPublicIndexable'>> {
  if (visibility !== 'public' || !activity || typeof activity !== 'object' || Array.isArray(activity)) return {};
  const node = activity as JsonObject;
  const type = node.type ?? node['@type'];
  if (type !== 'Create' && type !== 'Update') return {};
  const obj = node.object;
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return {};
  const object = obj as JsonObject;
  if (!['Note', 'Article', 'Page'].includes(String(object.type ?? object['@type']))) return {};
  // Only a locally committed author's own content can carry a positive
  // provider consent observation; do not infer an author from recipients.
  const attributedTo = object.attributedTo;
  const author = normalizeActorUri(Array.isArray(attributedTo) && attributedTo.length === 1 ? attributedTo[0] : attributedTo);
  let lookup: ConsentActorLookup = { actor: null, unavailable: false };
  if (author === actorUri && determineActivityVisibility(object) === 'public') {
    // Ordinary delivery is independent of optional public-index consent.
    lookup = await readSearchConsentActor(
      (action, params, options) => ctx.call(action, params, options),
      actorUri,
      error =>
        console.warn('[delivery-plan] Author profile unavailable; search consent unknown', {
          actorUri,
          error: error instanceof Error ? error.message : String(error)
        })
    );
  }
  const consent = resolvePublicSearchConsent(object, {
    attributedToActor: lookup.actor,
    localActor: true,
    actorUnavailable: lookup.unavailable
  });
  return {
    searchConsent: { ...consent },
    isPublicIndexable: consent.isPublic && consent.explicitlySet && consent.policyOptOut !== true
  };
}

export async function buildDeliveryPlanV1(
  ctx: PlannerContext,
  {
    activity,
    localRecipientUris = [],
    remoteRecipientUris = [],
    localRecipientAccounts,
    localDeliveryTargets,
    remoteDeliveryTargets,
    podProvider = true,
    concurrency = DEFAULT_TARGET_RESOLUTION_CONCURRENCY,
    captureSearchConsent = false
  }: BuildDeliveryPlanOptions
): Promise<DeliveryPlanV1> {
  const actorUri = normalizeActorUri((activity as JsonObject | null | undefined)?.actor);
  const activityId = (activity as JsonObject | null | undefined)?.id || (activity as JsonObject | null | undefined)?.['@id'];
  if (!actorUri || typeof activityId !== 'string' || activityId.length === 0) {
    throw new Error('ActivityPub Delivery Plan requires concrete actorUri and activityId');
  }

  const uniqueLocalUris = [...new Set(localRecipientUris.filter((value): value is string => typeof value === 'string'))];
  const uniqueRemoteUris = [...new Set(remoteRecipientUris.filter((value): value is string => typeof value === 'string'))];
  assertConcreteRecipientUris(uniqueLocalUris, 'local', actorUri);
  assertConcreteRecipientUris(uniqueRemoteUris, 'remote', actorUri);

  const localSet = new Set(uniqueLocalUris);
  const overlappingRecipient = uniqueRemoteUris.find(uri => localSet.has(uri));
  if (overlappingRecipient) {
    throw new Error(`ActivityPub Delivery Plan recipient cannot be both local and remote: ${overlappingRecipient}`);
  }
  assertSourceRecipientCoverage(activity, uniqueLocalUris, uniqueRemoteUris);

  const taggedTargets = [
    ...uniqueLocalUris.map(actor => ({ classification: 'local' as const, actor })),
    ...uniqueRemoteUris.map(actor => ({ classification: 'remote' as const, actor }))
  ];
  const resolvedTargets = await mapWithConcurrency(taggedTargets, concurrency, async (target): Promise<{
    classification: 'local' | 'remote'; value: LocalDeliveryTarget | RemoteDeliveryTarget;
  }> => ({
    classification: target.classification,
    value:
      target.classification === 'local'
        ? await resolveLocalDeliveryTargetWithCache(
            ctx,
            target.actor,
            podProvider,
            localRecipientAccounts instanceof Map && localRecipientAccounts.has(target.actor)
              ? localRecipientAccounts.get(target.actor)
              : undefined,
            localDeliveryTargets
          )
        : await resolveRemoteDeliveryTargetWithCache(
            ctx,
            target.actor,
            remoteDeliveryTargets,
            DEFAULT_REMOTE_TARGET_CACHE_MAX_ENTRIES,
            actorUri
          )
  }));
  const localRecipients = resolvedTargets
    .filter(target => target.classification === 'local')
    .map(target => target.value as LocalDeliveryTarget);
  const remoteRecipients = resolvedTargets
    .filter(target => target.classification === 'remote')
    .map(target => target.value as RemoteDeliveryTarget);

  const visibility = determineVisibility(activity);
  const wireSource = EMBED_SELF_ACTOR
    ? await embedSelfActor(activity as JsonObject, actorUri as string, (action, params) => Promise.resolve(ctx.call(action, params)))
    : activity;
  const deliveryActivity = toFederationWireActivity(sanitizeDeliveryActivity(wireSource));
  const plan: DeliveryPlanV1 = {
    schema: DELIVERY_PLAN_SCHEMA,
    intentId: createDeliveryIntentId({
      activityId,
      actorUri,
      localRecipientUris: uniqueLocalUris,
      remoteRecipientUris: uniqueRemoteUris
    }),
    activityId,
    actorUri: actorUri as string,
    activity: deliveryActivity as JsonObject,
    localRecipients,
    remoteRecipients,
    meta: {
      visibility,
      isPublicActivity: visibility === 'public' || visibility === 'unlisted',
      ...(captureSearchConsent === true
        ? await captureCommittedSearchConsent(ctx, deliveryActivity, actorUri as string, visibility)
        : {})
    }
  };

  if (!validateDeliveryPlanV1(plan)) {
    throw new Error(`Generated invalid ${DELIVERY_PLAN_SCHEMA} payload for ${activityId}`);
  }

  return plan;
}
