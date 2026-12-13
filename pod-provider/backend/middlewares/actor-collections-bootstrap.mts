/**
 * Attach a new actor's collections in parallel instead of one at a time.
 *
 * SemApps' activitypub.collections-registry creates and attaches an object's registered
 * collections when it gets an actor type, awaiting `createAndAttachCollection` for each
 * collection in turn (inbox, outbox, followers, following, liked and about seven
 * ActivityPods ones). Each one checks the collection, posts it into the collection
 * container and patches the actor. Signup waits on this through
 * activitypub.actor.awaitCreateComplete, which needs inbox, outbox, followers and
 * following. On staging (Dec 13, testr2) the serial chain finished about 33 s after the
 * WebID was created, so signup gave up first.
 *
 * A new account's WebID is created first and then given its ActivityStreams type by
 * activitypub.actor.appendActorData's `ldp.resource.patch`, so it is the registry's
 * `ldp.resource.patched` handler that does this at signup. This middleware replaces the
 * registry's `ldp.resource.created`, `ldp.resource.updated` and `ldp.resource.patched`
 * handlers whenever the new type is an actor type, and leaves every other case to them.
 * It waits once for the collection container (rather than having every collection poll
 * for it), then attaches the collections with bounded concurrency, the four that
 * awaitCreateComplete needs first. Every collection is attempted; if any failed, the first
 * error is rethrown afterwards, as the original handler's would have been. The work each
 * call does is unchanged and additive: the collections are separate resources, and each
 * patch only inserts one triple on the actor.
 *
 * Off switch: ACTOR_PARALLEL_COLLECTIONS=false restores the original handlers.
 * ACTOR_COLLECTIONS_CONCURRENCY sets the bound (default 6, at most 16).
 */
import { eachLimited } from './pod-container-bootstrap.mts';
import { waitForControlledContainer } from '../services/utils/fast-container-wait.mts';

const DEFAULT_CONCURRENCY = 6;
const MAX_CONCURRENCY = 16;
const RDF_TYPE = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type';
const READINESS_COLLECTIONS = ['outbox', 'inbox', 'followers', 'following'];
const HANDLED_EVENTS = new Set(['ldp.resource.created', 'ldp.resource.updated', 'ldp.resource.patched']);

interface CollectionOptions {
  path?: string;
  name?: string;
  attachPredicate?: string;
  [key: string]: unknown;
}
interface Triple {
  predicate?: { value?: string };
  object?: { value?: string };
}
interface EventParams {
  resourceUri: string;
  webId?: string;
  newData?: Record<string, unknown>;
  oldData?: Record<string, unknown>;
  triplesAdded?: Triple[];
}
interface EventContext {
  params: EventParams;
  call(action: string, params: Record<string, unknown>): Promise<unknown>;
}
interface CollectionsRegistryService {
  name?: string;
  logger: { info(...args: unknown[]): void; warn(...args: unknown[]): void };
  getCollectionsByType(types: unknown): CollectionOptions[];
  isActor(types: unknown): boolean;
  hasTypeChanged(oldData: unknown, newData: unknown): boolean;
  actions: {
    createAndAttachCollection(params: Record<string, unknown>, opts: Record<string, unknown>): Promise<unknown>;
  };
}
type EventHandler = (ctx: EventContext) => unknown;
interface Job {
  collection: CollectionOptions;
  webId: string | undefined;
}

/** The local name of an attach predicate: 'as:followers' and '…/activitystreams#followers' both give 'followers'. */
function localName(predicate: unknown): string {
  return String(predicate ?? '').split(/[#:/]/).pop() || '';
}

function readinessRank(collection: CollectionOptions): number {
  const index = READINESS_COLLECTIONS.indexOf(localName(collection.attachPredicate));
  return index === -1 ? READINESS_COLLECTIONS.length : index;
}

/** The collections awaitCreateComplete needs come first, in their own order; the rest keep theirs. */
export function readinessFirst<T extends CollectionOptions>(collections: T[]): T[] {
  return collections
    .map((collection, index) => ({ collection, index }))
    .sort((a, b) => readinessRank(a.collection) - readinessRank(b.collection) || a.index - b.index)
    .map(({ collection }) => collection);
}

/** A whole number between 1 and MAX_CONCURRENCY, or the default. */
export function concurrencyFrom(value: unknown): number {
  const parsed = Math.floor(Number(value));
  if (value === undefined || value === null || value === '' || !Number.isFinite(parsed) || parsed < 1) {
    return DEFAULT_CONCURRENCY;
  }
  return Math.min(MAX_CONCURRENCY, parsed);
}

const typesOf = (data: Record<string, unknown> | undefined) => data?.type ?? data?.['@type'];

/**
 * The collections the registry's handler would create for this event when an actor type is
 * involved, each with the webId it would use, or null to leave the event to the original handler.
 */
export function planActorCollections(
  service: CollectionsRegistryService,
  eventName: string,
  params: EventParams
): Job[] | null {
  const { resourceUri, webId, newData, oldData, triplesAdded } = params || ({} as EventParams);
  if (!resourceUri) return null;
  let jobs: Job[] = [];
  if (eventName === 'ldp.resource.created' || eventName === 'ldp.resource.updated') {
    if (eventName === 'ldp.resource.updated' && !service.hasTypeChanged(oldData, newData)) return null;
    const types = typesOf(newData);
    if (!service.isActor(types)) return null;
    jobs = service.getCollectionsByType(types).map(collection => ({ collection, webId: resourceUri }));
  } else if (eventName === 'ldp.resource.patched') {
    const typeValues = (triplesAdded || [])
      .filter(triple => triple?.predicate?.value === RDF_TYPE && typeof triple?.object?.value === 'string')
      .map(triple => triple.object!.value as string);
    if (!typeValues.some(type => service.isActor(type))) return null;
    for (const type of typeValues) {
      const jobWebId = service.isActor(type) ? resourceUri : webId;
      for (const collection of service.getCollectionsByType(type)) jobs.push({ collection, webId: jobWebId });
    }
  } else {
    return null;
  }
  // The same collection reached through two types is created once (the original's second call was a no-op).
  const seen = new Set<string>();
  jobs = jobs.filter(({ collection }) => {
    const key = String(collection.path ?? collection.name ?? '');
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return jobs
    .map((job, index) => ({ job, index }))
    .sort((a, b) => readinessRank(a.job.collection) - readinessRank(b.job.collection) || a.index - b.index)
    .map(({ job }) => job);
}

export function ActorCollectionsBootstrapMiddleware({
  enabled = process.env.ACTOR_PARALLEL_COLLECTIONS !== 'false',
  concurrency = concurrencyFrom(process.env.ACTOR_COLLECTIONS_CONCURRENCY)
}: { enabled?: boolean; concurrency?: number } = {}) {
  const limit = concurrencyFrom(concurrency);
  return {
    name: 'ActorCollectionsBootstrap',
    localEvent(next: EventHandler, event: { name: string; service?: CollectionsRegistryService }) {
      if (!enabled || !HANDLED_EVENTS.has(event.name) || event.service?.name !== 'activitypub.collections-registry') {
        return next;
      }
      const service = event.service;
      return async function attachActorCollections(ctx: EventContext) {
        const jobs = planActorCollections(service, event.name, ctx.params);
        if (jobs === null) return next(ctx);
        if (jobs.length === 0) return undefined;
        const { resourceUri } = ctx.params;

        const started = Date.now();
        // One wait for the collection container, so the parallel posts don't each poll for it.
        await waitForControlledContainer(ctx, 'activitypub.collection', resourceUri);

        const errors: unknown[] = [];
        await eachLimited(jobs, limit, async ({ collection, webId }) => {
          try {
            await service.actions.createAndAttachCollection(
              { objectUri: resourceUri, collection, webId },
              { parentCtx: ctx }
            );
          } catch (error) {
            errors.push(error);
            service.logger.warn(
              '[actor-collections] collection failed',
              collection.path,
              resourceUri,
              (error as Error)?.message
            );
          }
        });
        service.logger.info(
          `[actor-collections] ${jobs.length - errors.length}/${jobs.length} collections for ${resourceUri} in ${Date.now() - started} ms (${event.name})`
        );
        if (errors.length > 0) throw errors[0];
        return undefined;
      };
    }
  };
}
