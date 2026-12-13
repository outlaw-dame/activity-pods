/**
 * Attach a new actor's collections in parallel instead of one at a time.
 *
 * When an actor is created, SemApps' activitypub.collections-registry answers
 * `ldp.resource.created` by awaiting `createAndAttachCollection` for each registered
 * collection in turn (inbox, outbox, followers, following, liked and about seven
 * ActivityPods ones). Each one checks the collection, posts it into the collection
 * container and patches the actor. Signup waits on this through
 * activitypub.actor.awaitCreateComplete, which needs inbox, outbox, followers and
 * following. On staging (Dec 13, testr2) the serial chain finished about 33 s after
 * the WebID was created, so signup gave up first.
 *
 * This replaces only that event handler, and only for actors. It first waits once for
 * the collection container (rather than having every collection poll for it), then
 * attaches the collections with bounded concurrency, the four that awaitCreateComplete
 * needs first. Every collection is attempted; if any failed, the first error is
 * rethrown afterwards, as the original handler's would have been. The work each call
 * does is unchanged and additive: the collections are separate resources, and each
 * patch only inserts one triple on the actor.
 *
 * Off switch: ACTOR_PARALLEL_COLLECTIONS=false restores the original handler.
 * ACTOR_COLLECTIONS_CONCURRENCY sets the bound (default 6).
 */
import { eachLimited } from './pod-container-bootstrap.mts';

const DEFAULT_CONCURRENCY = 6;
const READINESS_COLLECTIONS = ['outbox', 'inbox', 'followers', 'following'];

interface CollectionOptions {
  path?: string;
  attachPredicate?: string;
  [key: string]: unknown;
}
interface CreatedContext {
  params: { resourceUri: string; newData: Record<string, unknown> };
  call(action: string, params: Record<string, unknown>): Promise<unknown>;
}
interface CollectionsRegistryService {
  name?: string;
  logger: { info(...args: unknown[]): void; warn(...args: unknown[]): void };
  getCollectionsByType(types: unknown): CollectionOptions[];
  isActor(types: unknown): boolean;
  actions: {
    createAndAttachCollection(params: Record<string, unknown>, opts: Record<string, unknown>): Promise<unknown>;
  };
}
type EventHandler = (ctx: CreatedContext) => unknown;

/** The local name of an attach predicate: 'as:followers' and '…/activitystreams#followers' both give 'followers'. */
function localName(predicate: unknown): string {
  return String(predicate ?? '').split(/[#:/]/).pop() || '';
}

/** The collections awaitCreateComplete needs come first, in their own order; the rest keep theirs. */
export function readinessFirst(collections: CollectionOptions[]): CollectionOptions[] {
  const rank = (collection: CollectionOptions) => {
    const index = READINESS_COLLECTIONS.indexOf(localName(collection.attachPredicate));
    return index === -1 ? READINESS_COLLECTIONS.length : index;
  };
  return collections
    .map((collection, index) => ({ collection, index }))
    .sort((a, b) => rank(a.collection) - rank(b.collection) || a.index - b.index)
    .map(({ collection }) => collection);
}

export function ActorCollectionsBootstrapMiddleware({
  enabled = process.env.ACTOR_PARALLEL_COLLECTIONS !== 'false',
  concurrency = Math.max(1, Number(process.env.ACTOR_COLLECTIONS_CONCURRENCY) || DEFAULT_CONCURRENCY)
}: { enabled?: boolean; concurrency?: number } = {}) {
  return {
    name: 'ActorCollectionsBootstrap',
    localEvent(next: EventHandler, event: { name: string; service?: CollectionsRegistryService }) {
      if (
        !enabled ||
        event.name !== 'ldp.resource.created' ||
        event.service?.name !== 'activitypub.collections-registry'
      ) {
        return next;
      }
      const service = event.service;
      return async function attachActorCollections(ctx: CreatedContext) {
        const { resourceUri, newData } = ctx.params;
        const types = newData?.type || newData?.['@type'];
        // Anything that is not an actor keeps the original, one-at-a-time handler.
        if (!service.isActor(types)) return next(ctx);
        const collections = readinessFirst(service.getCollectionsByType(types));
        if (collections.length === 0) return undefined;

        const started = Date.now();
        // One wait for the collection container, so the parallel posts don't each poll for it.
        await ctx.call('activitypub.collection.waitForContainerCreation', { webId: resourceUri });

        const errors: unknown[] = [];
        await eachLimited(collections, concurrency, async collection => {
          try {
            await service.actions.createAndAttachCollection(
              { objectUri: resourceUri, collection, webId: resourceUri },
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
          `[actor-collections] ${collections.length - errors.length}/${collections.length} collections for ${resourceUri} in ${Date.now() - started} ms`
        );
        if (errors.length > 0) throw errors[0];
        return undefined;
      };
    }
  };
}
