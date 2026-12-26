import { ActivitiesHandlerMixin, ACTIVITY_TYPES, ACTOR_TYPES, matchActivity } from '@semapps/activitypub';
import { MIME_TYPES } from '@semapps/mime-types';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import { providerBaseUrl } from '../lib/local-account.mts';
import { actorListCollectionOwner, isActorOwnCollection } from '../utils/actor-list-collection-uri.mts';

/** An RDF/JS term, as the local term factories make them. */
interface Term {
  termType: string;
  value?: string;
  equals: (other: Term | null | undefined) => boolean;
}
/** An RDF/JS literal. */
interface LiteralTerm extends Term {
  language: string;
  datatype: Term;
}
/** An activity, an actor or an account, as the handlers read them. */
type ApObject = Record<string, unknown>;
/** Fetches a resource for an activity matcher. */
type Fetcher = (resourceUri: string) => Promise<unknown>;
/** A pattern or a function that SemApps' matchActivity matches an activity against. */
type Matcher = ApObject | ((activity: ApObject, fetcher?: Fetcher) => Promise<MatchResult>);
/** What an activity matcher answers. */
interface MatchResult {
  match: boolean;
  dereferencedActivity: ApObject;
}
/** An activitypub.side-effects processor, as patchDefaultFollowProcessors reads and changes it. */
interface SideEffectsProcessor {
  actionName?: string;
  key: string;
  matcher: Matcher;
  [flag: string]: unknown;
}
/** Whether a blocked collection is public, and its followers collection. */
interface SharingState {
  collectionUri: string;
  public: boolean;
  followersCollectionUri: string | null;
}
/** Something that can call Moleculer actions: a Context or the broker. */
interface Caller {
  call: <T = unknown>(action: string, params?: object, opts?: object) => Promise<T>;
}
/** The parts of a Moleculer Context the actions, the activity handlers and the methods use. */
interface BlockedCollectionContext extends Caller {
  params: { actorUri: string; isPublic: boolean; dataset?: string };
}
/** The parts of the service the lifecycle handler, the actions, the activity handlers and the methods use. */
interface BlockedCollectionServiceThis {
  settings: {
    baseUrl: string;
    blockedCollectionOptions: Record<string, unknown>;
    blocksCollectionOptions: Record<string, unknown>;
    blockedFollowersCollectionOptions: { path: string; permissions: Record<string, unknown> };
  };
  broker: Caller & { getLocalService: (name: string) => { processors?: unknown } | null | undefined };
  logger: {
    info: (message: string, detail: Record<string, unknown>) => void;
    warn: (message: string, detail?: Record<string, unknown>) => void;
  };
  hasType: (activityLike: unknown, type: string) => boolean;
  extractActorUri: (value: unknown) => string | null;
  extractFollowTargetCollectionUri: (activityLike: unknown) => string | null;
  isBlockedCollectionUri: (uri: unknown) => boolean;
  getBlockedCollectionOwnerUri: (collectionUri: string) => string | null;
  resolveCollectionOwner: (ctx: Caller, collectionUri: string) => Promise<{ actorUri: string; dataset: string }>;
  resolveActorDataset: (ctx: Caller, actorUri: string) => Promise<string>;
  getLocalActor: (ctx: Caller, actorUri: string, dataset?: string) => Promise<ApObject | null>;
  runMatcher: (matcher: Matcher, activity: ApObject, fetcher?: Fetcher) => Promise<MatchResult>;
  matchFollowBlockedCollection: (activity: ApObject, fetcher?: Fetcher) => Promise<MatchResult>;
  matchUndoFollowBlockedCollection: (activity: ApObject, fetcher?: Fetcher) => Promise<MatchResult>;
  resolveUndoFollowObject: (activity: unknown, fetcher?: Fetcher) => Promise<ApObject | null>;
  patchDefaultFollowProcessors: () => void;
  resolveBlockedCollectionUri: (ctx: Caller, actorUri: string, dataset?: string) => Promise<string | null>;
  resolveBlocksCollectionUri: (ctx: Caller, actorUri: string, dataset?: string) => Promise<string | null>;
  resolveBlockCollectionUris: (ctx: Caller, actorUri: string, dataset?: string) => Promise<string[]>;
  ensureCollectionsForActor: (ctx: Caller, actorUri: string) => Promise<void>;
  ensureCollectionMetadata: (
    ctx: Caller,
    collectionUri: string,
    actorUri: string,
    inversePredicate: string,
    dataset?: string
  ) => Promise<void>;
  ensureBlockedFollowersCollection: (
    ctx: Caller,
    blockedCollectionUri: string,
    actorUri: string,
    dataset?: string
  ) => Promise<string>;
  detachBlockedFollowersCollection: (ctx: Caller, blockedCollectionUri: string) => Promise<string | null>;
  setBlockedCollectionPublicFlag: (ctx: Caller, blockedCollectionUri: string, isPublic: boolean) => Promise<void>;
  ensurePublicReadOnBlockedCollection: (
    ctx: Caller,
    blockedCollectionUri: string,
    actorUri: string,
    isPublic: boolean,
    dataset?: string
  ) => Promise<void>;
  getBlockedCollectionSharingStateForActor: (ctx: Caller, actorUri: string) => Promise<SharingState>;
  getBlockedCollectionSharingStateByCollectionUri: (
    ctx: Caller,
    blockedCollectionUri: string,
    dataset?: string
  ) => Promise<SharingState>;
  setBlockedCollectionPublicState: (ctx: Caller, actorUri: string, isPublic: boolean) => Promise<SharingState>;
  mutateBlockCollections: (ctx: Caller, actorUri: string, itemUri: unknown, operation: string) => Promise<void>;
  resolveUndoneBlockActivityId: (ctx: Caller, undoActivity: ApObject, actorUri: string) => Promise<unknown>;
}

const BLOCKED_PREDICATE = 'https://purl.archive.org/socialweb/blocked#blocked';
const BLOCKS_PREDICATE = 'https://purl.archive.org/socialweb/blocked#blocks';
const BLOCKED_OF_PREDICATE = 'https://www.w3.org/ns/activitystreams#blockedOf';
const BLOCKS_OF_PREDICATE = 'https://www.w3.org/ns/activitystreams#blocksOf';
const AS_ATTRIBUTED_TO_PREDICATE = 'https://www.w3.org/ns/activitystreams#attributedTo';
const AS_FOLLOWERS_PREDICATE = 'https://www.w3.org/ns/activitystreams#followers';
const APODS_PUBLIC_BLOCKED_COLLECTION = 'http://activitypods.org/ns/core#publicBlockedCollection';
const DESC_ORDER = 'http://semapps.org/ns/core#DescOrder';
const PUBLISHED_PREDICATE = 'https://www.w3.org/ns/activitystreams#published';
const XSD_BOOLEAN = 'http://www.w3.org/2001/XMLSchema#boolean';
const PATCHED_PROCESSOR_FLAG = '__activitypodsBlockedCollectionProcessorPatched';
const BLOCKED_BOOTSTRAP_MARKER = 'urn:activitypods:migration:blocked-collections-v1';
const DEFAULT_GRAPH = {
  termType: 'DefaultGraph',
  value: '',
  equals(other: Term | null | undefined) {
    return Boolean(other) && other!.termType === 'DefaultGraph';
  }
};

function namedNode(value: string): Term {
  return {
    termType: 'NamedNode',
    value,
    equals(other: Term | null | undefined) {
      return Boolean(other) && other!.termType === 'NamedNode' && other!.value === value;
    }
  };
}

function literal(value: string, datatype: Term): LiteralTerm {
  return {
    termType: 'Literal',
    value,
    language: '',
    datatype,
    equals(other: Term | null | undefined) {
      return (
        Boolean(other) &&
        other!.termType === 'Literal' &&
        other!.value === value &&
        (other as LiteralTerm).language === '' &&
        Boolean((other as LiteralTerm).datatype) &&
        (other as LiteralTerm).datatype.value === datatype.value
      );
    }
  };
}

function quad(subject: Term, predicate: Term, object: Term, graph: Term = DEFAULT_GRAPH) {
  return {
    termType: 'Quad',
    subject,
    predicate,
    object,
    graph,
    equals(other: (Term & { subject: Term; predicate: Term; object: Term; graph: Term }) | null | undefined) {
      return (
        Boolean(other) &&
        other!.termType === 'Quad' &&
        subject.equals(other!.subject) &&
        predicate.equals(other!.predicate) &&
        object.equals(other!.object) &&
        graph.equals(other!.graph)
      );
    }
  };
}

function toResourceUris(value: unknown): string[] {
  if (Array.isArray(value)) return value.flatMap(toResourceUris);
  if (typeof value === 'string') return value.trim() ? [value.trim()] : [];
  if (value && typeof value === 'object') {
    const id = (value as { id?: unknown }).id ?? (value as { '@id'?: unknown })['@id'];
    return typeof id === 'string' && id.trim() ? [id.trim()] : [];
  }
  return [];
}

export const ActivityPubBlockedCollectionService = {
  name: 'activitypub.blocked',
  mixins: [ActivitiesHandlerMixin],
  settings: {
    baseUrl: providerBaseUrl(),
    blockedCollectionOptions: {
      path: '/blocked',
      attachToTypes: Object.values(ACTOR_TYPES),
      attachPredicate: BLOCKED_PREDICATE,
      ordered: true,
      dereferenceItems: true,
      sortPredicate: PUBLISHED_PREDICATE,
      sortOrder: DESC_ORDER,
      permissions: {}
    },
    blocksCollectionOptions: {
      path: '/blocks',
      attachToTypes: Object.values(ACTOR_TYPES),
      attachPredicate: BLOCKS_PREDICATE,
      ordered: true,
      dereferenceItems: true,
      sortPredicate: PUBLISHED_PREDICATE,
      sortOrder: DESC_ORDER,
      permissions: {}
    },
    blockedFollowersCollectionOptions: {
      path: '/followers',
      attachPredicate: AS_FOLLOWERS_PREDICATE,
      ordered: false,
      dereferenceItems: false,
      permissions: {}
    }
  },
  dependencies: [
    'activitypub.actor',
    'activitypub.collection',
    'activitypub.collections-registry',
    'activitypub.follow',
    'activitypub.side-effects',
    'auth.account',
    'triplestore',
    'webacl'
  ],
  async started(this: BlockedCollectionServiceThis) {
    await this.broker.call('activitypub.collections-registry.register', this.settings.blockedCollectionOptions);
    await this.broker.call('activitypub.collections-registry.register', this.settings.blocksCollectionOptions);

    const markerRows = await this.broker.call('triplestore.query', {
      query: `
        SELECT ?completed
        WHERE {
          <${BLOCKED_BOOTSTRAP_MARKER}> <http://activitypods.org/ns/core#completed> ?completed .
          FILTER(?completed = true)
        }
        LIMIT 1
      `,
      accept: MIME_TYPES.JSON,
      dataset: 'settings',
      webId: 'system'
    });
    const migrationComplete = Array.isArray(markerRows) && markerRows.length > 0;

    if (!migrationComplete) {
      const accounts = await this.broker.call<ApObject[]>('auth.account.find');
      const failures: unknown[] = [];
      for (const account of accounts) {
        if (!account?.webId) continue;
        try {
          await this.ensureCollectionsForActor(this.broker, account.webId as string);
        } catch (error) {
          failures.push(account.webId);
          this.logger.warn('[activitypub.blocked] blocked collection bootstrap skipped for actor', {
            actorUri: account.webId,
            error: error instanceof Error ? error.message : String(error)
          });
        }
      }

      if (failures.length === 0) {
        await this.broker.call('triplestore.update', {
          query: `INSERT DATA { <${BLOCKED_BOOTSTRAP_MARKER}> <http://activitypods.org/ns/core#completed> true }`,
          dataset: 'settings',
          webId: 'system'
        });
      } else {
        this.logger.warn('[activitypub.blocked] legacy collection migration remains incomplete', {
          failureCount: failures.length
        });
      }
    }

    this.patchDefaultFollowProcessors();
  },
  actions: {
    async updateCollectionsOptions(this: BlockedCollectionServiceThis, ctx: BlockedCollectionContext) {
      const { dataset } = ctx.params;
      await ctx.call('activitypub.collections-registry.updateCollectionsOptions', {
        collection: this.settings.blockedCollectionOptions,
        dataset
      });
      await ctx.call('activitypub.collections-registry.updateCollectionsOptions', {
        collection: this.settings.blocksCollectionOptions,
        dataset
      });
    },
    async backfillBlockedCollections(this: BlockedCollectionServiceThis, ctx: BlockedCollectionContext) {
      const accounts = await ctx.call<ApObject[]>('auth.account.find');
      for (const account of accounts) {
        if (!account?.webId) continue;
        await this.ensureCollectionsForActor(ctx, account.webId as string);
      }
    },
    getBlockedCollectionSharingState: {
      params: {
        actorUri: { type: 'string', min: 1 }
      },
      async handler(this: BlockedCollectionServiceThis, ctx: BlockedCollectionContext) {
        return this.getBlockedCollectionSharingStateForActor(ctx, ctx.params.actorUri);
      }
    },
    setBlockedCollectionPublic: {
      params: {
        actorUri: { type: 'string', min: 1 },
        isPublic: { type: 'boolean', convert: true }
      },
      async handler(this: BlockedCollectionServiceThis, ctx: BlockedCollectionContext) {
        return this.setBlockedCollectionPublicState(ctx, ctx.params.actorUri, ctx.params.isPublic);
      }
    }
  },
  activities: {
    blockActor: {
      async match(this: BlockedCollectionServiceThis, activity: ApObject) {
        if (this.hasType(activity, ACTIVITY_TYPES.BLOCK)) {
          return { match: true, dereferencedActivity: activity };
        }
        return { match: false, dereferencedActivity: activity };
      },
      async onEmit(
        this: BlockedCollectionServiceThis,
        ctx: BlockedCollectionContext,
        activity: ApObject,
        emitterUri: string
      ) {
        const blockActivityId = activity?.id || activity?.['@id'];
        if (!blockActivityId) return;

        await this.mutateBlockCollections(ctx, emitterUri, blockActivityId, 'add');
      }
    },
    undoBlockActor: {
      async match(this: BlockedCollectionServiceThis, activity: ApObject) {
        if (!this.hasType(activity, ACTIVITY_TYPES.UNDO)) {
          return { match: false, dereferencedActivity: activity };
        }

        if (typeof activity.object === 'string') {
          return { match: true, dereferencedActivity: activity };
        }

        if (this.hasType(activity.object, ACTIVITY_TYPES.BLOCK)) {
          return { match: true, dereferencedActivity: activity };
        }

        return { match: false, dereferencedActivity: activity };
      },
      async onEmit(
        this: BlockedCollectionServiceThis,
        ctx: BlockedCollectionContext,
        activity: ApObject,
        emitterUri: string
      ) {
        const blockActivityId = await this.resolveUndoneBlockActivityId(ctx, activity, emitterUri);
        if (!blockActivityId) return;

        await this.mutateBlockCollections(ctx, emitterUri, blockActivityId, 'remove');
      }
    },
    followBlockedCollection: {
      priority: 5,
      async match(this: BlockedCollectionServiceThis, activity: ApObject, fetcher?: Fetcher) {
        return this.matchFollowBlockedCollection(activity, fetcher);
      },
      async onReceive(
        this: BlockedCollectionServiceThis,
        ctx: BlockedCollectionContext,
        activity: ApObject,
        recipientUri: string
      ) {
        const targetCollectionUri = this.extractFollowTargetCollectionUri(activity);
        if (!targetCollectionUri) return;

        const ownerActorUri = this.getBlockedCollectionOwnerUri(targetCollectionUri);
        if (!ownerActorUri || (recipientUri && recipientUri !== ownerActorUri)) {
          return;
        }

        const state = await this.getBlockedCollectionSharingStateByCollectionUri(ctx, targetCollectionUri);
        if (!state.public) {
          this.logger.info('[blocked] ignoring Follow for private blocked collection', {
            targetCollectionUri,
            actor: this.extractActorUri(activity.actor)
          });
          return;
        }

        const followerUri = this.extractActorUri(activity.actor);
        if (!followerUri) return;

        const followersCollectionUri = await this.ensureBlockedFollowersCollection(
          ctx,
          targetCollectionUri,
          ownerActorUri
        );
        await ctx.call('activitypub.collection.add', {
          collectionUri: followersCollectionUri,
          item: followerUri
        });

        const ownerActor = await this.getLocalActor(ctx, ownerActorUri);
        if (!ownerActor?.outbox) {
          this.logger.warn('[blocked] unable to accept blocked-collection follow because owner outbox is missing', {
            ownerActorUri,
            targetCollectionUri
          });
          return;
        }

        // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the context is left out of the accepted Follow
        const { '@context': _context, ...activityObject } = activity;
        await ctx.call('activitypub.outbox.post', {
          collectionUri: ownerActor.outbox,
          '@context': 'https://www.w3.org/ns/activitystreams',
          actor: ownerActorUri,
          type: ACTIVITY_TYPES.ACCEPT,
          object: activityObject,
          to: followerUri
        });
      }
    },
    undoFollowBlockedCollection: {
      priority: 5,
      async match(this: BlockedCollectionServiceThis, activity: ApObject, fetcher?: Fetcher) {
        return this.matchUndoFollowBlockedCollection(activity, fetcher);
      },
      async onReceive(
        this: BlockedCollectionServiceThis,
        ctx: BlockedCollectionContext,
        activity: ApObject,
        recipientUri: string
      ) {
        const followActivity = await this.resolveUndoFollowObject(activity);
        const targetCollectionUri = this.extractFollowTargetCollectionUri(followActivity);
        if (!targetCollectionUri) return;

        const ownerActorUri = this.getBlockedCollectionOwnerUri(targetCollectionUri);
        if (!ownerActorUri || (recipientUri && recipientUri !== ownerActorUri)) {
          return;
        }

        const state = await this.getBlockedCollectionSharingStateByCollectionUri(ctx, targetCollectionUri);
        const followersCollectionUri =
          state.followersCollectionUri ||
          `${targetCollectionUri}${this.settings.blockedFollowersCollectionOptions.path}`;

        const followerUri = this.extractActorUri(followActivity?.actor) || this.extractActorUri(activity.actor);
        if (!followerUri) return;

        await ctx.call('activitypub.collection.remove', {
          collectionUri: followersCollectionUri,
          item: followerUri
        });
      }
    }
  },
  methods: {
    hasType(activityLike: unknown, type: string) {
      if (!activityLike) return false;
      const raw = (activityLike as ApObject).type || (activityLike as ApObject)['@type'];
      if (Array.isArray(raw)) return raw.includes(type);
      return raw === type;
    },
    extractActorUri(value: unknown) {
      if (typeof value === 'string') return value;
      if (value && typeof value === 'object') {
        if (typeof (value as ApObject).id === 'string') return (value as ApObject).id as string;
        if (typeof (value as ApObject)['@id'] === 'string') return (value as ApObject)['@id'] as string;
      }
      return null;
    },
    extractFollowTargetCollectionUri(activityLike: unknown) {
      if (!activityLike || typeof activityLike !== 'object') {
        return null;
      }

      const target = (activityLike as ApObject).object;
      if (typeof target === 'string') {
        return target;
      }

      if (target && typeof target === 'object') {
        if (typeof (target as ApObject).id === 'string') return (target as ApObject).id as string;
        if (typeof (target as ApObject)['@id'] === 'string') return (target as ApObject)['@id'] as string;
      }

      return null;
    },
    isBlockedCollectionUri(this: BlockedCollectionServiceThis, uri: unknown) {
      return actorListCollectionOwner(uri, 'blocked', this.settings.baseUrl) !== null;
    },
    getBlockedCollectionOwnerUri(this: BlockedCollectionServiceThis, collectionUri: string) {
      return actorListCollectionOwner(collectionUri, 'blocked', this.settings.baseUrl);
    },
    async resolveCollectionOwner(this: BlockedCollectionServiceThis, ctx: Caller, collectionUri: string) {
      const actorUri = this.getBlockedCollectionOwnerUri(collectionUri);
      if (!actorUri) {
        throw new Error(`[activitypub.blocked] Unable to resolve dataset owner for collection ${collectionUri}`);
      }
      return { actorUri, dataset: await this.resolveActorDataset(ctx, actorUri) };
    },
    async resolveActorDataset(ctx: Caller, actorUri: string) {
      const account = await ctx.call<{ username?: string } | null>('auth.account.findByWebId', { webId: actorUri });
      const dataset = account?.username;
      if (!dataset) {
        throw new Error(`[activitypub.blocked] Unable to resolve dataset for actor ${actorUri}`);
      }
      return dataset;
    },
    async getLocalActor(this: BlockedCollectionServiceThis, ctx: Caller, actorUri: string, dataset?: string) {
      const resolvedDataset = dataset || (await this.resolveActorDataset(ctx, actorUri));
      return ctx.call<ApObject | null>(
        'activitypub.actor.get',
        { actorUri, webId: actorUri },
        { meta: { dataset: resolvedDataset } }
      );
    },
    async runMatcher(matcher: Matcher, activity: ApObject, fetcher?: Fetcher) {
      if (typeof matcher === 'function') {
        return matcher(activity, fetcher);
      }
      return matchActivity(matcher, activity, fetcher) as Promise<MatchResult>;
    },
    async matchFollowBlockedCollection(this: BlockedCollectionServiceThis, activity: ApObject, fetcher?: Fetcher) {
      const { match, dereferencedActivity } = await this.runMatcher(
        {
          type: ACTIVITY_TYPES.FOLLOW
        },
        activity,
        fetcher
      );
      if (!match) {
        return { match, dereferencedActivity };
      }

      const targetCollectionUri = this.extractFollowTargetCollectionUri(dereferencedActivity);
      return {
        match: this.isBlockedCollectionUri(targetCollectionUri),
        dereferencedActivity
      };
    },
    async matchUndoFollowBlockedCollection(this: BlockedCollectionServiceThis, activity: ApObject, fetcher?: Fetcher) {
      const { match, dereferencedActivity } = await this.runMatcher(
        {
          type: ACTIVITY_TYPES.UNDO
        },
        activity,
        fetcher
      );
      if (!match) {
        return { match, dereferencedActivity };
      }

      const followActivity = await this.resolveUndoFollowObject(dereferencedActivity, fetcher);
      if (!this.hasType(followActivity, ACTIVITY_TYPES.FOLLOW)) {
        return { match: false, dereferencedActivity };
      }

      const targetCollectionUri = this.extractFollowTargetCollectionUri(followActivity);
      return {
        match: this.isBlockedCollectionUri(targetCollectionUri),
        dereferencedActivity: {
          ...dereferencedActivity,
          object: followActivity
        }
      };
    },
    async resolveUndoFollowObject(this: BlockedCollectionServiceThis, activity: unknown, fetcher?: Fetcher) {
      if (!this.hasType(activity, ACTIVITY_TYPES.UNDO)) {
        return null;
      }

      if ((activity as ApObject)?.object && typeof (activity as ApObject).object === 'object') {
        return (activity as ApObject).object as ApObject;
      }

      if (typeof (activity as ApObject)?.object === 'string' && typeof fetcher === 'function') {
        try {
          const resolved = await fetcher((activity as ApObject).object as string);
          if (resolved && typeof resolved === 'object') {
            return resolved as ApObject;
          }
        } catch {
          return null;
        }
      }

      return null;
    },
    patchDefaultFollowProcessors(this: BlockedCollectionServiceThis) {
      const sideEffects = this.broker.getLocalService('activitypub.side-effects');
      if (!sideEffects || !Array.isArray(sideEffects.processors)) {
        this.logger.warn('[blocked] activitypub.side-effects processors are not available for patching');
        return;
      }

      for (const processor of sideEffects.processors as SideEffectsProcessor[]) {
        if (processor?.actionName !== 'activitypub.follow.processActivity') {
          continue;
        }
        if (!['follow', 'undoFollow'].includes(processor.key)) {
          continue;
        }
        if (processor[PATCHED_PROCESSOR_FLAG]) {
          continue;
        }

        const originalMatcher = processor.matcher;
        processor.matcher = async (activity: ApObject, fetcher?: Fetcher) => {
          const targetCollectionUri =
            processor.key === 'undoFollow'
              ? this.extractFollowTargetCollectionUri(await this.resolveUndoFollowObject(activity, fetcher))
              : this.extractFollowTargetCollectionUri(activity);

          if (this.isBlockedCollectionUri(targetCollectionUri)) {
            return {
              match: false,
              dereferencedActivity: activity
            };
          }

          return this.runMatcher(originalMatcher, activity, fetcher);
        };
        processor[PATCHED_PROCESSOR_FLAG] = true;
      }
    },
    async resolveBlockedCollectionUri(
      this: BlockedCollectionServiceThis,
      ctx: Caller,
      actorUri: string,
      dataset?: string
    ) {
      const actor = await this.getLocalActor(ctx, actorUri, dataset);
      if (!actor || typeof actor !== 'object') return null;

      // The link is in a profile its owner can edit: never follow it to someone else's list
      return (
        toResourceUris(actor.blocked || actor['bl:blocked'] || actor[BLOCKED_PREDICATE]).find(
          uri => uri === `${actorUri}/blocked`
        ) || null
      );
    },
    async resolveBlocksCollectionUri(
      this: BlockedCollectionServiceThis,
      ctx: Caller,
      actorUri: string,
      dataset?: string
    ) {
      const actor = await this.getLocalActor(ctx, actorUri, dataset);
      if (!actor || typeof actor !== 'object') return null;

      return (
        toResourceUris(actor.blocks || actor['bl:blocks'] || actor[BLOCKS_PREDICATE]).find(uri =>
          isActorOwnCollection(uri, actorUri)
        ) || null
      );
    },
    async resolveBlockCollectionUris(
      this: BlockedCollectionServiceThis,
      ctx: Caller,
      actorUri: string,
      dataset?: string
    ) {
      const actor = await this.getLocalActor(ctx, actorUri, dataset);
      if (!actor || typeof actor !== 'object') return [];

      // The actor's JSON-LD can give each collection as a string, as { id } or
      // { '@id' }, or as an array of those; collection actions only take a string.
      return [
        ...toResourceUris(actor.blocked || actor['bl:blocked'] || actor[BLOCKED_PREDICATE]),
        ...toResourceUris(actor.blocks || actor['bl:blocks'] || actor[BLOCKS_PREDICATE])
      ].filter(uri => isActorOwnCollection(uri, actorUri)); // Only the actor's own, whatever their profile links to
    },
    async ensureCollectionsForActor(this: BlockedCollectionServiceThis, ctx: Caller, actorUri: string) {
      const dataset = await this.resolveActorDataset(ctx, actorUri);

      await ctx.call(
        'activitypub.collections-registry.createAndAttachCollection',
        {
          objectUri: actorUri,
          collection: this.settings.blockedCollectionOptions
        },
        { meta: { webId: actorUri, dataset } }
      );
      await ctx.call(
        'activitypub.collections-registry.createAndAttachCollection',
        {
          objectUri: actorUri,
          collection: this.settings.blocksCollectionOptions
        },
        { meta: { webId: actorUri, dataset } }
      );

      const collectionUris = await this.resolveBlockCollectionUris(ctx, actorUri, dataset);
      const blockedCollectionUri = `${actorUri}/blocked`;
      const blocksCollectionUri = collectionUris.find(uri => uri !== blockedCollectionUri) || `${actorUri}/blocks`;

      await this.ensureCollectionMetadata(ctx, blockedCollectionUri, actorUri, BLOCKED_OF_PREDICATE, dataset);
      await this.ensureCollectionMetadata(ctx, blocksCollectionUri, actorUri, BLOCKS_OF_PREDICATE, dataset);

      const blockedState = await this.getBlockedCollectionSharingStateByCollectionUri(
        ctx,
        blockedCollectionUri,
        dataset
      );
      if (blockedState.public) {
        await this.ensureBlockedFollowersCollection(ctx, blockedCollectionUri, actorUri, dataset);
        await this.ensurePublicReadOnBlockedCollection(ctx, blockedCollectionUri, actorUri, true, dataset);
      }
    },
    async ensureCollectionMetadata(
      this: BlockedCollectionServiceThis,
      ctx: Caller,
      collectionUri: string,
      actorUri: string,
      inversePredicate: string,
      dataset?: string
    ) {
      const resolvedDataset = dataset || (await this.resolveActorDataset(ctx, actorUri));
      await ctx.call(
        'ldp.resource.patch',
        {
          resourceUri: collectionUri,
          webId: actorUri,
          triplesToAdd: [
            quad(namedNode(collectionUri), namedNode(AS_ATTRIBUTED_TO_PREDICATE), namedNode(actorUri)),
            quad(namedNode(collectionUri), namedNode(inversePredicate), namedNode(actorUri))
          ]
        },
        {
          meta: {
            dataset: resolvedDataset,
            skipObjectsWatcher: true
          }
        }
      );
    },
    async ensureBlockedFollowersCollection(
      this: BlockedCollectionServiceThis,
      ctx: Caller,
      blockedCollectionUri: string,
      actorUri: string,
      dataset?: string
    ) {
      const resolvedDataset = dataset || (await this.resolveActorDataset(ctx, actorUri));
      const existingState = await this.getBlockedCollectionSharingStateByCollectionUri(
        ctx,
        blockedCollectionUri,
        resolvedDataset
      );
      const followersCollectionUri =
        existingState.followersCollectionUri ||
        `${blockedCollectionUri}${this.settings.blockedFollowersCollectionOptions.path}`;

      const exists = await ctx.call(
        'activitypub.collection.exist',
        {
          resourceUri: followersCollectionUri,
          webId: 'system'
        },
        { meta: { dataset: resolvedDataset } }
      );

      if (!exists) {
        await ctx.call(
          'activitypub.collection.post',
          {
            resource: {
              type: 'Collection',
              summary: 'Followers of the blocked collection',
              'semapps:dereferenceItems': false
            },
            contentType: MIME_TYPES.JSON,
            webId: actorUri,
            permissions: this.settings.blockedFollowersCollectionOptions.permissions
          },
          {
            meta: {
              dataset: resolvedDataset,
              forcedResourceUri: followersCollectionUri
            }
          }
        );
      }

      await ctx.call(
        'ldp.resource.patch',
        {
          resourceUri: blockedCollectionUri,
          webId: actorUri,
          triplesToAdd: [
            quad(namedNode(blockedCollectionUri), namedNode(AS_FOLLOWERS_PREDICATE), namedNode(followersCollectionUri))
          ]
        },
        {
          meta: {
            dataset: resolvedDataset,
            skipObjectsWatcher: true
          }
        }
      );

      return followersCollectionUri;
    },
    async detachBlockedFollowersCollection(
      this: BlockedCollectionServiceThis,
      ctx: Caller,
      blockedCollectionUri: string
    ) {
      const owner = await this.resolveCollectionOwner(ctx, blockedCollectionUri);
      const state = await this.getBlockedCollectionSharingStateByCollectionUri(
        ctx,
        blockedCollectionUri,
        owner.dataset
      );
      if (!state.followersCollectionUri) {
        return null;
      }

      await ctx.call(
        'ldp.resource.patch',
        {
          resourceUri: blockedCollectionUri,
          webId: owner.actorUri,
          triplesToRemove: [
            quad(
              namedNode(blockedCollectionUri),
              namedNode(AS_FOLLOWERS_PREDICATE),
              namedNode(state.followersCollectionUri)
            )
          ]
        },
        {
          meta: {
            dataset: owner.dataset,
            skipObjectsWatcher: true
          }
        }
      );

      return state.followersCollectionUri;
    },
    async setBlockedCollectionPublicFlag(
      this: BlockedCollectionServiceThis,
      ctx: Caller,
      blockedCollectionUri: string,
      isPublic: boolean
    ) {
      const owner = await this.resolveCollectionOwner(ctx, blockedCollectionUri);
      const trueLiteral = literal('true', namedNode(XSD_BOOLEAN));
      const patch: Record<string, unknown> = {
        resourceUri: blockedCollectionUri,
        webId: owner.actorUri,
        triplesToRemove: [
          quad(namedNode(blockedCollectionUri), namedNode(APODS_PUBLIC_BLOCKED_COLLECTION), trueLiteral)
        ]
      };

      if (isPublic) {
        patch.triplesToAdd = [
          quad(namedNode(blockedCollectionUri), namedNode(APODS_PUBLIC_BLOCKED_COLLECTION), trueLiteral)
        ];
      }

      await ctx.call('ldp.resource.patch', patch, {
        meta: {
          dataset: owner.dataset,
          skipObjectsWatcher: true
        }
      });
    },
    async ensurePublicReadOnBlockedCollection(
      this: BlockedCollectionServiceThis,
      ctx: Caller,
      blockedCollectionUri: string,
      actorUri: string,
      isPublic: boolean,
      dataset?: string
    ) {
      const resolvedDataset = dataset || (await this.resolveActorDataset(ctx, actorUri));
      if (isPublic) {
        await ctx.call(
          'webacl.resource.addRights',
          {
            resourceUri: blockedCollectionUri,
            additionalRights: {
              anon: {
                read: true
              }
            },
            webId: actorUri
          },
          { meta: { dataset: resolvedDataset } }
        );
        return;
      }

      await ctx.call(
        'webacl.resource.removeRights',
        {
          resourceUri: blockedCollectionUri,
          rights: {
            anon: {
              read: true
            }
          },
          webId: actorUri
        },
        { meta: { dataset: resolvedDataset } }
      );
    },
    async getBlockedCollectionSharingStateForActor(this: BlockedCollectionServiceThis, ctx: Caller, actorUri: string) {
      const blockedCollectionUri = (await this.resolveBlockedCollectionUri(ctx, actorUri)) || `${actorUri}/blocked`;
      return this.getBlockedCollectionSharingStateByCollectionUri(ctx, blockedCollectionUri);
    },
    async getBlockedCollectionSharingStateByCollectionUri(
      this: BlockedCollectionServiceThis,
      ctx: Caller,
      blockedCollectionUri: string,
      dataset?: string
    ) {
      const actorUri = this.getBlockedCollectionOwnerUri(blockedCollectionUri);
      if (!actorUri) {
        throw new Error(`[activitypub.blocked] Unable to resolve dataset owner for collection ${blockedCollectionUri}`);
      }
      const resolvedDataset = dataset || (await this.resolveActorDataset(ctx, actorUri));

      const rows = await ctx.call<{ public?: { value?: unknown }; followersCollectionUri?: { value?: string } }[]>(
        'triplestore.query',
        {
          query: sanitizeSparqlQuery`
          SELECT ?public ?followersCollectionUri
          WHERE {
            OPTIONAL { <${blockedCollectionUri}> <${APODS_PUBLIC_BLOCKED_COLLECTION}> ?public . }
            OPTIONAL { <${blockedCollectionUri}> <${AS_FOLLOWERS_PREDICATE}> ?followersCollectionUri . }
          }
        `,
          webId: 'system',
          dataset: resolvedDataset
        }
      );

      const first = Array.isArray(rows) && rows.length > 0 ? rows[0] : null;
      const rawPublic = first?.public?.value;
      const publicFlag = rawPublic === 'true' || rawPublic === true;
      const followersCollectionUri = first?.followersCollectionUri?.value || null;

      return {
        collectionUri: blockedCollectionUri,
        public: publicFlag,
        followersCollectionUri
      };
    },
    async setBlockedCollectionPublicState(
      this: BlockedCollectionServiceThis,
      ctx: Caller,
      actorUri: string,
      isPublic: boolean
    ) {
      await this.ensureCollectionsForActor(ctx, actorUri);

      const blockedCollectionUri = (await this.resolveBlockedCollectionUri(ctx, actorUri)) || `${actorUri}/blocked`;
      if (isPublic) {
        await this.ensureBlockedFollowersCollection(ctx, blockedCollectionUri, actorUri);
        await this.setBlockedCollectionPublicFlag(ctx, blockedCollectionUri, true);
        await this.ensurePublicReadOnBlockedCollection(ctx, blockedCollectionUri, actorUri, true);
      } else {
        // Take the public read right away first: if a later step fails, the list is already closed
        await this.ensurePublicReadOnBlockedCollection(ctx, blockedCollectionUri, actorUri, false);
        await this.setBlockedCollectionPublicFlag(ctx, blockedCollectionUri, false);
        await this.detachBlockedFollowersCollection(ctx, blockedCollectionUri);
      }

      return this.getBlockedCollectionSharingStateByCollectionUri(ctx, blockedCollectionUri);
    },
    async mutateBlockCollections(
      this: BlockedCollectionServiceThis,
      ctx: Caller,
      actorUri: string,
      itemUri: unknown,
      operation: string
    ) {
      const collectionUris = await this.resolveBlockCollectionUris(ctx, actorUri);

      if (collectionUris.length === 0) return;

      const uniqueCollectionUris = [...new Set(collectionUris)];
      for (const collectionUri of uniqueCollectionUris) {
        // An Undo of a Like, Follow or Announce also names its object by URI
        // alone. Only remove what is in the collection, so those Undos cost one
        // read each instead of a write each.
        if (operation === 'remove') {
          const included = await ctx.call('activitypub.collection.includes', { collectionUri, itemUri });
          if (!included) continue;
        }
        await ctx.call(`activitypub.collection.${operation}`, {
          collectionUri,
          itemUri
        });
      }
    },
    async resolveUndoneBlockActivityId(
      this: BlockedCollectionServiceThis,
      ctx: Caller,
      undoActivity: ApObject,
      actorUri: string
    ) {
      if (typeof undoActivity?.object === 'string') return undoActivity.object;

      if ((undoActivity?.object as ApObject | undefined)?.id) return (undoActivity.object as ApObject).id;
      if ((undoActivity?.object as ApObject | undefined)?.['@id']) return (undoActivity.object as ApObject)['@id'];

      const targetActor = (undoActivity?.object as ApObject | undefined)?.object;
      if (!targetActor) return null;

      const dataset = await this.resolveActorDataset(ctx, actorUri);
      const actor = await this.getLocalActor(ctx, actorUri, dataset);
      const outboxUri = actor?.outbox;
      if (!outboxUri) return null;

      const result = await ctx.call<{ block?: { value?: string } }[] | null>('triplestore.query', {
        query: `
          PREFIX as: <https://www.w3.org/ns/activitystreams#>
          SELECT ?block
          WHERE {
            <${outboxUri}> as:items ?block .
            ?block a as:Block ;
                   as:object <${targetActor}> .
            OPTIONAL { ?block as:published ?published . }
          }
          ORDER BY DESC(?published)
          LIMIT 1
        `,
        webId: 'system',
        dataset
      });

      return result?.[0]?.block?.value || null;
    }
  }
};

// Moleculer's service loader reads the default export.
export default ActivityPubBlockedCollectionService;
