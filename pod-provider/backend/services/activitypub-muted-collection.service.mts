import { ActivitiesHandlerMixin, ACTIVITY_TYPES, ACTOR_TYPES, matchActivity } from '@semapps/activitypub';
import { MIME_TYPES } from '@semapps/mime-types';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import { providerBaseUrl } from '../lib/local-account.mts';
import { actorListCollectionOwner } from '../utils/actor-list-collection-uri.mts';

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
/** Whether a muted collection is public, and its followers collection. */
interface SharingState {
  collectionUri: string | null;
  public: boolean;
  followersCollectionUri: string | null;
}
/** The parts of a Moleculer Context the actions, the activity handlers and the methods use. */
interface MutedCollectionContext {
  params: { actorUri: string; isPublic: boolean };
  call: <T = unknown>(action: string, params?: object, opts?: object) => Promise<T>;
}
/** The parts of the service the lifecycle handler, the actions, the activity handlers and the methods use. */
interface MutedCollectionServiceThis {
  settings: {
    baseUrl: string;
    mutedCollectionOptions: Record<string, unknown>;
    mutedFollowersCollectionOptions: { path: string; permissions: Record<string, unknown> };
  };
  broker: Caller & { getLocalService: (name: string) => { processors?: unknown } | null | undefined };
  logger: {
    info: (message: string, detail: Record<string, unknown>) => void;
    warn: (message: string, detail?: Record<string, unknown>) => void;
  };
  handleBackfillMutedCollections: (ctx: MutedCollectionContext) => Promise<void>;
  hasType: (activityLike: unknown, type: string) => boolean;
  extractActorUri: (value: unknown) => string | null;
  extractFollowTargetCollectionUri: (activityLike: unknown) => string | null;
  isMutedCollectionUri: (uri: unknown) => boolean;
  getMutedCollectionOwnerUri: (collectionUri: string) => string | null;
  resolveCollectionOwner: (ctx: Caller, collectionUri: string) => Promise<{ actorUri: string; dataset: string }>;
  resolveActorDataset: (ctx: Caller, actorUri: string) => Promise<string>;
  getLocalActor: (ctx: Caller, actorUri: string, dataset?: string) => Promise<ApObject | null>;
  runMatcher: (matcher: Matcher, activity: ApObject, fetcher?: Fetcher) => Promise<MatchResult>;
  matchFollowMutedCollection: (activity: ApObject, fetcher?: Fetcher) => Promise<MatchResult>;
  matchUndoFollowMutedCollection: (activity: ApObject, fetcher?: Fetcher) => Promise<MatchResult>;
  resolveUndoFollowObject: (activity: unknown, fetcher?: Fetcher) => Promise<ApObject | null>;
  patchDefaultFollowProcessors: () => void;
  resolveMutedCollectionUri: (ctx: Caller, actorUri: string, dataset?: string) => Promise<string | null>;
  ensureCollectionsForActor: (ctx: Caller, actorUri: string) => Promise<void>;
  ensureCollectionMetadata: (
    ctx: Caller,
    collectionUri: string,
    actorUri: string,
    inversePredicate: string,
    dataset?: string
  ) => Promise<void>;
  ensureMutedFollowersCollection: (
    ctx: Caller,
    mutedCollectionUri: string,
    actorUri: string,
    dataset?: string
  ) => Promise<string>;
  detachMutedFollowersCollection: (ctx: Caller, mutedCollectionUri: string) => Promise<string | null>;
  setMutedCollectionPublicFlag: (ctx: Caller, mutedCollectionUri: string, isPublic: boolean) => Promise<void>;
  ensurePublicReadOnMutedCollection: (
    ctx: Caller,
    mutedCollectionUri: string,
    actorUri: string,
    isPublic: boolean,
    dataset?: string
  ) => Promise<void>;
  getMutedCollectionSharingStateForActor: (ctx: Caller, actorUri: string) => Promise<SharingState>;
  getMutedCollectionSharingStateByCollectionUri: (
    ctx: Caller,
    mutedCollectionUri: string,
    dataset?: string
  ) => Promise<SharingState>;
  setMutedCollectionPublicState: (ctx: Caller, actorUri: string, isPublic: boolean) => Promise<SharingState>;
}
/** Something that can call Moleculer actions: a Context or the broker. */
interface Caller {
  call: <T = unknown>(action: string, params?: object, opts?: object) => Promise<T>;
}

const MUTED_PREDICATE = 'http://activitypods.org/ns/core#muted';
const MUTED_OF_PREDICATE = 'http://activitypods.org/ns/core#mutedOf';
const APODS_PUBLIC_MUTED_COLLECTION = 'http://activitypods.org/ns/core#publicMutedCollection';
const AS_ATTRIBUTED_TO_PREDICATE = 'https://www.w3.org/ns/activitystreams#attributedTo';
const AS_FOLLOWERS_PREDICATE = 'https://www.w3.org/ns/activitystreams#followers';
const XSD_BOOLEAN = 'http://www.w3.org/2001/XMLSchema#boolean';
const PATCHED_PROCESSOR_FLAG = '__activitypodsMutedCollectionProcessorPatched';
const MUTED_BOOTSTRAP_MARKER = 'urn:activitypods:migration:muted-collections-v1';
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

function normalizeResourceUri(value: unknown) {
  if (typeof value === 'string' && value.trim()) {
    return value.trim();
  }

  if (value && typeof value === 'object') {
    if (typeof (value as { id?: unknown }).id === 'string' && (value as { id: string }).id.trim()) {
      return (value as { id: string }).id.trim();
    }

    if (typeof (value as { value?: unknown }).value === 'string' && (value as { value: string }).value.trim()) {
      return (value as { value: string }).value.trim();
    }
  }

  return null;
}

export const ActivityPubMutedCollectionService = {
  name: 'activitypub.muted',
  mixins: [ActivitiesHandlerMixin],
  settings: {
    baseUrl: providerBaseUrl(),
    mutedCollectionOptions: {
      path: '/muted',
      attachToTypes: Object.values(ACTOR_TYPES),
      attachPredicate: MUTED_PREDICATE,
      ordered: true,
      dereferenceItems: false,
      permissions: {}
    },
    mutedFollowersCollectionOptions: {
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
  async started(this: MutedCollectionServiceThis) {
    await this.broker.call('activitypub.collections-registry.register', this.settings.mutedCollectionOptions);

    const markerRows = await this.broker.call('triplestore.query', {
      query: `
        SELECT ?completed
        WHERE {
          <${MUTED_BOOTSTRAP_MARKER}> <http://activitypods.org/ns/core#completed> ?completed .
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
          this.logger.warn('[activitypub.muted] muted collection bootstrap skipped for actor', {
            actorUri: account.webId,
            error: error instanceof Error ? error.message : String(error)
          });
        }
      }

      if (failures.length === 0) {
        await this.broker.call('triplestore.update', {
          query: `INSERT DATA { <${MUTED_BOOTSTRAP_MARKER}> <http://activitypods.org/ns/core#completed> true }`,
          dataset: 'settings',
          webId: 'system'
        });
      } else {
        this.logger.warn('[activitypub.muted] legacy collection migration remains incomplete', {
          failureCount: failures.length
        });
      }
    }

    this.patchDefaultFollowProcessors();
  },
  actions: {
    backfillMutedCollections(this: MutedCollectionServiceThis, ctx: MutedCollectionContext) {
      return this.handleBackfillMutedCollections(ctx);
    },
    getMutedCollectionSharingState: {
      params: {
        actorUri: { type: 'string', min: 1 }
      },
      async handler(this: MutedCollectionServiceThis, ctx: MutedCollectionContext) {
        return this.getMutedCollectionSharingStateForActor(ctx, ctx.params.actorUri);
      }
    },
    setMutedCollectionPublic: {
      params: {
        actorUri: { type: 'string', min: 1 },
        isPublic: { type: 'boolean', convert: true }
      },
      async handler(this: MutedCollectionServiceThis, ctx: MutedCollectionContext) {
        return this.setMutedCollectionPublicState(ctx, ctx.params.actorUri, ctx.params.isPublic);
      }
    }
  },
  activities: {
    followMutedCollection: {
      priority: 5,
      async match(this: MutedCollectionServiceThis, activity: ApObject, fetcher?: Fetcher) {
        return this.matchFollowMutedCollection(activity, fetcher);
      },
      async onReceive(
        this: MutedCollectionServiceThis,
        ctx: MutedCollectionContext,
        activity: ApObject,
        recipientUri: string
      ) {
        const targetCollectionUri = this.extractFollowTargetCollectionUri(activity);
        if (!targetCollectionUri) return;

        const ownerActorUri = this.getMutedCollectionOwnerUri(targetCollectionUri);
        if (!ownerActorUri || (recipientUri && recipientUri !== ownerActorUri)) {
          return;
        }

        const state = await this.getMutedCollectionSharingStateByCollectionUri(ctx, targetCollectionUri);
        if (!state.public) {
          this.logger.info('[muted] ignoring Follow for private muted collection', {
            targetCollectionUri,
            actor: this.extractActorUri(activity.actor)
          });
          return;
        }

        const followerUri = this.extractActorUri(activity.actor);
        if (!followerUri) return;

        const followersCollectionUri = await this.ensureMutedFollowersCollection(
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
          this.logger.warn('[muted] unable to accept muted-collection follow because owner outbox is missing', {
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
    undoFollowMutedCollection: {
      priority: 5,
      async match(this: MutedCollectionServiceThis, activity: ApObject, fetcher?: Fetcher) {
        return this.matchUndoFollowMutedCollection(activity, fetcher);
      },
      async onReceive(
        this: MutedCollectionServiceThis,
        ctx: MutedCollectionContext,
        activity: ApObject,
        recipientUri: string
      ) {
        const followActivity = await this.resolveUndoFollowObject(activity);
        const targetCollectionUri = this.extractFollowTargetCollectionUri(followActivity);
        if (!targetCollectionUri) return;

        const ownerActorUri = this.getMutedCollectionOwnerUri(targetCollectionUri);
        if (!ownerActorUri || (recipientUri && recipientUri !== ownerActorUri)) {
          return;
        }

        const state = await this.getMutedCollectionSharingStateByCollectionUri(ctx, targetCollectionUri);
        const followersCollectionUri =
          state.followersCollectionUri || `${targetCollectionUri}${this.settings.mutedFollowersCollectionOptions.path}`;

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
    async handleBackfillMutedCollections(this: MutedCollectionServiceThis, ctx: Caller) {
      const accounts = await ctx.call<ApObject[]>('auth.account.find');
      for (const account of accounts) {
        if (!account?.webId) continue;
        await this.ensureCollectionsForActor(ctx, account.webId as string);
      }
    },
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
    isMutedCollectionUri(this: MutedCollectionServiceThis, uri: unknown) {
      return actorListCollectionOwner(uri, 'muted', this.settings.baseUrl) !== null;
    },
    getMutedCollectionOwnerUri(this: MutedCollectionServiceThis, collectionUri: string) {
      return actorListCollectionOwner(collectionUri, 'muted', this.settings.baseUrl);
    },
    async resolveCollectionOwner(this: MutedCollectionServiceThis, ctx: Caller, collectionUri: string) {
      const actorUri = this.getMutedCollectionOwnerUri(collectionUri);
      if (!actorUri) {
        throw new Error(`[activitypub.muted] Unable to resolve dataset owner for collection ${collectionUri}`);
      }
      return { actorUri, dataset: await this.resolveActorDataset(ctx, actorUri) };
    },
    async resolveActorDataset(ctx: Caller, actorUri: string) {
      const account = await ctx.call<{ username?: string } | null>('auth.account.findByWebId', { webId: actorUri });
      const dataset = account?.username;
      if (!dataset) {
        throw new Error(`[activitypub.muted] Unable to resolve dataset for actor ${actorUri}`);
      }
      return dataset;
    },
    async getLocalActor(this: MutedCollectionServiceThis, ctx: Caller, actorUri: string, dataset?: string) {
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
    async matchFollowMutedCollection(this: MutedCollectionServiceThis, activity: ApObject, fetcher?: Fetcher) {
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
        match: this.isMutedCollectionUri(targetCollectionUri),
        dereferencedActivity
      };
    },
    async matchUndoFollowMutedCollection(this: MutedCollectionServiceThis, activity: ApObject, fetcher?: Fetcher) {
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
        match: this.isMutedCollectionUri(targetCollectionUri),
        dereferencedActivity: {
          ...dereferencedActivity,
          object: followActivity
        }
      };
    },
    async resolveUndoFollowObject(this: MutedCollectionServiceThis, activity: unknown, fetcher?: Fetcher) {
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
    patchDefaultFollowProcessors(this: MutedCollectionServiceThis) {
      const sideEffects = this.broker.getLocalService('activitypub.side-effects');
      if (!sideEffects || !Array.isArray(sideEffects.processors)) {
        this.logger.warn('[muted] activitypub.side-effects processors are not available for patching');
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

          if (this.isMutedCollectionUri(targetCollectionUri)) {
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
    async resolveMutedCollectionUri(this: MutedCollectionServiceThis, ctx: Caller, actorUri: string, dataset?: string) {
      const actor = await this.getLocalActor(ctx, actorUri, dataset);
      if (!actor || typeof actor !== 'object') return null;

      const mutedCollectionUri =
        normalizeResourceUri(actor.muted) ||
        normalizeResourceUri(actor['apods:muted']) ||
        normalizeResourceUri(actor[MUTED_PREDICATE]);
      // The link is in a profile its owner can edit: never follow it to someone else's list
      return mutedCollectionUri === `${actorUri}/muted` ? mutedCollectionUri : null;
    },
    async ensureCollectionsForActor(this: MutedCollectionServiceThis, ctx: Caller, actorUri: string) {
      const dataset = await this.resolveActorDataset(ctx, actorUri);

      await ctx.call(
        'activitypub.collections-registry.createAndAttachCollection',
        {
          objectUri: actorUri,
          collection: this.settings.mutedCollectionOptions
        },
        { meta: { webId: actorUri, dataset } }
      );

      const mutedCollectionUri = (await this.resolveMutedCollectionUri(ctx, actorUri, dataset)) || `${actorUri}/muted`;
      await this.ensureCollectionMetadata(ctx, mutedCollectionUri, actorUri, MUTED_OF_PREDICATE, dataset);

      const mutedState = await this.getMutedCollectionSharingStateByCollectionUri(ctx, mutedCollectionUri, dataset);
      if (mutedState.public) {
        await this.ensureMutedFollowersCollection(ctx, mutedCollectionUri, actorUri, dataset);
        await this.ensurePublicReadOnMutedCollection(ctx, mutedCollectionUri, actorUri, true, dataset);
      }
    },
    async ensureCollectionMetadata(
      this: MutedCollectionServiceThis,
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
    async ensureMutedFollowersCollection(
      this: MutedCollectionServiceThis,
      ctx: Caller,
      mutedCollectionUri: string,
      actorUri: string,
      dataset?: string
    ) {
      const resolvedDataset = dataset || (await this.resolveActorDataset(ctx, actorUri));
      const existingState = await this.getMutedCollectionSharingStateByCollectionUri(
        ctx,
        mutedCollectionUri,
        resolvedDataset
      );
      const followersCollectionUri =
        existingState.followersCollectionUri ||
        `${mutedCollectionUri}${this.settings.mutedFollowersCollectionOptions.path}`;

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
              summary: 'Followers of the muted collection',
              'semapps:dereferenceItems': false
            },
            contentType: MIME_TYPES.JSON,
            webId: actorUri,
            permissions: this.settings.mutedFollowersCollectionOptions.permissions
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
          resourceUri: mutedCollectionUri,
          webId: actorUri,
          triplesToAdd: [
            quad(namedNode(mutedCollectionUri), namedNode(AS_FOLLOWERS_PREDICATE), namedNode(followersCollectionUri))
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
    async detachMutedFollowersCollection(this: MutedCollectionServiceThis, ctx: Caller, mutedCollectionUri: string) {
      const owner = await this.resolveCollectionOwner(ctx, mutedCollectionUri);
      const state = await this.getMutedCollectionSharingStateByCollectionUri(ctx, mutedCollectionUri, owner.dataset);
      if (!state.followersCollectionUri) {
        return null;
      }

      await ctx.call(
        'ldp.resource.patch',
        {
          resourceUri: mutedCollectionUri,
          webId: owner.actorUri,
          triplesToRemove: [
            quad(
              namedNode(mutedCollectionUri),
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
    async setMutedCollectionPublicFlag(
      this: MutedCollectionServiceThis,
      ctx: Caller,
      mutedCollectionUri: string,
      isPublic: boolean
    ) {
      const owner = await this.resolveCollectionOwner(ctx, mutedCollectionUri);
      const trueLiteral = literal('true', namedNode(XSD_BOOLEAN));
      const patch: Record<string, unknown> = {
        resourceUri: mutedCollectionUri,
        webId: owner.actorUri,
        triplesToRemove: [quad(namedNode(mutedCollectionUri), namedNode(APODS_PUBLIC_MUTED_COLLECTION), trueLiteral)]
      };

      if (isPublic) {
        patch.triplesToAdd = [
          quad(namedNode(mutedCollectionUri), namedNode(APODS_PUBLIC_MUTED_COLLECTION), trueLiteral)
        ];
      }

      await ctx.call('ldp.resource.patch', patch, {
        meta: {
          dataset: owner.dataset,
          skipObjectsWatcher: true
        }
      });
    },
    async ensurePublicReadOnMutedCollection(
      this: MutedCollectionServiceThis,
      ctx: Caller,
      mutedCollectionUri: string,
      actorUri: string,
      isPublic: boolean,
      dataset?: string
    ) {
      const resolvedDataset = dataset || (await this.resolveActorDataset(ctx, actorUri));
      const collectionUri = normalizeResourceUri(mutedCollectionUri);
      if (!collectionUri) {
        return;
      }

      if (isPublic) {
        await ctx.call(
          'webacl.resource.addRights',
          {
            resourceUri: collectionUri,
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
          resourceUri: collectionUri,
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
    async getMutedCollectionSharingStateForActor(this: MutedCollectionServiceThis, ctx: Caller, actorUri: string) {
      const mutedCollectionUri = (await this.resolveMutedCollectionUri(ctx, actorUri)) || `${actorUri}/muted`;
      return this.getMutedCollectionSharingStateByCollectionUri(ctx, mutedCollectionUri);
    },
    async getMutedCollectionSharingStateByCollectionUri(
      this: MutedCollectionServiceThis,
      ctx: Caller,
      mutedCollectionUri: string,
      dataset?: string
    ) {
      const collectionUri = normalizeResourceUri(mutedCollectionUri);
      if (!collectionUri) {
        return {
          collectionUri: null,
          public: false,
          followersCollectionUri: null
        };
      }

      const actorUri = this.getMutedCollectionOwnerUri(collectionUri);
      if (!actorUri) {
        throw new Error(`[activitypub.muted] Unable to resolve dataset owner for collection ${collectionUri}`);
      }
      const resolvedDataset = dataset || (await this.resolveActorDataset(ctx, actorUri));

      const rows = await ctx.call<{ public?: { value?: unknown }; followersCollectionUri?: { value?: string } }[]>(
        'triplestore.query',
        {
          query: sanitizeSparqlQuery`
          SELECT ?public ?followersCollectionUri
          WHERE {
            OPTIONAL { <${collectionUri}> <${APODS_PUBLIC_MUTED_COLLECTION}> ?public . }
            OPTIONAL { <${collectionUri}> <${AS_FOLLOWERS_PREDICATE}> ?followersCollectionUri . }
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
        collectionUri,
        public: publicFlag,
        followersCollectionUri
      };
    },
    async setMutedCollectionPublicState(
      this: MutedCollectionServiceThis,
      ctx: Caller,
      actorUri: string,
      isPublic: boolean
    ) {
      await this.ensureCollectionsForActor(ctx, actorUri);

      const mutedCollectionUri = (await this.resolveMutedCollectionUri(ctx, actorUri)) || `${actorUri}/muted`;
      if (isPublic) {
        await this.ensureMutedFollowersCollection(ctx, mutedCollectionUri, actorUri);
        await this.setMutedCollectionPublicFlag(ctx, mutedCollectionUri, true);
        await this.ensurePublicReadOnMutedCollection(ctx, mutedCollectionUri, actorUri, true);
      } else {
        // Take the public read right away first: if a later step fails, the list is already closed
        await this.ensurePublicReadOnMutedCollection(ctx, mutedCollectionUri, actorUri, false);
        await this.setMutedCollectionPublicFlag(ctx, mutedCollectionUri, false);
        await this.detachMutedFollowersCollection(ctx, mutedCollectionUri);
      }

      return this.getMutedCollectionSharingStateByCollectionUri(ctx, mutedCollectionUri);
    }
  }
};

// Moleculer's service loader reads the default export.
export default ActivityPubMutedCollectionService;
