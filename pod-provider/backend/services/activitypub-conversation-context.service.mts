import { createRequire } from 'node:module';
import { MIME_TYPES } from '@semapps/mime-types';
import { retryWithBackoff } from '../utils/backoff.mts';

const require = createRequire(import.meta.url);

/** The parts of the @rdfjs/data-model factory the methods use. */
interface RdfDataModel {
  namedNode: (value: string) => unknown;
  triple: (subject: unknown, predicate: unknown, object: unknown) => unknown;
}
// @rdfjs/data-model is read with require(), as before: under Jest, an .mts file's default import of an ES module
// package gets the whole module instead of its default export (see docs/typescript.md).
const { namedNode, triple } = require('@rdfjs/data-model') as RdfDataModel;

const AS_CONTEXT_PREDICATE = 'https://www.w3.org/ns/activitystreams#context';
const AS_ATTRIBUTED_TO_PREDICATE = 'https://www.w3.org/ns/activitystreams#attributedTo';
const FEP_F228_CONTEXT_HISTORY_PREDICATE = 'https://w3id.org/fep/f228#contextHistory';
const FEP_BAD1_HISTORY_PREDICATE = 'https://w3id.org/fep/bad1#history';
const PUBLISHED_PREDICATE = 'https://www.w3.org/ns/activitystreams#published';
const ASC_ORDER = 'http://semapps.org/ns/core#AscOrder';

const NOTE_LIKE_TYPES = new Set<unknown>(['Note', 'Article', 'Page', 'Question']);
const SUPPORTED_ACTIVITY_TYPES = new Set(['Create', 'Update', 'Delete', 'Like', 'Add', 'Remove']);

/** An activity, an object or a collection, as the handler and the methods read them (JSON-LD). */
type LdObject = Record<string, unknown>;
/** An object of an activity: its URI or the object itself. */
type ActivityObject = string | LdObject | null;
/** An error as a Moleculer call throws it, as the retries test it. */
interface CodedError {
  code: number;
}
/** A collection's options, as activitypub.collections-registry.register takes them. */
interface CollectionOptions {
  path: string;
  attachToTypes: string[];
  attachPredicate: string;
  ordered: boolean;
  dereferenceItems: boolean;
  sortPredicate: string;
  sortOrder: string;
  permissions: Record<string, unknown>;
}
/** Options of a Moleculer call, as the service passes them. */
interface CallOptions {
  meta: Record<string, unknown>;
}
/** The parts of a Moleculer Context the handler and the methods use. */
interface ConversationContext {
  params?: { activity?: unknown };
  call: <T = unknown>(action: string, params: Record<string, unknown>, opts?: CallOptions) => Promise<T>;
}
/** The parts of the service the handler, the methods and started() use. */
interface ConversationContextServiceThis {
  settings: { postCollectionOptions: CollectionOptions; historyCollectionOptions: CollectionOptions };
  broker: { call: (action: string, params: CollectionOptions) => Promise<unknown> };
  logger: {
    warn: (message: string, details: Record<string, unknown>) => void;
    debug: (message: string, details: Record<string, unknown>) => void;
  };
  isInActorPod: (uri: unknown, actorUri: unknown) => boolean;
  getActivityType: (activity: LdObject) => string;
  getActorUri: (activity: LdObject) => string | null;
  getObject: (activity: LdObject) => ActivityObject;
  getObjectUri: (value: unknown) => string | null;
  isNoteLikeObject: (value: unknown) => boolean;
  extractContextCollectionUri: (object: unknown) => string | null;
  extractInReplyToUri: (object: unknown) => string | null;
  deriveRootFromContextCollection: (contextCollectionUri: unknown) => string | null;
  resolveConversationRootUri: (ctx: ConversationContext, input: RootInput) => Promise<string | null>;
  loadResource: (ctx: ConversationContext, resourceUri: string, dataset: string) => Promise<LdObject | null | undefined>;
  ensureConversationCollections: (
    ctx: ConversationContext,
    rootObjectUri: string,
    actorUri: string,
    dataset: string
  ) => Promise<{ contextCollectionUri: string; historyCollectionUri: string }>;
  awaitPersistedCollection: (
    ctx: ConversationContext,
    collectionUri: string,
    actorUri: string,
    dataset: string
  ) => Promise<void>;
  attachHistoryPointer: (
    ctx: ConversationContext,
    input: { contextCollectionUri: string; historyCollectionUri: string; dataset: string }
  ) => Promise<void>;
  attachContextCollectionAttributedTo: (
    ctx: ConversationContext,
    input: { contextCollectionUri: string; actorUri: string; dataset: string }
  ) => Promise<void>;
  addCollectionItem: (ctx: ConversationContext, input: CollectionItemInput) => Promise<void>;
}
/** What resolveConversationRootUri resolves the conversation root from. */
interface RootInput {
  activity: LdObject;
  object: ActivityObject;
  objectUri: string | null;
  actorUri: string;
  dataset: string;
}
/** The item addCollectionItem adds, and to which collection. */
interface CollectionItemInput {
  collectionUri: string;
  itemUri: string;
  actorUri: string;
  dataset: string;
}

export const ActivityPubConversationContextService = {
  name: 'activitypub.conversation-context',

  settings: {
    postCollectionOptions: {
      path: '/context',
      attachToTypes: ['Note', 'Article', 'Page', 'Question'],
      attachPredicate: AS_CONTEXT_PREDICATE,
      ordered: true,
      dereferenceItems: true,
      sortPredicate: PUBLISHED_PREDICATE,
      sortOrder: ASC_ORDER,
      permissions: {}
    },
    historyCollectionOptions: {
      path: '/context/history',
      attachToTypes: ['Note', 'Article', 'Page', 'Question'],
      attachPredicate: FEP_F228_CONTEXT_HISTORY_PREDICATE,
      ordered: true,
      dereferenceItems: true,
      sortPredicate: PUBLISHED_PREDICATE,
      sortOrder: ASC_ORDER,
      permissions: {}
    }
  },

  dependencies: ['activitypub.collections-registry', 'activitypub.collection', 'auth.account'],

  async started(this: ConversationContextServiceThis) {
    await this.broker.call('activitypub.collections-registry.register', this.settings.postCollectionOptions);
    await this.broker.call('activitypub.collections-registry.register', this.settings.historyCollectionOptions);
  },

  events: {
    'activitypub.outbox.posted': {
      async handler(this: ConversationContextServiceThis, ctx: ConversationContext) {
        const activity = ctx.params?.activity as LdObject | null | undefined;
        if (!activity || typeof activity !== 'object') return;

        const activityType = this.getActivityType(activity);
        if (!SUPPORTED_ACTIVITY_TYPES.has(activityType)) return;

        const actorUri = this.getActorUri(activity);
        if (!actorUri) return;

        const account = await ctx
          .call<{ username?: string } | null>('auth.account.findByWebId', { webId: actorUri })
          .catch(() => null);
        if (!account?.username) return;

        const object = this.getObject(activity);
        const objectUri = this.getObjectUri(object);

        const rootObjectUri = await this.resolveConversationRootUri(ctx, {
          activity,
          object,
          objectUri,
          actorUri,
          dataset: account.username
        });

        if (!rootObjectUri) return;

        // A conversation's collections live in the Pod that holds its root post. When the root is in
        // another Pod (another person on this provider, or another server), this Pod can neither create
        // nor add to them: every attempt failed with "Cannot create resource in non-existing
        // container" after spending writes and retries. Leave them to the root's own Pod.
        if (!this.isInActorPod(rootObjectUri, actorUri)) {
          this.logger.debug('[conversation-context] root is in another Pod; not touching its collections', {
            activityType,
            actorUri,
            rootObjectUri
          });
          return;
        }

        try {
          const { contextCollectionUri, historyCollectionUri } = await this.ensureConversationCollections(
            ctx,
            rootObjectUri,
            actorUri,
            account.username
          );

          // Keep the posts collection linked to its activity-history collection (FEP-bad1 style).
          await this.attachHistoryPointer(ctx, {
            contextCollectionUri,
            historyCollectionUri,
            dataset: account.username
          });

          // FEP-7888 §"Dereferencing and resolving": set `attributedTo` on the
          // context collection so consumers can identify the context owner.
          // We only do this when the root post belongs to this local actor —
          // i.e., when objectUri === rootObjectUri (this IS the root post) —
          // to avoid overwriting attribution when a replier triggers collection
          // creation for a root they don't own.
          if (this.isNoteLikeObject(object) && objectUri === rootObjectUri) {
            await this.attachContextCollectionAttributedTo(ctx, {
              contextCollectionUri,
              actorUri,
              dataset: account.username
            });
          }

          if (this.isNoteLikeObject(object) && objectUri) {
            await this.addCollectionItem(ctx, {
              collectionUri: contextCollectionUri,
              itemUri: objectUri,
              actorUri,
              dataset: account.username
            });
          }

          const activityUri = this.getObjectUri(activity);
          if (activityUri) {
            await this.addCollectionItem(ctx, {
              collectionUri: historyCollectionUri,
              itemUri: activityUri,
              actorUri,
              dataset: account.username
            });
          }
        } catch (error) {
          this.logger.warn('[conversation-context] failed to update conversation collections', {
            error: (error as Error | null | undefined)?.message,
            activityType,
            actorUri,
            rootObjectUri
          });
        }
      }
    }
  },

  methods: {
    /**
     * Whether a URI is inside the actor's own Pod. Pod resources sit under the actor's WebID
     * (`${webId}/data/...`), so a prefix match on the WebID with a path separator is exact; a
     * look-alike username (alice vs alice2) does not match.
     */
    isInActorPod(uri: unknown, actorUri: unknown) {
      if (typeof uri !== 'string' || typeof actorUri !== 'string' || !actorUri) return false;
      const podRoot = actorUri.endsWith('/') ? actorUri : `${actorUri}/`;
      return uri.startsWith(podRoot);
    },

    getActivityType(activity: LdObject) {
      const raw = activity?.type || activity?.['@type'];
      if (Array.isArray(raw)) {
        return typeof raw[0] === 'string' ? raw[0] : '';
      }
      return typeof raw === 'string' ? raw : '';
    },

    getActorUri(activity: LdObject) {
      const actor = activity?.actor as string | LdObject | null | undefined;
      if (typeof actor === 'string' && actor.trim().length > 0) return actor;
      if (actor && typeof actor === 'object') {
        const id = actor.id || actor['@id'];
        if (typeof id === 'string' && id.trim().length > 0) return id;
      }
      return null;
    },

    getObject(activity: LdObject) {
      const object = activity?.object as ActivityObject | unknown[] | undefined;
      if (!object) return null;
      if (typeof object === 'string') return object;
      if (typeof object === 'object' && !Array.isArray(object)) return object;
      return null;
    },

    getObjectUri(value: unknown) {
      if (typeof value === 'string') {
        const trimmed = value.trim();
        return trimmed.length > 0 ? trimmed : null;
      }
      if (value && typeof value === 'object') {
        const id = (value as LdObject).id || (value as LdObject)['@id'];
        if (typeof id === 'string' && id.trim().length > 0) return id;
      }
      return null;
    },

    isNoteLikeObject(value: unknown) {
      if (!value || typeof value !== 'object') return false;
      const raw = (value as LdObject).type || (value as LdObject)['@type'];
      if (typeof raw === 'string') return NOTE_LIKE_TYPES.has(raw);
      if (Array.isArray(raw)) return raw.some(type => typeof type === 'string' && NOTE_LIKE_TYPES.has(type));
      return false;
    },

    extractContextCollectionUri(object: unknown) {
      if (!object || typeof object !== 'object') return null;
      const context = (object as LdObject).context;
      if (typeof context === 'string' && context.trim().length > 0) return context;
      if (context && typeof context === 'object') {
        const id = (context as LdObject).id || (context as LdObject)['@id'];
        if (typeof id === 'string' && id.trim().length > 0) return id;
      }
      return null;
    },

    extractInReplyToUri(object: unknown) {
      if (!object || typeof object !== 'object') return null;
      const inReplyTo = (object as LdObject).inReplyTo;
      if (typeof inReplyTo === 'string' && inReplyTo.trim().length > 0) return inReplyTo;
      if (inReplyTo && typeof inReplyTo === 'object') {
        const id = (inReplyTo as LdObject).id || (inReplyTo as LdObject)['@id'];
        if (typeof id === 'string' && id.trim().length > 0) return id;
      }
      return null;
    },

    deriveRootFromContextCollection(contextCollectionUri: unknown) {
      if (typeof contextCollectionUri !== 'string') return null;
      const normalized = contextCollectionUri.trim().replace(/\/$/, '');
      if (normalized.endsWith('/context')) {
        return normalized.slice(0, -'/context'.length);
      }
      return null;
    },

    async resolveConversationRootUri(
      this: ConversationContextServiceThis,
      ctx: ConversationContext,
      // eslint-disable-next-line @typescript-eslint/no-unused-vars -- actorUri is passed though unused here
      { activity, object, objectUri, actorUri, dataset }: RootInput
    ) {
      if (this.isNoteLikeObject(object) && objectUri) {
        const contextCollectionUri = this.extractContextCollectionUri(object);
        const rootFromContext = this.deriveRootFromContextCollection(contextCollectionUri);
        if (rootFromContext) return rootFromContext;

        const inReplyToUri = this.extractInReplyToUri(object);
        if (inReplyToUri) {
          const parent = await this.loadResource(ctx, inReplyToUri, dataset).catch(() => null);
          const parentContext = this.extractContextCollectionUri(parent);
          const parentRoot = this.deriveRootFromContextCollection(parentContext);
          return parentRoot || inReplyToUri;
        }

        return objectUri;
      }

      // For non-post activities (Like/Delete/Add/Remove), try resolving from the target object.
      const candidateObjectUri = objectUri;
      if (!candidateObjectUri) return null;

      const target = await this.loadResource(ctx, candidateObjectUri, dataset).catch(() => null);
      if (!target) {
        // Best effort fallback: use the target URI itself as root.
        return candidateObjectUri;
      }

      const targetContext = this.extractContextCollectionUri(target);
      const targetRoot = this.deriveRootFromContextCollection(targetContext);
      if (targetRoot) return targetRoot;

      const targetInReplyTo = this.extractInReplyToUri(target);
      if (targetInReplyTo) {
        const parent = await this.loadResource(ctx, targetInReplyTo, dataset).catch(() => null);
        const parentContext = this.extractContextCollectionUri(parent);
        const parentRoot = this.deriveRootFromContextCollection(parentContext);
        return parentRoot || targetInReplyTo;
      }

      const actorContext = this.extractContextCollectionUri(activity);
      const actorRoot = this.deriveRootFromContextCollection(actorContext);
      if (actorRoot) return actorRoot;

      return candidateObjectUri;
    },

    async loadResource(ctx: ConversationContext, resourceUri: string, dataset: string) {
      return ctx.call<LdObject | null | undefined>(
        'ldp.resource.get',
        {
          resourceUri,
          accept: MIME_TYPES.JSON,
          webId: 'system'
        },
        { meta: { dataset, webId: 'system' } }
      );
    },

    async ensureConversationCollections(
      this: ConversationContextServiceThis,
      ctx: ConversationContext,
      rootObjectUri: string,
      actorUri: string,
      dataset: string
    ) {
      const contextCollectionUri = await retryWithBackoff(
        async () =>
          ctx.call<string>(
            'activitypub.collections-registry.createAndAttachCollection',
            {
              objectUri: rootObjectUri,
              collection: this.settings.postCollectionOptions
            },
            { meta: { webId: actorUri, dataset } }
          ),
        {
          maxRetries: 3,
          baseDelayMs: 100,
          maxDelayMs: 1500,
          retryIf: (err: unknown) => (err as CodedError)?.code === 429 || (err as CodedError)?.code >= 500
        }
      );

      const historyCollectionUri = await retryWithBackoff(
        async () =>
          ctx.call<string>(
            'activitypub.collections-registry.createAndAttachCollection',
            {
              objectUri: rootObjectUri,
              collection: this.settings.historyCollectionOptions
            },
            { meta: { webId: actorUri, dataset } }
          ),
        {
          maxRetries: 3,
          baseDelayMs: 100,
          maxDelayMs: 1500,
          retryIf: (err: unknown) => (err as CodedError)?.code === 429 || (err as CodedError)?.code >= 500
        }
      );

      // SemApps' registry can return a URI while a different Moleculer
      // replica is still creating the collection. Its in-memory
      // collectionsInCreation flag is not a distributed completion barrier.
      // Never issue a collection.add against an uncommitted collection.
      await this.awaitPersistedCollection(ctx, contextCollectionUri, actorUri, dataset);
      await this.awaitPersistedCollection(ctx, historyCollectionUri, actorUri, dataset);

      return { contextCollectionUri, historyCollectionUri };
    },

    async awaitPersistedCollection(ctx: ConversationContext, collectionUri: string, actorUri: string, dataset: string) {
      // Read-only, bounded verification: do not create a duplicate collection
      // or infer existence from a registry URI. No global account scans.
      for (let attempt = 0; attempt < 10; attempt += 1) {
        const exists = await ctx.call(
          'activitypub.collection.exist',
          { resourceUri: collectionUri, webId: 'system' },
          { meta: { dataset, webId: 'system', $cache: false } }
        );
        if (exists === true) return;
        if (attempt < 9) await new Promise(resolve => setTimeout(resolve, Math.min(50 * (attempt + 1), 300)));
      }
      const error: Error & { code?: string } = new Error('Conversation collection was not durably created before use');
      error.code = 'CONVERSATION_COLLECTION_NOT_READY';
      throw error;
    },

    async attachHistoryPointer(
      this: ConversationContextServiceThis,
      ctx: ConversationContext,
      { contextCollectionUri, historyCollectionUri, dataset }: { contextCollectionUri: string; historyCollectionUri: string; dataset: string }
    ) {
      await retryWithBackoff(
        async () =>
          ctx.call(
            'ldp.resource.patch',
            {
              resourceUri: contextCollectionUri,
              triplesToAdd: [
                triple(
                  namedNode(contextCollectionUri),
                  namedNode(FEP_BAD1_HISTORY_PREDICATE),
                  namedNode(historyCollectionUri)
                )
              ],
              webId: 'system'
            },
            { meta: { dataset, webId: 'system' } }
          ),
        {
          maxRetries: 2,
          baseDelayMs: 50,
          maxDelayMs: 500,
          retryIf: (err: unknown) => (err as CodedError)?.code === 429 || (err as CodedError)?.code >= 500
        }
      ).catch(error => {
        this.logger.debug('[conversation-context] failed to attach history pointer', {
          contextCollectionUri,
          historyCollectionUri,
          error: (error as Error | null | undefined)?.message
        });
      });
    },

    /**
     * FEP-7888 §"Dereferencing and resolving": patch the context collection to
     * carry `attributedTo` pointing to the root post's author.  This lets
     * remote consumers identify the context owner and CC them when interacting
     * within the same context.
     *
     * Applied only when the local actor created the root post, so attribution
     * is never overwritten by a replier who happens to trigger collection
     * initialisation first.
     */
    async attachContextCollectionAttributedTo(
      this: ConversationContextServiceThis,
      ctx: ConversationContext,
      { contextCollectionUri, actorUri, dataset }: { contextCollectionUri: string; actorUri: string; dataset: string }
    ) {
      await retryWithBackoff(
        async () =>
          ctx.call(
            'ldp.resource.patch',
            {
              resourceUri: contextCollectionUri,
              triplesToAdd: [
                triple(namedNode(contextCollectionUri), namedNode(AS_ATTRIBUTED_TO_PREDICATE), namedNode(actorUri))
              ],
              webId: 'system'
            },
            { meta: { dataset, webId: 'system' } }
          ),
        {
          maxRetries: 2,
          baseDelayMs: 50,
          maxDelayMs: 500,
          retryIf: (err: unknown) => (err as CodedError)?.code === 429 || (err as CodedError)?.code >= 500
        }
      ).catch(error => {
        this.logger.debug('[conversation-context] failed to attach attributedTo to context collection', {
          contextCollectionUri,
          actorUri,
          error: (error as Error | null | undefined)?.message
        });
      });
    },

    async addCollectionItem(ctx: ConversationContext, { collectionUri, itemUri, actorUri, dataset }: CollectionItemInput) {
      await retryWithBackoff(
        async () => {
          const alreadyPresent = await ctx
            .call<boolean>('activitypub.collection.includes', { collectionUri, itemUri }, { meta: { webId: actorUri, dataset } })
            .catch(() => false);

          if (alreadyPresent) return;

          await ctx.call(
            'activitypub.collection.add',
            { collectionUri, itemUri },
            { meta: { webId: actorUri, dataset } }
          );
        },
        {
          maxRetries: 3,
          baseDelayMs: 100,
          maxDelayMs: 1000,
          retryIf: (err: unknown) => (err as CodedError)?.code === 429 || (err as CodedError)?.code >= 500
        }
      );
    }
  }
};

// Moleculer's service loader reads the default export.
export default ActivityPubConversationContextService;
