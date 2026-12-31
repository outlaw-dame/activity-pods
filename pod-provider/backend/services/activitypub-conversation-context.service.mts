import { createRequire } from 'node:module';
import { MIME_TYPES } from '@semapps/mime-types';
import { retryWithBackoff } from '../utils/backoff.mts';
import { resolveStoredRootCreate } from '../middlewares/lazy-post-collections.mts';

const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as {
  BASE_URL?: string;
  LAZY_POST_COLLECTIONS?: boolean;
  CONVERSATION_RECORD_RECEIVED?: boolean;
};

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
const RECEIVED_ACTIVITY_TYPES = new Set(['Create', 'Update', 'Delete']);
const SAFE_IRI = /^https?:\/\/[^\s<>"{}|\\^`]+$/;
/** How many posts up a received reply's chain is followed to find its conversation. */
const MAX_ANCESTOR_HOPS = 8;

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
  attachToTypes?: string[];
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
  params?: { activity?: unknown; recipients?: unknown };
  call: <T = unknown>(action: string, params: Record<string, unknown>, opts?: CallOptions) => Promise<T>;
}
/** The parts of the service the handler, the methods and started() use. */
interface ConversationContextServiceThis {
  settings: {
    postCollectionOptions: CollectionOptions;
    historyCollectionOptions: CollectionOptions;
    lazyCollections: boolean;
    recordReceived: boolean;
  };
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
  loadResource: (
    ctx: ConversationContext,
    resourceUri: string,
    dataset: string
  ) => Promise<LdObject | null | undefined>;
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
  registrationOptions: (options: CollectionOptions) => CollectionOptions;
  recordInConversation: (ctx: ConversationContext, input: RecordInput) => Promise<void>;
  recordInConversationNow: (ctx: ConversationContext, input: RecordInput) => Promise<void>;
  conversationLocks?: Map<string, Promise<void>>;
  collectionExists: (ctx: ConversationContext, collectionUri: string, dataset: string) => Promise<boolean>;
  collectionIncludes: (
    ctx: ConversationContext,
    collectionUri: string,
    itemUri: string,
    dataset: string
  ) => Promise<boolean>;
  datasetFor: (uri: string, fallback: string) => string;
  recordReceived: (ctx: ConversationContext, input: ReceivedInput) => Promise<void>;
  verifiedRootInPod: (
    ctx: ConversationContext,
    input: { object: LdObject; recipientUri: string; dataset: string }
  ) => Promise<string | null>;
  rootFromAncestors: (
    ctx: ConversationContext,
    input: { parentUri: string; recipientUri: string; dataset: string }
  ) => Promise<string | null>;
  fetchAncestor: (ctx: ConversationContext, uri: string, recipientUri: string, dataset: string) => Promise<LdObject | null>;
  isReplyAllowed: (ctx: ConversationContext, activity: LdObject, senderUri: string) => Promise<boolean>;
  isSameAuthority: (uri: string, actorUri: string) => boolean;
  removeFromConversations: (
    ctx: ConversationContext,
    input: { objectUri: string; activityUri: string | null; recipientUri: string; dataset: string }
  ) => Promise<void>;
}
/** What recordInConversation records, and where. */
interface RecordInput {
  rootObjectUri: string;
  ownerUri: string;
  dataset: string;
  itemUri: string | null;
  activityUri: string | null;
  isRootPost: boolean;
  materialize: boolean;
}
/** A received activity, as recordReceived takes it. */
interface ReceivedInput {
  activity: LdObject;
  activityType: string;
  senderUri: string;
  recipientUri: string;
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
      // Anyone may read the collection; each reader sees only the posts they may read
      // (activitypub.collection.get dereferences every item with the reader's rights), as the
      // W3C Primer on replies asks and as SemApps' own replies collections already do.
      permissions: { anon: { read: true } }
    },
    historyCollectionOptions: {
      path: '/context/history',
      attachToTypes: ['Note', 'Article', 'Page', 'Question'],
      attachPredicate: FEP_F228_CONTEXT_HISTORY_PREDICATE,
      ordered: true,
      dereferenceItems: true,
      sortPredicate: PUBLISHED_PREDICATE,
      sortOrder: ASC_ORDER,
      permissions: { anon: { read: true } }
    },
    // Make the collections on the first reply instead of with every post (write cut 1). The
    // post carries links to them from the start: see middlewares/lazy-post-collections.mts.
    lazyCollections: CONFIG.LAZY_POST_COLLECTIONS !== false,
    // Add replies that other Pods and servers send to the root's conversation (FEP-7888).
    recordReceived: CONFIG.CONVERSATION_RECORD_RECEIVED !== false
  },

  dependencies: ['activitypub.collections-registry', 'activitypub.collection', 'auth.account'],

  async started(this: ConversationContextServiceThis) {
    await this.broker.call(
      'activitypub.collections-registry.register',
      this.registrationOptions(this.settings.postCollectionOptions)
    );
    await this.broker.call(
      'activitypub.collections-registry.register',
      this.registrationOptions(this.settings.historyCollectionOptions)
    );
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

        const isNoteLike = this.isNoteLikeObject(object);
        const isRootPost = isNoteLike && objectUri === rootObjectUri;
        const isReplyPost = isNoteLike && Boolean(objectUri) && objectUri !== rootObjectUri;

        try {
          await this.recordInConversation(ctx, {
            rootObjectUri,
            ownerUri: actorUri,
            dataset: account.username,
            itemUri: isNoteLike ? objectUri : null,
            activityUri: this.getObjectUri(activity),
            isRootPost,
            // A new top-level post has no conversation yet; its first reply makes one.
            materialize: !this.settings.lazyCollections || isReplyPost
          });
        } catch (error) {
          this.logger.warn('[conversation-context] failed to update conversation collections', {
            error: (error as Error | null | undefined)?.message,
            activityType,
            actorUri,
            rootObjectUri
          });
        }
      }
    },

    // FEP-7888: participants send their activity to the context's owner, and the owner adds it.
    // A reply from another Pod on this provider or from another server reaches the root's Pod
    // here; until now only the owner's own replies were ever added.
    'activitypub.inbox.received': {
      async handler(this: ConversationContextServiceThis, ctx: ConversationContext) {
        if (!this.settings.recordReceived) return;
        const activity = ctx.params?.activity as LdObject | null | undefined;
        const recipients = (ctx.params as { recipients?: unknown } | undefined)?.recipients;
        if (!activity || typeof activity !== 'object' || !Array.isArray(recipients)) return;

        const activityType = this.getActivityType(activity);
        if (!RECEIVED_ACTIVITY_TYPES.has(activityType)) return;
        const senderUri = this.getActorUri(activity);
        if (!senderUri) return;

        for (const recipientUri of recipients) {
          if (typeof recipientUri !== 'string' || recipientUri === senderUri) continue;
          try {
            await this.recordReceived(ctx, { activity, activityType, senderUri, recipientUri });
          } catch (error) {
            this.logger.warn('[conversation-context] failed to record a received reply', {
              error: (error as Error | null | undefined)?.message,
              activityType,
              senderUri,
              recipientUri
            });
          }
        }
      }
    }
  },

  methods: {
    /** The options to register a collection with: without attachToTypes when it is made on first use. */
    registrationOptions(this: ConversationContextServiceThis, options: CollectionOptions) {
      if (!this.settings.lazyCollections) return options;
      // eslint-disable-next-line @typescript-eslint/no-unused-vars -- attachToTypes is what is left out
      const { attachToTypes, ...rest } = options;
      return rest as CollectionOptions;
    },

    /**
     * Add a post and its activity to the conversation of a root post in the owner's Pod. Makes
     * the collections first when they don't exist yet and `materialize` is set; otherwise leaves
     * a conversation that doesn't exist yet alone (lazy mode: nothing to record).
     */
    async recordInConversation(this: ConversationContextServiceThis, ctx: ConversationContext, input: RecordInput) {
      // One conversation at a time per Pod: a server may deliver the same reply to a shared inbox and to a
      // personal one within milliseconds (WAFRN does), and two first replies racing to make the collections
      // left one of them adding to a history collection that the other had not made yet.
      const locks = (this.conversationLocks ??= new Map<string, Promise<void>>());
      const key = `${input.dataset}\u0000${input.rootObjectUri}`;
      const previous = locks.get(key) ?? Promise.resolve();
      let release: (() => void) | undefined;
      const current = new Promise<void>(resolve => {
        release = resolve;
      });
      const tail = previous.then(() => current);
      locks.set(key, tail);
      await previous;
      try {
        await this.recordInConversationNow(ctx, input);
      } finally {
        release?.();
        if (locks.get(key) === tail) locks.delete(key);
      }
    },

    async recordInConversationNow(
      this: ConversationContextServiceThis,
      ctx: ConversationContext,
      { rootObjectUri, ownerUri, dataset, itemUri, activityUri, isRootPost, materialize }: RecordInput
    ) {
      const contextCollectionUri = `${rootObjectUri}/context`;
      const historyCollectionUri = `${rootObjectUri}/context/history`;
      let created = false;
      let needsRootCreate = false;
      if (this.settings.lazyCollections) {
        const exists = await this.collectionExists(ctx, contextCollectionUri, dataset);
        if (!exists) {
          if (!materialize) return;
          await this.ensureConversationCollections(ctx, rootObjectUri, ownerUri, dataset);
          created = true;
          needsRootCreate = true;
        } else if (activityUri && !(await this.collectionExists(ctx, historyCollectionUri, dataset))) {
          // A conversation left without its history (an earlier attempt stopped halfway) gets it now.
          await this.ensureConversationCollections(ctx, rootObjectUri, ownerUri, dataset);
          await this.attachHistoryPointer(ctx, { contextCollectionUri, historyCollectionUri, dataset });
          needsRootCreate = true;
        }
      } else {
        await this.ensureConversationCollections(ctx, rootObjectUri, ownerUri, dataset);
      }

      // The links between the collections and their owner are written once, when they are made.
      // Up front (lazy mode off), the registry makes them, so they are written as before.
      if (created || !this.settings.lazyCollections) {
        await this.attachHistoryPointer(ctx, { contextCollectionUri, historyCollectionUri, dataset });
      }
      if (created || (!this.settings.lazyCollections && isRootPost)) {
        // FEP-7888: the context's attributedTo is its owner, the root post's author.
        await this.attachContextCollectionAttributedTo(ctx, { contextCollectionUri, actorUri: ownerUri, dataset });
      }
      // FEP-f228: the posts collection holds at least the top-level post.
      if (created && itemUri !== rootObjectUri) {
        await this.addCollectionItem(ctx, {
          collectionUri: contextCollectionUri,
          itemUri: rootObjectUri,
          actorUri: ownerUri,
          dataset
        });
      }
      if (itemUri) {
        await this.addCollectionItem(ctx, {
          collectionUri: contextCollectionUri,
          itemUri,
          actorUri: ownerUri,
          dataset
        });
      }
      // Capture the same original, persisted root Create exposed by a lazy
      // history GET. A transient lookup failure must not strand the root:
      // recheck missing membership during later admitted reply processing.
      // A bounded owner/outbox query checks existing history membership
      // before fetching the Create; a committed root needs no GET or write.
      if (needsRootCreate || (this.settings.lazyCollections && materialize && !isRootPost && activityUri)) {
        const rootCreateUri = await resolveStoredRootCreate(ctx, {
          rootUri: rootObjectUri,
          ownerUri,
          dataset,
          webId: ownerUri,
          baseUrl: CONFIG.BASE_URL,
          onlyIfMissingFromHistory: true
        }).catch(() => null);
        if (rootCreateUri && rootCreateUri !== activityUri) {
          await this.addCollectionItem(ctx, {
            collectionUri: historyCollectionUri,
            itemUri: rootCreateUri,
            actorUri: ownerUri,
            dataset
          });
        }
      }
      if (activityUri) {
        await this.addCollectionItem(ctx, {
          collectionUri: historyCollectionUri,
          itemUri: activityUri,
          actorUri: ownerUri,
          dataset
        });
      }
    },

    async collectionExists(ctx: ConversationContext, collectionUri: string, dataset: string) {
      const exists = await ctx
        .call(
          'activitypub.collection.exist',
          { resourceUri: collectionUri, webId: 'system' },
          { meta: { dataset, webId: 'system' } }
        )
        .catch(() => false);
      return exists === true;
    },

    async collectionIncludes(ctx: ConversationContext, collectionUri: string, itemUri: string, dataset: string) {
      const included = await ctx
        .call('activitypub.collection.includes', { collectionUri, itemUri }, { meta: { dataset, webId: 'system' } })
        .catch(() => false);
      return included === true;
    },

    /** The dataset a URI is read from: its own Pod when it is on this provider, else the reader's. */
    datasetFor(this: ConversationContextServiceThis, uri: string, fallback: string) {
      const base = CONFIG.BASE_URL;
      if (!base || !uri.startsWith(base.endsWith('/') ? base : `${base}/`)) return fallback;
      const [first] = uri.slice((base.endsWith('/') ? base : `${base}/`).length).split('/');
      try {
        return first ? decodeURIComponent(first) : fallback;
      } catch {
        return fallback;
      }
    },

    /** Record, in the recipient's Pod, a reply someone else sent into one of its conversations. */
    async recordReceived(
      this: ConversationContextServiceThis,
      ctx: ConversationContext,
      { activity, activityType, senderUri, recipientUri }: ReceivedInput
    ) {
      const account = await ctx
        .call<{ username?: string } | null>('auth.account.findByWebId', { webId: recipientUri })
        .catch(() => null);
      if (!account?.username) return;
      const dataset = account.username;
      const activityUri = this.getObjectUri(activity);
      let object = this.getObject(activity);
      const objectUri = this.getObjectUri(object);
      if (!objectUri || !SAFE_IRI.test(objectUri)) return;

      // A post belongs to its author's Pod (on this provider) or server (elsewhere): no one else can
      // create, edit or delete it, and an activity naming someone else's post is ignored.
      if (!this.isSameAuthority(objectUri, senderUri)) return;

      if (activityType === 'Delete') {
        await this.removeFromConversations(ctx, { objectUri, activityUri, recipientUri, dataset });
        return;
      }

      if (typeof object === 'string') {
        object = (await this.loadResource(ctx, object, this.datasetFor(object, dataset)).catch(() => null)) || null;
      }
      if (!this.isNoteLikeObject(object)) return;
      // A post's author sends it: an activity can't put someone else's post in a conversation.
      const author = this.getObjectUri((object as LdObject).attributedTo);
      if (author && author !== senderUri) return;

      const rootObjectUri = await this.verifiedRootInPod(ctx, { object: object as LdObject, recipientUri, dataset });
      if (!rootObjectUri || rootObjectUri === objectUri) return;

      if (activityType === 'Update') {
        // An edit is recorded only for a post the conversation already holds.
        if (!(await this.collectionIncludes(ctx, `${rootObjectUri}/context`, objectUri, dataset))) return;
        await this.recordInConversation(ctx, {
          rootObjectUri,
          ownerUri: recipientUri,
          dataset,
          itemUri: null,
          activityUri,
          isRootPost: false,
          materialize: false
        });
        return;
      }

      if (!(await this.isReplyAllowed(ctx, { ...activity, object }, senderUri))) {
        this.logger.debug("[conversation-context] reply not allowed by the post's reply policy; not added", {
          objectUri,
          rootObjectUri
        });
        return;
      }

      await this.recordInConversation(ctx, {
        rootObjectUri,
        ownerUri: recipientUri,
        dataset,
        itemUri: objectUri,
        activityUri,
        isRootPost: false,
        materialize: true
      });
    },

    /**
     * The root of the conversation a received reply belongs to, when that root is in the
     * recipient's Pod and the reply provably belongs to it (FEP-7888 asks the owner to check):
     * its parent is in the recipient's Pod and leads to that root, or its parent is already in
     * the root's conversation. A `context` the reply only claims is never enough.
     */
    async verifiedRootInPod(
      this: ConversationContextServiceThis,
      ctx: ConversationContext,
      { object, recipientUri, dataset }: { object: LdObject; recipientUri: string; dataset: string }
    ) {
      const parentUri = this.extractInReplyToUri(object);
      if (!parentUri || !SAFE_IRI.test(parentUri)) return null;

      if (this.isInActorPod(parentUri, recipientUri)) {
        const parent = await this.loadResource(ctx, parentUri, dataset).catch(() => null);
        if (!parent || !this.isNoteLikeObject(parent)) return null;
        if (!this.extractInReplyToUri(parent)) return parentUri;
        const parentRoot = this.deriveRootFromContextCollection(this.extractContextCollectionUri(parent));
        return parentRoot && this.isInActorPod(parentRoot, recipientUri) ? parentRoot : null;
      }

      const claimedRoot = this.deriveRootFromContextCollection(this.extractContextCollectionUri(object));
      if (
        claimedRoot &&
        this.isInActorPod(claimedRoot, recipientUri) &&
        (await this.collectionIncludes(ctx, `${claimedRoot}/context`, parentUri, dataset))
      ) {
        return claimedRoot;
      }
      // Servers that keep a context of their own (Mastodon) don't name ours on a reply to a
      // reply: follow the reply chain up, reading each post from its own server.
      return this.rootFromAncestors(ctx, { parentUri, recipientUri, dataset });
    },

    /**
     * The root in the recipient's Pod that a remote parent leads to, following inReplyTo from
     * each post's own server (never a copy someone sent), for at most MAX_ANCESTOR_HOPS posts.
     */
    async rootFromAncestors(
      this: ConversationContextServiceThis,
      ctx: ConversationContext,
      { parentUri, recipientUri, dataset }: { parentUri: string; recipientUri: string; dataset: string }
    ) {
      const seen = new Set<string>();
      let current = parentUri;
      for (let hop = 0; hop < MAX_ANCESTOR_HOPS; hop += 1) {
        if (seen.has(current)) return null;
        seen.add(current);
        if (this.isInActorPod(current, recipientUri)) {
          const post = await this.loadResource(ctx, current, dataset).catch(() => null);
          if (!post || !this.isNoteLikeObject(post)) return null;
          if (!this.extractInReplyToUri(post)) return current;
          const root = this.deriveRootFromContextCollection(this.extractContextCollectionUri(post));
          return root && this.isInActorPod(root, recipientUri) ? root : null;
        }
        const ancestor = await this.fetchAncestor(ctx, current, recipientUri, dataset).catch(() => null);
        if (!ancestor || !this.isNoteLikeObject(ancestor) || this.getObjectUri(ancestor) !== current) return null;
        const next = this.extractInReplyToUri(ancestor);
        if (!next || !SAFE_IRI.test(next)) return null;
        current = next;
      }
      return null;
    },

    /** A post read from where it lives: its Pod on this provider, otherwise its server, signed as the recipient. */
    async fetchAncestor(
      this: ConversationContextServiceThis,
      ctx: ConversationContext,
      uri: string,
      recipientUri: string,
      dataset: string
    ) {
      const podDataset = this.datasetFor(uri, '');
      if (podDataset) return (await this.loadResource(ctx, uri, podDataset)) || null;
      return (
        (await ctx.call<LdObject | null | undefined>(
          'ldp.remote.get',
          { resourceUri: uri, accept: MIME_TYPES.JSON, webId: recipientUri, strategy: 'networkOnly' },
          { meta: { webId: recipientUri, dataset } }
        )) || null
      );
    },

    /** Whether the parent's reply policy lets this reply in (the precheck remote replies already get). */
    async isReplyAllowed(
      this: ConversationContextServiceThis,
      ctx: ConversationContext,
      activity: LdObject,
      senderUri: string
    ) {
      try {
        const verdict = await ctx.call<{ accepted?: boolean } | null>('reply-policies.precheckInboundReply', {
          activity,
          replyActorUri: senderUri
        });
        return verdict?.accepted !== false;
      } catch (error) {
        // No reply-policies service means no reply policies; any other failure keeps the reply out.
        return (error as { type?: unknown } | null)?.type === 'SERVICE_NOT_FOUND';
      }
    },

    /** Same Pod (on this provider) or same origin (elsewhere) as the actor. */
    isSameAuthority(this: ConversationContextServiceThis, uri: string, actorUri: string) {
      if (this.datasetFor(actorUri, '') !== '') return this.isInActorPod(uri, actorUri);
      try {
        return new URL(uri).origin === new URL(actorUri).origin;
      } catch {
        return false;
      }
    },

    /** Take a deleted post out of every conversation in the recipient's Pod that holds it. */
    async removeFromConversations(
      this: ConversationContextServiceThis,
      ctx: ConversationContext,
      {
        objectUri,
        activityUri,
        recipientUri,
        dataset
      }: { objectUri: string; activityUri: string | null; recipientUri: string; dataset: string }
    ) {
      const rows = await ctx
        .call<{ root?: { value?: unknown } }[] | null>('triplestore.query', {
          query: `SELECT DISTINCT ?root WHERE { ?root <${AS_CONTEXT_PREDICATE}> ?collection . ?collection <https://www.w3.org/ns/activitystreams#items> <${objectUri}> . }`,
          accept: MIME_TYPES.JSON,
          dataset,
          webId: 'system'
        })
        .catch(() => null);
      for (const row of rows || []) {
        const rootObjectUri = row?.root?.value;
        if (typeof rootObjectUri !== 'string' || !this.isInActorPod(rootObjectUri, recipientUri)) continue;
        await ctx.call(
          'activitypub.collection.remove',
          { collectionUri: `${rootObjectUri}/context`, itemUri: objectUri },
          { meta: { dataset, webId: 'system' } }
        );
        if (activityUri) {
          await this.addCollectionItem(ctx, {
            collectionUri: `${rootObjectUri}/context/history`,
            itemUri: activityUri,
            actorUri: recipientUri,
            dataset
          });
        }
      }
    },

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
      {
        contextCollectionUri,
        historyCollectionUri,
        dataset
      }: { contextCollectionUri: string; historyCollectionUri: string; dataset: string }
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

    async addCollectionItem(
      ctx: ConversationContext,
      { collectionUri, itemUri, actorUri, dataset }: CollectionItemInput
    ) {
      await retryWithBackoff(
        async () => {
          const alreadyPresent = await ctx
            .call<boolean>(
              'activitypub.collection.includes',
              { collectionUri, itemUri },
              { meta: { webId: actorUri, dataset } }
            )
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
