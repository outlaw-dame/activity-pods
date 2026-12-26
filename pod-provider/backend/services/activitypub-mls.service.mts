/**
 * End-to-end encrypted direct messages on ActivityPub: the server side of the W3C SocialCG "MLS in ActivityPub"
 * spec (https://swicg.github.io/activitypub-e2ee/), the way Bonfire and Emissary send DMs.
 *
 * The devices hold the keys and do the encryption; the Pod only stores and routes opaque MLS bytes. Each actor
 * has two collections, both kept in their own Pod so they move with it:
 *  - `keyPackages` (mls:keyPackages, public): the KeyPackages the actor's devices published. A device posts
 *    Create{KeyPackage} to its outbox, which stores it in the Pod's mls/key-packages container and adds it here
 *    (the spec's Add{KeyPackage} does the same, and Remove or Delete take it out).
 *  - `messages` (mls:messages, owner only): every MLS activity the actor sent (Create{PrivateMessage},
 *    Create{Welcome}...) and every one they received that named them directly, newest first. A device reads it
 *    to catch up.
 *
 * Both collections are made when their first item arrives, not at signup, and the actor document links them
 * then (the federation sidecar already advertises their URIs on every actor). Each item added costs one store
 * write, the same as any collection item.
 *
 * The checks of what a device posts (media type, base64, size, addressed only to actors) are in
 * middlewares/mls-outbox.mts, before anything is stored.
 */
import { createHash } from 'crypto';
import urlJoin from 'url-join';
import { ActivitiesHandlerMixin, ACTIVITY_TYPES } from '@semapps/activitypub';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { MLS_NS } from '../utils/mls-jsonld-terms.mts';
import { MLS_KEY_PACKAGES_PATH } from '../lib/mls-containers.mts';
import {
  MLS_KEY_PACKAGE_TYPE,
  checkMlsObject,
  idOf,
  isAddressedTo,
  isKeyPackage,
  isMlsMessage,
  mlsTypeOf,
  typesOf
} from '../lib/mls-activitypub.mts';

type ApObject = Record<string, unknown>;
type Fetcher = (uri: string) => Promise<unknown>;
interface MatchResult {
  match: boolean;
  dereferencedActivity: ApObject;
}
interface CallOpts {
  meta?: Record<string, unknown>;
}
interface Caller {
  call: <T = unknown>(action: string, params?: object, opts?: CallOpts) => Promise<T>;
}
interface MlsContext extends Caller {
  params: Record<string, unknown>;
}
interface CollectionOptions {
  path: string;
  attachPredicate: string;
  ordered: boolean;
  dereferenceItems: boolean;
  sortPredicate: string;
  sortOrder: string;
  permissions: Record<string, unknown>;
}
interface ListedItem {
  uri: string;
  published: string | null;
}
interface MlsServiceThis {
  settings: {
    messagesCollectionOptions: CollectionOptions;
    keyPackagesCollectionOptions: CollectionOptions;
    maxPageSize: number;
  };
  knownCollections: Set<string>;
  logger: { warn: (message: string, detail?: Record<string, unknown>) => void };
  noteConversation: (ctx: Caller, ownerUri: string, activity: ApObject) => Promise<void>;
  announce: (ctx: Caller, ownerUri: string, activityUri: string) => Promise<void>;
  systemOpts: (actorUri: string) => CallOpts;
  collectionUri: (actorUri: string, kind: 'messages' | 'keyPackages') => string;
  ensureCollection: (ctx: Caller, actorUri: string, kind: 'messages' | 'keyPackages') => Promise<string>;
  collectionExists: (ctx: Caller, actorUri: string, kind: 'messages' | 'keyPackages') => Promise<boolean>;
  addItem: (ctx: Caller, actorUri: string, kind: 'messages' | 'keyPackages', itemUri: string) => Promise<void>;
  removeItem: (ctx: Caller, actorUri: string, kind: 'messages' | 'keyPackages', itemUri: string) => Promise<void>;
  matchCreate: (
    activity: ApObject,
    fetcher: Fetcher | undefined,
    test: (o: unknown) => boolean
  ) => Promise<MatchResult>;
  matchKeyPackageTarget: (activity: ApObject, type: string, fetcher?: Fetcher) => Promise<MatchResult>;
  listPage: (
    ctx: Caller,
    actorUri: string,
    kind: 'messages' | 'keyPackages',
    limit: number,
    cursor: string | null
  ) => Promise<{ items: ListedItem[]; next: string | null }>;
  readStored: (ctx: Caller, actorUri: string, uri: string) => Promise<ApObject | null>;
}

const AS = 'https://www.w3.org/ns/activitystreams#';
const DESC_ORDER = 'http://semapps.org/ns/core#DescOrder';
const MLS_MESSAGES = `${MLS_NS}messages`;
const MLS_KEY_PACKAGES = `${MLS_NS}keyPackages`;
const IRI_SAFE = /^https?:\/\/[^\s<>"{}|\\^`]+$/;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;

/** A page cursor: the last item's published date and URI, base64url JSON. */
export function encodeCursor(item: ListedItem): string {
  return Buffer.from(JSON.stringify({ p: item.published, u: item.uri })).toString('base64url');
}

export function decodeCursor(cursor: unknown): ListedItem | null {
  if (typeof cursor !== 'string' || !cursor || cursor.length > 2048) return null;
  try {
    const parsed = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed.u !== 'string' || !IRI_SAFE.test(parsed.u)) return null;
    if (parsed.p !== null && (typeof parsed.p !== 'string' || !ISO_DATE.test(parsed.p))) return null;
    return { uri: parsed.u, published: parsed.p };
  } catch {
    return null;
  }
}

/**
 * The SPARQL that lists a page of a collection, newest first (items without a published date last, then by
 * URI so the order is total), after `cursor` when given. `limit + 1` rows tell whether there is a next page.
 */
export function pageQuery(collectionUri: string, limit: number, cursor: ListedItem | null): string {
  const after = cursor
    ? cursor.published
      ? `FILTER(
          (BOUND(?published) && ?published < "${cursor.published}"^^<http://www.w3.org/2001/XMLSchema#dateTime>)
          || (BOUND(?published) && ?published = "${cursor.published}"^^<http://www.w3.org/2001/XMLSchema#dateTime> && STR(?item) < "${cursor.uri}")
          || !BOUND(?published)
        )`
      : `FILTER(!BOUND(?published) && STR(?item) < "${cursor.uri}")`
    : '';
  return `
    SELECT ?item ?published
    WHERE {
      <${collectionUri}> <${AS}items> ?item .
      OPTIONAL { ?item <${AS}published> ?published . }
      ${after}
    }
    ORDER BY DESC(BOUND(?published)) DESC(?published) DESC(STR(?item))
    LIMIT ${limit + 1}
  `;
}

const ActivityPubMlsService = {
  name: 'activitypub.mls',
  mixins: [ActivitiesHandlerMixin],
  settings: {
    messagesCollectionOptions: {
      path: '/messages',
      attachPredicate: MLS_MESSAGES,
      ordered: true,
      dereferenceItems: true,
      sortPredicate: `${AS}published`,
      sortOrder: DESC_ORDER,
      permissions: {}
    },
    keyPackagesCollectionOptions: {
      path: '/keyPackages',
      attachPredicate: MLS_KEY_PACKAGES,
      ordered: true,
      dereferenceItems: true,
      sortPredicate: `${AS}published`,
      sortOrder: DESC_ORDER,
      permissions: { anon: { read: true } }
    },
    maxPageSize: 50
  },
  dependencies: ['activitypub.collection', 'activitypub.collections-registry', 'triplestore'],
  created(this: MlsServiceThis) {
    // Collections this process has seen exist: each is checked once, then items go straight in.
    this.knownCollections = new Set();
  },
  actions: {
    /**
     * A page of the actor's KeyPackages, newest first, as stored (the spec's KeyPackage objects).
     * { items, next } where next is the cursor of the following page, or null.
     */
    listKeyPackages: {
      visibility: 'public',
      params: {
        actorUri: { type: 'string', min: 1 },
        limit: { type: 'number', integer: true, positive: true, optional: true, convert: true },
        cursor: { type: 'string', optional: true }
      },
      async handler(this: MlsServiceThis, ctx: MlsContext) {
        const { actorUri } = ctx.params as { actorUri: string };
        const limit = Math.min(Number(ctx.params.limit) || 20, this.settings.maxPageSize);
        const page = await this.listPage(ctx, actorUri, 'keyPackages', limit, (ctx.params.cursor as string) ?? null);
        const items: ApObject[] = [];
        for (const { uri } of page.items) {
          const keyPackage = await this.readStored(ctx, actorUri, uri);
          if (keyPackage && isKeyPackage(keyPackage) && checkMlsObject(keyPackage).ok) items.push(keyPackage);
        }
        return { items, next: page.next };
      }
    },

    /**
     * A page of the actor's MLS activities, newest first, each with its object embedded.
     * { items, next } where next is the cursor of the following page, or null.
     */
    listMessages: {
      visibility: 'public',
      params: {
        actorUri: { type: 'string', min: 1 },
        limit: { type: 'number', integer: true, positive: true, optional: true, convert: true },
        cursor: { type: 'string', optional: true }
      },
      async handler(this: MlsServiceThis, ctx: MlsContext) {
        const { actorUri } = ctx.params as { actorUri: string };
        const limit = Math.min(Number(ctx.params.limit) || 20, this.settings.maxPageSize);
        const page = await this.listPage(ctx, actorUri, 'messages', limit, (ctx.params.cursor as string) ?? null);
        const items: ApObject[] = [];
        for (const { uri } of page.items) {
          const activity = await this.readStored(ctx, actorUri, uri);
          if (!activity) continue;
          let object = activity.object;
          if (typeof object === 'string') object = await this.readStored(ctx, actorUri, object);
          if (!object || !isMlsMessage(object) || !checkMlsObject(object).ok) continue;
          // eslint-disable-next-line @typescript-eslint/no-unused-vars -- each item is served without its own context
          const { '@context': _ctx, ...rest } = object as ApObject;
          items.push({ ...activity, object: rest });
        }
        return { items, next: page.next };
      }
    },

    /** The URI of the actor's collection, made if it is not there yet (for clients that read it at once). */
    ensureCollections: {
      visibility: 'public',
      params: { actorUri: { type: 'string', min: 1 } },
      async handler(this: MlsServiceThis, ctx: MlsContext) {
        const actorUri = ctx.params.actorUri as string;
        return {
          messages: await this.ensureCollection(ctx, actorUri, 'messages'),
          keyPackages: await this.ensureCollection(ctx, actorUri, 'keyPackages')
        };
      }
    }
  },
  activities: {
    createMlsMessage: {
      async match(this: MlsServiceThis, activity: ApObject, fetcher?: Fetcher) {
        return this.matchCreate(activity, fetcher, isMlsMessage);
      },
      async onEmit(this: MlsServiceThis, ctx: Caller, activity: ApObject, emitterUri: string) {
        const activityUri = idOf(activity);
        if (activityUri) await this.addItem(ctx, emitterUri, 'messages', activityUri);
        await this.noteConversation(ctx, emitterUri, activity);
        if (activityUri) await this.announce(ctx, emitterUri, activityUri);
      },
      async onReceive(this: MlsServiceThis, ctx: Caller, activity: ApObject, recipientUri: string) {
        const activityUri = idOf(activity);
        // Only a copy that names the recipient is one of their messages (the spec forbids collection addressing),
        // and only one the server can store as the spec describes it.
        if (!activityUri || activityUri.includes('#')) return;
        if (!isAddressedTo(activity, recipientUri)) return;
        if (!checkMlsObject(activity.object).ok) return;
        await this.addItem(ctx, recipientUri, 'messages', activityUri);
        await this.noteConversation(ctx, recipientUri, activity);
        await this.announce(ctx, recipientUri, activityUri);
      }
    },
    createKeyPackage: {
      async match(this: MlsServiceThis, activity: ApObject, fetcher?: Fetcher) {
        return this.matchCreate(activity, fetcher, isKeyPackage);
      },
      async onEmit(this: MlsServiceThis, ctx: Caller, activity: ApObject, emitterUri: string) {
        const keyPackageUri = idOf(activity.object);
        if (keyPackageUri) await this.addItem(ctx, emitterUri, 'keyPackages', keyPackageUri);
      }
    },
    addKeyPackage: {
      async match(this: MlsServiceThis, activity: ApObject, fetcher?: Fetcher) {
        return this.matchKeyPackageTarget(activity, ACTIVITY_TYPES.ADD, fetcher);
      },
      async onEmit(this: MlsServiceThis, ctx: Caller, activity: ApObject, emitterUri: string) {
        if (idOf(activity.target) !== this.collectionUri(emitterUri, 'keyPackages')) return;
        const keyPackage = activity.object as ApObject;
        // Only the actor's own KeyPackages go in their collection.
        if (idOf(keyPackage.attributedTo) !== emitterUri) return;
        const keyPackageUri = idOf(keyPackage);
        if (keyPackageUri) await this.addItem(ctx, emitterUri, 'keyPackages', keyPackageUri);
      }
    },
    removeKeyPackage: {
      async match(this: MlsServiceThis, activity: ApObject, fetcher?: Fetcher) {
        return this.matchKeyPackageTarget(activity, ACTIVITY_TYPES.REMOVE, fetcher);
      },
      async onEmit(this: MlsServiceThis, ctx: Caller, activity: ApObject, emitterUri: string) {
        if (idOf(activity.target) !== this.collectionUri(emitterUri, 'keyPackages')) return;
        const keyPackageUri = idOf(activity.object);
        if (keyPackageUri) await this.removeItem(ctx, emitterUri, 'keyPackages', keyPackageUri);
      }
    },
    deleteKeyPackage: {
      async match(activity: ApObject) {
        // The object of a Delete is gone (or a Tombstone) by the time handlers run, so its URI, or the Tombstone's
        // formerType, is all there is. Only a Delete of something in the KeyPackages container matches, so deleting
        // a post costs nothing here.
        const object = activity.object as ApObject | string | undefined;
        const uri = idOf(object);
        const formerType = object && typeof object === 'object' ? { type: object.formerType } : null;
        const match =
          typesOf(activity).includes(ACTIVITY_TYPES.DELETE) &&
          Boolean(uri) &&
          ((uri as string).includes(`${MLS_KEY_PACKAGES_PATH}/`) || isKeyPackage(formerType));
        return { match, dereferencedActivity: activity };
      },
      async onEmit(this: MlsServiceThis, ctx: Caller, activity: ApObject, emitterUri: string) {
        const objectUri = idOf(activity.object);
        if (objectUri) await this.removeItem(ctx, emitterUri, 'keyPackages', objectUri);
      }
    }
  },
  methods: {
    /**
     * When the message names a conversation that `ownerUri`'s Pod keeps (services/chat-api.service.mts), give it
     * the conversation's next number. A failure is logged and leaves the message delivered: members then read it
     * in the actor's messages collection, as before conversations had an order.
     */
    async noteConversation(this: MlsServiceThis, ctx: Caller, ownerUri: string, activity: ApObject) {
      const object = activity.object;
      if (!object || typeof object !== 'object' || !(object as ApObject).conversation) return;
      try {
        await ctx.call('chat-api.noteConversationMessage', { ownerUri, activity }, this.systemOpts(ownerUri));
      } catch (error) {
        this.logger.warn('[activitypub.mls] could not number a conversation message', {
          activity: idOf(activity),
          error: error instanceof Error ? error.message : String(error)
        });
      }
    },
    /**
     * Tells the account's open screens that its messages changed, on the private realtime channel its notifications use
     * (services/notifications.service.mts): never who wrote or what, only that there is something to read. A failure
     * only loses the word: screens still read on a timer.
     */
    async announce(this: MlsServiceThis, ctx: Caller, ownerUri: string, activityUri: string) {
      try {
        await ctx.call(
          'realtime-private-emitter.publish',
          {
            topic: 'notifications',
            event: 'notification',
            principal: ownerUri,
            id: `chat:${createHash('sha256').update(activityUri).digest('hex')}`,
            payload: { type: 'chat' }
          },
          this.systemOpts(ownerUri)
        );
      } catch (error) {
        this.logger.warn('[activitypub.mls] live word of a message not sent', {
          error: error instanceof Error ? error.message : String(error)
        });
      }
    },
    systemOpts(actorUri: string): CallOpts {
      return { meta: { webId: 'system', dataset: getDatasetFromUri(actorUri) } };
    },
    collectionUri(this: MlsServiceThis, actorUri: string, kind: 'messages' | 'keyPackages') {
      const options =
        kind === 'messages' ? this.settings.messagesCollectionOptions : this.settings.keyPackagesCollectionOptions;
      return urlJoin(actorUri, options.path);
    },
    async collectionExists(this: MlsServiceThis, ctx: Caller, actorUri: string, kind: 'messages' | 'keyPackages') {
      const uri = this.collectionUri(actorUri, kind);
      if (this.knownCollections.has(uri)) return true;
      const exists = await ctx.call<boolean>(
        'activitypub.collection.exist',
        { resourceUri: uri },
        this.systemOpts(actorUri)
      );
      if (exists) this.knownCollections.add(uri);
      return Boolean(exists);
    },
    async ensureCollection(this: MlsServiceThis, ctx: Caller, actorUri: string, kind: 'messages' | 'keyPackages') {
      const uri = this.collectionUri(actorUri, kind);
      if (this.knownCollections.has(uri)) return uri;
      await ctx.call(
        'activitypub.collections-registry.createAndAttachCollection',
        {
          objectUri: actorUri,
          collection:
            kind === 'messages' ? this.settings.messagesCollectionOptions : this.settings.keyPackagesCollectionOptions
        },
        { meta: { webId: actorUri, dataset: getDatasetFromUri(actorUri) } }
      );
      this.knownCollections.add(uri);
      return uri;
    },
    async addItem(
      this: MlsServiceThis,
      ctx: Caller,
      actorUri: string,
      kind: 'messages' | 'keyPackages',
      itemUri: string
    ) {
      const collectionUri = await this.ensureCollection(ctx, actorUri, kind);
      await ctx.call('activitypub.collection.add', { collectionUri, itemUri }, this.systemOpts(actorUri));
    },
    async removeItem(
      this: MlsServiceThis,
      ctx: Caller,
      actorUri: string,
      kind: 'messages' | 'keyPackages',
      itemUri: string
    ) {
      // Nothing to remove from a collection that was never made.
      if (!(await this.collectionExists(ctx, actorUri, kind))) return;
      await ctx.call(
        'activitypub.collection.remove',
        { collectionUri: this.collectionUri(actorUri, kind), itemUri },
        this.systemOpts(actorUri)
      );
    },
    async matchCreate(activity: ApObject, fetcher: Fetcher | undefined, test: (o: unknown) => boolean) {
      if (!typesOf(activity).includes(ACTIVITY_TYPES.CREATE)) return { match: false, dereferencedActivity: activity };
      let object = activity.object;
      if (typeof object === 'string' && fetcher) {
        try {
          object = await fetcher(object);
        } catch {
          return { match: false, dereferencedActivity: activity };
        }
      }
      if (!test(object)) return { match: false, dereferencedActivity: activity };
      return { match: true, dereferencedActivity: { ...activity, object } };
    },
    async matchKeyPackageTarget(activity: ApObject, type: string, fetcher?: Fetcher) {
      if (!typesOf(activity).includes(type)) return { match: false, dereferencedActivity: activity };
      const target = idOf(activity.target);
      if (!target || !target.endsWith('/keyPackages')) return { match: false, dereferencedActivity: activity };
      let object = activity.object;
      if (typeof object === 'string' && fetcher && type === ACTIVITY_TYPES.ADD) {
        try {
          object = await fetcher(object);
        } catch {
          return { match: false, dereferencedActivity: activity };
        }
      }
      // A Remove needs only the URI; an Add needs the KeyPackage itself, to check whose it is.
      if (type === ACTIVITY_TYPES.ADD && mlsTypeOf(object) !== MLS_KEY_PACKAGE_TYPE) {
        return { match: false, dereferencedActivity: activity };
      }
      return { match: true, dereferencedActivity: { ...activity, object } };
    },
    async listPage(
      this: MlsServiceThis,
      ctx: Caller,
      actorUri: string,
      kind: 'messages' | 'keyPackages',
      limit: number,
      rawCursor: string | null
    ) {
      if (!(await this.collectionExists(ctx, actorUri, kind))) return { items: [], next: null };
      const cursor = rawCursor ? decodeCursor(rawCursor) : null;
      if (rawCursor && !cursor) throw Object.assign(new Error('Invalid cursor'), { code: 400, type: 'INVALID_CURSOR' });
      const rows = await ctx.call<Record<string, { value: string }>[]>('triplestore.query', {
        query: pageQuery(this.collectionUri(actorUri, kind), limit, cursor),
        accept: MIME_TYPES.JSON,
        dataset: getDatasetFromUri(actorUri),
        webId: 'system'
      });
      const items = (Array.isArray(rows) ? rows : [])
        .filter(row => typeof row?.item?.value === 'string')
        .map(row => ({ uri: (row.item as { value: string }).value, published: row.published?.value ?? null }));
      const hasMore = items.length > limit;
      const pageItems = items.slice(0, limit);
      const last = pageItems[pageItems.length - 1];
      return { items: pageItems, next: hasMore && last ? encodeCursor(last) : null };
    },
    async readStored(this: MlsServiceThis, ctx: Caller, actorUri: string, uri: string) {
      const opts = this.systemOpts(actorUri);
      try {
        const remote = await ctx.call<boolean>('ldp.remote.isRemote', { resourceUri: uri }, opts);
        const resource = remote
          ? await ctx.call<ApObject>(
              'ldp.remote.getStored',
              { resourceUri: uri, accept: MIME_TYPES.JSON, webId: 'system' },
              opts
            )
          : await ctx.call<ApObject>(
              'ldp.resource.get',
              { resourceUri: uri, accept: MIME_TYPES.JSON, webId: 'system' },
              opts
            );
        return resource && typeof resource === 'object' ? resource : null;
      } catch (error) {
        const code = (error as { code?: number }).code;
        if (code !== 404 && code !== 403) {
          this.logger.warn('[activitypub.mls] could not read a stored item', {
            uri,
            error: error instanceof Error ? error.message : String(error)
          });
        }
        return null;
      }
    }
  }
};

export default ActivityPubMlsService;
export { ActivityPubMlsService };
