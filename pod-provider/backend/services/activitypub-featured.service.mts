/**
 * Pinned posts: the actor's `featured` collection (toot:featured), as Mastodon, Pleroma/Akkoma, Misskey and
 * GoToSocial read it, and the ActivityPub Add and Remove that pin and unpin a post.
 *
 *  - The collection is attached to every new actor (Mastodon only accepts a pin Add whose target is the
 *    featured URI already on the actor) and made on the first pin for actors created before it existed.
 *  - Pinning is an `Add { object: <post>, target: <featured> }` sent through the outbox; unpinning is the
 *    matching `Remove`. pin()/unpin() below send them as transient activities, so each costs one store write
 *    (the collection item) and nothing else is stored; a client that posts the Add to the outbox itself gets the
 *    same checks.
 *  - Only the actor's own post can be pinned, never a direct message, and at most POD_MAX_PINNED_POSTS (5, as
 *    Mastodon) at a time. A rejected pin throws before anything is stored or delivered.
 *  - Readers get the items as the posts themselves, each read with the reader's own rights, so a followers-only
 *    pin shows only to those who may read it.
 *  - Deleting a pinned post unpins it.
 *
 * The federation sidecar turns the Add and Remove into the profile's pinnedPost on ATProto (the newest public pin).
 */
import urlJoin from 'url-join';
import moleculer from 'moleculer';
import { ActivitiesHandlerMixin, ACTIVITY_TYPES, ACTOR_TYPES } from '@semapps/activitypub';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { sanitizeSparqlQuery } from '@semapps/triplestore';

const { MoleculerError } = moleculer.Errors;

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
interface FeaturedContext extends Caller {
  params: Record<string, unknown>;
  meta: Record<string, unknown>;
}
interface FeaturedServiceThis {
  settings: {
    featuredCollectionOptions: Record<string, unknown> & { path: string };
    maxPinnedPosts: number;
  };
  knownCollections: Set<string>;
  broker: Caller;
  featuredUri: (actorUri: string) => string;
  systemOpts: (actorUri: string) => CallOpts;
  ensureFeatured: (ctx: Caller, actorUri: string) => Promise<string>;
  featuredExists: (ctx: Caller, actorUri: string) => Promise<boolean>;
  listPinned: (ctx: Caller, actorUri: string) => Promise<string[]>;
  isPinned: (ctx: Caller, actorUri: string, postUri: string) => Promise<boolean>;
  matchFeaturedTarget: (activity: ApObject, type: string, fetcher?: Fetcher) => Promise<MatchResult>;
  checkPinnable: (post: ApObject, actorUri: string) => void;
  readOwnPost: (ctx: Caller, actorUri: string, postUri: string) => Promise<ApObject | null>;
  sendPinActivity: (ctx: FeaturedContext, type: string, postUri: string) => Promise<{ pinned: string[] }>;
}

export const FEATURED_PREDICATE = 'http://joinmastodon.org/ns#featured';
const AS = 'https://www.w3.org/ns/activitystreams#';
const AS_PUBLIC = [`${AS}Public`, 'as:Public', 'Public'];
const DESC_ORDER = 'http://semapps.org/ns/core#DescOrder';
const SAFE_IRI = /^https?:\/\/[^\s<>"{}|\\^`]+$/;

/** The id of a value that may be a string, an object with id/@id, or neither. */
export function idOf(value: unknown): string | null {
  if (typeof value === 'string' && value) return value;
  if (value && typeof value === 'object') {
    const id = (value as ApObject).id ?? (value as ApObject)['@id'];
    if (typeof id === 'string' && id) return id;
  }
  return null;
}

function typesOf(value: unknown): string[] {
  if (!value || typeof value !== 'object') return [];
  const raw = (value as ApObject).type ?? (value as ApObject)['@type'];
  return (Array.isArray(raw) ? raw : [raw]).filter((type): type is string => typeof type === 'string');
}

function idsOf(value: unknown): string[] {
  return (Array.isArray(value) ? value : value === undefined || value === null ? [] : [value])
    .map(idOf)
    .filter((id): id is string => Boolean(id));
}

/**
 * Whether a post is a direct message, as far as pinning goes: it is addressed neither to the public nor to the
 * author's followers. Mastodon refuses to pin those, and so does Bluesky (DMs are never posts there).
 */
export function isDirectAudience(post: ApObject, followersUri: string | null): boolean {
  const audience = [...idsOf(post.to), ...idsOf(post.cc), ...idsOf(post.audience)];
  if (audience.some(id => AS_PUBLIC.includes(id))) return false;
  if (followersUri && audience.includes(followersUri)) return false;
  return true;
}

/** Whether a post is addressed to the public (so it can show as the pinned post on ATProto). */
export function isPublicAudience(post: ApObject): boolean {
  return [...idsOf(post.to), ...idsOf(post.cc)].some(id => AS_PUBLIC.includes(id));
}

const ActivityPubFeaturedService = {
  name: 'activitypub.featured',
  mixins: [ActivitiesHandlerMixin],
  settings: {
    featuredCollectionOptions: {
      path: '/featured',
      attachToTypes: Object.values(ACTOR_TYPES),
      attachPredicate: FEATURED_PREDICATE,
      ordered: true,
      // Each pin is read with the reader's rights: a followers-only pin is left out for everyone else.
      dereferenceItems: true,
      sortPredicate: `${AS}published`,
      sortOrder: DESC_ORDER,
      permissions: { anon: { read: true } }
    },
    maxPinnedPosts: Math.max(1, Number.parseInt(process.env.POD_MAX_PINNED_POSTS || '', 10) || 5)
  },
  dependencies: ['activitypub.collection', 'activitypub.collections-registry', 'activitypub.outbox', 'triplestore'],
  created(this: FeaturedServiceThis) {
    // Featured collections this process has seen exist: each is checked once.
    this.knownCollections = new Set();
  },
  async started(this: FeaturedServiceThis) {
    await this.broker.call('activitypub.collections-registry.register', this.settings.featuredCollectionOptions);
  },
  actions: {
    /** The actor's pinned post URIs, newest first. */
    list: {
      visibility: 'public',
      params: { actorUri: { type: 'string', min: 1 } },
      async handler(this: FeaturedServiceThis, ctx: FeaturedContext) {
        return { pinned: await this.listPinned(ctx, ctx.params.actorUri as string) };
      }
    },
    /** Pin one of the actor's posts: an Add to their featured collection, sent to their followers. */
    pin: {
      visibility: 'public',
      params: { actorUri: { type: 'string', min: 1 }, object: { type: 'string', min: 1 } },
      async handler(this: FeaturedServiceThis, ctx: FeaturedContext) {
        return this.sendPinActivity(ctx, ACTIVITY_TYPES.ADD, ctx.params.object as string);
      }
    },
    /** Unpin a post: a Remove from the featured collection, sent to the followers. */
    unpin: {
      visibility: 'public',
      params: { actorUri: { type: 'string', min: 1 }, object: { type: 'string', min: 1 } },
      async handler(this: FeaturedServiceThis, ctx: FeaturedContext) {
        return this.sendPinActivity(ctx, ACTIVITY_TYPES.REMOVE, ctx.params.object as string);
      }
    }
  },
  activities: {
    pinPost: {
      async match(this: FeaturedServiceThis, activity: ApObject, fetcher?: Fetcher) {
        return this.matchFeaturedTarget(activity, ACTIVITY_TYPES.ADD, fetcher);
      },
      async onEmit(this: FeaturedServiceThis, ctx: Caller, activity: ApObject, emitterUri: string) {
        if (idOf(activity.target) !== this.featuredUri(emitterUri)) {
          throw new MoleculerError('A post can only be pinned to your own featured collection', 400, 'PIN_TARGET');
        }
        const post = activity.object as ApObject;
        const postUri = idOf(post);
        if (!postUri || !SAFE_IRI.test(postUri)) throw new MoleculerError('Unknown post', 400, 'PIN_OBJECT');
        this.checkPinnable(post, emitterUri);
        if (await this.isPinned(ctx, emitterUri, postUri)) return;
        const pinned = await this.listPinned(ctx, emitterUri);
        if (pinned.length >= this.settings.maxPinnedPosts) {
          throw new MoleculerError(`You can pin up to ${this.settings.maxPinnedPosts} posts`, 422, 'PIN_LIMIT_REACHED');
        }
        const collectionUri = await this.ensureFeatured(ctx, emitterUri);
        await ctx.call('activitypub.collection.add', { collectionUri, itemUri: postUri }, this.systemOpts(emitterUri));
      }
    },
    unpinPost: {
      async match(this: FeaturedServiceThis, activity: ApObject, fetcher?: Fetcher) {
        return this.matchFeaturedTarget(activity, ACTIVITY_TYPES.REMOVE, fetcher);
      },
      async onEmit(this: FeaturedServiceThis, ctx: Caller, activity: ApObject, emitterUri: string) {
        if (idOf(activity.target) !== this.featuredUri(emitterUri)) return;
        const postUri = idOf(activity.object);
        if (!postUri || !SAFE_IRI.test(postUri)) return;
        if (!(await this.isPinned(ctx, emitterUri, postUri))) return;
        await ctx.call(
          'activitypub.collection.remove',
          { collectionUri: this.featuredUri(emitterUri), itemUri: postUri },
          this.systemOpts(emitterUri)
        );
      }
    },
    unpinDeletedPost: {
      async match(activity: ApObject) {
        // The object of a Delete is gone (or a Tombstone) by the time handlers run: its URI is enough.
        return { match: typesOf(activity).includes(ACTIVITY_TYPES.DELETE), dereferencedActivity: activity };
      },
      async onEmit(this: FeaturedServiceThis, ctx: Caller, activity: ApObject, emitterUri: string) {
        const postUri = idOf(activity.object);
        if (!postUri || !SAFE_IRI.test(postUri)) return;
        // One read per deleted post; a write only when it was pinned.
        if (!(await this.isPinned(ctx, emitterUri, postUri))) return;
        await ctx.call(
          'activitypub.collection.remove',
          { collectionUri: this.featuredUri(emitterUri), itemUri: postUri },
          this.systemOpts(emitterUri)
        );
      }
    }
  },
  methods: {
    featuredUri(this: FeaturedServiceThis, actorUri: string) {
      return urlJoin(actorUri, this.settings.featuredCollectionOptions.path);
    },
    systemOpts(actorUri: string): CallOpts {
      return { meta: { webId: 'system', dataset: getDatasetFromUri(actorUri) } };
    },
    async featuredExists(this: FeaturedServiceThis, ctx: Caller, actorUri: string) {
      const uri = this.featuredUri(actorUri);
      if (this.knownCollections.has(uri)) return true;
      const exists = await ctx.call<boolean>(
        'activitypub.collection.exist',
        { resourceUri: uri },
        this.systemOpts(actorUri)
      );
      if (exists) this.knownCollections.add(uri);
      return Boolean(exists);
    },
    async ensureFeatured(this: FeaturedServiceThis, ctx: Caller, actorUri: string) {
      const uri = this.featuredUri(actorUri);
      if (await this.featuredExists(ctx, actorUri)) return uri;
      // An actor made before pins existed: make the collection and put it on the actor (once).
      await ctx.call(
        'activitypub.collections-registry.createAndAttachCollection',
        { objectUri: actorUri, collection: this.settings.featuredCollectionOptions },
        { meta: { webId: actorUri, dataset: getDatasetFromUri(actorUri) } }
      );
      this.knownCollections.add(uri);
      return uri;
    },
    async listPinned(this: FeaturedServiceThis, ctx: Caller, actorUri: string) {
      if (!(await this.featuredExists(ctx, actorUri))) return [];
      const rows = await ctx.call<Record<string, { value: string }>[]>('triplestore.query', {
        query: sanitizeSparqlQuery`
          SELECT ?item ?published
          WHERE {
            <${this.featuredUri(actorUri)}> <https://www.w3.org/ns/activitystreams#items> ?item .
            OPTIONAL { ?item <https://www.w3.org/ns/activitystreams#published> ?published . }
          }
          ORDER BY DESC(?published) DESC(STR(?item))
        `,
        accept: MIME_TYPES.JSON,
        dataset: getDatasetFromUri(actorUri),
        webId: 'system'
      });
      return (Array.isArray(rows) ? rows : [])
        .map(row => row?.item?.value)
        .filter((uri): uri is string => typeof uri === 'string');
    },
    async isPinned(this: FeaturedServiceThis, ctx: Caller, actorUri: string, postUri: string) {
      if (!(await this.featuredExists(ctx, actorUri))) return false;
      const result = await ctx.call<unknown>('triplestore.query', {
        query: sanitizeSparqlQuery`
          ASK { <${this.featuredUri(actorUri)}> <https://www.w3.org/ns/activitystreams#items> <${postUri}> }
        `,
        accept: MIME_TYPES.JSON,
        dataset: getDatasetFromUri(actorUri),
        webId: 'system'
      });
      return result === true || (result as { boolean?: boolean } | null)?.boolean === true;
    },
    async matchFeaturedTarget(activity: ApObject, type: string, fetcher?: Fetcher) {
      if (!typesOf(activity).includes(type)) return { match: false, dereferencedActivity: activity };
      const target = idOf(activity.target);
      if (!target || !target.endsWith('/featured')) return { match: false, dereferencedActivity: activity };
      let object = activity.object;
      // An Add needs the post itself, to check whose it is and who it is for; a Remove needs only the URI.
      if (type === ACTIVITY_TYPES.ADD && typeof object === 'string' && fetcher) {
        try {
          object = await fetcher(object);
        } catch {
          return { match: true, dereferencedActivity: activity };
        }
      }
      return { match: true, dereferencedActivity: { ...activity, object } };
    },
    /** The actor's own post as stored, or null when it is gone (an unpin of a deleted post). */
    async readOwnPost(this: FeaturedServiceThis, ctx: Caller, actorUri: string, postUri: string) {
      try {
        const post = await ctx.call<ApObject>(
          'ldp.resource.get',
          { resourceUri: postUri, accept: MIME_TYPES.JSON, webId: actorUri },
          this.systemOpts(actorUri)
        );
        return post && typeof post === 'object' ? post : null;
      } catch {
        return null;
      }
    },
    checkPinnable(post: ApObject, actorUri: string) {
      if (!post || typeof post !== 'object' || typesOf(post).length === 0) {
        throw new MoleculerError('The post to pin could not be read', 400, 'PIN_OBJECT');
      }
      if (typesOf(post).includes('Tombstone')) throw new MoleculerError('That post was deleted', 400, 'PIN_OBJECT');
      if (idOf(post.attributedTo) !== actorUri) {
        throw new MoleculerError('Only your own posts can be pinned', 403, 'PIN_NOT_OWN_POST');
      }
      if (isDirectAudience(post, urlJoin(actorUri, 'followers'))) {
        throw new MoleculerError('Direct messages cannot be pinned', 400, 'PIN_DIRECT_MESSAGE');
      }
    },
    async sendPinActivity(this: FeaturedServiceThis, ctx: FeaturedContext, type: string, postUri: string) {
      const actorUri = ctx.params.actorUri as string;
      if (!SAFE_IRI.test(postUri)) throw new MoleculerError('Unknown post', 400, 'PIN_OBJECT');
      const actor = await ctx.call<ApObject>('activitypub.actor.get', { actorUri }, this.systemOpts(actorUri));
      const outbox = idOf(actor?.outbox);
      const followers = idOf(actor?.followers);
      if (!outbox) throw new MoleculerError('Actor has no outbox', 404, 'NOT_FOUND');
      // Nothing to tell anyone when the pin is already as asked: no delivery to every follower for a no-op.
      const alreadyPinned = await this.isPinned(ctx, actorUri, postUri);
      if (alreadyPinned === (type === ACTIVITY_TYPES.ADD)) {
        return { pinned: await this.listPinned(ctx, actorUri) };
      }
      const target =
        type === ACTIVITY_TYPES.ADD ? await this.ensureFeatured(ctx, actorUri) : this.featuredUri(actorUri);
      // Addressed like the post: a public pin is also unlisted-public (cc Public), so it reaches the bridge that sets
      // the pinned post on Bluesky, and is left out of search; a followers-only pin goes to the followers alone.
      const post = await this.readOwnPost(ctx, actorUri, postUri);
      const audience = !post || isPublicAudience(post) ? { cc: AS_PUBLIC[0] } : {};
      await ctx.call(
        'activitypub.outbox.post',
        {
          collectionUri: outbox,
          // Transient: the Add or Remove is delivered and handled, but not stored (the item is the only write).
          transient: true,
          '@context': 'https://www.w3.org/ns/activitystreams',
          // A distinct id each time, so a server that drops repeated activity ids still gets a pin after an unpin.
          id: `${actorUri}#${type.toLowerCase()}-featured-${Date.now().toString(36)}`,
          type,
          actor: actorUri,
          object: postUri,
          target,
          ...(followers ? { to: followers } : {}),
          ...audience
        },
        { meta: { webId: actorUri, dataset: getDatasetFromUri(actorUri) } }
      );
      return { pinned: await this.listPinned(ctx, actorUri) };
    }
  }
};

export default ActivityPubFeaturedService;
export { ActivityPubFeaturedService };
