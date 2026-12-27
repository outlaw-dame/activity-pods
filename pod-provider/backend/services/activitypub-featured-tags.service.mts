/**
 * Featured hashtags: the tags a person shows on their profile, as the actor's `featuredTags` collection
 * (toot:featuredTags), the form Mastodon publishes and reads.
 *
 * The owner's list is one of their preferences (user-settings-api, /api/dashboard/hashtags/featured). The collection
 * is written from it on each read, so there is no second copy to keep in step. publish() puts its address on the
 * actor the first time and sends an Update(actor), on which other servers read the collection again.
 */
import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { getDatasetFromUri } from '@semapps/ldp';
import { buildHashtagHref } from '../utils/hashtags.mts';

const { MoleculerError } = moleculer.Errors;
// Read with require(), as in management.mts: under Jest a default import of an ES module package gets the whole module.
const require = createRequire(import.meta.url);
const rdf = (require('@rdfjs/data-model').default || require('@rdfjs/data-model')) as {
  quad: (subject: unknown, predicate: unknown, object: unknown) => unknown;
  namedNode: (value: string) => unknown;
};

export const FEATURED_TAGS_PREDICATE = 'http://joinmastodon.org/ns#featuredTags';
const AS_CONTEXT = 'https://www.w3.org/ns/activitystreams';
const AS_PUBLIC = `${AS_CONTEXT}#Public`;

/** The address of a value that may be a string or an object with an id. */
function idOf(value: unknown): string | null {
  const id =
    value && typeof value === 'object'
      ? (value as Record<string, unknown>).id ?? (value as Record<string, unknown>)['@id']
      : value;
  return typeof id === 'string' && id ? id : null;
}

interface FeaturedTagsContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown>;
  call: <T = unknown>(action: string, params?: object, opts?: { meta?: Record<string, unknown> }) => Promise<T>;
}
interface FeaturedTagsServiceThis {
  settings: { routePath: string };
  broker: { call: (action: string, params: object) => Promise<unknown> };
  collectionUri: (webId: string, username: string) => string;
}
interface Account {
  webId?: string;
  username?: string;
  deletedAt?: string;
}

export const ActivityPubFeaturedTagsService = {
  name: 'activitypub-featured-tags',
  dependencies: ['api', 'auth.account', 'user-settings-api'],

  settings: {
    routePath: '/api/featured-tags'
  },

  async started(this: FeaturedTagsServiceThis) {
    await this.broker.call('api.addRoute', {
      route: {
        name: 'activitypub-featured-tags',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        aliases: { 'GET /:username': 'activitypub-featured-tags.get' }
      },
      toBottom: false
    });
  },

  actions: {
    /** The public collection. */
    async get(this: FeaturedTagsServiceThis, ctx: FeaturedTagsContext) {
      const username = String(ctx.params.username || '');
      const account = username ? await ctx.call<Account | null>('auth.account.findByUsername', { username }) : null;
      if (!account?.webId || account.deletedAt) throw new MoleculerError('Not found', 404, 'NOT_FOUND');
      const { webId } = account;
      const hashtags = await ctx.call<{ tag: string; name: string }[]>('user-settings-api.readFeaturedHashtags', {
        webId
      });
      ctx.meta.$responseHeaders = {
        'Content-Type': 'application/activity+json; charset=utf-8',
        'Cache-Control': 'public, max-age=60',
        'X-Content-Type-Options': 'nosniff'
      };
      const { origin } = new URL(webId);
      return {
        '@context': [AS_CONTEXT, { Hashtag: 'as:Hashtag' }],
        id: this.collectionUri(webId, username),
        type: 'Collection',
        attributedTo: webId,
        totalItems: hashtags.length,
        items: hashtags.map(({ tag, name }) => ({
          type: 'Hashtag',
          name: `#${name}`,
          href: buildHashtagHref(origin, tag)
        }))
      };
    },

    /** Called after the owner saved the list. When it is `unchanged`, only an actor that lacks the collection is announced. */
    publish: {
      visibility: 'public',
      params: { webId: 'string', unchanged: { type: 'boolean', optional: true } },
      async handler(this: FeaturedTagsServiceThis, ctx: FeaturedTagsContext) {
        const webId = String(ctx.params.webId);
        const account = await ctx.call<Account | null>('auth.account.findByWebId', { webId });
        if (!account?.username) throw new MoleculerError('No local account', 404, 'ACCOUNT_NOT_FOUND');
        const dataset = getDatasetFromUri(webId);
        const actor = await ctx.call<Record<string, unknown> | null>(
          'activitypub.actor.get',
          { actorUri: webId, webId: 'system' },
          { meta: { dataset } }
        );
        if (!actor) throw new MoleculerError('Actor not found', 404, 'ACTOR_NOT_FOUND');

        const collection = this.collectionUri(webId, account.username);
        const current = [actor.featuredTags]
          .flat()
          .map(idOf)
          .filter((uri): uri is string => Boolean(uri));
        const listed = current.length === 1 && current[0] === collection;
        if (listed && ctx.params.unchanged) return;
        if (!listed) {
          const triple = (uri: string) =>
            rdf.quad(rdf.namedNode(webId), rdf.namedNode(FEATURED_TAGS_PREDICATE), rdf.namedNode(uri));
          const stale = current.filter(uri => uri !== collection);
          await ctx.call(
            'ldp.resource.patch',
            {
              resourceUri: webId,
              triplesToAdd: [triple(collection)],
              ...(stale.length > 0 ? { triplesToRemove: stale.map(triple) } : {}),
              webId: 'system'
            },
            // The Update below announces it.
            { meta: { dataset, skipObjectsWatcher: true } }
          );
        }

        const outbox = idOf(actor.outbox);
        const followers = idOf(actor.followers);
        if (!outbox) return;
        // The object is the actor's address: receivers read the actor, and with it the collection, again.
        await ctx.call(
          'activitypub.outbox.post',
          {
            collectionUri: outbox,
            '@context': AS_CONTEXT,
            type: 'Update',
            actor: webId,
            object: webId,
            to: followers ? [followers, AS_PUBLIC] : [AS_PUBLIC]
          },
          { meta: { webId, dataset } }
        );
      }
    }
  },

  methods: {
    collectionUri(this: FeaturedTagsServiceThis, webId: string, username: string) {
      return `${new URL(webId).origin}${this.settings.routePath}/${encodeURIComponent(username)}`;
    }
  }
};

// Moleculer's service loader reads the default export.
export default ActivityPubFeaturedTagsService;
