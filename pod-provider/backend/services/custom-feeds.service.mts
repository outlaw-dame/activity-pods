/**
 * The feeds a person makes (lib/custom-feeds.mts gives the shapes and limits): one private resource per feed in
 * <pod>/data/custom-feeds/ (this container), so that they move with the Pod and changing one writes only that one.
 *
 *  - Owner only. Nobody else reads a feed, and a write through the LDP API is refused: these actions check the rules.
 *  - The routes are user-settings-api's, /api/dashboard/feeds/mine, which let in the owner or an app the owner lets
 *    read or change their feeds, and call here as the owner (ctx.meta.webId).
 *  - The hashtags of what goes in are told to the sidecar together with the hashtags the owner follows
 *    (user-settings-api syncFollowedTags), so posts with them come in from both networks. They are not added to
 *    the followed hashtags, which put posts in For You.
 *  - An owner's changes run one at a time across the provider's cells (a lock in Valkey/Redis), so that two devices
 *    changing a feed at once each keep their change and nobody passes the limit.
 *
 *  - A feed's own picture and banner are image files the owner put on the Pod. They stay private: only the owner gets
 *    them, through GET /api/dashboard/feeds/mine/:id/pictures/:kind. While the feed is published (publishedAs), anyone
 *    may read them, as they see them with the feed; its rules stay private here. One that a feed no longer has is deleted, unless
 *    something else on the Pod names the file.
 *
 * Which posts a feed has is worked out by the app that shows it, from the rules.
 */
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import moleculer from 'moleculer';
import { ControlledContainerMixin, getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { isOnActorPod, isSparqlSafeIri, sameOrigin } from '../lib/actor-binding.mts';
import {
  FEEDS_MAX,
  FEEDS_PATH,
  FEEDS_SERVICE,
  FEED_ON_HOME,
  FEED_PICTURES,
  FEED_PUBLISHED_AS,
  FEED_RULES,
  FEED_TYPE,
  FeedInputError,
  customFeedContext,
  feedToResource,
  feedView,
  isDirectChild,
  isFeedId,
  prepareFeed,
  rulesFromText,
  tagsOfFeeds
} from '../lib/custom-feeds.mts';
import type { CustomFeed, FeedFields } from '../lib/custom-feeds.mts';
import { IMAGE_MEDIA_TYPES } from '../lib/starter-packs.mts';
import { fileUsedElsewhereQuery } from '../lib/stories.mts';
import { validateOwnFile } from '../utils/own-file.mts';
import { providerInvitationRedis } from '../utils/provider-invitations.mts';
import { RedisLockBusyError, RedisLockUnavailableError, withRedisLock } from '../utils/redis-lock.mts';
import type { LockRedis } from '../utils/redis-lock.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';

const { MoleculerError } = moleculer.Errors;
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as { BASE_URL?: string };

const AS = 'https://www.w3.org/ns/activitystreams#';
export const RATE_LIMIT_BUCKET = 'custom_feed_write';
export const LOCK_PREFIX = 'apods:custom-feeds-lock:';

type JsonObject = Record<string, unknown>;
type SparqlRow = Record<string, { value?: string } | undefined>;
/** A stored feed whose rules can't be read, as the list names it. */
type UnreadableFeed = Pick<CustomFeed, 'uri' | 'name' | 'publishedAs'> & { id: string };
interface CallOpts {
  meta?: Record<string, unknown>;
}
interface FeedsContext {
  params: JsonObject;
  meta: Record<string, unknown> & { webId?: string };
  call: <T = unknown>(action: string, params?: object, opts?: CallOpts) => Promise<T>;
}
interface FeedsThis {
  settings: {
    baseUrl: string | null;
    maxFeedsPerOwner: number;
    lockTtlMs: number;
    lockWaitMs: number;
    uploadsRoot: string;
  };
  logger: { warn: (message: string, detail?: Record<string, unknown>) => void };
  actions: { getContainerUri: (params: { webId: string }, opts: { parentCtx: unknown }) => Promise<unknown> };
}
interface Methods {
  systemOpts(uri: string): CallOpts;
  requireOwner(ctx: FeedsContext): string;
  fieldsFrom(input: JsonObject, owner: string, partial: boolean): Partial<FeedFields>;
  lockRedis(): Promise<LockRedis>;
  withOwnerLock<T>(owner: string, task: () => Promise<T>): Promise<T>;
  containerUriOf(ctx: FeedsContext, owner: string): Promise<string>;
  readFeeds(ctx: FeedsContext, owner: string, unreadable?: UnreadableFeed[]): Promise<CustomFeed[]>;
  pictureFile(ctx: FeedsContext, owner: string, url: string): Promise<{ path: string; mimeType: string } | null>;
  dropPictures(ctx: FeedsContext, owner: string, old: CustomFeed, now?: CustomFeed): Promise<void>;
  checkPictures(ctx: FeedsContext, owner: string, fields: Partial<FeedFields>): Promise<void>;
  usedElsewhere(ctx: FeedsContext, owner: string, url: string, feedUri: string): Promise<boolean>;
  checkRecord(ctx: FeedsContext, owner: string, id: unknown, publishedAs: string): Promise<void>;
  saveShown(ctx: FeedsContext, owner: string, feed: CustomFeed, save: () => Promise<unknown>): Promise<void>;
  closePicture(ctx: FeedsContext, owner: string, url: string): Promise<void>;
  hidePictures(ctx: FeedsContext, owner: string, feed: CustomFeed): Promise<void>;
  ownFeed(ctx: FeedsContext, owner: string, id: unknown): Promise<CustomFeed>;
  tellTags(ctx: FeedsContext, owner: string, before: CustomFeed[], after: CustomFeed[]): Promise<void>;
}
type Self = FeedsThis & Methods;

const notThisFeed = () =>
  new MoleculerError("publishedAs must be this feed's own record in your ATProto repo", 400, 'VALIDATION_ERROR', {
    field: 'publishedAs'
  });
const notFound = () => new MoleculerError('This feed does not exist', 404, 'NOT_FOUND');
const valueOf = (row: SparqlRow, name: string): string => row[name]?.value ?? '';

/** Feeds change through the API, which checks them: a write of the LDP API is refused. */
function systemOnly(action: string) {
  return {
    handler(ctx: FeedsContext) {
      if ((ctx.params?.webId || ctx.meta?.webId) !== 'system') {
        throw new MoleculerError('Feeds are changed through /api/dashboard/feeds/mine', 403, 'FEED_DIRECT_WRITE');
      }
      return ctx.call(action, ctx.params);
    }
  };
}

export const CustomFeedsService = {
  name: FEEDS_SERVICE,
  mixins: [ControlledContainerMixin],
  settings: {
    path: FEEDS_PATH,
    acceptedTypes: [FEED_TYPE],
    excludeFromMirror: true,
    permissions: {},
    newResourcesPermissions: {},
    // Made on first use (middlewares/pod-container-bootstrap.mts skips it at sign-up).
    createOnFirstUse: true,
    baseUrl: CONFIG.BASE_URL || null,
    maxFeedsPerOwner: FEEDS_MAX,
    lockTtlMs: 30_000,
    lockWaitMs: 10_000,
    uploadsRoot: path.resolve(process.env.MEDIA_PIPELINE_UPLOADS_ROOT || path.join(process.cwd(), 'uploads'))
  },
  dependencies: ['triplestore'],

  actions: {
    get: {
      handler(this: { settings: { accept?: string } }, ctx: FeedsContext) {
        const { jsonContext, ...params } = ctx.params;
        return ctx.call('ldp.resource.get', {
          accept: this.settings.accept,
          ...params,
          jsonContext: jsonContext || customFeedContext()
        });
      }
    },

    listMine: {
      async handler(this: Self, ctx: FeedsContext) {
        // A feed whose rules can't be read is named all the same: an app would take one that is missing for deleted.
        const unreadable: UnreadableFeed[] = [];
        const feeds = await this.readFeeds(ctx, this.requireOwner(ctx), unreadable);
        return { data: { max: this.settings.maxFeedsPerOwner, feeds: [...feeds.map(feedView), ...unreadable] } };
      }
    },

    getMine: {
      async handler(this: Self, ctx: FeedsContext) {
        return { data: feedView(await this.ownFeed(ctx, this.requireOwner(ctx), ctx.params.id)) };
      }
    },

    /** A feed's own picture or banner, for the owner. */
    picture: {
      async handler(this: Self, ctx: FeedsContext) {
        const owner = this.requireOwner(ctx);
        const kind = FEED_PICTURES.find(known => known === ctx.params.kind);
        const url = kind && (await this.ownFeed(ctx, owner, ctx.params.id))[kind];
        const file = url ? await this.pictureFile(ctx, owner, url) : null;
        const size = file && (await fs.promises.stat(file.path).catch(() => null))?.size;
        if (!file || !size) throw notFound();
        ctx.meta.$responseType = file.mimeType;
        ctx.meta.$responseHeaders = {
          'Cache-Control': 'private, max-age=3600',
          'Content-Disposition': 'inline',
          'Content-Length': String(size),
          'X-Content-Type-Options': 'nosniff'
        };
        return fs.createReadStream(file.path);
      }
    },

    createFeed: {
      async handler(this: Self, ctx: FeedsContext) {
        const owner = this.requireOwner(ctx);
        const fields = this.fieldsFrom(ctx.params, owner, false) as FeedFields;
        // Its record is named after the feed, which has no name for it yet.
        if (fields.publishedAs) throw notThisFeed();
        await enforceUserRateLimit(ctx, RATE_LIMIT_BUCKET, owner, this.logger);
        return this.withOwnerLock(owner, async () => {
          // In the lock: another change could delete the file between this look and the save.
          await this.checkPictures(ctx, owner, fields);
          const feeds = await this.readFeeds(ctx, owner);
          const max = this.settings.maxFeedsPerOwner;
          if (feeds.length >= max) {
            throw new MoleculerError(`You can have up to ${max} feeds`, 422, 'FEED_LIMIT_REACHED', { max });
          }
          const containerUri = await this.containerUriOf(ctx, owner);
          const opts = this.systemOpts(owner);
          if (!(await ctx.call('ldp.container.exist', { containerUri }, opts))) {
            await ctx.call('ldp.container.createAndAttach', { containerUri, webId: owner }, opts);
          }
          const now = new Date().toISOString();
          const feed: CustomFeed = {
            ...fields,
            // Named here: a generated id would sit at the storage root (resourcesWithContainerPath is off).
            uri: `${containerUri}${randomUUID()}`,
            owner,
            createdAt: now,
            updatedAt: now
          };
          await ctx.call(
            'ldp.container.post',
            {
              containerUri,
              resource: feedToResource({ ...feed, uri: null }),
              contentType: MIME_TYPES.JSON,
              webId: 'system',
              forcedResourceUri: feed.uri
            },
            opts
          );
          await this.tellTags(ctx, owner, feeds, [...feeds, feed]);
          return { data: feedView(feed) };
        });
      }
    },

    updateFeed: {
      async handler(this: Self, ctx: FeedsContext) {
        const owner = this.requireOwner(ctx);
        const { id, ...changes } = ctx.params;
        const fields = this.fieldsFrom(changes, owner, true);
        await enforceUserRateLimit(ctx, RATE_LIMIT_BUCKET, owner, this.logger);
        if (fields.publishedAs) await this.checkRecord(ctx, owner, id, fields.publishedAs);
        return this.withOwnerLock(owner, async () => {
          // In the lock: another change could delete the file between this look and the save.
          await this.checkPictures(ctx, owner, fields);
          const feeds = await this.readFeeds(ctx, owner);
          const old = await this.ownFeed(ctx, owner, id);
          const feed: CustomFeed = { ...old, ...fields, updatedAt: new Date().toISOString() };
          await this.saveShown(ctx, owner, feed, () =>
            ctx.call(
              'ldp.resource.put',
              { resource: feedToResource(feed), contentType: MIME_TYPES.JSON, webId: 'system' },
              this.systemOpts(owner)
            )
          );
          await this.dropPictures(ctx, owner, old, feed);
          if (old.publishedAs && !feed.publishedAs) await this.hidePictures(ctx, owner, feed);
          await this.tellTags(
            ctx,
            owner,
            feeds,
            feeds.map(other => (other.uri === feed.uri ? feed : other))
          );
          return { data: feedView(feed) };
        });
      }
    },

    removeFeed: {
      async handler(this: Self, ctx: FeedsContext) {
        const owner = this.requireOwner(ctx);
        await enforceUserRateLimit(ctx, RATE_LIMIT_BUCKET, owner, this.logger);
        return this.withOwnerLock(owner, async () => {
          const feeds = await this.readFeeds(ctx, owner);
          // By its address, not by what it holds: a feed whose rules can't be read can still be deleted.
          if (!isFeedId(ctx.params.id)) throw notFound();
          const uri = `${await this.containerUriOf(ctx, owner)}${ctx.params.id}`;
          const opts = this.systemOpts(owner);
          if (!(await ctx.call('ldp.resource.exist', { resourceUri: uri, webId: 'system' }, opts))) throw notFound();
          await ctx.call('ldp.resource.delete', { resourceUri: uri, webId: 'system' }, opts);
          const old = feeds.find(feed => feed.uri === uri);
          if (old) await this.dropPictures(ctx, owner, old);
          await this.tellTags(
            ctx,
            owner,
            feeds,
            feeds.filter(feed => feed.uri !== uri)
          );
          return { data: { deleted: true, id: ctx.params.id } };
        });
      }
    },

    /** Internal (user-settings-api): the hashtags of what goes into this person's feeds. */
    tagsOf: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1 } },
      async handler(this: Self, ctx: FeedsContext) {
        return tagsOfFeeds(await this.readFeeds(ctx, String(ctx.params.webId)));
      }
    },

    post: systemOnly('ldp.container.post'),
    put: systemOnly('ldp.resource.put'),
    patch: systemOnly('ldp.resource.patch'),
    delete: systemOnly('ldp.resource.delete')
  },

  methods: {
    systemOpts(uri: string): CallOpts {
      return { meta: { webId: 'system', dataset: getDatasetFromUri(uri), skipObjectsWatcher: true } };
    },

    /** The owner whose feeds these are: the WebID of a Pod of this provider. An app is let in by user-settings-api. */
    requireOwner(this: Self, ctx: FeedsContext) {
      const { webId } = ctx.meta;
      if (!webId || !isSparqlSafeIri(webId) || !this.settings.baseUrl || !sameOrigin(webId, this.settings.baseUrl)) {
        throw new MoleculerError('Unauthorized', 401, 'UNAUTHORIZED');
      }
      return webId;
    },

    fieldsFrom(input: JsonObject, owner: string, partial: boolean) {
      try {
        return prepareFeed(input, { partial, localOrigin: new URL(owner).origin });
      } catch (error) {
        if (!(error instanceof FeedInputError)) throw error;
        throw new MoleculerError(error.message, 400, 'VALIDATION_ERROR', { field: error.field });
      }
    },

    /** A feed is published as a record of its own, in its owner's ATProto repo: never as another feed, or someone else's. */
    async checkRecord(this: Self, ctx: FeedsContext, owner: string, id: unknown, publishedAs: string) {
      const binding = await ctx.call<{ atprotoDid?: unknown } | null>('identitybindings.getByCanonicalAccountId', {
        canonicalAccountId: owner
      });
      if (!binding?.atprotoDid || publishedAs !== `at://${binding.atprotoDid}/app.bsky.feed.generator/${id}`) {
        throw notThisFeed();
      }
    },

    /** An image file on the owner's Pod, on this server's disk; null for anything else. */
    async pictureFile(this: Self, ctx: FeedsContext, owner: string, url: string) {
      const file = await ctx
        .call<JsonObject | null>(
          'ldp.resource.get',
          { resourceUri: url, accept: MIME_TYPES.JSON, webId: 'system' },
          this.systemOpts(owner)
        )
        .catch((error: { code?: unknown }) => {
          if (error?.code === 404) return null;
          throw error;
        });
      const localPath = file?.['semapps:localPath'];
      const mimeType = String(file?.['semapps:mimeType'] ?? '')
        .split(';')[0]!
        .trim()
        .toLowerCase();
      if (typeof localPath !== 'string' || !IMAGE_MEDIA_TYPES.has(mimeType)) return null;
      const resolved = path.resolve(localPath);
      return resolved.startsWith(`${this.settings.uploadsRoot}${path.sep}`) ? { path: resolved, mimeType } : null;
    },

    /** Each picture given is an image the owner has on this Pod. The address is kept as it is compared. */
    async checkPictures(this: Self, ctx: FeedsContext, owner: string, fields: Partial<FeedFields>) {
      for (const kind of FEED_PICTURES) {
        const given = fields[kind];
        if (!given) continue;
        const url = validateOwnFile(given, owner);
        if (!isSparqlSafeIri(url) || !(await this.pictureFile(ctx, owner, url))) {
          throw new MoleculerError(`${kind} must be a PNG, JPEG or WebP image on your Pod`, 400, 'VALIDATION_ERROR', {
            field: kind
          });
        }
        fields[kind] = url;
      }
    },

    /** After a change: deletes the files of pictures the feed no longer has. Never fails the change. */
    async dropPictures(this: Self, ctx: FeedsContext, owner: string, old: CustomFeed, now?: CustomFeed) {
      const opts = this.systemOpts(owner);
      for (const url of new Set([old.avatar, old.banner])) {
        if (!url || url === now?.avatar || url === now?.banner) continue;
        try {
          if (!(await this.usedElsewhere(ctx, owner, url, old.uri!))) {
            await ctx.call('ldp.resource.delete', { resourceUri: validateOwnFile(url, owner), webId: 'system' }, opts);
          }
        } catch (error) {
          this.logger.warn('[custom-feeds] an old picture stays on the Pod', { error: (error as Error).message });
        }
      }
    },

    /** Whether anything on the Pod but this feed names the file. An answer that isn't a plain no counts as a yes. */
    async usedElsewhere(this: Self, ctx: FeedsContext, owner: string, url: string, feedUri: string) {
      const answer = await ctx.call<unknown>(
        'triplestore.query',
        {
          query: fileUsedElsewhereQuery(url, feedUri),
          accept: MIME_TYPES.JSON,
          dataset: getDatasetFromUri(owner),
          webId: 'system'
        },
        this.systemOpts(owner)
      );
      return answer !== false;
    },

    /**
     * Saves a feed. A published one's pictures can be read by anyone, first, so that they are there with it. When that
     * or the save fails, the ones opened here are closed again: nobody was told of a feed that they belong to.
     */
    async saveShown(this: Self, ctx: FeedsContext, owner: string, feed: CustomFeed, save: () => Promise<unknown>) {
      const opened: string[] = [];
      const opts = this.systemOpts(owner);
      try {
        for (const picture of feed.publishedAs ? new Set([feed.avatar, feed.banner]) : []) {
          if (!picture) continue;
          const resourceUri = validateOwnFile(picture, owner);
          const rights = await ctx.call<{ read?: unknown } | null>(
            'webacl.resource.hasRights',
            { resourceUri, rights: { read: true }, webId: 'anon' },
            opts
          );
          if (rights?.read === true) continue;
          // Noted before the call: one that fails may have opened it all the same.
          opened.push(resourceUri);
          await ctx.call(
            'webacl.resource.addRights',
            { resourceUri, additionalRights: { anon: { read: true } }, webId: 'system' },
            opts
          );
        }
        await save();
      } catch (error) {
        for (const url of opened) await this.closePicture(ctx, owner, url);
        throw error;
      }
    },

    /** Never fails the change it is part of. */
    async closePicture(this: Self, ctx: FeedsContext, owner: string, url: string) {
      try {
        await ctx.call(
          'webacl.resource.removeRights',
          { resourceUri: validateOwnFile(url, owner), rights: { anon: { read: true } }, webId: 'system' },
          this.systemOpts(owner)
        );
      } catch (error) {
        this.logger.warn('[custom-feeds] a picture can still be read by anyone', { error: (error as Error).message });
      }
    },

    /** After a feed stops being published: private again, but not a file that something else shows. Never fails the change. */
    async hidePictures(this: Self, ctx: FeedsContext, owner: string, feed: CustomFeed) {
      for (const url of new Set([feed.avatar, feed.banner])) {
        if (!url) continue;
        try {
          if (!(await this.usedElsewhere(ctx, owner, url, feed.uri!))) await this.closePicture(ctx, owner, url);
        } catch (error) {
          this.logger.warn('[custom-feeds] a picture can still be read by anyone', { error: (error as Error).message });
        }
      }
    },

    lockRedis() {
      return providerInvitationRedis();
    },

    async withOwnerLock<T>(this: Self, owner: string, task: () => Promise<T>): Promise<T> {
      try {
        return await withRedisLock(() => this.lockRedis(), owner, task, {
          ttlMs: this.settings.lockTtlMs,
          waitMs: this.settings.lockWaitMs,
          prefix: LOCK_PREFIX
        });
      } catch (error) {
        if (error instanceof RedisLockBusyError) {
          throw new MoleculerError('Your feeds are being changed, try again in a moment', 409, 'FEEDS_BUSY');
        }
        if (error instanceof RedisLockUnavailableError) {
          this.logger.warn('[custom-feeds] lock store unavailable', { error: error.message });
          throw new MoleculerError('Your feeds cannot be changed right now, try again shortly', 503, 'FEEDS_LOCK');
        }
        throw error;
      }
    },

    async containerUriOf(this: Self, ctx: FeedsContext, owner: string) {
      const uri = await this.actions.getContainerUri({ webId: owner }, { parentCtx: ctx });
      if (typeof uri !== 'string' || !isSparqlSafeIri(uri) || !isOnActorPod(uri, owner)) {
        throw new MoleculerError('The feeds of this Pod are unavailable', 503, 'FEEDS_STORE');
      }
      return uri.endsWith('/') ? uri : `${uri}/`;
    },

    /** This person's feeds, oldest first, in one query: those directly in their feeds container. */
    async readFeeds(this: Self, ctx: FeedsContext, owner: string, unreadable: UnreadableFeed[] = []) {
      const containerUri = await this.containerUriOf(ctx, owner);
      const rows = await ctx.call<SparqlRow[]>(
        'triplestore.query',
        {
          query: `# custom-feeds:list
            SELECT ?feed ?name ?summary ?rules ?onHome ?icon ?image ?as ?published ?updated WHERE {
              ?feed a <${FEED_TYPE}> ;
                <${AS}name> ?name ;
                <${FEED_RULES}> ?rules ;
                <${AS}published> ?published .
              OPTIONAL { ?feed <${AS}summary> ?summary . }
              OPTIONAL { ?feed <${FEED_ON_HOME}> ?onHome . }
              OPTIONAL { ?feed <${AS}icon> ?icon . }
              OPTIONAL { ?feed <${AS}image> ?image . }
              OPTIONAL { ?feed <${FEED_PUBLISHED_AS}> ?as . }
              OPTIONAL { ?feed <${AS}updated> ?updated . }
              FILTER(STRSTARTS(STR(?feed), ${JSON.stringify(containerUri)}))
            }`,
          accept: MIME_TYPES.JSON,
          dataset: getDatasetFromUri(owner),
          webId: 'system'
        },
        this.systemOpts(owner)
      );
      const feeds = new Map<string, CustomFeed>();
      for (const row of Array.isArray(rows) ? rows : []) {
        const uri = valueOf(row, 'feed');
        if (feeds.has(uri) || !isDirectChild(uri, containerUri)) continue;
        const rules = rulesFromText(valueOf(row, 'rules'));
        if (!rules) {
          this.logger.warn('[custom-feeds] a feed has rules that cannot be read', { uri });
          const id = uri.slice(containerUri.length);
          if (!unreadable.some(feed => feed.id === id)) {
            unreadable.push({ id, uri, name: valueOf(row, 'name'), publishedAs: valueOf(row, 'as') || null });
          }
          continue;
        }
        const createdAt = valueOf(row, 'published');
        feeds.set(uri, {
          uri,
          owner,
          name: valueOf(row, 'name'),
          description: valueOf(row, 'summary') || null,
          onHome: valueOf(row, 'onHome') === 'true',
          avatar: valueOf(row, 'icon') || null,
          banner: valueOf(row, 'image') || null,
          publishedAs: valueOf(row, 'as') || null,
          ...rules,
          createdAt,
          updatedAt: valueOf(row, 'updated') || createdAt
        });
      }
      return [...feeds.values()].sort((a, b) => a.createdAt.localeCompare(b.createdAt));
    },

    async ownFeed(this: Self, ctx: FeedsContext, owner: string, id: unknown) {
      if (!isFeedId(id)) throw notFound();
      const uri = `${await this.containerUriOf(ctx, owner)}${id}`;
      const feed = (await this.readFeeds(ctx, owner)).find(item => item.uri === uri);
      if (!feed) throw notFound();
      return feed;
    },

    /** After a change that moved the feeds' hashtags: the sidecar is told, in the background. Never fails the change. */
    async tellTags(this: Self, ctx: FeedsContext, owner: string, before: CustomFeed[], after: CustomFeed[]) {
      const key = (feeds: CustomFeed[]) => tagsOfFeeds(feeds).sort().join(' ');
      if (key(before) === key(after)) return;
      try {
        await ctx.call('user-settings-api.syncFollowedTags', { webId: owner });
      } catch (error) {
        this.logger.warn('[custom-feeds] could not pass on the hashtags of the feeds', {
          error: (error as Error)?.message
        });
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default CustomFeedsService;
