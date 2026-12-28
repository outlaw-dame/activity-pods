/**
 * Stories for the signed-in account and its apps: post one, see those of the people it is close to
 * or follows, and of anyone here on their profile, take one down, and look back at its own. What a story is on each network is in lib/stories.mts.
 *
 *   POST   /api/stories           { media, type, alt, text?, warning?, seconds?, width?, height? }  -> 201 the story
 *   GET    /api/stories           ?people=close|following   live ones: { own: [story], people: [{ account: { uri,
 *                                 did }, unseen, items: [story] }] }. `close` (the default) are those followed whose
 *                                 bell the account turned on, or whom it interacts with most (utils/ties-store.mts)
 *   GET    /api/stories/account   ?uri= or ?did=        one person's, for their profile: { account, unseen, items }
 *   POST   /api/stories/seen      { author, to }        up to when the account has seen that person's stories
 *   GET    /api/stories/past      ?before=&limit=       the account's own that are down, newest first: { items, next }
 *   GET    /api/stories/:id/media the picture or video: anyone's live one, or the account's own past one
 *   DELETE /api/stories/:id       takes a story down and deletes the account's copy, file included
 *   GET    /api/stories-activitypub/:id   the story for a server that got its key with the notice (a bearcap)
 *   GET    /api/stories-activitypub/server   says that this server takes stories (utils/story-servers.mts)
 *   POST   /api/internal/stories  the sidecar passes on stories from other apps and servers, and which are over
 *
 * `media` is a file the app put on the account's own Pod. A picture is a JPEG of 1080 by 1920, under 1 MB, with any
 * words already drawn on it: every app that shows stories takes that, so nothing has to be made for each of them. A
 * video of up to 60 seconds is made into an MP4 by the media pipeline. The file itself stays private.
 *
 * One file is one story while it is up, so an app can safely send it again.
 *
 * Posting writes the author's copy in their Pod, then the ATProto record, then answers; the other records and the
 * notices to fediverse servers follow. After 24 hours every one is taken down, with the public picture; the author's
 * copy stays for them. The clock is in Postgres (utils/stories-store.mts): each step is tried again until it is done,
 * also after a restart.
 *
 * Stories from other apps and servers (utils/outside-stories.mts) are shown beside those posted here. Their people have
 * an address (`uri`), an ATProto identity (`did`) or both; `author` in `seen` is the address, or else the identity.
 *
 * Nobody is told who watched a story. What an account has seen is kept only for its own devices, for two days.
 *
 * Who may ask: whoever may post for the account (utils/app-acting-account.mts); its past stories also need
 * apods:ReadOutbox. Off switch: POD_STORIES=false. Needs the Pod's Postgres and the federation sidecar.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import moleculer from 'moleculer';
import urlJoin from 'url-join';
import {
  addActivity,
  checkStory,
  deleteActivity,
  fileUsedElsewhereQuery,
  fitsPixelfed,
  FLASHES_STORY,
  flashesRecord,
  jpegSize,
  MAX_PICTURE_BYTES,
  newTid,
  pastStoriesQuery,
  sha256OfCid,
  SPARK_STORY,
  sparkRecord,
  STORY_CONTEXT,
  STORY_HEIGHT,
  STORY_LIFETIME_MS,
  STORY_OBJECTS_SERVICE,
  STORY_WIDTH,
  storyObject,
  storyOfResource,
  storyResource,
  TID,
  type AtBlob,
  type Story
} from '../lib/stories.mts';
import { buildDeliveryPlanV1, resolveRemoteDeliveryTarget } from '../utils/activitypub-delivery-planner.mts';
import type { PlannerContext } from '../utils/activitypub-delivery-planner.mts';
import { alertDid, alertUri } from '../utils/alerts-store.mts';
import { resolveActingAccount, type ActingAccountContext } from '../utils/app-acting-account.mts';
import type { PoolLike } from '../utils/notifications-store.mts';
import { OutsideStories, type ShownStory } from '../utils/outside-stories.mts';
import { OutsideStoriesStore } from '../utils/outside-stories-store.mts';
import { readableOwnFile } from '../utils/own-file.mts';
import { originOf, readRemoteMediaSettings, RemoteMediaLinks } from '../utils/remote-media-links.mts';
import { sidecarBaseUrl } from '../utils/sidecar-base-url.mts';
import { readRemoteFetchSettings, SidecarRemoteFetch } from '../utils/sidecar-remote-fetch.mts';
import { StoriesStore, type LiveStory, type People, type StoryRow, type StoryTarget } from '../utils/stories-store.mts';
import { StoryRepo } from '../utils/story-atproto.mts';
import { personViews, type SeenTo, type StoryItem } from '../utils/story-people.mts';
import { APPLICATION_REL, storyServerActor, StoryServers } from '../utils/story-servers.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';
import { upstreamFromEnv } from './app-atproto-records-api.service.mts';

// pg is loaded when the service starts with a database.
const require = createRequire(import.meta.url);
const { MoleculerError } = moleculer.Errors;

/** How often the clock looks for work. */
const TICK_MS = 15_000;
const ROWS_PER_TICK = 10;
const PRUNE_MS = 60 * 60 * 1000;
/** How long a second request for the same file waits for the first: as long as a video can take to be made ready. */
const POSTING_WAIT_MS = 170_000;
const MAX_LIVE = 100;
const MAX_PEOPLE = 100;
const MAX_PAGE = 50;
/** How many people's blocks one call checks, one after another. */
const BLOCKS_AT_ONCE = 10;
const PIPELINE_TIMEOUT_MS = 10_000;
const AS_NS = 'https://www.w3.org/ns/activitystreams#';

type Json = Record<string, unknown>;
interface CallOpts {
  meta?: Json;
}
type Call = <T = unknown>(action: string, params?: Json, opts?: CallOpts) => Promise<T>;
interface StoryPeople {
  /** Each person by their address, their ATProto identity or both. */
  bells: { uri: string | null; did: string | null }[];
  close: string[];
  followedDids: string[];
}
interface ApiContext {
  params: Json;
  meta: Json & {
    webId?: string;
    impersonatedUser?: string;
    storyKey?: string;
    storyRange?: string;
    internalStoriesCaller?: boolean;
    $statusCode?: number;
    $responseType?: string;
    $responseHeaders?: Record<string, string>;
  };
  call: Call;
}
interface StoriesThis {
  settings: {
    enabled: boolean;
    path: string;
    serversPath: string;
    internalPath: string;
    pgUrl: string;
    baseUrl: string;
    uploadsRoot: string;
    pipeline: string;
    pipelineToken: string;
    externalDelivery: boolean;
    upstream: string;
    token: string;
    sidecar: string;
    sidecarToken: string;
  };
  broker: { call: Call };
  logger: Record<'info' | 'warn' | 'error', (message: string, detail?: Json) => void>;
  store: StoriesStore | null;
  outside: OutsideStories | null;
  repo: StoryRepo;
  servers: StoryServers;
  timer: NodeJS.Timeout | null;
  ticking: boolean;
  prunedAt: number;
  requireStore: () => StoriesStore;
  serverUrl: () => string;
  postedAlready: (author: string, file: string) => Promise<LiveStory | null>;
  account: (ctx: ApiContext, reads?: boolean) => Promise<string>;
  ofPerson: (account: string, uri: string | null, did: string | null) => Promise<StoryItem[]>;
  removeOutside: (account: string, id: string) => Promise<boolean>;
  blockBetween: (account: string, person: { uri: string | null; did: string | null }) => Promise<boolean>;
  blockedAmong: (account: string, dids: string[]) => Promise<Set<string>>;
  systemOpts: (account: string) => CallOpts;
  container: (account: string, create: boolean) => Promise<string>;
  filePath: (account: string, url: string) => Promise<{ path: string; mimeType: string }>;
  readCopy: (account: string, id: string) => Promise<Story | null>;
  deleteCopy: (story: Story, keepFile?: boolean) => Promise<void>;
  actingAs: (account: string) => PlannerContext;
  publicUrl: (blob: AtBlob) => Promise<string | null>;
  storyServersOf: (account: string) => Promise<StoryTarget[]>;
  deliver: (activity: Json, targets: StoryTarget[]) => Promise<void>;
  send: (row: StoryRow) => Promise<void>;
  takeDown: (row: StoryRow) => Promise<void>;
  work: (row: StoryRow) => Promise<void>;
  tick: () => Promise<void>;
}

const invalid = (reason: string) => new MoleculerError(reason, 400, 'InvalidRequest');
const notFound = () => new MoleculerError('There is no such story', 404, 'NotFound');
/** Compared by their hashes, so that the time it takes says nothing. */
const sameSecret = (given: string | undefined, expected: string) => {
  const hash = (value: string) => crypto.createHash('sha256').update(value).digest();
  return crypto.timingSafeEqual(hash(given ?? ''), hash(expected));
};
const isMissing = (error: unknown) => (error as { code?: unknown } | null)?.code === 404;

/** A story as apps get it: its file's address stays out, since only the author may read that. */
function view({ story, mediaUrl, mimeType }: LiveStory) {
  return { ...story, did: undefined, file: undefined, media: mediaUrl ? { url: mediaUrl, type: mimeType } : null };
}

const itemOf = (live: LiveStory): StoryItem => ({
  uri: live.story.author,
  did: live.story.did ?? null,
  address: live.story.uri,
  view: view(live)
});

/** A story from another app or server, in the same form. */
function outsideItemOf({ mediaUrl, did, author, uri, mediaType, ...story }: ShownStory): StoryItem {
  const address = author === did ? null : author;
  return {
    uri: address,
    did,
    address: uri,
    view: { ...story, uri, author: address ?? author, media: { url: mediaUrl, type: mediaType } }
  };
}

/** The bytes a Range header asks for: from and to, both included; null for the whole file, false for none there. */
export function rangeOf(header: unknown, size: number): [number, number] | null | false {
  const match = typeof header === 'string' ? /^bytes=(\d*)-(\d*)$/u.exec(header.trim()) : null;
  if (!match || (!match[1] && !match[2])) return null;
  const start = match[1] ? Number(match[1]) : Math.max(0, size - Number(match[2]));
  const end = match[1] && match[2] ? Math.min(Number(match[2]), size - 1) : size - 1;
  return start <= end && start < size ? [start, end] : false;
}

const StoriesService = {
  name: 'stories',
  dependencies: ['api', 'nodeinfo'],
  settings: {
    enabled: process.env.POD_STORIES !== 'false',
    path: '/api/stories',
    serversPath: '/api/stories-activitypub',
    internalPath: '/api/internal/stories',
    pgUrl: process.env.NOTIFICATIONS_PG_URL || process.env.DATABASE_URL || '',
    baseUrl: String(process.env.SEMAPPS_HOME_URL || '').replace(/\/$/u, ''),
    uploadsRoot: path.resolve(process.env.MEDIA_PIPELINE_UPLOADS_ROOT || path.join(process.cwd(), 'uploads')),
    pipeline: originOf(process.env.MEDIA_PIPELINE_INGRESS_URL || '') || '',
    pipelineToken: String(process.env.MEDIA_PIPELINE_TOKEN || '').trim(),
    externalDelivery: (process.env.SEMAPPS_ACTIVITYPUB_REMOTE_DELIVERY_MODE || '').trim().toLowerCase() === 'external',
    upstream: upstreamFromEnv(),
    token: String(process.env.ACTIVITYPODS_TOKEN || '').trim(),
    sidecar: sidecarBaseUrl(process.env, ['STORIES_SIDECAR_URL', 'MRF_ADMIN_BASE_URL']),
    sidecarToken: String(process.env.SIDECAR_TOKEN || '').trim()
  },

  created(this: StoriesThis) {
    this.store = null;
    this.outside = null;
    this.timer = null;
    this.ticking = false;
    this.prunedAt = 0;
    this.repo = new StoryRepo(this.settings.upstream, this.settings.token);
    const remote = new SidecarRemoteFetch(readRemoteFetchSettings());
    this.servers = new StoryServers(request => remote.fetch(request));
  },

  async started(this: StoriesThis) {
    const { enabled, pgUrl, token } = this.settings;
    if (!enabled) return;
    if (!pgUrl || !token) {
      this.logger.warn('[stories] Off: they need NOTIFICATIONS_PG_URL or DATABASE_URL, and ACTIVITYPODS_TOKEN');
      return;
    }
    const { Pool } = require('pg') as {
      Pool: new (config: object) => PoolLike & { on: (event: string, handler: (error: Error) => void) => void };
    };
    const pool = new Pool({
      connectionString: pgUrl,
      max: 3,
      connectionTimeoutMillis: 5000,
      idleTimeoutMillis: 30000,
      query_timeout: 10000,
      allowExitOnIdle: true
    });
    pool.on('error', error => this.logger.error('[stories] Postgres pool error', { error: error.message }));
    const store = new StoriesStore(pool);
    const outside = new OutsideStoriesStore(pool);
    try {
      await store.ensureSchema();
      await outside.ensureSchema();
    } catch (error) {
      // Start anyway: the Pod must not go down with this database.
      this.logger.error('[stories] Off: Postgres did not answer', { error: (error as Error).message });
      await pool.end?.().catch(() => undefined);
      return;
    }
    this.store = store;
    const media = readRemoteMediaSettings();
    const { pipelineOrigin, timeoutMs, localOrigins } = media;
    this.outside = new OutsideStories({
      store: outside,
      call: (action, params) => this.broker.call(action, params),
      postedHere: (did, ids) => store.postedHere(did, ids),
      publicUrl: blob => this.publicUrl(blob),
      sidecar: { origin: this.settings.sidecar, token: this.settings.sidecarToken },
      media: {
        links: media.enabled
          ? new RemoteMediaLinks({ pipelineOrigin, token: media.token, timeoutMs, logger: this.logger })
          : null,
        pipeline: this.settings.pipeline,
        token: this.settings.pipelineToken,
        localOrigins
      },
      logger: this.logger
    });

    const noStore = (ctx: ApiContext) => {
      ctx.meta.$responseHeaders = {
        ...(ctx.meta.$responseHeaders || {}),
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff'
      };
    };
    await this.broker.call('api.addRoute', {
      route: {
        name: 'stories',
        path: this.settings.path,
        authorization: true,
        authentication: true,
        bodyParsers: { json: { strict: true, limit: '16kb' } },
        onBeforeCall: (ctx: ApiContext, _route: unknown, req: { headers: Record<string, string | undefined> }) => {
          noStore(ctx);
          ctx.meta.storyRange = req.headers.range;
        },
        aliases: {
          'POST /': 'stories.post',
          'GET /': 'stories.list',
          'POST /seen': 'stories.seen',
          'GET /past': 'stories.past',
          'GET /account': 'stories.ofAccount',
          'GET /:id/media': 'stories.media',
          'DELETE /:id': 'stories.remove'
        }
      },
      toBottom: false
    });
    await this.broker.call('api.addRoute', {
      route: {
        name: 'stories-activitypub',
        path: this.settings.serversPath,
        mappingPolicy: 'restrict',
        authorization: false,
        authentication: false,
        onBeforeCall: (ctx: ApiContext, _route: unknown, req: { headers: Record<string, string | undefined> }) => {
          noStore(ctx);
          ctx.meta.storyKey = /^Bearer\s+(\S+)$/iu.exec(String(req.headers.authorization || '').trim())?.[1];
        },
        aliases: { 'GET /server': 'stories.server', 'GET /:id': 'stories.forServer' }
      },
      toBottom: false
    });
    await this.broker.call('api.addRoute', {
      route: {
        name: 'stories-internal',
        path: this.settings.internalPath,
        mappingPolicy: 'restrict',
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: true, limit: '2mb' } },
        onBeforeCall: (ctx: ApiContext, _route: unknown, req: { headers: Record<string, string | undefined> }) => {
          noStore(ctx);
          const given = /^Bearer\s+(\S+)$/iu.exec(String(req.headers.authorization || '').trim())?.[1];
          if (!sameSecret(given, token)) throw new MoleculerError('Unauthorized', 401, 'Unauthorized');
          // Only this route sets it, so no other route can reach the action.
          ctx.meta.internalStoriesCaller = true;
        },
        aliases: { 'POST /': 'stories.receive' }
      },
      toBottom: false
    });
    // Other servers learn from our NodeInfo that we take stories.
    await this.broker.call('nodeinfo.addLink', { rel: APPLICATION_REL, href: this.serverUrl() }).catch(error =>
      this.logger.warn('[stories] Other servers aren’t told that this one takes stories', {
        error: (error as Error).message
      })
    );
    this.timer = setInterval(() => void this.tick(), TICK_MS);
    this.timer.unref?.();
  },

  async stopped(this: StoriesThis) {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    await this.store?.pool.end?.().catch(() => undefined);
    this.store = null;
    this.outside = null;
  },

  events: {
    // The account is being deleted: its stories come down now rather than when they expire.
    'activitypub.outbox.posted': {
      async handler(this: StoriesThis, ctx: { params: { activity?: Json } }) {
        const { type, actor, object } = ctx.params?.activity || {};
        const target = typeof object === 'string' ? object : (object as Json | null | undefined)?.id;
        if (!this.store || type !== 'Delete' || typeof actor !== 'string' || target !== actor) return;
        const elsewhere = this.outside?.receive({ gone: [{ author: actor }] });
        await Promise.all([this.store.endAll(actor), elsewhere]).catch(error =>
          this.logger.warn('[stories] A deleted account’s stories stay up until they expire', {
            account: actor,
            error: (error as Error).message
          })
        );
      }
    }
  },

  actions: {
    post: {
      async handler(this: StoriesThis, ctx: ApiContext) {
        const store = this.requireStore();
        const author = await this.account(ctx);
        const checked = checkStory(ctx.params);
        if (!checked.ok) throw invalid(checked.reason);
        const file = await readableOwnFile(ctx, ctx.params.media, author);
        // An app that didn't get its answer sends the same file again: the story is up already.
        const already = await this.postedAlready(author, file);
        if (already) return view(already);
        await enforceUserRateLimit(ctx, 'stories_post', author, this.logger);
        if ((await store.count(author)) >= MAX_LIVE) {
          throw new MoleculerError(`At most ${MAX_LIVE} stories can be up at once`, 429, 'TooManyStories');
        }

        const { path: filePath, mimeType } = await this.filePath(author, file);
        let picture: Buffer<ArrayBuffer> | null = null;
        if (checked.value.type === 'image') {
          const { size } = await fs.promises.stat(filePath);
          if (size > MAX_PICTURE_BYTES) throw invalid('The picture must be under 1 MB');
          picture = await fs.promises.readFile(filePath);
          const measured = jpegSize(picture);
          if (measured?.width !== STORY_WIDTH || measured.height !== STORY_HEIGHT) {
            throw invalid(`The picture must be a JPEG of ${STORY_WIDTH} by ${STORY_HEIGHT}`);
          }
        } else if (!mimeType.startsWith('video/')) {
          throw invalid('media must be a video');
        }

        const session = await this.repo.session(author);
        if (!session) throw new MoleculerError('This account has no ATProto identity here', 409, 'NoIdentity');
        const id = newTid();
        const now = Date.now();
        const container = await this.container(author, true);
        const story: Story = {
          id,
          uri: urlJoin(container, id),
          author,
          did: session.did,
          file,
          ...checked.value,
          createdAt: new Date(now).toISOString(),
          expiresAt: new Date(now + STORY_LIFETIME_MS).toISOString()
        };

        const key = crypto.randomBytes(32).toString('base64url');
        if (!(await store.begin(story, key))) {
          // The same file came twice at once: this one waits for the other's answer.
          const posted = await this.postedAlready(author, file);
          if (posted) return view(posted);
          throw new MoleculerError('This story could not be posted. Try again', 503, 'Unavailable');
        }
        let blob: AtBlob;
        try {
          await this.broker.call(
            'ldp.container.post',
            {
              containerUri: container,
              resource: storyResource(story),
              contentType: MIME_TYPES.JSON,
              webId: 'system',
              forcedResourceUri: story.uri
            },
            this.systemOpts(author)
          );
          blob = picture ? await this.repo.uploadPicture(session, picture) : await this.repo.prepareVideo(author, file);
          await this.repo.put(session, SPARK_STORY, id, sparkRecord(story, blob));
        } catch (error) {
          // Whatever was written is taken back, now or by the clock. The file stays, so that the app can try again.
          await store.takeBack(story, key).catch(() => undefined);
          void this.tick();
          throw error;
        }
        const mediaUrl = await this.publicUrl(blob);
        if (!(await store.publish(id, blob, mediaUrl))) {
          // Taken down while it was being posted: the record written since then goes too.
          await store.takeBack(story, key);
          void this.tick();
          throw notFound();
        }
        // The rest needs nothing from the author, so it doesn't hold up the answer.
        void this.tick();
        ctx.meta.$statusCode = 201;
        return view({ story, mediaUrl, mimeType: blob.mimeType });
      }
    },

    list: {
      async handler(this: StoriesThis, ctx: ApiContext) {
        const store = this.requireStore();
        const account = await this.account(ctx);
        const { people: wanted = 'close' } = ctx.params;
        if (wanted !== 'close' && wanted !== 'following') throw invalid('people must be close or following');
        const self: People = { uris: [account], dids: [] };
        const [own, ownElsewhere, rows, chosen, hidden, seen] = await Promise.all([
          store.liveOf(self),
          this.outside?.liveOf(self) ?? [],
          this.broker.call<{ followed?: { value?: string } }[]>(
            'triplestore.query',
            {
              query: `SELECT DISTINCT ?followed WHERE { <${account}/following> <${AS_NS}items> ?followed }`,
              accept: MIME_TYPES.JSON,
              dataset: getDatasetFromUri(account),
              webId: 'system'
            },
            this.systemOpts(account)
          ),
          this.broker.call<StoryPeople>('notifications.storyPeople', { account }),
          // Mutes and blocks; without them (Settings didn't answer) nobody is left out, as in the notification list.
          ctx
            .call<{ actorUris?: unknown; dids?: unknown }>('user-settings-api.notificationExclusions', {
              webId: account
            })
            .then(answer => [answer?.actorUris, answer?.dids].flatMap(ids => (Array.isArray(ids) ? ids : [])))
            .then(ids => ids.filter((id): id is string => typeof id === 'string'))
            .catch((): string[] => []),
          store.seen(account)
        ]);
        const known = (values: (string | null | undefined)[]) => values.filter(value => typeof value === 'string');
        const followed: People = {
          uris: known((Array.isArray(rows) ? rows : []).map(row => row.followed?.value)),
          dids: chosen.followedDids
        };
        const isDid = (person: string) => person.startsWith('did:');
        const close: People = {
          uris: [...known(chosen.bells.map(({ uri }) => uri)), ...chosen.close.filter(person => !isDid(person))],
          dids: [...known(chosen.bells.map(({ did }) => did)), ...chosen.close.filter(isDid)]
        };
        // Someone hidden by one of their identities is hidden by the other too.
        const hiddenToo = chosen.bells
          .filter(({ uri, did }) => hidden.includes(uri ?? '') || hidden.includes(did ?? ''))
          .flatMap(({ uri, did }) => known([uri, did]));
        const whom = wanted === 'following' ? followed : close;
        const filter = { followed, except: [account, ...hidden, ...hiddenToo], people: MAX_PEOPLE };
        const [here, elsewhere] = await Promise.all([
          store.liveOf(whom, filter),
          this.outside?.liveOf(whom, filter) ?? []
        ]);
        const views = (items: StoryItem[], seenTo: SeenTo) => personViews(items, chosen.bells, seenTo);
        const people = views([...here.map(itemOf), ...elsewhere.map(outsideItemOf)], seen);
        const blocked = await this.blockedAmong(account, known(people.map(person => person.account.did)));
        return {
          own: views([...own.map(itemOf), ...ownElsewhere.map(outsideItemOf)], null).flatMap(({ items }) => items),
          people: people.filter(({ account: { did } }) => !did || !blocked.has(did)).slice(0, MAX_PEOPLE)
        };
      }
    },

    /** One person's stories, for their profile. A mute doesn't hide them there; a block does, whoever made it. */
    ofAccount: {
      async handler(this: StoriesThis, ctx: ApiContext) {
        this.requireStore();
        const account = await this.account(ctx);
        const uri = alertUri(ctx.params.uri);
        const did = alertDid(ctx.params.did);
        if (!uri && !did) throw invalid('uri or did is needed');
        const none = { account: null, unseen: false, items: [] };
        const items = await this.ofPerson(account, uri, did);
        const first = items[0];
        if (!first) return none;
        const own = first.uri === account;
        const identity = items.find(item => item.did)?.did ?? did;
        if (!own && (await this.blockBetween(account, { uri: first.uri ?? uri, did: identity }))) return none;
        // They were asked for as one person.
        return personViews(items, [{ uri, did }], own ? null : await this.requireStore().seen(account))[0] ?? none;
      }
    },

    seen: {
      async handler(this: StoriesThis, ctx: ApiContext) {
        const store = this.requireStore();
        const account = await this.account(ctx);
        const { author, to } = ctx.params;
        if (typeof author !== 'string' || !(alertUri(author) || alertDid(author))) {
          throw invalid('author must be an account’s address or ATProto identity');
        }
        if (typeof to !== 'string' || Number.isNaN(Date.parse(to))) throw invalid('to must be a date and time');
        await store.markSeen(account, author, new Date(to).toISOString());
        return {};
      }
    },

    past: {
      async handler(this: StoriesThis, ctx: ApiContext) {
        this.requireStore();
        const account = await this.account(ctx, true);
        const limit = Math.min(MAX_PAGE, Math.max(1, Math.floor(Number(ctx.params.limit)) || 20));
        const { before } = ctx.params;
        if (before !== undefined && (typeof before !== 'string' || Number.isNaN(Date.parse(before)))) {
          throw invalid('before must be a date and time');
        }
        const container = await this.container(account, false);
        if (!container) return { items: [], next: null };
        const rows = await this.broker.call<{ story?: { value?: string } }[]>(
          'triplestore.query',
          {
            query: pastStoriesQuery(container, new Date(before ? (before as string) : Date.now()).toISOString(), limit),
            accept: MIME_TYPES.JSON,
            dataset: getDatasetFromUri(account),
            webId: 'system'
          },
          this.systemOpts(account)
        );
        const uris = (Array.isArray(rows) ? rows : [])
          .map(row => row.story?.value)
          .filter((uri): uri is string => typeof uri === 'string');
        const stories = (
          await Promise.all(
            uris.slice(0, limit).map(uri => this.readCopy(account, uri.slice(uri.lastIndexOf('/') + 1)))
          )
        ).filter((story): story is Story => story !== null);
        return {
          items: stories.map(story => view({ story, mediaUrl: null, mimeType: null })),
          next: uris.length > limit ? (stories[stories.length - 1]?.createdAt ?? null) : null
        };
      }
    },

    media: {
      async handler(this: StoriesThis, ctx: ApiContext) {
        const store = this.requireStore();
        const id = String(ctx.params.id ?? '');
        if (!TID.test(id)) throw notFound();
        await this.account(ctx);
        // A live story is public, so anyone here may have it; a past one is its author's alone.
        const live = (await store.live(id))?.story;
        const story = live ?? (await this.readCopy(await this.account(ctx, true), id));
        if (!story) throw notFound();
        const { path: filePath, mimeType } = await this.filePath(story.author, story.file).catch(error => {
          throw isMissing(error) ? notFound() : error;
        });
        const { size } = await fs.promises.stat(filePath).catch(() => {
          throw notFound();
        });
        const range = rangeOf(ctx.meta.storyRange, size);
        const headers: Record<string, string> = {
          ...ctx.meta.$responseHeaders,
          'Accept-Ranges': 'bytes',
          'Cache-Control': 'private, max-age=3600',
          'Content-Disposition': 'inline'
        };
        // Never the type an upload claimed for itself: a page served from here would run as the Pod's own.
        const videoType = /^video\/[\w.+-]+$/u.test(mimeType) ? mimeType : 'application/octet-stream';
        ctx.meta.$responseType = story.type === 'image' ? 'image/jpeg' : videoType;
        if (range === false) {
          ctx.meta.$statusCode = 416;
          ctx.meta.$responseHeaders = { ...headers, 'Content-Range': `bytes */${size}` };
          return '';
        }
        const [start, end] = range ?? [0, size - 1];
        if (range) {
          ctx.meta.$statusCode = 206;
          headers['Content-Range'] = `bytes ${start}-${end}/${size}`;
        }
        ctx.meta.$responseHeaders = { ...headers, 'Content-Length': String(end - start + 1) };
        return fs.createReadStream(filePath, { start, end });
      }
    },

    remove: {
      async handler(this: StoriesThis, ctx: ApiContext) {
        const store = this.requireStore();
        const id = String(ctx.params.id ?? '');
        if (!TID.test(id)) throw notFound();
        const account = await this.account(ctx);
        if (await store.end(id, account, false)) {
          void this.tick();
          return {};
        }
        if (await this.removeOutside(account, id)) return {};
        const story = await this.readCopy(account, id);
        if (!story) throw notFound();
        await this.deleteCopy(story);
        return {};
      }
    },

    /** From the sidecar. A failure makes it send the same again. */
    receive: {
      async handler(this: StoriesThis, ctx: ApiContext) {
        if (ctx.meta.internalStoriesCaller !== true) throw notFound();
        this.requireStore();
        await this.outside?.receive(ctx.params);
        return {};
      }
    },

    /** This server's own document, which other servers read before they send it stories. */
    server: {
      handler(this: StoriesThis, ctx: ApiContext) {
        ctx.meta.$responseType = 'application/activity+json';
        return storyServerActor(this.serverUrl(), `${this.settings.baseUrl}/inbox`);
      }
    },

    /** A follower's server fetches the story with the key from the notice. */
    forServer: {
      async handler(this: StoriesThis, ctx: ApiContext) {
        const store = this.requireStore();
        const id = String(ctx.params.id ?? '');
        const row = TID.test(id) ? await store.live(id) : null;
        const allowed = sameSecret(ctx.meta.storyKey, row?.key ?? crypto.randomUUID());
        // The same answer for a wrong key as for no story.
        if (!row?.blob || !row.mediaUrl || !allowed) throw notFound();
        ctx.meta.$responseType = 'application/activity+json';
        return storyObject(row.story, { url: row.mediaUrl, mimeType: row.blob.mimeType });
      }
    }
  },

  methods: {
    requireStore(this: StoriesThis) {
      if (!this.store) throw new MoleculerError('Stories are not available on this provider', 503, 'Unavailable');
      return this.store;
    },

    /** The story that this file is already, once it is up; null when it isn't one, or its posting failed. */
    async postedAlready(this: StoriesThis, author: string, file: string) {
      const store = this.requireStore();
      const end = Date.now() + POSTING_WAIT_MS;
      for (;;) {
        const found = await store.ofFile(author, file);
        if (found !== 'posting') return found;
        if (Date.now() >= end) throw new MoleculerError('This story is still being posted', 503, 'Unavailable');
        await new Promise(resolve => setTimeout(resolve, 1000));
      }
    },

    async account(this: StoriesThis, ctx: ApiContext, reads = false) {
      const account = await resolveActingAccount(ctx as unknown as ActingAccountContext, this.settings.baseUrl);
      const caller = String(ctx.meta.webId || '').trim();
      if (reads && caller !== account) {
        const rights = await ctx.call<string[]>('access-authorizations.getSpecialRights', {
          appUri: caller,
          podOwner: account
        });
        if (!Array.isArray(rights) || !rights.includes('apods:ReadOutbox')) {
          throw new MoleculerError('The application may not read past stories (apods:ReadOutbox)', 403, 'Forbidden');
        }
      }
      return account;
    },

    serverUrl(this: StoriesThis) {
      return `${this.settings.baseUrl}${this.settings.serversPath}/server`;
    },

    /** Everything one person has up that the account may see, wherever they posted it. */
    async ofPerson(this: StoriesThis, account: string, uri: string | null, did: string | null) {
      const here = (
        await this.requireStore().liveOf({ uris: uri ? [uri] : [], dids: did ? [did] : [] }, { people: 1 })
      ).map(itemOf);
      const { outside } = this;
      if (!outside) return here;
      const isHere = (address: string | null | undefined) => !!address?.startsWith(`${this.settings.baseUrl}/`);
      const local = here[0]?.uri ?? (isHere(uri) ? uri : did && (await outside.localOf(did)));
      const of: People = { uris: local ? [local] : [], dids: [] };
      if (!local) {
        // On ActivityPub a story is for its author's followers.
        const asked = uri && !/[\s<>"{}|\\^`]/u.test(uri);
        const follows = asked
          ? this.broker.call<unknown>(
              'triplestore.query',
              {
                query: `ASK { <${account}/following> <${AS_NS}items> <${uri}> }`,
                accept: MIME_TYPES.JSON,
                dataset: getDatasetFromUri(account),
                webId: 'system'
              },
              this.systemOpts(account)
            )
          : false;
        const [mayRead] = await Promise.all([follows, did ? outside.refresh(did) : null]);
        if (mayRead === true) of.uris.push(uri!);
        if (did) of.dids.push(did);
      }
      return [...here, ...(await outside.liveOf(of)).map(outsideItemOf)];
    },

    /** Takes down what the account posted with another app: every record of that picture or video. */
    async removeOutside(this: StoriesThis, account: string, id: string) {
      const stories = (await this.outside?.store.sameAs(id, account)) ?? [];
      const session = stories.length > 0 ? await this.repo.session(account) : null;
      if (!session) return false;
      for (const { uri, did } of stories) {
        const [collection, rkey] = uri.slice(`at://${did}/`.length).split('/');
        if (did !== session.did || !collection || !rkey) continue;
        await this.repo.remove(session, collection, rkey);
        await this.outside?.store.remove(account, uri);
      }
      return true;
    },

    /** Those of these ATProto identities with a block between them and the account, or that couldn't be checked. */
    async blockedAmong(this: StoriesThis, account: string, dids: string[]) {
      const blocked = new Set<string>();
      const waiting = [...new Set(dids)];
      const groups: string[][] = [];
      while (waiting.length > 0) groups.push(waiting.splice(0, BLOCKS_AT_ONCE));
      await Promise.all(
        groups.map(async group => {
          const answers = await this.broker
            .call<Record<string, { blocking?: boolean; blockedBy?: boolean }>>(
              'atproto.block-enforcement.relationships',
              { ownerUri: account, dids: group, complete: true }
            )
            .catch(error => {
              this.logger.warn('[stories] Blocks could not be checked', { error: (error as Error).message });
              return null;
            });
          for (const did of group) {
            const answer = answers?.[did];
            if (!answer || answer.blocking || answer.blockedBy) blocked.add(did);
          }
        })
      );
      return blocked;
    },

    /** Whether either blocked the other, on either network. Throws when that can't be checked. */
    async blockBetween(
      this: StoriesThis,
      account: string,
      { uri: author, did }: { uri: string | null; did: string | null }
    ) {
      const binding = await this.broker.call<{ atprotoDid?: string } | null>(
        'identitybindings.getByCanonicalAccountId',
        { canonicalAccountId: account }
      );
      const related = async (ownerUri: string | null, otherDid: string | null | undefined) => {
        if (!ownerUri || !otherDid) return false;
        const answer = await this.broker.call<{ blocking?: boolean; blockedBy?: boolean } | null>(
          'atproto.block-enforcement.relationship',
          { ownerUri, did: otherDid, complete: true }
        );
        return answer?.blocking === true || answer?.blockedBy === true;
      };
      const isBlocked = async (ownerUri: string | null, actorUri: string | null) =>
        !!ownerUri &&
        !!actorUri &&
        this.broker.call<boolean>('activitypub.block-enforcement.isBlocked', { ownerUri, actorUri });
      // The blocks of someone elsewhere are known here only on ATProto, which the first of the last two covers.
      const here = author?.startsWith(`${this.settings.baseUrl}/`) ? author : null;
      try {
        const answers = await Promise.all([
          isBlocked(account, author),
          isBlocked(here, account),
          related(account, did),
          related(here, binding?.atprotoDid)
        ]);
        return answers.some(Boolean);
      } catch (error) {
        this.logger.warn('[stories] Blocks could not be checked', { error: (error as Error).message });
        throw new MoleculerError('These stories can’t be shown right now', 503, 'Unavailable');
      }
    },

    systemOpts(account: string): CallOpts {
      return { meta: { webId: 'system', impersonatedUser: undefined, dataset: getDatasetFromUri(account) } };
    },

    /** Calls made for the account while no request of its is open. */
    actingAs(this: StoriesThis, account: string) {
      const opts = { meta: { webId: account, dataset: getDatasetFromUri(account) } };
      return { call: (action: string, params?: Json) => this.broker.call(action, params, opts) } as PlannerContext;
    },

    /** The account's container of stories; made when `create` and missing, else '' when missing. */
    async container(this: StoriesThis, account: string, create: boolean) {
      const uri = await this.broker.call<string>(`${STORY_OBJECTS_SERVICE}.getContainerUri`, { webId: account });
      const storage = await this.broker.call<string>('solid-storage.getUrl', { webId: account });
      if (typeof uri !== 'string' || !uri.startsWith(urlJoin(storage, '/')) || /[\s<>"{}|\\^`]/u.test(uri)) {
        throw new MoleculerError('Stories are not available for this account', 503, 'Unavailable');
      }
      const container = uri.endsWith('/') ? uri : `${uri}/`;
      const opts = this.systemOpts(account);
      const exists = await this.broker.call<boolean>(
        'ldp.container.exist',
        { containerUri: container, webId: 'system' },
        opts
      );
      if (exists) return container;
      if (!create) return '';
      await this.broker.call('ldp.container.createAndAttach', { containerUri: container, webId: account }, opts);
      return container;
    },

    /** Where a file of the account's is on this server's disk. */
    async filePath(this: StoriesThis, account: string, url: string) {
      const resource = await this.broker.call<Json | null>(
        'ldp.resource.get',
        { resourceUri: url, accept: MIME_TYPES.JSON, webId: 'system' },
        this.systemOpts(account)
      );
      const localPath = resource?.['semapps:localPath'];
      const mimeType = resource?.['semapps:mimeType'];
      if (typeof localPath !== 'string' || typeof mimeType !== 'string') throw invalid('media must be a file');
      const resolved = path.resolve(localPath);
      if (!resolved.startsWith(`${this.settings.uploadsRoot}${path.sep}`)) throw invalid('media must be a file');
      return { path: resolved, mimeType: mimeType.split(';')[0]!.trim().toLowerCase() };
    },

    async readCopy(this: StoriesThis, account: string, id: string) {
      if (!TID.test(id)) return null;
      const container = await this.container(account, false);
      if (!container) return null;
      try {
        const resource = await this.broker.call<Json | null>(
          'ldp.resource.get',
          { resourceUri: urlJoin(container, id), accept: MIME_TYPES.JSON, jsonContext: STORY_CONTEXT, webId: 'system' },
          this.systemOpts(account)
        );
        return storyOfResource(resource, account);
      } catch (error) {
        if (isMissing(error)) return null;
        throw error;
      }
    },

    /** Deletes the author's copy, and its file unless something else on the Pod (a post) holds it too. */
    async deleteCopy(this: StoriesThis, story: Story, keepFile = false) {
      const opts = this.systemOpts(story.author);
      const deleteResource = (resourceUri: string) =>
        this.broker.call('ldp.resource.delete', { resourceUri, webId: 'system' }, opts).catch(error => {
          if (!isMissing(error)) throw error;
        });
      if (!keepFile) {
        const usedElsewhere = await this.broker.call<unknown>(
          'triplestore.query',
          {
            query: fileUsedElsewhereQuery(story.file, story.uri),
            accept: MIME_TYPES.JSON,
            dataset: getDatasetFromUri(story.author),
            webId: 'system'
          },
          opts
        );
        // The file first: were it to fail, the story still names it, and deleting is tried again.
        if (usedElsewhere === false) await deleteResource(story.file);
      }
      await deleteResource(story.uri);
    },

    /** The public address of a blob that a record holds, or null while there is none. */
    async publicUrl(this: StoriesThis, blob: AtBlob) {
      const { pipeline, pipelineToken } = this.settings;
      const sha256 = sha256OfCid(blob.ref.$link);
      if (!pipeline || !pipelineToken || !sha256) return null;
      try {
        const url = new URL(`/internal/blobs/${sha256}/meta`, pipeline);
        url.searchParams.set('mimeType', blob.mimeType);
        const response = await fetch(url, {
          headers: { authorization: `Bearer ${pipelineToken}` },
          redirect: 'error',
          signal: AbortSignal.timeout(PIPELINE_TIMEOUT_MS)
        });
        const meta = (await response.json()) as { url?: unknown };
        return response.ok && typeof meta.url === 'string' && meta.url.startsWith('https://') ? meta.url : null;
      } catch {
        return null;
      }
    },

    /** One follower on each server that shows stories: their server keeps one copy for all its people. */
    async storyServersOf(this: StoriesThis, account: string) {
      const rows = await this.broker.call<{ follower?: { value?: string } }[]>(
        'triplestore.query',
        {
          query: `SELECT DISTINCT ?follower WHERE {
            <${account}/followers> <${AS_NS}items> ?follower .
            FILTER(STRSTARTS(STR(?follower), "https://") && !STRSTARTS(STR(?follower), "${this.settings.baseUrl}/"))
          }`,
          accept: MIME_TYPES.JSON,
          dataset: getDatasetFromUri(account),
          webId: 'system'
        },
        this.systemOpts(account)
      );
      const byHost = new Map<string, string>();
      for (const row of Array.isArray(rows) ? rows : []) {
        const uri = row.follower?.value;
        if (uri && URL.canParse(uri) && !byHost.has(new URL(uri).host)) byHost.set(new URL(uri).host, uri);
      }
      const hosts = await this.servers.among([...byHost.keys()]);
      const targets = await Promise.all(
        [...hosts].map(host =>
          resolveRemoteDeliveryTarget(this.actingAs(account), byHost.get(host)!, account).catch(error => {
            this.logger.warn('[stories] A follower’s server did not answer and gets no story', {
              host,
              error: (error as Error).message
            });
            return null;
          })
        )
      );
      return targets.filter(target => target !== null) as StoryTarget[];
    },

    /** Sends an activity to these servers the way every other one goes: through the sidecar, or by SemApps itself. */
    async deliver(this: StoriesThis, activity: Json, targets: StoryTarget[]) {
      if (targets.length === 0) return;
      if (!this.settings.externalDelivery) {
        const recipientUris = targets.map(target => target.actorUri);
        await this.broker.call('activitypub.outbox.enqueueRemotePosts', { activity, recipientUris });
        return;
      }
      const deliveryPlan = await buildDeliveryPlanV1(this.actingAs(activity.actor as string), {
        activity,
        remoteRecipientUris: targets.map(target => target.actorUri),
        remoteDeliveryTargets: new Map(targets.map(target => [target.actorUri, target]))
      });
      await this.broker.call('activitypub.outbox.enqueueDeliveryHandoff', { deliveryPlan });
    },

    /** Sends a live story everywhere but Spark's format, which is what made it live. */
    async send(this: StoriesThis, row: StoryRow) {
      const { story, blob } = row;
      if (!blob) throw new Error('The story has no blob');
      const store = this.requireStore();
      const flashes = flashesRecord(story, blob);
      if (flashes) {
        const session = await this.repo.session(story.author);
        if (session) await this.repo.put(session, FLASHES_STORY, story.id, flashes);
      }
      let { mediaUrl, targets } = row;
      if (!targets) {
        targets = fitsPixelfed(story, blob) ? await this.storyServersOf(story.author) : [];
      }
      if (!mediaUrl) mediaUrl = await this.publicUrl(blob);
      if (targets.length > 0 && !mediaUrl) throw new Error('The story’s picture has no public address yet');
      // Finding the servers can take a while. A story taken down meanwhile goes to none of them.
      const goes = await store.sending(story.id, targets);
      if (!goes) {
        // An earlier try can have reached some already.
        targets = row.targets ?? [];
        if (flashes) {
          const session = await this.repo.session(story.author);
          if (session) await this.repo.remove(session, FLASHES_STORY, story.id);
        }
      }
      if (goes && targets.length > 0) {
        await this.deliver(
          addActivity(story, `${this.settings.baseUrl}${this.settings.serversPath}/${story.id}`, row.key),
          targets
        );
      }
      // Taken down and finished with before this was done: the servers are told again, after the story itself.
      if (!(await store.sent(story.id, targets, mediaUrl))) await this.deliver(deleteActivity(story), targets);
    },

    async takeDown(this: StoriesThis, row: StoryRow) {
      const { story } = row;
      const session = await this.repo.session(story.author);
      if (session) {
        await this.repo.remove(session, SPARK_STORY, story.id);
        if (story.type === 'image' && !story.warning) await this.repo.remove(session, FLASHES_STORY, story.id);
      }
      await this.deliver(deleteActivity(story), row.targets ?? []);
      // Without a blob it was never up: posting failed, and the app may try again with the same file.
      if (!row.keepCopy) await this.deleteCopy(story, row.blob === null);
      await this.requireStore().remove(story.id, row.attempts);
    },

    async work(this: StoriesThis, row: StoryRow) {
      try {
        if (row.state === 'live') {
          // Claimed before its time only when it still has to be sent.
          await this.send(row);
        } else {
          await this.takeDown(row);
        }
      } catch (error) {
        this.logger.warn('[stories] A story’s next step failed and will be tried again', {
          story: row.story.uri,
          state: row.state,
          attempts: row.attempts,
          error: (error as Error).message
        });
        await this.requireStore().retry(row.story.id, row.attempts);
      }
    },

    /** Does whatever is due. One round at a time here; rows are claimed, so other servers can work beside it. */
    async tick(this: StoriesThis) {
      if (this.ticking || !this.store) return;
      this.ticking = true;
      try {
        for (;;) {
          const rows = await this.store.claim(ROWS_PER_TICK);
          await Promise.all(rows.map(row => this.work(row)));
          if (rows.length < ROWS_PER_TICK) break;
        }
        if (Date.now() - this.prunedAt > PRUNE_MS) {
          this.prunedAt = Date.now();
          await this.store.prune();
          await this.outside?.prune();
        }
      } catch (error) {
        this.logger.warn('[stories] The clock missed a round', { error: (error as Error).message });
      } finally {
        this.ticking = false;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default StoriesService;
export { StoriesService };
