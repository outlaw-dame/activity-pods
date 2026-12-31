/**
 * Brings the posts of someone's old fediverse account along: Mastodon, Sharkey, GoToSocial and others.
 *
 * For the owner, signed in on this provider's own pages (an app's token is not enough):
 *   GET  /api/old-posts                  the imports, and how far each is
 *   POST /api/old-posts {account}        start, or start again
 *   POST /api/old-posts/stop {account}   stop; what was added stays
 *
 * For anyone, about a post here that was brought along:
 *   GET  /api/old-posts/original?post=…  the address it had, and the numbers its old server gave when it was read
 *
 * The federation sidecar adds the original's likes and boosts to a post's own with that, and only with that: a post
 * can state any address as its earlier one, and here it was proven.
 *
 * Proof first: this account must name the old one (Settings > Move an account here), and the old one this one, as the
 * account it moved to or as another of its own. Otherwise anyone could bring in someone else's posts.
 *
 * The posts are read from the old server's public outbox, a page at a time, then added here oldest first, each under
 * its own date and without telling anyone (lib/quiet-outbox-post.mts). A post remembers the address it had
 * (`previously`). Its pictures, videos and sounds are copied to the account's files here, up to 40 MB each and
 * OLD_POSTS_MEDIA_MAX_MB in all; beyond that a post goes on showing them from the old server. Where it stands is kept in Postgres after every step, so a restart goes on from there and a second
 * import adds nothing twice.
 *
 * Needs Postgres (NOTIFICATIONS_PG_URL or DATABASE_URL). FEDIVERSE_OLD_POSTS=false turns it off.
 */
import { createRequire } from 'node:module';
import { Readable } from 'node:stream';
import { getDatasetFromUri } from '@semapps/ldp';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import { MIME_TYPES } from '@semapps/mime-types';
import moleculer from 'moleculer';
import { isSparqlSafeIri } from '../lib/actor-binding.mts';
import { namesAccount, oldPost, onSameServer, outboxPage, postOf } from '../lib/fediverse-old-posts.mts';
import type { OldPost } from '../lib/fediverse-old-posts.mts';
import { fetchOldMedia } from '../lib/old-post-media.mts';
import { asArray, extractAliases, idOf, isRequestTimeout, isTransientError } from '../utils/fediverse-move.mts';
import type { PoolLike } from '../utils/notifications-store.mts';
import { PREVIOUSLY_PREDICATE } from '../utils/old-posts-jsonld-terms.mts';
import { OldPostsStore } from '../utils/old-posts-store.mts';
import type { ImportRow, PostRow } from '../utils/old-posts-store.mts';
import { verifyOwnerSession } from '../utils/owner-session.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';

const { MoleculerError } = moleculer.Errors;
const require = createRequire(import.meta.url);

const AS_NAMESPACE = 'https://www.w3.org/ns/activitystreams#';
const AS_PUBLIC = `${AS_NAMESPACE}Public`;
/** How long one step may take before another server may take over. */
const HOLD_MS = 15 * 60 * 1000;
const MAX_PAGES = 5000;
const POSTS_A_STEP = 12;
/** How many posts of a step are added side by side; more would be felt by the others on this server. */
const POSTS_AT_ONCE = 3;
/** Files on their way at once, for all imports: each is held in memory. */
const FILES_AT_ONCE = 3;
/** How often one post is tried before it is left out. */
const POST_TRIES = 3;
/** How often a step is tried again when a server doesn't answer: over about two days in all. */
const STEP_TRIES = 12;
const MAX_WAIT_MS = 6 * 60 * 60 * 1000;
/** How long the files of one post may take to copy, well within HOLD_MS. */
const MEDIA_MS = 5 * 60 * 1000;
const DEFAULT_MEDIA_MB = 5000;

/** 0 copies nothing; a wrong setting counts as the default. */
const mediaLimit = (setting: string | undefined): number => {
  const megabytes = setting?.trim() ? Number(setting) : DEFAULT_MEDIA_MB;
  return (Number.isFinite(megabytes) && megabytes >= 0 ? megabytes : DEFAULT_MEDIA_MB) * 1024 * 1024;
};

type JsonRecord = Record<string, unknown>;
interface OldPostsContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown> & { $headers?: Record<string, unknown> };
  call: <T = unknown>(action: string, params?: object, opts?: object) => Promise<T>;
}
type Caller = Pick<OldPostsContext, 'call'>;
interface OldPostsServiceThis {
  settings: { enabled: boolean; pgUrl: string; everyMs: number; pauseMs: number; maxMediaBytes: number };
  broker: { call: OldPostsContext['call'] };
  logger: Record<'info' | 'warn' | 'error', (message: string, data?: object) => void>;
  store: OldPostsStore | null;
  timer: ReturnType<typeof setInterval> | null;
  running: Promise<void> | null;
  stopping: boolean;
  requireStore(): OldPostsStore;
  actorOf(ctx: Caller, webId: string): Promise<JsonRecord>;
  provenOutbox(ctx: Caller, webId: string, source: string): Promise<string>;
  run(): Promise<void>;
  step(row: ImportRow): Promise<void>;
  read(row: ImportRow): Promise<void>;
  add(row: ImportRow): Promise<void>;
  addOne(row: ImportRow, waiting: PostRow, actor: JsonRecord, context: unknown[]): Promise<void>;
  copyMedia(row: ImportRow, post: JsonRecord): Promise<{ post: JsonRecord; files: string[] }>;
  removeResources(webId: string, uris: Iterable<string | undefined>): Promise<void>;
  earlierTry(webId: string, outbox: string, original: string): Promise<string | null>;
}

/** Runs at most `most` pieces of work at once; the others wait in line. */
function atMost(most: number) {
  let running = 0;
  const line: (() => void)[] = [];
  return async <T,>(work: () => Promise<T>): Promise<T> => {
    if (running >= most) await new Promise<void>(resolve => line.push(resolve));
    else running += 1;
    try {
      return await work();
    } finally {
      // The place goes straight to the next in line.
      const next = line.shift();
      if (next) next();
      else running -= 1;
    }
  };
}
const withFile = atMost(FILES_AT_ONCE);

/**
 * Adds posts side by side, but none before the one it replies to. After a failure no other is begun, and the failure is
 * thrown once those that were on their way are through.
 */
export async function addSideBySide(
  posts: readonly PostRow[],
  addOne: (post: PostRow) => Promise<void>,
  atOnce = POSTS_AT_ONCE
): Promise<void> {
  const begun = new Map<string, Promise<void>>();
  const waiting = [...posts];
  const failures: unknown[] = [];
  const lane = async () => {
    for (let post = waiting.shift(); post && failures.length === 0; post = waiting.shift()) {
      const row = post;
      const parent = begun.get(idOf(row.post?.inReplyTo) ?? '');
      const work = (parent ?? Promise.resolve()).then(() => addOne(row));
      begun.set(row.original, work);
      await work.catch(error => failures.push(error));
    }
  };
  await Promise.all(Array.from({ length: atOnce }, lane));
  if (failures.length > 0) throw failures[0];
}

const reasonOf = (error: unknown) => (error as { data?: { reason?: string } } | null)?.data?.reason;
const refusal = (message: string, code: number, type: string, reason: string) =>
  new MoleculerError(message, code, type, { reason });

/**
 * What an earlier, broken-off try at a post left in the Pod, and whether it reached the outbox. An activity keeps a copy
 * of its post under no address of its own (SemApps, objectIdToCurrent), which names the post with as:current.
 */
export const earlierTriesQuery = (outbox: string, original: string): string => sanitizeSparqlQuery`
  PREFIX as: <${AS_NAMESPACE}>
  SELECT DISTINCT ?post ?activity ?listed
  WHERE {
    ?post <${PREVIOUSLY_PREDICATE}> <${original}> .
    FILTER(isIRI(?post))
    OPTIONAL {
      ?activity as:object|(as:object/as:current) ?post ;
                a as:Create .
      OPTIONAL { ?listed as:items ?activity . FILTER(?listed = <${outbox}>) }
    }
  }
  LIMIT 10
`;

export const OldPostsService = {
  name: 'old-posts',

  dependencies: ['api', 'auth.account', 'fediverse-move'],

  settings: {
    enabled: process.env.FEDIVERSE_OLD_POSTS !== 'false',
    pgUrl: process.env.NOTIFICATIONS_PG_URL || process.env.DATABASE_URL || '',
    everyMs: 10_000,
    /** Between two steps, so that neither the old server nor this one is busy with it alone. */
    pauseMs: 1000,
    maxMediaBytes: mediaLimit(process.env.OLD_POSTS_MEDIA_MAX_MB)
  },

  created(this: OldPostsServiceThis) {
    this.store = null;
    this.timer = null;
    this.running = null;
    this.stopping = false;
  },

  async started(this: OldPostsServiceThis) {
    if (!this.settings.enabled) return;
    if (!this.settings.pgUrl) {
      this.logger.warn('[old-posts] No NOTIFICATIONS_PG_URL or DATABASE_URL: bringing in old posts is off');
      return;
    }
    const { Pool } = require('pg') as {
      Pool: new (config: object) => PoolLike & { on: (event: string, handler: (error: Error) => void) => void };
    };
    const pool = new Pool({
      connectionString: this.settings.pgUrl,
      max: 2,
      connectionTimeoutMillis: 5000,
      idleTimeoutMillis: 30000,
      query_timeout: 10000,
      allowExitOnIdle: true
    });
    pool.on('error', error => this.logger.error('[old-posts] Postgres pool error', { error: error.message }));
    const store = new OldPostsStore(pool);
    try {
      await store.ensureSchema();
    } catch (error) {
      // Start anyway: the Pod must not go down with this database.
      this.logger.error('[old-posts] Off: Postgres did not answer', { error: (error as Error).message });
      await pool.end?.().catch(() => undefined);
      return;
    }
    this.store = store;
    this.timer = setInterval(() => {
      this.running ??= this.run()
        .catch(error => this.logger.warn('[old-posts] could not go on', { error: (error as Error).message }))
        .finally(() => {
          this.running = null;
        });
    }, this.settings.everyMs);
    this.timer.unref?.();

    await this.broker.call('api.addRoute', {
      route: {
        name: 'old-posts',
        path: '/api/old-posts',
        authorization: false,
        authentication: false,
        onBeforeCall: (
          ctx: OldPostsContext,
          _route: unknown,
          req: { headers: Record<string, unknown> },
          res: { setHeader: (name: string, value: string) => void }
        ) => {
          ctx.meta.$headers = req.headers;
          res.setHeader('Cache-Control', 'no-store');
        },
        bodyParsers: { json: { strict: true, limit: '4kb' } },
        aliases: {
          'GET /': 'old-posts.list',
          'GET /original': 'old-posts.original',
          'POST /': 'old-posts.start',
          'POST /stop': 'old-posts.stop'
        }
      },
      toBottom: false
    });
  },

  async stopped(this: OldPostsServiceThis) {
    this.stopping = true;
    if (this.timer) clearInterval(this.timer);
    await this.running;
    await this.store?.pool.end?.().catch(() => undefined);
  },

  actions: {
    async list(this: OldPostsServiceThis, ctx: OldPostsContext) {
      const { webId } = await verifyOwnerSession(ctx as never);
      const imports = await this.requireStore().status(webId);
      return {
        imports: imports.map(({ source, left_out: leftOut, ...rest }) => ({ account: source, leftOut, ...rest }))
      };
    },

    start: {
      params: { account: { type: 'string', min: 8, max: 2048, trim: true } },
      async handler(this: OldPostsServiceThis, ctx: OldPostsContext) {
        const { webId } = await verifyOwnerSession(ctx as never);
        const store = this.requireStore();
        await enforceUserRateLimit(ctx as never, 'old_posts_start', webId, this.logger as never);
        const source = String(ctx.params.account);
        await this.provenOutbox(ctx, webId, source);
        await store.begin(webId, source);
        return { account: source, state: 'reading' };
      }
    },

    stop: {
      params: { account: { type: 'string', min: 8, max: 2048, trim: true } },
      async handler(this: OldPostsServiceThis, ctx: OldPostsContext) {
        const { webId } = await verifyOwnerSession(ctx as never);
        await this.requireStore().halt(webId, String(ctx.params.account));
        return { account: ctx.params.account, state: 'stopped' };
      }
    },

    original: {
      params: { post: { type: 'string', min: 8, max: 2048 } },
      async handler(this: OldPostsServiceThis, ctx: OldPostsContext) {
        const found = await this.requireStore().originalOf(String(ctx.params.post));
        if (!found) throw new MoleculerError('Not a post that was brought along', 404, 'NOT_AN_OLD_POST');
        const { original, likes, shares, counted_at: countedAt } = found;
        return { original, likes, shares, countedAt };
      }
    },

    /** Called when an account is deleted. */
    forgetAccount: {
      visibility: 'public',
      params: { webId: 'string' },
      async handler(this: OldPostsServiceThis, ctx: OldPostsContext) {
        await this.store?.forget(String(ctx.params.webId));
      }
    }
  },

  methods: {
    requireStore(this: OldPostsServiceThis) {
      if (!this.store) throw new MoleculerError('Old posts cannot be brought in here', 503, 'OLD_POSTS_OFF');
      return this.store;
    },

    async actorOf(this: OldPostsServiceThis, ctx: Caller, webId: string) {
      const account = await ctx.call<{ username?: string; deletedAt?: string | null } | null>(
        'auth.account.findByWebId',
        { webId }
      );
      const actor =
        account?.username && !account.deletedAt
          ? await ctx.call<JsonRecord | null>(
              'activitypub.actor.get',
              { actorUri: webId, webId: 'system' },
              { meta: { dataset: getDatasetFromUri(webId) } }
            )
          : null;
      if (!actor) throw refusal('No local account', 404, 'ACCOUNT_NOT_FOUND', 'no-account');
      return actor;
    },

    /** The old account's outbox, once both accounts name each other. */
    async provenOutbox(this: OldPostsServiceThis, ctx: Caller, webId: string, source: string) {
      const actor = await this.actorOf(ctx, webId);
      if (!extractAliases(actor).includes(source) || !/^https:/iu.test(source) || onSameServer(source, webId)) {
        throw refusal('Add the old account to this one first', 400, 'OLD_ACCOUNT_NOT_NAMED', 'not-an-alias');
      }
      const { actor: oldActor } = await ctx.call<{ actor: JsonRecord }>('fediverse-move.resolveActor', {
        identifier: source,
        signAs: webId
      });
      if (!namesAccount(oldActor, webId)) {
        throw refusal('The old account does not name this one yet', 409, 'OLD_ACCOUNT_NOT_PROVEN', 'not-proven');
      }
      const outbox = idOf(oldActor.outbox);
      if (!outbox || !onSameServer(outbox, source)) {
        throw refusal('The old account has no posts to read', 422, 'OLD_ACCOUNT_NO_OUTBOX', 'no-outbox');
      }
      return outbox;
    },

    async run(this: OldPostsServiceThis) {
      let stepped = false;
      for (;;) {
        // Imports take turns: one that made a step is due again after a pause, behind those that waited longer.
        let row = this.stopping ? null : await this.requireStore().claim(HOLD_MS);
        if (!row && stepped && !this.stopping) {
          await new Promise(resolve => {
            setTimeout(resolve, this.settings.pauseMs + 50);
          });
          row = this.stopping ? null : await this.requireStore().claim(HOLD_MS);
        }
        if (!row) return;
        await this.step(row);
        stepped = true;
      }
    },

    async step(this: OldPostsServiceThis, row: ImportRow) {
      try {
        await (row.state === 'reading' ? this.read(row) : this.add(row));
      } catch (error) {
        const reason = reasonOf(error);
        // The move service answers every failed read of an account with a 422; its reason says which it was.
        const later = reason ? reason === 'target_unreachable' : isTransientError(error) || row.state === 'adding';
        const tries = row.tries + 1;
        const givenUp = !later || tries >= STEP_TRIES;
        this.logger.warn('[old-posts] A step failed', {
          account: row.account,
          state: row.state,
          tries,
          givenUp,
          error: (error as Error)?.message
        });
        await this.requireStore().leaveOff(
          row,
          givenUp ? { state: 'failed', reason: reason ?? 'target_unreachable' } : { tries },
          Math.min(30_000 * 2 ** tries, MAX_WAIT_MS)
        );
      }
    },

    /** Reads one page of the old outbox and keeps its posts for later. */
    async read(this: OldPostsServiceThis, row: ImportRow) {
      const store = this.requireStore();
      const { account, source } = row;
      const fetchDocument = (url: string) =>
        this.broker.call<unknown>('fediverse-move.fetchDocument', { url, signAs: account });
      const page = row.page ?? (await this.provenOutbox(this.broker, account, source));
      const { items, next } = outboxPage(await fetchDocument(page), source);

      const found = items.map(item => postOf(item, source));
      const known = await store.known(
        account,
        found.map(idOf).filter((id): id is string => !!id)
      );
      const posts: OldPost[] = [];
      for (const entry of found) {
        if (!entry || known.has(idOf(entry) ?? '')) continue;
        // An address may lead to the activity first, and that to the post.
        let object: unknown = entry;
        for (let hop = 0; typeof object === 'string' && hop < 2; hop += 1) {
          const address = object;
          const document = await fetchDocument(address).catch((error: unknown) => {
            if (isTransientError(error)) throw error;
            return null;
          });
          object = idOf(document) === address ? postOf(document, source) : null;
        }
        const post = oldPost(object, source);
        if (post) posts.push(post);
      }
      await store.keep(account, source, posts);

      const pages = row.pages + 1;
      const more = next && next !== page && pages < MAX_PAGES;
      await store.leaveOff(
        row,
        { state: more ? 'reading' : 'adding', page: more ? next : null, pages, tries: 0 },
        this.settings.pauseMs
      );
    },

    /** Adds the next few posts. */
    async add(this: OldPostsServiceThis, row: ImportRow) {
      const store = this.requireStore();
      const waiting = await store.next(row.account, row.source, POSTS_A_STEP);
      if (waiting.length > 0) {
        const actor = await this.actorOf(this.broker, row.account);
        const context = asArray(await this.broker.call('jsonld.context.get', {}));
        await addSideBySide(waiting, async post => {
          await store.hold(row, HOLD_MS);
          await this.addOne(row, post, actor, context);
        });
      }
      const done = waiting.length < POSTS_A_STEP;
      await store.leaveOff(row, { state: done ? 'done' : 'adding', tries: 0 }, this.settings.pauseMs);
    },

    async addOne(this: OldPostsServiceThis, row: ImportRow, waiting: PostRow, actor: JsonRecord, context: unknown[]) {
      const store = this.requireStore();
      const { account } = row;
      const { original, post } = waiting;
      const outbox = idOf(actor.outbox);
      const followers = idOf(actor.followers);
      if (!outbox) throw new Error('The account has no outbox');
      if (!isSparqlSafeIri(original)) return store.settle(account, original, null);

      if (waiting.state === 'adding') {
        const added = await this.earlierTry(account, outbox, original);
        if (added) return store.settle(account, original, added);
      }
      if (waiting.tries >= POST_TRIES) return store.passOver(account, original);

      // Within their own old posts a reply follows its parent here; a reply to someone else stays with that post.
      const parent = idOf(post.inReplyTo);
      const inReplyTo = parent && ((await store.copyOf(account, parent)) ?? parent);
      const readers = { to: [AS_PUBLIC], cc: followers ? [followers] : [] };
      await store.trying(account, original);
      const { post: ready, files } = await this.copyMedia(row, post);
      let posted: JsonRecord;
      try {
        posted = await this.broker.call<JsonRecord>(
          'activitypub.outbox.post',
          {
            collectionUri: outbox,
            '@context': context,
            type: 'Create',
            actor: account,
            object: {
              ...ready,
              ...(inReplyTo ? { inReplyTo } : {}),
              '@context': context,
              attributedTo: account,
              ...readers
            },
            ...readers
          },
          { meta: { webId: account, dataset: getDatasetFromUri(account), quietPost: true } }
        );
      } catch (error) {
        // After a timeout the post may still arrive, with these files.
        if (!isRequestTimeout(error)) await this.removeResources(account, files).catch(() => undefined);
        throw error;
      }
      const copy = idOf(posted?.object);
      if (!copy) throw new Error('The Pod gave the post no address');
      return store.settle(account, original, copy);
    },

    /** The post with its media on the account's own Pod; what can't be copied stays where it is. */
    async copyMedia(this: OldPostsServiceThis, row: ImportRow, post: JsonRecord) {
      const store = this.requireStore();
      const { account, source } = row;
      const files: string[] = [];
      const until = Date.now() + MEDIA_MS;
      const copy = async (item: JsonRecord): Promise<JsonRecord> => {
        const room = Date.now() < until && (await store.mediaBytes(account, source)) < this.settings.maxMediaBytes;
        const media = room ? await fetchOldMedia(String(item.url)) : null;
        if (!media) return item;
        try {
          const file = await this.broker.call<string>(
            'files.post',
            {
              slug: media.fileName,
              file: {
                filename: media.fileName,
                mimetype: media.mimeType,
                encoding: '7bit',
                readableStream: Readable.from([media.bytes])
              },
              contentType: MIME_TYPES.JSON,
              webId: account
            },
            { meta: { webId: account, dataset: getDatasetFromUri(account) } }
          );
          files.push(file);
          await store.addMedia(account, source, media.bytes.length);
          return { ...item, url: file, mediaType: media.mimeType };
        } catch (error) {
          this.logger.warn('[old-posts] A file could not be kept', { account, error: (error as Error)?.message });
          return item;
        }
      };
      const attachment = await Promise.all(
        (asArray(post.attachment) as JsonRecord[]).map(item => withFile(() => copy(item)))
      );
      return { post: attachment.length > 0 ? { ...post, attachment } : post, files };
    },

    async removeResources(this: OldPostsServiceThis, webId: string, uris: Iterable<string | undefined>) {
      for (const resourceUri of uris) {
        if (!resourceUri?.startsWith(`${webId}/`)) continue;
        await this.broker.call(
          'ldp.resource.delete',
          { resourceUri, webId: 'system' },
          { meta: { dataset: getDatasetFromUri(webId), skipObjectsWatcher: true } }
        );
      }
    },

    /** The address of the post when an earlier try did add it. Half-added leftovers are removed. */
    async earlierTry(this: OldPostsServiceThis, webId: string, outbox: string, original: string) {
      const dataset = getDatasetFromUri(webId);
      const rows = await this.broker.call<
        Record<'post' | 'activity' | 'listed', { value?: string } | undefined>[] | null
      >('triplestore.query', {
        query: earlierTriesQuery(outbox, original),
        accept: 'application/json',
        dataset,
        webId: 'system'
      });
      const listed = (rows ?? []).find(found => found.listed?.value)?.post?.value;
      if (listed) return listed;
      await this.removeResources(
        webId,
        new Set((rows ?? []).flatMap(found => [found.activity?.value, found.post?.value]))
      );
      return null;
    }
  }
};

// Moleculer's service loader reads the default export.
export default OldPostsService;
