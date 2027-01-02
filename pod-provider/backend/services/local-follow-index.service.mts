// Which local actors follow a given remote actor.
//
// Each Pod keeps its `following` collection in its own dataset, so "who here follows
// https://remote.example/users/dave" cannot be answered by one SPARQL query: a query needs a
// dataset, and there is one per Pod. The shared inbox needs that answer for every public or
// followers-only post it receives, and scanning every Pod's dataset would cost one query per
// account per post. This service keeps the answer in the settings dataset instead:
//
//   <remote actor> apods:followedByLocalActor <local actor> .
//
// It is written when SemApps records a follow (activitypub.follow.added / .removed, emitted by
// the follow subservice once the following collection has changed) and rebuilt once from every
// Pod's `following` collection when the marker below is missing, so Pods that existed before the
// index are covered.
//
// Until the first rebuild pass has read every Pod, the index may be missing follows, and a delivery
// built from it would silently skip followers. So followersOf answers 503 until then and the shared
// inbox asks the sender to retry. A Pod that could not be read is tried again on a timer, with backoff,
// until every Pod has been read and the marker is set.
import moleculer from 'moleculer';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { sanitizeSparqlQuery } from '@semapps/triplestore';

const PREDICATE = 'http://activitypods.org/ns/core#followedByLocalActor';
const BUILT_MARKER = 'urn:apods:local-follow-index';
const BUILT_PREDICATE = 'http://activitypods.org/ns/core#builtVersion';
const BUILT_VERSION = '1';
const REBUILD_CONCURRENCY = 4;
const FOLLOWED_PAGE_MAX = 5_000;
const RETRY_FIRST_MS = 30_000;
const RETRY_MAX_MS = 15 * 60_000;

const { MoleculerError } = moleculer.Errors;

type SparqlRow = Record<string, { value?: string } | undefined>;
type Call = <T = unknown>(action: string, params?: Record<string, unknown>, opts?: unknown) => Promise<T>;

interface LocalFollowIndexThis {
  settings: { origin: string };
  ready: boolean;
  pending: string[] | null;
  retryDelay: number;
  retryTimer: ReturnType<typeof setTimeout> | null;
  stopping: boolean;
  logger: {
    info: (message: string, details?: Record<string, unknown>) => void;
    warn: (message: string, details?: Record<string, unknown>) => void;
  };
  broker: { call: Call };
  isLocal: (uri: unknown) => boolean;
  add: (call: Call, remoteActorUri: string, localActorUri: string) => Promise<void>;
  remove: (call: Call, remoteActorUri: string, localActorUri: string) => Promise<void>;
  rebuild: (only?: string[] | null) => Promise<{ actors: number; follows: number; failed: number }>;
  runRebuild: () => Promise<void>;
  scheduleRetry: () => void;
}

const originOf = (uri: unknown): string | null => {
  try {
    return new URL(String(uri)).origin;
  } catch {
    return null;
  }
};

const isHttpUri = (uri: unknown): uri is string => {
  if (typeof uri !== 'string') return false;
  try {
    const { protocol } = new URL(uri);
    return protocol === 'https:' || protocol === 'http:';
  } catch {
    return false;
  }
};

const LocalFollowIndexService = {
  name: 'local-follow-index',
  dependencies: ['triplestore', 'auth.account'],

  settings: {
    origin: originOf(process.env.SEMAPPS_HOME_URL || '') || ''
  },

  created(this: LocalFollowIndexThis) {
    this.ready = false;
    this.pending = null;
    this.retryDelay = RETRY_FIRST_MS;
    this.retryTimer = null;
    this.stopping = false;
  },

  async started(this: LocalFollowIndexThis) {
    if (!this.settings.origin) {
      // No provider origin: nothing is local, so the (empty) answer is already complete.
      this.ready = true;
      return;
    }
    // In the background: a large provider should not wait on this to start serving.
    void this.runRebuild();
  },

  stopped(this: LocalFollowIndexThis) {
    this.stopping = true;
    if (this.retryTimer) clearTimeout(this.retryTimer);
    this.retryTimer = null;
  },

  events: {
    'activitypub.follow.added': {
      async handler(
        this: LocalFollowIndexThis,
        ctx: { params: { follower?: string; following?: string }; call: Call }
      ) {
        const { follower, following } = ctx.params || {};
        if (!this.isLocal(follower) || this.isLocal(following) || !isHttpUri(following)) return;
        await this.add(ctx.call.bind(ctx), following, follower as string);
      }
    },
    'activitypub.follow.removed': {
      async handler(
        this: LocalFollowIndexThis,
        ctx: { params: { follower?: string; following?: string }; call: Call }
      ) {
        const { follower, following } = ctx.params || {};
        if (!this.isLocal(follower) || !isHttpUri(following)) return;
        await this.remove(ctx.call.bind(ctx), following, follower as string);
      }
    }
  },

  actions: {
    /** The local actors that follow a remote actor. */
    followersOf: {
      params: { remoteActorUri: { type: 'string' } },
      async handler(this: LocalFollowIndexThis, ctx: { params: { remoteActorUri: string }; call: Call }) {
        const { remoteActorUri } = ctx.params;
        if (!isHttpUri(remoteActorUri)) return [];
        if (!this.ready) {
          throw new MoleculerError('The local follow index is still being built', 503, 'FOLLOW_INDEX_NOT_READY');
        }
        const rows = await ctx.call<SparqlRow[]>('triplestore.query', {
          query: sanitizeSparqlQuery`
            SELECT DISTINCT ?actor
            WHERE { <${remoteActorUri}> <${PREDICATE}> ?actor . }
          `,
          accept: MIME_TYPES.JSON,
          dataset: 'settings',
          webId: 'system'
        });
        return (rows || []).map(row => row.actor?.value).filter((actor): actor is string => this.isLocal(actor));
      }
    },

    /**
     * The remote actors anyone here follows, in order of address, a page at a time: `after` is the last one of
     * the page before. Who follows them is left out. Only answers once every Pod has been read, so that an actor
     * missing from the list is one nobody here follows.
     */
    followedActors: {
      params: {
        after: { type: 'string', optional: true, max: 4096 },
        limit: { type: 'number', integer: true, min: 1, max: FOLLOWED_PAGE_MAX, default: FOLLOWED_PAGE_MAX }
      },
      async handler(this: LocalFollowIndexThis, ctx: { params: { after?: string; limit: number }; call: Call }) {
        if (!this.ready || this.pending?.length) {
          throw new MoleculerError('The local follow index is still being built', 503, 'FOLLOW_INDEX_NOT_READY');
        }
        const { after, limit } = ctx.params;
        if (after !== undefined && !isHttpUri(after)) throw new MoleculerError('Invalid after', 400, 'INVALID_AFTER');
        const rows = await ctx.call<SparqlRow[]>('triplestore.query', {
          // The address goes in as a JSON string, whose escapes SPARQL strings share.
          query: `
            SELECT DISTINCT ?remote
            WHERE {
              ?remote <${PREDICATE}> ?actor .
              ${after === undefined ? '' : `FILTER(STR(?remote) > ${JSON.stringify(after)})`}
            }
            ORDER BY STR(?remote)
            LIMIT ${limit}
          `,
          accept: MIME_TYPES.JSON,
          dataset: 'settings',
          webId: 'system'
        });
        const actors = (rows || []).map(row => row.remote?.value).filter(isHttpUri);
        return {
          origin: this.settings.origin,
          actors,
          next: (rows || []).length === limit ? (actors.at(-1) ?? null) : null
        };
      }
    },

    /** Drop one local follower, e.g. a Pod whose inbox is gone. */
    forget: {
      params: { remoteActorUri: { type: 'string' }, localActorUri: { type: 'string' } },
      async handler(
        this: LocalFollowIndexThis,
        ctx: { params: { remoteActorUri: string; localActorUri: string }; call: Call }
      ) {
        if (!isHttpUri(ctx.params.remoteActorUri) || !this.isLocal(ctx.params.localActorUri)) return;
        await this.remove(ctx.call.bind(ctx), ctx.params.remoteActorUri, ctx.params.localActorUri);
      }
    },

    rebuild: {
      async handler(this: LocalFollowIndexThis) {
        return this.rebuild();
      }
    },

    /** Whether followersOf can answer yet. */
    status: {
      handler(this: LocalFollowIndexThis) {
        return { ready: this.ready, pending: this.pending ? this.pending.length : 0 };
      }
    }
  },

  methods: {
    isLocal(this: LocalFollowIndexThis, uri: unknown) {
      return isHttpUri(uri) && !!this.settings.origin && originOf(uri) === this.settings.origin;
    },

    async add(this: LocalFollowIndexThis, call: Call, remoteActorUri: string, localActorUri: string) {
      await call('triplestore.update', {
        query: sanitizeSparqlQuery`INSERT DATA { <${remoteActorUri}> <${PREDICATE}> <${localActorUri}> . }`,
        dataset: 'settings',
        webId: 'system'
      });
    },

    async remove(this: LocalFollowIndexThis, call: Call, remoteActorUri: string, localActorUri: string) {
      await call('triplestore.update', {
        query: sanitizeSparqlQuery`DELETE DATA { <${remoteActorUri}> <${PREDICATE}> <${localActorUri}> . }`,
        dataset: 'settings',
        webId: 'system'
      });
    },

    // Rebuild (or retry the Pods that failed last time), then mark the index ready once every Pod has
    // been tried at least once. Pods that failed are retried with backoff until none is left.
    async runRebuild(this: LocalFollowIndexThis) {
      if (this.stopping) return;
      try {
        await this.rebuild(this.pending);
      } catch (err) {
        this.logger.warn('[LocalFollowIndex] Rebuild failed; trying again', { error: (err as Error).message });
        this.scheduleRetry();
        return;
      }
      if (this.pending && this.pending.length > 0) {
        this.scheduleRetry();
      } else {
        this.retryDelay = RETRY_FIRST_MS;
      }
    },

    scheduleRetry(this: LocalFollowIndexThis) {
      if (this.stopping || this.retryTimer) return;
      const delay = this.retryDelay;
      this.retryDelay = Math.min(this.retryDelay * 2, RETRY_MAX_MS);
      this.retryTimer = setTimeout(() => {
        this.retryTimer = null;
        void this.runRebuild();
      }, delay);
      // Do not keep the process alive just for a retry.
      (this.retryTimer as { unref?: () => void }).unref?.();
    },

    async rebuild(this: LocalFollowIndexThis, only: string[] | null = null) {
      const call = this.broker.call.bind(this.broker) as Call;
      const marker = await call<SparqlRow[]>('triplestore.query', {
        query: `SELECT ?v WHERE { <${BUILT_MARKER}> <${BUILT_PREDICATE}> ?v . }`,
        accept: MIME_TYPES.JSON,
        dataset: 'settings',
        webId: 'system'
      });
      if ((marker || []).some(row => row.v?.value === BUILT_VERSION)) {
        this.pending = [];
        this.ready = true;
        return { actors: 0, follows: 0, failed: 0 };
      }

      let actors: string[];
      if (only && only.length > 0) {
        actors = only;
      } else {
        const accounts = (await call<{ webId?: unknown }[]>('auth.account.find')) || [];
        actors = accounts.map(account => account?.webId).filter(webId => this.isLocal(webId)) as string[];
      }
      let follows = 0;
      let failed = 0;
      const failedActors: string[] = [];
      for (let i = 0; i < actors.length; i += REBUILD_CONCURRENCY) {
        await Promise.all(
          actors.slice(i, i + REBUILD_CONCURRENCY).map(async actor => {
            try {
              const rows = await call<SparqlRow[]>('triplestore.query', {
                query: sanitizeSparqlQuery`
                  PREFIX as: <https://www.w3.org/ns/activitystreams#>
                  SELECT DISTINCT ?item
                  WHERE { <${actor}> as:following ?following . ?following as:items ?item . }
                `,
                accept: MIME_TYPES.JSON,
                dataset: getDatasetFromUri(actor),
                webId: 'system'
              });
              for (const item of (rows || []).map(row => row.item?.value)) {
                if (isHttpUri(item) && !this.isLocal(item)) {
                  await this.add(call, item, actor);
                  follows += 1;
                }
              }
            } catch (err) {
              failed += 1;
              failedActors.push(actor);
              this.logger.warn('[LocalFollowIndex] Could not read a Pod during rebuild', {
                actor,
                error: (err as Error).message
              });
            }
          })
        );
      }
      this.pending = failedActors;
      // Every Pod has now been tried once: answer from the index. Pods that failed are retried.
      this.ready = true;
      if (failed === 0) {
        await call('triplestore.update', {
          query: `INSERT DATA { <${BUILT_MARKER}> <${BUILT_PREDICATE}> "${BUILT_VERSION}" . }`,
          dataset: 'settings',
          webId: 'system'
        });
      }
      this.logger.info('[LocalFollowIndex] Rebuilt', { actors: actors.length, follows, failed });
      return { actors: actors.length, follows, failed };
    }
  }
};

export default LocalFollowIndexService;
