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
// index are covered. A rebuild that skips a Pod leaves the marker unset and runs again at the
// next start.
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { sanitizeSparqlQuery } from '@semapps/triplestore';

const PREDICATE = 'http://activitypods.org/ns/core#followedByLocalActor';
const BUILT_MARKER = 'urn:apods:local-follow-index';
const BUILT_PREDICATE = 'http://activitypods.org/ns/core#builtVersion';
const BUILT_VERSION = '1';
const REBUILD_CONCURRENCY = 4;

type SparqlRow = Record<string, { value?: string } | undefined>;
type Call = <T = unknown>(action: string, params?: Record<string, unknown>, opts?: unknown) => Promise<T>;

interface LocalFollowIndexThis {
  settings: { origin: string };
  logger: {
    info: (message: string, details?: Record<string, unknown>) => void;
    warn: (message: string, details?: Record<string, unknown>) => void;
  };
  broker: { call: Call };
  isLocal: (uri: unknown) => boolean;
  add: (call: Call, remoteActorUri: string, localActorUri: string) => Promise<void>;
  remove: (call: Call, remoteActorUri: string, localActorUri: string) => Promise<void>;
  rebuild: () => Promise<{ actors: number; follows: number; failed: number }>;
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

  async started(this: LocalFollowIndexThis) {
    if (!this.settings.origin) return;
    // In the background: a large provider should not wait on this to start serving.
    this.rebuild().catch(err =>
      this.logger.warn('[LocalFollowIndex] Rebuild failed; it runs again at the next start', {
        error: (err as Error).message
      })
    );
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

    async rebuild(this: LocalFollowIndexThis) {
      const call = this.broker.call.bind(this.broker) as Call;
      const marker = await call<SparqlRow[]>('triplestore.query', {
        query: `SELECT ?v WHERE { <${BUILT_MARKER}> <${BUILT_PREDICATE}> ?v . }`,
        accept: MIME_TYPES.JSON,
        dataset: 'settings',
        webId: 'system'
      });
      if ((marker || []).some(row => row.v?.value === BUILT_VERSION)) return { actors: 0, follows: 0, failed: 0 };

      const accounts = (await call<Array<{ webId?: unknown }>>('auth.account.find')) || [];
      const actors = accounts.map(account => account?.webId).filter(webId => this.isLocal(webId)) as string[];
      let follows = 0;
      let failed = 0;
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
              this.logger.warn('[LocalFollowIndex] Could not read a Pod during rebuild', {
                actor,
                error: (err as Error).message
              });
            }
          })
        );
      }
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
