/**
 * FEP-8fcf: Followers Collection Synchronization — ActivityPods Backend Endpoints
 *
 * Provides internal API endpoints that the Fedify sidecar calls during
 * followers-collection synchronization plus block/mute collection
 * projection. All routes require a bearer token
 * matching ACTIVITYPODS_TOKEN (same secret used by the other internal APIs).
 *
 * Routes registered under /api/internal/followers-sync:
 *
 *   GET  /partial-collection
 *          ?actorIdentifier={id}&domain={domain}
 *        → { followers: string[] }
 *        Returns URIs of followers of the local actor whose id hostname matches
 *        the requested domain.  Used by the sidecar to compute/serve the
 *        Collection-Synchronization header and the /followers_synchronization
 *        endpoint.
 *
 *   GET  /local-followers-of-remote
 *          ?remoteActorUri={encoded}
 *        → { localActors: Array<{ actorUri: string; identifier: string }> }
 *        Returns local actors that currently follow the given remote actor.
 *        Used by the receiver side to compute its local partial digest.
 *
 *   POST /deleted-post
 *   GET  /followed-actors
 *          ?after={encoded}
 *        → { origin: string, actors: string[], next: string|null }
 *        Returns the remote actors that anyone here follows, without who follows them, a page at a time:
 *        `next` is the `after` of the page that follows. 503 until the follow index has read every Pod.
 *        Used by apps to keep followed people's posts longer.
 *
 *   POST /deleted-post
 *        Body: { actor: string; object: string }
 *        → 200 OK  { ok: true }
 *        Removes the shared copy of a post its own server deleted, when that Delete had no recipient here.
 *
 *   POST /unfollow
 *        Body: { localActorIdentifier: string; remoteActorUri: string }
 *        → 200 OK  { success: true }
 *        Removes a local actor's follow of a remote actor without sending an
 *        Undo Follow activity (the sidecar sends that separately).
 *
 *   GET  /blocked-collection
 *          ?actorIdentifier={id}
 *        → { items: string[], public: boolean, followersCollection?: string|null }
 *        Returns blocked actor URIs in reverse-chronological order plus the
 *        current public/followable state of the blocked collection.
 *
 *   GET  /blocked-followers-collection
 *          ?actorIdentifier={id}
 *        → { items: string[], public: boolean, followersCollection?: string|null }
 *        Returns follower actor URIs for a public blocked collection.
 *
 *   GET  /blocks-collection
 *          ?actorIdentifier={id}
 *        → { items: Array<{ id, type, object, published? }> }
 *        Returns active Block activities in reverse-chronological order.
 *
 *   GET  /muted-collection
 *          ?actorIdentifier={id}
 *        → { items: Array<{ type, subjectCanonicalId, subjectProtocol, id?, published? }>,
 *            public: boolean,
 *            followersCollection?: string|null }
 *        Returns muted subject projections in reverse-chronological order plus
 *        the current public/followable state of the muted collection.
 *
 *   GET  /muted-followers-collection
 *          ?actorIdentifier={id}
 *        → { items: string[], public: boolean, followersCollection?: string|null }
 *        Returns follower actor URIs for a public muted collection.
 *
 * Spec: https://codeberg.org/fediverse/fep/src/branch/main/fep/8fcf/fep-8fcf.md
 */

import crypto from 'crypto';
import moleculerWeb from 'moleculer-web';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import { defaultState, deleteSharedOnDelete } from '../middlewares/shared-remote-store.mts';
import { isOnThisProvider, providerBaseUrl } from '../lib/local-account.mts';
import { isActorOwnCollection } from '../utils/actor-list-collection-uri.mts';

/**
 * moleculer-web's errors, as the route hook uses them. Its declarations give UnAuthorizedError two parameters;
 * the hook passes a third, which the constructor ignores.
 */
interface WebErrorsUsed {
  UnAuthorizedError: new (type: string, data: unknown, message: string) => Error;
  ERR_INVALID_TOKEN: string;
}
/** An ActivityPub actor, a collection or one of its items, as the handlers read them. */
type ApObject = Record<string, unknown>;
/** A row of a SPARQL SELECT answer. */
type SparqlRow = Record<string, { value?: string } | undefined>;
/** Whether a blocked or muted collection is public, and its followers collection. */
interface SharingState {
  public: boolean;
  followersCollectionUri: string | null;
}
/** The query string and body parameters of the routes. */
interface InternalFollowersSyncApiParams {
  actor?: unknown;
  object?: unknown;
  actorIdentifier?: unknown;
  domain?: unknown;
  remoteActorUri?: unknown;
  after?: unknown;
  localActorIdentifier?: unknown;
}
/** The parts of a Moleculer Context the route hook, the actions and the methods use. */
interface InternalFollowersSyncApiContext {
  params?: InternalFollowersSyncApiParams;
  meta: {
    $statusCode?: number;
    $responseHeaders?: Record<string, string>;
    queryString?: InternalFollowersSyncApiParams;
  };
  call: <T = unknown>(action: string, params: object) => Promise<T>;
}
/** The parts of the HTTP request the route hook reads. */
interface InternalFollowersSyncApiRequest {
  headers: { authorization?: string; Authorization?: string };
}
/** The parts of the service the lifecycle handler, the actions and the methods use. */
interface InternalFollowersSyncApiServiceThis {
  settings: { auth: { bearerToken: string }; routePath: string };
  broker: { call: (action: string, params: object) => Promise<unknown> };
  logger: {
    debug: (message: string, detail: Record<string, unknown>) => void;
    info: (message: string, detail?: Record<string, unknown>) => void;
    warn: (message: string, detail?: Record<string, unknown>) => void;
    error: (message: string, detail: Record<string, unknown>) => void;
  };
  findActorByIdentifier: (ctx: InternalFollowersSyncApiContext, identifier: string) => Promise<ApObject | null>;
  resolveBlockedCollectionUriFromActor: (actor: ApObject | null | undefined) => string | null;
  resolveBlocksCollectionUriFromActor: (actor: ApObject | null | undefined) => string | null;
  resolveMutedCollectionUriFromActor: (actor: ApObject | null | undefined) => string | null;
  getCollectionByUri: (ctx: InternalFollowersSyncApiContext, resourceUri: string) => Promise<unknown>;
  getBlockedCollectionSharingState: (ctx: InternalFollowersSyncApiContext, actor: ApObject) => Promise<SharingState>;
  getMutedCollectionSharingState: (ctx: InternalFollowersSyncApiContext, actor: ApObject) => Promise<SharingState>;
  getCollectionItems: (collection: unknown) => unknown[];
  extractCollectionActorUris: (collection: unknown) => string[];
  extractBlockedActorUris: (collection: unknown) => string[];
  extractBlockActivities: (collection: unknown) => Record<string, unknown>[];
  extractBlockObjectUri: (item: unknown) => string | null;
  normalizeBlockObject: (value: unknown) => string | Record<string, unknown> | null;
  normalizeBlockActivity: (item: unknown) => Record<string, unknown> | null;
  base: (webId: string) => string;
  dataContainer: (webId: string) => string;
  queryMuteSubjectRows: (ctx: InternalFollowersSyncApiContext, actorUri: unknown) => Promise<SparqlRow[]>;
  isAbsoluteUri: (value: unknown) => boolean;
  normalizeMutedSubjects: (rows: SparqlRow[]) => Record<string, unknown>[];
  queryCollectionItems: (ctx: InternalFollowersSyncApiContext, collectionUri: string) => Promise<string[]>;
  parseBearerToken: (authHeader: unknown) => string | null | undefined;
  safeTokenEquals: (expected: unknown, provided: unknown) => boolean;
}

const { Errors: WebErrors } = moleculerWeb as unknown as { Errors: WebErrorsUsed };

const BLOCKED_PREDICATE = 'https://purl.archive.org/socialweb/blocked#blocked';
const BLOCKS_PREDICATE = 'https://purl.archive.org/socialweb/blocked#blocks';
const MUTED_PREDICATE = 'http://activitypods.org/ns/core#muted';

/** The first of these collection links that is the actor's own: reads here run as the system, on any Pod's data. */
function ownCollectionOf(actor: ApObject, links: unknown): string | null {
  const actorUri = actor.id || actor['@id'];
  for (const link of Array.isArray(links) ? links : [links]) {
    const uri = link && typeof link === 'object' ? (link as ApObject).id || (link as ApObject)['@id'] : link;
    if (isActorOwnCollection(uri, actorUri)) return uri;
  }
  return null;
}
const MUTE_RESOURCE_CLASS_URI = 'https://activitypods.org/ns/core#Mute';
const APODS_SUBJECT_CANONICAL_ID = 'https://activitypods.org/ns/core#subjectCanonicalId';
const APODS_SUBJECT_PROTOCOL = 'https://activitypods.org/ns/core#subjectProtocol';
const DCTERMS_CREATED = 'http://purl.org/dc/terms/created';
const DCTERMS_MODIFIED = 'http://purl.org/dc/terms/modified';

// Maximum concurrent actor lookups for getLocalFollowersOfRemote
const MAX_CONCURRENT_LOOKUPS = 10;

export const InternalFollowersSyncApiService = {
  name: 'internal-followers-sync-api',

  dependencies: [
    'api',
    'activitypub.actor',
    'activitypub.blocked',
    'activitypub.muted',
    'activitypub.collection',
    'activitypub.follower-domain-index',
    'auth.account',
    'local-follow-index',
    'triplestore'
  ],

  settings: {
    auth: {
      bearerToken: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || ''
    },
    routePath: '/api/internal/followers-sync'
  },

  async started(this: InternalFollowersSyncApiServiceThis) {
    const bearerToken = this.settings.auth.bearerToken;

    if (!bearerToken) {
      this.logger.warn('[FollowersSyncApi] No internal bearer token configured; all requests will be rejected');
    }

    await this.broker.call('api.addRoute', {
      route: {
        name: 'followers-sync-internal',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false, limit: '64kb' } },
        onBeforeCall: (ctx: InternalFollowersSyncApiContext, route: unknown, req: InternalFollowersSyncApiRequest) => {
          const authHeader = (req.headers.authorization || req.headers.Authorization || '').trim();
          const token = this.parseBearerToken(authHeader);
          if (!this.safeTokenEquals(bearerToken, token)) {
            throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
          }
          ctx.meta.$responseHeaders = {
            ...(ctx.meta.$responseHeaders || {}),
            'Cache-Control': 'no-store',
            Pragma: 'no-cache',
            'X-Content-Type-Options': 'nosniff'
          };
        },
        aliases: {
          'GET /partial-collection': 'internal-followers-sync-api.getPartialCollection',
          'GET /local-followers-of-remote': 'internal-followers-sync-api.getLocalFollowersOfRemote',
          'GET /followed-actors': 'internal-followers-sync-api.getFollowedActors',
          'POST /unfollow': 'internal-followers-sync-api.unfollow',
          'POST /deleted-post': 'internal-followers-sync-api.deletedPost',
          'GET /blocked-collection': 'internal-followers-sync-api.getBlockedCollection',
          'GET /blocked-followers-collection': 'internal-followers-sync-api.getBlockedFollowersCollection',
          'GET /blocks-collection': 'internal-followers-sync-api.getBlocksCollection',
          'GET /muted-collection': 'internal-followers-sync-api.getMutedCollection',
          'GET /muted-followers-collection': 'internal-followers-sync-api.getMutedFollowersCollection'
        }
      },
      toBottom: false
    });

    this.logger.info(
      '[FollowersSyncApi] Internal routes registered under /api/internal/followers-sync: ' +
        'partial-collection, local-followers-of-remote, followed-actors, unfollow, deleted-post, blocked-collection, blocked-followers-collection, blocks-collection, muted-collection, muted-followers-collection'
    );
  },

  actions: {
    // =========================================================================
    // GET /partial-collection?actorIdentifier={id}&domain={domain}
    // =========================================================================

    getPartialCollection: {
      async handler(this: InternalFollowersSyncApiServiceThis, ctx: InternalFollowersSyncApiContext) {
        // In moleculer-web, GET query string params arrive in ctx.params.
        // Fall back to ctx.meta.queryString for older moleculer-web versions.
        const actorIdentifier = String(
          ctx.params?.actorIdentifier ?? ctx.meta.queryString?.actorIdentifier ?? ''
        ).trim();
        const domain = String(ctx.params?.domain ?? ctx.meta.queryString?.domain ?? '')
          .trim()
          .toLowerCase();

        if (!actorIdentifier) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'actorIdentifier is required' };
        }
        if (!domain) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'domain is required' };
        }

        // Validate domain is a plausible hostname (no slashes, not a URL)
        if (domain.includes('/') || domain.includes(':')) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'domain must be a bare hostname (e.g. "remote.example.com")' };
        }

        const actor = await this.findActorByIdentifier(ctx, actorIdentifier);
        if (!actor) {
          ctx.meta.$statusCode = 404;
          return { error: 'not_found', message: `Actor not found: ${actorIdentifier}` };
        }

        if (!actor.followers) {
          ctx.meta.$statusCode = 200;
          return { followers: [] };
        }

        let partialFollowers;
        try {
          partialFollowers = await ctx.call<string[]>('activitypub.follower-domain-index.getForDomain', {
            collectionUri: actor.followers,
            domain
          });
        } catch (err) {
          this.logger.error('[FollowersSyncApi] getPartialCollection: domain projection failed', {
            actorIdentifier,
            domain,
            error: (err as Error).message
          });
          ctx.meta.$statusCode = 500;
          return { error: 'internal_error', message: 'Failed to query follower domain projection' };
        }

        this.logger.debug('[FollowersSyncApi] getPartialCollection', {
          actorIdentifier,
          domain,
          partialCount: partialFollowers.length
        });

        ctx.meta.$statusCode = 200;
        return { followers: partialFollowers };
      }
    },

    // =========================================================================
    // GET /followed-actors?after={encoded}
    // =========================================================================

    getFollowedActors: {
      async handler(this: InternalFollowersSyncApiServiceThis, ctx: InternalFollowersSyncApiContext) {
        const after = String(ctx.params?.after ?? ctx.meta.queryString?.after ?? '').trim();
        try {
          const page = await ctx.call<ApObject>('local-follow-index.followedActors', after ? { after } : {});
          ctx.meta.$statusCode = 200;
          return page;
        } catch (err) {
          const code = (err as { code?: unknown }).code;
          if (code === 400 || code === 422) {
            ctx.meta.$statusCode = 400;
            return { error: 'invalid_request', message: 'after must be an http(s) address' };
          }
          this.logger.warn('[FollowersSyncApi] getFollowedActors: follow index could not answer', {
            error: (err as Error).message
          });
          ctx.meta.$statusCode = 503;
          return { error: 'unavailable', message: 'The follow index cannot answer yet' };
        }
      }
    },

    // =========================================================================
    // POST /deleted-post  { actor, object }
    // =========================================================================

    /**
     * A Delete that reached the sidecar for nobody in particular, as from a relay: no inbox here gets it, but the shared
     * copy of the post must go all the same. The sidecar has checked who sent it; only the author's own server counts.
     */
    deletedPost: {
      async handler(this: InternalFollowersSyncApiServiceThis, ctx: InternalFollowersSyncApiContext) {
        const { actor, object } = ctx.params ?? {};
        if (![actor, object].every(uri => typeof uri === 'string' && /^https?:\/\//u.test(uri) && uri.length <= 2048)) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'actor and object must be http(s) addresses' };
        }
        try {
          await deleteSharedOnDelete(ctx as never, defaultState, { type: 'Delete', actor, object }, providerBaseUrl());
          ctx.meta.$statusCode = 200;
          return { ok: true };
        } catch (err) {
          this.logger.warn('[FollowersSyncApi] deletedPost: the shared copy was not removed', {
            error: (err as Error).message
          });
          ctx.meta.$statusCode = 503;
          return { error: 'unavailable', message: 'The shared copy could not be removed' };
        }
      }
    },

    // =========================================================================
    // GET /local-followers-of-remote?remoteActorUri={encoded}
    // =========================================================================

    getLocalFollowersOfRemote: {
      async handler(this: InternalFollowersSyncApiServiceThis, ctx: InternalFollowersSyncApiContext) {
        const remoteActorUri = String(ctx.params?.remoteActorUri ?? ctx.meta.queryString?.remoteActorUri ?? '').trim();

        if (!remoteActorUri) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'remoteActorUri is required' };
        }

        // Validate the URI before interpolating it into SPARQL
        try {
          const parsed = new URL(remoteActorUri);
          if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
            throw new Error('invalid protocol');
          }
        } catch {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'remoteActorUri must be a valid http(s) URL' };
        }

        // Each Pod keeps its `following` collection in its own dataset, so no single SPARQL query can
        // see them all; local-follow-index keeps which local actors follow each remote actor.
        let actorUris: string[] = [];
        try {
          actorUris = (await ctx.call<string[]>('local-follow-index.followersOf', { remoteActorUri })) || [];
        } catch (err) {
          this.logger.error('[FollowersSyncApi] getLocalFollowersOfRemote: follow index lookup failed', {
            remoteActorUri,
            error: (err as Error).message
          });
          ctx.meta.$statusCode = 500;
          return { error: 'internal_error', message: 'Failed to query following collections' };
        }

        // Resolve each candidate actor URI to a local actor + identifier.
        // Process in bounded concurrent batches to avoid overwhelming the actor pool.
        const localActors: { actorUri: string; identifier: string }[] = [];

        for (let i = 0; i < actorUris.length; i += MAX_CONCURRENT_LOOKUPS) {
          const batch = actorUris.slice(i, i + MAX_CONCURRENT_LOOKUPS);
          const results = await Promise.all(
            batch.map(async actorUri => {
              try {
                // Skip non-local actors (the SPARQL result may include remote ones
                // if their data is cached in the triplestore)
                if (!isOnThisProvider(actorUri, providerBaseUrl())) return null;

                const account = await ctx.call<{ username?: string } | null>('auth.account.findByWebId', {
                  webId: actorUri
                });
                if (!account?.username) return null;

                return { actorUri, identifier: account.username };
              } catch {
                return null;
              }
            })
          );

          for (const entry of results) {
            if (entry !== null) localActors.push(entry);
          }
        }

        this.logger.debug('[FollowersSyncApi] getLocalFollowersOfRemote', {
          remoteActorUri,
          localActorCount: localActors.length
        });

        ctx.meta.$statusCode = 200;
        return { localActors };
      }
    },

    // =========================================================================
    // POST /unfollow
    // Body: { localActorIdentifier: string; remoteActorUri: string }
    // =========================================================================

    unfollow: {
      async handler(this: InternalFollowersSyncApiServiceThis, ctx: InternalFollowersSyncApiContext) {
        const localActorIdentifier = String(ctx.params?.localActorIdentifier ?? '').trim();
        const remoteActorUri = String(ctx.params?.remoteActorUri ?? '').trim();

        if (!localActorIdentifier) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'localActorIdentifier is required' };
        }
        if (!remoteActorUri) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'remoteActorUri is required' };
        }

        // Validate remoteActorUri before using it
        try {
          const parsed = new URL(remoteActorUri);
          if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
            throw new Error('invalid protocol');
          }
        } catch {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'remoteActorUri must be a valid http(s) URL' };
        }

        const actor = await this.findActorByIdentifier(ctx, localActorIdentifier);
        if (!actor) {
          ctx.meta.$statusCode = 404;
          return { error: 'not_found', message: `Actor not found: ${localActorIdentifier}` };
        }

        if (!actor.following) {
          // Actor has no following collection — nothing to remove
          ctx.meta.$statusCode = 200;
          return { success: true };
        }

        // Check whether the local actor is actually following the remote actor
        // before attempting removal (avoids spurious collection.remove errors).
        let isFollowing: unknown;
        try {
          isFollowing = await ctx.call('activitypub.collection.includes', {
            collectionUri: actor.following,
            itemUri: remoteActorUri
          });
        } catch (err) {
          this.logger.warn('[FollowersSyncApi] unfollow: could not check collection membership', {
            localActorIdentifier,
            remoteActorUri,
            error: (err as Error).message
          });
          isFollowing = false;
        }

        if (!isFollowing) {
          // Already not following — treat as success (idempotent)
          ctx.meta.$statusCode = 200;
          return { success: true };
        }

        try {
          await ctx.call('activitypub.collection.remove', {
            collectionUri: actor.following,
            itemUri: remoteActorUri
          });
        } catch (err) {
          this.logger.error('[FollowersSyncApi] unfollow: failed to remove from following collection', {
            localActorIdentifier,
            remoteActorUri,
            error: (err as Error).message
          });
          ctx.meta.$statusCode = 500;
          return { error: 'internal_error', message: 'Failed to remove follow' };
        }

        this.logger.info('[FollowersSyncApi] Removed stale local follow (FEP-8fcf reconciliation)', {
          localActorIdentifier,
          remoteActorUri
        });

        ctx.meta.$statusCode = 200;
        return { success: true };
      }
    },

    // =========================================================================
    // GET /blocked-collection?actorIdentifier={id}
    // =========================================================================

    /**
     * FEP-c648: Return the blocked actor URIs for a local actor.
     *
     * ActivityPods stores Block activity IDs in the `blocked` collection (with
     * dereferenceItems: true).  We resolve each Block activity and extract its
     * `object` field, which is the blocked actor URI per FEP-c648.
     *
     * Returns: { items: string[] }   — ordered array of blocked actor URIs.
     */
    getBlockedCollection: {
      async handler(this: InternalFollowersSyncApiServiceThis, ctx: InternalFollowersSyncApiContext) {
        const actorIdentifier = String(
          ctx.params?.actorIdentifier ?? ctx.meta.queryString?.actorIdentifier ?? ''
        ).trim();

        if (!actorIdentifier) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'actorIdentifier is required' };
        }

        const actor = await this.findActorByIdentifier(ctx, actorIdentifier);
        if (!actor) {
          ctx.meta.$statusCode = 404;
          return { error: 'not_found', message: `Actor not found: ${actorIdentifier}` };
        }

        const blockedCollectionUri =
          this.resolveBlockedCollectionUriFromActor(actor) || this.resolveBlocksCollectionUriFromActor(actor);

        if (!blockedCollectionUri) {
          ctx.meta.$statusCode = 200;
          return { items: [], public: false, followersCollection: null };
        }

        const sharingState = await this.getBlockedCollectionSharingState(ctx, actor);

        let collection: unknown;
        try {
          collection = await this.getCollectionByUri(ctx, blockedCollectionUri);
        } catch (err) {
          this.logger.error('[FollowersSyncApi] getBlockedCollection: failed to fetch collection', {
            actorIdentifier,
            blockedCollectionUri,
            error: (err as Error).message
          });
          ctx.meta.$statusCode = 500;
          return { error: 'internal_error', message: 'Failed to fetch blocked collection' };
        }

        const items = this.extractBlockedActorUris(collection);

        this.logger.debug('[FollowersSyncApi] getBlockedCollection', {
          actorIdentifier,
          itemCount: items.length
        });

        ctx.meta.$statusCode = 200;
        return {
          items,
          public: sharingState.public,
          followersCollection: sharingState.followersCollectionUri
        };
      }
    },

    getBlockedFollowersCollection: {
      async handler(this: InternalFollowersSyncApiServiceThis, ctx: InternalFollowersSyncApiContext) {
        const actorIdentifier = String(
          ctx.params?.actorIdentifier ?? ctx.meta.queryString?.actorIdentifier ?? ''
        ).trim();

        if (!actorIdentifier) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'actorIdentifier is required' };
        }

        const actor = await this.findActorByIdentifier(ctx, actorIdentifier);
        if (!actor) {
          ctx.meta.$statusCode = 404;
          return { error: 'not_found', message: `Actor not found: ${actorIdentifier}` };
        }

        const sharingState = await this.getBlockedCollectionSharingState(ctx, actor);
        if (!sharingState.public || !sharingState.followersCollectionUri) {
          ctx.meta.$statusCode = 200;
          return { items: [], public: false, followersCollection: null };
        }

        let collection: unknown;
        try {
          collection = await this.getCollectionByUri(ctx, sharingState.followersCollectionUri!);
        } catch (err) {
          this.logger.error('[FollowersSyncApi] getBlockedFollowersCollection: failed to fetch collection', {
            actorIdentifier,
            followersCollectionUri: sharingState.followersCollectionUri,
            error: (err as Error).message
          });
          ctx.meta.$statusCode = 500;
          return { error: 'internal_error', message: 'Failed to fetch blocked followers collection' };
        }

        const items = this.extractCollectionActorUris(collection);

        this.logger.debug('[FollowersSyncApi] getBlockedFollowersCollection', {
          actorIdentifier,
          itemCount: items.length
        });

        ctx.meta.$statusCode = 200;
        return {
          items,
          public: true,
          followersCollection: sharingState.followersCollectionUri
        };
      }
    },

    // =========================================================================
    // GET /blocks-collection?actorIdentifier={id}
    // =========================================================================

    /**
     * FEP-c648: Return the active Block activities for a local actor.
     *
     * The preferred source is the actor's `blocks` collection. For older data,
     * fall back to the existing `blocked` collection, which also stores Block
     * activities and preserves reverse-chronological order.
     *
     * Returns: { items: Array<{ id, type, object, published? }> }
     */
    getBlocksCollection: {
      async handler(this: InternalFollowersSyncApiServiceThis, ctx: InternalFollowersSyncApiContext) {
        const actorIdentifier = String(
          ctx.params?.actorIdentifier ?? ctx.meta.queryString?.actorIdentifier ?? ''
        ).trim();

        if (!actorIdentifier) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'actorIdentifier is required' };
        }

        const actor = await this.findActorByIdentifier(ctx, actorIdentifier);
        if (!actor) {
          ctx.meta.$statusCode = 404;
          return { error: 'not_found', message: `Actor not found: ${actorIdentifier}` };
        }

        const blocksCollectionUri =
          this.resolveBlocksCollectionUriFromActor(actor) || this.resolveBlockedCollectionUriFromActor(actor);

        if (!blocksCollectionUri) {
          ctx.meta.$statusCode = 200;
          return { items: [] };
        }

        let collection: unknown;
        try {
          collection = await this.getCollectionByUri(ctx, blocksCollectionUri);
        } catch (err) {
          this.logger.error('[FollowersSyncApi] getBlocksCollection: failed to fetch collection', {
            actorIdentifier,
            blocksCollectionUri,
            error: (err as Error).message
          });
          ctx.meta.$statusCode = 500;
          return { error: 'internal_error', message: 'Failed to fetch blocks collection' };
        }

        const items = this.extractBlockActivities(collection);

        this.logger.debug('[FollowersSyncApi] getBlocksCollection', {
          actorIdentifier,
          itemCount: items.length
        });

        ctx.meta.$statusCode = 200;
        return { items };
      }
    },

    getMutedCollection: {
      async handler(this: InternalFollowersSyncApiServiceThis, ctx: InternalFollowersSyncApiContext) {
        const actorIdentifier = String(
          ctx.params?.actorIdentifier ?? ctx.meta.queryString?.actorIdentifier ?? ''
        ).trim();

        if (!actorIdentifier) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'actorIdentifier is required' };
        }

        const actor = await this.findActorByIdentifier(ctx, actorIdentifier);
        if (!actor) {
          ctx.meta.$statusCode = 404;
          return { error: 'not_found', message: `Actor not found: ${actorIdentifier}` };
        }

        const mutedCollectionUri =
          this.resolveMutedCollectionUriFromActor(actor) || `${actor.id || actor['@id']}/muted`;

        const sharingState = await this.getMutedCollectionSharingState(ctx, actor);
        const rows = await this.queryMuteSubjectRows(ctx, actor.id || actor['@id']);
        const items = this.normalizeMutedSubjects(rows);

        this.logger.debug('[FollowersSyncApi] getMutedCollection', {
          actorIdentifier,
          itemCount: items.length
        });

        ctx.meta.$statusCode = 200;
        return {
          items,
          public: sharingState.public,
          followersCollection: sharingState.followersCollectionUri,
          collectionUri: mutedCollectionUri
        };
      }
    },

    getMutedFollowersCollection: {
      async handler(this: InternalFollowersSyncApiServiceThis, ctx: InternalFollowersSyncApiContext) {
        const actorIdentifier = String(
          ctx.params?.actorIdentifier ?? ctx.meta.queryString?.actorIdentifier ?? ''
        ).trim();

        if (!actorIdentifier) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'actorIdentifier is required' };
        }

        const actor = await this.findActorByIdentifier(ctx, actorIdentifier);
        if (!actor) {
          ctx.meta.$statusCode = 404;
          return { error: 'not_found', message: `Actor not found: ${actorIdentifier}` };
        }

        const sharingState = await this.getMutedCollectionSharingState(ctx, actor);
        if (!sharingState.public || !sharingState.followersCollectionUri) {
          ctx.meta.$statusCode = 200;
          return { items: [], public: false, followersCollection: null };
        }

        let collection: unknown;
        try {
          collection = await this.getCollectionByUri(ctx, sharingState.followersCollectionUri!);
        } catch (err) {
          this.logger.error('[FollowersSyncApi] getMutedFollowersCollection: failed to fetch collection', {
            actorIdentifier,
            followersCollectionUri: sharingState.followersCollectionUri,
            error: (err as Error).message
          });
          ctx.meta.$statusCode = 500;
          return { error: 'internal_error', message: 'Failed to fetch muted followers collection' };
        }

        const items = this.extractCollectionActorUris(collection);

        this.logger.debug('[FollowersSyncApi] getMutedFollowersCollection', {
          actorIdentifier,
          itemCount: items.length
        });

        ctx.meta.$statusCode = 200;
        return {
          items,
          public: true,
          followersCollection: sharingState.followersCollectionUri
        };
      }
    }
  },

  methods: {
    // -------------------------------------------------------------------------
    // findActorByIdentifier
    // -------------------------------------------------------------------------

    /**
     * Look up a local actor by their sidecar identifier (= AP preferredUsername =
     * account username).  Returns the AP actor object (with `followers`,
     * `following`, etc.) or null if not found.
     *
     * Flow: auth.account.findByUsername → webId → activitypub.actor.get
     */
    async findActorByIdentifier(ctx: InternalFollowersSyncApiContext, identifier: string) {
      try {
        const account = await ctx.call<{ webId?: string } | null>('auth.account.findByUsername', {
          username: identifier
        });
        if (!account?.webId) return null;

        const actor = await ctx.call<ApObject | null>('activitypub.actor.get', { actorUri: account.webId });
        return actor || null;
      } catch {
        return null;
      }
    },

    resolveBlockedCollectionUriFromActor(actor: ApObject | null | undefined) {
      if (!actor || typeof actor !== 'object') return null;
      return ownCollectionOf(actor, actor.blocked || actor['bl:blocked'] || actor[BLOCKED_PREDICATE]);
    },

    resolveBlocksCollectionUriFromActor(actor: ApObject | null | undefined) {
      if (!actor || typeof actor !== 'object') return null;
      return ownCollectionOf(actor, actor.blocks || actor['bl:blocks'] || actor[BLOCKS_PREDICATE]);
    },

    resolveMutedCollectionUriFromActor(actor: ApObject | null | undefined) {
      if (!actor || typeof actor !== 'object') return null;
      return ownCollectionOf(actor, actor.muted || actor['apods:muted'] || actor[MUTED_PREDICATE]);
    },

    async getCollectionByUri(ctx: InternalFollowersSyncApiContext, resourceUri: string) {
      return ctx.call('activitypub.collection.get', {
        resourceUri,
        webId: 'system'
      });
    },
    async getBlockedCollectionSharingState(
      this: InternalFollowersSyncApiServiceThis,
      ctx: InternalFollowersSyncApiContext,
      actor: ApObject
    ) {
      const actorUri = actor?.id || actor?.['@id'];
      if (typeof actorUri !== 'string' || actorUri.length === 0) {
        return {
          public: false,
          followersCollectionUri: null
        };
      }

      try {
        const state = await ctx.call<{ public?: unknown; followersCollectionUri?: string } | null>(
          'activitypub.blocked.getBlockedCollectionSharingState',
          {
            actorUri
          }
        );

        return {
          public: state?.public === true,
          followersCollectionUri: state?.followersCollectionUri || null
        };
      } catch (err) {
        this.logger.warn('[FollowersSyncApi] failed to resolve blocked collection sharing state', {
          actorUri,
          error: (err as Error).message
        });
        return {
          public: false,
          followersCollectionUri: null
        };
      }
    },
    async getMutedCollectionSharingState(
      this: InternalFollowersSyncApiServiceThis,
      ctx: InternalFollowersSyncApiContext,
      actor: ApObject
    ) {
      const actorUri = actor?.id || actor?.['@id'];
      if (typeof actorUri !== 'string' || actorUri.length === 0) {
        return {
          public: false,
          followersCollectionUri: null
        };
      }

      try {
        const state = await ctx.call<{ public?: unknown; followersCollectionUri?: string } | null>(
          'activitypub.muted.getMutedCollectionSharingState',
          {
            actorUri
          }
        );

        return {
          public: state?.public === true,
          followersCollectionUri: state?.followersCollectionUri || null
        };
      } catch (err) {
        this.logger.warn('[FollowersSyncApi] failed to resolve muted collection sharing state', {
          actorUri,
          error: (err as Error).message
        });
        return {
          public: false,
          followersCollectionUri: null
        };
      }
    },

    getCollectionItems(collection: unknown) {
      if (!collection || typeof collection !== 'object') return [];
      const items = (collection as ApObject).orderedItems || (collection as ApObject).items || [];
      return Array.isArray(items) ? items : [];
    },
    extractCollectionActorUris(this: InternalFollowersSyncApiServiceThis, collection: unknown) {
      const rawItems = this.getCollectionItems(collection);
      const items: string[] = [];
      const seen = new Set<string>();

      for (const item of rawItems) {
        const actorUri =
          typeof item === 'string' ? item : (item as ApObject)?.id || (item as ApObject)?.['@id'] || null;

        if (typeof actorUri !== 'string' || seen.has(actorUri)) continue;

        seen.add(actorUri);
        items.push(actorUri);
      }

      return items;
    },

    extractBlockedActorUris(this: InternalFollowersSyncApiServiceThis, collection: unknown) {
      const rawItems = this.getCollectionItems(collection);
      const items: string[] = [];
      const seen = new Set<string>();

      for (const item of rawItems) {
        const actorUri = this.extractBlockObjectUri(item);
        if (!actorUri || seen.has(actorUri)) continue;

        seen.add(actorUri);
        items.push(actorUri);
      }

      return items;
    },

    extractBlockActivities(this: InternalFollowersSyncApiServiceThis, collection: unknown) {
      const rawItems = this.getCollectionItems(collection);
      const items: Record<string, unknown>[] = [];
      const seen = new Set<unknown>();

      for (const item of rawItems) {
        const normalized = this.normalizeBlockActivity(item);
        if (!normalized || seen.has(normalized.id)) continue;

        seen.add(normalized.id);
        items.push(normalized);
      }

      return items;
    },

    extractBlockObjectUri(item: unknown) {
      if (!item || typeof item !== 'object') {
        return null;
      }

      const obj = (item as ApObject).object as ApObject | string | null | undefined;
      if (typeof obj === 'string') {
        return obj;
      }

      if (obj && typeof obj === 'object') {
        if (typeof obj.id === 'string') return obj.id;
        if (typeof obj['@id'] === 'string') return obj['@id'];
      }

      return null;
    },

    normalizeBlockObject(value: unknown) {
      if (typeof value === 'string') {
        return value;
      }

      if (!value || typeof value !== 'object') {
        return null;
      }

      const id = (value as ApObject).id || (value as ApObject)['@id'];
      if (typeof id !== 'string') {
        return null;
      }

      const normalized: Record<string, unknown> = { id };
      const type = (value as ApObject).type || (value as ApObject)['@type'];
      if (typeof type === 'string' || Array.isArray(type)) {
        normalized.type = type;
      }
      if (typeof (value as ApObject).name === 'string') {
        normalized.name = (value as ApObject).name;
      }

      return normalized;
    },

    normalizeBlockActivity(this: InternalFollowersSyncApiServiceThis, item: unknown) {
      if (!item || typeof item !== 'object') {
        return null;
      }

      const id = (item as ApObject).id || (item as ApObject)['@id'];
      if (typeof id !== 'string') {
        return null;
      }

      const type = (item as ApObject).type || (item as ApObject)['@type'] || 'Block';
      const includesBlock = Array.isArray(type) ? type.includes('Block') : type === 'Block';
      if (!includesBlock) {
        return null;
      }

      const object = this.normalizeBlockObject((item as ApObject).object);
      if (!object) {
        return null;
      }

      const normalized: Record<string, unknown> = { id, type, object };
      if (typeof (item as ApObject).published === 'string') {
        normalized.published = (item as ApObject).published;
      }

      return normalized;
    },
    base(webId: string) {
      const url = new URL(webId);
      url.hash = '';
      let baseUri = url.toString();
      if (!baseUri.endsWith('/')) {
        baseUri += '/';
      }
      return baseUri;
    },
    dataContainer(this: InternalFollowersSyncApiServiceThis, webId: string) {
      return `${this.base(webId)}data/`;
    },
    async queryMuteSubjectRows(
      this: InternalFollowersSyncApiServiceThis,
      ctx: InternalFollowersSyncApiContext,
      actorUri: unknown
    ) {
      if (typeof actorUri !== 'string' || actorUri.length === 0) {
        return [];
      }

      const dataset = getDatasetFromUri(actorUri);
      const dataBase = this.dataContainer(actorUri);

      try {
        const rows = await ctx.call<SparqlRow[]>('triplestore.query', {
          query: sanitizeSparqlQuery`
            SELECT DISTINCT ?resource ?subjectCanonicalId ?subjectProtocol ?createdAt ?updatedAt
            WHERE {
              ?resource a <${MUTE_RESOURCE_CLASS_URI}> .
              FILTER(STRSTARTS(STR(?resource), "${dataBase}"))
              OPTIONAL { ?resource <${APODS_SUBJECT_CANONICAL_ID}> ?subjectCanonicalId . }
              OPTIONAL { ?resource <${APODS_SUBJECT_PROTOCOL}> ?subjectProtocol . }
              OPTIONAL { ?resource <${DCTERMS_CREATED}> ?createdAt . }
              OPTIONAL { ?resource <${DCTERMS_MODIFIED}> ?updatedAt . }
            }
            ORDER BY DESC(?createdAt) DESC(?updatedAt) DESC(?resource)
          `,
          dataset,
          webId: 'system'
        });

        return Array.isArray(rows) ? rows : [];
      } catch (err) {
        this.logger.error('[FollowersSyncApi] failed to query mute subject rows', {
          actorUri,
          error: (err as Error).message
        });
        return [];
      }
    },
    isAbsoluteUri(value: unknown) {
      return typeof value === 'string' && /^[a-z][a-z0-9+.-]*:/i.test(value.trim());
    },
    normalizeMutedSubjects(this: InternalFollowersSyncApiServiceThis, rows: SparqlRow[]) {
      const items: Record<string, unknown>[] = [];
      const seen = new Set<string>();

      for (const row of rows) {
        const subjectCanonicalId = String(row?.subjectCanonicalId?.value || '').trim();
        const subjectProtocol = String(row?.subjectProtocol?.value || '')
          .trim()
          .toLowerCase();
        if (!subjectCanonicalId || !subjectProtocol) {
          continue;
        }

        const key = `${subjectProtocol}\u0000${subjectCanonicalId.toLowerCase()}`;
        if (seen.has(key)) {
          continue;
        }
        seen.add(key);

        const normalized: Record<string, unknown> = {
          type: 'Object',
          subjectCanonicalId,
          subjectProtocol
        };

        if (this.isAbsoluteUri(subjectCanonicalId)) {
          normalized.id = subjectCanonicalId;
        }

        const published = String(row?.createdAt?.value || row?.updatedAt?.value || '').trim();
        if (published) {
          normalized.published = published;
        }

        items.push(normalized);
      }

      return items;
    },

    // -------------------------------------------------------------------------
    // queryCollectionItems
    // -------------------------------------------------------------------------

    /**
     * Compatibility helper for repair/reconciliation code that still needs a
     * complete collection scan. FEP-8fcf partial-domain requests no longer use
     * this population path.
     */
    async queryCollectionItems(ctx: InternalFollowersSyncApiContext, collectionUri: string) {
      try {
        const rows = await ctx.call<SparqlRow[]>('triplestore.query', {
          query: sanitizeSparqlQuery`
            PREFIX as: <https://www.w3.org/ns/activitystreams#>
            SELECT DISTINCT ?itemUri
            WHERE {
              <${collectionUri}> a as:Collection .
              <${collectionUri}> as:items ?itemUri .
            }
          `,
          accept: MIME_TYPES.JSON,
          webId: 'system'
        });
        return rows.filter(row => row.itemUri?.value).map(row => row.itemUri!.value!);
      } catch {
        return [];
      }
    },

    // -------------------------------------------------------------------------
    // Auth helpers (same pattern as other internal API services)
    // -------------------------------------------------------------------------

    parseBearerToken(authHeader: unknown) {
      if (!authHeader || typeof authHeader !== 'string') return null;
      const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
      if (!match) return null;
      return match[1];
    },

    safeTokenEquals(expected: unknown, provided: unknown) {
      if (!expected || !provided) return false;
      const exp = Buffer.from(String(expected), 'utf8');
      const got = Buffer.from(String(provided), 'utf8');
      const maxLen = Math.max(exp.length, got.length);
      const expPadded = Buffer.alloc(maxLen, 0);
      const gotPadded = Buffer.alloc(maxLen, 0);
      exp.copy(expPadded);
      got.copy(gotPadded);
      const lengthMatch = exp.length === got.length;
      const contentMatch = crypto.timingSafeEqual(expPadded, gotPadded);
      return lengthMatch && contentMatch;
    }
  }
};

// Moleculer's service loader reads the default export.
export default InternalFollowersSyncApiService;
