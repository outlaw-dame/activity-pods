/**
 * Starter packs (Bluesky starter packs, Mastodon 4.6 Collections / FEP-7aa9 FeaturedCollection): the curator's
 * packs, kept in their own Pod, and the consent of the accounts featured in them. lib/starter-packs.mts gives the
 * shapes, limits and rules.
 *
 * Storage
 *  - A pack is one resource of type FeaturedCollection in <pod>/data/starter-packs/ (this container). Its members
 *    are FeaturedItems inside it, each with its state (pending, accepted, rejected, revoked) and, when accepted on
 *    this provider, the URI of the member's FeatureAuthorization. Every change of a pack is one write of it.
 *  - A discoverable pack is readable by anyone (anonymous read, added when it is made or made discoverable, removed
 *    when it is made undiscoverable) and listed in the curator's featuredCollections collection (attached to new
 *    actors, made and attached on the first discoverable pack of an older one). Anyone but the curator is served the
 *    accepted members only (the `get` of this container), without their state.
 *  - A member on this provider consents in their own Pod: a FeatureAuthorization (public, FEP-7aa9) when they are
 *    featured, a private request record while they have not answered. One write or delete there per consent change.
 *
 * Consent (the product owner's rule): a local member is added and accepted at once, unless their moderation
 * preference starter-pack-features is "manual": then it is a request, which they accept or decline. Anyone can
 * remove themselves from any pack at any time (revoked), and is not added again unless they accept again
 * themselves. An account that blocks the curator cannot be added, and blocking the curator later revokes the
 * memberships in the curator's packs. An account on another server is added as pending, with nothing fetched or
 * sent (its FeatureRequest is a later change).
 *
 * Seams for the later changes (publishing on ATProto and ActivityPub, remote members): `starter-packs.changed`
 * { curatorWebId, packUri, change } is emitted after every change (created, updated, members, member-answer,
 * deleted).
 *
 * Owner API, under /api/dashboard/starter-packs (the signed-in owner, ctx.meta.webId):
 *   GET    /                      my packs
 *   POST   /                      create { name, description?, avatar?, banner?, topic?, language?, sensitive?,
 *                                  discoverable?, feeds?, members? }
 *   GET    /featuring-me          packs I am featured in or asked to be in, with my state
 *   GET    /requests              requests waiting for my answer
 *   POST   /requests/accept       { packUri }
 *   POST   /requests/decline      { packUri }
 *   POST   /remove-me             { packUri }
 *   GET    /settings              { approval: automatic | manual }
 *   PUT    /settings              { approval }
 *   GET    /:id                   one of my packs, with every member and their state
 *   PATCH  /:id                   change its metadata (any field above but members; null clears one)
 *   DELETE /:id                   delete it (and the members' consent records on this provider)
 *   POST   /:id/members           { actorUri } or { actorUris: [...] } (up to 50 at once, one write of the pack)
 *   DELETE /:id/members           { actorUri } or { actorUris }
 * Writes are rate-limited per user (bucket starter_pack_write).
 */

import { createRequire } from 'node:module';
import urlJoin from 'url-join';
import moleculer from 'moleculer';
import { ActivitiesHandlerMixin, ACTIVITY_TYPES, ACTOR_TYPES } from '@semapps/activitypub';
import { ControlledContainerMixin, getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { idOf, isOnActorPod, isSparqlSafeIri, sameIri, sameOrigin, typesOf } from '../lib/actor-binding.mts';
import {
  AUTHORIZATIONS_SERVICE,
  FEATURED_COLLECTIONS_PATH,
  FEATURED_COLLECTIONS_PREDICATE,
  FEATURED_COLLECTION_TYPE,
  FEATURE_AUTHORIZATION_TYPE,
  FEATURE_REQUEST_RECORD_TYPE,
  FEATURES_APPROVAL_VALUES,
  FEATURES_PREFERENCE_CATEGORY,
  IMAGE_MEDIA_TYPES,
  INTERACTING_OBJECT,
  INTERACTION_TARGET,
  MEMBERS_MAX,
  PACKS_PATH,
  PACKS_SERVICE,
  REQUESTS_SERVICE,
  SETTINGS_APODS,
  SETTINGS_PREFERENCE_TYPE,
  StarterPackInputError,
  activeMemberCount,
  decideAddition,
  featureAuthorizationResource,
  featureRequestRecordResource,
  featuresApprovalOf,
  findMember,
  hasImageExtension,
  isPackId,
  nextMemberState,
  normalizeActorUris,
  packForMember,
  packForOwner,
  packFromResource,
  packIdOf,
  packToResource,
  prepareMetadata,
  publicPackView,
  refuseDirectWrites,
  starterPackContext
} from '../lib/starter-packs.mts';
import type {
  AdditionDecision,
  FeaturesApproval,
  MemberEvent,
  MemberState,
  StarterPack,
  StarterPackMember,
  StarterPackMetadata
} from '../lib/starter-packs.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';

const { MoleculerError } = moleculer.Errors;
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as { BASE_URL?: string };

const LDP_CONTAINS = 'http://www.w3.org/ns/ldp#contains';
const DC = 'http://purl.org/dc/terms/';
const SEMAPPS_MIME_TYPE = ['semapps:mimeType', 'http://semapps.org/ns/core#mimeType', 'mimeType'];
export const CHANGED_EVENT = 'starter-packs.changed';
export const RATE_LIMIT_BUCKET = 'starter_pack_write';

type JsonObject = Record<string, unknown>;
type SparqlRow = Record<string, { value?: string } | undefined>;
interface CallOpts {
  meta?: Record<string, unknown>;
  parentCtx?: unknown;
}
interface Caller {
  call: <T = unknown>(action: string, params?: object, opts?: CallOpts) => Promise<T>;
}
interface StarterPacksContext extends Caller {
  params: JsonObject;
  meta: Record<string, unknown> & { webId?: string };
  emit?: (event: string, payload: object) => unknown;
}
interface Logger {
  info: (message: string, detail?: unknown) => void;
  warn: (message: string, detail?: unknown) => void;
}
interface AdditionResult {
  actorUri: string;
  result: 'accepted' | 'pending' | 'already_member' | 'refused';
  reason?: string;
}
interface MemberSideRecords {
  authorizations: string[];
  requests: string[];
}
interface StarterPacksThis {
  settings: {
    accept?: string;
    routePath: string;
    baseUrl: string | null;
    maxPacksPerCurator: number;
    featuredCollectionsOptions: Record<string, unknown> & { path: string };
  };
  broker: Caller & { emit?: (event: string, payload: object) => unknown };
  logger: Logger;
  locks: Map<string, Promise<unknown>>;
  knownContainers: Set<string>;
  knownCollections: Set<string>;
  actions: { getContainerUri: (params: { webId: string }, opts: { parentCtx: unknown }) => Promise<unknown> };
}
// The methods, typed for the calls between them (`this` is the service).
interface Methods {
  systemOpts(uri: string): CallOpts;
  localOrigin(): string | null;
  isLocal(uri: string): boolean;
  requireWebId(ctx: StarterPacksContext): string;
  rateLimit(ctx: StarterPacksContext, webId: string): Promise<void>;
  inputError(error: unknown): never;
  withPackLock<T>(packUri: string, task: () => Promise<T>): Promise<T>;
  emitChanged(ctx: StarterPacksContext, curatorWebId: string, packUri: string, change: string): void;
  containerUriOf(ctx: StarterPacksContext, service: string, webId: string): Promise<string>;
  ensureContainer(ctx: StarterPacksContext, service: string, webId: string): Promise<string>;
  select(ctx: StarterPacksContext, datasetOf: string, query: string): Promise<SparqlRow[]>;
  listPackUris(ctx: StarterPacksContext, curatorUri: string): Promise<string[]>;
  readPack(ctx: StarterPacksContext, packUri: string): Promise<StarterPack | null>;
  resolveOwnPack(ctx: StarterPacksContext, curatorUri: string, id: unknown): Promise<StarterPack>;
  writePack(ctx: StarterPacksContext, pack: StarterPack): Promise<void>;
  checkImages(ctx: StarterPacksContext, curatorUri: string, metadata: Partial<StarterPackMetadata>): Promise<void>;
  approvalOf(ctx: StarterPacksContext, memberUri: string): Promise<FeaturesApproval>;
  preferenceResourceOf(ctx: StarterPacksContext, webId: string): Promise<string | null>;
  localAccountExists(ctx: StarterPacksContext, actorUri: string): Promise<boolean>;
  blocksCurator(ctx: StarterPacksContext, memberUri: string, curatorUri: string): Promise<boolean>;
  addMembers(
    ctx: StarterPacksContext,
    pack: StarterPack,
    actorUris: string[],
    now: string,
    created: MemberSideRecords
  ): Promise<AdditionResult[]>;
  findAuthorizations(ctx: StarterPacksContext, memberUri: string, packUri?: string): Promise<SparqlRow[]>;
  findRequests(ctx: StarterPacksContext, memberUri: string, packUri?: string): Promise<SparqlRow[]>;
  createAuthorization(ctx: StarterPacksContext, memberUri: string, packUri: string): Promise<string>;
  createRequest(
    ctx: StarterPacksContext,
    curatorUri: string,
    memberUri: string,
    packUri: string,
    now: string
  ): Promise<string>;
  deleteResource(ctx: StarterPacksContext, resourceUri: string): Promise<void>;
  deleteMemberSide(ctx: StarterPacksContext, memberUri: string, packUri: string, known?: string | null): Promise<void>;
  rollback(ctx: StarterPacksContext, created: MemberSideRecords): Promise<void>;
  setPublic(ctx: StarterPacksContext, pack: StarterPack, discoverable: boolean): Promise<void>;
  featuredCollectionsUri(actorUri: string): string;
  ensureFeaturedCollections(ctx: StarterPacksContext, actorUri: string): Promise<string>;
  memberAnswer(ctx: StarterPacksContext, memberUri: string, packUri: unknown, event: MemberEvent): Promise<JsonObject>;
  revokeMembershipsFor(ctx: StarterPacksContext, memberUri: string, curatorUri: string): Promise<number>;
}
type Self = StarterPacksThis & Methods;

const httpError = (message: string, code: number, type: string, data?: unknown) =>
  new MoleculerError(message, code, type, data);

/** The pack URI a member answers about: an http(s) IRI that can be written in a query. */
function requirePackUri(value: unknown): string {
  if (typeof value !== 'string' || !isSparqlSafeIri(value.trim())) {
    throw httpError('packUri must be the URI of a starter pack', 400, 'VALIDATION_ERROR', { field: 'packUri' });
  }
  return value.trim();
}

/** The Pod's root (<base>/<username>/) of a WebID such as <base>/<username>. */
export const podBaseOf = (webId: string): string => {
  const url = new URL(webId);
  url.hash = '';
  url.search = '';
  return url.href.endsWith('/') ? url.href : `${url.href}/`;
};

const valueOf = (row: SparqlRow | undefined, name: string): string | null => {
  const value = row?.[name]?.value;
  return typeof value === 'string' && value ? value : null;
};

export const StarterPacksService = {
  name: PACKS_SERVICE,
  mixins: [ControlledContainerMixin, ActivitiesHandlerMixin],
  settings: {
    path: PACKS_PATH,
    acceptedTypes: [FEATURED_COLLECTION_TYPE],
    excludeFromMirror: true,
    // The container listing and the packs are the curator's only; a discoverable pack gets anonymous read.
    permissions: {},
    newResourcesPermissions: {},
    routePath: '/api/dashboard/starter-packs',
    baseUrl: CONFIG.BASE_URL || null,
    maxPacksPerCurator: Math.max(1, Number.parseInt(process.env.POD_STARTER_PACKS_MAX || '', 10) || 100),
    featuredCollectionsOptions: {
      path: FEATURED_COLLECTIONS_PATH,
      attachToTypes: Object.values(ACTOR_TYPES || {}),
      attachPredicate: FEATURED_COLLECTIONS_PREDICATE,
      ordered: false,
      // Items are pack URIs: a reader dereferences each and is served what its rights allow (see `get`).
      dereferenceItems: false,
      permissions: { anon: { read: true } }
    }
  },
  dependencies: ['api', 'triplestore', 'activitypub.collection', 'activitypub.collections-registry'],
  created(this: Self) {
    this.locks = new Map();
    this.knownContainers = new Set();
    this.knownCollections = new Set();
  },
  async started(this: Self) {
    await this.broker.call('activitypub.collections-registry.register', this.settings.featuredCollectionsOptions);
    const action = (name: string) => `${PACKS_SERVICE}.${name}`;
    await this.broker.call('api.addRoute', {
      route: {
        name: 'starter-packs-api',
        // (The action names avoid the container's own: create, get, put, patch, delete and the like.)
        path: this.settings.routePath,
        authorization: true,
        authentication: true,
        bodyParsers: { json: { strict: true, limit: '64kb' } },
        aliases: {
          'GET /': action('listMine'),
          'POST /': action('createPack'),
          'GET /featuring-me': action('featuringMe'),
          'GET /requests': action('listRequests'),
          'POST /requests/accept': action('acceptRequest'),
          'POST /requests/decline': action('declineRequest'),
          'POST /remove-me': action('removeMe'),
          'GET /settings': action('getApproval'),
          'PUT /settings': action('setApproval'),
          'GET /:id': action('getMine'),
          'PATCH /:id': action('updatePack'),
          'DELETE /:id': action('removePack'),
          'POST /:id/members': action('addMembersToPack'),
          'DELETE /:id/members': action('removeMembersFromPack')
        }
      },
      toBottom: false
    });
  },

  actions: {
    /**
     * A GET of a pack (LDP API, featuredCollections readers): the curator (and system) get it whole; anyone else
     * only a discoverable pack, with its accepted members and without their state, as JSON-LD.
     */
    get: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const reader = (ctx.params.webId || ctx.meta.webId || 'anon') as string;
        const { jsonContext: _ignored, ...params } = ctx.params;
        if (reader === 'system') {
          return ctx.call('ldp.resource.get', {
            accept: this.settings.accept,
            ...params,
            jsonContext: _ignored || starterPackContext()
          });
        }
        const resource = await ctx.call<JsonObject>('ldp.resource.get', {
          ...params,
          accept: MIME_TYPES.JSON,
          jsonContext: starterPackContext()
        });
        // Always JSON-LD here (the members' states are filtered from it), whatever the request asked for.
        ctx.meta.$responseType = MIME_TYPES.JSON;
        const pack = packFromResource(resource);
        if (pack && sameIri(pack.curator, reader)) return resource;
        // Rights should already keep an undiscoverable pack from anyone else; this does not rely on them alone.
        if (!pack || !pack.discoverable) throw httpError('Not found', 404, 'NOT_FOUND');
        return publicPackView(resource);
      }
    },
    ...refuseDirectWrites(),

    // ----- the curator's packs ---------------------------------------------------------------------------------

    listMine: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = this.requireWebId(ctx);
        const uris = await this.listPackUris(ctx, webId);
        const packs = (await Promise.all(uris.map(uri => this.readPack(ctx, uri)))).filter(
          (pack): pack is StarterPack => Boolean(pack) && sameIri(pack!.curator, webId)
        );
        packs.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
        return { data: packs.map(packForOwner) };
      }
    },

    getMine: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = this.requireWebId(ctx);
        return { data: packForOwner(await this.resolveOwnPack(ctx, webId, ctx.params.id)) };
      }
    },

    createPack: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = this.requireWebId(ctx);
        let metadata: Partial<StarterPackMetadata>;
        let members: string[] = [];
        try {
          metadata = prepareMetadata(ctx.params, webId, { allowedExtra: ['members'] });
          if (ctx.params.members !== undefined && ctx.params.members !== null) {
            members = normalizeActorUris({ actorUris: ctx.params.members }, this.localOrigin());
          }
        } catch (error) {
          this.inputError(error);
        }
        await this.rateLimit(ctx, webId);
        await this.checkImages(ctx, webId, metadata!);
        const existing = await this.listPackUris(ctx, webId);
        if (existing.length >= this.settings.maxPacksPerCurator) {
          throw httpError(
            `You can have up to ${this.settings.maxPacksPerCurator} starter packs`,
            422,
            'STARTER_PACK_LIMIT_REACHED'
          );
        }

        const containerUri = await this.ensureContainer(ctx, PACKS_SERVICE, webId);
        // The pack's URI is chosen first, so that the members' authorizations can name it before it is stored
        // (the pack is then written once, with them).
        const packUri = await ctx.call<string>('ldp.resource.generateId', { containerUri }, this.systemOpts(webId));
        if (typeof packUri !== 'string' || !isSparqlSafeIri(packUri) || !isOnActorPod(packUri, webId)) {
          throw httpError('The starter pack could not be stored', 500, 'STARTER_PACK_STORE');
        }
        const now = new Date().toISOString();
        const pack: StarterPack = {
          ...(metadata! as StarterPackMetadata),
          uri: packUri,
          curator: webId,
          members: [],
          createdAt: now,
          updatedAt: now
        };

        return this.withPackLock(packUri, async () => {
          const created: MemberSideRecords = { authorizations: [], requests: [] };
          let results: AdditionResult[];
          try {
            // The curator first: Bluesky lists the creator in their own pack.
            results = await this.addMembers(
              ctx,
              pack,
              [webId, ...members.filter(uri => !sameIri(uri, webId))],
              now,
              created
            );
            await ctx.call(
              'ldp.container.post',
              {
                containerUri,
                resource: packToResource({ ...pack, uri: null }),
                contentType: MIME_TYPES.JSON,
                webId: 'system',
                forcedResourceUri: packUri
              },
              this.systemOpts(webId)
            );
          } catch (error) {
            await this.rollback(ctx, created);
            throw error;
          }
          if (pack.discoverable) {
            try {
              await this.setPublic(ctx, pack, true);
            } catch (error) {
              this.logger.warn('[starter-packs] could not make a new pack public', {
                packUri,
                error: (error as Error)?.message
              });
            }
          }
          this.emitChanged(ctx, webId, packUri, 'created');
          return { data: packForOwner(pack), members: results.slice(1) };
        });
      }
    },

    updatePack: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = this.requireWebId(ctx);
        let changes: Partial<StarterPackMetadata>;
        try {
          changes = prepareMetadata(ctx.params, webId, { partial: true, allowedExtra: ['id'] });
        } catch (error) {
          this.inputError(error);
        }
        await this.rateLimit(ctx, webId);
        await this.checkImages(ctx, webId, changes!);
        const found = await this.resolveOwnPack(ctx, webId, ctx.params.id);
        return this.withPackLock(found.uri!, async () => {
          const pack = (await this.readPack(ctx, found.uri!)) || found;
          const wasDiscoverable = pack.discoverable;
          Object.assign(pack, changes!, { updatedAt: new Date().toISOString() });
          await this.writePack(ctx, pack);
          if (pack.discoverable !== wasDiscoverable) await this.setPublic(ctx, pack, pack.discoverable);
          this.emitChanged(ctx, webId, pack.uri!, 'updated');
          return { data: packForOwner(pack) };
        });
      }
    },

    removePack: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = this.requireWebId(ctx);
        await this.rateLimit(ctx, webId);
        const found = await this.resolveOwnPack(ctx, webId, ctx.params.id);
        return this.withPackLock(found.uri!, async () => {
          const pack = (await this.readPack(ctx, found.uri!)) || found;
          if (pack.discoverable) {
            await this.setPublic(ctx, pack, false).catch(error =>
              this.logger.warn('[starter-packs] could not unlist a deleted pack', {
                packUri: pack.uri,
                error: (error as Error)?.message
              })
            );
          }
          await ctx.call('ldp.resource.delete', { resourceUri: pack.uri, webId: 'system' }, this.systemOpts(webId));
          // The members' consent records on this provider go with it (nothing to keep them for).
          for (const member of pack.members) {
            if (!this.isLocal(member.actorUri)) continue;
            await this.deleteMemberSide(ctx, member.actorUri, pack.uri!, member.featureAuthorization).catch(error =>
              this.logger.warn('[starter-packs] could not delete a member record of a deleted pack', {
                packUri: pack.uri,
                memberUri: member.actorUri,
                error: (error as Error)?.message
              })
            );
          }
          this.emitChanged(ctx, webId, pack.uri!, 'deleted');
          return { deleted: true, id: packIdOf(pack.uri!) };
        });
      }
    },

    addMembersToPack: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = this.requireWebId(ctx);
        let actorUris: string[];
        try {
          actorUris = normalizeActorUris(ctx.params, this.localOrigin());
        } catch (error) {
          this.inputError(error);
        }
        await this.rateLimit(ctx, webId);
        const found = await this.resolveOwnPack(ctx, webId, ctx.params.id);
        return this.withPackLock(found.uri!, async () => {
          const pack = (await this.readPack(ctx, found.uri!)) || found;
          const now = new Date().toISOString();
          const created: MemberSideRecords = { authorizations: [], requests: [] };
          let results: AdditionResult[];
          try {
            results = await this.addMembers(ctx, pack, actorUris!, now, created);
            if (results.some(result => result.result === 'accepted' || result.result === 'pending')) {
              pack.updatedAt = now;
              await this.writePack(ctx, pack);
            }
          } catch (error) {
            await this.rollback(ctx, created);
            throw error;
          }
          if (results.some(result => result.result === 'accepted' || result.result === 'pending')) {
            this.emitChanged(ctx, webId, pack.uri!, 'members');
          }
          return { data: packForOwner(pack), members: results };
        });
      }
    },

    removeMembersFromPack: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = this.requireWebId(ctx);
        let actorUris: string[];
        try {
          actorUris = normalizeActorUris(ctx.params, this.localOrigin());
        } catch (error) {
          this.inputError(error);
        }
        await this.rateLimit(ctx, webId);
        const found = await this.resolveOwnPack(ctx, webId, ctx.params.id);
        return this.withPackLock(found.uri!, async () => {
          const pack = (await this.readPack(ctx, found.uri!)) || found;
          const removed: StarterPackMember[] = [];
          const results = actorUris!.map(actorUri => {
            const member = findMember(pack.members, actorUri);
            if (!member) return { actorUri, result: 'not_member' };
            // Declined and revoked entries stay, so that the account is not asked again.
            if (member.state === 'rejected' || member.state === 'revoked') return { actorUri, result: 'kept' };
            removed.push(member);
            return { actorUri, result: 'removed' };
          });
          if (removed.length > 0) {
            pack.members = pack.members.filter(member => !removed.includes(member));
            pack.updatedAt = new Date().toISOString();
            await this.writePack(ctx, pack);
            for (const member of removed) {
              if (!this.isLocal(member.actorUri)) continue;
              await this.deleteMemberSide(ctx, member.actorUri, pack.uri!, member.featureAuthorization).catch(error =>
                this.logger.warn('[starter-packs] could not delete the record of a removed member', {
                  packUri: pack.uri,
                  memberUri: member.actorUri,
                  error: (error as Error)?.message
                })
              );
            }
            this.emitChanged(ctx, webId, pack.uri!, 'members');
          }
          return { data: packForOwner(pack), members: results };
        });
      }
    },

    // ----- the member's side -----------------------------------------------------------------------------------

    featuringMe: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = this.requireWebId(ctx);
        const [authorizations, requests] = await Promise.all([
          this.findAuthorizations(ctx, webId),
          this.findRequests(ctx, webId)
        ]);
        const states = new Map<string, MemberState>();
        for (const row of requests) {
          const pack = valueOf(row, 'pack');
          if (pack) states.set(pack, 'pending');
        }
        for (const row of authorizations) {
          const pack = valueOf(row, 'pack');
          if (pack) states.set(pack, 'accepted');
        }
        const entries = [...states.entries()].slice(0, 200);
        const data = (
          await Promise.all(
            entries.map(async ([packUri, state]) => {
              const pack = this.isLocal(packUri) ? await this.readPack(ctx, packUri) : null;
              return pack ? packForMember(pack, webId, state) : null;
            })
          )
        ).filter(Boolean);
        return { data };
      }
    },

    listRequests: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = this.requireWebId(ctx);
        const rows = await this.findRequests(ctx, webId);
        const packUris = [
          ...new Set(rows.map(row => valueOf(row, 'pack')).filter((uri): uri is string => Boolean(uri)))
        ];
        const data = (
          await Promise.all(
            packUris.slice(0, 200).map(async packUri => {
              const pack = this.isLocal(packUri) ? await this.readPack(ctx, packUri) : null;
              if (!pack || findMember(pack.members, webId)?.state !== 'pending') return null;
              return packForMember(pack, webId, 'pending');
            })
          )
        ).filter(Boolean);
        return { data };
      }
    },

    acceptRequest: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = this.requireWebId(ctx);
        await this.rateLimit(ctx, webId);
        return this.memberAnswer(ctx, webId, ctx.params.packUri, 'accept');
      }
    },

    declineRequest: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = this.requireWebId(ctx);
        await this.rateLimit(ctx, webId);
        return this.memberAnswer(ctx, webId, ctx.params.packUri, 'decline');
      }
    },

    removeMe: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = this.requireWebId(ctx);
        await this.rateLimit(ctx, webId);
        return this.memberAnswer(ctx, webId, ctx.params.packUri, 'revoke');
      }
    },

    getApproval: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = this.requireWebId(ctx);
        return { data: { approval: await this.approvalOf(ctx, webId) } };
      }
    },

    setApproval: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = this.requireWebId(ctx);
        const approval = ctx.params.approval;
        if (!(FEATURES_APPROVAL_VALUES as readonly unknown[]).includes(approval)) {
          throw httpError('approval must be automatic or manual', 400, 'VALIDATION_ERROR', { field: 'approval' });
        }
        await this.rateLimit(ctx, webId);
        const now = new Date().toISOString();
        const existing = await this.preferenceResourceOf(ctx, webId);
        // The same resource the Settings API keeps preferences as (apods:Preference in <pod>/data/).
        const resource: JsonObject = {
          '@context': {
            apods: SETTINGS_APODS,
            dc: DC,
            type: '@type',
            id: '@id',
            category: 'apods:category',
            value: 'apods:value',
            schemaVersion: 'apods:schemaVersion',
            createdAt: 'dc:created',
            updatedAt: 'dc:modified'
          },
          type: 'apods:Preference',
          category: FEATURES_PREFERENCE_CATEGORY,
          value: approval,
          schemaVersion: 1,
          updatedAt: now
        };
        if (existing) {
          const current = await ctx
            .call<JsonObject>('ldp.resource.get', {
              resourceUri: existing,
              accept: MIME_TYPES.JSON,
              jsonContext: resource['@context'],
              webId
            })
            .catch(() => null);
          if (current?.value === approval) return { data: { approval } };
          await ctx.call('ldp.resource.put', {
            resource: { ...resource, id: existing, createdAt: current?.createdAt || now },
            contentType: MIME_TYPES.JSON,
            webId
          });
        } else {
          await ctx.call('ldp.container.post', {
            containerUri: `${podBaseOf(webId)}data/`,
            resource: { ...resource, createdAt: now },
            contentType: MIME_TYPES.JSON,
            webId
          });
        }
        return { data: { approval } };
      }
    }
  },

  activities: {
    /** A local account blocking the curator of packs they are in (or asked to be in) leaves them. */
    revokeOnBlock: {
      async match(activity: JsonObject) {
        return { match: typesOf(activity).includes(ACTIVITY_TYPES.BLOCK), dereferencedActivity: activity };
      },
      async onEmit(this: Self, ctx: StarterPacksContext, activity: JsonObject, emitterUri: string) {
        // Never throw: an error here would undo the Block in the outbox.
        try {
          const blocked = idOf(activity?.object);
          if (!blocked || !isSparqlSafeIri(blocked) || sameIri(blocked, emitterUri) || !this.isLocal(blocked)) return;
          await this.revokeMembershipsFor(ctx, emitterUri, blocked);
        } catch (error) {
          this.logger.warn('[starter-packs] could not revoke memberships after a block', {
            memberUri: emitterUri,
            error: (error as Error)?.message
          });
        }
      }
    }
  },

  methods: {
    systemOpts(uri: string): CallOpts {
      return { meta: { webId: 'system', dataset: getDatasetFromUri(uri), skipObjectsWatcher: true } };
    },

    localOrigin(this: Self) {
      try {
        return this.settings.baseUrl ? new URL(this.settings.baseUrl).origin : null;
      } catch {
        return null;
      }
    },

    /** Whether a URI is on this provider (its Pods are its datasets). */
    isLocal(this: Self, uri: string) {
      return Boolean(this.settings.baseUrl) && sameOrigin(uri, this.settings.baseUrl);
    },

    requireWebId(this: Self, ctx: StarterPacksContext) {
      const webId = ctx.meta.webId;
      if (!webId || webId === 'anon' || webId === 'system' || !isSparqlSafeIri(webId) || !this.isLocal(webId)) {
        throw httpError('Unauthorized', 401, 'UNAUTHORIZED');
      }
      return webId;
    },

    async rateLimit(this: Self, ctx: StarterPacksContext, webId: string) {
      await enforceUserRateLimit(ctx, RATE_LIMIT_BUCKET, webId, this.logger);
    },

    inputError(error: unknown): never {
      if (error instanceof StarterPackInputError) {
        throw httpError(error.message, 400, 'VALIDATION_ERROR', { field: error.field });
      }
      throw error;
    },

    /** Runs the changes of one pack one at a time on this node (each reads, changes and writes the whole pack). */
    async withPackLock<T>(this: Self, packUri: string, task: () => Promise<T>): Promise<T> {
      const previous = this.locks.get(packUri) || Promise.resolve();
      const run = previous.catch(() => undefined).then(task);
      const tail = run.catch(() => undefined);
      this.locks.set(packUri, tail);
      try {
        return await run;
      } finally {
        if (this.locks.get(packUri) === tail) this.locks.delete(packUri);
      }
    },

    emitChanged(this: Self, ctx: StarterPacksContext, curatorWebId: string, packUri: string, change: string) {
      const payload = { curatorWebId, packUri, change };
      try {
        if (ctx.emit) ctx.emit(CHANGED_EVENT, payload);
        else this.broker.emit?.(CHANGED_EVENT, payload);
      } catch (error) {
        this.logger.warn('[starter-packs] could not emit a change', { packUri, error: (error as Error)?.message });
      }
    },

    async containerUriOf(this: Self, ctx: StarterPacksContext, service: string, webId: string) {
      const containerUri =
        service === PACKS_SERVICE
          ? await this.actions.getContainerUri({ webId }, { parentCtx: ctx })
          : await ctx.call(`${service}.getContainerUri`, { webId });
      if (typeof containerUri !== 'string' || !isSparqlSafeIri(containerUri) || !isOnActorPod(containerUri, webId)) {
        throw httpError('The starter pack storage is unavailable', 503, 'STARTER_PACK_STORE');
      }
      return containerUri;
    },

    /** The container of `service` in `webId`'s Pod, created if the Pod predates it. */
    async ensureContainer(this: Self, ctx: StarterPacksContext, service: string, webId: string) {
      const containerUri = await this.containerUriOf(ctx, service, webId);
      if (this.knownContainers.has(containerUri)) return containerUri;
      const opts = this.systemOpts(webId);
      if (!(await ctx.call('ldp.container.exist', { containerUri }, opts))) {
        await ctx.call('ldp.container.createAndAttach', { containerUri, webId }, opts);
      }
      this.knownContainers.add(containerUri);
      return containerUri;
    },

    async select(this: Self, ctx: StarterPacksContext, datasetOf: string, query: string) {
      const rows = await ctx.call<SparqlRow[]>(
        'triplestore.query',
        { query, accept: MIME_TYPES.JSON, dataset: getDatasetFromUri(datasetOf), webId: 'system' },
        this.systemOpts(datasetOf)
      );
      return Array.isArray(rows) ? rows : [];
    },

    async listPackUris(this: Self, ctx: StarterPacksContext, curatorUri: string) {
      const containerUri = await this.containerUriOf(ctx, PACKS_SERVICE, curatorUri);
      const rows = await this.select(
        ctx,
        curatorUri,
        `SELECT DISTINCT ?pack WHERE { <${containerUri}> <${LDP_CONTAINS}> ?pack . ?pack a <${FEATURED_COLLECTION_TYPE}> . }`
      );
      return rows.map(row => valueOf(row, 'pack')).filter((uri): uri is string => Boolean(uri) && isSparqlSafeIri(uri));
    },

    async readPack(this: Self, ctx: StarterPacksContext, packUri: string) {
      if (!isSparqlSafeIri(packUri) || !this.isLocal(packUri)) return null;
      try {
        const resource = await ctx.call<JsonObject>(
          'ldp.resource.get',
          { resourceUri: packUri, accept: MIME_TYPES.JSON, jsonContext: starterPackContext(), webId: 'system' },
          this.systemOpts(packUri)
        );
        const pack = packFromResource(resource);
        if (pack) pack.uri = packUri;
        return pack && isOnActorPod(packUri, pack.curator) ? pack : null;
      } catch (error) {
        if ((error as { code?: number })?.code === 404) return null;
        throw error;
      }
    },

    /** The curator's own pack with this id, or 404 (also for anyone else's pack). */
    async resolveOwnPack(this: Self, ctx: StarterPacksContext, curatorUri: string, id: unknown) {
      if (!isPackId(id)) throw httpError('Not found', 404, 'NOT_FOUND');
      const packUri = (await this.listPackUris(ctx, curatorUri)).find(uri => packIdOf(uri) === id);
      const pack = packUri ? await this.readPack(ctx, packUri) : null;
      if (!pack || !sameIri(pack.curator, curatorUri)) throw httpError('Not found', 404, 'NOT_FOUND');
      return pack;
    },

    async writePack(this: Self, ctx: StarterPacksContext, pack: StarterPack) {
      await ctx.call(
        'ldp.resource.put',
        { resource: packToResource(pack), contentType: MIME_TYPES.JSON, webId: 'system' },
        this.systemOpts(pack.curator)
      );
    },

    /** An avatar or banner must be a png, jpeg or webp file stored in the curator's Pod. */
    async checkImages(
      this: Self,
      ctx: StarterPacksContext,
      curatorUri: string,
      metadata: Partial<StarterPackMetadata>
    ) {
      for (const field of ['avatar', 'banner'] as const) {
        const url = metadata[field];
        if (!url) continue;
        let file: JsonObject | null = null;
        try {
          file = await ctx.call<JsonObject>(
            'ldp.resource.get',
            { resourceUri: url, accept: MIME_TYPES.JSON, webId: 'system' },
            this.systemOpts(curatorUri)
          );
        } catch {
          file = null;
        }
        if (!file) {
          throw httpError(`${field} must be an image stored in your own Pod`, 400, 'VALIDATION_ERROR', { field });
        }
        const mimeType = SEMAPPS_MIME_TYPE.map(key => file![key]).find(value => typeof value === 'string') as
          | string
          | undefined;
        const ok = mimeType ? IMAGE_MEDIA_TYPES.has(mimeType.toLowerCase()) : hasImageExtension(url);
        if (!ok) throw httpError(`${field} must be a PNG, JPEG or WebP image`, 400, 'VALIDATION_ERROR', { field });
      }
    },

    /** The member's moderation preference for being featured (automatic unless they chose manual). */
    async approvalOf(this: Self, ctx: StarterPacksContext, memberUri: string) {
      const dataBase = `${podBaseOf(memberUri)}data/`;
      const rows = await this.select(
        ctx,
        memberUri,
        `SELECT ?value ?modified WHERE {
          ?pref a <${SETTINGS_PREFERENCE_TYPE}> ;
            <${SETTINGS_APODS}category> "${FEATURES_PREFERENCE_CATEGORY}" ;
            <${SETTINGS_APODS}value> ?value .
          OPTIONAL { ?pref <${DC}modified> ?modified . }
          FILTER(STRSTARTS(STR(?pref), "${dataBase}"))
        } ORDER BY DESC(STR(?modified)) LIMIT 1`
      );
      return featuresApprovalOf(valueOf(rows[0], 'value'));
    },

    async preferenceResourceOf(this: Self, ctx: StarterPacksContext, webId: string) {
      const dataBase = `${podBaseOf(webId)}data/`;
      const rows = await this.select(
        ctx,
        webId,
        `SELECT ?pref ?modified WHERE {
          ?pref a <${SETTINGS_PREFERENCE_TYPE}> ;
            <${SETTINGS_APODS}category> "${FEATURES_PREFERENCE_CATEGORY}" .
          OPTIONAL { ?pref <${DC}modified> ?modified . }
          FILTER(STRSTARTS(STR(?pref), "${dataBase}"))
        } ORDER BY DESC(STR(?modified)) LIMIT 1`
      );
      const uri = valueOf(rows[0], 'pref');
      return uri && isSparqlSafeIri(uri) ? uri : null;
    },

    async localAccountExists(this: Self, ctx: StarterPacksContext, actorUri: string) {
      try {
        const actor = await ctx.call<JsonObject>('activitypub.actor.get', { actorUri }, this.systemOpts(actorUri));
        return Boolean(actor) && sameIri(idOf(actor), actorUri) && Boolean(idOf(actor.inbox));
      } catch {
        return false;
      }
    },

    async blocksCurator(this: Self, ctx: StarterPacksContext, memberUri: string, curatorUri: string) {
      try {
        return Boolean(
          await ctx.call('activitypub.block-enforcement.isBlocked', {
            ownerUri: memberUri,
            actorUri: curatorUri,
            fresh: true
          })
        );
      } catch (error) {
        // Not knowing is not consent: nothing is added until it can be checked.
        this.logger.warn('[starter-packs] could not check blocks', { memberUri, error: (error as Error)?.message });
        throw httpError('Could not check this account right now, try again later', 503, 'STARTER_PACK_BLOCK_CHECK');
      }
    },

    /**
     * Adds accounts to `pack` (in memory; the caller writes the pack once), making each local member's consent
     * record in their Pod: a FeatureAuthorization when accepted, a request when they review features. What is
     * made is listed in `created`, so that the caller can undo it if the pack cannot be written.
     */
    async addMembers(
      this: Self,
      ctx: StarterPacksContext,
      pack: StarterPack,
      actorUris: string[],
      now: string,
      created: MemberSideRecords
    ) {
      const results: AdditionResult[] = [];
      for (const actorUri of actorUris) {
        const existing = findMember(pack.members, actorUri);
        const isLocal = this.isLocal(actorUri);
        const isCurator = sameIri(actorUri, pack.curator);
        let decision: AdditionDecision = decideAddition({
          actorUri,
          curatorUri: pack.curator,
          existing,
          activeCount: activeMemberCount(pack.members),
          isLocal
        });
        if (decision.action !== 'skip' && decision.action !== 'refuse' && isLocal && !isCurator) {
          const exists = await this.localAccountExists(ctx, actorUri);
          const blocks = exists ? await this.blocksCurator(ctx, actorUri, pack.curator) : false;
          const approval = exists && !blocks ? await this.approvalOf(ctx, actorUri) : undefined;
          decision = decideAddition({
            actorUri,
            curatorUri: pack.curator,
            existing,
            activeCount: activeMemberCount(pack.members),
            isLocal,
            localAccountExists: exists,
            blocksCurator: blocks,
            approval
          });
        }
        if (decision.action === 'skip') {
          results.push({ actorUri, result: 'already_member' });
          continue;
        }
        if (decision.action === 'refuse') {
          results.push({ actorUri, result: 'refused', reason: decision.reason });
          continue;
        }
        const member: StarterPackMember = { actorUri, state: 'pending', addedAt: now, featureAuthorization: null };
        if (decision.action === 'accept') {
          member.state = 'accepted';
          if (isLocal) {
            member.featureAuthorization = await this.createAuthorization(ctx, actorUri, pack.uri!);
            created.authorizations.push(member.featureAuthorization);
          }
        } else if (isLocal) {
          created.requests.push(await this.createRequest(ctx, pack.curator, actorUri, pack.uri!, now));
        }
        pack.members.push(member);
        results.push({ actorUri, result: member.state === 'accepted' ? 'accepted' : 'pending' });
      }
      if (activeMemberCount(pack.members) > MEMBERS_MAX) {
        throw httpError(`A starter pack can feature up to ${MEMBERS_MAX} accounts`, 422, 'STARTER_PACK_MEMBER_LIMIT');
      }
      return results;
    },

    async findAuthorizations(this: Self, ctx: StarterPacksContext, memberUri: string, packUri?: string) {
      const containerUri = await this.containerUriOf(ctx, AUTHORIZATIONS_SERVICE, memberUri);
      const pack = packUri ? `<${packUri}>` : '?pack';
      const rows = await this.select(
        ctx,
        memberUri,
        `SELECT ?record ${packUri ? '' : '?pack'} WHERE {
          <${containerUri}> <${LDP_CONTAINS}> ?record .
          ?record a <${FEATURE_AUTHORIZATION_TYPE}> ;
            <${INTERACTING_OBJECT}> ${pack} ;
            <${INTERACTION_TARGET}> <${memberUri}> .
        }`
      );
      return packUri ? rows.map(row => ({ ...row, pack: { value: packUri } })) : rows;
    },

    async findRequests(this: Self, ctx: StarterPacksContext, memberUri: string, packUri?: string) {
      const containerUri = await this.containerUriOf(ctx, REQUESTS_SERVICE, memberUri);
      const pack = packUri ? `<${packUri}>` : '?pack';
      const rows = await this.select(
        ctx,
        memberUri,
        `SELECT ?record ${packUri ? '' : '?pack'} WHERE {
          <${containerUri}> <${LDP_CONTAINS}> ?record .
          ?record a <${FEATURE_REQUEST_RECORD_TYPE}> ;
            <${INTERACTING_OBJECT}> ${pack} ;
            <${INTERACTION_TARGET}> <${memberUri}> .
        }`
      );
      return packUri ? rows.map(row => ({ ...row, pack: { value: packUri } })) : rows;
    },

    /** The member's FeatureAuthorization for this pack: the one already there, or a new one. */
    async createAuthorization(this: Self, ctx: StarterPacksContext, memberUri: string, packUri: string) {
      const containerUri = await this.ensureContainer(ctx, AUTHORIZATIONS_SERVICE, memberUri);
      const existing = valueOf((await this.findAuthorizations(ctx, memberUri, packUri))[0], 'record');
      if (existing) return existing;
      const uri = await ctx.call<string>(
        'ldp.container.post',
        {
          containerUri,
          resource: featureAuthorizationResource({ memberUri, packUri }),
          contentType: MIME_TYPES.JSON,
          webId: 'system'
        },
        this.systemOpts(memberUri)
      );
      if (typeof uri !== 'string' || !isSparqlSafeIri(uri))
        throw httpError('Consent not stored', 500, 'STARTER_PACK_STORE');
      return uri;
    },

    async createRequest(
      this: Self,
      ctx: StarterPacksContext,
      curatorUri: string,
      memberUri: string,
      packUri: string,
      now: string
    ) {
      const containerUri = await this.ensureContainer(ctx, REQUESTS_SERVICE, memberUri);
      const existing = valueOf((await this.findRequests(ctx, memberUri, packUri))[0], 'record');
      if (existing) return existing;
      const uri = await ctx.call<string>(
        'ldp.container.post',
        {
          containerUri,
          resource: featureRequestRecordResource({ curatorUri, memberUri, packUri, published: now }),
          contentType: MIME_TYPES.JSON,
          webId: 'system'
        },
        this.systemOpts(memberUri)
      );
      if (typeof uri !== 'string' || !isSparqlSafeIri(uri))
        throw httpError('Request not stored', 500, 'STARTER_PACK_STORE');
      return uri;
    },

    async deleteResource(this: Self, ctx: StarterPacksContext, resourceUri: string) {
      try {
        await ctx.call('ldp.resource.delete', { resourceUri, webId: 'system' }, this.systemOpts(resourceUri));
      } catch (error) {
        if ((error as { code?: number })?.code !== 404) throw error;
      }
    },

    /** Deletes the member's FeatureAuthorization (the one named, and any other) and request for this pack. */
    async deleteMemberSide(
      this: Self,
      ctx: StarterPacksContext,
      memberUri: string,
      packUri: string,
      known?: string | null
    ) {
      const [authorizations, requests] = await Promise.all([
        this.findAuthorizations(ctx, memberUri, packUri),
        this.findRequests(ctx, memberUri, packUri)
      ]);
      const uris = new Set<string>();
      if (known && isSparqlSafeIri(known) && isOnActorPod(known, memberUri)) uris.add(known);
      for (const row of [...authorizations, ...requests]) {
        const uri = valueOf(row, 'record');
        if (uri) uris.add(uri);
      }
      for (const uri of uris) await this.deleteResource(ctx, uri);
    },

    async rollback(this: Self, ctx: StarterPacksContext, created: MemberSideRecords) {
      for (const uri of [...created.authorizations, ...created.requests]) {
        await this.deleteResource(ctx, uri).catch(error =>
          this.logger.warn('[starter-packs] could not undo a consent record', {
            uri,
            error: (error as Error)?.message
          })
        );
      }
    },

    /** Anonymous read and the featuredCollections listing follow `discoverable`. */
    async setPublic(this: Self, ctx: StarterPacksContext, pack: StarterPack, discoverable: boolean) {
      const opts = this.systemOpts(pack.curator);
      if (discoverable) {
        await ctx.call(
          'webacl.resource.addRights',
          { resourceUri: pack.uri, additionalRights: { anon: { read: true } }, webId: 'system' },
          opts
        );
        const collectionUri = await this.ensureFeaturedCollections(ctx, pack.curator);
        await ctx.call('activitypub.collection.add', { collectionUri, itemUri: pack.uri }, opts);
      } else {
        await ctx.call(
          'webacl.resource.removeRights',
          { resourceUri: pack.uri, rights: { anon: { read: true } }, webId: 'system' },
          opts
        );
        const collectionUri = this.featuredCollectionsUri(pack.curator);
        if (
          this.knownCollections.has(collectionUri) ||
          (await ctx.call('activitypub.collection.exist', { resourceUri: collectionUri }, opts))
        ) {
          await ctx.call('activitypub.collection.remove', { collectionUri, itemUri: pack.uri }, opts);
        }
      }
    },

    featuredCollectionsUri(this: Self, actorUri: string) {
      return urlJoin(actorUri, this.settings.featuredCollectionsOptions.path);
    },

    /** The actor's featuredCollections collection, made and attached if the actor predates it. */
    async ensureFeaturedCollections(this: Self, ctx: StarterPacksContext, actorUri: string) {
      const uri = this.featuredCollectionsUri(actorUri);
      if (this.knownCollections.has(uri)) return uri;
      const exists = await ctx.call('activitypub.collection.exist', { resourceUri: uri }, this.systemOpts(actorUri));
      if (!exists) {
        await ctx.call(
          'activitypub.collections-registry.createAndAttachCollection',
          { objectUri: actorUri, collection: this.settings.featuredCollectionsOptions },
          { meta: { webId: actorUri, dataset: getDatasetFromUri(actorUri) } }
        );
      }
      this.knownCollections.add(uri);
      return uri;
    },

    /**
     * A member's own answer about a pack they are in or asked to be in: accept (also after declining or leaving),
     * decline a request, or remove themselves. Their consent record changes in their Pod, and their entry in the
     * pack (one write each). Leaving deletes the authorization before the pack is written, so a failure in between
     * leaves them unfeatured rather than featured.
     */
    async memberAnswer(
      this: Self,
      ctx: StarterPacksContext,
      memberUri: string,
      rawPackUri: unknown,
      event: MemberEvent
    ) {
      const packUri = requirePackUri(rawPackUri);
      return this.withPackLock(packUri, async () => {
        const pack = await this.readPack(ctx, packUri);
        const member = pack ? findMember(pack.members, memberUri) : undefined;
        const next = member ? nextMemberState(member.state, event) : null;

        if (event === 'revoke') {
          // Whatever the pack says (or if it is gone), nothing of the member's own consent stays.
          await this.deleteMemberSide(ctx, memberUri, packUri, member?.featureAuthorization);
          if (pack && member && next) {
            member.state = next;
            member.featureAuthorization = null;
            pack.updatedAt = new Date().toISOString();
            await this.writePack(ctx, pack);
            this.emitChanged(ctx, pack.curator, packUri, 'member-answer');
          }
          return { data: { packUri, state: member ? member.state : null } };
        }

        if (!pack || !member) throw httpError('You were not asked to be in this starter pack', 404, 'NOT_FOUND');
        if (!next) return { data: { packUri, state: member.state } };

        if (event === 'decline') {
          member.state = next;
          pack.updatedAt = new Date().toISOString();
          await this.writePack(ctx, pack);
          await this.deleteMemberSide(ctx, memberUri, packUri, null);
          this.emitChanged(ctx, pack.curator, packUri, 'member-answer');
          return { data: { packUri, state: member.state } };
        }

        // accept
        if (member.state !== 'pending' && activeMemberCount(pack.members) >= MEMBERS_MAX) {
          throw httpError('This starter pack is full', 409, 'STARTER_PACK_MEMBER_LIMIT');
        }
        const authorization = await this.createAuthorization(ctx, memberUri, packUri);
        member.state = 'accepted';
        member.featureAuthorization = authorization;
        pack.updatedAt = new Date().toISOString();
        try {
          await this.writePack(ctx, pack);
        } catch (error) {
          await this.rollback(ctx, { authorizations: [authorization], requests: [] });
          throw error;
        }
        for (const row of await this.findRequests(ctx, memberUri, packUri)) {
          const uri = valueOf(row, 'record');
          if (uri) await this.deleteResource(ctx, uri);
        }
        this.emitChanged(ctx, pack.curator, packUri, 'member-answer');
        return { data: { packUri, state: member.state, featureAuthorization: authorization } };
      });
    },

    /** Leaves (revokes) every pack of `curatorUri` that `memberUri` is in or asked to be in. */
    async revokeMembershipsFor(this: Self, ctx: StarterPacksContext, memberUri: string, curatorUri: string) {
      const [authorizations, requests] = await Promise.all([
        this.findAuthorizations(ctx, memberUri),
        this.findRequests(ctx, memberUri)
      ]);
      const packs = new Set(
        [...authorizations, ...requests]
          .map(row => valueOf(row, 'pack'))
          .filter((uri): uri is string => Boolean(uri) && isOnActorPod(uri, curatorUri))
      );
      for (const packUri of packs) await this.memberAnswer(ctx, memberUri, packUri, 'revoke');
      return packs.size;
    }
  }
};

export default StarterPacksService;
