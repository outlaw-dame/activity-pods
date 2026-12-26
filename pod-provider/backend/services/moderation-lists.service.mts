/**
 * Moderation lists (Bluesky moderation lists, app.bsky.graph.list with purpose modlist; a public ActivityStreams
 * Collection over ActivityPub): an owner's named lists of accounts on either protocol, kept in their own Pod, and
 * the members of any list an owner subscribes to. lib/moderation-lists.mts gives the shapes, limits and rules.
 *
 * Storage (as starter packs keep theirs, services/starter-packs.service.mts: each thing that changes on its own is
 * its own small resource, so that a change writes only it)
 *  - A list is one resource of type apods:ModerationList in <pod>/data/moderation-lists/ (this container): its
 *    name, description, dates and the at:// URI of its Bluesky form once the sidecar has written it.
 *  - Each member is one apods:ModerationListItem in <pod>/data/moderation-list-items/
 *    (services/moderation-list-items.service.mts), naming the list, the account (an ActivityPub actor URI or an
 *    ATProto DID) and when it was added. Adding or removing one member writes or deletes that item only.
 *  - A list or an item counts only when it is a direct child of the owner's own container and has the right type
 *    (lib/moderation-lists.mts isDirectChild); nothing else in the Pod can pose as one.
 *
 * A list is a list, not a mute or a block: whoever uses it chooses. The owner, or anyone else on either protocol,
 * subscribes to it as a mute or as a block. Subscriptions are Settings entries (services/dashboard/
 * user-settings-api.service.mts): subjectProtocol "atproto-list" (a Bluesky list, by its at:// URI) or
 * "activitypub-list" (an ActivityPub Collection of actors, a list of this provider among them).
 *
 * Public, on both protocols (Bluesky lists are public records)
 *  - Anyone reads a list (anonymous read on the list resource, set when it is made). It is served, to anyone but
 *    system, as an ActivityStreams Collection built when served, never stored (lib/moderation-lists.mts
 *    listDocument): `items` are the ActivityPub members' actor URIs, the ATProto members' DIDs are in the
 *    apods:atprotoMembers extension. The items stay private.
 *  - Its Bluesky form (an app.bsky.graph.list with purpose modlist and one listitem per member with a DID) is
 *    written to the owner's own ATProto repository by the sidecar (PUT /internal/moderation-lists/atproto), a moment
 *    after every change, apart from the change itself: a send that fails is retried and never fails or blocks the
 *    owner's change. Off switch: POD_MODERATION_LIST_ATPROTO=false.
 *  - Not pushed to anyone over ActivityPub yet: a subscriber elsewhere reads the Collection again when it wants
 *    (ours do, every POD_MODERATION_LIST_REFRESH_MS, 15 minutes by default).
 *    TODO: accept a Follow of a list (a followers collection on it, as services/activitypub-blocked-collection.
 *    service.mts does for the blocked collection) and send its followers an Add / Remove per member change.
 *
 * Lists elsewhere, for subscriptions (`membersOf`, `resolveSubscription`)
 *  - A Bluesky list: its members from the sidecar (POST /api/internal/atproto/lists/members, moderation lists only).
 *  - An ActivityPub list: a list of this provider is read from its owner's Pod. Any other Collection is fetched from
 *    its own server, signed as the subscriber (ldp.remote.get), each address checked first (https only, never a
 *    private or local address: utils/oauth-http.mts assertSafeTarget), its pages only from the same server, at most
 *    50 pages and 20,000 members. Kept in this process for POD_MODERATION_LIST_REFRESH_MS; a refresh that fails
 *    serves the copy it has (marked incomplete) for up to a day.
 *
 * Concurrency: the changes of one list (and the creation of an owner's lists) run one at a time across every cell
 * of the provider: a lock in Valkey/Redis (utils/redis-lock.mts), held only while the change runs.
 * POD_MODERATION_LIST_DISTRIBUTED_LOCK=false falls back to a lock per process.
 *
 * Owner API, under /api/dashboard/moderation-lists (the signed-in owner, ctx.meta.webId; the app routes under
 * /api/dashboard/apps/moderation/lists call the same actions for the owner an app acts for):
 *   GET    /                    my lists (without their members: memberCount)
 *   POST   /                    create { name, description?, members? }
 *   GET    /:id                 one of my lists, with its members
 *   PATCH  /:id                 change { name?, description? } (null clears the description)
 *   DELETE /:id                 delete it (its members, and its Bluesky form)
 *   POST   /:id/members         add { members: [...] } (or one member / subjectCanonicalId), up to 100 at once
 *   DELETE /:id/members         remove { members } (also POST /:id/members/remove, for clients that send no body
 *                                with a DELETE)
 *   GET    /members             ?id=<one of mine> or ?list=<any list's address>[&protocol=][&fresh=true]: its members
 *   GET    /subscriptions       my subscriptions to lists (Settings mutes and blocks naming a list)
 *   POST   /subscriptions       subscribe { list, as: mute | block }
 *   DELETE /subscriptions       leave { list, as } or { resourceUri, as } (also POST /subscriptions/remove)
 * A member is an actor URI, @user@server, an ATProto DID, a Bluesky handle, or { subjectCanonicalId,
 * subjectProtocol }; never the owner. Writes are rate-limited per user (bucket moderation_list_write).
 *
 * Applying a subscription: the Pod's own checks refuse the members of every list the owner blocks
 * (services/blocked-list-members.service.mts), and a Bluesky list blocked publicly also has the owner's listblock
 * record (the sidecar folds its members into every block check). A list muted or blocked is also applied by the apps
 * the owner uses (as Bluesky apps apply mute lists), which read its members here (GET /members, or the app route).
 */

import { randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { ControlledContainerMixin, getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { idOf, isOnActorPod, isSparqlSafeIri, sameIri, sameOrigin } from '../lib/actor-binding.mts';
import { parseHandle, resolveActorUri } from '../lib/actor-resolver.mts';
import { didOf, isAtprotoListProtocol, listUriOf } from '../lib/atproto-block-enforcement.mts';
import {
  ACTIVITYPUB_LIST_PROTOCOL,
  ATPROTO_LIST,
  ITEM_TYPE,
  ITEMS_SERVICE,
  LISTED_IN,
  LIST_MEMBER,
  LIST_TYPE,
  LISTS_PATH,
  LISTS_SERVICE,
  MEMBERS_MAX,
  MODLIST_PURPOSE,
  SUBSCRIBED_MEMBERS_MAX,
  SUBSCRIBED_PAGES_MAX,
  ModerationListInputError,
  isActivityPubListProtocol,
  isDirectChild,
  isListId,
  isPageOf,
  listDocument,
  listForOwner,
  listFromResource,
  listIdOf,
  listSummaryForOwner,
  listToResource,
  memberToItem,
  membersAnswer,
  membersInput,
  moderationListContext,
  normalizeCollectionUri,
  normalizeMember,
  parseListCollection,
  prepareListMetadata,
  protocolOfListAddress,
  refuseDirectListWrites,
  sameMember,
  sortListMembers,
  uniqueMembers
} from '../lib/moderation-lists.mts';
import type {
  ListMember,
  ListMembersAnswer,
  MemberRef,
  ModerationList,
  ModerationListMetadata
} from '../lib/moderation-lists.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';
import { sidecarBaseUrl } from '../utils/sidecar-base-url.mts';
import { providerInvitationRedis } from '../utils/provider-invitations.mts';
import { assertSafeTarget } from '../utils/oauth-http.mts';
import { RedisLockBusyError, RedisLockUnavailableError, withRedisLock } from '../utils/redis-lock.mts';
import type { LockRedis } from '../utils/redis-lock.mts';

const { MoleculerError } = moleculer.Errors;
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as { BASE_URL?: string };

const AS_ATTRIBUTED_TO = 'https://www.w3.org/ns/activitystreams#attributedTo';
const AS_PUBLISHED = 'https://www.w3.org/ns/activitystreams#published';
const AS_UPDATED = 'https://www.w3.org/ns/activitystreams#updated';
const AS_NAME = 'https://www.w3.org/ns/activitystreams#name';
const AS_SUMMARY = 'https://www.w3.org/ns/activitystreams#summary';
export const CHANGED_EVENT = 'moderation-lists.changed';
export const RATE_LIMIT_BUCKET = 'moderation_list_write';
/** Lists elsewhere read for one account (only reads that miss the cache count). */
export const READ_RATE_LIMIT_BUCKET = 'moderation_list_read';
export const LOCK_PREFIX = 'apods:moderation-list-lock:';
/** How long a refresh that fails may serve the copy already read (marked incomplete). */
const REMOTE_STALE_MS = 24 * 60 * 60 * 1000;
const REMOTE_CACHE_MAX = 500;
/** Handles resolved at once when members are added. */
const RESOLVE_CONCURRENCY = 5;
// A Bluesky handle as typed (a domain name, with or without a leading @): resolved to its DID by the sidecar.
const ATPROTO_HANDLE_RE =
  /^@?(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/iu;

type JsonObject = Record<string, unknown>;
type SparqlRow = Record<string, { value?: string } | undefined>;
interface CallOpts {
  meta?: Record<string, unknown>;
  parentCtx?: unknown;
}
interface Caller {
  call: <T = unknown>(action: string, params?: object, opts?: CallOpts) => Promise<T>;
}
interface ListsContext extends Caller {
  params: JsonObject;
  meta: Record<string, unknown> & { webId?: string };
  emit?: (event: string, payload: object) => unknown;
}
interface Logger {
  info: (message: string, detail?: unknown) => void;
  warn: (message: string, detail?: unknown) => void;
}
/** A list elsewhere, as fetched and cached. */
interface RemoteList {
  listUri: string;
  name: string | null;
  actors: string[];
  dids: string[];
  complete: boolean;
  atprotoList: string | null;
}
interface ListsThis {
  settings: {
    accept?: string;
    routePath: string;
    baseUrl: string | null;
    maxListsPerOwner: number;
    distributedLock: boolean;
    lockTtlMs: number;
    lockWaitMs: number;
    sidecarUrl: string;
    sidecarToken: string;
    atprotoSync: boolean;
    atprotoSyncDelayMs: number;
    atprotoSyncTimeoutMs: number;
    retryDelayMs: number;
    retryAttempts: number;
    remoteFetchTimeoutMs: number;
    remoteListTtlMs: number;
  };
  broker: Caller & { emit?: (event: string, payload: object) => unknown };
  logger: Logger;
  locks: Map<string, Promise<unknown>>;
  lockRedisClient: LockRedis | null;
  knownContainers: Set<string>;
  retryTimers: Set<ReturnType<typeof setTimeout>>;
  atprotoSyncs: Map<string, ReturnType<typeof setTimeout>>;
  remoteLists: Map<string, { value: RemoteList; at: number }>;
  remoteInFlight: Map<string, Promise<RemoteList>>;
  assertTarget: (url: string) => Promise<unknown>;
  actions: { getContainerUri: (params: { webId: string }, opts: { parentCtx: unknown }) => Promise<unknown> };
}
interface Methods {
  systemOpts(uri: string): CallOpts;
  localOrigin(): string | null;
  isLocal(uri: string): boolean;
  podOwnerOf(uri: string): string | null;
  requireWebId(ctx: ListsContext): string;
  rateLimit(ctx: ListsContext, webId: string): Promise<void>;
  inputError(error: unknown): never;
  lockRedis(): Promise<LockRedis>;
  withLock<T>(name: string, task: () => Promise<T>): Promise<T>;
  containerUriOf(ctx: ListsContext, service: string, webId: string): Promise<string>;
  ensureContainer(ctx: ListsContext, service: string, webId: string): Promise<string>;
  select(ctx: ListsContext, datasetOf: string, query: string): Promise<SparqlRow[]>;
  listListUris(ctx: ListsContext, ownerUri: string): Promise<string[]>;
  listSummaries(ctx: ListsContext, ownerUri: string): Promise<ModerationList[]>;
  memberCounts(
    ctx: ListsContext,
    ownerUri: string
  ): Promise<Map<string, { activitypub: number; atproto: number; newest: string | null }>>;
  isListOf(ctx: ListsContext, listUri: string, ownerUri: string): Promise<boolean>;
  readList(ctx: ListsContext, listUri: string): Promise<ModerationList | null>;
  listMembers(ctx: ListsContext, list: ModerationList): Promise<ListMember[]>;
  resolveOwnList(ctx: ListsContext, ownerUri: string, id: unknown): Promise<ModerationList>;
  listUnderLock(ctx: ListsContext, listUri: string): Promise<ModerationList>;
  writeList(ctx: ListsContext, list: ModerationList): Promise<void>;
  newResourceUri(ctx: ListsContext, containerUri: string, ownerWebId: string): Promise<string>;
  createItem(ctx: ListsContext, list: ModerationList, member: ListMember): Promise<string>;
  deleteResource(ctx: ListsContext, resourceUri: string): Promise<void>;
  resolveMembers(ctx: ListsContext, raw: unknown[]): Promise<MemberRef[]>;
  resolveMember(ctx: ListsContext, raw: unknown): Promise<MemberRef>;
  refuseOwner(refs: MemberRef[], ownerUri: string): MemberRef[];
  emitChanged(ctx: ListsContext, ownerUri: string, listUri: string, change: string): void;
  queueAtprotoSync(ownerUri: string, listUri: string): void;
  queueAction(action: string, params: Record<string, unknown>): void;
  scheduleRetry(action: string, params: Record<string, unknown>, attempt: number): void;
  atprotoSyncBody(ctx: ListsContext, ownerUri: string, listUri: string): Promise<JsonObject>;
  noteAtprotoUri(ctx: ListsContext, listUri: string, atprotoUri: string): Promise<void>;
  fetchJson(ctx: ListsContext, uri: string, asWebId: string): Promise<unknown>;
  fetchRemoteList(ctx: ListsContext, uri: string, asWebId: string): Promise<RemoteList>;
  remoteList(ctx: ListsContext, uri: string, asWebId: string, options?: { fresh?: boolean }): Promise<RemoteList>;
  localListOrNull(
    ctx: ListsContext,
    uri: string,
    asWebId: string
  ): Promise<{ list: ModerationList; members: ListMember[] } | null>;
  activityPubListMembers(
    ctx: ListsContext,
    uri: string,
    asWebId: string,
    options?: { fresh?: boolean }
  ): Promise<ListMembersAnswer>;
  atprotoListMembers(ctx: ListsContext, list: string, limit?: number): Promise<JsonObject>;
}
type Self = ListsThis & Methods;

const httpError = (message: string, code: number, type: string, data?: unknown) =>
  new MoleculerError(message, code, type, data);

const valueOf = (row: SparqlRow | undefined, name: string): string | null => {
  const value = row?.[name]?.value;
  return typeof value === 'string' && value ? value : null;
};

/** A string as a SPARQL literal (JSON's escaping is valid SPARQL string escaping for these characters). */
const literal = (value: string) => JSON.stringify(value);

/** When a list last changed: its metadata, or its newest member. */
const lastUpdateOf = (list: ModerationList, members: readonly ListMember[]): string =>
  members.reduce((latest, member) => (member.addedAt > latest ? member.addedAt : latest), list.updatedAt);

/** An error of the sidecar's members route (atproto.block-enforcement's SidecarError), as an answer of ours. */
function atprotoListError(error: unknown): Error {
  const status = Number((error as { status?: unknown; code?: unknown })?.status ?? (error as { code?: unknown })?.code);
  if (status === 404) return httpError('This Bluesky list does not exist', 404, 'LIST_NOT_FOUND');
  if (status === 400) {
    return httpError('This is not the address of a Bluesky list', 400, 'VALIDATION_ERROR', {
      field: 'subjectCanonicalId'
    });
  }
  return httpError('The Bluesky list cannot be read right now, try again later', 502, 'LIST_UNAVAILABLE', {
    retryable: true
  });
}

export const ModerationListsService = {
  name: LISTS_SERVICE,
  mixins: [ControlledContainerMixin],
  settings: {
    path: LISTS_PATH,
    acceptedTypes: [LIST_TYPE],
    excludeFromMirror: true,
    // The container listing is the owner's only; each list gets anonymous read when it is made (lists are public).
    permissions: {},
    newResourcesPermissions: {},
    // Made on first use (middlewares/pod-container-bootstrap.mts skips it at sign-up).
    createOnFirstUse: true,
    routePath: '/api/dashboard/moderation-lists',
    baseUrl: CONFIG.BASE_URL || null,
    maxListsPerOwner: Math.max(1, Number.parseInt(process.env.POD_MODERATION_LISTS_MAX || '', 10) || 100),
    distributedLock: process.env.POD_MODERATION_LIST_DISTRIBUTED_LOCK !== 'false',
    lockTtlMs: 30_000,
    lockWaitMs: 10_000,
    sidecarUrl: sidecarBaseUrl(process.env, [
      'MODERATION_LISTS_SIDECAR_URL',
      'STARTER_PACKS_SIDECAR_URL',
      'FOLLOWED_TAGS_SIDECAR_URL'
    ]),
    sidecarToken: process.env.SIDECAR_TOKEN || '',
    // The Bluesky form of a list in the owner's own repo, written by the sidecar. Off: POD_MODERATION_LIST_ATPROTO=false.
    atprotoSync: process.env.POD_MODERATION_LIST_ATPROTO !== 'false',
    atprotoSyncDelayMs: 3_000,
    // A first sync of a long list can look up many bridged accounts.
    atprotoSyncTimeoutMs: 90_000,
    retryDelayMs: 15_000,
    retryAttempts: 6,
    remoteFetchTimeoutMs: 10_000,
    // How long a list elsewhere (ActivityPub) is kept before it is read again (the sidecar keeps Bluesky lists 15
    // minutes too).
    remoteListTtlMs:
      Number.parseInt(process.env.POD_MODERATION_LIST_REFRESH_MS || '', 10) > 0
        ? Number.parseInt(process.env.POD_MODERATION_LIST_REFRESH_MS || '', 10)
        : 15 * 60 * 1000
  },
  dependencies: ['api', 'triplestore'],
  created(this: Self) {
    this.locks = new Map();
    this.lockRedisClient = null;
    this.knownContainers = new Set();
    this.retryTimers = new Set();
    this.atprotoSyncs = new Map();
    this.remoteLists = new Map();
    this.remoteInFlight = new Map();
    this.assertTarget = (url: string) => assertSafeTarget(url, false);
  },
  stopped(this: Self) {
    for (const timer of this.retryTimers) clearTimeout(timer);
    this.retryTimers.clear();
    for (const timer of this.atprotoSyncs.values()) clearTimeout(timer);
    this.atprotoSyncs.clear();
  },
  async started(this: Self) {
    const action = (name: string) => `${LISTS_SERVICE}.${name}`;
    await this.broker.call('api.addRoute', {
      route: {
        name: 'moderation-lists-api',
        // (The action names avoid the container's own: create, get, put, patch, delete and the like.)
        path: this.settings.routePath,
        authorization: true,
        authentication: true,
        bodyParsers: { json: { strict: true, limit: '64kb' } },
        aliases: {
          'GET /': action('listMine'),
          'POST /': action('createList'),
          // Before /:id. Any list's members; and the owner's subscriptions, which are Settings entries
          // (user-settings-api, which serves the app routes of both too).
          'GET /members': action('membersOfList'),
          'GET /subscriptions': 'user-settings-api.listModerationListSubscriptions',
          'POST /subscriptions': 'user-settings-api.subscribeModerationList',
          'DELETE /subscriptions': 'user-settings-api.unsubscribeModerationList',
          'POST /subscriptions/remove': 'user-settings-api.unsubscribeModerationList',
          'GET /:id': action('getMine'),
          'PATCH /:id': action('updateList'),
          'DELETE /:id': action('removeList'),
          'POST /:id/members': action('addMembersToList'),
          'DELETE /:id/members': action('removeMembersFromList'),
          'POST /:id/members/remove': action('removeMembersFromList')
        }
      },
      toBottom: false
    });
  },

  actions: {
    /**
     * A GET of a list (LDP API): to anyone, the owner included, the public Collection (lib/moderation-lists.mts
     * listDocument), built from the members when served. System gets the stored resource.
     */
    get: {
      async handler(this: Self, ctx: ListsContext) {
        const reader = (ctx.params.webId || ctx.meta.webId || 'anon') as string;
        const { jsonContext: _ignored, ...params } = ctx.params;
        if (reader === 'system') {
          return ctx.call('ldp.resource.get', {
            accept: this.settings.accept,
            ...params,
            jsonContext: _ignored || moderationListContext()
          });
        }
        // Read with the reader's rights first (a list that lost its public read is no one else's to read).
        const resource = await ctx.call<JsonObject>('ldp.resource.get', {
          ...params,
          accept: MIME_TYPES.JSON,
          jsonContext: moderationListContext()
        });
        ctx.meta.$responseType = MIME_TYPES.JSON;
        const resourceUri = (params.resourceUri as string) || idOf(resource) || '';
        const list = listFromResource(resource);
        const owner = this.podOwnerOf(resourceUri);
        if (!list || !owner || !sameIri(list.owner, owner) || !(await this.isListOf(ctx, resourceUri, owner))) {
          throw httpError('Not found', 404, 'NOT_FOUND');
        }
        // The owner as this provider names it (never the stored value) goes into the members query.
        list.owner = owner;
        list.uri = resourceUri;
        const members = await this.listMembers(ctx, list);
        return listDocument({ ...list, updatedAt: lastUpdateOf(list, members) }, members);
      }
    },

    listMine: {
      async handler(this: Self, ctx: ListsContext) {
        const webId = this.requireWebId(ctx);
        // Two queries whatever the number of lists: their metadata, and their members counted per list.
        const [lists, counts] = await Promise.all([this.listSummaries(ctx, webId), this.memberCounts(ctx, webId)]);
        lists.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
        const data = lists.map(list => {
          const count = counts.get(list.uri!) || { activitypub: 0, atproto: 0, newest: null };
          const updatedAt = count.newest && count.newest > list.updatedAt ? count.newest : list.updatedAt;
          return listSummaryForOwner({ ...list, updatedAt }, count);
        });
        return { data };
      }
    },

    getMine: {
      async handler(this: Self, ctx: ListsContext) {
        const webId = this.requireWebId(ctx);
        const list = await this.resolveOwnList(ctx, webId, ctx.params.id);
        const members = await this.listMembers(ctx, list);
        return { data: listForOwner({ ...list, updatedAt: lastUpdateOf(list, members) }, members) };
      }
    },

    createList: {
      async handler(this: Self, ctx: ListsContext) {
        const webId = this.requireWebId(ctx);
        let metadata: Partial<ModerationListMetadata>;
        let raw: unknown[] = [];
        try {
          metadata = prepareListMetadata(ctx.params, { allowedExtra: ['members'] });
          if (ctx.params.members !== undefined && ctx.params.members !== null) {
            raw = membersInput({ members: ctx.params.members });
          }
        } catch (error) {
          this.inputError(error);
        }
        await this.rateLimit(ctx, webId);
        const refs = this.refuseOwner(await this.resolveMembers(ctx, raw), webId);

        // One creation at a time per owner, so that two cannot both pass the limit.
        return this.withLock(`owner:${webId}`, async () => {
          const existing = await this.listListUris(ctx, webId);
          if (existing.length >= this.settings.maxListsPerOwner) {
            throw httpError(
              `You can have up to ${this.settings.maxListsPerOwner} moderation lists`,
              422,
              'MODERATION_LIST_LIMIT_REACHED'
            );
          }
          const containerUri = await this.ensureContainer(ctx, LISTS_SERVICE, webId);
          const listUri = await this.newResourceUri(ctx, containerUri, webId);
          const now = new Date().toISOString();
          const list: ModerationList = {
            ...(metadata! as ModerationListMetadata),
            uri: listUri,
            owner: webId,
            atprotoUri: null,
            createdAt: now,
            updatedAt: now
          };
          return this.withLock(`list:${listUri}`, async () => {
            const members: ListMember[] = [];
            try {
              await ctx.call(
                'ldp.container.post',
                {
                  containerUri,
                  resource: listToResource({ ...list, uri: null }),
                  contentType: MIME_TYPES.JSON,
                  webId: 'system',
                  forcedResourceUri: listUri
                },
                this.systemOpts(webId)
              );
              // Public, as Bluesky lists are: anyone may read it (its items stay private).
              await ctx.call(
                'webacl.resource.addRights',
                { resourceUri: listUri, additionalRights: { anon: { read: true } }, webId: 'system' },
                this.systemOpts(listUri)
              );
              for (const ref of refs) {
                const member: ListMember = { ...ref, itemUri: null, addedAt: now };
                member.itemUri = await this.createItem(ctx, list, member);
                members.push(member);
              }
            } catch (error) {
              for (const member of members) {
                if (member.itemUri) await this.deleteResource(ctx, member.itemUri).catch(() => undefined);
              }
              await this.deleteResource(ctx, listUri).catch(() => undefined);
              throw error;
            }
            this.emitChanged(ctx, webId, listUri, 'created');
            return { data: listForOwner(list, members) };
          });
        });
      }
    },

    updateList: {
      async handler(this: Self, ctx: ListsContext) {
        const webId = this.requireWebId(ctx);
        let changes: Partial<ModerationListMetadata>;
        try {
          changes = prepareListMetadata(ctx.params, { partial: true, allowedExtra: ['id'] });
        } catch (error) {
          this.inputError(error);
        }
        await this.rateLimit(ctx, webId);
        const found = await this.resolveOwnList(ctx, webId, ctx.params.id);
        return this.withLock(`list:${found.uri}`, async () => {
          const list = await this.listUnderLock(ctx, found.uri!);
          Object.assign(list, changes!, { updatedAt: new Date().toISOString() });
          await this.writeList(ctx, list);
          const members = await this.listMembers(ctx, list);
          this.emitChanged(ctx, webId, list.uri!, 'updated');
          return { data: listForOwner(list, members) };
        });
      }
    },

    removeList: {
      async handler(this: Self, ctx: ListsContext) {
        const webId = this.requireWebId(ctx);
        await this.rateLimit(ctx, webId);
        const found = await this.resolveOwnList(ctx, webId, ctx.params.id);
        return this.withLock(`list:${found.uri}`, async () => {
          const list = await this.listUnderLock(ctx, found.uri!);
          const members = await this.listMembers(ctx, list);
          // The list first (it is gone for every reader at once), then its items.
          await ctx.call('ldp.resource.delete', { resourceUri: list.uri, webId: 'system' }, this.systemOpts(webId));
          for (const member of members) {
            if (!member.itemUri) continue;
            await this.deleteResource(ctx, member.itemUri).catch(error =>
              this.logger.warn('[moderation-lists] could not delete an item of a deleted list', {
                listUri: list.uri,
                error: (error as Error)?.message
              })
            );
          }
          this.emitChanged(ctx, webId, list.uri!, 'deleted');
          // The owner's own mute or block of the list goes with it (best effort: an entry left names a list gone).
          await ctx.call('user-settings-api.forgetListSubscriptions', { webId, listUri: list.uri }).catch(error =>
            this.logger.warn('[moderation-lists] could not remove the subscriptions to a deleted list', {
              listUri: list.uri,
              error: (error as Error)?.message
            })
          );
          return { deleted: true, id: listIdOf(list.uri!) };
        });
      }
    },

    addMembersToList: {
      async handler(this: Self, ctx: ListsContext) {
        const webId = this.requireWebId(ctx);
        let raw: unknown[];
        try {
          raw = membersInput(ctx.params);
        } catch (error) {
          this.inputError(error);
        }
        await this.rateLimit(ctx, webId);
        const refs = this.refuseOwner(await this.resolveMembers(ctx, raw!), webId);
        const found = await this.resolveOwnList(ctx, webId, ctx.params.id);
        return this.withLock(`list:${found.uri}`, async () => {
          const list = await this.listUnderLock(ctx, found.uri!);
          const members = await this.listMembers(ctx, list);
          const fresh = refs.filter(
            ref => !members.some(m => sameMember(m.subjectCanonicalId, ref.subjectCanonicalId))
          );
          if (members.length + fresh.length > MEMBERS_MAX) {
            throw httpError(`A moderation list can have up to ${MEMBERS_MAX} members`, 422, 'MODERATION_LIST_FULL', {
              memberCount: members.length,
              max: MEMBERS_MAX
            });
          }
          const now = new Date().toISOString();
          const added: ListMember[] = [];
          try {
            for (const ref of fresh) {
              const member: ListMember = { ...ref, itemUri: null, addedAt: now };
              member.itemUri = await this.createItem(ctx, list, member);
              added.push(member);
            }
          } finally {
            // What was added stays (each item is a member on its own): the list's other forms follow it.
            if (added.length > 0) this.emitChanged(ctx, webId, list.uri!, 'members');
          }
          const all = [...members, ...added];
          const results = refs.map(ref => ({
            ...ref,
            result: added.some(m => sameMember(m.subjectCanonicalId, ref.subjectCanonicalId))
              ? 'added'
              : 'already_member'
          }));
          return { data: listForOwner({ ...list, updatedAt: lastUpdateOf(list, all) }, all), members: results };
        });
      }
    },

    removeMembersFromList: {
      async handler(this: Self, ctx: ListsContext) {
        const webId = this.requireWebId(ctx);
        let raw: unknown[];
        try {
          const query = (ctx.meta.$query || {}) as JsonObject;
          raw = membersInput(ctx.params.members === undefined && query.member ? { member: query.member } : ctx.params);
        } catch (error) {
          this.inputError(error);
        }
        await this.rateLimit(ctx, webId);
        const refs = await this.resolveMembers(ctx, raw!);
        const found = await this.resolveOwnList(ctx, webId, ctx.params.id);
        return this.withLock(`list:${found.uri}`, async () => {
          const list = await this.listUnderLock(ctx, found.uri!);
          let members = await this.listMembers(ctx, list);
          const removed: ListMember[] = [];
          const results = [];
          try {
            for (const ref of refs) {
              const member = members.find(m => sameMember(m.subjectCanonicalId, ref.subjectCanonicalId));
              if (!member) {
                results.push({ ...ref, result: 'not_member' });
                continue;
              }
              if (member.itemUri) await this.deleteResource(ctx, member.itemUri);
              removed.push(member);
              results.push({ ...ref, result: 'removed' });
            }
          } finally {
            if (removed.length > 0) this.emitChanged(ctx, webId, list.uri!, 'members');
          }
          members = members.filter(member => !removed.includes(member));
          return { data: listForOwner(list, members), members: results };
        });
      }
    },

    /**
     * The members of a list, for the owner (or an app, through the app routes) to apply a subscription or look at a
     * list before subscribing: one of the owner's own (`id`), or any list by its address (`list`: an at:// URI, a
     * bsky.app list link or the https address of an ActivityPub Collection; `protocol` is optional and must match).
     * Answers { data: { listUri, name, protocol, members: [{ subjectCanonicalId, subjectProtocol }], complete } }.
     */
    membersOfList: {
      async handler(this: Self, ctx: ListsContext) {
        const webId = this.requireWebId(ctx);
        if (ctx.params.id !== undefined && ctx.params.id !== null && ctx.params.id !== '') {
          const list = await this.resolveOwnList(ctx, webId, ctx.params.id);
          const members = await this.listMembers(ctx, list);
          return {
            data: membersAnswer({
              listUri: list.uri!,
              name: list.name,
              protocol: ACTIVITYPUB_LIST_PROTOCOL,
              actors: members.filter(m => m.subjectProtocol === 'activitypub').map(m => m.subjectCanonicalId),
              dids: members.filter(m => m.subjectProtocol === 'atproto').map(m => m.subjectCanonicalId),
              complete: true
            })
          };
        }
        const address = typeof ctx.params.list === 'string' ? ctx.params.list.trim() : '';
        const protocol = protocolOfListAddress(address);
        if (!protocol) {
          throw httpError('list (or id) is required: the address of a list', 400, 'VALIDATION_ERROR', {
            field: 'list'
          });
        }
        const named = ctx.params.protocol;
        if (typeof named === 'string' && named.trim() && named.trim().toLowerCase() !== protocol) {
          throw httpError(`${address} is not a list of ${named}`, 400, 'VALIDATION_ERROR', { field: 'protocol' });
        }
        const fresh = ctx.params.fresh === true || ctx.params.fresh === 'true';
        const data = await ctx.call<ListMembersAnswer>(`${LISTS_SERVICE}.membersOf`, {
          ownerWebId: webId,
          protocol,
          uri: address,
          fresh
        });
        return { data };
      }
    },

    /**
     * Internal: the members of the list a subscription names, for an app (or Settings) to apply it as a mute or a
     * block: { listUri, name, protocol, members: [{ subjectCanonicalId, subjectProtocol }], complete }.
     * `ownerWebId` is the subscriber (who reads a list elsewhere, signed, and whose read limit counts).
     */
    membersOf: {
      visibility: 'public',
      params: {
        ownerWebId: { type: 'string', min: 1 },
        protocol: { type: 'string', min: 1 },
        uri: { type: 'string', min: 1 },
        fresh: { type: 'boolean', optional: true }
      },
      async handler(this: Self, ctx: ListsContext) {
        const ownerWebId = ctx.params.ownerWebId as string;
        const protocol = ctx.params.protocol as string;
        const uri = ctx.params.uri as string;
        if (isAtprotoListProtocol(protocol)) {
          const answer = await this.atprotoListMembers(ctx, uri);
          return membersAnswer({
            listUri: listUriOf(answer.listUri) || uri,
            name: typeof answer.name === 'string' ? answer.name : null,
            protocol: 'atproto-list',
            actors: [],
            // Only moderation lists have members (the sidecar answers none for any other list).
            dids:
              answer.purpose === MODLIST_PURPOSE && Array.isArray(answer.members)
                ? (answer.members as unknown[]).map(didOf).filter((did): did is string => Boolean(did))
                : [],
            complete: answer.complete === true
          });
        }
        if (isActivityPubListProtocol(protocol)) {
          return this.activityPubListMembers(ctx, uri, ownerWebId, { fresh: ctx.params.fresh === true });
        }
        throw httpError('This entry is not a list subscription', 400, 'VALIDATION_ERROR', { field: 'resourceUri' });
      }
    },

    /**
     * Internal (user-settings-api, when a list subscription is added to Settings): checks that the list can be
     * subscribed to and names it. A Bluesky list must be a moderation list; an ActivityPub list must be a
     * Collection (a list of this provider must be one of its moderation lists). Answers { listUri, name,
     * memberCount, complete }; a list that cannot be subscribed to is refused (400, 404, 502), never stored.
     */
    resolveSubscription: {
      visibility: 'public',
      params: {
        ownerWebId: { type: 'string', min: 1 },
        protocol: { type: 'string', min: 1 },
        uri: { type: 'string', min: 1 }
      },
      async handler(this: Self, ctx: ListsContext) {
        const ownerWebId = ctx.params.ownerWebId as string;
        const protocol = ctx.params.protocol as string;
        if (isAtprotoListProtocol(protocol)) {
          const answer = await this.atprotoListMembers(ctx, ctx.params.uri as string, 1);
          if (answer.purpose !== MODLIST_PURPOSE) {
            throw httpError('Only Bluesky moderation lists can be muted or blocked', 400, 'NOT_A_MODERATION_LIST');
          }
          const listUri = listUriOf(answer.listUri);
          if (!listUri) throw atprotoListError({ status: 502 });
          return {
            listUri,
            name: typeof answer.name === 'string' ? answer.name.slice(0, 200) : null,
            memberCount: Number(answer.memberCount) || 0,
            complete: answer.complete === true
          };
        }
        if (!isActivityPubListProtocol(protocol)) {
          throw httpError('This entry is not a list subscription', 400, 'VALIDATION_ERROR');
        }
        const uri = normalizeCollectionUri(ctx.params.uri, this.localOrigin());
        if (!uri) {
          throw httpError('subjectCanonicalId must be the https address of a list', 400, 'VALIDATION_ERROR', {
            field: 'subjectCanonicalId'
          });
        }
        const answer = await this.activityPubListMembers(ctx, uri, ownerWebId);
        return {
          listUri: answer.listUri,
          name: answer.name,
          memberCount: answer.members.length,
          complete: answer.complete
        };
      }
    },

    /**
     * Writes a list's Bluesky form (an app.bsky.graph.list, purpose modlist, and its listitems, in the owner's own
     * repo), or removes it, through the sidecar. Retried when the sidecar or the repo cannot be reached; a request
     * the sidecar refuses as malformed is logged and not retried.
     */
    syncListToAtproto: {
      visibility: 'protected',
      params: {
        ownerUri: { type: 'string', min: 1 },
        listUri: { type: 'string', min: 1 },
        attempt: { type: 'number', optional: true }
      },
      async handler(this: Self, ctx: ListsContext) {
        const ownerUri = ctx.params.ownerUri as string;
        const listUri = ctx.params.listUri as string;
        const attempt = Number(ctx.params.attempt) || 0;
        if (!this.settings.atprotoSync || !this.isLocal(ownerUri) || !isSparqlSafeIri(listUri)) {
          return { state: 'skipped' };
        }
        const { sidecarUrl, sidecarToken, atprotoSyncTimeoutMs } = this.settings;
        if (!sidecarUrl || !sidecarToken) return { state: 'skipped', reason: 'no sidecar token' };
        const retry = (reason: string) => {
          this.logger.warn('[moderation-lists] writing a list to ATProto will run again', { listUri, attempt, reason });
          this.scheduleRetry(`${LISTS_SERVICE}.syncListToAtproto`, { ownerUri, listUri }, attempt + 1);
          return { state: 'retry' };
        };
        // One sync of a list at a time, on every cell: the list is read and sent under the same lock, so an older
        // read can never be sent after a newer one (a deleted list stays removed). A busy lock runs it later.
        let outcome: { state: string; reason?: unknown; listUri?: unknown } | { retry: string };
        try {
          outcome = await withRedisLock(
            () => this.lockRedis(),
            `atproto-sync:${listUri}`,
            async () => {
              let body: JsonObject;
              try {
                body = await this.atprotoSyncBody(ctx, ownerUri, listUri);
              } catch (error) {
                return { retry: (error as Error)?.message || 'list unreadable' };
              }
              let response: Response;
              try {
                response = await fetch(`${sidecarUrl}/internal/moderation-lists/atproto`, {
                  method: 'PUT',
                  headers: { 'content-type': 'application/json', authorization: `Bearer ${sidecarToken}` },
                  body: JSON.stringify(body),
                  signal: AbortSignal.timeout(atprotoSyncTimeoutMs)
                });
              } catch (error) {
                return { retry: (error as Error)?.message || 'request failed' };
              }
              if (response.status === 400 || response.status === 401) {
                this.logger.warn('[moderation-lists] the sidecar refused a list for ATProto', {
                  listUri,
                  status: response.status
                });
                return { state: 'refused' };
              }
              if (!response.ok) return { retry: `sidecar answered ${response.status}` };
              const answer = (await response.json().catch(() => ({}))) as JsonObject;
              return {
                state: typeof answer.state === 'string' ? answer.state : 'unknown',
                reason: answer.reason,
                listUri: answer.listUri
              };
            },
            { ttlMs: atprotoSyncTimeoutMs + 30_000, waitMs: this.settings.lockWaitMs, prefix: LOCK_PREFIX }
          );
        } catch (error) {
          if (error instanceof RedisLockBusyError || error instanceof RedisLockUnavailableError) {
            return retry(
              error instanceof RedisLockBusyError ? 'another sync of the list is running' : 'lock store down'
            );
          }
          throw error;
        }
        if ('retry' in outcome) return retry(outcome.retry);
        const atprotoUri = listUriOf(outcome.listUri);
        if (outcome.state === 'published' && atprotoUri) {
          await this.noteAtprotoUri(ctx, listUri, atprotoUri).catch(error =>
            this.logger.warn('[moderation-lists] could not keep the Bluesky address of a list', {
              listUri,
              error: (error as Error)?.message
            })
          );
        }
        return { state: outcome.state, ...(outcome.reason ? { reason: outcome.reason } : {}) };
      }
    },

    ...refuseDirectListWrites()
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

    /** The WebID of the Pod a URI of this provider is in (<base><username>), or null. */
    podOwnerOf(this: Self, uri: string) {
      const base = this.settings.baseUrl;
      if (!base || !this.isLocal(uri)) return null;
      const root = base.endsWith('/') ? base : `${base}/`;
      if (!uri.startsWith(root)) return null;
      const username = uri.slice(root.length).split('/')[0];
      return username ? `${root}${username}` : null;
    },

    /**
     * The owner a change is for: the signed-in owner (ctx.meta.webId), a WebID of a Pod of this provider. An app
     * acting for an owner (impersonatedUser) comes through the app routes (/api/dashboard/apps/moderation/lists,
     * services/dashboard/user-settings-api.service.mts), which check its rights and call here as the owner.
     */
    requireWebId(this: Self, ctx: ListsContext) {
      const webId = ctx.meta.webId;
      if (
        !webId ||
        webId === 'anon' ||
        webId === 'system' ||
        !isSparqlSafeIri(webId) ||
        !this.isLocal(webId) ||
        this.podOwnerOf(webId) !== webId
      ) {
        throw httpError('Unauthorized', 401, 'UNAUTHORIZED');
      }
      const impersonated = typeof ctx.meta.impersonatedUser === 'string' ? ctx.meta.impersonatedUser.trim() : '';
      if (impersonated && impersonated !== webId) {
        throw httpError(
          'Apps change moderation lists through /api/dashboard/apps/moderation/lists',
          403,
          'APP_CONSENT_REQUIRED'
        );
      }
      return webId;
    },

    async rateLimit(this: Self, ctx: ListsContext, webId: string) {
      await enforceUserRateLimit(ctx, RATE_LIMIT_BUCKET, webId, this.logger);
    },

    inputError(error: unknown): never {
      if (error instanceof ModerationListInputError) {
        throw httpError(error.message, 400, 'VALIDATION_ERROR', { field: error.field });
      }
      throw error;
    },

    lockRedis(this: Self) {
      return this.lockRedisClient ? Promise.resolve(this.lockRedisClient) : providerInvitationRedis();
    },

    /**
     * Runs `task` holding the lock `name`: one at a time on this node (a queue), and one at a time across the
     * provider's cells (Valkey/Redis). Refused (409) when another holder keeps it past lockWaitMs, and (503) when
     * the lock store cannot be reached: a change is not made without it.
     */
    async withLock<T>(this: Self, name: string, task: () => Promise<T>): Promise<T> {
      const guarded = this.settings.distributedLock
        ? () =>
            withRedisLock(() => this.lockRedis(), name, task, {
              ttlMs: this.settings.lockTtlMs,
              waitMs: this.settings.lockWaitMs,
              prefix: LOCK_PREFIX
            }).catch(error => {
              if (error instanceof RedisLockBusyError) {
                throw httpError('This list is being changed, try again in a moment', 409, 'MODERATION_LIST_BUSY');
              }
              if (error instanceof RedisLockUnavailableError) {
                this.logger.warn('[moderation-lists] lock store unavailable', { error: error.message });
                throw httpError(
                  'Moderation lists are unavailable right now, try again shortly',
                  503,
                  'MODERATION_LIST_LOCK',
                  {
                    retryable: true
                  }
                );
              }
              throw error;
            })
        : task;
      const previous = this.locks.get(name) || Promise.resolve();
      const run = previous.catch(() => undefined).then(guarded);
      const tail = run.catch(() => undefined);
      this.locks.set(name, tail);
      try {
        return await run;
      } finally {
        if (this.locks.get(name) === tail) this.locks.delete(name);
      }
    },

    async containerUriOf(this: Self, ctx: ListsContext, service: string, webId: string) {
      const containerUri =
        service === LISTS_SERVICE
          ? await this.actions.getContainerUri({ webId }, { parentCtx: ctx })
          : await ctx.call(`${service}.getContainerUri`, { webId });
      if (typeof containerUri !== 'string' || !isSparqlSafeIri(containerUri) || !isOnActorPod(containerUri, webId)) {
        throw httpError('The moderation list storage is unavailable', 503, 'MODERATION_LIST_STORE');
      }
      return containerUri.endsWith('/') ? containerUri : `${containerUri}/`;
    },

    /** The container of `service` in `webId`'s Pod, made the first time it is needed. */
    async ensureContainer(this: Self, ctx: ListsContext, service: string, webId: string) {
      const containerUri = await this.containerUriOf(ctx, service, webId);
      if (this.knownContainers.has(containerUri)) return containerUri;
      const opts = this.systemOpts(webId);
      if (!(await ctx.call('ldp.container.exist', { containerUri }, opts))) {
        await ctx.call('ldp.container.createAndAttach', { containerUri, webId }, opts);
      }
      this.knownContainers.add(containerUri);
      return containerUri;
    },

    async select(this: Self, ctx: ListsContext, datasetOf: string, query: string) {
      const rows = await ctx.call<SparqlRow[]>(
        'triplestore.query',
        { query, accept: MIME_TYPES.JSON, dataset: getDatasetFromUri(datasetOf), webId: 'system' },
        this.systemOpts(datasetOf)
      );
      return Array.isArray(rows) ? rows : [];
    },

    /** The owner's lists: ModerationLists that are direct children of their lists container (by type and URI). */
    async listListUris(this: Self, ctx: ListsContext, ownerUri: string) {
      const containerUri = await this.containerUriOf(ctx, LISTS_SERVICE, ownerUri);
      const rows = await this.select(
        ctx,
        ownerUri,
        `# moderation-lists:lists
        SELECT DISTINCT ?list WHERE {
          ?list a <${LIST_TYPE}> .
          FILTER(STRSTARTS(STR(?list), ${literal(containerUri)}))
        }`
      );
      return rows
        .map(row => valueOf(row, 'list'))
        .filter((uri): uri is string => Boolean(uri) && isDirectChild(uri, containerUri));
    },

    /**
     * The owner's lists with their metadata, in one query (for listMine): ModerationLists that are direct children
     * of the owner's lists container and are the owner's.
     */
    async listSummaries(this: Self, ctx: ListsContext, ownerUri: string) {
      const containerUri = await this.containerUriOf(ctx, LISTS_SERVICE, ownerUri);
      const rows = await this.select(
        ctx,
        ownerUri,
        `# moderation-lists:summaries
        SELECT ?list ?name ?summary ?published ?updated ?atprotoList WHERE {
          ?list a <${LIST_TYPE}> ;
            <${AS_ATTRIBUTED_TO}> <${ownerUri}> .
          OPTIONAL { ?list <${AS_NAME}> ?name . }
          OPTIONAL { ?list <${AS_SUMMARY}> ?summary . }
          OPTIONAL { ?list <${AS_PUBLISHED}> ?published . }
          OPTIONAL { ?list <${AS_UPDATED}> ?updated . }
          OPTIONAL { ?list <${ATPROTO_LIST}> ?atprotoList . }
          FILTER(STRSTARTS(STR(?list), ${literal(containerUri)}))
        }`
      );
      const lists = new Map<string, ModerationList>();
      for (const row of rows) {
        const uri = valueOf(row, 'list');
        if (!uri || lists.has(uri) || !isDirectChild(uri, containerUri)) continue;
        const published = valueOf(row, 'published') || '';
        lists.set(uri, {
          uri,
          owner: ownerUri,
          name: valueOf(row, 'name') || '',
          description: valueOf(row, 'summary'),
          atprotoUri: listUriOf(valueOf(row, 'atprotoList')),
          createdAt: published,
          updatedAt: valueOf(row, 'updated') || published
        });
      }
      return [...lists.values()];
    },

    /** The members of each of the owner's lists, counted per protocol, and the newest addition, in one query. */
    async memberCounts(this: Self, ctx: ListsContext, ownerUri: string) {
      const containerUri = await this.containerUriOf(ctx, ITEMS_SERVICE, ownerUri);
      const rows = await this.select(
        ctx,
        ownerUri,
        `# moderation-lists:counts
        SELECT ?list ?isDid (COUNT(DISTINCT ?member) AS ?count) (MAX(?published) AS ?newest) WHERE {
          ?item a <${ITEM_TYPE}> ;
            <${LISTED_IN}> ?list ;
            <${AS_ATTRIBUTED_TO}> <${ownerUri}> ;
            <${LIST_MEMBER}> ?member .
          OPTIONAL { ?item <${AS_PUBLISHED}> ?published . }
          FILTER(STRSTARTS(STR(?item), ${literal(containerUri)}))
          BIND(STRSTARTS(STR(?member), "did:") AS ?isDid)
        }
        GROUP BY ?list ?isDid`
      );
      const counts = new Map<string, { activitypub: number; atproto: number; newest: string | null }>();
      for (const row of rows) {
        const list = valueOf(row, 'list');
        const count = Number(valueOf(row, 'count'));
        if (!list || !Number.isFinite(count) || count < 0) continue;
        const entry = counts.get(list) || { activitypub: 0, atproto: 0, newest: null };
        if (valueOf(row, 'isDid') === 'true') entry.atproto += count;
        else entry.activitypub += count;
        const newest = valueOf(row, 'newest');
        if (newest && (!entry.newest || newest > entry.newest)) entry.newest = newest;
        counts.set(list, entry);
      }
      return counts;
    },

    /** Whether `listUri` is a direct child of `ownerUri`'s lists container (so made by this service). */
    async isListOf(this: Self, ctx: ListsContext, listUri: string, ownerUri: string) {
      if (!isSparqlSafeIri(listUri) || !this.isLocal(listUri) || !sameIri(this.podOwnerOf(listUri), ownerUri)) {
        return false;
      }
      return isDirectChild(listUri, await this.containerUriOf(ctx, LISTS_SERVICE, ownerUri));
    },

    /**
     * A list of this provider, or null: its URI must be a direct child of the lists container of the Pod it is in,
     * the resource a ModerationList, and its owner the owner of that Pod.
     */
    async readList(this: Self, ctx: ListsContext, listUri: string) {
      const owner = this.podOwnerOf(listUri);
      if (!owner || !(await this.isListOf(ctx, listUri, owner))) return null;
      try {
        const resource = await ctx.call<JsonObject>(
          'ldp.resource.get',
          { resourceUri: listUri, accept: MIME_TYPES.JSON, jsonContext: moderationListContext(), webId: 'system' },
          this.systemOpts(listUri)
        );
        const list = listFromResource(resource);
        if (!list || !sameIri(list.owner, owner)) return null;
        list.uri = listUri;
        return list;
      } catch (error) {
        if ((error as { code?: number })?.code === 404) return null;
        throw error;
      }
    },

    /**
     * The members of a list: its items that are direct children of the owner's items container and name this list
     * and owner (one query). One item per account (the first added, if there were ever two).
     */
    async listMembers(this: Self, ctx: ListsContext, list: ModerationList) {
      const containerUri = await this.containerUriOf(ctx, ITEMS_SERVICE, list.owner);
      const rows = await this.select(
        ctx,
        list.owner,
        `# moderation-lists:items
        SELECT ?item ?member ?published WHERE {
          ?item a <${ITEM_TYPE}> ;
            <${LISTED_IN}> <${list.uri}> ;
            <${AS_ATTRIBUTED_TO}> <${list.owner}> ;
            <${LIST_MEMBER}> ?member .
          OPTIONAL { ?item <${AS_PUBLISHED}> ?published . }
          FILTER(STRSTARTS(STR(?item), ${literal(containerUri)}))
        }`
      );
      const members: ListMember[] = [];
      const seenItems = new Set<string>();
      for (const row of rows) {
        const itemUri = valueOf(row, 'item');
        const id = valueOf(row, 'member');
        if (!itemUri || !id || seenItems.has(itemUri) || !isDirectChild(itemUri, containerUri)) continue;
        seenItems.add(itemUri);
        let ref: MemberRef;
        try {
          ref = normalizeMember(id, this.localOrigin());
        } catch {
          continue;
        }
        members.push({ ...ref, itemUri, addedAt: valueOf(row, 'published') || '' });
      }
      sortListMembers(members);
      return uniqueMembers(members);
    },

    /** The owner's own list with this id, or 404 (also for anyone else's list). */
    async resolveOwnList(this: Self, ctx: ListsContext, ownerUri: string, id: unknown) {
      if (!isListId(id)) throw httpError('Not found', 404, 'NOT_FOUND');
      const containerUri = await this.containerUriOf(ctx, LISTS_SERVICE, ownerUri);
      const list = await this.readList(ctx, `${containerUri}${id}`);
      if (!list || !sameIri(list.owner, ownerUri)) throw httpError('Not found', 404, 'NOT_FOUND');
      return list;
    },

    /** The list as stored now, read after its lock is taken (a deletion that held the lock first: 404). */
    async listUnderLock(this: Self, ctx: ListsContext, listUri: string) {
      const list = await this.readList(ctx, listUri);
      if (!list) throw httpError('Not found', 404, 'NOT_FOUND');
      return list;
    },

    /** The list's own resource (metadata only): SemApps writes the triples that changed. */
    async writeList(this: Self, ctx: ListsContext, list: ModerationList) {
      await ctx.call(
        'ldp.resource.put',
        { resource: listToResource(list), contentType: MIME_TYPES.JSON, webId: 'system' },
        this.systemOpts(list.owner)
      );
    },

    /**
     * A free URI directly inside `containerUri` (the provider runs with resourcesWithContainerPath: false, so a
     * generated id would sit at the storage root; lists and items must live in their own containers).
     */
    async newResourceUri(this: Self, ctx: ListsContext, containerUri: string, ownerWebId: string) {
      const container = containerUri.endsWith('/') ? containerUri : `${containerUri}/`;
      for (let attempt = 0; attempt < 3; attempt += 1) {
        const uri = `${container}${randomUUID()}`;
        const taken = await ctx.call<boolean>(
          'ldp.resource.exist',
          { resourceUri: uri, webId: 'system' },
          this.systemOpts(ownerWebId)
        );
        if (!taken && isDirectChild(uri, containerUri)) return uri;
      }
      throw httpError('The moderation list could not be stored', 500, 'MODERATION_LIST_STORE');
    },

    /** A new member's item (one small resource), in the owner's items container. */
    async createItem(this: Self, ctx: ListsContext, list: ModerationList, member: ListMember) {
      const containerUri = await this.ensureContainer(ctx, ITEMS_SERVICE, list.owner);
      const uri = await ctx.call<string>(
        'ldp.container.post',
        {
          containerUri,
          resource: memberToItem({ ...member, itemUri: null }, { owner: list.owner, listUri: list.uri! }),
          contentType: MIME_TYPES.JSON,
          webId: 'system',
          forcedResourceUri: await this.newResourceUri(ctx, containerUri, list.owner)
        },
        this.systemOpts(list.owner)
      );
      if (!isDirectChild(uri, containerUri)) {
        throw httpError('The member could not be stored', 500, 'MODERATION_LIST_STORE');
      }
      return uri;
    },

    async deleteResource(this: Self, ctx: ListsContext, resourceUri: string) {
      try {
        await ctx.call('ldp.resource.delete', { resourceUri, webId: 'system' }, this.systemOpts(resourceUri));
      } catch (error) {
        if ((error as { code?: number })?.code !== 404) throw error;
      }
    },

    /** The members a request names, each resolved (handles to accounts), a few at a time, deduplicated. */
    async resolveMembers(this: Self, ctx: ListsContext, raw: unknown[]) {
      const out: MemberRef[] = new Array(raw.length);
      let next = 0;
      const worker = async () => {
        while (next < raw.length) {
          const index = next;
          next += 1;
          out[index] = await this.resolveMember(ctx, raw[index]);
        }
      };
      await Promise.all(Array.from({ length: Math.min(RESOLVE_CONCURRENCY, raw.length) }, worker));
      return uniqueMembers(out);
    },

    /**
     * One member: an actor URI or a DID as given; @user@server through WebFinger (https only, public hosts only:
     * lib/actor-resolver.mts); a Bluesky handle through the sidecar, which answers only for a handle that resolves
     * both ways. A handle that does not resolve is refused (400), never guessed at.
     */
    async resolveMember(this: Self, ctx: ListsContext, raw: unknown) {
      const typed =
        raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as JsonObject).subjectCanonicalId : raw;
      const value = typeof typed === 'string' ? typed.trim() : '';
      let resolved: unknown = raw;
      if (parseHandle(value)) {
        let actor;
        try {
          actor = await resolveActorUri(value, { localOrigin: this.localOrigin() || undefined });
        } catch {
          actor = null;
        }
        if (!actor?.actorUri || !actor.verified) {
          throw httpError(`${value} could not be found`, 400, 'VALIDATION_ERROR', { field: 'members' });
        }
        resolved = { subjectCanonicalId: actor.actorUri, subjectProtocol: 'activitypub' };
      } else if (ATPROTO_HANDLE_RE.test(value) && !value.includes('://')) {
        let described: { did?: unknown } | null = null;
        try {
          described = await ctx.call<{ did?: unknown } | null>('atproto.block-enforcement.describeSubject', {
            subject: value.replace(/^@/u, '')
          });
        } catch (error) {
          const status = Number((error as { status?: unknown })?.status);
          if (status !== 400 && status !== 404) {
            throw httpError(
              'Bluesky handles cannot be looked up right now, try again later',
              503,
              'LOOKUP_UNAVAILABLE',
              {
                retryable: true
              }
            );
          }
        }
        const did = didOf(described?.did);
        if (!did) throw httpError(`${value} could not be found`, 400, 'VALIDATION_ERROR', { field: 'members' });
        resolved = { subjectCanonicalId: did, subjectProtocol: 'atproto' };
      }
      try {
        return normalizeMember(resolved, this.localOrigin());
      } catch (error) {
        return this.inputError(error);
      }
    },

    /** A list never names its own owner (Bluesky leaves a list's owner out of its members too). */
    refuseOwner(this: Self, refs: MemberRef[], ownerUri: string) {
      if (refs.some(ref => ref.subjectProtocol === 'activitypub' && sameIri(ref.subjectCanonicalId, ownerUri))) {
        throw httpError('You cannot add yourself to your own moderation list', 400, 'VALIDATION_ERROR', {
          field: 'members'
        });
      }
      return refs;
    },

    /** After every change: the `moderation-lists.changed` event, and the list's Bluesky form, written a moment later. */
    emitChanged(this: Self, ctx: ListsContext, ownerUri: string, listUri: string, change: string) {
      const payload = { ownerWebId: ownerUri, listUri, change };
      try {
        if (ctx.emit) ctx.emit(CHANGED_EVENT, payload);
        else this.broker.emit?.(CHANGED_EVENT, payload);
      } catch (error) {
        this.logger.warn('[moderation-lists] could not emit a change', { listUri, error: (error as Error)?.message });
      }
      this.queueAtprotoSync(ownerUri, listUri);
    },

    /** The list's Bluesky form is written again a moment after its last change (several changes: one sync). */
    queueAtprotoSync(this: Self, ownerUri: string, listUri: string) {
      if (!this.settings.atprotoSync || !this.isLocal(ownerUri)) return;
      const waiting = this.atprotoSyncs.get(listUri);
      if (waiting) clearTimeout(waiting);
      const timer = setTimeout(() => {
        this.atprotoSyncs.delete(listUri);
        this.queueAction(`${LISTS_SERVICE}.syncListToAtproto`, { ownerUri, listUri });
      }, this.settings.atprotoSyncDelayMs);
      (timer as { unref?: () => void }).unref?.();
      this.atprotoSyncs.set(listUri, timer);
    },

    /** Runs an action apart from the request (it retries itself when it fails). */
    queueAction(this: Self, action: string, params: Record<string, unknown>) {
      Promise.resolve()
        .then(() => this.broker.call(action, params))
        .catch((error: unknown) =>
          this.logger.warn('[moderation-lists] could not run a background step', {
            action,
            error: (error as Error)?.message
          })
        );
    },

    scheduleRetry(this: Self, action: string, params: Record<string, unknown>, attempt: number) {
      if (attempt > this.settings.retryAttempts) {
        this.logger.warn('[moderation-lists] giving up after retries', { action });
        return;
      }
      const delay = this.settings.retryDelayMs * 2 ** Math.min(attempt - 1, 5);
      const timer = setTimeout(() => {
        this.retryTimers.delete(timer);
        Promise.resolve(this.broker.call(action, { ...params, attempt })).catch((error: unknown) =>
          this.logger.warn('[moderation-lists] retry failed', { action, error: (error as Error)?.message })
        );
      }, delay);
      (timer as { unref?: () => void }).unref?.();
      this.retryTimers.add(timer);
    },

    /**
     * What the sidecar is sent for a list: its Bluesky form (name, description, every member: DIDs, local WebIDs
     * and actor URIs elsewhere, which the sidecar maps to DIDs only when it can verify one), or its removal when it
     * is gone. Read as it is when the sync runs.
     */
    async atprotoSyncBody(this: Self, ctx: ListsContext, ownerUri: string, listUri: string) {
      const list = await this.readList(ctx, listUri);
      if (!list || !sameIri(list.owner, ownerUri)) return { ownerWebId: ownerUri, listUri, deleted: true };
      const members = await this.listMembers(ctx, list);
      const body: JsonObject = {
        ownerWebId: ownerUri,
        listUri,
        deleted: false,
        name: list.name,
        members: members.map(member => member.subjectCanonicalId).slice(0, MEMBERS_MAX),
        createdAt: list.createdAt
      };
      if (list.description) body.description = list.description;
      return body;
    },

    /** The at:// URI of the list's Bluesky form, kept on the list (served as apods:atprotoList) when it changed. */
    async noteAtprotoUri(this: Self, ctx: ListsContext, listUri: string, atprotoUri: string) {
      const stored = await this.readList(ctx, listUri);
      if (!stored || stored.atprotoUri === atprotoUri) return;
      await this.withLock(`list:${listUri}`, async () => {
        const list = await this.readList(ctx, listUri);
        if (!list || list.atprotoUri === atprotoUri) return;
        list.atprotoUri = atprotoUri;
        await this.writeList(ctx, list);
      });
    },

    /** A JSON document of another server, read signed as `asWebId`, within remoteFetchTimeoutMs. */
    async fetchJson(this: Self, ctx: ListsContext, uri: string, asWebId: string) {
      // Never a private or local address, whatever the list names (utils/oauth-http.mts).
      await this.assertTarget(uri);
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        return await Promise.race([
          ctx.call(
            'ldp.remote.get',
            { resourceUri: uri, accept: MIME_TYPES.JSON, webId: asWebId, strategy: 'networkOnly' },
            { meta: { webId: asWebId, dataset: getDatasetFromUri(asWebId) } }
          ),
          new Promise<never>((_resolve, reject) => {
            timer = setTimeout(() => reject(new Error('timed out')), this.settings.remoteFetchTimeoutMs);
            (timer as { unref?: () => void }).unref?.();
          })
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    },

    /**
     * A list elsewhere: the Collection, then its pages (from `first` through `next`), each from the list's own
     * server, at most SUBSCRIBED_PAGES_MAX pages and SUBSCRIBED_MEMBERS_MAX members. A page that cannot be read
     * stops the read there (complete: false); a list that is not a Collection is refused.
     */
    async fetchRemoteList(this: Self, ctx: ListsContext, uri: string, asWebId: string) {
      let first;
      try {
        first = parseListCollection(await this.fetchJson(ctx, uri, asWebId));
      } catch (error) {
        const code = Number((error as { code?: unknown })?.code);
        if (code === 404 || code === 410) throw httpError('This list does not exist', 404, 'LIST_NOT_FOUND');
        throw httpError('The list cannot be read right now, try again later', 502, 'LIST_UNAVAILABLE', {
          retryable: true
        });
      }
      if (!first.isCollection) {
        throw httpError('This address is not a list (an ActivityStreams Collection)', 400, 'NOT_A_LIST');
      }
      // The list is named by its own id when it gives one on its own server (an address that redirected to it).
      const listUri = first.id && sameOrigin(first.id, uri) && isSparqlSafeIri(first.id) ? first.id : uri;
      const actors = new Set<string>(first.actors);
      const dids = new Set<string>(first.dids);
      let next = first.next;
      let pages = 1;
      let complete = true;
      while (next && actors.size + dids.size < SUBSCRIBED_MEMBERS_MAX) {
        if (pages >= SUBSCRIBED_PAGES_MAX || !isPageOf(next, listUri) || next === uri) {
          complete = false;
          break;
        }
        let page;
        try {
          page = parseListCollection(await this.fetchJson(ctx, next, asWebId));
        } catch {
          complete = false;
          break;
        }
        pages += 1;
        for (const actor of page.actors) actors.add(actor);
        for (const did of page.dids) dids.add(did);
        next = page.next && page.next !== next ? page.next : null;
      }
      if (next) complete = false;
      if (actors.size + dids.size > SUBSCRIBED_MEMBERS_MAX) complete = false;
      return {
        listUri,
        name: first.name,
        actors: [...actors],
        dids: [...dids],
        complete,
        atprotoList: first.atprotoList
      };
    },

    /**
     * A list elsewhere, from this process's copy while it is fresh (remoteListTtlMs), else read again (one read at
     * a time per list). When a read fails, a copy read within the last day is served, marked incomplete.
     */
    async remoteList(this: Self, ctx: ListsContext, uri: string, asWebId: string, { fresh = false } = {}) {
      // Reads are signed as the account asking, and a server may answer each account differently, so a copy
      // serves only the account it was read for.
      const key = `${asWebId}\n${uri}`;
      const cached = this.remoteLists.get(key);
      if (!fresh && cached && Date.now() - cached.at < this.settings.remoteListTtlMs) return cached.value;
      let pending = this.remoteInFlight.get(key);
      if (!pending) {
        await enforceUserRateLimit(ctx, READ_RATE_LIMIT_BUCKET, asWebId, this.logger);
        pending = this.fetchRemoteList(ctx, uri, asWebId);
        this.remoteInFlight.set(key, pending);
        pending.finally(() => this.remoteInFlight.delete(key)).catch(() => undefined);
      }
      try {
        const value = await pending;
        this.remoteLists.delete(key);
        if (this.remoteLists.size >= REMOTE_CACHE_MAX) this.remoteLists.delete(this.remoteLists.keys().next().value!);
        this.remoteLists.set(key, { value, at: Date.now() });
        return value;
      } catch (error) {
        const status = Number((error as { code?: unknown })?.code);
        if (cached && status !== 404 && status !== 400 && Date.now() - cached.at < REMOTE_STALE_MS) {
          return { ...cached.value, complete: false };
        }
        if (status === 404) this.remoteLists.delete(key);
        throw error;
      }
    },

    /**
     * A moderation list of this provider at `uri`, with its members, or null when `uri` is not one or `asWebId`
     * may not read it: anyone but its owner reads it with their own rights first, as the public route does, so a
     * list whose owner took away public read is no one else's to read through this path either.
     */
    async localListOrNull(this: Self, ctx: ListsContext, uri: string, asWebId: string) {
      if (!this.isLocal(uri)) return null;
      const list = await this.readList(ctx, uri);
      if (!list) return null;
      if (!sameIri(list.owner, asWebId)) {
        try {
          await ctx.call('ldp.resource.get', {
            resourceUri: uri,
            webId: asWebId,
            accept: MIME_TYPES.JSON,
            jsonContext: moderationListContext()
          });
        } catch {
          return null;
        }
      }
      return { list, members: await this.listMembers(ctx, list) };
    },

    /**
     * The members of an ActivityPub list: one of this provider's moderation lists from its owner's Pod (any other
     * address here is refused: no Collection of a Pod is read on a subscriber's behalf), any other from its server.
     */
    async activityPubListMembers(
      this: Self,
      ctx: ListsContext,
      uri: string,
      asWebId: string,
      { fresh = false }: { fresh?: boolean } = {}
    ) {
      const address = normalizeCollectionUri(uri, this.localOrigin());
      if (!address) {
        throw httpError('This is not the address of a list', 400, 'VALIDATION_ERROR', { field: 'subjectCanonicalId' });
      }
      if (this.isLocal(address)) {
        const local = await this.localListOrNull(ctx, address, asWebId);
        if (!local) throw httpError('This address is not a moderation list', 404, 'LIST_NOT_FOUND');
        return membersAnswer({
          listUri: local.list.uri!,
          name: local.list.name,
          protocol: ACTIVITYPUB_LIST_PROTOCOL,
          actors: local.members.filter(m => m.subjectProtocol === 'activitypub').map(m => m.subjectCanonicalId),
          dids: local.members.filter(m => m.subjectProtocol === 'atproto').map(m => m.subjectCanonicalId),
          complete: true
        });
      }
      const remote = await this.remoteList(ctx, address, asWebId, { fresh });
      return membersAnswer({
        listUri: remote.listUri,
        name: remote.name,
        protocol: ACTIVITYPUB_LIST_PROTOCOL,
        actors: remote.actors,
        dids: remote.dids,
        complete: remote.complete
      });
    },

    /** The sidecar's members route for a Bluesky list (an at:// URI or a bsky.app link), its errors as ours. */
    async atprotoListMembers(this: Self, ctx: ListsContext, list: string, limit?: number) {
      try {
        const answer = await ctx.call<JsonObject | null>('atproto.block-enforcement.listMembers', {
          list,
          ...(limit ? { limit } : {})
        });
        if (!answer || typeof answer !== 'object') throw Object.assign(new Error('empty answer'), { status: 502 });
        return answer;
      } catch (error) {
        throw atprotoListError(error);
      }
    }
  }
};

export default ModerationListsService;
