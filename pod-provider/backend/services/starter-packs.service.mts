/**
 * Starter packs (Bluesky starter packs, Mastodon 4.6 Collections / FEP-7aa9 FeaturedCollection): the curator's
 * packs, kept in their own Pod, and the consent of the accounts featured in them. lib/starter-packs.mts gives the
 * shapes, limits and rules.
 *
 * Storage (each thing that changes on its own is its own small resource, so that a change writes only it)
 *  - A pack is one resource of type FeaturedCollection in <pod>/data/starter-packs/ (this container): its metadata
 *    only. A metadata change is one write of it (SemApps writes only the triples that changed).
 *  - Each member is one FeaturedItem in <pod>/data/starter-pack-items/ (services/starter-pack-items.service.mts),
 *    naming the pack, with its state (pending, accepted, rejected, revoked), when it was added (published) and,
 *    when accepted on this provider, the URI of the member's FeatureAuthorization. Adding, answering or removing
 *    one member writes that item only (and the member's consent record), never the pack.
 *  - A member on this provider consents in their own Pod: a FeatureAuthorization when they are featured, a private
 *    request record while they have not answered. One write or delete there per consent change.
 *  - A pack or an item counts only when it is a direct child of the curator's own container and has the right type
 *    (lib/starter-packs.mts isDirectChild); nothing else in the Pod can pose as one.
 *
 * Visibility (follows `discoverable`, idempotent both ways, re-applied whenever a request sets `discoverable`)
 *  - A discoverable pack is readable by anyone (anonymous read) and listed in the curator's featuredCollections
 *    collection (made and put on the actor the first time it is needed). So are its accepted items, their
 *    FeatureAuthorizations and its avatar and banner. Pending, rejected and revoked items, and everything of an
 *    undiscoverable pack, are the curator's (and the member's) only.
 *  - Anyone but the curator is served the pack in Mastodon's shape (orderedItems of the accepted members, without
 *    their state; built when served, never stored). ATProto accounts that hide from signed-out viewers are left out
 *    of it, and an ATProto member's item is never readable by all: only people signed in here see them in a pack.
 *
 * Consent (the product owner's rule): a local member is added and accepted at once, unless their moderation
 * preference starter-pack-features is "manual": then it is a request, which they accept or decline. Turning that
 * preference from manual back to automatic leaves requests already made pending: the member answers them. Anyone
 * can remove themselves from any pack at any time (revoked), and is not added again unless they accept again
 * themselves.
 *
 * Blocks, on both protocols and both ways, are checked before anyone is added: the curator's own blocks
 * (ActivityPub blocked collection, ATProto block records and Settings entries), the Bluesky block lists the
 * curator subscribes to, the curator's domain blocklists, and the account's block of the curator. A check that
 * cannot run refuses the change (503), never adds. A block made later takes the account out: a local member's
 * Block of the curator revokes their memberships; the curator's Block of an account, or an ATProto block or
 * block-list change either way, removes that account from the curator's packs.
 *
 * Accounts elsewhere are added only when they asked to be found (the sidecar's discovery consent check, the one
 * suggestions use). An ActivityPub account is then added as pending and asked by its own server (a FeatureRequest,
 * below); an ATProto account, named by its DID, is accepted, as Bluesky starter packs ask nobody, and it is left
 * out of the ActivityPub (Mastodon) shape of the pack. When an account is deleted, its memberships here are
 * revoked, and the consent records of its own packs' members are deleted (`forgetAccount`, called by
 * management.deleteAccount).
 *
 * Over ActivityPub (FEP-7aa9, as Mastodon 4.6 and Fedify 2.4 do it; lib/starter-packs.mts gives the shapes), apart
 * from the user's change and retried when it fails (a change is never refused because a send failed):
 *  - The curator's followers get an Add when a pack becomes public, an Update when its metadata or accepted members
 *    change, a Remove and a Delete when it is deleted or made private (several changes within announceDelayMs go
 *    out as one). An account elsewhere added to a public pack gets a FeatureRequest, whose id is kept on its item.
 *  - Its Accept counts only once the FeatureAuthorization it names, fetched from the member's own server, is
 *    theirs, for this pack and for them (fetched again later when it cannot be read); a Reject declines; a Delete
 *    of that authorization, or of the account, revokes; a Block of the curator takes the account out of their packs.
 *  - A FeatureRequest for an account here is checked against the pack, fetched from its own server (it must be the
 *    requester's), and the account's blocks: blocked, Reject; automatic, a public FeatureAuthorization in the
 *    member's Pod and an Accept; manual, a request kept for the member (accept, decline and remove-me then answer
 *    the curator's server). Nothing is answered on a doubt: the curator's server may ask again.
 *  - Each actor shows its canFeature policy (middlewares/feature-policy.mts).
 * Off switch: POD_STARTER_PACK_FEDERATION=false (accounts elsewhere then stay pending, and requests from elsewhere
 * get no answer).
 *
 * Concurrency: the changes of one pack (and the creation of a curator's packs) run one at a time across every
 * cell of the provider: a lock in Valkey/Redis (utils/redis-lock.mts), held only while the change runs.
 * POD_STARTER_PACK_DISTRIBUTED_LOCK=false falls back to a lock per process.
 *
 * Seams for publishing on ATProto: `starter-packs.changed`
 * { curatorWebId, packUri, change } is emitted after every change (created, updated, members, member-answer,
 * deleted), and `starter-packs.verifiedMembers` { packUri } gives the members to publish.
 *
 * Owner API, under /api/dashboard/starter-packs (the signed-in owner, or an app that may post for them, see requireOwner):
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
 *   DELETE /:id                   delete it (its items, and the members' consent records on this provider)
 *   POST   /:id/members           { actorUri } or { actorUris: [...] } (up to 50 at once)
 *   DELETE /:id/members           { actorUri } or { actorUris }
 * Writes are rate-limited per user (bucket starter_pack_write).
 */

import { randomUUID, timingSafeEqual } from 'node:crypto';
import { createRequire } from 'node:module';
import urlJoin from 'url-join';
import moleculer from 'moleculer';
import { ActivitiesHandlerMixin, ACTIVITY_TYPES } from '@semapps/activitypub';
import { ControlledContainerMixin, getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { POST_OUTBOX } from '../lib/app-outbox-rights.mts';
import { idOf, isObject, isOnActorPod, isSparqlSafeIri, sameIri, sameOrigin, typesOf } from '../lib/actor-binding.mts';
import {
  AS,
  AS_PUBLIC,
  AUTHORIZATIONS_SERVICE,
  FEATURED_COLLECTIONS_PATH,
  FEATURED_COLLECTIONS_PREDICATE,
  FEATURED_COLLECTION_TYPE,
  FEATURED_IN,
  FEATURED_ITEM_TYPE,
  FEATURED_OBJECT,
  FEATURE_AUTHORIZATION_PREDICATE,
  FEATURE_AUTHORIZATION_TYPE,
  FEATURE_REQUEST_PREDICATE,
  FEATURE_REQUEST_RECORD_TYPE,
  DECLINED_FEATURE_TYPE,
  CURATOR_PREDICATE,
  FEATURE_STATE,
  FEATURES_APPROVAL_VALUES,
  FEATURES_PREFERENCE_CATEGORY,
  IMAGE_MEDIA_TYPES,
  INTERACTING_OBJECT,
  INTERACTION_TARGET,
  ITEMS_SERVICE,
  MEMBERS_MAX,
  PACKS_PATH,
  PACKS_SERVICE,
  REQUESTS_SERVICE,
  SETTINGS_APODS,
  SETTINGS_PREFERENCE_TYPE,
  StarterPackInputError,
  ACTIVE_STATES,
  activeMemberCount,
  authorizationDeleteActivity,
  authorizationRefusal,
  decideAddition,
  featureAnswerActivity,
  featureRequestActivity,
  featureRequestIdFor,
  hasType,
  isFeatureRequest,
  isFeatureRequestIdOf,
  isFederationEnabled,
  packActivity,
  remoteCollectionCurator,
  featureAuthorizationResource,
  featureRequestRecordResource,
  declinedFeatureResource,
  featuresApprovalOf,
  findMember,
  hasImageExtension,
  isDirectChild,
  isMemberState,
  isAtprotoMember,
  isPackId,
  itemToResource,
  nextMemberState,
  normalizeActorUri,
  normalizeActorUris,
  normalizePackAddress,
  packDocument,
  packForMember,
  packForOwner,
  packFromResource,
  packIdOf,
  packToResource,
  prepareMetadata,
  refuseDirectWrites,
  sortMembers,
  starterPackContext,
  StarterPackViewError,
  viewFromLocalPack,
  viewFromRemoteResult
} from '../lib/starter-packs.mts';
import type {
  AdditionDecision,
  FeaturesApproval,
  MemberEvent,
  MemberState,
  StarterPack,
  StarterPackMember,
  StarterPackMetadata,
  StarterPackView
} from '../lib/starter-packs.mts';
import { enforceUserRateLimit, hashIdentifier } from '../utils/user-rate-limit.mts';
import { sidecarBaseUrl } from '../utils/sidecar-base-url.mts';
import { providerInvitationRedis } from '../utils/provider-invitations.mts';
import { RedisLockBusyError, RedisLockUnavailableError, withRedisLock } from '../utils/redis-lock.mts';
import type { LockRedis } from '../utils/redis-lock.mts';

const { MoleculerError } = moleculer.Errors;
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as { BASE_URL?: string };
const rdf = (require('@rdfjs/data-model').default || require('@rdfjs/data-model')) as {
  quad: (subject: unknown, predicate: unknown, object: unknown) => unknown;
  namedNode: (value: string) => unknown;
};

// middlewares/trust-evaluator.mts is read with require(), as before (the curator's domain blocklists).
const { findActorDomainBlock } = require('../middlewares/trust-evaluator.mts') as {
  findActorDomainBlock: (
    ctx: unknown,
    webId: string,
    actorUri: string,
    options: { strict: boolean }
  ) => Promise<unknown>;
};

const DC = 'http://purl.org/dc/terms/';
const AS_ATTRIBUTED_TO = `${AS}attributedTo`;
const AS_PUBLISHED = `${AS}published`;
const AS_UPDATED = `${AS}updated`;
const AS_ACTOR = `${AS}actor`;
const SEMAPPS_MIME_TYPE = ['semapps:mimeType', 'http://semapps.org/ns/core#mimeType', 'mimeType'];
export const CHANGED_EVENT = 'starter-packs.changed';
export const RATE_LIMIT_BUCKET = 'starter_pack_write';
export const INBOUND_RATE_LIMIT_BUCKET = 'starter_pack_inbound';
export const VIEW_RATE_LIMIT_BUCKET = 'starter_pack_view';
const parseHost = (uri: string): string | null => {
  try {
    return new URL(uri).host || null;
  } catch {
    return null;
  }
};
export const LOCK_PREFIX = 'apods:starter-pack-lock:';
/** At most this many packs and consent records are handled when an account is deleted. */
export const FORGET_MAX_PACKS = 200;
/** DIDs asked about in one call when a curator's members are checked again. */
const RELATIONSHIPS_BATCH = 50;
/** Block checks run at once for one pack view (up to 150 members). */
const VIEW_CHECK_CONCURRENCY = 8;
/** How many accounts the sidecar looks up at once (its limit). */
const ORIGINALS_BATCH = 50;

/** What the sidecar says about bridged accounts, by the address asked about. */
interface OriginalsAnswer {
  /** The person's own account behind a copy. */
  originals: Record<string, unknown>;
  /** The bridge's ATProto account for an account on the fediverse. */
  copies: Record<string, unknown>;
  /** The address a pack should name, where that is another one. */
  members: Record<string, unknown>;
  /** Accounts that may be, or have, a bridged one, which could not be looked up now. */
  unknown: string[];
}
/** user-settings-api's DOMAIN_BLOCKS_CHANGED_EVENT (named here so as not to load that service). */
export const DOMAIN_BLOCKS_CHANGED_EVENT = 'user-settings.domain-blocks-changed';
export const FORGET_MAX_RECORDS = 2000;
/** Broadcast when a member's approval setting changes, so that every node drops its cached copy. */
export const APPROVAL_CHANGED_EVENT = 'starter-packs.approval-changed';
/** How long a member's approval setting is kept for their actor document (it is dropped on change). */
const APPROVAL_CACHE_MS = 60_000;
/** Accounts asked about in one consent check (the sidecar's limit). */
const CONSENT_BATCH = 50;
/** How long an answer to "may signed-out viewers see this account" is used, and how many are kept. */
const SIGNED_OUT_ANSWER_MS = 10 * 60_000;
const SIGNED_OUT_ANSWERS_MAX = 10_000;
const APPROVAL_CACHE_MAX = 10_000;

/** What a pack's change tells the curator's followers (ActivityPub): nothing, or one of these. */
export type Announcement = 'add' | 'update' | 'remove';
/** A check of another server's answer that could not run (its document could not be fetched): try again later. */
class RemoteUnavailableError extends Error {}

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
/** A member's consent record for one pack, as findAuthorizations and findRequests read it. */
interface ConsentRow {
  record: string;
  pack: string | null;
  curator: string | null;
  requestId: string | null;
}
interface AdditionResult {
  actorUri: string;
  result: 'accepted' | 'pending' | 'already_member' | 'refused';
  reason?: string;
}
/** What an addition made, so that it can be undone if a later step fails. */
interface CreatedRecords {
  items: { uri: string; actorUri: string }[];
  authorizations: string[];
  requests: string[];
}
interface StarterPacksThis {
  settings: {
    accept?: string;
    routePath: string;
    baseUrl: string | null;
    maxPacksPerCurator: number;
    distributedLock: boolean;
    lockTtlMs: number;
    lockWaitMs: number;
    pageUrl: string | null;
    internalRoutePath: string;
    internalToken: string;
    consentSidecarUrl: string;
    consentSidecarToken: string;
    consentTimeoutMs: number;
    originalsTimeoutMs: number;
    atprotoRecheckDelayMs: number;
    serverBlocksCacheMs: number;
    serverBlocksSweepMs: number;
    atprotoSync: boolean;
    atprotoSyncDelayMs: number;
    atprotoSyncTimeoutMs: number;
    retryDelayMs: number;
    retryAttempts: number;
    federation: boolean;
    announceDelayMs: number;
    remoteFetchTimeoutMs: number;
    featuredCollectionsOptions: Record<string, unknown> & { path: string };
  };
  broker: Caller & {
    emit?: (event: string, payload: object) => unknown;
    broadcast?: (event: string, payload: object) => unknown;
  };
  logger: Logger;
  locks: Map<string, Promise<unknown>>;
  lockRedisClient: LockRedis | null;
  knownContainers: Set<string>;
  knownCollections: Set<string>;
  atprotoRechecks: Map<string, ReturnType<typeof setTimeout>>;
  /** Whether an ATProto account may be shown to signed-out viewers, as last answered. */
  signedOutAnswers: Map<string, { shown: boolean; until: number }>;
  retryTimers: Set<ReturnType<typeof setTimeout>>;
  announcements: Map<
    string,
    { kind: Announcement; curatorUri: string; tell: string[]; timer: ReturnType<typeof setTimeout> }
  >;
  answersInFlight: Set<string>;
  atprotoSyncs: Map<string, ReturnType<typeof setTimeout>>;
  serverBlocks: { domains: Set<string>; at: number } | null;
  serverBlocksTimer: ReturnType<typeof setInterval> | null;
  approvalCache: Map<string, { approval: FeaturesApproval; expires: number }>;
  actions: { getContainerUri: (params: { webId: string }, opts: { parentCtx: unknown }) => Promise<unknown> };
}
// The methods, typed for the calls between them (`this` is the service).
interface Methods {
  systemOpts(uri: string): CallOpts;
  localOrigin(): string | null;
  isLocal(uri: string): boolean;
  podOwnerOf(uri: string): string | null;
  requireOwner(ctx: StarterPacksContext): Promise<string>;
  rateLimit(ctx: StarterPacksContext, webId: string): Promise<void>;
  inputError(error: unknown): never;
  lockRedis(): Promise<LockRedis>;
  withLock<T>(name: string, task: () => Promise<T>): Promise<T>;
  withPackLock<T>(packUri: string, task: () => Promise<T>): Promise<T>;
  emitChanged(
    ctx: StarterPacksContext,
    curatorWebId: string,
    packUri: string,
    change: string,
    announcement?: Announcement | null,
    tell?: string[]
  ): void;
  accountsElsewhere(members: readonly StarterPackMember[]): string[];
  queueAnnouncement(curatorUri: string, packUri: string, kind: Announcement, tell?: string[]): void;
  queueAction(action: string, params: Record<string, unknown>): void;
  postAs(ctx: StarterPacksContext, actorUri: string, activity: JsonObject): Promise<void>;
  sendPackActivities(
    ctx: StarterPacksContext,
    curatorUri: string,
    packUri: string,
    kind: Announcement,
    tell?: string[]
  ): Promise<string[]>;
  sendFeatureRequests(ctx: StarterPacksContext, curatorUri: string, packUri: string, only?: string[]): Promise<number>;
  fetchRemote(ctx: StarterPacksContext, uri: string, asWebId: string): Promise<unknown>;
  findMemberItems(ctx: StarterPacksContext, curatorUri: string, memberUri: string): Promise<SparqlRow[]>;
  revokeRemoteItem(
    ctx: StarterPacksContext,
    curatorUri: string,
    packUri: string,
    memberUri: string,
    onlyAuthorization: string | null
  ): Promise<boolean>;
  receiveFeatureAnswer(
    ctx: StarterPacksContext,
    input: { curatorUri: string; memberUri: string; requestId: string; type: string; authorizationUri: string | null }
  ): Promise<string>;
  receiveFeatureRequest(ctx: StarterPacksContext, activity: JsonObject, memberUri: string): Promise<string>;
  sendAnswer(
    ctx: StarterPacksContext,
    input: {
      type: 'Accept' | 'Reject';
      memberUri: string;
      curatorUri: string;
      requestId: string;
      authorizationUri?: string | null;
    }
  ): Promise<void>;
  remoteMemberAnswer(
    ctx: StarterPacksContext,
    memberUri: string,
    packUri: string,
    event: MemberEvent
  ): Promise<JsonObject>;
  consentRows(rows: SparqlRow[]): ConsentRow[];
  containerUriOf(ctx: StarterPacksContext, service: string, webId: string): Promise<string>;
  ensureContainer(ctx: StarterPacksContext, service: string, webId: string): Promise<string>;
  select(ctx: StarterPacksContext, datasetOf: string, query: string): Promise<SparqlRow[]>;
  listPackUris(ctx: StarterPacksContext, curatorUri: string): Promise<string[]>;
  readPack(ctx: StarterPacksContext, packUri: string): Promise<StarterPack | null>;
  packUnderLock(ctx: StarterPacksContext, packUri: string): Promise<StarterPack>;
  newResourceUri(ctx: StarterPacksContext, containerUri: string, ownerWebId: string): Promise<string>;
  isPackOf(ctx: StarterPacksContext, packUri: string, curatorUri: string): Promise<boolean>;
  listMembers(ctx: StarterPacksContext, pack: StarterPack): Promise<StarterPackMember[]>;
  resolveOwnPack(ctx: StarterPacksContext, curatorUri: string, id: unknown): Promise<StarterPack>;
  writePack(ctx: StarterPacksContext, pack: StarterPack): Promise<void>;
  createItem(ctx: StarterPacksContext, pack: StarterPack, member: StarterPackMember): Promise<string>;
  writeItem(ctx: StarterPacksContext, pack: StarterPack, member: StarterPackMember): Promise<void>;
  checkImages(ctx: StarterPacksContext, curatorUri: string, metadata: Partial<StarterPackMetadata>): Promise<void>;
  publishImages(ctx: StarterPacksContext, pack: StarterPack): Promise<void>;
  approvalOf(ctx: StarterPacksContext, memberUri: string): Promise<FeaturesApproval>;
  preferenceResourceOf(ctx: StarterPacksContext, webId: string): Promise<string | null>;
  localAccountExists(ctx: StarterPacksContext, actorUri: string): Promise<boolean>;
  inboundAllowed(ctx: StarterPacksContext, memberUri: string, actorUri: string): Promise<boolean>;
  serverBlockedDomains(fresh?: boolean): Promise<Set<string>>;
  queueAtprotoSync(curatorUri: string, packUri: string): void;
  atprotoSyncBody(ctx: StarterPacksContext, curatorUri: string, packUri: string, attempt?: number): Promise<JsonObject>;
  serverBlocksHost(actorUri: string, domains: Set<string>): boolean;
  findDeclined(ctx: StarterPacksContext, memberUri: string, packUri: string): Promise<string[]>;
  rememberDeclined(ctx: StarterPacksContext, curatorUri: string, memberUri: string, packUri: string): Promise<void>;
  blockState(
    ctx: StarterPacksContext,
    curatorUri: string,
    actorUri: string,
    isLocal: boolean,
    options?: { fresh?: boolean }
  ): Promise<{ curatorBlocks: boolean; blocksCurator: boolean }>;
  readRemotePack(uri: string): Promise<StarterPackView>;
  viewerHidden(ctx: StarterPacksContext, viewerUri: string, ids: string[]): Promise<Set<string>>;
  directlyHidden(ctx: StarterPacksContext, viewerUri: string, ids: string[]): Promise<Set<string>>;
  otherAccounts(ids: string[]): Promise<Map<string, string>>;
  packAddresses(
    ctx: StarterPacksContext,
    curatorUri: string,
    actorUris: string[]
  ): Promise<{ addresses: string[]; unchecked: Set<string> }>;
  samePersonAmong(members: StarterPackMember[], actorUri: string): Promise<{ accounts: Set<string>; unknown: boolean }>;
  copiesAmong(members: StarterPackMember[]): Promise<{ copies: Map<string, string>; unknown: boolean }>;
  originalsAmong(members: StarterPackMember[]): Promise<{ people: Map<string, string>; unknown: boolean }>;
  originalOf(did: string): Promise<string | null>;
  askOriginals(accounts: string[]): Promise<OriginalsAnswer>;
  shownSignedOut(members: StarterPackMember[]): Promise<StarterPackMember[]>;
  checkConsent(actorUris: string[]): Promise<Map<string, true | string>>;
  removeFromCuratorPacks(
    ctx: StarterPacksContext,
    curatorUri: string,
    toRemove: (members: StarterPackMember[]) => Promise<Set<string>> | Set<string>
  ): Promise<number>;
  scheduleAtprotoRecheck(accountUri: string): Promise<void>;
  scheduleRetry(action: string, params: Record<string, unknown>, attempt: number): void;
  domainUrlOf(actorUri: string): string | null;
  atprotoBlockedSet(ctx: StarterPacksContext, curatorUri: string, members: StarterPackMember[]): Promise<Set<string>>;
  resolveLocalDids(ctx: StarterPacksContext, actorUris: string[]): Promise<string[]>;
  atprotoRelationship(
    ctx: StarterPacksContext,
    ownerUri: string,
    did: string,
    options?: { fresh?: boolean; complete?: boolean }
  ): Promise<{ blocking: boolean; blockedBy: boolean }>;
  localDidOf(ctx: StarterPacksContext, webId: string): Promise<string | null>;
  atprotoBlockedLocal(ctx: StarterPacksContext, aUri: string, bUri: string, fresh?: boolean): Promise<boolean>;
  addMembers(
    ctx: StarterPacksContext,
    pack: StarterPack,
    members: StarterPackMember[],
    actorUris: string[],
    now: string,
    created: CreatedRecords,
    publish: boolean,
    unchecked?: Set<string>
  ): Promise<AdditionResult[]>;
  findAuthorizations(ctx: StarterPacksContext, memberUri: string, packUri?: string): Promise<SparqlRow[]>;
  findRequests(ctx: StarterPacksContext, memberUri: string, packUri?: string): Promise<SparqlRow[]>;
  createAuthorization(
    ctx: StarterPacksContext,
    memberUri: string,
    packUri: string,
    curatorUri?: string | null
  ): Promise<string>;
  createRequest(
    ctx: StarterPacksContext,
    curatorUri: string,
    memberUri: string,
    packUri: string,
    now: string,
    requestId?: string | null
  ): Promise<string>;
  deleteItem(ctx: StarterPacksContext, itemUri: string, actorUri: string): Promise<void>;
  deleteResource(ctx: StarterPacksContext, resourceUri: string): Promise<void>;
  announceProfile(ctx: StarterPacksContext, actorUri: string): Promise<void>;
  deleteMemberSide(ctx: StarterPacksContext, memberUri: string, packUri: string, known?: string | null): Promise<void>;
  rollback(ctx: StarterPacksContext, created: CreatedRecords): Promise<void>;
  setAnonRead(ctx: StarterPacksContext, resourceUri: string, readable: boolean): Promise<void>;
  setMemberPublic(ctx: StarterPacksContext, member: StarterPackMember, readable: boolean): Promise<void>;
  setPublic(
    ctx: StarterPacksContext,
    pack: StarterPack,
    members: StarterPackMember[],
    discoverable: boolean
  ): Promise<void>;
  featuredCollectionsUri(actorUri: string): string;
  ensureFeaturedCollections(ctx: StarterPacksContext, actorUri: string): Promise<string>;
  memberAnswer(ctx: StarterPacksContext, memberUri: string, packUri: unknown, event: MemberEvent): Promise<JsonObject>;
  leaveAtprotoPack(webId: string, packUri: string, left: boolean): Promise<{ data: JsonObject }>;
  revokeMembershipsFor(ctx: StarterPacksContext, memberUri: string, curatorUri: string | null): Promise<number>;
  forgetCuratorPacks(ctx: StarterPacksContext, curatorUri: string, budget: { left: number }): Promise<number>;
}
type Self = StarterPacksThis & Methods;

const httpError = (message: string, code: number, type: string, data?: unknown) =>
  new MoleculerError(message, code, type, data);

const sameSecret = (expected: string, given: string): boolean => {
  const a = Buffer.from(expected);
  const b = Buffer.from(given);
  return a.length > 0 && a.length === b.length && timingSafeEqual(a, b);
};

/** An https address without a query (http on this machine only), or null. */
export function packPageUrl(value: string | undefined): string | null {
  if (!value || !URL.canParse(value)) return null;
  const url = new URL(value);
  const isLocalhost = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocalhost)) return null;
  return `${url.origin}${url.pathname}`;
}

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

/** A string as a SPARQL literal (JSON's escaping is valid SPARQL string escaping for these characters). */
const literal = (value: string) => JSON.stringify(value);

const VISIBILITY_WARNING = Object.freeze({
  code: 'STARTER_PACK_VISIBILITY',
  message: 'The starter pack is saved but could not be made public yet; save it again with discoverable to retry.'
});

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
    // Made on first use (middlewares/pod-container-bootstrap.mts skips it at sign-up).
    createOnFirstUse: true,
    routePath: '/api/dashboard/starter-packs',
    baseUrl: CONFIG.BASE_URL || null,
    // The page that shows a pack to people, in the app: it gets the pack's address as ?uri= (the packs' `url`).
    pageUrl: packPageUrl(process.env.POD_STARTER_PACK_PAGE_URL),
    // Where the sidecar tells that someone left a pack on Bluesky.
    internalRoutePath: '/api/internal/starter-packs',
    internalToken: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || '',
    maxPacksPerCurator: Math.max(1, Number.parseInt(process.env.POD_STARTER_PACKS_MAX || '', 10) || 100),
    distributedLock: process.env.POD_STARTER_PACK_DISTRIBUTED_LOCK !== 'false',
    lockTtlMs: 30_000,
    lockWaitMs: 10_000,
    consentSidecarUrl: sidecarBaseUrl(process.env, ['STARTER_PACKS_SIDECAR_URL', 'FOLLOWED_TAGS_SIDECAR_URL']),
    consentSidecarToken: process.env.SIDECAR_TOKEN || '',
    consentTimeoutMs: 15_000,
    // Bridged accounts are looked up at their servers and at the bridge.
    originalsTimeoutMs: 20_000,
    atprotoRecheckDelayMs: 2_000,
    // Domains the whole server blocks (the sidecar's moderation rules): read for every account added from elsewhere,
    // and checked every few minutes for new ones, whose accounts leave every pack. 0 turns the sweep off
    // (POD_STARTER_PACK_SERVER_BLOCK_SWEEP_MS); the check when adding stays.
    serverBlocksCacheMs: 60_000,
    // The ATProto form of a public pack (a Bluesky list, its items and a starter pack) in the curator's own repo,
    // written by the sidecar. Off switch: POD_STARTER_PACK_ATPROTO=false.
    atprotoSync: process.env.POD_STARTER_PACK_ATPROTO !== 'false',
    atprotoSyncDelayMs: 3_000,
    // A first sync can look up many bridged accounts.
    atprotoSyncTimeoutMs: 90_000,
    serverBlocksSweepMs:
      Number.parseInt(process.env.POD_STARTER_PACK_SERVER_BLOCK_SWEEP_MS || '', 10) >= 0
        ? Number.parseInt(process.env.POD_STARTER_PACK_SERVER_BLOCK_SWEEP_MS || '', 10)
        : 300_000,
    retryDelayMs: 15_000,
    retryAttempts: 6,
    // Packs, their members' requests and answers over ActivityPub (FEP-7aa9). Off switch:
    // POD_STARTER_PACK_FEDERATION=false (then accounts elsewhere stay pending, and requests from elsewhere get no
    // answer: nothing is accepted without the checks).
    federation: isFederationEnabled(),
    // Changes of one pack within this time go out as one announcement.
    announceDelayMs: 2_000,
    remoteFetchTimeoutMs: 10_000,
    featuredCollectionsOptions: {
      path: FEATURED_COLLECTIONS_PATH,
      // No attachToTypes: made and put on the actor with the curator's first discoverable pack, not at sign-up.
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
    this.lockRedisClient = null;
    this.knownContainers = new Set();
    this.knownCollections = new Set();
    this.atprotoRechecks = new Map();
    this.signedOutAnswers = new Map();
    this.retryTimers = new Set();
    this.announcements = new Map();
    this.answersInFlight = new Set();
    this.atprotoSyncs = new Map();
    this.approvalCache = new Map();
    this.serverBlocks = null;
    this.serverBlocksTimer = null;
  },
  stopped(this: Self) {
    for (const { timer } of this.announcements.values()) clearTimeout(timer);
    this.announcements.clear();
    for (const timer of this.atprotoRechecks.values()) clearTimeout(timer);
    this.atprotoRechecks.clear();
    for (const timer of this.retryTimers) clearTimeout(timer);
    this.retryTimers.clear();
    for (const timer of this.atprotoSyncs.values()) clearTimeout(timer);
    this.atprotoSyncs.clear();
    if (this.serverBlocksTimer) clearInterval(this.serverBlocksTimer);
    this.serverBlocksTimer = null;
  },
  async started(this: Self) {
    await this.broker.call('activitypub.collections-registry.register', this.settings.featuredCollectionsOptions);
    if (this.settings.serverBlocksSweepMs > 0) {
      this.serverBlocksTimer = setInterval(() => {
        Promise.resolve(this.broker.call(`${PACKS_SERVICE}.sweepServerDomainBlocks`, {})).catch((error: unknown) =>
          this.logger.warn('[starter-packs] the server-wide domain block sweep failed', {
            error: (error as Error)?.message
          })
        );
      }, this.settings.serverBlocksSweepMs);
      (this.serverBlocksTimer as { unref?: () => void }).unref?.();
    }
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
          'GET /view': action('viewPack'),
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
    await this.broker.call('api.addRoute', {
      route: {
        name: 'starter-packs-internal',
        path: this.settings.internalRoutePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: true, limit: '16kb' } },
        onBeforeCall: (_ctx: unknown, _route: unknown, req: { headers: Record<string, string | undefined> }) => {
          const given = /^Bearer\s+(\S+)$/iu.exec((req.headers.authorization || '').trim())?.[1];
          if (!given || !sameSecret(this.settings.internalToken, given)) {
            throw httpError('Unauthorized', 401, 'UNAUTHORIZED');
          }
        },
        aliases: { 'POST /left': action('leftOnAtproto') }
      },
      toBottom: false
    });
  },

  actions: {
    /**
     * A GET of a pack (LDP API, featuredCollections readers), with the reader's own rights: the curator gets it
     * with every item and its state; anyone else only a discoverable pack, with its accepted members, in Mastodon's
     * FeaturedCollection shape. System gets the stored resource.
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
        // Read with the reader's rights first (an undiscoverable pack is no one else's to read).
        const resource = await ctx.call<JsonObject>('ldp.resource.get', {
          ...params,
          accept: MIME_TYPES.JSON,
          jsonContext: starterPackContext()
        });
        // Always JSON-LD here (states are filtered from it), whatever the request asked for.
        ctx.meta.$responseType = MIME_TYPES.JSON;
        const resourceUri = (params.resourceUri as string) || idOf(resource) || '';
        const pack = packFromResource(resource);
        if (!pack || !(await this.isPackOf(ctx, resourceUri, pack.curator))) {
          throw httpError('Not found', 404, 'NOT_FOUND');
        }
        pack.uri = resourceUri;
        const everyone = sameIri(pack.curator, reader);
        // Rights should already keep an undiscoverable pack from anyone else; this does not rely on them alone.
        if (!everyone && !pack.discoverable) throw httpError('Not found', 404, 'NOT_FOUND');
        const all = await this.listMembers(ctx, pack);
        const members = everyone ? all : await this.shownSignedOut(all);
        return packDocument(pack, members, {
          baseUrl: this.settings.baseUrl,
          everyone,
          pageUrl: this.settings.pageUrl
        });
      }
    },
    ...refuseDirectWrites(),

    // ----- for the publishing changes ---------------------------------------------------------------------------

    /**
     * The members of a pack that may be published as featured: accepted, and, for an account on this provider,
     * backed by a FeatureAuthorization for this pack in the member's OWN Pod (an item saying accepted is not
     * enough). An accepted account on another server is listed only when its featureAuthorization is on its own
     * server (`local: false`); the publishing change must dereference it before trusting it.
     */
    verifiedMembers: {
      visibility: 'public',
      params: { packUri: { type: 'string', min: 1 } },
      async handler(this: Self, ctx: StarterPacksContext) {
        const packUri = requirePackUri(ctx.params.packUri);
        const pack = await this.readPack(ctx, packUri);
        if (!pack) return { data: [] };
        const members = await this.listMembers(ctx, pack);
        const data: JsonObject[] = [];
        for (const member of members) {
          if (member.state !== 'accepted') continue;
          if (this.isLocal(member.actorUri)) {
            const record = valueOf((await this.findAuthorizations(ctx, member.actorUri, packUri))[0], 'record');
            if (record) {
              data.push({
                actorUri: member.actorUri,
                itemUri: member.itemUri,
                featureAuthorization: record,
                local: true
              });
            }
          } else if (member.featureAuthorization && sameOrigin(member.featureAuthorization, member.actorUri)) {
            data.push({
              actorUri: member.actorUri,
              itemUri: member.itemUri,
              featureAuthorization: member.featureAuthorization,
              local: false
            });
          }
        }
        return { data };
      }
    },

    /**
     * An account of this provider is being deleted (management.deleteAccount, after its tombstone): its
     * memberships in packs here are revoked and its own consent records deleted; the members' consent records of
     * its own packs are deleted and its packs stop being public. Bounded (FORGET_MAX_PACKS, FORGET_MAX_RECORDS),
     * and never throws: what fails is logged.
     */
    /**
     * After an ATProto block or block-list change of an account here (`curatorUri`): the members of its packs
     * (Bluesky accounts, and accounts here by their DIDs) and its own memberships in packs here are checked
     * against ATProto blocks again (both ways, block lists included); the blocked ones are taken out. One node at
     * a time per account; a run already going covers this one.
     */
    /**
     * After an ATProto block or block-list change of an account here (`curatorUri`): the members of its packs
     * (Bluesky accounts, and accounts here by their DIDs) and its own memberships in packs here are checked
     * against ATProto blocks again (both ways, block lists included, every source answering); the blocked ones
     * are taken out. One node at a time per account. A run already going, a check that cannot run or a busy pack
     * all mean "check again a little later" (a few times, further apart each time), never "keep".
     */
    recheckAtprotoMembers: {
      visibility: 'protected',
      params: { curatorUri: { type: 'string', min: 1 }, attempt: { type: 'number', optional: true } },
      async handler(this: Self, ctx: StarterPacksContext) {
        const accountUri = ctx.params.curatorUri as string;
        const attempt = Number(ctx.params.attempt) || 0;
        if (!isSparqlSafeIri(accountUri) || !this.isLocal(accountUri)) return { removed: 0 };
        const run = async () => {
          // As a curator: the Bluesky accounts and the accounts here in their packs.
          let removed = await this.removeFromCuratorPacks(ctx, accountUri, members =>
            this.atprotoBlockedSet(ctx, accountUri, members)
          );
          // Accounts elsewhere, by the ATProto account the bridge keeps for them.
          let unknown = false;
          removed += await this.removeFromCuratorPacks(ctx, accountUri, async members => {
            const known = await this.copiesAmong(members);
            unknown ||= known.unknown;
            const copies = members.flatMap(member => {
              const did = known.copies.get(member.actorUri);
              return did ? [{ ...member, actorUri: did }] : [];
            });
            const blocked = await this.atprotoBlockedSet(ctx, accountUri, copies);
            return new Set([...known.copies].filter(([, did]) => blocked.has(did)).map(([uri]) => uri));
          });
          // As a member: the packs of curators here that they are in (or asked to be in).
          const [authorizations, requests] = await Promise.all([
            this.findAuthorizations(ctx, accountUri),
            this.findRequests(ctx, accountUri)
          ]);
          const packs = [
            ...new Set(
              [...authorizations, ...requests]
                .map(row => valueOf(row, 'pack'))
                .filter((uri): uri is string => Boolean(uri) && this.isLocal(uri!))
            )
          ].slice(0, FORGET_MAX_PACKS);
          for (const packUri of packs) {
            const owner = this.podOwnerOf(packUri);
            if (!owner || sameIri(owner, accountUri)) continue;
            if (!(await this.atprotoBlockedLocal(ctx, owner, accountUri))) continue;
            await this.memberAnswer(ctx, accountUri, packUri, 'revoke');
            removed += 1;
          }
          if (unknown) throw new Error('some bridged accounts could not be looked up');
          return removed;
        };
        try {
          if (!this.settings.distributedLock) return { removed: await run() };
          return {
            removed: await withRedisLock(() => this.lockRedis(), `atproto-recheck:${accountUri}`, run, {
              ttlMs: this.settings.lockTtlMs,
              waitMs: 0,
              prefix: LOCK_PREFIX
            })
          };
        } catch (error) {
          this.logger.warn('[starter-packs] block recheck will run again', {
            attempt,
            error: (error as Error)?.message
          });
          this.scheduleRetry(`${PACKS_SERVICE}.recheckAtprotoMembers`, { curatorUri: accountUri }, attempt + 1);
          return { removed: 0, retry: true };
        }
      }
    },

    /**
     * The curator's domain blocklists changed: the accounts elsewhere on a blocked domain (ActivityPub actors, and
     * did:web Bluesky accounts by their host) leave the curator's packs. Retried when the check cannot run.
     */
    removeDomainBlocked: {
      visibility: 'protected',
      params: { curatorUri: { type: 'string', min: 1 }, attempt: { type: 'number', optional: true } },
      async handler(this: Self, ctx: StarterPacksContext) {
        const curatorUri = ctx.params.curatorUri as string;
        const attempt = Number(ctx.params.attempt) || 0;
        if (!isSparqlSafeIri(curatorUri) || !this.isLocal(curatorUri)) return { removed: 0 };
        try {
          let removed = await this.removeFromCuratorPacks(ctx, curatorUri, async members => {
            const going = new Set<string>();
            for (const member of members) {
              const url = this.domainUrlOf(member.actorUri);
              if (!url) continue;
              if (await findActorDomainBlock(ctx, curatorUri, url, { strict: true })) going.add(member.actorUri);
            }
            return going;
          });
          // Bridged accounts, by the server the person is on.
          let unknown = false;
          removed += await this.removeFromCuratorPacks(ctx, curatorUri, async members => {
            const known = await this.originalsAmong(members);
            unknown ||= known.unknown;
            const going = new Set<string>();
            for (const [did, own] of known.people) {
              const url = this.domainUrlOf(own);
              if (url && (await findActorDomainBlock(ctx, curatorUri, url, { strict: true }))) going.add(did);
            }
            return going;
          });
          // As a member: packs on a blocked domain they are in (or asked to be in) are left, and their curators told.
          const [authorizations, requests] = await Promise.all([
            this.findAuthorizations(ctx, curatorUri),
            this.findRequests(ctx, curatorUri)
          ]);
          const packs = [
            ...new Set(
              [...authorizations, ...requests]
                .map(row => valueOf(row, 'pack'))
                .filter((uri): uri is string => Boolean(uri) && isSparqlSafeIri(uri!) && !this.isLocal(uri!))
            )
          ].slice(0, FORGET_MAX_PACKS);
          for (const packUri of packs) {
            if (!(await findActorDomainBlock(ctx, curatorUri, packUri, { strict: true }))) continue;
            await this.memberAnswer(ctx, curatorUri, packUri, 'revoke');
            removed += 1;
          }
          if (unknown) throw new Error('some bridged accounts could not be looked up');
          return { removed };
        } catch (error) {
          this.logger.warn('[starter-packs] removing domain-blocked accounts will run again', {
            attempt,
            error: (error as Error)?.message
          });
          this.scheduleRetry(`${PACKS_SERVICE}.removeDomainBlocked`, { curatorUri }, attempt + 1);
          return { removed: 0, retry: true };
        }
      }
    },

    /**
     * Accounts on a domain the whole server newly blocks leave every pack here (every curator's). Runs every few
     * minutes on one cell at a time: the domains already swept are kept in Valkey/Redis, so only new ones cost a
     * pass over the accounts. When the list or any curator's packs cannot be read, nothing is marked swept and the
     * next run tries again; with Valkey/Redis down the sweep waits (adding an account still checks the list).
     */
    /**
     * Writes a pack's ATProto form (a Bluesky list, its items and a starter pack in the curator's own repo), or
     * removes it, through the sidecar. Retried when the sidecar or the repo cannot be reached; a request the
     * sidecar refuses as malformed is logged and not retried.
     */
    syncPackToAtproto: {
      visibility: 'protected',
      params: {
        curatorUri: { type: 'string', min: 1 },
        packUri: { type: 'string', min: 1 },
        attempt: { type: 'number', optional: true }
      },
      async handler(this: Self, ctx: StarterPacksContext) {
        const curatorUri = ctx.params.curatorUri as string;
        const packUri = ctx.params.packUri as string;
        const attempt = Number(ctx.params.attempt) || 0;
        if (!this.settings.atprotoSync || !this.isLocal(curatorUri) || !isSparqlSafeIri(packUri)) {
          return { state: 'skipped' };
        }
        const { consentSidecarUrl, consentSidecarToken, atprotoSyncTimeoutMs } = this.settings;
        const retry = (reason: string) => {
          this.logger.warn('[starter-packs] writing a pack to ATProto will run again', { packUri, attempt, reason });
          this.scheduleRetry(`${PACKS_SERVICE}.syncPackToAtproto`, { curatorUri, packUri }, attempt + 1);
          return { state: 'retry' };
        };
        if (!consentSidecarUrl || !consentSidecarToken) return { state: 'skipped', reason: 'no sidecar token' };
        // One sync of a pack at a time, on every cell: the pack is read and sent under the same lock, so an older
        // read can never be sent after a newer one (a pack made private stays removed). A busy lock runs it later.
        let outcome: { state: string; reason?: unknown } | { retry: string };
        try {
          outcome = await withRedisLock(
            () => this.lockRedis(),
            `atproto-sync:${packUri}`,
            async () => {
              let body: JsonObject;
              try {
                body = await this.atprotoSyncBody(ctx, curatorUri, packUri, attempt);
              } catch (error) {
                return { retry: (error as Error)?.message || 'pack unreadable' };
              }
              let response: Response;
              try {
                response = await fetch(`${consentSidecarUrl}/internal/starter-packs/atproto`, {
                  method: 'PUT',
                  headers: { 'content-type': 'application/json', authorization: `Bearer ${consentSidecarToken}` },
                  body: JSON.stringify(body),
                  signal: AbortSignal.timeout(atprotoSyncTimeoutMs)
                });
              } catch (error) {
                return { retry: (error as Error)?.message || 'request failed' };
              }
              if (response.status === 400 || response.status === 401) {
                this.logger.warn('[starter-packs] the sidecar refused a pack for ATProto', {
                  packUri,
                  status: response.status
                });
                return { state: 'refused' };
              }
              if (!response.ok) return { retry: `sidecar answered ${response.status}` };
              const answer = (await response.json().catch(() => ({}))) as { state?: unknown; reason?: unknown };
              return { state: typeof answer.state === 'string' ? answer.state : 'unknown', reason: answer.reason };
            },
            {
              ttlMs: atprotoSyncTimeoutMs + 30_000,
              waitMs: this.settings.lockWaitMs,
              prefix: 'apods:starter-pack-lock:'
            }
          );
        } catch (error) {
          if (error instanceof RedisLockBusyError || error instanceof RedisLockUnavailableError) {
            return retry(
              error instanceof RedisLockBusyError ? 'another sync of the pack is running' : 'lock store down'
            );
          }
          throw error;
        }
        return 'retry' in outcome ? retry(outcome.retry) : outcome;
      }
    },

    sweepServerDomainBlocks: {
      visibility: 'protected',
      async handler(this: Self, ctx: StarterPacksContext) {
        const domains = await this.serverBlockedDomains(true);
        const key = 'apods:starter-pack-server-blocks:swept';
        const redis = (await this.lockRedis()) as unknown as {
          get?: (key: string) => Promise<string | null>;
          set?: (key: string, value: string) => Promise<unknown>;
        };
        if (typeof redis.get !== 'function' || typeof redis.set !== 'function') return { removed: 0, skipped: true };
        // { domain: when it was first swept }. A domain is swept again until every cell's cached list has had time
        // to include it (and additions already past their check have landed): one catch-up sweep at least.
        let swept: Record<string, number> = {};
        try {
          const parsed = JSON.parse((await redis.get(key)) || '{}');
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            for (const [domain, at] of Object.entries(parsed)) if (typeof at === 'number') swept[domain] = at;
          }
        } catch {
          swept = {};
        }
        const now = Date.now();
        const settleMs = 2 * this.settings.serverBlocksCacheMs + this.settings.lockWaitMs + 60_000;
        const fresh = new Set([...domains].filter(d => !(d in swept) || now - swept[d]! < settleMs));
        // A domain unblocked since is forgotten, so blocking it again sweeps again.
        const next: Record<string, number> = {};
        for (const domain of domains) next[domain] = swept[domain] ?? now;
        if (fresh.size === 0) {
          if (Object.keys(swept).length !== domains.size) await redis.set(key, JSON.stringify(next));
          return { removed: 0 };
        }
        try {
          return await withRedisLock(
            () => this.lockRedis(),
            'server-domain-block-sweep',
            async () => {
              const accounts = ((await ctx.call('auth.account.find')) as { webId?: unknown }[] | null) || [];
              let removed = 0;
              const failures: unknown[] = [];
              for (const account of accounts) {
                const webId = typeof account?.webId === 'string' ? account.webId : null;
                if (!webId || !isSparqlSafeIri(webId) || !this.isLocal(webId)) continue;
                try {
                  removed += await this.removeFromCuratorPacks(ctx, webId, async members => {
                    const going = new Set<string>();
                    for (const member of members) {
                      if (this.serverBlocksHost(member.actorUri, fresh)) going.add(member.actorUri);
                    }
                    return going;
                  });
                  // Bridged accounts, by the server the person is on. One whose server is gone holds nothing up.
                  removed += await this.removeFromCuratorPacks(ctx, webId, async members => {
                    const { people } = await this.originalsAmong(members);
                    return new Set(
                      [...people].filter(([, own]) => this.serverBlocksHost(own, fresh)).map(([did]) => did)
                    );
                  });
                } catch (error) {
                  failures.push(error);
                }
              }
              if (failures.length > 0) {
                this.logger.warn('[starter-packs] the server-wide domain block sweep will run again', {
                  failed: failures.length,
                  error: (failures[0] as Error)?.message
                });
                return { removed, retry: true };
              }
              await redis.set!(key, JSON.stringify(next));
              return { removed };
            },
            { ttlMs: 120_000, waitMs: 0, prefix: 'apods:starter-pack-lock:' }
          );
        } catch (error) {
          if (error instanceof RedisLockBusyError) return { removed: 0, busy: true };
          throw error;
        }
      }
    },

    /** A curator's Block of an account: the account leaves the curator's packs (again later when it cannot run). */
    removeBlockedAccount: {
      visibility: 'protected',
      params: {
        curatorUri: { type: 'string', min: 1 },
        actorUri: { type: 'string', min: 1 },
        attempt: { type: 'number', optional: true }
      },
      async handler(this: Self, ctx: StarterPacksContext) {
        const curatorUri = ctx.params.curatorUri as string;
        const actorUri = ctx.params.actorUri as string;
        const attempt = Number(ctx.params.attempt) || 0;
        if (!isSparqlSafeIri(curatorUri) || !this.isLocal(curatorUri)) return { removed: 0 };
        try {
          let removed = await this.removeFromCuratorPacks(
            ctx,
            curatorUri,
            members => new Set(members.filter(m => sameIri(m.actorUri, actorUri)).map(m => m.actorUri))
          );
          // The same person may be in a pack by their other account (a bridged one).
          let unknown = false;
          removed += await this.removeFromCuratorPacks(ctx, curatorUri, async members => {
            const same = await this.samePersonAmong(members, actorUri);
            unknown ||= same.unknown;
            return same.accounts;
          });
          if (unknown) throw new Error('some bridged accounts could not be looked up');
          return { removed };
        } catch (error) {
          this.logger.warn('[starter-packs] removing a blocked account will run again', {
            attempt,
            error: (error as Error)?.message
          });
          this.scheduleRetry(`${PACKS_SERVICE}.removeBlockedAccount`, { curatorUri, actorUri }, attempt + 1);
          return { removed: 0, retry: true };
        }
      }
    },

    forgetAccount: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1 } },
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = ctx.params.webId as string;
        const result = { memberships: 0, packs: 0 };
        if (!isSparqlSafeIri(webId) || !this.isLocal(webId)) return result;
        const budget = { left: FORGET_MAX_RECORDS };
        try {
          result.memberships = await this.revokeMembershipsFor(ctx, webId, null);
        } catch (error) {
          this.logger.warn('[starter-packs] could not revoke the memberships of a deleted account', {
            error: (error as Error)?.message
          });
        }
        try {
          result.packs = await this.forgetCuratorPacks(ctx, webId, budget);
        } catch (error) {
          this.logger.warn('[starter-packs] could not clear the packs of a deleted account', {
            error: (error as Error)?.message
          });
        }
        return result;
      }
    },

    // ----- over ActivityPub (FEP-7aa9) --------------------------------------------------------------------------

    /**
     * Tells the curator's followers, and the accounts elsewhere in it, about a pack (Add, Update, or Remove and Delete), from the curator's outbox.
     * What is sent follows the pack as it is when this runs: an Add or Update only for a pack that is there and
     * discoverable, a Remove only for one that is gone or private. An Add also sends the FeatureRequests still owed
     * (a private pack's accounts elsewhere are asked once it is public). Retried when it fails; a user's change never
     * waits for it.
     */
    announcePack: {
      visibility: 'protected',
      params: {
        curatorUri: { type: 'string', min: 1 },
        packUri: { type: 'string', min: 1 },
        kind: { type: 'enum', values: ['add', 'update', 'remove'] },
        tell: { type: 'array', items: 'string', optional: true },
        attempt: { type: 'number', optional: true }
      },
      async handler(this: Self, ctx: StarterPacksContext) {
        const curatorUri = ctx.params.curatorUri as string;
        const packUri = ctx.params.packUri as string;
        const kind = ctx.params.kind as Announcement;
        const tell = (ctx.params.tell as string[] | undefined) ?? [];
        const attempt = Number(ctx.params.attempt) || 0;
        if (!this.settings.federation || !this.isLocal(curatorUri) || !isSparqlSafeIri(packUri)) return { sent: [] };
        if (!isOnActorPod(packUri, curatorUri)) return { sent: [] };
        try {
          return { sent: await this.sendPackActivities(ctx, curatorUri, packUri, kind, tell) };
        } catch (error) {
          this.logger.warn('[starter-packs] announcing a pack will run again', {
            packUri,
            kind,
            attempt,
            error: (error as Error)?.message
          });
          this.scheduleRetry(`${PACKS_SERVICE}.announcePack`, { curatorUri, packUri, kind, tell }, attempt + 1);
          return { sent: [], retry: true };
        }
      }
    },

    /**
     * Sends the FeatureRequest of each account elsewhere still pending in a discoverable pack (or of `actorUris`
     * only), under the id kept on its item. Sending it again is harmless: the answer names the same id.
     */
    sendFeatureRequests: {
      visibility: 'protected',
      params: {
        curatorUri: { type: 'string', min: 1 },
        packUri: { type: 'string', min: 1 },
        actorUris: { type: 'array', items: 'string', optional: true },
        attempt: { type: 'number', optional: true }
      },
      async handler(this: Self, ctx: StarterPacksContext) {
        const curatorUri = ctx.params.curatorUri as string;
        const packUri = ctx.params.packUri as string;
        const only = ctx.params.actorUris as string[] | undefined;
        const attempt = Number(ctx.params.attempt) || 0;
        if (!this.settings.federation || !this.isLocal(curatorUri) || !isSparqlSafeIri(packUri)) return { sent: 0 };
        try {
          return { sent: await this.sendFeatureRequests(ctx, curatorUri, packUri, only) };
        } catch (error) {
          this.logger.warn('[starter-packs] sending feature requests will run again', {
            packUri,
            attempt,
            error: (error as Error)?.message
          });
          this.scheduleRetry(
            `${PACKS_SERVICE}.sendFeatureRequests`,
            { curatorUri, packUri, ...(only ? { actorUris: only } : {}) },
            attempt + 1
          );
          return { sent: 0, retry: true };
        }
      }
    },

    /**
     * A member here left a pack elsewhere: its curator's server is told (Delete of the member's FeatureAuthorization,
     * by its id). The authorization is already gone from the member's Pod, so it can no longer be fetched whatever
     * happens here; this is retried when it cannot be sent.
     */
    sendRevocation: {
      visibility: 'protected',
      params: {
        memberUri: { type: 'string', min: 1 },
        curatorUri: { type: 'string', min: 1 },
        authorizationUri: { type: 'string', min: 1 },
        attempt: { type: 'number', optional: true }
      },
      async handler(this: Self, ctx: StarterPacksContext) {
        const memberUri = ctx.params.memberUri as string;
        const curatorUri = ctx.params.curatorUri as string;
        const authorizationUri = ctx.params.authorizationUri as string;
        const attempt = Number(ctx.params.attempt) || 0;
        if (!this.settings.federation || !this.isLocal(memberUri) || this.isLocal(curatorUri)) return { sent: false };
        try {
          await this.postAs(ctx, memberUri, authorizationDeleteActivity({ memberUri, curatorUri, authorizationUri }));
          return { sent: true };
        } catch (error) {
          this.logger.warn('[starter-packs] telling a curator of a revocation will run again', {
            attempt,
            error: (error as Error)?.message
          });
          this.scheduleRetry(
            `${PACKS_SERVICE}.sendRevocation`,
            { memberUri, curatorUri, authorizationUri },
            attempt + 1
          );
          return { sent: false, retry: true };
        }
      }
    },

    /**
     * An account elsewhere answered a curator here (Accept or Reject of a FeatureRequest we sent). An Accept is
     * believed only once its FeatureAuthorization, fetched from the member's own server, backs it; when that fetch
     * cannot run, it is tried again later (the member stays pending meanwhile).
     */
    receiveFeatureAnswer: {
      visibility: 'protected',
      params: {
        curatorUri: { type: 'string', min: 1 },
        memberUri: { type: 'string', min: 1 },
        requestId: { type: 'string', min: 1 },
        type: { type: 'enum', values: ['Accept', 'Reject'] },
        authorizationUri: { type: 'string', optional: true, nullable: true },
        attempt: { type: 'number', optional: true }
      },
      async handler(this: Self, ctx: StarterPacksContext) {
        const input = {
          curatorUri: ctx.params.curatorUri as string,
          memberUri: ctx.params.memberUri as string,
          requestId: ctx.params.requestId as string,
          type: ctx.params.type as string,
          authorizationUri: (ctx.params.authorizationUri as string | null | undefined) ?? null
        };
        const attempt = Number(ctx.params.attempt) || 0;
        // One check (and its retries) per Accept at a time: repeating an Accept adds no fetches. A Reject fetches
        // nothing and is always handled, also while an Accept of the same request waits to be checked again.
        const key = input.type === 'Accept' ? `${input.curatorUri} ${input.requestId} ${input.authorizationUri}` : null;
        if (key && attempt === 0 && this.answersInFlight.has(key)) return { result: 'already being checked' };
        if (key) this.answersInFlight.add(key);
        try {
          const result = await this.receiveFeatureAnswer(ctx, input);
          if (key) this.answersInFlight.delete(key);
          return { result };
        } catch (error) {
          this.logger.warn('[starter-packs] checking an answer to a feature request will run again', {
            requestId: input.requestId,
            attempt,
            error: (error as Error)?.message
          });
          if (attempt + 1 > this.settings.retryAttempts) {
            if (key) this.answersInFlight.delete(key);
          } else this.scheduleRetry(`${PACKS_SERVICE}.receiveFeatureAnswer`, input, attempt + 1);
          return { result: 'retry' };
        }
      }
    },

    /**
     * An account elsewhere withdrew (Delete of `objectId`: its FeatureAuthorization, or the account itself): every
     * place it holds in the curator's packs that this names is revoked. Retried when it cannot run.
     */
    receiveRevocation: {
      visibility: 'protected',
      params: {
        curatorUri: { type: 'string', min: 1 },
        memberUri: { type: 'string', min: 1 },
        objectId: { type: 'string', min: 1 },
        attempt: { type: 'number', optional: true }
      },
      async handler(this: Self, ctx: StarterPacksContext) {
        const curatorUri = ctx.params.curatorUri as string;
        const memberUri = ctx.params.memberUri as string;
        const objectId = ctx.params.objectId as string;
        const attempt = Number(ctx.params.attempt) || 0;
        if (!this.isLocal(curatorUri) || this.isLocal(memberUri) || !isSparqlSafeIri(memberUri)) return { revoked: 0 };
        const isAccount = sameIri(objectId, memberUri);
        try {
          const packs = new Set<string>();
          for (const row of await this.findMemberItems(ctx, curatorUri, memberUri)) {
            const packUri = valueOf(row, 'pack');
            if (packUri && (isAccount || sameIri(valueOf(row, 'authorization'), objectId))) packs.add(packUri);
          }
          let revoked = 0;
          for (const packUri of packs) {
            if (await this.revokeRemoteItem(ctx, curatorUri, packUri, memberUri, isAccount ? null : objectId)) {
              revoked += 1;
            }
          }
          return { revoked };
        } catch (error) {
          this.logger.warn('[starter-packs] a revocation will be handled again', {
            attempt,
            error: (error as Error)?.message
          });
          this.scheduleRetry(`${PACKS_SERVICE}.receiveRevocation`, { curatorUri, memberUri, objectId }, attempt + 1);
          return { revoked: 0, retry: true };
        }
      }
    },

    /** A member's approval setting, for their actor document's canFeature (cached briefly; dropped on change). */
    featureApproval: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1 } },
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = ctx.params.webId as string;
        if (!isSparqlSafeIri(webId) || !this.isLocal(webId) || this.podOwnerOf(webId) !== webId) {
          return { approval: null };
        }
        const cached = this.approvalCache.get(webId);
        if (cached && cached.expires > Date.now()) return { approval: cached.approval };
        const approval = await this.approvalOf(ctx, webId);
        if (this.approvalCache.size >= APPROVAL_CACHE_MAX) this.approvalCache.clear();
        this.approvalCache.set(webId, { approval, expires: Date.now() + APPROVAL_CACHE_MS });
        return { approval };
      }
    },

    // ----- the curator's packs ---------------------------------------------------------------------------------

    listMine: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = await this.requireOwner(ctx);
        const uris = await this.listPackUris(ctx, webId);
        const packs = (await Promise.all(uris.map(uri => this.readPack(ctx, uri)))).filter(
          (pack): pack is StarterPack => Boolean(pack) && sameIri(pack!.curator, webId)
        );
        packs.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
        const data = await Promise.all(packs.map(async pack => packForOwner(pack, await this.listMembers(ctx, pack))));
        return { data };
      }
    },

    getMine: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = await this.requireOwner(ctx);
        const pack = await this.resolveOwnPack(ctx, webId, ctx.params.id);
        return { data: packForOwner(pack, await this.listMembers(ctx, pack)) };
      }
    },

    /**
     * Any pack the signed-in account may see, here or elsewhere, for an app to show: a pack here is read from the
     * curator's Pod (a pack that is not discoverable only by its curator), a pack elsewhere from its own origin
     * through the sidecar (never copied). The viewer's blocks apply, either way and block lists included: a pack
     * whose curator stands blocked is not found, and blocked members are left out. A check that cannot run
     * answers 503 rather than showing what it could not check.
     */
    viewPack: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const viewer = await this.requireOwner(ctx);
        const uri = normalizePackAddress(ctx.params.uri, this.localOrigin());
        if (!uri) {
          throw httpError('uri must be the address of a starter pack', 400, 'VALIDATION_ERROR', { field: 'uri' });
        }
        let view: StarterPackView;
        const startedAt = Date.now();
        if (this.isLocal(uri)) {
          const pack = await this.readPack(ctx, uri);
          if (!pack || (!pack.discoverable && !sameIri(pack.curator, viewer))) {
            throw httpError('Not found', 404, 'NOT_FOUND');
          }
          view = viewFromLocalPack(pack, await this.listMembers(ctx, pack));
        } else {
          // Each pack elsewhere is a read of its origin (the sidecar keeps it a few minutes).
          await enforceUserRateLimit(ctx, VIEW_RATE_LIMIT_BUCKET, viewer, this.logger);
          view = await this.readRemotePack(uri);
          // A page elsewhere that names a pack here: that pack is seen at its own address, under its own rules.
          if (this.isLocal(view.uri)) throw httpError('Not found', 404, 'NOT_FOUND');
        }
        const readAt = Date.now();
        const isCurator = sameIri(view.curator, viewer);
        const viewerDid = view.source === 'atproto' ? await this.localDidOf(ctx, viewer).catch((): null => null) : null;
        const isMember = view.members.some(member => sameIri(member.id, viewer) || member.id === viewerDid);
        const hidden = await this.viewerHidden(ctx, viewer, [
          ...(isCurator ? [] : [view.curator]),
          ...view.members.map(member => member.id)
        ]);
        // Times and a count only: never which pack, who asked or who is hidden.
        this.logger.info('[starter-packs] a pack was opened', {
          source: view.source,
          people: view.members.length,
          readMs: readAt - startedAt,
          checksMs: Date.now() - readAt
        });
        if (hidden.has(view.curator)) throw httpError('Not found', 404, 'NOT_FOUND');
        view.members = view.members.filter(member => !hidden.has(member.id));
        return { data: { ...view, viewer: { isCurator, isMember } } };
      }
    },

    createPack: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = await this.requireOwner(ctx);
        let metadata: Partial<StarterPackMetadata>;
        let actorUris: string[] = [];
        try {
          metadata = prepareMetadata(ctx.params, webId, { allowedExtra: ['members'] });
          if (ctx.params.members !== undefined && ctx.params.members !== null) {
            actorUris = normalizeActorUris({ actorUris: ctx.params.members }, this.localOrigin());
          }
        } catch (error) {
          this.inputError(error);
        }
        await this.rateLimit(ctx, webId);
        await this.checkImages(ctx, webId, metadata!);
        const { addresses, unchecked } = await this.packAddresses(ctx, webId, actorUris);
        actorUris = await this.resolveLocalDids(ctx, addresses);

        // One creation at a time per curator, so that two cannot both pass the limit.
        return this.withLock(`curator:${webId}`, async () => {
          const existing = await this.listPackUris(ctx, webId);
          if (existing.length >= this.settings.maxPacksPerCurator) {
            throw httpError(
              `You can have up to ${this.settings.maxPacksPerCurator} starter packs`,
              422,
              'STARTER_PACK_LIMIT_REACHED'
            );
          }
          const containerUri = await this.ensureContainer(ctx, PACKS_SERVICE, webId);
          const packUri = await this.newResourceUri(ctx, containerUri, webId);
          const now = new Date().toISOString();
          const pack: StarterPack = {
            ...(metadata! as StarterPackMetadata),
            uri: packUri,
            curator: webId,
            createdAt: now,
            updatedAt: now
          };

          return this.withPackLock(packUri, async () => {
            const created: CreatedRecords = { items: [], authorizations: [], requests: [] };
            const members: StarterPackMember[] = [];
            let results: AdditionResult[];
            try {
              await ctx.call(
                'ldp.container.post',
                {
                  containerUri,
                  resource: packToResource({ ...pack, uri: null }, { baseUrl: this.settings.baseUrl }),
                  contentType: MIME_TYPES.JSON,
                  webId: 'system',
                  forcedResourceUri: packUri
                },
                this.systemOpts(webId)
              );
              // The curator first: Bluesky lists the creator in their own pack.
              results = await this.addMembers(
                ctx,
                pack,
                members,
                [webId, ...actorUris.filter(uri => !sameIri(uri, webId))],
                now,
                created,
                false,
                unchecked
              );
            } catch (error) {
              await this.rollback(ctx, created);
              await this.deleteResource(ctx, packUri).catch(() => undefined);
              throw error;
            }
            const response: JsonObject = { data: packForOwner(pack, members), members: results.slice(1) };
            if (pack.discoverable) {
              try {
                await this.setPublic(ctx, pack, members, true);
              } catch (error) {
                // The pack is kept (private): saving it again with discoverable repairs it.
                this.logger.warn('[starter-packs] could not make a new pack public', {
                  packUri,
                  error: (error as Error)?.message
                });
                response.warning = { ...VISIBILITY_WARNING };
              }
            }
            this.emitChanged(ctx, webId, packUri, 'created');
            return response;
          });
        });
      }
    },

    updatePack: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = await this.requireOwner(ctx);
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
          const pack = await this.packUnderLock(ctx, found.uri!);
          const wasDiscoverable = pack.discoverable;
          Object.assign(pack, changes!, { updatedAt: new Date().toISOString() });
          await this.writePack(ctx, pack);
          const members = await this.listMembers(ctx, pack);
          try {
            if (Object.prototype.hasOwnProperty.call(changes!, 'discoverable')) {
              // Re-applied whenever the request names it (idempotent): a change that failed half-way is repaired
              // by saving the pack again.
              await this.setPublic(ctx, pack, members, pack.discoverable);
            } else if (pack.discoverable && (changes!.avatar || changes!.banner)) {
              await this.publishImages(ctx, pack);
            }
          } catch (error) {
            this.logger.warn('[starter-packs] could not change the visibility of a pack', {
              packUri: pack.uri,
              error: (error as Error)?.message
            });
            // Made private: other servers are told now, whatever is left to repair here.
            if (wasDiscoverable && !pack.discoverable)
              this.emitChanged(ctx, webId, pack.uri!, 'updated', 'remove', this.accountsElsewhere(members));
            throw httpError(VISIBILITY_WARNING.message, 503, VISIBILITY_WARNING.code, { retryable: true });
          }
          // Followers are told: a pack made public is added, one made private removed, any other change updated.
          // Saving again with the same visibility repairs a change that failed half-way (its flag already written),
          // so naming `discoverable` announces it again: Add (with the FeatureRequests owed) or Remove and Delete.
          const named = Object.prototype.hasOwnProperty.call(changes!, 'discoverable');
          const announcement: Announcement | null = pack.discoverable
            ? !wasDiscoverable || named
              ? 'add'
              : 'update'
            : wasDiscoverable || named
              ? 'remove'
              : null;
          this.emitChanged(
            ctx,
            webId,
            pack.uri!,
            'updated',
            announcement,
            announcement === 'remove' ? this.accountsElsewhere(members) : []
          );
          return { data: packForOwner(pack, members) };
        });
      }
    },

    removePack: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = await this.requireOwner(ctx);
        await this.rateLimit(ctx, webId);
        const found = await this.resolveOwnPack(ctx, webId, ctx.params.id);
        return this.withPackLock(found.uri!, async () => {
          const pack = await this.packUnderLock(ctx, found.uri!);
          const members = await this.listMembers(ctx, pack);
          if (pack.discoverable) {
            // Unlisted first; the pack's own rights go with it.
            const collectionUri = this.featuredCollectionsUri(pack.curator);
            await ctx
              .call(
                'activitypub.collection.remove',
                { collectionUri, itemUri: pack.uri },
                this.systemOpts(pack.curator)
              )
              .catch(error =>
                this.logger.warn('[starter-packs] could not unlist a deleted pack', {
                  packUri: pack.uri,
                  error: (error as Error)?.message
                })
              );
          }
          await ctx.call('ldp.resource.delete', { resourceUri: pack.uri, webId: 'system' }, this.systemOpts(webId));
          for (const member of members) {
            // The members' consent records on this provider go with it (nothing to keep them for).
            if (this.isLocal(member.actorUri)) {
              await this.deleteMemberSide(ctx, member.actorUri, pack.uri!, member.featureAuthorization).catch(error =>
                this.logger.warn('[starter-packs] could not delete a member record of a deleted pack', {
                  packUri: pack.uri,
                  error: (error as Error)?.message
                })
              );
            }
            if (member.itemUri) {
              await this.deleteItem(ctx, member.itemUri, member.actorUri).catch(error =>
                this.logger.warn('[starter-packs] could not delete an item of a deleted pack', {
                  packUri: pack.uri,
                  error: (error as Error)?.message
                })
              );
            }
          }
          this.emitChanged(
            ctx,
            webId,
            pack.uri!,
            'deleted',
            pack.discoverable ? 'remove' : null,
            this.accountsElsewhere(members)
          );
          return { deleted: true, id: packIdOf(pack.uri!) };
        });
      }
    },

    addMembersToPack: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = await this.requireOwner(ctx);
        let actorUris: string[];
        try {
          actorUris = normalizeActorUris(ctx.params, this.localOrigin());
        } catch (error) {
          this.inputError(error);
        }
        await this.rateLimit(ctx, webId);
        const { addresses, unchecked } = await this.packAddresses(ctx, webId, actorUris!);
        actorUris = await this.resolveLocalDids(ctx, addresses);
        const found = await this.resolveOwnPack(ctx, webId, ctx.params.id);
        return this.withPackLock(found.uri!, async () => {
          const pack = await this.packUnderLock(ctx, found.uri!);
          const members = await this.listMembers(ctx, pack);
          const now = new Date().toISOString();
          const created: CreatedRecords = { items: [], authorizations: [], requests: [] };
          let results: AdditionResult[];
          try {
            results = await this.addMembers(ctx, pack, members, actorUris!, now, created, pack.discoverable, unchecked);
          } catch (error) {
            await this.rollback(ctx, created);
            throw error;
          }
          if (results.some(result => result.result === 'accepted' || result.result === 'pending')) {
            // Followers see accepted members only: a pending one changes nothing for them yet.
            const accepted = results.some(result => result.result === 'accepted');
            this.emitChanged(ctx, webId, pack.uri!, 'members', accepted ? 'update' : null);
          }
          // The accounts elsewhere just asked get their FeatureRequest (a private pack's wait until it is public:
          // their server could not read it to check the request).
          const asked = results
            .filter(result => result.result === 'pending' && !this.isLocal(result.actorUri))
            .map(result => result.actorUri);
          if (asked.length > 0 && pack.discoverable) {
            this.queueAction(`${PACKS_SERVICE}.sendFeatureRequests`, {
              curatorUri: webId,
              packUri: pack.uri,
              actorUris: asked
            });
          }
          return { data: packForOwner(pack, members), members: results };
        });
      }
    },

    removeMembersFromPack: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = await this.requireOwner(ctx);
        let actorUris: string[];
        try {
          actorUris = normalizeActorUris(ctx.params, this.localOrigin());
        } catch (error) {
          this.inputError(error);
        }
        await this.rateLimit(ctx, webId);
        actorUris = await this.resolveLocalDids(ctx, actorUris!);
        const found = await this.resolveOwnPack(ctx, webId, ctx.params.id);
        // Someone may be in the pack by their other account (see packAddresses); looked up before the lock is held.
        const current = await this.listMembers(ctx, found);
        const stored = new Map<string, string>();
        for (const actorUri of actorUris) {
          if (findMember(current, actorUri)) continue;
          const { accounts, unknown } = await this.samePersonAmong(current, actorUri);
          const [other] = accounts;
          if (other) stored.set(actorUri, other);
          else if (unknown) throw httpError('Could not look this account up right now', 503, 'STARTER_PACK_DID_LOOKUP');
        }
        return this.withPackLock(found.uri!, async () => {
          const pack = await this.packUnderLock(ctx, found.uri!);
          let members = await this.listMembers(ctx, pack);
          const removed: StarterPackMember[] = [];
          const results = actorUris!.map(actorUri => {
            const member = findMember(members, stored.get(actorUri) ?? actorUri);
            if (!member) return { actorUri, result: 'not_member' };
            // Declined and revoked entries stay, so that the account is not asked again.
            if (member.state === 'rejected' || member.state === 'revoked') return { actorUri, result: 'kept' };
            if (!removed.includes(member)) removed.push(member);
            return { actorUri, result: 'removed' };
          });
          for (const member of removed) {
            // The item first: a failure in between leaves the member unfeatured, never featured without consent.
            if (member.itemUri) await this.deleteItem(ctx, member.itemUri, member.actorUri);
            if (this.isLocal(member.actorUri)) {
              await this.deleteMemberSide(ctx, member.actorUri, pack.uri!, member.featureAuthorization).catch(error =>
                this.logger.warn('[starter-packs] could not delete the record of a removed member', {
                  packUri: pack.uri,
                  error: (error as Error)?.message
                })
              );
            }
          }
          if (removed.length > 0) {
            members = members.filter(member => !removed.includes(member));
            const anyAccepted = removed.some(member => member.state === 'accepted');
            this.emitChanged(
              ctx,
              webId,
              pack.uri!,
              'members',
              anyAccepted ? 'update' : null,
              this.accountsElsewhere(removed)
            );
          }
          return { data: packForOwner(pack, members), members: results };
        });
      }
    },

    // ----- the member's side -----------------------------------------------------------------------------------

    featuringMe: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = await this.requireOwner(ctx);
        const [authorizations, requests] = await Promise.all([
          this.findAuthorizations(ctx, webId),
          this.findRequests(ctx, webId)
        ]);
        const states = new Map<string, { state: MemberState; curator: string | null }>();
        for (const row of this.consentRows(requests)) {
          if (row.pack) states.set(row.pack, { state: 'pending', curator: row.curator });
        }
        for (const row of this.consentRows(authorizations)) {
          if (row.pack) states.set(row.pack, { state: 'accepted', curator: row.curator });
        }
        const entries = [...states.entries()].slice(0, 200);
        const data = (
          await Promise.all(
            entries.map(async ([packUri, { state, curator }]) => {
              // A pack elsewhere is its server's to show: what the member's own records say of it.
              if (!this.isLocal(packUri)) return curator ? { uri: packUri, curator, state, remote: true } : null;
              const pack = await this.readPack(ctx, packUri);
              return pack ? packForMember(pack, await this.listMembers(ctx, pack), webId, state) : null;
            })
          )
        ).filter(Boolean);
        return { data };
      }
    },

    listRequests: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = await this.requireOwner(ctx);
        const rows = this.consentRows(await this.findRequests(ctx, webId));
        const packUris = [...new Set(rows.map(row => row.pack).filter((uri): uri is string => Boolean(uri)))];
        const data = (
          await Promise.all(
            packUris.slice(0, 200).map(async packUri => {
              if (!this.isLocal(packUri)) {
                // A request from a curator elsewhere: answerable once it names who asked and their request.
                const row = rows.find(r => r.pack === packUri && r.curator && r.requestId);
                return row ? { uri: packUri, curator: row.curator, state: 'pending', remote: true } : null;
              }
              const pack = await this.readPack(ctx, packUri);
              if (!pack) return null;
              const members = await this.listMembers(ctx, pack);
              if (findMember(members, webId)?.state !== 'pending') return null;
              return packForMember(pack, members, webId, 'pending');
            })
          )
        ).filter(Boolean);
        return { data };
      }
    },

    acceptRequest: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = await this.requireOwner(ctx);
        await this.rateLimit(ctx, webId);
        return this.memberAnswer(ctx, webId, ctx.params.packUri, 'accept');
      }
    },

    declineRequest: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = await this.requireOwner(ctx);
        await this.rateLimit(ctx, webId);
        return this.memberAnswer(ctx, webId, ctx.params.packUri, 'decline');
      }
    },

    removeMe: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = await this.requireOwner(ctx);
        await this.rateLimit(ctx, webId);
        const packUri = ctx.params.packUri;
        if (typeof packUri === 'string' && packUri.trim().startsWith('at://')) {
          return this.leaveAtprotoPack(webId, packUri.trim(), ctx.params.undo !== true);
        }
        return this.memberAnswer(ctx, webId, packUri, 'revoke');
      }
    },

    /**
     * The sidecar saw an account leave one of our packs on Bluesky (its public app.bsky.graph.referencelistoptout):
     * it leaves the pack here too, and so on every network.
     */
    leftOnAtproto: {
      visibility: 'published',
      async handler(this: Self, ctx: StarterPacksContext) {
        const { curatorWebId, packUri, memberDid } = ctx.params;
        if (
          typeof curatorWebId !== 'string' ||
          typeof packUri !== 'string' ||
          !isAtprotoMember(memberDid) ||
          ![curatorWebId, packUri].every(uri => isSparqlSafeIri(uri) && this.isLocal(uri))
        ) {
          throw httpError('send curatorWebId, packUri and memberDid', 400, 'VALIDATION_ERROR');
        }
        let [member = memberDid] = await this.resolveLocalDids(ctx, [memberDid]);
        if (member === memberDid) {
          if (await this.revokeRemoteItem(ctx, curatorWebId, packUri, member, null)) return { left: true };
          // A fediverse account is in the pack as itself, and left as its bridged copy. When the copy cannot be looked
          // up now, the sidecar is told so and reports it again.
          const own = await this.originalOf(memberDid);
          if (!own) return { left: false };
          member = own;
        }
        if (this.isLocal(member)) {
          // An account here: its own consent record goes too.
          const { data } = (await this.memberAnswer(ctx, member, packUri, 'revoke')) as {
            data: { state: string | null };
          };
          return { left: data.state !== null };
        }
        return { left: await this.revokeRemoteItem(ctx, curatorWebId, packUri, member, null) };
      }
    },

    getApproval: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = await this.requireOwner(ctx);
        return { data: { approval: await this.approvalOf(ctx, webId) } };
      }
    },

    /**
     * The member's approval preference. Changing it from manual to automatic leaves the requests already made
     * pending (the member answers them; nothing is accepted on their behalf).
     */
    setApproval: {
      async handler(this: Self, ctx: StarterPacksContext) {
        const webId = await this.requireOwner(ctx);
        const approval = ctx.params.approval;
        if (!(FEATURES_APPROVAL_VALUES as readonly unknown[]).includes(approval)) {
          throw httpError('approval must be automatic or manual', 400, 'VALIDATION_ERROR', { field: 'approval' });
        }
        await this.rateLimit(ctx, webId);
        const now = new Date().toISOString();
        const existing = await this.preferenceResourceOf(ctx, webId);
        // The same resource the Settings API keeps preferences as (apods:Preference in <pod>/data/).
        const context = {
          apods: SETTINGS_APODS,
          dc: DC,
          type: '@type',
          id: '@id',
          category: 'apods:category',
          value: 'apods:value',
          schemaVersion: 'apods:schemaVersion',
          createdAt: 'dc:created',
          updatedAt: 'dc:modified'
        };
        if (existing) {
          // Read, change the value, write back: every other field of the preference is kept as it is (SemApps then
          // writes only the triples that changed).
          const current = await ctx.call<JsonObject>('ldp.resource.get', {
            resourceUri: existing,
            accept: MIME_TYPES.JSON,
            jsonContext: context,
            webId
          });
          if (current?.value === approval) return { data: { approval } };
          await ctx.call('ldp.resource.put', {
            resource: { ...current, '@context': context, id: existing, value: approval, updatedAt: now },
            contentType: MIME_TYPES.JSON,
            webId
          });
        } else {
          await ctx.call('ldp.container.post', {
            containerUri: `${podBaseOf(webId)}data/`,
            resource: {
              '@context': context,
              type: 'apods:Preference',
              category: FEATURES_PREFERENCE_CATEGORY,
              value: approval,
              schemaVersion: 1,
              createdAt: now,
              updatedAt: now
            },
            contentType: MIME_TYPES.JSON,
            webId
          });
        }
        // Their actor document shows the new policy (every node drops its cached copy).
        this.approvalCache.delete(webId);
        try {
          await this.broker.broadcast?.(APPROVAL_CHANGED_EVENT, { webId });
        } catch (error) {
          this.logger.warn('[starter-packs] could not tell the other nodes of an approval change', {
            error: (error as Error)?.message
          });
        }
        return { data: { approval } };
      }
    }
  },

  events: {
    /** A member's approval setting changed (every node hears it). */
    [APPROVAL_CHANGED_EVENT](this: Self, ctx: { params?: { webId?: unknown } }) {
      const webId = ctx?.params?.webId;
      if (typeof webId === 'string') this.approvalCache.delete(webId);
    },
    /** The curator's domain blocklists changed (emitted to one node). */
    [DOMAIN_BLOCKS_CHANGED_EVENT](this: Self, ctx: { params?: { webId?: unknown } }) {
      const webId = ctx?.params?.webId;
      if (typeof webId !== 'string' || !isSparqlSafeIri(webId) || !this.isLocal(webId)) return;
      Promise.resolve(this.broker.call(`${PACKS_SERVICE}.removeDomainBlocked`, { curatorUri: webId })).catch(
        (error: unknown) =>
          this.logger.warn('[starter-packs] could not check domain blocks', { error: (error as Error)?.message })
      );
    },
    /** An ATProto block or block-list change of an account here (every node hears it; one recheck runs). */
    'atproto.block-enforcement.invalidate'(this: Self, ctx: { params?: { ownerUri?: unknown } }) {
      const ownerUri = ctx?.params?.ownerUri;
      if (typeof ownerUri === 'string' && isSparqlSafeIri(ownerUri) && this.isLocal(ownerUri)) {
        void this.scheduleAtprotoRecheck(ownerUri);
      }
    }
  },

  activities: {
    /**
     * A Block through an outbox here: an account here blocking a curator (here or elsewhere) leaves the curator's
     * packs (revoked; a curator elsewhere is told); a curator blocking an account takes it out of their own packs.
     * A Block received from an account elsewhere takes it out of the blocked curator's packs.
     */
    revokeOnBlock: {
      async match(activity: JsonObject) {
        return { match: typesOf(activity).includes(ACTIVITY_TYPES.BLOCK), dereferencedActivity: activity };
      },
      async onEmit(this: Self, ctx: StarterPacksContext, activity: JsonObject, emitterUri: string) {
        // Never throw, and never hold the Block up (an error here would undo it in the outbox): both steps run
        // apart from it, each on its own; taking the account out of the packs is retried when it cannot run.
        const blocked = idOf(activity?.object);
        if (!blocked || !isSparqlSafeIri(blocked) || sameIri(blocked, emitterUri)) return;
        if (this.isLocal(emitterUri)) {
          Promise.resolve()
            .then(() => this.revokeMembershipsFor(ctx, emitterUri, blocked))
            .catch(error =>
              this.logger.warn('[starter-packs] could not revoke memberships after a block', {
                memberUri: emitterUri,
                error: (error as Error)?.message
              })
            );
        }
        if (this.isLocal(emitterUri)) {
          Promise.resolve()
            .then(() =>
              this.broker.call(`${PACKS_SERVICE}.removeBlockedAccount`, { curatorUri: emitterUri, actorUri: blocked })
            )
            .catch(error =>
              this.logger.warn('[starter-packs] could not take a blocked account out of the packs', {
                error: (error as Error)?.message
              })
            );
        }
      },
      async onReceive(this: Self, ctx: StarterPacksContext, activity: JsonObject, recipientUri: string) {
        const blocker = idOf(activity?.actor);
        if (!blocker || this.isLocal(blocker) || !isSparqlSafeIri(blocker)) return;
        if (!sameIri(idOf(activity?.object), recipientUri) || !this.isLocal(recipientUri)) return;
        // Apart from the inbox, and retried when it cannot run (removeBlockedAccount does).
        this.queueAction(`${PACKS_SERVICE}.removeBlockedAccount`, { curatorUri: recipientUri, actorUri: blocker });
      }
    },

    /** An account elsewhere answers a curator here: Accept or Reject of a FeatureRequest this provider sent. */
    featureAnswer: {
      async match(activity: JsonObject) {
        const types = typesOf(activity);
        const answer = types.includes('Accept') || types.includes('Reject');
        // Only answers naming one of our FeatureRequests (the Accepts of follows and the rest are left alone).
        const named = answer && String(idOf(activity?.object) || '').includes('#feature-request-');
        return { match: named, dereferencedActivity: activity };
      },
      async onReceive(this: Self, ctx: StarterPacksContext, activity: JsonObject, recipientUri: string) {
        if (!this.settings.federation) return;
        const memberUri = idOf(activity?.actor);
        const requestId = idOf(activity?.object);
        if (!memberUri || this.isLocal(memberUri) || !isSparqlSafeIri(memberUri)) return;
        if (!isFeatureRequestIdOf(requestId, recipientUri)) return;
        const type = typesOf(activity).includes('Accept') ? 'Accept' : 'Reject';
        const result = idOf(activity?.result);
        // Never throws into the inbox: what cannot be checked now is checked again later.
        await Promise.resolve(
          this.broker.call(`${PACKS_SERVICE}.receiveFeatureAnswer`, {
            curatorUri: recipientUri,
            memberUri,
            requestId,
            type,
            authorizationUri: result && isSparqlSafeIri(result) ? result : null
          })
        ).catch(error =>
          this.logger.warn('[starter-packs] could not handle an answer to a feature request', {
            error: (error as Error)?.message
          })
        );
      }
    },

    /**
     * An account elsewhere revokes its consent (Delete of its FeatureAuthorization, by id) or is deleted (Delete of
     * the account): its place in a curator's packs here is revoked. One lookup per Delete naming an id on the
     * sender's own server; Deletes of posts (a Tombstone or another object) are left alone.
     */
    featureRevocation: {
      async match(activity: JsonObject) {
        return { match: typesOf(activity).includes(ACTIVITY_TYPES.DELETE), dereferencedActivity: activity };
      },
      async onReceive(this: Self, ctx: StarterPacksContext, activity: JsonObject, recipientUri: string) {
        if (!this.settings.federation) return;
        const memberUri = idOf(activity?.actor);
        const object = activity?.object;
        const objectId = idOf(object);
        if (!memberUri || !objectId || this.isLocal(memberUri) || !this.isLocal(recipientUri)) return;
        if (!isSparqlSafeIri(memberUri) || !isSparqlSafeIri(objectId) || !sameOrigin(objectId, memberUri)) return;
        const isAccount = sameIri(objectId, memberUri);
        if (isObject(object) && typesOf(object).length > 0 && !isAccount && !hasType(object, 'FeatureAuthorization')) {
          return;
        }
        // Never throws into the inbox: a lookup that cannot run is tried again later (revoking must not be lost).
        await Promise.resolve(
          this.broker.call(`${PACKS_SERVICE}.receiveRevocation`, { curatorUri: recipientUri, memberUri, objectId })
        ).catch(error =>
          this.logger.warn('[starter-packs] could not handle a revocation', { error: (error as Error)?.message })
        );
      }
    },

    /** A curator elsewhere asks to feature an account here (FeatureRequest): answered as the member's setting says. */
    featureRequest: {
      async match(activity: JsonObject) {
        return { match: isFeatureRequest(activity), dereferencedActivity: activity };
      },
      async onReceive(this: Self, ctx: StarterPacksContext, activity: JsonObject, recipientUri: string) {
        if (!this.settings.federation) return;
        try {
          const outcome = await this.receiveFeatureRequest(ctx, activity, recipientUri);
          this.logger.info('[starter-packs] feature request', { outcome, request: idOf(activity) });
        } catch (error) {
          // Not answered: the curator's server may ask again.
          this.logger.warn('[starter-packs] could not answer a feature request', {
            request: idOf(activity),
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
     * The owner a call is for: the signed-in owner, or the person an app acts for (a Solid-OIDC token carries the
     * app as webId and the person as impersonatedUser). A pack is published as its owner, and being in one is
     * answered as them, so the app must be registered by that person and hold apods:PostOutbox; the refusal names
     * the right. What follows runs as the owner, not as the app.
     */
    async requireOwner(this: Self, ctx: StarterPacksContext) {
      const caller = ctx.meta.webId;
      const impersonated = typeof ctx.meta.impersonatedUser === 'string' ? ctx.meta.impersonatedUser.trim() : '';
      const owner = impersonated || caller;
      if (!caller || caller === 'anon' || caller === 'system') throw httpError('Unauthorized', 401, 'UNAUTHORIZED');
      if (!owner || !isSparqlSafeIri(owner) || !this.isLocal(owner)) {
        throw httpError('Unauthorized', 401, 'UNAUTHORIZED');
      }
      if (owner !== caller) {
        const app = { appUri: caller, podOwner: owner };
        let rights: unknown = [];
        try {
          if (await ctx.call('app-registrations.isRegistered', app)) {
            rights = await ctx.call('access-authorizations.getSpecialRights', app);
          }
        } catch (error) {
          this.logger.warn('[starter-packs] could not read the rights of an app', { error: (error as Error)?.message });
          throw httpError('Could not check the application right now, try again later', 503, 'APP_RIGHTS_CHECK');
        }
        if (!Array.isArray(rights) || !rights.includes(POST_OUTBOX)) {
          throw httpError('The application may not manage starter packs (apods:PostOutbox)', 403, 'FORBIDDEN', {
            missingRight: POST_OUTBOX
          });
        }
        ctx.meta.webId = owner;
        ctx.meta.impersonatedUser = undefined;
      }
      return owner;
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
                throw httpError('This starter pack is being changed, try again in a moment', 409, 'STARTER_PACK_BUSY');
              }
              if (error instanceof RedisLockUnavailableError) {
                this.logger.warn('[starter-packs] lock store unavailable', { error: error.message });
                throw httpError(
                  'Starter packs are unavailable right now, try again shortly',
                  503,
                  'STARTER_PACK_LOCK',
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

    withPackLock<T>(this: Self, packUri: string, task: () => Promise<T>): Promise<T> {
      return this.withLock(`pack:${packUri}`, task);
    },

    /**
     * After every change: the `starter-packs.changed` event, and what the curator's followers are told over
     * ActivityPub (`announcement`; by default an Add for a new pack and an Update for a member change), sent apart
     * from the change itself.
     */
    emitChanged(
      this: Self,
      ctx: StarterPacksContext,
      curatorWebId: string,
      packUri: string,
      change: string,
      announcement?: Announcement | null,
      tell: string[] = []
    ) {
      const payload = { curatorWebId, packUri, change };
      try {
        if (ctx.emit) ctx.emit(CHANGED_EVENT, payload);
        else this.broker.emit?.(CHANGED_EVENT, payload);
      } catch (error) {
        this.logger.warn('[starter-packs] could not emit a change', { packUri, error: (error as Error)?.message });
      }
      const kind =
        announcement !== undefined
          ? announcement
          : change === 'created'
            ? 'add'
            : change === 'members' || change === 'member-answer'
              ? 'update'
              : null;
      if (kind) this.queueAnnouncement(curatorWebId, packUri, kind, tell);
      this.queueAtprotoSync(curatorWebId, packUri);
    },

    /** The members on other ActivityPub servers whose place in the pack is public (accepted). */
    accountsElsewhere(this: Self, members: readonly StarterPackMember[]) {
      return members
        .filter(
          member => member.state === 'accepted' && !this.isLocal(member.actorUri) && !isAtprotoMember(member.actorUri)
        )
        .map(member => member.actorUri);
    },

    /** The pack's ATProto form is written again a moment after its last change (several changes: one sync). */
    queueAtprotoSync(this: Self, curatorUri: string, packUri: string) {
      if (!this.settings.atprotoSync || !this.isLocal(curatorUri)) return;
      const waiting = this.atprotoSyncs.get(packUri);
      if (waiting) clearTimeout(waiting);
      const timer = setTimeout(() => {
        this.atprotoSyncs.delete(packUri);
        this.queueAction(`${PACKS_SERVICE}.syncPackToAtproto`, { curatorUri, packUri });
      }, this.settings.atprotoSyncDelayMs);
      (timer as { unref?: () => void }).unref?.();
      this.atprotoSyncs.set(packUri, timer);
    },

    /**
     * What the sidecar is sent for a pack: its ATProto form when it is public (its accepted members, the curator
     * among them), or its removal when it is gone or private. Read as it is when the sync runs. Its records are
     * public, and Bluesky's app shows signed-out visitors the handle of an account that hides from them: such an
     * account is left out. When one cannot be asked about, the first attempts wait for the next rather than take
     * someone out for a moment; after that the pack goes out without it.
     */
    async atprotoSyncBody(this: Self, ctx: StarterPacksContext, curatorUri: string, packUri: string, attempt = 0) {
      const pack = await this.readPack(ctx, packUri);
      if (!pack || !pack.discoverable || !sameIri(pack.curator, curatorUri)) {
        return { curatorWebId: curatorUri, packUri, deleted: true };
      }
      const accepted = (await this.listMembers(ctx, pack)).filter(member => member.state === 'accepted');
      const shown = await this.shownSignedOut(accepted);
      const unasked = accepted.some(
        member =>
          isAtprotoMember(member.actorUri) && !shown.includes(member) && !this.signedOutAnswers.has(member.actorUri)
      );
      if (unasked && attempt < 2) throw new Error('could not check who hides from signed-out viewers');
      const members = shown.map(member => member.actorUri);
      const body: JsonObject = {
        curatorWebId: curatorUri,
        packUri,
        deleted: false,
        name: pack.name,
        members: [...new Set(members)].slice(0, MEMBERS_MAX),
        createdAt: pack.createdAt
      };
      if (pack.description) body.description = pack.description;
      // The avatar is an image in the curator's own Pod, readable by anyone while the pack is discoverable: the
      // sidecar has it fetched and puts it on the ATProto list record (the image Bluesky shows for the pack).
      if (pack.avatar) body.avatar = pack.avatar;
      const feeds = (pack.feeds || []).filter(feed => typeof feed === 'string' && feed.startsWith('at://'));
      if (feeds.length > 0) body.feeds = feeds.slice(0, 3);
      return body;
    },

    /**
     * Sends a pack's announcement a moment later (several changes of one pack go out as one): the latest kind
     * wins, except that an Update does not replace an Add still waiting (the Add carries the pack as it is then).
     * The announcement itself checks the pack again when it runs. `tell`: accounts elsewhere that are no longer in
     * the pack then, told as well as the followers.
     */
    queueAnnouncement(this: Self, curatorUri: string, packUri: string, kind: Announcement, tell: string[] = []) {
      if (!this.settings.federation) return;
      const waiting = this.announcements.get(packUri);
      const told = [...new Set([...(waiting?.tell ?? []), ...tell])].slice(0, MEMBERS_MAX);
      if (waiting) clearTimeout(waiting.timer);
      // An Update never replaces a waiting Add or Remove: both say more (Remove: a pack made private stays
      // private whatever changed in it since, and nothing about it may be lost).
      const next: Announcement =
        kind === 'update' && (waiting?.kind === 'add' || waiting?.kind === 'remove') ? waiting.kind : kind;
      const timer = setTimeout(() => {
        this.announcements.delete(packUri);
        this.queueAction(`${PACKS_SERVICE}.announcePack`, {
          curatorUri,
          packUri,
          kind: next,
          ...(told.length > 0 ? { tell: told } : {})
        });
      }, this.settings.announceDelayMs);
      (timer as { unref?: () => void }).unref?.();
      this.announcements.set(packUri, { kind: next, curatorUri, tell: told, timer });
    },

    /** Runs an action apart from the request (it retries itself when it fails). */
    queueAction(this: Self, action: string, params: Record<string, unknown>) {
      Promise.resolve()
        .then(() => this.broker.call(action, params))
        .catch((error: unknown) =>
          this.logger.warn('[starter-packs] could not run a federation step', {
            action,
            error: (error as Error)?.message
          })
        );
    },

    async containerUriOf(this: Self, ctx: StarterPacksContext, service: string, webId: string) {
      const containerUri =
        service === PACKS_SERVICE
          ? await this.actions.getContainerUri({ webId }, { parentCtx: ctx })
          : await ctx.call(`${service}.getContainerUri`, { webId });
      if (typeof containerUri !== 'string' || !isSparqlSafeIri(containerUri) || !isOnActorPod(containerUri, webId)) {
        throw httpError('The starter pack storage is unavailable', 503, 'STARTER_PACK_STORE');
      }
      return containerUri.endsWith('/') ? containerUri : `${containerUri}/`;
    },

    /** The container of `service` in `webId`'s Pod, made the first time it is needed. */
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

    /**
     * The curator's packs: FeaturedCollections that are direct children of their packs container. Read by type and
     * URI, not by the container's ldp:contains, which the Pod owner can change.
     */
    async listPackUris(this: Self, ctx: StarterPacksContext, curatorUri: string) {
      const containerUri = await this.containerUriOf(ctx, PACKS_SERVICE, curatorUri);
      const rows = await this.select(
        ctx,
        curatorUri,
        `# starter-packs:packs
        SELECT DISTINCT ?pack WHERE {
          ?pack a <${FEATURED_COLLECTION_TYPE}> .
          FILTER(STRSTARTS(STR(?pack), ${literal(containerUri)}))
        }`
      );
      return rows
        .map(row => valueOf(row, 'pack'))
        .filter((uri): uri is string => Boolean(uri) && isDirectChild(uri, containerUri));
    },

    /** Whether `packUri` is a direct child of `curatorUri`'s packs container (so made by this service). */
    async isPackOf(this: Self, ctx: StarterPacksContext, packUri: string, curatorUri: string) {
      if (!isSparqlSafeIri(packUri) || !this.isLocal(packUri) || !sameIri(this.podOwnerOf(packUri), curatorUri)) {
        return false;
      }
      return isDirectChild(packUri, await this.containerUriOf(ctx, PACKS_SERVICE, curatorUri));
    },

    /**
     * A pack of this provider, or null: its URI must be a direct child of the packs container of the Pod it is in,
     * the resource a FeaturedCollection, and its curator the owner of that Pod.
     */
    async readPack(this: Self, ctx: StarterPacksContext, packUri: string) {
      const owner = this.podOwnerOf(packUri);
      if (!owner || !(await this.isPackOf(ctx, packUri, owner))) return null;
      try {
        const resource = await ctx.call<JsonObject>(
          'ldp.resource.get',
          { resourceUri: packUri, accept: MIME_TYPES.JSON, jsonContext: starterPackContext(), webId: 'system' },
          this.systemOpts(packUri)
        );
        const pack = packFromResource(resource);
        if (!pack || !sameIri(pack.curator, owner)) return null;
        pack.uri = packUri;
        return pack;
      } catch (error) {
        if ((error as { code?: number })?.code === 404) return null;
        throw error;
      }
    },

    /**
     * The members of a pack: its FeaturedItems that are direct children of the curator's items container and name
     * this pack and curator (one query). One item per account (the first added, if there were ever two).
     */
    async listMembers(this: Self, ctx: StarterPacksContext, pack: StarterPack) {
      const containerUri = await this.containerUriOf(ctx, ITEMS_SERVICE, pack.curator);
      const rows = await this.select(
        ctx,
        pack.curator,
        `# starter-packs:items
        SELECT ?item ?actor ?state ?authorization ?request ?published ?updated WHERE {
          ?item a <${FEATURED_ITEM_TYPE}> ;
            <${FEATURED_IN}> <${pack.uri}> ;
            <${AS_ATTRIBUTED_TO}> <${pack.curator}> ;
            <${FEATURED_OBJECT}> ?actor ;
            <${FEATURE_STATE}> ?state .
          OPTIONAL { ?item <${FEATURE_AUTHORIZATION_PREDICATE}> ?authorization . }
          OPTIONAL { ?item <${FEATURE_REQUEST_PREDICATE}> ?request . }
          OPTIONAL { ?item <${AS_PUBLISHED}> ?published . }
          OPTIONAL { ?item <${AS_UPDATED}> ?updated . }
          FILTER(STRSTARTS(STR(?item), ${literal(containerUri)}))
        }`
      );
      const members: StarterPackMember[] = [];
      const seenItems = new Set<string>();
      for (const row of rows) {
        const itemUri = valueOf(row, 'item');
        const actorUri = valueOf(row, 'actor');
        const state = valueOf(row, 'state');
        if (!itemUri || !actorUri || seenItems.has(itemUri) || !isDirectChild(itemUri, containerUri)) continue;
        if (!isMemberState(state)) continue;
        seenItems.add(itemUri);
        const addedAt = valueOf(row, 'published') || '';
        const request = valueOf(row, 'request');
        members.push({
          itemUri,
          actorUri,
          state,
          addedAt,
          updatedAt: valueOf(row, 'updated') || addedAt,
          featureAuthorization: valueOf(row, 'authorization'),
          ...(request ? { featureRequest: request } : {})
        });
      }
      sortMembers(members);
      return members.filter((member, index) => members.findIndex(m => sameIri(m.actorUri, member.actorUri)) === index);
    },

    /** The curator's own pack with this id, or 404 (also for anyone else's pack). */
    async resolveOwnPack(this: Self, ctx: StarterPacksContext, curatorUri: string, id: unknown) {
      if (!isPackId(id)) throw httpError('Not found', 404, 'NOT_FOUND');
      const containerUri = await this.containerUriOf(ctx, PACKS_SERVICE, curatorUri);
      const pack = await this.readPack(ctx, `${containerUri}${id}`);
      if (!pack || !sameIri(pack.curator, curatorUri)) throw httpError('Not found', 404, 'NOT_FOUND');
      return pack;
    },

    /** The pack's own resource (metadata only): SemApps writes the triples that changed. */
    async writePack(this: Self, ctx: StarterPacksContext, pack: StarterPack) {
      await ctx.call(
        'ldp.resource.put',
        {
          resource: packToResource(pack, { baseUrl: this.settings.baseUrl }),
          contentType: MIME_TYPES.JSON,
          webId: 'system'
        },
        this.systemOpts(pack.curator)
      );
    },

    /**
     * The pack as stored now, read after its lock is taken. A deletion that held the lock first leaves nothing to
     * change, so this answers 404 rather than writing items or consent records for a pack that is gone.
     */
    async packUnderLock(this: Self, ctx: StarterPacksContext, packUri: string) {
      const pack = await this.readPack(ctx, packUri);
      if (!pack) throw httpError('Not found', 404, 'NOT_FOUND');
      return pack;
    },

    /**
     * A free URI directly inside `containerUri`. The provider runs with resourcesWithContainerPath: false, so
     * ldp.resource.generateId would place a new resource at the storage root; packs, items and consent records must
     * live in their own containers (isDirectChild), so their ids are made here and passed as forcedResourceUri.
     */
    async newResourceUri(this: Self, ctx: StarterPacksContext, containerUri: string, ownerWebId: string) {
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
      throw httpError('The starter pack could not be stored', 500, 'STARTER_PACK_STORE');
    },

    /** A new member's item (one small resource), in the curator's items container. */
    async createItem(this: Self, ctx: StarterPacksContext, pack: StarterPack, member: StarterPackMember) {
      const containerUri = await this.ensureContainer(ctx, ITEMS_SERVICE, pack.curator);
      const uri = await ctx.call<string>(
        'ldp.container.post',
        {
          containerUri,
          resource: itemToResource({ ...member, itemUri: null }, { curator: pack.curator, packUri: pack.uri! }),
          contentType: MIME_TYPES.JSON,
          webId: 'system',
          forcedResourceUri: await this.newResourceUri(ctx, containerUri, pack.curator)
        },
        this.systemOpts(pack.curator)
      );
      if (!isDirectChild(uri, containerUri))
        throw httpError('The member could not be stored', 500, 'STARTER_PACK_STORE');
      return uri;
    },

    /** A member's changed state: a write of their item only (the few triples that changed). */
    async writeItem(this: Self, ctx: StarterPacksContext, pack: StarterPack, member: StarterPackMember) {
      await ctx.call(
        'ldp.resource.put',
        {
          resource: itemToResource(member, { curator: pack.curator, packUri: pack.uri! }),
          contentType: MIME_TYPES.JSON,
          webId: 'system'
        },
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

    /**
     * A discoverable pack's avatar and banner are shown to anyone who sees the pack: each gets anonymous read if
     * it has not (the curator chose it for a public pack; nothing else of theirs changes).
     */
    async publishImages(this: Self, ctx: StarterPacksContext, pack: StarterPack) {
      for (const url of [pack.avatar, pack.banner]) {
        if (!url || !isOnActorPod(url, pack.curator)) continue;
        const rights = await ctx.call<{ read?: unknown } | null>(
          'webacl.resource.hasRights',
          { resourceUri: url, rights: { read: true }, webId: 'anon' },
          this.systemOpts(pack.curator)
        );
        if (rights?.read !== true) await this.setAnonRead(ctx, url, true);
      }
    },

    /** The member's moderation preference for being featured (automatic unless they chose manual). */
    async approvalOf(this: Self, ctx: StarterPacksContext, memberUri: string) {
      const dataBase = `${podBaseOf(memberUri)}data/`;
      const rows = await this.select(
        ctx,
        memberUri,
        `# starter-packs:approval
        SELECT ?pref ?value ?modified WHERE {
          ?pref a <${SETTINGS_PREFERENCE_TYPE}> ;
            <${SETTINGS_APODS}category> "${FEATURES_PREFERENCE_CATEGORY}" ;
            <${SETTINGS_APODS}value> ?value .
          OPTIONAL { ?pref <${DC}modified> ?modified . }
          FILTER(STRSTARTS(STR(?pref), ${literal(dataBase)}))
        } ORDER BY DESC(STR(?modified)) LIMIT 1`
      );
      return featuresApprovalOf(valueOf(rows[0], 'value'));
    },

    async preferenceResourceOf(this: Self, ctx: StarterPacksContext, webId: string) {
      const dataBase = `${podBaseOf(webId)}data/`;
      const rows = await this.select(
        ctx,
        webId,
        `# starter-packs:approval
        SELECT ?pref ?value ?modified WHERE {
          ?pref a <${SETTINGS_PREFERENCE_TYPE}> ;
            <${SETTINGS_APODS}category> "${FEATURES_PREFERENCE_CATEGORY}" .
          OPTIONAL { ?pref <${SETTINGS_APODS}value> ?value . }
          OPTIONAL { ?pref <${DC}modified> ?modified . }
          FILTER(STRSTARTS(STR(?pref), ${literal(dataBase)}))
        } ORDER BY DESC(STR(?modified)) LIMIT 1`
      );
      const uri = valueOf(rows[0], 'pref');
      return uri && isSparqlSafeIri(uri) ? uri : null;
    },

    /** An account of this provider that exists and is not being deleted. */
    /** At most 20 feature requests an hour from one server to one account here (fails open if the limiter is down). */
    async inboundAllowed(this: Self, ctx: StarterPacksContext, memberUri: string, actorUri: string) {
      const host = parseHost(actorUri);
      if (!host) return false;
      try {
        const result = (await ctx.call('rate-limiter.check', {
          bucket: INBOUND_RATE_LIMIT_BUCKET,
          identifier: hashIdentifier(`${memberUri} ${host}`)
        })) as { allowed?: unknown } | null;
        return result?.allowed !== false;
      } catch (error) {
        this.logger.warn('[starter-packs] could not count feature requests', { error: (error as Error)?.message });
        return true;
      }
    },

    async localAccountExists(this: Self, ctx: StarterPacksContext, actorUri: string) {
      try {
        const actor = await ctx.call<JsonObject>('activitypub.actor.get', { actorUri }, this.systemOpts(actorUri));
        if (!actor || !sameIri(idOf(actor), actorUri) || !idOf(actor.inbox)) return false;
      } catch {
        return false;
      }
      try {
        // A deleted account keeps its actor for a day (so that others can check its Delete); it is not featured.
        const account = await ctx.call<{ deletedAt?: unknown } | null>('auth.account.findByWebId', {
          webId: actorUri
        });
        return Boolean(account) && (account!.deletedAt === undefined || account!.deletedAt === null);
      } catch {
        return false;
      }
    },

    /**
     * Blocks between the curator and an account, on both protocols, fresh (not from a cache):
     *  - an ATProto account (DID): the curator's block records and Settings entries, the Bluesky block lists the
     *    curator subscribes to, and the account's block of the curator (atproto.block-enforcement);
     *  - an ActivityPub account: the curator's blocked collection and, for an account elsewhere, the curator's
     *    domain blocklists; for an account here, its own blocked collection too.
     * Not knowing is not consent: when a check cannot run, nothing is added (503).
     */
    async blockState(
      this: Self,
      ctx: StarterPacksContext,
      curatorUri: string,
      actorUri: string,
      isLocal: boolean,
      { fresh = true }: { fresh?: boolean } = {}
    ) {
      try {
        if (isAtprotoMember(actorUri)) {
          const relationship = await this.atprotoRelationship(ctx, curatorUri, actorUri, {
            fresh,
            complete: true
          });
          // A did:web names a host: the curator's domain blocklists apply to it as to an actor there.
          const hostUrl = this.domainUrlOf(actorUri);
          const domainBlocked =
            Boolean(hostUrl) &&
            (this.serverBlocksHost(actorUri, await this.serverBlockedDomains()) ||
              Boolean(await findActorDomainBlock(ctx, curatorUri, hostUrl!, { strict: true })));
          return { curatorBlocks: relationship.blocking || domainBlocked, blocksCurator: relationship.blockedBy };
        }
        const curatorBlocks =
          Boolean(
            await ctx.call('activitypub.block-enforcement.isBlocked', {
              ownerUri: curatorUri,
              actorUri,
              fresh
            })
          ) ||
          (!isLocal &&
            (this.serverBlocksHost(actorUri, await this.serverBlockedDomains()) ||
              Boolean(await findActorDomainBlock(ctx, curatorUri, actorUri, { strict: true }))));
        const blocksCurator =
          isLocal &&
          Boolean(
            await ctx.call('activitypub.block-enforcement.isBlocked', {
              ownerUri: actorUri,
              actorUri: curatorUri,
              fresh
            })
          );
        if (curatorBlocks || blocksCurator || !isLocal) return { curatorBlocks, blocksCurator };
        // Two accounts here have ATProto identities too: a block made there (a Bluesky app, a block list, a
        // Settings entry), asked from both sides, counts.
        return {
          curatorBlocks: await this.atprotoBlockedLocal(ctx, curatorUri, actorUri, fresh),
          blocksCurator: false
        };
      } catch (error) {
        this.logger.warn('[starter-packs] could not check blocks', { actorUri, error: (error as Error)?.message });
        throw httpError('Could not check this account right now, try again later', 503, 'STARTER_PACK_BLOCK_CHECK');
      }
    },

    /** { blocking, blockedBy } between an account here and a DID (atproto.block-enforcement). */
    async atprotoRelationship(
      this: Self,
      ctx: StarterPacksContext,
      ownerUri: string,
      did: string,
      { fresh = false, complete = false }: { fresh?: boolean; complete?: boolean } = {}
    ) {
      const relationship = (await ctx.call('atproto.block-enforcement.relationship', {
        ownerUri,
        did,
        fresh,
        complete
      })) as { blocking?: unknown; blockedBy?: unknown } | null;
      return { blocking: relationship?.blocking === true, blockedBy: relationship?.blockedBy === true };
    },

    /** The DID of an account here, or null when it has none (yet). */
    async localDidOf(this: Self, ctx: StarterPacksContext, webId: string) {
      const binding = (await ctx.call('identitybindings.getByCanonicalAccountId', {
        canonicalAccountId: webId
      })) as { atprotoDid?: unknown } | null;
      const did = binding?.atprotoDid;
      return typeof did === 'string' && did.startsWith('did:') ? did : null;
    },

    /**
     * Whether an ATProto block stands between two accounts here, by their DIDs, asked from both sides (each one's
     * block records, Settings entries and block lists). Every source must answer (throws otherwise).
     */
    async atprotoBlockedLocal(this: Self, ctx: StarterPacksContext, aUri: string, bUri: string, fresh = true) {
      const [aDid, bDid] = await Promise.all([this.localDidOf(ctx, aUri), this.localDidOf(ctx, bUri)]);
      if (bDid) {
        const fromA = await this.atprotoRelationship(ctx, aUri, bDid, { fresh, complete: true });
        if (fromA.blocking || fromA.blockedBy) return true;
      }
      if (aDid) {
        const fromB = await this.atprotoRelationship(ctx, bUri, aDid, { fresh, complete: true });
        if (fromB.blocking || fromB.blockedBy) return true;
      }
      return false;
    },

    /**
     * The members of a curator's pack that an ATProto block now stands between (either way, block lists
     * included): Bluesky accounts in batches, accounts here by their DIDs. Throws when a check cannot run.
     */
    async atprotoBlockedSet(this: Self, ctx: StarterPacksContext, curatorUri: string, members: StarterPackMember[]) {
      const blocked = new Set<string>();
      const dids = members.map(member => member.actorUri).filter(uri => isAtprotoMember(uri));
      for (let start = 0; start < dids.length; start += RELATIONSHIPS_BATCH) {
        const batch = dids.slice(start, start + RELATIONSHIPS_BATCH);
        const answers = (await ctx.call('atproto.block-enforcement.relationships', {
          ownerUri: curatorUri,
          dids: batch,
          fresh: true,
          complete: true
        })) as Record<string, { blocking?: unknown; blockedBy?: unknown }> | null;
        for (const did of batch) {
          const answer = answers?.[did];
          if (!answer) throw new Error('A block check gave no answer');
          if (answer.blocking === true || answer.blockedBy === true) blocked.add(did);
        }
      }
      for (const member of members) {
        if (isAtprotoMember(member.actorUri) || !this.isLocal(member.actorUri)) continue;
        if (await this.atprotoBlockedLocal(ctx, curatorUri, member.actorUri)) blocked.add(member.actorUri);
      }
      return blocked;
    },

    /**
     * Accounts the viewer should not be shown. Someone on both networks is hidden when either of their accounts
     * is: a bridged copy by the account it copies, an account elsewhere by the copy the bridge keeps for it. When
     * the bridge itself cannot be asked, the address the pack uses still counts. Throws when a check cannot run.
     */
    async viewerHidden(this: Self, ctx: StarterPacksContext, viewerUri: string, ids: string[]) {
      const { consentSidecarUrl, consentSidecarToken } = this.settings;
      if (!consentSidecarUrl || !consentSidecarToken) return this.directlyHidden(ctx, viewerUri, ids);
      // Their other accounts are looked up while the addresses given are checked: both are needed, and both wait on
      // other servers.
      const [hidden, others] = await Promise.all([
        this.directlyHidden(ctx, viewerUri, ids),
        this.otherAccounts(ids)
      ]);
      const unsettled = [...others].filter(([id]) => !hidden.has(id));
      if (unsettled.length === 0) return hidden;
      const hiddenOthers = await this.directlyHidden(ctx, viewerUri, [...new Set(unsettled.map(([, other]) => other))]);
      for (const [id, other] of unsettled) if (hiddenOthers.has(other)) hidden.add(id);
      return hidden;
    },

    /** The account on the other network for each of these that has one. Throws when they cannot be looked up. */
    async otherAccounts(this: Self, ids: string[]) {
      const asked = [...new Set(ids)].filter(id => isAtprotoMember(id) || !this.isLocal(id));
      const batches: string[][] = [];
      for (let i = 0; i < asked.length; i += ORIGINALS_BATCH) batches.push(asked.slice(i, i + ORIGINALS_BATCH));
      const others = new Map<string, string>();
      try {
        for (const answer of await Promise.all(batches.map(batch => this.askOriginals(batch)))) {
          if (answer.unknown.length > 0) {
            this.logger.warn('[starter-packs] some bridged accounts could not be checked for a viewer', {
              count: answer.unknown.length
            });
          }
          for (const [id, other] of [...Object.entries(answer.originals), ...Object.entries(answer.copies)]) {
            if (typeof other === 'string' && (isAtprotoMember(other) || isSparqlSafeIri(other))) others.set(id, other);
          }
        }
      } catch (error) {
        this.logger.warn('[starter-packs] could not check bridged accounts for a viewer', {
          error: (error as Error)?.message
        });
        throw httpError('Could not check this pack right now, try again later', 503, 'STARTER_PACK_BLOCK_CHECK');
      }
      return others;
    },

    /**
     * The accounts among these that a block hides by the address given: an ATProto block either way (block lists
     * included, Bluesky accounts in batches), an ActivityPub block either way for accounts here, the viewer's own
     * block of an account elsewhere, and the viewer's and the server's domain blocks. Cached answers are fine for
     * a view (a block made just now applies once the cache turns over). Throws when a check cannot run.
     */
    async directlyHidden(this: Self, ctx: StarterPacksContext, viewerUri: string, ids: string[]) {
      const hidden = new Set<string>();
      const others = [...new Set(ids)].filter(id => !sameIri(id, viewerUri));
      const dids = others.filter(id => isAtprotoMember(id));
      // Accounts to check as ActivityPub accounts: actors, and accounts here that a pack names by their DID (their
      // ActivityPub blocks count as much as their ATProto ones). The id hidden is the one the pack used.
      const checks: { id: string; actorUri: string }[] = others
        .filter(id => !isAtprotoMember(id))
        .map(id => ({ id, actorUri: id }));
      // One batch after another: each asks about ten accounts at a time, and a check the sidecar has no room for
      // would count as no block.
      const checkRelationships = async () => {
        for (let start = 0; start < dids.length; start += RELATIONSHIPS_BATCH) {
          const batch = dids.slice(start, start + RELATIONSHIPS_BATCH);
          const answers = (await ctx.call('atproto.block-enforcement.relationships', {
            ownerUri: viewerUri,
            dids: batch,
            fresh: false,
            complete: true
          })) as Record<string, { blocking?: unknown; blockedBy?: unknown }> | null;
          for (const did of batch) {
            const answer = answers?.[did];
            if (!answer) throw new Error('A block check gave no answer');
            if (answer.blocking === true || answer.blockedBy === true) hidden.add(did);
          }
        }
      };
      const findAccountsHere = async () => {
        for (let start = 0; start < dids.length; start += VIEW_CHECK_CONCURRENCY) {
          const batch = dids.slice(start, start + VIEW_CHECK_CONCURRENCY);
          const webIds = await Promise.all(
            batch.map(async did => {
              const binding = (await ctx.call('identitybindings.getByDid', { atprotoDid: did })) as {
                webId?: unknown;
                canonicalAccountId?: unknown;
              } | null;
              return [binding?.webId, binding?.canonicalAccountId].find(
                (value): value is string => typeof value === 'string' && isSparqlSafeIri(value) && this.isLocal(value)
              );
            })
          );
          batch.forEach((did, index) => {
            const webId = webIds[index];
            if (!webId) return;
            // The viewer's own account, by its DID: nothing to hide.
            if (sameIri(webId, viewerUri)) return;
            checks.push({ id: did, actorUri: webId });
          });
        }
      };
      try {
        await Promise.all([checkRelationships(), findAccountsHere()]);
        const unblocked = dids.filter(did => !hidden.has(did));
        const webDids = unblocked.filter(did => did.startsWith('did:web:'));
        if (webDids.length) {
          const serverDomains = await this.serverBlockedDomains();
          for (const did of webDids) {
            const hostUrl = this.domainUrlOf(did);
            if (!hostUrl) continue;
            if (
              this.serverBlocksHost(did, serverDomains) ||
              (await findActorDomainBlock(ctx, viewerUri, hostUrl, { strict: true }))
            ) {
              hidden.add(did);
            }
          }
        }
      } catch (error) {
        this.logger.warn('[starter-packs] could not check blocks for a viewer', { error: (error as Error)?.message });
        throw httpError('Could not check this pack right now, try again later', 503, 'STARTER_PACK_BLOCK_CHECK');
      }
      // blockState answers 503 itself when a check cannot run.
      const pending = checks.filter(check => !hidden.has(check.id));
      for (let start = 0; start < pending.length; start += VIEW_CHECK_CONCURRENCY) {
        const batch = pending.slice(start, start + VIEW_CHECK_CONCURRENCY);
        const states = await Promise.all(
          batch.map(check =>
            this.blockState(ctx, viewerUri, check.actorUri, this.isLocal(check.actorUri), { fresh: false })
          )
        );
        batch.forEach((check, index) => {
          const state = states[index];
          if (state?.curatorBlocks || state?.blocksCurator) hidden.add(check.id);
        });
      }
      return hidden;
    },

    /**
     * A pack elsewhere, read from its own origin by the sidecar (an ActivityPub FeaturedCollection or a Bluesky
     * starter pack, checked there). Not found when the origin has no such pack or is blocked here; 503 when the
     * sidecar or the origin cannot answer just now.
     */
    async readRemotePack(this: Self, uri: string) {
      const { consentSidecarUrl, consentSidecarToken, consentTimeoutMs } = this.settings;
      const unavailable = () =>
        httpError('This starter pack cannot be read right now, try again later', 503, 'STARTER_PACK_UNAVAILABLE');
      if (!consentSidecarUrl || !consentSidecarToken) throw unavailable();
      let body: unknown;
      try {
        const response = await fetch(
          `${consentSidecarUrl}/internal/starter-packs/remote?uri=${encodeURIComponent(uri)}`,
          {
            headers: { authorization: `Bearer ${consentSidecarToken}`, accept: 'application/json' },
            redirect: 'error',
            signal: AbortSignal.timeout(consentTimeoutMs)
          }
        );
        if (!response.ok) {
          this.logger.warn('[starter-packs] the sidecar could not read a pack', { status: response.status });
          throw unavailable();
        }
        body = await response.json();
      } catch (error) {
        if (error instanceof MoleculerError) throw error;
        this.logger.warn('[starter-packs] the sidecar could not be reached', { error: (error as Error)?.message });
        throw unavailable();
      }
      try {
        return viewFromRemoteResult(body, uri);
      } catch (error) {
        if (error instanceof StarterPackViewError && error.state !== 'unavailable') {
          throw httpError('Not found', 404, 'NOT_FOUND');
        }
        throw unavailable();
      }
    },

    /**
     * Leaves a Bluesky starter pack, or (`left` false) comes back: the sidecar writes the opt-out Bluesky reads to
     * the account's own repo, or takes it away. The record is public, like everything there.
     */
    async leaveAtprotoPack(this: Self, webId: string, packUri: string, left: boolean) {
      if (!normalizePackAddress(packUri, null)) {
        throw httpError('packUri must be the address of a starter pack', 400, 'VALIDATION_ERROR', { field: 'packUri' });
      }
      const { consentSidecarUrl, consentSidecarToken, consentTimeoutMs } = this.settings;
      let state: unknown;
      try {
        if (!consentSidecarUrl || !consentSidecarToken) throw new Error('no sidecar token');
        const response = await fetch(`${consentSidecarUrl}/internal/starter-packs/atproto/membership`, {
          method: 'PUT',
          headers: {
            authorization: `Bearer ${consentSidecarToken}`,
            'content-type': 'application/json',
            accept: 'application/json'
          },
          body: JSON.stringify({ webId, packUri, left }),
          redirect: 'error',
          signal: AbortSignal.timeout(consentTimeoutMs)
        });
        if (!response.ok) throw new Error(`the sidecar answered ${response.status}`);
        state = ((await response.json()) as { state?: unknown } | null)?.state;
      } catch (error) {
        this.logger.warn('[starter-packs] could not leave a Bluesky pack', { error: (error as Error)?.message });
        throw httpError('This could not be done right now, try again later', 503, 'STARTER_PACK_UNAVAILABLE');
      }
      if (state === 'absent') throw httpError('Not found', 404, 'NOT_FOUND');
      if (state === 'skipped') {
        throw httpError('This account is not on Bluesky, so it is in no pack there', 409, 'STARTER_PACK_NO_ATPROTO');
      }
      return { data: { packUri, state: left ? 'revoked' : null } };
    },

    /**
     * A DID that belongs to an account here is that account (its WebID): the account's own consent, approval
     * setting and blocks apply, and it cannot be in a pack twice. A lookup that fails adds nothing (503).
     */
    async resolveLocalDids(this: Self, ctx: StarterPacksContext, actorUris: string[]) {
      const out: string[] = [];
      for (const uri of actorUris) {
        let resolved = uri;
        if (isAtprotoMember(uri)) {
          let binding: { webId?: unknown; canonicalAccountId?: unknown } | null;
          try {
            binding = (await ctx.call('identitybindings.getByDid', { atprotoDid: uri })) as typeof binding;
          } catch (error) {
            this.logger.warn('[starter-packs] could not look a DID up', { error: (error as Error)?.message });
            throw httpError('Could not check this account right now, try again later', 503, 'STARTER_PACK_DID_LOOKUP');
          }
          const webId = [binding?.webId, binding?.canonicalAccountId].find(
            (value): value is string => typeof value === 'string' && isSparqlSafeIri(value) && this.isLocal(value)
          );
          if (webId) resolved = webId;
        }
        if (!out.some(existing => sameIri(existing, resolved))) out.push(resolved);
      }
      return out;
    },

    /**
     * The address each account goes into a pack by, from the sidecar: someone's bridged copy (Bridgy Fed) is the person's
     * own account, asked and shown as themselves; someone whose server never answers pack requests is in it through
     * their bridged account, when they have one. A block or a blocked domain of either account is one of the person:
     * the blocked one is named then, and refused. `unchecked` accounts may be copies whose person is not known just now.
     */
    async packAddresses(this: Self, ctx: StarterPacksContext, curatorUri: string, actorUris: string[]) {
      const elsewhere = actorUris.filter(uri => !this.isLocal(uri));
      const unchecked = new Set<string>();
      let answer: OriginalsAnswer = { originals: {}, copies: {}, members: {}, unknown: [] };
      if (elsewhere.length > 0) {
        try {
          answer = await this.askOriginals(elsewhere);
        } catch (error) {
          this.logger.warn('[starter-packs] could not look up bridged accounts', { error: (error as Error)?.message });
          answer.unknown = elsewhere.filter(isAtprotoMember);
        }
      }
      const usable = (named: Record<string, unknown>, uri: string) => {
        try {
          return Object.hasOwn(named, uri) ? normalizeActorUri(named[uri], this.localOrigin()) : null;
        } catch {
          return null; // Not an address an account can have: the account stays as it is.
        }
      };
      const out: string[] = [];
      for (const uri of actorUris) {
        let address = usable(answer.members, uri) ?? uri;
        const other = usable(answer.originals, uri) ?? usable(answer.copies, uri) ?? (address === uri ? null : address);
        if (other && !sameIri(other, curatorUri)) {
          for (const one of [uri, other]) {
            const blocks = await this.blockState(ctx, curatorUri, one, this.isLocal(one));
            if (blocks.curatorBlocks || blocks.blocksCurator) address = one;
          }
        }
        // An account of their own is never held up by the bridge being down.
        if (isAtprotoMember(uri) && answer.unknown.includes(uri)) unchecked.add(address);
        if (!out.some(existing => sameIri(existing, address))) out.push(address);
      }
      return { addresses: out, unchecked };
    },

    /** The members that are the other account (own or bridged) of the person with this one. */
    async samePersonAmong(this: Self, members: StarterPackMember[], actorUri: string) {
      const none = { accounts: new Set<string>(), unknown: false };
      if (this.isLocal(actorUri)) return none;
      if (isAtprotoMember(actorUri)) {
        if (members.every(member => isAtprotoMember(member.actorUri))) return none;
        const own = await this.originalOf(actorUri);
        const accounts = members.map(member => member.actorUri).filter(uri => own && sameIri(uri, own));
        return { accounts: new Set(accounts), unknown: false };
      }
      const { people, unknown } = await this.originalsAmong(members);
      return {
        accounts: new Set([...people].filter(([, own]) => sameIri(own, actorUri)).map(([did]) => did)),
        unknown
      };
    },

    /** The ATProto accounts the bridge keeps for the members elsewhere; `unknown` when some could not be looked up now. */
    async copiesAmong(this: Self, members: StarterPackMember[]) {
      const actors = members.map(m => m.actorUri).filter(uri => !isAtprotoMember(uri) && !this.isLocal(uri));
      const copies = new Map<string, string>();
      let unknown = false;
      for (let i = 0; i < actors.length; i += ORIGINALS_BATCH) {
        const answer = await this.askOriginals(actors.slice(i, i + ORIGINALS_BATCH));
        if (answer.unknown.length > 0) unknown = true;
        for (const [uri, did] of Object.entries(answer.copies)) {
          if (typeof did === 'string' && isAtprotoMember(did)) copies.set(uri, did);
        }
      }
      return { copies, unknown };
    },

    /** The people behind the bridged copies among these members; `unknown` when some could not be looked up now. */
    async originalsAmong(this: Self, members: StarterPackMember[]) {
      const dids = members.map(member => member.actorUri).filter(isAtprotoMember);
      const people = new Map<string, string>();
      let unknown = false;
      for (let i = 0; i < dids.length; i += ORIGINALS_BATCH) {
        const answer = await this.askOriginals(dids.slice(i, i + ORIGINALS_BATCH));
        if (answer.unknown.length > 0) unknown = true;
        for (const [did, original] of Object.entries(answer.originals)) {
          if (typeof original === 'string') people.set(did, original);
        }
      }
      return { people, unknown };
    },

    /** The person's own account behind a bridged copy; null when it is none. Throws (503) when that is not known now. */
    async originalOf(this: Self, did: string) {
      try {
        const { originals, unknown } = await this.askOriginals([did]);
        if (Object.hasOwn(originals, did)) return normalizeActorUri(originals[did], this.localOrigin());
        if (unknown.length > 0) throw new Error('not looked up');
        return null;
      } catch (error) {
        this.logger.warn('[starter-packs] could not look a bridged account up', { error: (error as Error)?.message });
        throw httpError('Could not look this account up right now', 503, 'STARTER_PACK_DID_LOOKUP');
      }
    },

    async askOriginals(this: Self, accounts: string[]) {
      const { consentSidecarUrl, consentSidecarToken, originalsTimeoutMs } = this.settings;
      if (!consentSidecarUrl || !consentSidecarToken) throw new Error('no sidecar token');
      const response = await fetch(`${consentSidecarUrl}/internal/starter-packs/originals`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${consentSidecarToken}` },
        body: JSON.stringify({ accounts }),
        signal: AbortSignal.timeout(originalsTimeoutMs)
      });
      if (!response.ok) throw new Error(`sidecar answered ${response.status}`);
      const body = (await response.json()) as Record<string, unknown> | null;
      const named = (value: unknown) => (value && typeof value === 'object' ? value : {}) as Record<string, unknown>;
      if (!Array.isArray(body?.unknown)) throw new Error('sidecar answered without what it could not look up');
      return {
        originals: named(body.originals),
        copies: named(body.copies),
        members: named(body.members),
        unknown: body.unknown.filter((id): id is string => typeof id === 'string')
      };
    },

    /**
     * The members anyone may be shown, signed in or not: without the ATProto accounts that hide from signed-out
     * viewers on Bluesky, and without those that could not be asked about just now. People signed in to this
     * server see everyone (`viewPack`).
     */
    async shownSignedOut(this: Self, members: StarterPackMember[]) {
      // Before anything is read from it, so that everyone here is either known or asked about.
      if (this.signedOutAnswers.size > SIGNED_OUT_ANSWERS_MAX) this.signedOutAnswers.clear();
      const now = Date.now();
      const asked = [
        ...new Set(
          members
            .filter(member => member.state === 'accepted' && isAtprotoMember(member.actorUri))
            .map(member => member.actorUri)
        )
      ];
      const missing = asked.filter(did => !((this.signedOutAnswers.get(did)?.until ?? 0) > now));
      const { consentSidecarUrl, consentSidecarToken, consentTimeoutMs } = this.settings;
      const batches: string[][] = [];
      for (let i = 0; i < missing.length; i += CONSENT_BATCH) batches.push(missing.slice(i, i + CONSENT_BATCH));
      const shown = new Set(asked.filter(did => this.signedOutAnswers.get(did)?.shown));
      for (const did of missing) {
        shown.delete(did);
        this.signedOutAnswers.delete(did);
      }
      await Promise.all(
        batches.map(async dids => {
          try {
            if (!consentSidecarUrl || !consentSidecarToken) throw new Error('no sidecar token');
            // Without allowHiddenFromLoggedOut, hiding from signed-out viewers is the first reason it gives.
            const response = await fetch(`${consentSidecarUrl}/internal/discovery/consent`, {
              method: 'POST',
              headers: { 'content-type': 'application/json', authorization: `Bearer ${consentSidecarToken}` },
              body: JSON.stringify({ accounts: dids.map(did => ({ did })) }),
              signal: AbortSignal.timeout(consentTimeoutMs)
            });
            if (!response.ok) throw new Error(`sidecar answered ${response.status}`);
            const body = (await response.json()) as { results?: unknown } | null;
            for (const entry of Array.isArray(body?.results) ? body.results : []) {
              const row = entry && typeof entry === 'object' ? (entry as Record<string, unknown>) : {};
              const did = row.did;
              if (typeof did !== 'string' || !dids.includes(did)) continue;
              // Not checked just now: left out, and asked about again next time.
              if (row.ok !== true && (typeof row.reason !== 'string' || row.reason === 'unreadable')) continue;
              const visible = row.reason !== 'hidden_from_logged_out';
              this.signedOutAnswers.set(did, { shown: visible, until: now + SIGNED_OUT_ANSWER_MS });
              if (visible) shown.add(did);
            }
          } catch (error) {
            this.logger.warn('[starter-packs] could not check who hides from signed-out viewers', {
              error: (error as Error)?.message
            });
          }
        })
      );
      return members.filter(member => !isAtprotoMember(member.actorUri) || shown.has(member.actorUri));
    },

    /**
     * Whether accounts elsewhere asked to be found, from the sidecar's discovery consent check (the one
     * suggestions use, except that hiding from logged-out viewers on Bluesky is no reason): true, or the reason it
     * said no ("unreadable" when it could not be checked just now).
     * When the sidecar cannot be asked at all, nothing is added (503).
     */
    async checkConsent(this: Self, actorUris: string[]) {
      const answers = new Map<string, true | string>();
      if (actorUris.length === 0) return answers;
      const { consentSidecarUrl, consentSidecarToken, consentTimeoutMs } = this.settings;
      const unavailable = (reason: string) => {
        this.logger.warn('[starter-packs] could not check consent', { reason });
        return httpError(
          'Could not check these accounts right now, try again later',
          503,
          'STARTER_PACK_CONSENT_CHECK'
        );
      };
      if (!consentSidecarUrl || !consentSidecarToken) throw unavailable('no sidecar token');
      let body: { results?: unknown };
      try {
        const response = await fetch(`${consentSidecarUrl}/internal/discovery/consent`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: `Bearer ${consentSidecarToken}` },
          body: JSON.stringify({
            accounts: actorUris.map(uri => (isAtprotoMember(uri) ? { did: uri } : { actorUri: uri })),
            // An account that hides from logged-out viewers can be added, as on Bluesky, and stays hidden from them
            // in the pack (`shownSignedOut`). No-search tags still keep it out.
            allowHiddenFromLoggedOut: true
          }),
          signal: AbortSignal.timeout(consentTimeoutMs)
        });
        if (!response.ok) throw new Error(`sidecar answered ${response.status}`);
        body = (await response.json()) as { results?: unknown };
      } catch (error) {
        throw unavailable((error as Error)?.message || 'request failed');
      }
      const results = Array.isArray(body?.results) ? body.results : [];
      for (const entry of results) {
        const row = entry && typeof entry === 'object' ? (entry as Record<string, unknown>) : {};
        const id = typeof row.did === 'string' ? row.did : typeof row.actorUri === 'string' ? row.actorUri : null;
        if (!id || !actorUris.includes(id)) continue;
        answers.set(id, row.ok === true ? true : typeof row.reason === 'string' ? row.reason : 'unreadable');
      }
      // An account the answer left out was not checked: it is not added.
      for (const uri of actorUris) if (!answers.has(uri)) answers.set(uri, 'unreadable');
      return answers;
    },

    /**
     * Takes accounts out of every pack of a curator (pending or accepted members that `toRemove` names): the item,
     * then the member's own record on this provider. `toRemove` runs before the pack is locked (it may ask other
     * services), so edits to the pack are not held up; under the lock only members still there are taken out.
     * A pack that fails is left for the retry: the others go on, and the first error is thrown at the end.
     */
    async removeFromCuratorPacks(
      this: Self,
      ctx: StarterPacksContext,
      curatorUri: string,
      toRemove: (members: StarterPackMember[]) => Promise<Set<string>> | Set<string>
    ) {
      let removedCount = 0;
      let failure: unknown = null;
      const packUris = (await this.listPackUris(ctx, curatorUri)).slice(0, FORGET_MAX_PACKS);
      for (const packUri of packUris) {
        try {
          const before = await this.readPack(ctx, packUri);
          if (!before || !sameIri(before.curator, curatorUri)) continue;
          const candidates = (await this.listMembers(ctx, before)).filter(
            member => ACTIVE_STATES.has(member.state) && !sameIri(member.actorUri, curatorUri)
          );
          if (candidates.length === 0) continue;
          const going = [...(await toRemove(candidates))];
          if (going.length === 0) continue;
          await this.withPackLock(packUri, async () => {
            const pack = await this.readPack(ctx, packUri);
            if (!pack) return;
            const removed = (await this.listMembers(ctx, pack)).filter(
              member =>
                ACTIVE_STATES.has(member.state) &&
                !sameIri(member.actorUri, curatorUri) &&
                going.some(uri => sameIri(uri, member.actorUri))
            );
            for (const member of removed) {
              if (member.itemUri) await this.deleteItem(ctx, member.itemUri, member.actorUri);
              if (this.isLocal(member.actorUri)) {
                await this.deleteMemberSide(ctx, member.actorUri, packUri, member.featureAuthorization).catch(error =>
                  this.logger.warn('[starter-packs] could not delete the record of a blocked member', {
                    packUri,
                    error: (error as Error)?.message
                  })
                );
              }
            }
            if (removed.length > 0) {
              removedCount += removed.length;
              const anyAccepted = removed.some(member => member.state === 'accepted');
              const tell = this.accountsElsewhere(removed);
              this.emitChanged(ctx, curatorUri, packUri, 'members', anyAccepted ? 'update' : null, tell);
            }
          });
        } catch (error) {
          failure = failure || error;
        }
      }
      if (failure) throw failure;
      return removedCount;
    },

    /** The address whose host a domain block is matched against: an actor elsewhere, or a did:web's host. */
    domainUrlOf(this: Self, actorUri: string) {
      if (this.isLocal(actorUri)) return null;
      if (actorUri.startsWith('did:web:')) {
        const host = decodeURIComponent(actorUri.slice('did:web:'.length)).replace(/:\d+$/u, '');
        return host ? `https://${host}/` : null;
      }
      return isAtprotoMember(actorUri) ? null : actorUri;
    },

    /**
     * The domains the whole server blocks, as the sidecar's moderation rules say (kept a minute). Throws when they
     * cannot be read: an unreadable list is never taken for an empty one.
     */
    async serverBlockedDomains(this: Self, fresh = false) {
      const cached = this.serverBlocks;
      if (!fresh && cached && Date.now() - cached.at < this.settings.serverBlocksCacheMs) return cached.domains;
      const { consentSidecarUrl, consentSidecarToken, consentTimeoutMs } = this.settings;
      if (!consentSidecarUrl || !consentSidecarToken) throw new Error('no sidecar token for server-wide domain blocks');
      const response = await fetch(`${consentSidecarUrl}/internal/moderation/domain-blocks`, {
        headers: { authorization: `Bearer ${consentSidecarToken}` },
        signal: AbortSignal.timeout(consentTimeoutMs)
      });
      if (!response.ok) throw new Error(`sidecar answered ${response.status}`);
      const body = (await response.json()) as { domains?: unknown };
      if (!Array.isArray(body?.domains)) throw new Error('sidecar answered without a list');
      const domains = new Set(
        body.domains.filter((d): d is string => typeof d === 'string' && d.length > 0).map(d => d.toLowerCase())
      );
      this.serverBlocks = { domains, at: Date.now() };
      return domains;
    },

    /** Whether an account elsewhere (an actor, or a did:web) is on a domain the whole server blocks. */
    serverBlocksHost(this: Self, actorUri: string, domains: Set<string>) {
      if (domains.size === 0) return false;
      const url = this.domainUrlOf(actorUri);
      if (!url) return false;
      try {
        // Each domain covers its subdomains, as the sidecar's own check does.
        const labels = new URL(url).hostname.toLowerCase().split('.');
        return labels.some((_, index) => domains.has(labels.slice(index).join('.')));
      } catch {
        return false;
      }
    },

    /** Runs an action again after a while (further apart each time), up to settings.retryAttempts times. */
    scheduleRetry(this: Self, action: string, params: Record<string, unknown>, attempt: number) {
      if (attempt > this.settings.retryAttempts) {
        this.logger.warn('[starter-packs] giving up after retries', { action });
        return;
      }
      const delay = this.settings.retryDelayMs * 2 ** Math.min(attempt - 1, 5);
      const timer = setTimeout(() => {
        this.retryTimers.delete(timer);
        Promise.resolve(this.broker.call(action, { ...params, attempt })).catch((error: unknown) =>
          this.logger.warn('[starter-packs] retry failed', { action, error: (error as Error)?.message })
        );
      }, delay);
      (timer as { unref?: () => void }).unref?.();
      this.retryTimers.add(timer);
    },

    /**
     * After an ATProto block or block-list change of an account here, checks its packs and memberships again, a
     * moment later (one change sends several notices). Every node hears the notice: the first to mark it in
     * Valkey/Redis schedules the check; when the store cannot be reached, each node schedules its own (the run's
     * lock still lets one through at a time).
     */
    async scheduleAtprotoRecheck(this: Self, accountUri: string) {
      const delay = this.settings.atprotoRecheckDelayMs;
      if (this.settings.distributedLock) {
        try {
          const redis = (await this.lockRedis()) as unknown as {
            set?: (...args: unknown[]) => Promise<unknown>;
          };
          if (typeof redis.set === 'function') {
            const marked = await redis.set(
              `${LOCK_PREFIX}recheck-scheduled:${accountUri}`,
              '1',
              'PX',
              Math.max(1000, delay),
              'NX'
            );
            if (marked !== 'OK') return;
          }
        } catch {
          // Schedule here as well.
        }
      }
      const pending = this.atprotoRechecks.get(accountUri);
      if (pending) clearTimeout(pending);
      const timer = setTimeout(() => {
        this.atprotoRechecks.delete(accountUri);
        Promise.resolve(this.broker.call(`${PACKS_SERVICE}.recheckAtprotoMembers`, { curatorUri: accountUri })).catch(
          (error: unknown) =>
            this.logger.warn('[starter-packs] could not check blocks again', { error: (error as Error)?.message })
        );
      }, delay);
      (timer as { unref?: () => void }).unref?.();
      this.atprotoRechecks.set(accountUri, timer);
    },

    /**
     * Adds accounts to a pack: one item each, and each local member's consent record in their Pod (a
     * FeatureAuthorization when accepted, a request when they review features). `members` (the pack's current
     * members) is updated. What is made is listed in `created`, so that the caller can undo it. With `publish` (a
     * discoverable pack), an accepted item and its authorization get anonymous read.
     */
    async addMembers(
      this: Self,
      ctx: StarterPacksContext,
      pack: StarterPack,
      members: StarterPackMember[],
      actorUris: string[],
      now: string,
      created: CreatedRecords,
      publish: boolean,
      unchecked = new Set<string>()
    ) {
      const results: AdditionResult[] = [];
      // Accounts elsewhere that may be added: asked about in one request.
      const consent = await this.checkConsent(
        actorUris.filter(uri => !this.isLocal(uri) && !sameIri(uri, pack.curator) && !findMember(members, uri))
      );
      for (const actorUri of unchecked) consent.set(actorUri, 'unreadable');
      for (const actorUri of actorUris) {
        const existing = findMember(members, actorUri);
        const isLocal = this.isLocal(actorUri);
        const isCurator = sameIri(actorUri, pack.curator);
        let decision: AdditionDecision = decideAddition({
          actorUri,
          curatorUri: pack.curator,
          existing,
          activeCount: activeMemberCount(members),
          isLocal,
          discoverable: true
        });
        let unreadable = false;
        if (decision.action !== 'skip' && decision.action !== 'refuse' && !isCurator) {
          const exists = isLocal ? await this.localAccountExists(ctx, actorUri) : true;
          const blocks = exists
            ? await this.blockState(ctx, pack.curator, actorUri, isLocal)
            : { curatorBlocks: false, blocksCurator: false };
          const blocked = blocks.curatorBlocks || blocks.blocksCurator;
          const answer = isLocal ? true : consent.get(actorUri);
          unreadable = answer === 'unreadable';
          const approval = isLocal && exists && !blocked ? await this.approvalOf(ctx, actorUri) : undefined;
          decision = decideAddition({
            actorUri,
            curatorUri: pack.curator,
            existing,
            activeCount: activeMemberCount(members),
            isLocal,
            localAccountExists: exists,
            ...blocks,
            discoverable: answer === true,
            approval
          });
        }
        if (decision.action === 'skip') {
          results.push({ actorUri, result: 'already_member' });
          continue;
        }
        if (decision.action === 'refuse') {
          // Not checked just now is not a no from the account: try again later.
          const reason = decision.reason === 'not_discoverable' && unreadable ? 'unavailable' : decision.reason;
          results.push({ actorUri, result: 'refused', reason });
          continue;
        }
        const member: StarterPackMember = {
          itemUri: null,
          actorUri,
          state: decision.action === 'accept' ? 'accepted' : 'pending',
          addedAt: now,
          updatedAt: now,
          featureAuthorization: null
        };
        // An account elsewhere is asked by its own server (a FeatureRequest, sent once the pack is stored): its
        // answer names this id.
        if (member.state === 'pending' && !isLocal)
          member.featureRequest = featureRequestIdFor(pack.curator, randomUUID());
        // The consent record first, so that an item never says accepted without one behind it.
        if (member.state === 'accepted' && isLocal) {
          member.featureAuthorization = await this.createAuthorization(ctx, actorUri, pack.uri!);
          created.authorizations.push(member.featureAuthorization);
        } else if (isLocal) {
          created.requests.push(await this.createRequest(ctx, pack.curator, actorUri, pack.uri!, now));
        }
        member.itemUri = await this.createItem(ctx, pack, member);
        created.items.push({ uri: member.itemUri, actorUri: member.actorUri });
        if (publish && member.state === 'accepted') await this.setMemberPublic(ctx, member, true);
        members.push(member);
        results.push({ actorUri, result: member.state === 'accepted' ? 'accepted' : 'pending' });
      }
      if (activeMemberCount(members) > MEMBERS_MAX) {
        throw httpError(`A starter pack can feature up to ${MEMBERS_MAX} accounts`, 422, 'STARTER_PACK_MEMBER_LIMIT');
      }
      return results;
    },

    /** The member's FeatureAuthorizations (for one pack, or all), direct children of their own container. */
    async findAuthorizations(this: Self, ctx: StarterPacksContext, memberUri: string, packUri?: string) {
      const containerUri = await this.containerUriOf(ctx, AUTHORIZATIONS_SERVICE, memberUri);
      const pack = packUri ? `<${packUri}>` : '?pack';
      const rows = await this.select(
        ctx,
        memberUri,
        `# starter-packs:authorizations
        SELECT ?record ${packUri ? '' : '?pack'} ?curator WHERE {
          ?record a <${FEATURE_AUTHORIZATION_TYPE}> ;
            <${AS_ATTRIBUTED_TO}> <${memberUri}> ;
            <${INTERACTING_OBJECT}> ${pack} ;
            <${INTERACTION_TARGET}> <${memberUri}> .
          OPTIONAL { ?record <${CURATOR_PREDICATE}> ?curator . }
          FILTER(STRSTARTS(STR(?record), ${literal(containerUri)}))
        }`
      );
      return rows
        .filter(row => isDirectChild(valueOf(row, 'record'), containerUri))
        .map(row => (packUri ? { ...row, pack: { value: packUri } } : row));
    },

    /** The member's pending requests (for one pack, or all), direct children of their own container. */
    async findRequests(this: Self, ctx: StarterPacksContext, memberUri: string, packUri?: string) {
      const containerUri = await this.containerUriOf(ctx, REQUESTS_SERVICE, memberUri);
      const pack = packUri ? `<${packUri}>` : '?pack';
      const rows = await this.select(
        ctx,
        memberUri,
        `# starter-packs:requests
        SELECT ?record ${packUri ? '' : '?pack'} ?curator ?requestId WHERE {
          ?record a <${FEATURE_REQUEST_RECORD_TYPE}> ;
            <${INTERACTING_OBJECT}> ${pack} ;
            <${INTERACTION_TARGET}> <${memberUri}> .
          OPTIONAL { ?record <${AS_ACTOR}> ?curator . }
          OPTIONAL { ?record <${FEATURE_REQUEST_PREDICATE}> ?requestId . }
          FILTER(STRSTARTS(STR(?record), ${literal(containerUri)}))
        }`
      );
      return rows
        .filter(row => isDirectChild(valueOf(row, 'record'), containerUri))
        .map(row => (packUri ? { ...row, pack: { value: packUri } } : row));
    },

    /** The member's notes that they declined or left a pack elsewhere. */
    async findDeclined(this: Self, ctx: StarterPacksContext, memberUri: string, packUri: string) {
      const containerUri = await this.containerUriOf(ctx, REQUESTS_SERVICE, memberUri);
      const rows = await this.select(
        ctx,
        memberUri,
        `# starter-packs:declined
        SELECT ?record WHERE {
          ?record a <${DECLINED_FEATURE_TYPE}> ;
            <${INTERACTING_OBJECT}> <${packUri}> ;
            <${INTERACTION_TARGET}> <${memberUri}> .
          FILTER(STRSTARTS(STR(?record), ${literal(containerUri)}))
        }`
      );
      return rows.map(row => valueOf(row, 'record')).filter((uri): uri is string => isDirectChild(uri, containerUri));
    },

    /**
     * Notes that the member declined or left a pack elsewhere: like a pack here, its curator's later requests are
     * kept for the member to answer, whatever their approval setting (cleared when they accept again).
     */
    async rememberDeclined(
      this: Self,
      ctx: StarterPacksContext,
      curatorUri: string,
      memberUri: string,
      packUri: string
    ) {
      if (this.isLocal(packUri) || (await this.findDeclined(ctx, memberUri, packUri)).length > 0) return;
      const containerUri = await this.ensureContainer(ctx, REQUESTS_SERVICE, memberUri);
      await ctx.call(
        'ldp.container.post',
        {
          containerUri,
          resource: declinedFeatureResource({ curatorUri, memberUri, packUri, published: new Date().toISOString() }),
          contentType: MIME_TYPES.JSON,
          webId: 'system',
          forcedResourceUri: await this.newResourceUri(ctx, containerUri, memberUri)
        },
        this.systemOpts(memberUri)
      );
    },

    /** The member's FeatureAuthorization for this pack (private until made public): the one there, or a new one. */
    async createAuthorization(
      this: Self,
      ctx: StarterPacksContext,
      memberUri: string,
      packUri: string,
      curatorUri: string | null = null
    ) {
      const containerUri = await this.ensureContainer(ctx, AUTHORIZATIONS_SERVICE, memberUri);
      const existing = valueOf((await this.findAuthorizations(ctx, memberUri, packUri))[0], 'record');
      if (existing) return existing;
      const uri = await ctx.call<string>(
        'ldp.container.post',
        {
          containerUri,
          resource: featureAuthorizationResource({ memberUri, packUri, curatorUri }),
          contentType: MIME_TYPES.JSON,
          webId: 'system',
          forcedResourceUri: await this.newResourceUri(ctx, containerUri, memberUri)
        },
        this.systemOpts(memberUri)
      );
      if (!isDirectChild(uri, containerUri)) throw httpError('Consent not stored', 500, 'STARTER_PACK_STORE');
      return uri;
    },

    async createRequest(
      this: Self,
      ctx: StarterPacksContext,
      curatorUri: string,
      memberUri: string,
      packUri: string,
      now: string,
      requestId: string | null = null
    ) {
      const containerUri = await this.ensureContainer(ctx, REQUESTS_SERVICE, memberUri);
      const existing = valueOf((await this.findRequests(ctx, memberUri, packUri))[0], 'record');
      if (existing) return existing;
      const uri = await ctx.call<string>(
        'ldp.container.post',
        {
          containerUri,
          resource: featureRequestRecordResource({ curatorUri, memberUri, packUri, published: now, requestId }),
          contentType: MIME_TYPES.JSON,
          webId: 'system',
          forcedResourceUri: await this.newResourceUri(ctx, containerUri, memberUri)
        },
        this.systemOpts(memberUri)
      );
      if (!isDirectChild(uri, containerUri)) throw httpError('Request not stored', 500, 'STARTER_PACK_STORE');
      return uri;
    },

    /**
     * Deletes a member's item. `ldp.resource.delete` first reads the resource in the provider's own JSON-LD context,
     * where `did` is a prefix, and that read throws for an item naming a did: account ("Absolute IRI confused with
     * prefix"). So the account's address is taken off such an item first; an item without one is no member.
     */
    async deleteItem(this: Self, ctx: StarterPacksContext, itemUri: string, actorUri: string) {
      if (isAtprotoMember(actorUri)) {
        await ctx.call(
          'ldp.resource.patch',
          {
            resourceUri: itemUri,
            triplesToRemove: [
              rdf.quad(rdf.namedNode(itemUri), rdf.namedNode(FEATURED_OBJECT), rdf.namedNode(actorUri))
            ],
            webId: 'system'
          },
          this.systemOpts(itemUri)
        );
      }
      await this.deleteResource(ctx, itemUri);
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

    async rollback(this: Self, ctx: StarterPacksContext, created: CreatedRecords) {
      for (const { uri, actorUri } of created.items) {
        await this.deleteItem(ctx, uri, actorUri).catch(error =>
          this.logger.warn('[starter-packs] could not undo a record', { uri, error: (error as Error)?.message })
        );
      }
      for (const uri of [...created.authorizations, ...created.requests]) {
        await this.deleteResource(ctx, uri).catch(error =>
          this.logger.warn('[starter-packs] could not undo a record', { uri, error: (error as Error)?.message })
        );
      }
    },

    async setAnonRead(this: Self, ctx: StarterPacksContext, resourceUri: string, readable: boolean) {
      const opts = this.systemOpts(resourceUri);
      if (readable) {
        await ctx.call(
          'webacl.resource.addRights',
          { resourceUri, additionalRights: { anon: { read: true } }, webId: 'system' },
          opts
        );
      } else {
        await ctx.call(
          'webacl.resource.removeRights',
          { resourceUri, rights: { anon: { read: true } }, webId: 'system' },
          opts
        );
      }
    },

    /**
     * An accepted member of a discoverable pack: their item and their FeatureAuthorization are readable by all. An
     * ATProto member's item never is: they may hide from signed-out viewers (`shownSignedOut`), now or later.
     */
    async setMemberPublic(this: Self, ctx: StarterPacksContext, member: StarterPackMember, readable: boolean) {
      if (member.itemUri) await this.setAnonRead(ctx, member.itemUri, readable && !isAtprotoMember(member.actorUri));
      if (member.featureAuthorization && this.isLocal(member.featureAuthorization)) {
        await this.setAnonRead(ctx, member.featureAuthorization, readable);
      }
    },

    /**
     * Anonymous read and the featuredCollections listing follow `discoverable`: the pack, its accepted items, their
     * authorizations, and (when public) its images. Idempotent both ways, so it can be run again to repair a change
     * that failed half-way.
     */
    async setPublic(
      this: Self,
      ctx: StarterPacksContext,
      pack: StarterPack,
      members: StarterPackMember[],
      discoverable: boolean
    ) {
      const opts = this.systemOpts(pack.curator);
      if (discoverable) {
        await this.setAnonRead(ctx, pack.uri!, true);
        for (const member of members) if (member.state === 'accepted') await this.setMemberPublic(ctx, member, true);
        await this.publishImages(ctx, pack);
        const collectionUri = await this.ensureFeaturedCollections(ctx, pack.curator);
        await ctx.call('activitypub.collection.add', { collectionUri, itemUri: pack.uri }, opts);
      } else {
        const collectionUri = this.featuredCollectionsUri(pack.curator);
        if (
          this.knownCollections.has(collectionUri) ||
          (await ctx.call('activitypub.collection.exist', { resourceUri: collectionUri }, opts))
        ) {
          await ctx.call('activitypub.collection.remove', { collectionUri, itemUri: pack.uri }, opts);
        }
        await this.setAnonRead(ctx, pack.uri!, false);
        for (const member of members) if (member.state === 'accepted') await this.setMemberPublic(ctx, member, false);
      }
    },

    featuredCollectionsUri(this: Self, actorUri: string) {
      return urlJoin(actorUri, this.settings.featuredCollectionsOptions.path);
    },

    /** The actor's featuredCollections collection, made and put on the actor the first time it is needed. */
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
     * decline a request, or remove themselves. Their consent record changes in their Pod, and their item in the
     * curator's Pod (one write each; the pack itself is not written). Leaving deletes the authorization before the
     * item is written, so a failure in between leaves them unfeatured rather than featured.
     */
    async memberAnswer(
      this: Self,
      ctx: StarterPacksContext,
      memberUri: string,
      rawPackUri: unknown,
      event: MemberEvent
    ) {
      const packUri = requirePackUri(rawPackUri);
      // A pack elsewhere: the member's own consent records, and their answer sent to its curator's server.
      if (!this.isLocal(packUri)) return this.remoteMemberAnswer(ctx, memberUri, packUri, event);
      return this.withPackLock(packUri, async () => {
        const pack = await this.readPack(ctx, packUri);
        const members = pack ? await this.listMembers(ctx, pack) : [];
        const member = findMember(members, memberUri);
        const next = member ? nextMemberState(member.state, event) : null;
        const now = new Date().toISOString();

        if (event === 'revoke') {
          // Whatever the pack says (or if it is gone), nothing of the member's own consent stays.
          await this.deleteMemberSide(ctx, memberUri, packUri, member?.featureAuthorization);
          if (pack && member && next) {
            const wasAccepted = member.state === 'accepted';
            const wasPublic = pack.discoverable && wasAccepted;
            member.state = next;
            member.featureAuthorization = null;
            member.updatedAt = now;
            await this.writeItem(ctx, pack, member);
            if (wasPublic && member.itemUri) {
              await this.setAnonRead(ctx, member.itemUri, false).catch(error =>
                // The item's `get` serves only accepted items to anyone but the curator, whatever its rights.
                this.logger.warn('[starter-packs] could not make a revoked item private', {
                  packUri,
                  error: (error as Error)?.message
                })
              );
            }
            this.emitChanged(ctx, pack.curator, packUri, 'member-answer', wasAccepted ? 'update' : null);
          }
          return { data: { packUri, state: member ? member.state : null } };
        }

        if (!pack || !member) throw httpError('You were not asked to be in this starter pack', 404, 'NOT_FOUND');
        if (!next) return { data: { packUri, state: member.state } };

        if (event === 'decline') {
          member.state = next;
          member.updatedAt = now;
          await this.writeItem(ctx, pack, member);
          await this.deleteMemberSide(ctx, memberUri, packUri, null);
          this.emitChanged(ctx, pack.curator, packUri, 'member-answer', null);
          return { data: { packUri, state: member.state } };
        }

        // accept
        if (member.state !== 'pending' && activeMemberCount(members) >= MEMBERS_MAX) {
          throw httpError('This starter pack is full', 409, 'STARTER_PACK_MEMBER_LIMIT');
        }
        const authorization = await this.createAuthorization(ctx, memberUri, packUri);
        const previous = { ...member };
        member.state = 'accepted';
        member.featureAuthorization = authorization;
        member.updatedAt = now;
        try {
          await this.writeItem(ctx, pack, member);
        } catch (error) {
          Object.assign(member, previous);
          await this.rollback(ctx, { items: [], authorizations: [authorization], requests: [] });
          throw error;
        }
        for (const row of await this.findRequests(ctx, memberUri, packUri)) {
          const uri = valueOf(row, 'record');
          if (uri) await this.deleteResource(ctx, uri);
        }
        if (pack.discoverable) {
          await this.setMemberPublic(ctx, member, true).catch(error =>
            this.logger.warn('[starter-packs] could not make an accepted member public', {
              packUri,
              error: (error as Error)?.message
            })
          );
        }
        this.emitChanged(ctx, pack.curator, packUri, 'member-answer');
        return { data: { packUri, state: member.state, featureAuthorization: authorization } };
      });
    },

    /**
     * Leaves (revokes) every pack that `memberUri` is in or asked to be in: those of `curatorUri` only (here, or
     * elsewhere: then its server is told), or every pack, here and elsewhere (null: the account is deleted, and each
     * curator elsewhere is told, as its server may not hear the account's own Delete). Found from the member's own
     * consent records.
     */
    async revokeMembershipsFor(this: Self, ctx: StarterPacksContext, memberUri: string, curatorUri: string | null) {
      const [authorizations, requests] = await Promise.all([
        this.findAuthorizations(ctx, memberUri),
        this.findRequests(ctx, memberUri)
      ]);
      const rows = this.consentRows([...authorizations, ...requests]);
      const remoteCurator = Boolean(curatorUri) && !this.isLocal(curatorUri!);
      const packs = [
        ...new Set(
          rows
            .filter(row =>
              !row.pack
                ? false
                : remoteCurator
                  ? !this.isLocal(row.pack) && sameIri(row.curator, curatorUri)
                  : curatorUri
                    ? this.isLocal(row.pack) && isOnActorPod(row.pack, curatorUri)
                    : true
            )
            .map(row => row.pack!)
        )
      ].slice(0, FORGET_MAX_PACKS);
      for (const packUri of packs) await this.memberAnswer(ctx, memberUri, packUri, 'revoke');
      return packs.length;
    },

    /** Consent rows (findAuthorizations, findRequests) as plain values. */
    consentRows(rows: SparqlRow[]): ConsentRow[] {
      return rows
        .map(row => ({
          record: valueOf(row, 'record') || '',
          pack: valueOf(row, 'pack'),
          curator: valueOf(row, 'curator'),
          requestId: valueOf(row, 'requestId')
        }))
        .filter(row => Boolean(row.record));
    },

    /** Posts an activity from an account's own outbox, delivered and not stored (transient, as pins are sent). */
    async postAs(this: Self, ctx: StarterPacksContext, actorUri: string, activity: JsonObject) {
      const actor = await ctx.call<JsonObject>('activitypub.actor.get', { actorUri }, this.systemOpts(actorUri));
      const outbox = idOf(actor?.outbox);
      if (!outbox) throw new Error('The account has no outbox');
      await ctx.call(
        'activitypub.outbox.post',
        { collectionUri: outbox, transient: true, ...activity },
        { meta: { webId: actorUri, dataset: getDatasetFromUri(actorUri) } }
      );
    },

    /**
     * Asks other servers to read the curator's profile again. featuredCollections is put on it with their first
     * public pack, and a server that keeps an older copy of the profile (Mastodon does, for up to a week) ignores
     * the Add and, later, the Remove: the deleted pack would stay there. The object is the profile's address, so
     * that the profile is read as it is now.
     */
    async announceProfile(this: Self, ctx: StarterPacksContext, actorUri: string) {
      const actor = await ctx.call<JsonObject>('activitypub.actor.get', { actorUri }, this.systemOpts(actorUri));
      const followers = idOf(actor?.followers);
      await this.postAs(ctx, actorUri, {
        '@context': 'https://www.w3.org/ns/activitystreams',
        id: `${actorUri}#update-${Date.now().toString(36)}-${randomUUID().slice(0, 8)}`,
        type: 'Update',
        actor: actorUri,
        object: actorUri,
        ...(followers ? { to: followers } : {}),
        cc: AS_PUBLIC
      });
    },

    async sendPackActivities(
      this: Self,
      ctx: StarterPacksContext,
      curatorUri: string,
      packUri: string,
      kind: Announcement,
      tell: string[] = []
    ) {
      const pack = await this.readPack(ctx, packUri);
      if (pack && !sameIri(pack.curator, curatorUri)) return [];
      const actor = await ctx.call<JsonObject>(
        'activitypub.actor.get',
        { actorUri: curatorUri },
        this.systemOpts(curatorUri)
      );
      const followersUri = idOf(actor?.followers);
      const featuredCollectionsUri = this.featuredCollectionsUri(curatorUri);
      const stamp = `${Date.now().toString(36)}-${randomUUID().slice(0, 8)}`;
      // The members' servers keep a copy of the pack too, whether or not anyone there follows the curator.
      let members: StarterPackMember[] = [];
      const build = (type: 'Add' | 'Update' | 'Remove' | 'Delete', document: JsonObject | null = null) =>
        packActivity({
          alsoTo: [...new Set([...tell, ...this.accountsElsewhere(members)])],
          type,
          id: `${packUri}#${type.toLowerCase()}-${stamp}`,
          curatorUri,
          packUri,
          document,
          featuredCollectionsUri,
          followersUri
        });
      if (kind === 'remove') {
        // Public again since: nothing to take back.
        if (pack?.discoverable) return [];
        await this.postAs(ctx, curatorUri, build('Remove'));
        await this.postAs(ctx, curatorUri, build('Delete'));
        return ['Remove', 'Delete'];
      }
      if (!pack || !pack.discoverable) return [];
      members = await this.listMembers(ctx, pack);
      const document = packDocument(pack, await this.shownSignedOut(members), {
        baseUrl: this.settings.baseUrl,
        pageUrl: this.settings.pageUrl
      });
      const type = kind === 'add' ? 'Add' : 'Update';
      if (kind === 'add') {
        await this.announceProfile(ctx, curatorUri).catch(error =>
          this.logger.warn('[starter-packs] could not announce the profile of a curator', {
            packUri,
            error: (error as Error)?.message
          })
        );
      }
      await this.postAs(ctx, curatorUri, build(type, document));
      if (kind === 'add') await this.sendFeatureRequests(ctx, curatorUri, packUri);
      return [type];
    },

    /**
     * The FeatureRequests of a discoverable pack's accounts elsewhere still pending (or of `only`). An item made
     * before requests were kept gets its id now (one write of that item, under the pack's lock).
     */
    async sendFeatureRequests(
      this: Self,
      ctx: StarterPacksContext,
      curatorUri: string,
      packUri: string,
      only?: string[]
    ) {
      const pending = await this.withPackLock(packUri, async () => {
        const pack = await this.readPack(ctx, packUri);
        if (!pack || !pack.discoverable || !sameIri(pack.curator, curatorUri)) return [] as StarterPackMember[];
        const members = (await this.listMembers(ctx, pack)).filter(
          member =>
            member.state === 'pending' &&
            !this.isLocal(member.actorUri) &&
            !isAtprotoMember(member.actorUri) &&
            (!only || only.some(uri => sameIri(uri, member.actorUri)))
        );
        for (const member of members) {
          if (member.featureRequest) continue;
          member.featureRequest = featureRequestIdFor(curatorUri, randomUUID());
          await this.writeItem(ctx, pack, member);
        }
        return members;
      });
      for (const member of pending) {
        await this.postAs(
          ctx,
          curatorUri,
          featureRequestActivity({
            id: member.featureRequest!,
            curatorUri,
            memberUri: member.actorUri,
            packUri
          })
        );
      }
      return pending.length;
    },

    /**
     * A document from another server, fetched from it (signed as `asWebId`), never from a copy kept here: any
     * triple stored under an id counts as a copy, and an inbound activity stores the nodes it embeds under the ids
     * it gives them. Throws RemoteUnavailableError when it cannot be fetched.
     */
    async fetchRemote(this: Self, ctx: StarterPacksContext, uri: string, asWebId: string) {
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
      } catch (error) {
        throw new RemoteUnavailableError(`could not fetch ${uri}: ${(error as Error)?.message}`);
      } finally {
        if (timer) clearTimeout(timer);
      }
    },

    /** The items of one account in a curator's packs (every pack, every state): one query. */
    async findMemberItems(this: Self, ctx: StarterPacksContext, curatorUri: string, memberUri: string) {
      const containerUri = await this.containerUriOf(ctx, ITEMS_SERVICE, curatorUri);
      const rows = await this.select(
        ctx,
        curatorUri,
        `# starter-packs:member-items
        SELECT ?item ?pack ?state ?authorization ?request WHERE {
          ?item a <${FEATURED_ITEM_TYPE}> ;
            <${AS_ATTRIBUTED_TO}> <${curatorUri}> ;
            <${FEATURED_OBJECT}> <${memberUri}> ;
            <${FEATURED_IN}> ?pack ;
            <${FEATURE_STATE}> ?state .
          OPTIONAL { ?item <${FEATURE_AUTHORIZATION_PREDICATE}> ?authorization . }
          OPTIONAL { ?item <${FEATURE_REQUEST_PREDICATE}> ?request . }
          FILTER(STRSTARTS(STR(?item), ${literal(containerUri)}))
        }`
      );
      return rows.filter(row => isDirectChild(valueOf(row, 'item'), containerUri));
    },

    /**
     * An account elsewhere withdrew from a curator's pack (its authorization `onlyAuthorization`, or every place
     * when null: the account was deleted): pending or accepted becomes revoked, and its item private.
     */
    async revokeRemoteItem(
      this: Self,
      ctx: StarterPacksContext,
      curatorUri: string,
      packUri: string,
      memberUri: string,
      onlyAuthorization: string | null
    ) {
      return this.withPackLock(packUri, async () => {
        const pack = await this.readPack(ctx, packUri);
        if (!pack || !sameIri(pack.curator, curatorUri)) return false;
        const member = findMember(await this.listMembers(ctx, pack), memberUri);
        if (!member || !ACTIVE_STATES.has(member.state)) return false;
        if (onlyAuthorization && !sameIri(member.featureAuthorization, onlyAuthorization)) return false;
        const wasAccepted = member.state === 'accepted';
        const tell = this.accountsElsewhere([member]);
        member.state = 'revoked';
        member.featureAuthorization = null;
        member.updatedAt = new Date().toISOString();
        await this.writeItem(ctx, pack, member);
        if (wasAccepted && member.itemUri) {
          await this.setAnonRead(ctx, member.itemUri, false).catch(error =>
            this.logger.warn('[starter-packs] could not make a revoked item private', {
              packUri,
              error: (error as Error)?.message
            })
          );
        }
        this.emitChanged(ctx, curatorUri, packUri, 'member-answer', wasAccepted ? 'update' : null, tell);
        return true;
      });
    },

    /**
     * An Accept or Reject from `memberUri` of the FeatureRequest `requestId` a curator here sent. Answers: what was
     * done ('accepted', 'rejected') or why nothing was ('unknown', 'ignored: <reason>'). Throws when the member's
     * authorization cannot be fetched (the caller tries again later).
     */
    async receiveFeatureAnswer(
      this: Self,
      ctx: StarterPacksContext,
      input: { curatorUri: string; memberUri: string; requestId: string; type: string; authorizationUri: string | null }
    ) {
      const { curatorUri, memberUri, requestId, type, authorizationUri } = input;
      if (!this.isLocal(curatorUri) || !isFeatureRequestIdOf(requestId, curatorUri) || !isSparqlSafeIri(memberUri)) {
        return 'ignored: not ours';
      }
      const row = (await this.findMemberItems(ctx, curatorUri, memberUri)).find(
        r => valueOf(r, 'request') === requestId
      );
      const packUri = valueOf(row, 'pack');
      if (!packUri || valueOf(row, 'state') !== 'pending') return 'unknown';

      if (type === 'Accept') {
        if (!authorizationUri) return 'ignored: no authorization';
        // Only the member's own server is asked: an Accept cannot make the Pod fetch elsewhere.
        if (!sameOrigin(authorizationUri, memberUri)) return "ignored: the authorization is not on the member's server";
        // A block made since the request (whatever became of its removal) stands: no Accept goes through it.
        const blocks = await this.blockState(ctx, curatorUri, memberUri, false);
        if (blocks.curatorBlocks || blocks.blocksCurator) {
          this.queueAction(`${PACKS_SERVICE}.removeBlockedAccount`, { curatorUri, actorUri: memberUri });
          return 'ignored: blocked';
        }
        const document = await this.fetchRemote(ctx, authorizationUri, curatorUri);
        const refusal = authorizationRefusal(document, { authorizationUri, memberUri, packUri });
        if (refusal) {
          this.logger.warn(`[starter-packs] ignored an Accept of a feature request: ${refusal}`, { requestId });
          return `ignored: ${refusal}`;
        }
      }
      return this.withPackLock(packUri, async () => {
        const pack = await this.readPack(ctx, packUri);
        if (!pack || !sameIri(pack.curator, curatorUri)) return 'unknown';
        const member = findMember(await this.listMembers(ctx, pack), memberUri);
        // Answered once: a later or repeated answer, or one to an older request, changes nothing.
        if (!member || member.state !== 'pending' || member.featureRequest !== requestId) return 'unknown';
        member.updatedAt = new Date().toISOString();
        if (type === 'Reject') {
          member.state = 'rejected';
          await this.writeItem(ctx, pack, member);
          this.emitChanged(ctx, curatorUri, packUri, 'member-answer', null);
          return 'rejected';
        }
        member.state = 'accepted';
        member.featureAuthorization = authorizationUri;
        await this.writeItem(ctx, pack, member);
        if (pack.discoverable && member.itemUri) {
          await this.setAnonRead(ctx, member.itemUri, true).catch(error =>
            this.logger.warn('[starter-packs] could not make an accepted member public', {
              packUri,
              error: (error as Error)?.message
            })
          );
        }
        this.emitChanged(ctx, curatorUri, packUri, 'member-answer', 'update');
        return 'accepted';
      });
    },

    /**
     * A FeatureRequest from a curator elsewhere for `memberUri` here. The pack is fetched from its own server and
     * must be the requester's; a block this provider knows of (the member's blocked collection or their domain
     * blocklists) is answered with a Reject. Otherwise the member's setting
     * decides: automatic, a public FeatureAuthorization in their Pod and an Accept naming it; manual, a request kept
     * for them to answer. Whatever cannot be checked gets no answer (the curator's server may ask again). Answers
     * what was done.
     */
    async receiveFeatureRequest(this: Self, ctx: StarterPacksContext, activity: JsonObject, memberUri: string) {
      const requestId = idOf(activity);
      const collectionUri = idOf(activity.instrument);
      const actorUri = idOf(activity.actor);
      if (!sameIri(idOf(activity.object), memberUri) || !this.isLocal(memberUri)) return 'not for this member';
      if (!requestId || !collectionUri || !isSparqlSafeIri(requestId) || !isSparqlSafeIri(collectionUri)) {
        return 'unusable ids';
      }
      // A pack here is asked about through the dashboard, never by a FeatureRequest.
      if (!actorUri || this.isLocal(collectionUri) || this.isLocal(actorUri) || !isSparqlSafeIri(actorUri)) {
        return 'not from elsewhere';
      }
      // Nothing is fetched for a request whose pack or id is on another server than its sender's: a request
      // cannot make a Pod fetch an address of the sender's choosing elsewhere.
      if (!sameOrigin(collectionUri, actorUri) || !sameOrigin(requestId, actorUri)) {
        return "unverified: the pack or the request is not on the sender's server";
      }
      if (!(await this.localAccountExists(ctx, memberUri))) return 'no such account';
      if (!(await this.inboundAllowed(ctx, memberUri, actorUri))) return 'too many requests';
      const found = remoteCollectionCurator(await this.fetchRemote(ctx, collectionUri, memberUri), {
        collectionUri,
        actorUri
      });
      if ('refusal' in found) return `unverified: ${found.refusal}`;
      const curatorUri = found.curator;
      if (!sameOrigin(requestId, curatorUri)) return "unverified: the request is not from the curator's server";

      const blocks = await this.blockState(ctx, memberUri, curatorUri, false);
      if (blocks.curatorBlocks || blocks.blocksCurator) {
        await this.sendAnswer(ctx, { type: 'Reject', memberUri, curatorUri, requestId });
        return 'rejected: blocked';
      }
      return this.withPackLock(collectionUri, async () => {
        const authorization = valueOf((await this.findAuthorizations(ctx, memberUri, collectionUri))[0], 'record');
        if (authorization) {
          // Already featured there: the same answer again.
          await this.sendAnswer(ctx, {
            type: 'Accept',
            memberUri,
            curatorUri,
            requestId,
            authorizationUri: authorization
          });
          return 'accepted again';
        }
        // A request already kept for the member stays theirs to answer, whatever the setting is now; so does one
        // for a pack they declined or left (their choice stands until they accept again themselves).
        const existing = this.consentRows(await this.findRequests(ctx, memberUri, collectionUri))[0];
        if (
          existing ||
          (await this.findDeclined(ctx, memberUri, collectionUri)).length > 0 ||
          (await this.approvalOf(ctx, memberUri)) === 'manual'
        ) {
          if (existing?.requestId === requestId) return 'kept for the member';
          // A newer request replaces the one kept: the answer must name the newest.
          if (existing) await this.deleteResource(ctx, existing.record);
          await this.createRequest(ctx, curatorUri, memberUri, collectionUri, new Date().toISOString(), requestId);
          return 'kept for the member';
        }
        const created = await this.createAuthorization(ctx, memberUri, collectionUri, curatorUri);
        try {
          // The curator's server fetches it to check the Accept: readable by anyone, as Mastodon serves them.
          await this.setAnonRead(ctx, created, true);
          await this.sendAnswer(ctx, { type: 'Accept', memberUri, curatorUri, requestId, authorizationUri: created });
        } catch (error) {
          await this.rollback(ctx, { items: [], authorizations: [created], requests: [] });
          throw error;
        }
        return 'accepted';
      });
    },

    async sendAnswer(
      this: Self,
      ctx: StarterPacksContext,
      {
        type,
        memberUri,
        curatorUri,
        requestId,
        authorizationUri = null
      }: {
        type: 'Accept' | 'Reject';
        memberUri: string;
        curatorUri: string;
        requestId: string;
        authorizationUri?: string | null;
      }
    ) {
      const id = `${memberUri}#feature-${type.toLowerCase()}-${randomUUID()}`;
      await this.postAs(
        ctx,
        memberUri,
        featureAnswerActivity({ type, id, memberUri, curatorUri, requestId, authorizationUri })
      );
    },

    /**
     * A member's own answer about a pack elsewhere, from their own records: accept or decline a request kept for
     * them (the curator's server gets an Accept naming a new public FeatureAuthorization, or a Reject), or leave
     * (their authorization is deleted, and the curator's server told). An answer that cannot be sent is not taken
     * (503): nothing is accepted or declined on their behalf without the curator's server hearing it.
     */
    async remoteMemberAnswer(
      this: Self,
      ctx: StarterPacksContext,
      memberUri: string,
      packUri: string,
      event: MemberEvent
    ) {
      return this.withPackLock(packUri, async () => {
        const [authorizations, requests] = await Promise.all([
          this.findAuthorizations(ctx, memberUri, packUri),
          this.findRequests(ctx, memberUri, packUri)
        ]);
        const granted = this.consentRows(authorizations);
        const asked = this.consentRows(requests);
        if (event === 'revoke') {
          await this.deleteMemberSide(ctx, memberUri, packUri, null);
          const curator = [...granted, ...asked].find(row => row.curator)?.curator;
          if (curator) await this.rememberDeclined(ctx, curator, memberUri, packUri);
          if (this.settings.federation) {
            // Still only asked: the curator's server hears a Reject, so its item does not stay pending.
            for (const row of asked) {
              if (!row.curator || !row.requestId || this.isLocal(row.curator)) continue;
              await this.sendAnswer(ctx, {
                type: 'Reject',
                memberUri,
                curatorUri: row.curator,
                requestId: row.requestId
              }).catch(error =>
                this.logger.warn('[starter-packs] could not tell a curator elsewhere about a declined request', {
                  error: (error as Error)?.message
                })
              );
            }
            for (const row of granted) {
              if (!row.curator || this.isLocal(row.curator)) continue;
              this.queueAction(`${PACKS_SERVICE}.sendRevocation`, {
                memberUri,
                curatorUri: row.curator,
                authorizationUri: row.record
              });
            }
          }
          return { data: { packUri, state: granted.length > 0 || asked.length > 0 ? 'revoked' : null } };
        }
        const request = asked.find(row => row.curator && row.requestId);
        if (!request) {
          if (event === 'accept' && granted.length > 0) {
            return { data: { packUri, state: 'accepted', featureAuthorization: granted[0]!.record } };
          }
          throw httpError('You were not asked to be in this starter pack', 404, 'NOT_FOUND');
        }
        if (!this.settings.federation) {
          throw httpError(
            'Starter packs on other servers cannot be answered right now',
            503,
            'STARTER_PACK_FEDERATION'
          );
        }
        const curatorUri = request.curator!;
        const requestId = request.requestId!;
        const unsent = (error: unknown) => {
          this.logger.warn('[starter-packs] could not send an answer to a curator elsewhere', {
            error: (error as Error)?.message
          });
          return httpError('Could not answer right now, try again later', 503, 'STARTER_PACK_ANSWER', {
            retryable: true
          });
        };
        if (event === 'decline') {
          try {
            await this.sendAnswer(ctx, { type: 'Reject', memberUri, curatorUri, requestId });
          } catch (error) {
            throw unsent(error);
          }
          for (const row of asked) await this.deleteResource(ctx, row.record);
          await this.rememberDeclined(ctx, curatorUri, memberUri, packUri);
          return { data: { packUri, state: 'rejected' } };
        }
        // accept: a block made since the request was kept stands (the request is declined instead).
        const blocks = await this.blockState(ctx, memberUri, curatorUri, false);
        if (blocks.curatorBlocks || blocks.blocksCurator) {
          throw httpError('You block this account', 409, 'STARTER_PACK_BLOCKED');
        }
        const authorization = await this.createAuthorization(ctx, memberUri, packUri, curatorUri);
        try {
          await this.setAnonRead(ctx, authorization, true);
          await this.sendAnswer(ctx, {
            type: 'Accept',
            memberUri,
            curatorUri,
            requestId,
            authorizationUri: authorization
          });
        } catch (error) {
          await this.rollback(ctx, { items: [], authorizations: [authorization], requests: [] });
          throw unsent(error);
        }
        for (const row of asked) await this.deleteResource(ctx, row.record);
        for (const uri of await this.findDeclined(ctx, memberUri, packUri)) await this.deleteResource(ctx, uri);
        return { data: { packUri, state: 'accepted', featureAuthorization: authorization } };
      });
    },

    /**
     * A deleted curator's packs: the members' consent records on this provider are deleted and each pack stops
     * being public (its own data goes with the Pod's dataset). At most `budget.left` records are deleted.
     */
    async forgetCuratorPacks(this: Self, ctx: StarterPacksContext, curatorUri: string, budget: { left: number }) {
      const packUris = (await this.listPackUris(ctx, curatorUri)).slice(0, FORGET_MAX_PACKS);
      let count = 0;
      for (const packUri of packUris) {
        await this.withPackLock(packUri, async () => {
          const pack = await this.readPack(ctx, packUri);
          if (!pack) return;
          const members = await this.listMembers(ctx, pack);
          if (pack.discoverable) {
            await this.setAnonRead(ctx, packUri, false).catch(error =>
              this.logger.warn('[starter-packs] could not make a deleted curator pack private', {
                error: (error as Error)?.message
              })
            );
          }
          for (const member of members) {
            if (budget.left <= 0) break;
            if (!this.isLocal(member.actorUri) || sameIri(member.actorUri, curatorUri)) continue;
            budget.left -= 1;
            await this.deleteMemberSide(ctx, member.actorUri, packUri, member.featureAuthorization).catch(error =>
              this.logger.warn('[starter-packs] could not delete a member record of a deleted curator', {
                error: (error as Error)?.message
              })
            );
          }
          count += 1;
          // The account's own Delete tells other servers; nothing more is sent from an account being deleted.
          this.emitChanged(ctx, curatorUri, packUri, 'deleted', null);
        });
        if (budget.left <= 0) {
          this.logger.warn('[starter-packs] stopped clearing a deleted curator packs (limit reached)', {
            packs: packUris.length
          });
          break;
        }
      }
      return count;
    }
  }
};

export default StarterPacksService;
