import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import {
  decryptWithKey,
  encryptWithKey,
  resolveAtprotoSyncKeys,
  type AtprotoSyncKeys
} from '../../lib/atproto-sync-secret.mts';
import fetch from 'node-fetch';
import moleculer from 'moleculer';
import { getDatasetFromUri } from '@semapps/ldp';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import { ulid } from 'ulid';
import { retryWithBackoff, CircuitBreaker, CircuitOpenError } from '../../utils/backoff.mts';
import { invitationRequired } from '../../utils/provider-invitations.mts';
import { assertOperatorCall } from '../../lib/atproto-staging-did-retirement.mts';
import type { OperatorCallContext } from '../../lib/atproto-staging-did-retirement.mts';
import {
  EXPAND_CW_CATEGORY,
  SENSITIVE_MEDIA_CATEGORY,
  FILTER_SHARING_CATEGORY,
  prepareForContainer,
  prepareAppConsent
} from '../../lib/user-settings-validators.mts';
import { normalizeHashtag } from '../../utils/hashtags.mts';
import { isEnabled as isBlockEnforcementEnabled, normalizeBlockSubject } from '../../lib/block-enforcement.mts';
import {
  WRITE_BLOCKS,
  WRITE_MUTES,
  isOwnerGrantedScope,
  isSpecialRightScope,
  scopesFromSpecialRights
} from '../../lib/app-block-permissions.mts';
import { sidecarBaseUrl } from '../../utils/sidecar-base-url.mts';
import { enforceUserRateLimit } from '../../utils/user-rate-limit.mts';
import * as takedowns from '../../lib/post-takedowns.mts';
import * as reports from '../../lib/moderation-reports.mts';
import {
  ModerationListInputError,
  containerOfUse,
  isActivityPubListProtocol,
  isListSubscriptionProtocol,
  prepareSubscription
} from '../../lib/moderation-lists.mts';
import type { ListSubscriptionProtocol, SubscriptionUse } from '../../lib/moderation-lists.mts';
import { sameIri } from '../../lib/actor-binding.mts';
import { cannotDisable, countOpenIncidents } from '../../lib/provider-pods.mts';
import { readProviderStatus } from '../../lib/provider-status.mts';
import { providerInvitationRedis } from '../../utils/provider-invitations.mts';
import { RedisLockUnavailableError, withRedisLock } from '../../utils/redis-lock.mts';
import type { LockRedis } from '../../utils/redis-lock.mts';
import { podCreationDates } from '../../lib/pod-created-at.mts';
import type { PodDateCache } from '../../lib/pod-created-at.mts';
import { clearPodDisabled, listDisabledPods, markPodDisabled } from '../../utils/disabled-pods.mts';
import { readLastActivity } from '../../utils/pod-activity.mts';
import { describeUsage } from '../../lib/provider-usage.mts';
import { createCdnUsage } from '../../utils/cdn-owners.mts';
import { originOf } from '../../utils/media-delivery-binding.mts';
import { readFederationTraffic } from '../../utils/usage-sources.mts';
import { readableOwnFile } from '../../utils/own-file.mts';
import { readTraffic } from '../../utils/pod-traffic.mts';
import { moderationSummaryMail } from '../../utils/mail-texts.mts';
import { podNameOf, readStorage } from '../../utils/pod-storage.mts';
import {
  ADULT_CONTENT_WEB_ONLY,
  DEFAULT_LABEL_SETTINGS,
  LABEL_PREFERENCES_CATEGORY,
  MAX_LABELER_CHANGES_PER_REQUEST,
  applyLabelChanges,
  atprotoDiffersFrom,
  describeGlobalLabels,
  isLabelerDid,
  markPendingLabelChanges,
  pendingLabelRemovals,
  planAtprotoLabelPush,
  pushedLabelSync,
  readLabelPreferences,
  readLabelPreferencesSync,
  reconcileAtprotoLabelPreferences,
  sameLabelSnapshot,
  serializeLabelPreferences
} from '../../lib/label-preferences.mts';
import {
  ADULT_CONTENT_UNDER_AGE,
  BIRTH_DATE_CATEGORY,
  BIRTH_DATE_CHANGED_RECENTLY,
  BIRTH_DATE_OWNER_ONLY,
  BIRTH_DATE_REQUIRED,
  adultAgeOf,
  birthDateChangeableAt,
  parseBirthDate,
  readBirthDate,
  serializeBirthDate
} from '../../lib/birth-date.mts';
import { fetchPublicJson } from '../../utils/opengraph.mts';
import { serverBlocks } from '../../utils/server-blocks.mts';
import type { BirthDateRecord } from '../../lib/birth-date.mts';
import type { LabelKey, LabelPreferencesState, LabelPreferencesSync } from '../../lib/label-preferences.mts';
import {
  ATPROTO_LIST_PROTOCOL,
  didOf,
  entryDid as atprotoEntryDid,
  isAtprotoListProtocol,
  isAtprotoProtocol,
  isDid,
  listUriOf,
  normalizeAtSubject,
  protocolFamily
} from '../../lib/atproto-block-enforcement.mts';

const { MoleculerError } = moleculer.Errors;

/** A JSON object: a request's data, or a document read from the Pod or the network, before its fields are checked. */
type JsonObject = Record<string, unknown>;

/** What ctx.call and broker.call answer: the type the caller expects of the action it names. */
type CallAction = <T = unknown>(action: string, params?: object, opts?: object) => Promise<T>;

/** The query string of an HTTP request, as the API gateway passes it on. */
type QueryValues = Record<string, string | undefined>;

interface UserSettingsMeta {
  webId?: string;
  $query?: QueryValues;
  requestID?: string;
  requestId?: string;
  $requestID?: string;
  impersonatedUser?: unknown;
  tokenPayload?: TokenPayload | null;
  [key: string]: unknown;
}

/** The claims of an app's access token that name its scopes. */
interface TokenPayload {
  scope?: unknown;
  scp?: unknown;
}

/** The parts of a Moleculer Context (or of the stand-in the auto-sync sweep builds) that the methods use. */
interface UserSettingsCaller {
  call: CallAction;
  meta: UserSettingsMeta;
  id?: string;
  broadcast?: (event: string, payload: unknown) => Promise<void> | void;
}

/** The parameters of an action: the route's path parameters and request body, or an internal caller's. */
interface UserSettingsParams {
  data?: JsonObject;
  query?: JsonObject;
  id?: string;
  kind?: string;
  moduleId?: string;
  traceId?: string;
  jobId?: string;
  container?: string;
  resourceUri?: string;
  delegatedContainer?: string;
  url?: string;
  webId?: string;
  handle?: string;
  pdsUrl?: string;
  [key: string]: unknown;
}

/** The Moleculer Context of an action. */
interface UserSettingsContext<P = UserSettingsParams> extends UserSettingsCaller {
  params: P;
}

interface UserSettingsEventContext {
  params: OwnRepoWriteNotice | null | undefined;
}

interface UserSettingsLogger {
  debug: (...args: unknown[]) => void;
  info: (...args: unknown[]) => void;
  warn: (...args: unknown[]) => void;
}

/**
 * A Settings entry (filters, blocks, mutes, preferences, app-consents, trust-sources), as ldp.resource.get answers
 * it with CONTEXT. Its fields are what was stored; the code checks the ones it relies on.
 */
interface SettingsEntry {
  '@id'?: string;
  id?: string;
  type?: unknown;
  '@type'?: unknown;
  subjectCanonicalId?: string;
  subjectProtocol?: string;
  subjectDid?: string;
  subjectActorUri?: string;
  enforcement?: string;
  name?: string;
  description?: string;
  source?: string;
  sourceType?: string;
  syncOrigin?: string;
  enabled?: boolean;
  priority?: number;
  weight?: number;
  scopes?: unknown;
  category?: string;
  value?: JsonObject | string | number | boolean | null;
  clientId?: string;
  permissions?: unknown;
  action?: string;
  expiresAt?: string;
  createdAt?: string;
  updatedAt?: string;
  [key: string]: unknown;
}

/** 'ap', 'atproto' or 'atproto-list' (see blockEntryFamily), or null. */
type BlockFamily = string | null | undefined;
type BlockDirection = 'block' | 'unblock';

/** What activitypub.block-enforcement and atproto.block-enforcement answer when they (un)block or (un)subscribe. */
interface BlockSyncResult {
  actorUri?: string;
  subjectDid?: string;
  uri?: string;
  listUri?: string;
  name?: string;
  sent?: number;
  deleted?: number;
  reason?: string;
  [key: string]: unknown;
}

/** The parts of an error (a MoleculerError, a fetch failure) the code reads. */
interface ErrorFields {
  code?: unknown;
  type?: unknown;
  status?: unknown;
  statusCode?: unknown;
  message?: string;
  retryable?: boolean;
}

/** The block (listblock) records of the owner's own repo, as atproto.block-enforcement lists them. */
interface RepoBlockRecords {
  blocks?: { subjectDid?: string; uri?: string; createdAt?: string }[];
  lists?: { listUri?: string }[];
  removed?: { subjectDid?: string; listUri?: string; deletedAt: string }[];
}

/** An app.bsky.actor.defs#labelersPref (or any object of a preferences answer, searched for one). */
interface AtprotoLabelersPref {
  labelers?: { did?: unknown }[];
}

/** The ATProto preferences the sidecar keeps for an account hosted here. */
interface AtprotoPreferences {
  labelers?: unknown[];
  /** The whole app.bsky.actor.getPreferences array (contentLabelPref, adultContentPref, ...). */
  preferences?: unknown[];
}

/** The ATProto preferences of an account hosted here, read before a label push (see readHostedAtprotoPreferences). */
type HostedAtprotoPreferencesRead =
  | { status: 'read'; preferences: unknown[] }
  | { status: 'skipped' }
  | { status: 'failed' };

/** The Mastodon-style settings (the "Sensitive content" section) the labels endpoint reads and changes. */
const SENSITIVE_MEDIA_VALUES: ReadonlySet<string> = new Set(['hide', 'warn', 'off']);
/** The fields PUT/PATCH /apps/moderation/labels takes. */
const LABEL_REQUEST_FIELDS: ReadonlySet<string> = new Set([
  'labels',
  'labelers',
  'sensitiveMedia',
  'expandContentWarnings',
  'adultContentEnabled',
  'birthDate'
]);
// POD_LABEL_PREFERENCES_ATPROTO_SYNC=false stops writing the label preferences to the account's ATProto
// preferences (Settings keeps them either way).
const labelPreferencesAtprotoSync = () => process.env.POD_LABEL_PREFERENCES_ATPROTO_SYNC !== 'false';

/** A subject of the Pod's own block-record writes: an account by DID, or a block list by URI. */
interface OwnRepoSubject {
  did?: string | null;
  listUri?: string | null;
}

/** The note (and the event) of a block-record write or delete the Pod makes for a Settings entry. */
interface OwnRepoWriteNotice extends OwnRepoSubject {
  webId?: unknown;
  kind?: string;
  writeId?: unknown;
  state?: string;
  rkey?: string | null;
}

interface OwnRepoWrite {
  kind: string;
  done: boolean;
  rkey: string | null;
  until: number;
}

/** What atproto.block-enforcement.findLinkedSubject answers: the subject's verified account on the other protocol. */
interface LinkedSubject {
  subjectCanonicalId?: string;
  protocol?: string;
  actorUri?: unknown;
  did?: unknown;
}

/** An ATProto account binding, as identitybindings answers it. */
interface IdentityBinding {
  canonicalAccountId?: string;
  activityPubActorUri?: string;
  atprotoDid?: string;
  atprotoHandle?: string;
  atprotoPdsUrl?: string;
  atprotoManaged?: boolean;
  atprotoSource?: string;
}

/** The ATProto moderation sync settings of an owner, kept in a "preferences" entry. */
interface AtprotoSyncConfig {
  resourceUri?: string | null;
  enabled?: boolean;
  replace?: boolean;
  intervalHours?: unknown;
  pdsUrl?: string | null;
  identifier?: string | null;
  encryptedSecret?: string | null;
  lastSyncAt?: string | null;
  lastSyncError?: string | null;
  lastAttemptAt?: string | null;
  failureCount?: number | null;
  updatedAt?: string | null;
}

interface AtprotoSyncCredentials {
  mode: 'external-credentials' | 'managed-internal';
  identifier?: string;
  password?: string;
  pdsUrl: string;
}

/** The ATProto sign-in a request may carry (fetchAtprotoUserLists, syncAtprotoUserLists). */
interface AtprotoSyncInput {
  identifier?: unknown;
  password?: unknown;
  pdsUrl?: unknown;
  replace?: unknown;
  limit?: unknown;
  maxPages?: unknown;
}

/** An answer of an ATProto XRPC endpoint (or of the PDQ hash service), as far as the code reads it. */
interface XrpcPayload {
  message?: string;
  error?: string;
  did?: unknown;
  accessJwt?: unknown;
  cursor?: unknown;
  preferences?: unknown;
  pdq_hash_binary?: unknown;
  pdqHashBinary?: unknown;
  quality?: unknown;
  [key: string]: unknown;
}

/** An entry of app.bsky.graph.getMutes or getBlocks. */
interface AtprotoListItem {
  did?: unknown;
  handle?: unknown;
  actor?: { did?: unknown; handle?: unknown };
}

/** A JSON answer of the MRF control plane (or of the canonical report bridge or Fediseer). */
interface MrfPayload {
  error?: { code?: string; message?: string; details?: unknown };
  message?: string;
  canonicalIntentId?: string;
  totals?: unknown;
  decision?: ModerationDecision;
  decisions?: ModerationDecision[];
  cursor?: string;
  case?: unknown;
  results?: ForwardingRetryResultsInput;
  data?: { config?: MrfModuleConfig; revision?: number; mode?: string };
  [key: string]: unknown;
}

interface MrfModuleConfig {
  revision?: unknown;
  mode?: string;
  config?: { rules?: MrfRule[] };
}

interface MrfRule {
  id?: string;
  [key: string]: unknown;
}

interface MrfRequest {
  method: string;
  path: string;
  permission: string;
  body?: object;
}

/** A moderation decision, as the MRF control plane answers it and the provider cache keeps it. */
interface ModerationDecision {
  id?: string;
  action?: string;
  targetWebId?: string;
  targetActorUri?: string;
  targetAtDid?: string;
  targetHandle?: string;
  sourceCaseId?: string;
  reason?: string;
  protocols?: unknown;
  appliedAt?: string;
  revoked?: boolean;
  revokedAt?: string;
  [key: string]: unknown;
}

interface ModerationActorRef {
  canonicalAccountId?: string;
  did?: string;
  webId?: string;
  activityPubActorUri?: string;
  handle?: string;
}

interface ModerationObjectRef {
  canonicalObjectId: string;
  atUri?: string;
  cid?: string;
  activityPubObjectId?: string;
  canonicalUrl?: string;
}

interface ModerationSubject {
  kind: string;
  actor?: ModerationActorRef | null;
  object?: ModerationObjectRef;
  owner?: ModerationActorRef | null;
  authoritativeProtocol?: unknown;
}

interface ModerationCaseNote {
  id: string;
  timestamp: string;
  source: string;
  content: string;
  actorUri?: string;
  originalFlagId?: string;
}

interface ModerationForwardingState {
  status?: string;
  canonicalIntentId?: string;
  [key: string]: unknown;
}

interface ModerationForwarding {
  activityPub?: ModerationForwardingState | null;
  atproto?: ModerationForwardingState | null;
}

/** A moderation case, as normalizeModerationCaseRecord makes it and the provider data keeps it. */
interface ModerationCase {
  id: string;
  source: string;
  protocol: string;
  activityId?: string | null;
  dedupeKey: string;
  reporter?: ModerationActorRef | null;
  inboxPath?: string | null;
  recipient?: { webId?: string | null; activityPubActorUri?: string | null };
  reasonType: string;
  /** What the reporter chose in an app (REPORT_CATEGORIES), finer than reasonType. */
  category?: string;
  reason?: string;
  /** When the provider's moderators were mailed about it. */
  moderatorsToldAt?: string | null;
  requestedForwarding?: { remote: boolean };
  clientContext?: { app?: string | null; surface?: string | null };
  subject: ModerationSubject;
  evidenceObjectRefs: ModerationObjectRef[];
  createdAt?: string | null;
  receivedAt: string;
  status: string;
  relatedDecisionIds: string[];
  canonicalEvent: ModerationForwardingState & { sourceEventId?: unknown };
  notes?: ModerationCaseNote[];
  forwarding?: ModerationForwarding | null;
  updatedAt?: string | null;
  resolvedAt?: string | null;
  resolvedBy?: string | null;
}

interface ModerationActorRefInput {
  canonicalAccountId?: unknown;
  did?: unknown;
  webId?: unknown;
  activityPubActorUri?: unknown;
  handle?: unknown;
}

interface ModerationObjectRefInput {
  canonicalObjectId?: unknown;
  atUri?: unknown;
  activityPubObjectId?: unknown;
  canonicalUrl?: unknown;
  cid?: unknown;
}

interface ModerationSubjectInput {
  kind?: unknown;
  actor?: ModerationActorRefInput | null;
  object?: ModerationObjectRefInput | null;
  owner?: ModerationActorRefInput | null;
  authoritativeProtocol?: unknown;
}

/** The canonical-event or forwarding state of a moderation case, before its normalizer checks it. */
interface ModerationForwardingStateInput {
  status?: string;
  canonicalIntentId?: unknown;
  lastAttemptAt?: unknown;
  publishedAt?: unknown;
  lastError?: unknown;
  moderationActorUri?: unknown;
  activityId?: unknown;
  outboxIntentId?: unknown;
  targetActorUri?: unknown;
  targetInbox?: unknown;
  targetDomain?: unknown;
  queuedAt?: unknown;
  deliveredAt?: unknown;
  skippedReason?: unknown;
  lastStatusCode?: number;
  serviceDid?: unknown;
  pdsUrl?: unknown;
  reporterDid?: unknown;
  reporterHandle?: unknown;
  subjectDid?: unknown;
  subjectAtUri?: unknown;
  reportId?: number;
  [key: string]: unknown;
}

interface ModerationForwardingInput {
  activityPub?: ModerationForwardingStateInput | null;
  atproto?: ModerationForwardingStateInput | null;
}

/**
 * A moderation case to store or merge, before normalizeModerationCaseRecord checks it: a stored case, one the
 * sidecar sends, or a patch applied to one.
 */
interface ModerationCaseInput {
  id?: unknown;
  source?: unknown;
  protocol?: unknown;
  activityId?: unknown;
  dedupeKey?: unknown;
  reportedUris?: unknown;
  reportedActorUris?: unknown;
  subject?: ModerationSubjectInput | null;
  reporter?: ModerationActorRefInput | null;
  sourceActorUri?: unknown;
  sourceActorWebId?: unknown;
  recipient?: { webId?: unknown; activityPubActorUri?: unknown } | null;
  recipientWebId?: unknown;
  recipientActorUri?: unknown;
  inboxPath?: unknown;
  reasonType?: unknown;
  category?: unknown;
  reason?: unknown;
  moderatorsToldAt?: unknown;
  requestedForwarding?: { remote?: unknown } | null;
  clientContext?: { app?: unknown; surface?: unknown } | null;
  evidenceObjectRefs?: unknown;
  notes?: unknown;
  createdAt?: unknown;
  receivedAt?: unknown;
  status?: string;
  relatedDecisionIds?: unknown;
  canonicalEvent?: ModerationForwardingStateInput | null;
  forwarding?: ModerationForwardingInput | null;
  updatedAt?: unknown;
  resolvedAt?: unknown;
  resolvedBy?: unknown;
}

/** The fields of a moderation case its dedupe key is made of. */
interface ModerationCaseDedupeInput {
  source: unknown;
  reporterWebId?: string | null;
  subject: ModerationSubject;
  reasonType: string;
  category?: string;
  reason?: string | null;
  evidenceObjectRefs?: ModerationObjectRef[];
  requestedForwarding?: { remote: boolean } | null;
}

interface ForwardingRetryResult {
  status: string | null;
  canonicalIntentId?: string | null;
  reason?: string | null;
}

/** A forwarding retry result per protocol, as the MRF control plane answers it. */
type ForwardingRetryResultsInput = Record<
  string,
  { status?: unknown; canonicalIntentId?: unknown; reason?: unknown } | undefined
>;

/** An event the sidecar forwarded to the provider inbox (see ingestStoredProviderInboxEvent). */
interface ProviderInboxEvent {
  id: string;
  eventType: string;
  activityId: string | null;
  actorUri: string;
  envelopePath: string | null;
  receivedAt: string;
  storedAt: string;
  objectId: string | null;
  activityType: string | null;
  rawActivity: string | null;
}

interface Announcement {
  id: string;
  content: string;
  startsAt: unknown;
  endsAt: unknown;
  allDay: boolean;
  publishedAt: string;
  createdAt: string;
  createdBy: string;
}

interface Invitation {
  id: string;
  token: string;
  maxUses: number | null;
  uses: number;
  expiresAt: unknown;
  note: string | null;
  revoked: boolean;
  revokedAt?: string;
  revokedBy?: string;
  createdAt: string;
  createdBy: string;
}

interface AuditEntry {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  [key: string]: unknown;
}

/** A pod account, as auth.account.find answers it. */
interface PodAccount {
  webId?: string;
  '@id'?: string;
  username?: string;
  preferredUsername?: string;
  email?: string;
  createdAt?: string;
  'dc:created'?: string;
  created_at?: string;
  /** Set when the account was deleted: SemApps keeps the record, so that nobody else takes the name. */
  deletedAt?: string;
  suspended?: boolean;
  deactivated?: boolean;
  group?: unknown;
}

/** Runs `task` after the tasks already waiting under `key`, whether those succeeded or not. */
function runInChain<T>(chains: Map<string, Promise<unknown>>, key: string, task: () => Promise<T>): Promise<T> {
  const previous = chains.get(key) || Promise.resolve();
  const run = previous.then(task, task);
  const settled = run.then(
    () => undefined,
    () => undefined
  );
  chains.set(key, settled);
  void settled.then(() => {
    if (chains.get(key) === settled) chains.delete(key);
  });
  return run;
}

/** What the owner holds of requireDelegatedModerationAccess's answer. */
interface DelegatedAccess {
  ownerWebId: string;
  clientId: string | null;
  consent: SettingsEntry | null;
  permissions?: string[];
}

/** A hashtag shown on a profile: `tag` is how it is matched, `name` how the owner spelled it. */
interface FeaturedHashtag {
  tag: string;
  name: string;
}
interface FollowedHashtag {
  tag?: string;
  displayTag?: string;
  notify?: unknown;
  includeCrossProtocol?: unknown;
  includeRelated?: unknown;
  createdAt?: unknown;
  [key: string]: unknown;
}

/** One "More like this" or "Less like this": nothing of the post but its address. */
interface TasteChoice {
  post: string;
  event: 'more' | 'less';
  /** What about it, if the person said: its topic, its author, or only this post. */
  reason: 'topic' | 'person' | 'post' | null;
  at: string;
}

interface HashtagFollowOptions {
  notify: boolean;
  includeCrossProtocol: boolean;
  includeRelated: boolean;
}

/** An entry of a Fediseer answer: a domain, or an object whose field names differ between endpoints. */
type FediseerItemValue = string | FediseerItem | null | undefined;

/** The instance a Fediseer entry names: its domain, or an object that gives it. A string has none of the fields. */
type FediseerInstanceRef =
  | { domain?: unknown; name?: unknown; host?: unknown }
  | (string & { domain?: undefined; name?: undefined; host?: undefined });

interface FediseerItem {
  instance?: FediseerInstanceRef;
  [key: string]: unknown;
}

/** A field of a previewed document that links to something (an icon, an image). */
interface PreviewLink {
  url?: unknown;
}

/** A domain a Fediseer source censured or hesitated about (see normalizeFediseerSignalEntries). */
interface FediseerSignalEntry {
  targetDomain: string;
  signal: string;
  sourceDomains: string[];
  reasons: string[];
  evidence: string[];
  count: number;
}

/** A domain rule made of the Fediseer signals about one domain (see aggregateFediseerSignalEntries). */
interface FediseerDomainRule {
  targetDomain: string;
  ruleId: string;
  action: string;
  signals: string[];
  sourceDomains: string[];
  reasons: string[];
  evidence: string[];
  censureCount: number;
  hesitationCount: number;
  reason?: string;
}

/** An ATProto labeler of the catalog (see buildAtprotoLabelerCatalog). */
interface LabelerCatalogEntry {
  resourceUri: string | null;
  source: string;
  sourceType: string;
  name: string;
  description: string | null;
  scopes: unknown;
  enabled: boolean;
  installed: boolean;
  recommended: boolean;
  immutable: boolean;
  handle: string | null;
  did: string | null;
  syncOrigin: string | null;
  priority?: number;
  weight?: number;
  directorySource?: string | null;
  directoryRank?: number;
}

/**
 * What an app acting for the owner needs to read, or to change, the owner's saved and pinned feeds. They are an entry
 * of the owner's preferences, so the scopes that open those do too, as for followed hashtags: the authorisation
 * screen can grant only these, and the feed scopes are for an app the owner lets do nothing else.
 */
const READ_FEEDS = 'read:feeds';
const WRITE_FEEDS = 'write:feeds';
const MAY_READ_FEEDS = [READ_FEEDS, 'read:moderation'];
const MAY_WRITE_FEEDS = [WRITE_FEEDS, 'write:moderation'];
/** What a request to make or change one of the owner's own feeds may give (lib/custom-feeds.mts). */
const OWN_FEED_FIELDS = [
  'name',
  'description',
  'onHome',
  'avatar',
  'banner',
  'include',
  'exclude',
  'together',
  'order'
];

/** An action of this service, called through this.actions (a new context with these parameters). */
type LocalAction<R> = (params: object, opts?: object) => Promise<R>;
type UserSettingsApiActions = (typeof UserSettingsApiService)['actions'];

/** The parts of the service the lifecycle handlers, the actions and the methods use. */
interface UserSettingsApiServiceThis extends UserSettingsApiMethods {
  settings: (typeof UserSettingsApiService)['settings'];
  logger: UserSettingsLogger;
  broker: {
    call: CallAction;
    broadcast?: (event: string, payload: unknown) => Promise<void> | void;
    emit?: (event: string, payload: unknown) => Promise<void> | void;
  };
  actions: {
    whoami: LocalAction<Awaited<ReturnType<UserSettingsApiActions['whoami']>>>;
    listProviderInboxEventsInternal: LocalAction<
      Awaited<ReturnType<UserSettingsApiActions['listProviderInboxEventsInternal']>>
    >;
    fetchAtprotoUserLists: LocalAction<Awaited<ReturnType<UserSettingsApiActions['fetchAtprotoUserLists']>>>;
    syncAtprotoUserLists: LocalAction<Awaited<ReturnType<UserSettingsApiActions['syncAtprotoUserLists']>>>;
    resolveAtprotoHandle: LocalAction<Awaited<ReturnType<UserSettingsApiActions['resolveAtprotoHandle']>>>;
  };
  providerActors: Set<string>;
  mrfCircuit: CircuitBreaker;
  reportBridgeCircuit: CircuitBreaker;
  _announcements: Announcement[];
  _podDates: PodDateCache;
  _cdnUsage: ReturnType<typeof createCdnUsage>;
  _invitations: Invitation[];
  _auditLog: AuditEntry[];
  _moderationDecisions: ModerationDecision[];
  _moderationCases: ModerationCase[];
  _providerInboxEvents: ProviderInboxEvent[];
  _atprotoAutoSyncTimer: NodeJS.Timeout | null;
  _reportSweepTimer?: NodeJS.Timeout;
  _reportSweepRunning?: boolean;
  _atprotoAutoSyncInFlight: boolean;
  _atprotoMirrorInFlightByWebId: Set<string>;
  _atprotoMirrorLastRunByWebId: Map<string, number>;
  _providerDataWriteChains: Map<string, Promise<unknown>>;
  _moderationCaseOperationChains: Map<string, Promise<unknown>>;
  _providerInboxEventOperationChain: Promise<unknown>;
  _atprotoLabelerDirectoryCache: { expiresAt: number; entries: LabelerCatalogEntry[] };
  _atprotoSyncKeys: AtprotoSyncKeys;
  _blockSyncChains?: Map<string, Promise<unknown>>;
  _queuedUnblocks?: Set<string>;
  _ownRepoBlockWrites?: Map<string, Map<string, OwnRepoWrite>>;
  _muteResolveAttempts?: Map<string, { at: number; status: string }>;
  _labelPreferenceChains?: Map<string, Promise<unknown>>;
  _followedHashtagsChains?: Map<string, Promise<unknown>>;
  _featuredHashtagsChains?: Map<string, Promise<unknown>>;
  _tasteChoicesChains?: Map<string, Promise<unknown>>;
  _followedTagsSyncChains?: Map<string, Promise<unknown>>;
  _fediverseHandleActors?: Map<string, { at: number; uri: string | null; pending?: boolean }>;
}
type UserSettingsApiMethods = (typeof UserSettingsApiService)['methods'];

const JSON_LD = 'application/ld+json';

const ALLOWED = new Set(['filters', 'blocks', 'mutes', 'preferences', 'app-consents', 'trust-sources']);
/** Emitted (to one node) when a person's domain blocklists change. */
export const DOMAIN_BLOCKS_CHANGED_EVENT = 'user-settings.domain-blocks-changed';

const IMMUTABLE_FIELDS = ['@context', '@id', 'id', 'type', '@type', 'createdAt', 'schemaVersion'];

const IMMUTABLE_FIELDS_BY_CONTAINER: Record<string, string[]> = {
  'app-consents': ['clientId'],
  // A block's subject is what was blocked: change it by removing the entry and adding another, so the Block
  // (or its Undo, the ATProto block record or list subscription) that went out always matches the entry.
  // subjectActorUri (ActivityPub) and subjectDid (ATProto) are set by the server. A block-list entry
  // (subjectProtocol "atproto-list") names its list by subjectCanonicalId, so it is covered too.
  blocks: ['subjectCanonicalId', 'subjectProtocol', 'subjectActorUri', 'subjectDid', 'enforcement']
};

// enforcement of a blocks entry made by an app with write:moderation only (no write:blocks, see
// lib/app-block-permissions.mts): recorded in Settings only, on either
// protocol: no ActivityPub Block sent and no follow severed, no ATProto block or listblock record written (nor
// deleted when the entry goes), no linked account blocked. See createAppModerationBlock.
const BLOCK_ENFORCEMENT_SETTINGS_ONLY = 'settings-only';

// enforcement of a block the owner keeps private. Nothing is published: no ActivityPub Block sent, no ATProto block
// or listblock record written, and a linked account is blocked privately too. Unlike a settings-only entry it is
// enforced here as any block of the owner's: their activities are dropped, their signed fetches answered as missing,
// the follows between two ActivityPub accounts cut. A list blocked privately is applied by the owner's apps, as a
// muted list is (lib/moderation-lists.mts).
const BLOCK_ENFORCEMENT_PRIVATE = 'private';

// Bridgy Fed's bot accounts. Blocking one opts the account out of being bridged to that network
// (fed.brid.gy/docs, "opt out"). The ATProto bot is named by its DID, which does not change with its handle.
const BRIDGE_BOT_BLOCKS: readonly { subjectProtocol: string; subjectCanonicalId: string; aliases: string[] }[] = [
  {
    subjectProtocol: 'atproto',
    subjectCanonicalId: 'did:plc:xbifsywyv5pka5jlknhv5yv3',
    aliases: ['did:plc:xbifsywyv5pka5jlknhv5yv3', 'ap.brid.gy', '@ap.brid.gy']
  },
  {
    subjectProtocol: 'activitypub',
    subjectCanonicalId: '@bsky.brid.gy@bsky.brid.gy',
    aliases: ['@bsky.brid.gy@bsky.brid.gy', 'bsky.brid.gy@bsky.brid.gy', 'https://bsky.brid.gy/bsky.brid.gy']
  }
];

export function isBridgeBotOptOutEnabled(): boolean {
  return (
    String(process.env.APDM_BRIDGY_OPTOUT_DEFAULT ?? '')
      .trim()
      .toLowerCase() !== 'false'
  );
}

/** How often new reports are mailed to the moderators, and passed on again when they could not be. */
const REPORT_SWEEP_MS = 5 * 60 * 1000;

// Entries naming an ATProto handle that one unmute call resolves to their DID (see removeAtprotoMute).
const ATPROTO_MUTE_RESOLVE_LIMIT = 20;
// A notification read looks up at most this many handles on each protocol, so it stays quick; the rest come in
// on the next reads (resolved Bluesky handles keep their DID, fediverse ones are kept in memory).
const NOTIFICATION_HANDLE_LOOKUPS = 3;
const FEDIVERSE_HANDLE_TTL_MS = 6 * 60 * 60 * 1000;
const FEDIVERSE_HANDLE_MISS_TTL_MS = 10 * 60 * 1000;
const FEDIVERSE_HANDLE_WAIT_MS = 2000;
const FEDIVERSE_HANDLE_PENDING_MS = 60 * 1000;
const FEDIVERSE_HANDLE_CACHE_MAX = 10000;

/** user@host from "@user@host", "user@host" or "acct:user@host" (lower case), or null. */
function fediverseHandleOf(value: string): string | null {
  const match = /^(?:acct:)?@?([^@\s/]+)@([a-z0-9.-]+\.[a-z]{2,})$/i.exec(value.trim());
  return match ? `${match[1]}@${match[2]}`.toLowerCase() : null;
}

// Block (and block-list) records this Pod writes or deletes for Settings entries (see noteOwnRepoBlockWrite): the
// sidecar's notice of such a change is its echo, never a change made in an ATProto app, and a repo sync that reads
// the repo meanwhile must not undo it. How long a change is remembered after it returned (a late notice), and at
// most while it runs (a node that dies mid-write never says it returned). Shared with the other nodes by an event.
const ATPROTO_OWN_WRITE_GRACE_MS = 5 * 60 * 1000;
const ATPROTO_OWN_WRITE_PENDING_MAX_MS = 10 * 60 * 1000;
const ATPROTO_OWN_WRITES_MAX = 10000;
// Changes kept per owner and subject (oldest dropped first): the event comes from any node.
const ATPROTO_OWN_WRITES_PER_SUBJECT_MAX = 32;
const ATPROTO_OWN_WRITE_EVENT = 'user-settings-api.atproto-own-block-write';

/** The record key of an at:// record URI (its last path segment), or null. */
function rkeyOf(uri: unknown) {
  const match = /^at:\/\/[^/]+\/[^/]+\/([^/?#]+)$/u.exec(typeof uri === 'string' ? uri.trim() : '');
  return match ? match[1] : null;
}
// Handle-named mutes whose last lookup failed or found no account, remembered per process (oldest dropped first).
const ATPROTO_MUTE_RESOLVE_MEMORY = 10000;

// Set by the server on create, never taken from the request data.
const SERVER_SET_FIELDS = ['@context', '@id', 'id', 'type', '@type'];

// Where a Settings filter counts as one a Bluesky app applies: none listed (everywhere), or any place posts show.
const MUTED_WORD_CONTEXTS = new Set(['home', 'public', 'feeds', 'thread', 'account', 'search', 'notifications']);
const MAX_MUTED_WORDS = 1000;

/**
 * Settings keyword filters as app.bsky.actor.defs#mutedWord items: one per term of each filter that is on, hasn't
 * ended and applies where posts show. A tags-only filter targets tags; any other, the text and tags. Each item's id
 * is a hash of the filter and term, so Bluesky apps see the same word from one push to the next.
 */
export function mutedWordsFromFilters(filters: SettingsEntry[], now: number) {
  const items: { id: string; value: string; targets: string[]; expiresAt?: string }[] = [];
  const seen = new Set<string>();
  for (const filter of filters) {
    if (!filter || filter.enabled === false) continue;
    const ends = Date.parse(typeof filter.expiresAt === 'string' ? filter.expiresAt : '');
    if (Number.isFinite(ends) && ends <= now) continue;
    const contexts = Array.isArray(filter.contexts) ? filter.contexts : [];
    if (contexts.length > 0 && !contexts.some((place: unknown) => MUTED_WORD_CONTEXTS.has(place as string))) continue;
    const targets = filter.scope === 'tags' ? ['tag'] : ['content', 'tag'];
    const terms = Array.isArray(filter.terms) ? filter.terms : [filter.pattern];
    for (const raw of terms) {
      if (typeof raw !== 'string') continue;
      const value = raw.trim().slice(0, 100);
      const key = `${targets.join(',')}\n${value.toLowerCase()}`;
      if (!value || seen.has(key)) continue;
      seen.add(key);
      const id = crypto
        .createHash('sha256')
        .update(`${String(filter.id ?? '')}\n${value}`)
        .digest('hex')
        .slice(0, 24);
      items.push({
        id: `apods-${id}`,
        value,
        targets,
        ...(Number.isFinite(ends) ? { expiresAt: new Date(ends).toISOString() } : {})
      });
      if (items.length >= MAX_MUTED_WORDS) return items;
    }
  }
  return items;
}

const CONTEXT = {
  apods: 'https://activitypods.org/ns/core#',
  dc: 'http://purl.org/dc/terms/',
  type: '@type',
  id: '@id',
  pattern: 'apods:pattern',
  // Lists stay lists when read back: JSON-LD compaction would turn a list with one value into that value alone.
  terms: { '@id': 'apods:terms', '@container': '@set' },
  action: 'apods:action',
  matchType: 'apods:matchType',
  includeHashtagVariants: 'apods:includeHashtagVariants',
  duration: 'apods:duration',
  expiresAt: 'apods:expiresAt',
  // Filters: where one applies, how a warned post is shown, what it reads, how widely its terms were widened, a title.
  contexts: { '@id': 'apods:contexts', '@container': '@set' },
  presentation: 'apods:presentation',
  scope: 'apods:scope',
  reach: 'apods:reach',
  title: 'apods:title',
  subjectCanonicalId: 'apods:subjectCanonicalId',
  subjectProtocol: 'apods:subjectProtocol',
  subjectDid: 'apods:subjectDid',
  subjectActorUri: 'apods:subjectActorUri',
  enforcement: 'apods:enforcement',
  clientId: 'apods:clientId',
  permissions: 'apods:permissions',
  source: 'apods:source',
  sourceType: 'apods:sourceType',
  enabled: 'apods:enabled',
  weight: 'apods:weight',
  scopes: 'apods:scopes',
  priority: 'apods:priority',
  name: 'apods:name',
  description: 'apods:description',
  icon: 'apods:icon',
  category: 'apods:category',
  value: 'apods:value',
  schemaVersion: 'apods:schemaVersion',
  updatedAt: 'dc:modified',
  createdAt: 'dc:created'
};

const RESOURCE_TYPE_BY_CONTAINER: Record<string, string> = {
  filters: 'apods:Filter',
  blocks: 'apods:Block',
  mutes: 'apods:Mute',
  preferences: 'apods:Preference',
  'app-consents': 'apods:AppConsent',
  'trust-sources': 'apods:TrustSource'
};

const RESOURCE_CLASS_URI_BY_CONTAINER: Record<string, string> = {
  filters: 'https://activitypods.org/ns/core#Filter',
  blocks: 'https://activitypods.org/ns/core#Block',
  mutes: 'https://activitypods.org/ns/core#Mute',
  preferences: 'https://activitypods.org/ns/core#Preference',
  'app-consents': 'https://activitypods.org/ns/core#AppConsent',
  'trust-sources': 'https://activitypods.org/ns/core#TrustSource'
};

const MRF_TRACE_QUERY_KEYS = new Set([
  'cursor',
  'limit',
  'moduleId',
  'action',
  'originHost',
  'activityId',
  'dateFrom',
  'dateTo',
  'includePrivate'
]);

const MRF_METRICS_QUERY_KEYS = new Set(['from', 'to', 'moduleId', 'action', 'originHost', 'maxItems']);

const MODERATION_QUERY_KEYS = new Set([
  'cursor',
  'limit',
  'source',
  'action',
  'targetAtDid',
  'targetActorUri',
  'targetWebId',
  'status',
  'sourceActorUri',
  'recipientWebId',
  'reportedActorUri',
  'includeRevoked',
  'subject',
  'uriPatterns',
  'sources'
]);

const DEFAULT_AT_LABELS = [
  'porn',
  'sexual',
  'nudity',
  'graphic-media',
  'self-harm',
  'intolerance',
  'misinformation',
  'spam'
];

// Object-valued preferences (the ATProto sync config, followed hashtags) are stored as a JSON string in apods:value.
// Stored as a nested object, JSON-LD expansion kept only the keys CONTEXT defines (enabled, updatedAt) and silently
// dropped the rest (lastSyncAt, intervalHours, identifier, encryptedSecret, failureCount, hashtags...), so those
// settings were never saved and the 15-minute sweep re-synced and rewrote every account each time.
function encodePreferenceObject(value: JsonObject): string {
  return JSON.stringify(value);
}

function decodePreferenceObject(raw: unknown): JsonObject {
  let value = raw;
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value);
    } catch {
      return {};
    }
  }
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as JsonObject) : {};
}

// The newest stored preference of a category, and the URIs of any older copies. SemApps returns the resource's
// URI as `id` (CONTEXT maps id to @id), so reading only '@id' found none and every save created another copy.
function pickPreference(
  preferences: SettingsEntry[],
  category: string
): { pref: SettingsEntry | null; resourceUri: string | null; duplicateUris: string[] } {
  const uriOf = (item: SettingsEntry) => String(item?.['@id'] || item?.id || '') || null;
  const matching = preferences
    .filter(item => item?.category === category && uriOf(item))
    .sort((a, b) => String(b?.updatedAt || '').localeCompare(String(a?.updatedAt || '')));
  const pref = matching[0] || null;
  return {
    pref,
    resourceUri: pref ? uriOf(pref) : null,
    duplicateUris: matching.slice(1).map(item => uriOf(item) as string)
  };
}

const ATPROTO_SYNC_PREF_CATEGORY = 'atproto-moderation-sync';
const ATPROTO_MIRROR_TRUST_SOURCE_MARKER = 'atproto-preferences-sync';
const HASHTAG_FOLLOWS_PREF_CATEGORY = 'followed-hashtags-v1';
const HASHTAG_FOLLOWS_VERSION = 'v1';
const HASHTAG_FOLLOWS_MAX = 500;
const HASHTAG_FOLLOWS_IMPORT_MAX_CHARS = 16000;
const HASHTAG_FOLLOWS_IMPORT_MAX_ITEMS = 2000;
const HASHTAG_INPUT_MAX_CHARS = 256;
const FEATURED_HASHTAGS_PREF_CATEGORY = 'featured-hashtags-v1';
const FEATURED_HASHTAGS_VERSION = 'v1';
// As many as Mastodon lets a profile feature.
const FEATURED_HASHTAGS_MAX = 10;
const TASTE_CHOICES_PREF_CATEGORY = 'taste-choices-v1';
const TASTE_CHOICES_VERSION = 'v1';
// The newest are kept. A choice counts for 90 days, and is gone from the Pod after that.
const TASTE_CHOICES_MAX = 500;
const TASTE_CHOICES_DAYS = 90;
const TASTE_POST_MAX_CHARS = 2048;
const TASTE_EVENTS: readonly unknown[] = ['more', 'less'];
const TASTE_REASONS: readonly unknown[] = ['topic', 'person', 'post'];
const AT_POST_URI = /^at:\/\/did:(?:plc|web):[a-zA-Z0-9._:%-]+\/app\.bsky\.feed\.post\/[a-zA-Z0-9._:~-]{1,512}$/;
const DEFAULT_SYNC_INTERVAL_HOURS = 6;
const MIN_SYNC_INTERVAL_HOURS = 1;
const MAX_SYNC_INTERVAL_HOURS = 24;
// After a failed scheduled sync, wait 15 min, then 30, 60... (never longer than the sync interval) before trying
// again. Without this a sync that keeps failing never stores lastSyncAt, so every 15-minute sweep retried it and
// rewrote the config resource of every account, which on Fuseki (TDB2 copies index blocks on each write) grew the
// disk by hundreds of MB a day with no one using the Pods.
const SYNC_RETRY_BASE_MS = 15 * 60 * 1000;
const ATPROTO_LABELER_DIRECTORY_URL = 'https://www.bluesky-labelers.io/';
const ATPROTO_LABELER_DIRECTORY_CACHE_TTL_MS = 15 * 60 * 1000;
const FEDISEER_MANAGED_RULE_PREFIX = 'fediseer:domain:';
const FEDISEER_DEFAULT_BASE_URL = 'https://fediseer.com';
const FEDISEER_MAX_SYNC_PAGES = 10;
const FEDISEER_PAGE_SIZE = 200;
const PROVIDER_INBOX_EVENTS_MAX = 2000;
const PROVIDER_INBOX_RAW_MAX_CHARS = 32 * 1024;
const PROVIDER_INBOX_EVENT_TYPES = new Set(['UndoFlag', 'Accept', 'Reject', 'Generic']);

export const UserSettingsApiService = {
  name: 'user-settings-api',
  dependencies: ['api', 'ldp.container', 'ldp.resource'],

  settings: {
    routePath: '/api/dashboard',
    mrfAdminBaseUrl: sidecarBaseUrl(process.env, ['MRF_ADMIN_BASE_URL']),
    mrfAdminToken: process.env.MRF_ADMIN_TOKEN || '',
    // The sidecar keeps the set of followed hashtags (only a hash of each WebID) to follow fedi.buzz tag
    // relays and match ATProto posts. FOLLOWED_TAGS_SIDECAR_SYNC=false stops telling it.
    followedTagsSidecarUrl: sidecarBaseUrl(process.env, ['FOLLOWED_TAGS_SIDECAR_URL']),
    followedTagsSidecarToken: process.env.SIDECAR_TOKEN || '',
    followedTagsSidecarSync: process.env.FOLLOWED_TAGS_SIDECAR_SYNC !== 'false',
    internalBridgeToken:
      process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || '',
    mrfTimeoutMs: Number(process.env.MRF_TIMEOUT_MS) || 5000,
    mrfRetries: Number(process.env.MRF_RETRIES) || 3,
    mrfRetryBaseDelayMs: Number(process.env.MRF_RETRY_BASE_DELAY_MS) || 150,
    mrfRetryMaxDelayMs: Number(process.env.MRF_RETRY_MAX_DELAY_MS) || 2500,
    mrfCircuitFailureThreshold: Number(process.env.MRF_CIRCUIT_FAILURE_THRESHOLD) || 5,
    mrfCircuitResetTimeoutMs: Number(process.env.MRF_CIRCUIT_RESET_TIMEOUT_MS) || 30000,
    providerActorsRaw: process.env.PROVIDER_ACTORS || '',
    providerDataDir: process.env.PROVIDER_DATA_DIR || path.resolve('./data/provider'),
    auditLogMaxEntries: Number(process.env.AUDIT_LOG_MAX_ENTRIES) || 500,
    podDisableSettleMs: 2000,
    atprotoAutoSyncSweepMinutes: Math.max(5, Number(process.env.ATPROTO_AUTO_SYNC_SWEEP_MINUTES) || 15),
    atprotoMirrorMinIntervalSeconds: Math.max(30, Number(process.env.ATPROTO_MIRROR_MIN_INTERVAL_SECONDS) || 300),
    blueskyDefaultLabelerDid: (process.env.BLUESKY_DEFAULT_LABELER_DID || 'did:plc:ar7c4by46qjdydhdevvrndac').trim(),
    blueskyDefaultLabelerHandle: (process.env.BLUESKY_DEFAULT_LABELER_HANDLE || 'moderation.bsky.app').trim(),
    blueskyDefaultLabelerName: (process.env.BLUESKY_DEFAULT_LABELER_NAME || 'Bluesky Moderation Service').trim(),
    // The Bluesky Moderation Service is the pod provider's primary safety layer.
    // It provides CSAM detection, spam filtering, and legal-risk content screening
    // that would otherwise require expensive independent infrastructure.  Disabling
    // it (BLUESKY_DEFAULT_LABELER_ENABLED=false) removes this protection entirely —
    // only do so if you have an equivalent alternative safety provider in place.
    blueskyDefaultLabelerEnabled: process.env.BLUESKY_DEFAULT_LABELER_ENABLED !== 'false',
    pdqHashServiceBaseUrl: (process.env.PDQ_HASH_SERVICE_BASE_URL || '').trim(),
    pdqHashServiceBearerToken: process.env.PDQ_HASH_SERVICE_BEARER_TOKEN || '',
    fediseerBaseUrl: (process.env.FEDISEER_BASE_URL || FEDISEER_DEFAULT_BASE_URL).trim(),
    fediseerApiKey: process.env.FEDISEER_API_KEY || ''
  },

  created(this: UserSettingsApiServiceThis) {
    this.providerActors = this.parseProviderActors(this.settings.providerActorsRaw);

    this.mrfCircuit = new CircuitBreaker({
      name: 'mrf-admin-gateway',
      failureThreshold: Math.max(1, this.settings.mrfCircuitFailureThreshold),
      resetTimeoutMs: Math.max(1000, this.settings.mrfCircuitResetTimeoutMs)
    });
    this.reportBridgeCircuit = new CircuitBreaker({
      name: 'canonical-report-bridge',
      failureThreshold: Math.max(1, this.settings.mrfCircuitFailureThreshold),
      resetTimeoutMs: Math.max(1000, this.settings.mrfCircuitResetTimeoutMs)
    });

    // In-memory stores for provider-level data (file-backed on mutations)
    this._announcements = [];
    this._podDates = new Map();
    const { mrfAdminBaseUrl, mrfAdminToken } = this.settings;
    this._cdnUsage = createCdnUsage({
      origin: originOf(process.env.SEMAPPS_HOME_URL) ?? '',
      federation: { baseUrl: mrfAdminBaseUrl, token: mrfAdminToken }
    });
    this._invitations = [];
    this._auditLog = [];
    this._moderationDecisions = [];
    this._moderationCases = [];
    this._providerInboxEvents = [];
    this._atprotoAutoSyncTimer = null;
    this._atprotoAutoSyncInFlight = false;
    this._atprotoMirrorInFlightByWebId = new Set();
    this._atprotoMirrorLastRunByWebId = new Map();
    this._providerDataWriteChains = new Map();
    this._moderationCaseOperationChains = new Map();
    this._providerInboxEventOperationChain = Promise.resolve();
    this._atprotoLabelerDirectoryCache = {
      expiresAt: 0,
      entries: []
    };
    // Key for users' stored external ATProto passwords. Throws in production
    // without its own ATPROTO_SYNC_SECRET_KEY (see lib/atproto-sync-secret.mts).
    this._atprotoSyncKeys = resolveAtprotoSyncKeys();
    for (const warning of this._atprotoSyncKeys.warnings) this.logger.warn(`[ATProtoSync] ${warning}`);
  },

  async started(this: UserSettingsApiServiceThis) {
    if (!this.settings.mrfAdminToken) {
      this.logger.warn('[Dashboard/MRF] MRF_ADMIN_TOKEN is not set - MRF control endpoints will return 503');
    }

    // Load persisted provider data from disk
    this._announcements = await this.loadProviderData('announcements');
    this._invitations = await this.loadProviderData('invitations');
    this._auditLog = await this.loadProviderData('audit-log');
    this._moderationDecisions = await this.loadProviderData('moderation-decisions');
    {
      const normalizedModerationCases = this.normalizeModerationCaseList(
        await this.loadProviderData('moderation-cases')
      );
      this._moderationCases = normalizedModerationCases.entries;
      if (normalizedModerationCases.changed) {
        await this.saveProviderData('moderation-cases', this._moderationCases);
      }
    }
    this._providerInboxEvents = await this.loadProviderData('provider-inbox-events');

    await this.broker.call('api.addRoute', {
      route: {
        path: this.settings.routePath,
        authorization: true,
        authentication: true,
        aliases: {
          'GET /whoami': 'user-settings-api.whoami',
          'GET /mrf/registry': 'user-settings-api.mrfRegistryList',
          'GET /mrf/registry/:moduleId': 'user-settings-api.mrfRegistryItem',
          'GET /mrf/modules': 'user-settings-api.mrfModulesList',
          'GET /mrf/modules/:moduleId': 'user-settings-api.mrfModulesItem',
          'PATCH /mrf/modules/:moduleId': 'user-settings-api.mrfModulesPatch',
          'GET /mrf/chain': 'user-settings-api.mrfChainGet',
          'PATCH /mrf/chain': 'user-settings-api.mrfChainPatch',
          'GET /mrf/traces': 'user-settings-api.mrfTracesList',
          'GET /mrf/traces/:traceId': 'user-settings-api.mrfTraceItem',
          'GET /mrf/traces/:traceId/chain': 'user-settings-api.mrfTraceChain',
          'GET /mrf/traces/:traceId/suggestions': 'user-settings-api.mrfTraceSuggestions',
          'POST /mrf/simulations': 'user-settings-api.mrfSimulationCreate',
          'GET /mrf/simulations/:jobId': 'user-settings-api.mrfSimulationItem',
          'GET /mrf/metrics': 'user-settings-api.mrfMetrics',
          // Spam domain reputation blocklist
          'GET /spam/domains': 'user-settings-api.spamDomainList',
          'POST /spam/domains': 'user-settings-api.spamDomainAdd',
          'DELETE /spam/domains': 'user-settings-api.spamDomainRemove',
          // Provider-only platform management routes
          'GET /provider/stats': 'user-settings-api.providerStats',
          'GET /provider/status': 'user-settings-api.providerStatus',
          'GET /provider/usage': 'user-settings-api.providerUsage',
          'GET /provider/pods': 'user-settings-api.providerListPods',
          'POST /provider/pods/disable': 'user-settings-api.providerDisablePod',
          'POST /provider/pods/enable': 'user-settings-api.providerEnablePod',
          'GET /provider/announcements': 'user-settings-api.listAnnouncements',
          'POST /provider/announcements': 'user-settings-api.createAnnouncement',
          'DELETE /provider/announcements/:id': 'user-settings-api.deleteAnnouncement',
          'GET /provider/invitations': 'user-settings-api.listInvitations',
          'POST /provider/invitations': 'user-settings-api.createInvitation',
          'DELETE /provider/invitations/:id': 'user-settings-api.revokeInvitation',
          'GET /provider/audit-log': 'user-settings-api.listAuditLog',
          'POST /provider/moderation/decisions': 'user-settings-api.applyModerationDecision',
          // Single-post takedowns, space hides, and the strikes and appeals that follow (post-takedowns.mts).
          'POST /provider/moderation/post-takedowns': 'user-settings-api.takeDownPost',
          'POST /provider/moderation/space-takedowns': 'user-settings-api.setSpaceTakedown',
          'GET /provider/moderation/strikes': 'user-settings-api.listModerationStrikes',
          'POST /provider/moderation/strikes/:id/appeal-decision': 'user-settings-api.decideModerationAppeal',
          'GET /provider/moderation/decisions': 'user-settings-api.listModerationDecisions',
          'DELETE /provider/moderation/decisions/:id': 'user-settings-api.revokeModerationDecision',
          'GET /provider/moderation/cases': 'user-settings-api.listModerationCases',
          'PATCH /provider/moderation/cases/:id': 'user-settings-api.updateModerationCaseStatus',
          'POST /provider/moderation/cases/:id/forwarding/retry': 'user-settings-api.retryModerationCaseForwarding',
          'GET /provider/moderation/inbox-events': 'user-settings-api.listProviderInboxEvents',
          'GET /provider/moderation/labels': 'user-settings-api.listAtLabels',
          'GET /provider/moderation/labels/known': 'user-settings-api.listKnownAtLabels',
          'GET /provider/moderation/default-source': 'user-settings-api.providerDefaultModerationSourceStatus',
          'GET /provider/moderation/pdq/status': 'user-settings-api.getPdqHashStatus',
          'POST /provider/moderation/pdq/hash': 'user-settings-api.lookupPdqHash',
          'GET /provider/moderation/fediseer/status': 'user-settings-api.getFediseerStatus',
          'POST /provider/moderation/fediseer/sync': 'user-settings-api.syncFediseerDomainSignals',
          'POST /moderation/reports': 'user-settings-api.createModerationReport',
          'GET /moderation/cases': 'user-settings-api.listOwnerModerationCases',
          'GET /moderation/cases/:id': 'user-settings-api.getOwnerModerationCase',
          'GET /moderation/decisions': 'user-settings-api.listOwnerModerationDecisions',
          'GET /moderation/strikes': 'user-settings-api.listOwnModerationStrikes',
          'POST /moderation/strikes/:id/appeal': 'user-settings-api.appealModerationStrike',
          'POST /moderation/atproto/lists/fetch': 'user-settings-api.fetchAtprotoUserLists',
          'POST /moderation/atproto/lists/sync': 'user-settings-api.syncAtprotoUserLists',
          'GET /moderation/atproto/labelers/catalog': 'user-settings-api.listAtprotoLabelerCatalog',
          // The owner's Settings page: the same as /apps/moderation/labels, and the only place adult content is
          // turned on.
          'GET /moderation/labels': 'user-settings-api.getOwnerLabelPreferences',
          'PUT /moderation/labels': 'user-settings-api.updateOwnerLabelPreferences',
          'GET /moderation/atproto/sync/config': 'user-settings-api.getAtprotoSyncConfig',
          'POST /moderation/atproto/sync/config': 'user-settings-api.setAtprotoSyncConfig',
          'POST /moderation/atproto/sync/run': 'user-settings-api.runAtprotoSyncNow',
          'GET /moderation/atproto/resolve-handle': 'user-settings-api.resolveAtprotoHandle',
          'GET /moderation/summary/monthly': 'user-settings-api.monthlyModerationSummary',
          'POST /moderation/summary/monthly/send': 'user-settings-api.sendMonthlyModerationSummary',
          'GET /settings/preview': 'user-settings-api.preview',
          'GET /settings/dashboard-role': 'user-settings-api.dashboardRole',
          'GET /settings/:container': 'user-settings-api.list',
          'POST /settings/:container': 'user-settings-api.create',
          'PUT /settings': 'user-settings-api.update',
          'PATCH /settings': 'user-settings-api.update',
          'DELETE /settings': 'user-settings-api.remove',
          'POST /settings/delete': 'user-settings-api.remove',
          'GET /hashtags/follows': 'user-settings-api.listFollowedHashtags',
          'POST /hashtags/follows': 'user-settings-api.followHashtag',
          'DELETE /hashtags/follows': 'user-settings-api.unfollowHashtag',
          'POST /hashtags/follows/import': 'user-settings-api.importFollowedHashtags',
          'GET /hashtags/featured': 'user-settings-api.listFeaturedHashtags',
          'PUT /hashtags/featured': 'user-settings-api.updateFeaturedHashtags',
          'GET /feeds/saved': 'user-settings-api.listSavedFeeds',
          'POST /feeds/saved': 'user-settings-api.updateSavedFeed',
          'GET /feeds/choices': 'user-settings-api.listTasteChoices',
          'POST /feeds/choices': 'user-settings-api.saveTasteChoice',
          'DELETE /feeds/choices': 'user-settings-api.removeTasteChoice',
          'GET /feeds/mine': 'user-settings-api.listOwnFeeds',
          'POST /feeds/mine': 'user-settings-api.createOwnFeed',
          'GET /feeds/mine/:id': 'user-settings-api.getOwnFeed',
          'GET /feeds/mine/:id/pictures/:kind': 'user-settings-api.getOwnFeedPicture',
          'PATCH /feeds/mine/:id': 'user-settings-api.updateOwnFeed',
          'DELETE /feeds/mine/:id': 'user-settings-api.removeOwnFeed',
          'GET /app-consents': 'user-settings-api.listAppConsents',
          'POST /app-consents': 'user-settings-api.createAppConsent',
          // OIDC app-facing moderation filters API (delegated access via app-consents)
          'GET /apps/moderation/preferences': 'user-settings-api.listAppModerationPreferences',
          'POST /apps/moderation/preferences': 'user-settings-api.createAppModerationPreference',
          'PUT /apps/moderation/preferences': 'user-settings-api.updateAppModerationPreference',
          'DELETE /apps/moderation/preferences': 'user-settings-api.removeAppModerationPreference',
          'GET /apps/moderation/trust-sources': 'user-settings-api.listAppTrustSources',
          'POST /apps/moderation/trust-sources': 'user-settings-api.createAppTrustSource',
          'PUT /apps/moderation/trust-sources': 'user-settings-api.updateAppTrustSource',
          'DELETE /apps/moderation/trust-sources': 'user-settings-api.removeAppTrustSource',
          'GET /apps/moderation/blocks': 'user-settings-api.listAppModerationBlocks',
          'POST /apps/moderation/blocks': 'user-settings-api.createAppModerationBlock',
          // Its own path, so that a Pod without private blocks answers 404 rather than publish the block.
          'POST /apps/moderation/blocks/private': 'user-settings-api.createAppModerationPrivateBlock',
          'DELETE /apps/moderation/blocks': 'user-settings-api.removeAppModerationBlock',
          'GET /apps/moderation/mutes': 'user-settings-api.listAppModerationMutes',
          'POST /apps/moderation/mutes': 'user-settings-api.createAppModerationMute',
          'DELETE /apps/moderation/mutes': 'user-settings-api.removeAppModerationMute',
          // Moderation lists (services/moderation-lists.service.mts) and subscriptions to lists, for apps. The
          // static paths come before /:id.
          'GET /apps/moderation/lists': 'user-settings-api.listAppModerationLists',
          'POST /apps/moderation/lists': 'user-settings-api.createAppModerationList',
          'GET /apps/moderation/lists/members': 'user-settings-api.appModerationListMembers',
          'GET /apps/moderation/lists/subscriptions': 'user-settings-api.listModerationListSubscriptions',
          'POST /apps/moderation/lists/subscriptions': 'user-settings-api.subscribeModerationList',
          'POST /apps/moderation/lists/subscriptions/private': 'user-settings-api.subscribeModerationListPrivately',
          'DELETE /apps/moderation/lists/subscriptions': 'user-settings-api.unsubscribeModerationList',
          'POST /apps/moderation/lists/subscriptions/remove': 'user-settings-api.unsubscribeModerationList',
          'GET /apps/moderation/lists/:id': 'user-settings-api.getAppModerationList',
          'PATCH /apps/moderation/lists/:id': 'user-settings-api.updateAppModerationList',
          'DELETE /apps/moderation/lists/:id': 'user-settings-api.removeAppModerationList',
          'POST /apps/moderation/lists/:id/members': 'user-settings-api.addAppModerationListMembers',
          'DELETE /apps/moderation/lists/:id/members': 'user-settings-api.removeAppModerationListMembers',
          'POST /apps/moderation/lists/:id/members/remove': 'user-settings-api.removeAppModerationListMembers',
          // Label preferences (Bluesky contentLabelPref / adultContentPref) and the Mastodon-style sensitive-media
          // settings. Apps read and change them; only the owner's own session changes adultContentEnabled.
          'GET /apps/moderation/labels': 'user-settings-api.getAppLabelPreferences',
          'PUT /apps/moderation/labels': 'user-settings-api.updateAppLabelPreferences',
          'PATCH /apps/moderation/labels': 'user-settings-api.updateAppLabelPreferences',
          // Reports people make in an app, and what became of them (lib/moderation-reports.mts).
          'POST /apps/moderation/reports': 'user-settings-api.createAppReport',
          'GET /apps/moderation/reports': 'user-settings-api.listAppReports',
          'GET /apps/moderation/reports/:id': 'user-settings-api.getAppReport',
          'GET /apps/moderation/filters': 'user-settings-api.listAppModerationFilters',
          'POST /apps/moderation/filters': 'user-settings-api.createAppModerationFilter',
          'PUT /apps/moderation/filters': 'user-settings-api.updateAppModerationFilter',
          'DELETE /apps/moderation/filters': 'user-settings-api.removeAppModerationFilter'
        }
      }
    });

    this._atprotoAutoSyncTimer = setInterval(
      () => {
        this.runAtprotoAutoSyncSweep().catch(err => {
          this.logger.warn('[ATProtoSync] Auto-sync sweep failed: %s', err.message);
        });
      },
      this.settings.atprotoAutoSyncSweepMinutes * 60 * 1000
    );

    this._reportSweepTimer = setInterval(() => void this.sweepReports(), REPORT_SWEEP_MS);
    this._reportSweepTimer.unref();
  },

  async stopped(this: UserSettingsApiServiceThis) {
    // Give block syncs in flight a moment to finish (they are logged, never retried).
    await Promise.race([this.flushBlockSyncs(), new Promise(resolve => setTimeout(resolve, 10000).unref())]);

    if (this._atprotoAutoSyncTimer) {
      clearInterval(this._atprotoAutoSyncTimer);
      this._atprotoAutoSyncTimer = null;
    }
    if (this._reportSweepTimer) clearInterval(this._reportSweepTimer);

    if (this._providerDataWriteChains?.size) {
      await Promise.allSettled([...this._providerDataWriteChains.values()]);
      this._providerDataWriteChains.clear();
    }

    if (this._moderationCaseOperationChains?.size) {
      await Promise.allSettled([...this._moderationCaseOperationChains.values()]);
      this._moderationCaseOperationChains.clear();
    }

    if (this._providerInboxEventOperationChain) {
      await this._providerInboxEventOperationChain.catch(() => undefined);
      this._providerInboxEventOperationChain = Promise.resolve();
    }
  },

  events: {
    /** Another node writes (wrote) a block record for a Settings entry: see noteOwnRepoBlockWrite. */
    [ATPROTO_OWN_WRITE_EVENT](this: UserSettingsApiServiceThis, ctx: UserSettingsEventContext) {
      this.noteOwnRepoBlockWrite(ctx.params || {});
    }
  },

  actions: {
    async whoami(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const isProvider = this.isProviderActor(webId);

      return {
        webId,
        isProvider,
        dashboards: {
          owner: true,
          provider: isProvider
        }
      };
    },

    async dashboardRole(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      // parentCtx carries the signed-in user: without it whoami answers 401.
      return this.actions.whoami({}, { parentCtx: ctx });
    },

    async mrfRegistryList(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return this.mrfProxy(ctx, {
        method: 'GET',
        path: '/internal/admin/mrf/registry',
        permission: 'provider:read'
      });
    },

    async mrfRegistryItem(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const moduleId = this.sanitizePathSegment(ctx.params.moduleId, 'moduleId');
      return this.mrfProxy(ctx, {
        method: 'GET',
        path: `/internal/admin/mrf/registry/${encodeURIComponent(moduleId)}`,
        permission: 'provider:read'
      });
    },

    async mrfModulesList(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return this.mrfProxy(ctx, {
        method: 'GET',
        path: '/internal/admin/mrf/modules',
        permission: 'provider:read'
      });
    },

    async mrfModulesItem(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const moduleId = this.sanitizePathSegment(ctx.params.moduleId, 'moduleId');
      return this.mrfProxy(ctx, {
        method: 'GET',
        path: `/internal/admin/mrf/modules/${encodeURIComponent(moduleId)}`,
        permission: 'provider:read'
      });
    },

    async mrfModulesPatch(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const moduleId = this.sanitizePathSegment(ctx.params.moduleId, 'moduleId');
      const body = this.requirePlainObject(ctx.params.data, 'data');
      return this.mrfProxy(ctx, {
        method: 'PATCH',
        path: `/internal/admin/mrf/modules/${encodeURIComponent(moduleId)}`,
        permission: 'provider:write',
        body
      });
    },

    async mrfChainGet(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return this.mrfProxy(ctx, {
        method: 'GET',
        path: '/internal/admin/mrf/chain',
        permission: 'provider:read'
      });
    },

    async mrfChainPatch(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const body = this.requirePlainObject(ctx.params.data, 'data');
      return this.mrfProxy(ctx, {
        method: 'PATCH',
        path: '/internal/admin/mrf/chain',
        permission: 'provider:write',
        body
      });
    },

    async mrfTracesList(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const query = this.pickAllowedTraceQuery(ctx.meta.$query || {});
      const queryString = new URLSearchParams(query).toString();
      const path = queryString ? `/internal/admin/mrf/traces?${queryString}` : '/internal/admin/mrf/traces';

      return this.mrfProxy(ctx, {
        method: 'GET',
        path,
        permission: 'provider:read'
      });
    },

    async mrfTraceItem(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const traceId = this.sanitizePathSegment(ctx.params.traceId, 'traceId');
      const includePrivate = String(ctx.meta.$query?.includePrivate || '').toLowerCase() === 'true';
      const path = includePrivate
        ? `/internal/admin/mrf/traces/${encodeURIComponent(traceId)}?includePrivate=true`
        : `/internal/admin/mrf/traces/${encodeURIComponent(traceId)}`;

      return this.mrfProxy(ctx, {
        method: 'GET',
        path,
        permission: 'provider:read'
      });
    },

    async mrfTraceChain(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const traceId = this.sanitizePathSegment(ctx.params.traceId, 'traceId');
      const includePrivate = String(ctx.meta.$query?.includePrivate || '').toLowerCase() === 'true';
      const path = includePrivate
        ? `/internal/admin/mrf/traces/${encodeURIComponent(traceId)}/chain?includePrivate=true`
        : `/internal/admin/mrf/traces/${encodeURIComponent(traceId)}/chain`;

      return this.mrfProxy(ctx, {
        method: 'GET',
        path,
        permission: 'provider:read'
      });
    },

    async mrfTraceSuggestions(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const traceId = this.sanitizePathSegment(ctx.params.traceId, 'traceId');
      return this.mrfProxy(ctx, {
        method: 'GET',
        path: `/internal/admin/mrf/traces/${encodeURIComponent(traceId)}/suggestions`,
        permission: 'provider:read'
      });
    },

    async mrfSimulationCreate(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const body = this.requirePlainObject(ctx.params.data, 'data');
      return this.mrfProxy(ctx, {
        method: 'POST',
        path: '/internal/admin/mrf/simulations',
        permission: 'provider:simulate',
        body
      });
    },

    async mrfSimulationItem(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const jobId = this.sanitizePathSegment(ctx.params.jobId, 'jobId');
      return this.mrfProxy(ctx, {
        method: 'GET',
        path: `/internal/admin/mrf/simulations/${encodeURIComponent(jobId)}`,
        permission: 'provider:simulate'
      });
    },

    async mrfMetrics(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const query = this.pickAllowedMetricsQuery(ctx.meta.$query || {});
      const queryString = new URLSearchParams(query).toString();
      const path = queryString ? `/internal/admin/mrf/metrics?${queryString}` : '/internal/admin/mrf/metrics';

      return this.mrfProxy(ctx, {
        method: 'GET',
        path,
        permission: 'provider:read'
      });
    },

    // ─── Spam domain reputation blocklist ────────────────────────────────────

    async spamDomainList(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return this.mrfProxy(ctx, {
        method: 'GET',
        path: '/internal/admin/spam/domains',
        permission: 'provider:read'
      });
    },

    async spamDomainAdd(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const data = ctx.params.data || ctx.params;
      const { domain, subdomainMatch } = data;
      return this.mrfProxy(ctx, {
        method: 'POST',
        path: '/internal/admin/spam/domains',
        permission: 'provider:write',
        body: { domain, subdomainMatch: subdomainMatch === true }
      });
    },

    async spamDomainRemove(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const data = ctx.params.data || ctx.params;
      const { domain, subdomainMatch } = data;
      return this.mrfProxy(ctx, {
        method: 'DELETE',
        path: '/internal/admin/spam/domains',
        permission: 'provider:write',
        body: { domain, subdomainMatch: subdomainMatch === true }
      });
    },

    // ─── Provider platform management actions (Mastodon/Akkoma-inspired) ───

    async providerStats(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      const now = new Date();
      const oneWeekAgo = new Date((now as unknown as number) - 7 * 24 * 60 * 60 * 1000).toISOString();
      const oneMonthAgo = new Date((now as unknown as number) - 30 * 24 * 60 * 60 * 1000).toISOString();

      let totalPods = 0;
      let newThisWeek = 0;
      let newThisMonth = 0;
      // Used in the last 30 days (utils/pod-activity.mts); null when that can't be read, so it isn't shown as 0.
      let activeThisMonth: number | null = null;

      try {
        const accounts = await this.findCurrentAccounts(ctx);
        totalPods = accounts.length;

        const [dates, lastActive] = await Promise.all([
          this.podCreationDates(ctx, accounts),
          this.readLastActivityOrNull(accounts.map(a => a.webId || a['@id']).filter((id): id is string => Boolean(id)))
        ]);
        if (lastActive) activeThisMonth = [...lastActive.values()].filter(at => at >= oneMonthAgo).length;
        for (const created of dates) {
          if (created) {
            if (created >= oneWeekAgo) newThisWeek++;
            if (created >= oneMonthAgo) newThisMonth++;
          }
        }
      } catch (err) {
        this.logger.warn('[Dashboard/Stats] Could not fetch account list:', (err as Error).message);
      }

      let mrfSummary = null;
      try {
        const metricsResult = await this.mrfProxyRaw({
          method: 'GET',
          path: '/internal/admin/mrf/metrics',
          permission: 'provider:read'
        });
        mrfSummary = metricsResult?.totals ?? null;
      } catch {
        // MRF metrics unavailable — not critical
      }

      return {
        pods: { total: totalPods, newThisWeek, newThisMonth, activeThisMonth },
        announcements: this._announcements.length,
        activeInvitations: this._invitations.filter(
          i => !i.revoked && (!i.expiresAt || i.expiresAt > now.toISOString())
        ).length,
        mrf: mrfSummary
      };
    },

    /** Whether the servers behind the Pods, and each network, are working right now (lib/provider-status.mts). */
    async providerStatus(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);
      return readProviderStatus({
        storage: () =>
          ctx.call(
            'triplestore.query',
            { query: 'SELECT ?s WHERE { ?s ?p ?o } LIMIT 1', dataset: 'settings', webId: 'system' },
            { retries: 0 }
          ),
        cache: async () => {
          const redis = (await providerInvitationRedis()) as unknown as { ping: () => Promise<string> };
          return redis.ping();
        },
        // 503 while it starts or stops, with a body that says which.
        federation: async signal => (await fetch(`${this.settings.mrfAdminBaseUrl}/ready`, { signal })).json()
      });
    },

    /** How much data went in and out in the last 24 hours and 30 days, and the room the Pods take (lib/provider-usage.mts). */
    async providerUsage(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);
      // One card failing never hides the other.
      const orNull =
        (what: string) =>
        (error: unknown): null => {
          this.logger.warn(`[Dashboard] ${what} not read: ${(error as Error)?.message}`);
          return null;
        };
      const [accounts, traffic, storage, federation, cdn] = await Promise.all([
        this.findCurrentAccounts(ctx),
        readTraffic().catch(orNull('Bandwidth')),
        readStorage().catch(orNull('Storage')),
        readFederationTraffic({ baseUrl: this.settings.mrfAdminBaseUrl, token: this.settings.mrfAdminToken }).catch(
          orNull('Federation traffic')
        ),
        this._cdnUsage().catch(orNull('CDN traffic'))
      ]);
      if (cdn?.problem) orNull('Which Pod the CDN media is from')(new Error(cdn.problem));
      const names = new Map<string, string>();
      for (const account of accounts) {
        const pod = account.webId || account['@id'];
        const name = podNameOf(pod);
        if (pod && name) names.set(name, pod);
      }
      return describeUsage(names, traffic, storage, { federation, cdn });
    },

    async providerListPods(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      let accounts: PodAccount[] = [];
      try {
        accounts = await this.findCurrentAccounts(ctx);
      } catch (err) {
        throw new MoleculerError(`Could not fetch pod list: ${(err as Error).message}`, 502, 'UPSTREAM_ERROR');
      }

      const [dates, { disabled, incidents, lastActive }] = await Promise.all([
        this.podCreationDates(ctx, accounts),
        this.readPodDetails(
          ctx,
          accounts.map(a => a.webId || a['@id']).filter((id): id is string => Boolean(id))
        )
      ]);
      const pods = accounts
        .map((a, index) => ({
          webId: a.webId || a['@id'],
          username: a.username || a.preferredUsername,
          email: a.email,
          createdAt: dates[index],
          suspended: a.suspended === true || a.deactivated === true,
          ...this.describePod(a, webId, { disabled, incidents, lastActive })
        }))
        .sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));

      return { data: pods, total: pods.length };
    },

    /**
     * Disables a Pod: its owner can't sign in, and apps on both networks stop acting for them, until it is enabled.
     * Nothing is deleted, and its profile and posts stay up (utils/disabled-pods.mts, middlewares/pod-access.mts).
     */
    async providerDisablePod(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);
      const target = await this.requirePodToChange(ctx, webId);

      // ATProto apps are signed out in the sidecar, the likeliest step to fail, so that is tried before anything
      // changes: a failure leaves the Pod as it was, and the provider can try again.
      await ctx.call('app-passwords-api.revokeAtprotoSessions', { webId: target });
      await markPodDisabled((action, params) => ctx.call(action, params), target, webId, Date.now());
      // Sign-ins worked until now, so end any that started meanwhile, after a moment for one just accepted to reach
      // the sidecar. The Pod is disabled: a failure is logged.
      await new Promise(resolve => setTimeout(resolve, this.settings.podDisableSettleMs));
      try {
        await ctx.call('app-passwords-api.revokeAtprotoSessions', { webId: target });
      } catch (error) {
        this.logger.warn(
          `[Dashboard] A second ATProto sign-out of a disabled Pod failed: ${(error as Error)?.message}`
        );
      }
      this.recordAuditEvent(webId, 'disable_pod', { targetWebId: target });
      return { webId: target, disabled: true };
    },

    async providerEnablePod(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);
      const target = await this.requirePodToChange(ctx, webId, { enabling: true });

      await clearPodDisabled((action, params) => ctx.call(action, params), target);
      this.recordAuditEvent(webId, 'enable_pod', { targetWebId: target });
      return { webId: target, disabled: false };
    },

    async listAnnouncements(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);
      return { data: [...this._announcements].reverse() };
    },

    async createAnnouncement(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      const { content, startsAt, endsAt, allDay } = ctx.params.data || ctx.params;
      if (!content || typeof content !== 'string' || content.trim().length === 0) {
        throw new MoleculerError('content is required', 400, 'VALIDATION_ERROR');
      }
      if (content.length > 5000) {
        throw new MoleculerError('content must be 5000 characters or fewer', 400, 'VALIDATION_ERROR');
      }

      const now = new Date().toISOString();
      const announcement = {
        id: ulid(),
        content: content.trim(),
        startsAt: startsAt || null,
        endsAt: endsAt || null,
        allDay: allDay === true,
        publishedAt: now,
        createdAt: now,
        createdBy: webId
      };

      this._announcements.push(announcement);
      await this.saveProviderData('announcements', this._announcements);
      this.recordAuditEvent(webId, 'create_announcement', { id: announcement.id });

      return { data: announcement };
    },

    async deleteAnnouncement(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      const id = this.sanitizePathSegment(ctx.params.id, 'id');
      const before = this._announcements.length;
      this._announcements = this._announcements.filter(a => a.id !== id);

      if (this._announcements.length === before) {
        throw new MoleculerError('Announcement not found', 404, 'NOT_FOUND');
      }

      await this.saveProviderData('announcements', this._announcements);
      this.recordAuditEvent(webId, 'delete_announcement', { id });

      return { deleted: true };
    },

    async listInvitations(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);
      return { data: [...this._invitations].reverse() };
    },

    async createInvitation(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      const { maxUses, expiresAt, note } = ctx.params.data || ctx.params;
      return { data: await this.addInvitation(webId, { maxUses, expiresAt, note }) };
    },

    /**
     * Internal (no route): the operator's first invitation on invitation-only hosted staging, before any provider
     * account exists to open the dashboard (scripts/staging/create-staging-invitation.mjs). Only a top-level
     * operator call on the verified hosted-staging provider; answers the invitation with its token, once.
     */
    createInvitationForOperator: {
      visibility: 'public',
      params: {
        maxUses: { type: 'number', integer: true, min: 1, max: 1000, optional: true },
        expiresAt: { type: 'string', optional: true },
        note: { type: 'string', max: 500, optional: true }
      },
      async handler(
        this: UserSettingsApiServiceThis,
        ctx: UserSettingsContext<{ maxUses?: number; expiresAt?: string; note?: string }> & OperatorCallContext
      ) {
        assertOperatorCall(ctx);
        if (!invitationRequired()) {
          throw new MoleculerError(
            'Operator invitations exist only on invitation-only hosted staging',
            403,
            'SIGNUP_INVITATION_NOT_RELEASED'
          );
        }
        const { maxUses, expiresAt, note } = ctx.params;
        return { data: await this.addInvitation('operator', { maxUses, expiresAt, note }) };
      }
    },

    async revokeInvitation(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      const id = this.sanitizePathSegment(ctx.params.id, 'id');
      const inv = this._invitations.find(i => i.id === id);

      if (!inv) {
        throw new MoleculerError('Invitation not found', 404, 'NOT_FOUND');
      }

      inv.revoked = true;
      inv.revokedAt = new Date().toISOString();
      inv.revokedBy = webId;

      await this.saveProviderData('invitations', this._invitations);
      this.recordAuditEvent(webId, 'revoke_invitation', { id });

      return { data: inv };
    },

    /**
     * Internal (no route): the invitation a signup code names, for invitation-only signup
     * (utils/provider-invitations.mts). Answers its id, limit, expiry and revocation, never its code; null when no
     * invitation has that code. Codes are compared in constant time and never logged.
     */
    resolveInvitationForSignup: {
      visibility: 'public',
      params: {
        code: { type: 'string', min: 16, max: 128 }
      },
      handler(this: UserSettingsApiServiceThis, ctx: UserSettingsContext<{ code: string }>) {
        const wanted = crypto.createHash('sha256').update(ctx.params.code, 'utf8').digest();
        let found: Invitation | null = null;
        for (const invitation of this._invitations) {
          if (typeof invitation.token !== 'string') continue;
          const candidate = crypto.createHash('sha256').update(invitation.token, 'utf8').digest();
          if (crypto.timingSafeEqual(candidate, wanted) && !found) found = invitation;
        }
        if (!found) return null;
        return {
          id: found.id,
          maxUses: found.maxUses ?? null,
          expiresAt: typeof found.expiresAt === 'string' ? found.expiresAt : null,
          revoked: found.revoked === true
        };
      }
    },

    /**
     * Internal (no route): an account was created with this invitation. Updates the count the dashboard shows; the
     * authoritative count is the one invitation-only signup keeps in Redis.
     */
    recordInvitationUse: {
      visibility: 'public',
      params: {
        id: { type: 'string', min: 1, max: 64 }
      },
      async handler(this: UserSettingsApiServiceThis, ctx: UserSettingsContext<{ id: string }>) {
        const invitation = this._invitations.find(item => item.id === ctx.params.id);
        if (!invitation) return { recorded: false };
        invitation.uses = (Number(invitation.uses) || 0) + 1;
        await this.saveProviderData('invitations', this._invitations);
        this.recordAuditEvent('system', 'use_invitation', { id: invitation.id });
        return { recorded: true };
      }
    },

    async listAuditLog(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      const limit = Math.min(Number(ctx.meta.$query?.limit) || 100, 500);
      const entries = [...this._auditLog].reverse().slice(0, limit);

      return { data: entries, total: this._auditLog.length };
    },

    async applyModerationDecision(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      const input = ctx.params.data || ctx.params || {};
      const allowedActions = new Set(['label', 'warn', 'filter', 'block', 'suspend']);

      const action = typeof input.action === 'string' ? input.action.trim() : '';
      if (!allowedActions.has(action)) {
        throw new MoleculerError('Invalid moderation action', 400, 'VALIDATION_ERROR');
      }

      const targetWebId = typeof input.targetWebId === 'string' ? input.targetWebId.trim() : undefined;
      const targetActorUri = typeof input.targetActorUri === 'string' ? input.targetActorUri.trim() : undefined;
      let targetAtDid = typeof input.targetAtDid === 'string' ? input.targetAtDid.trim() : undefined;
      const targetHandle = typeof input.targetHandle === 'string' ? input.targetHandle.trim() : undefined;
      const sourceCaseId = typeof input.sourceCaseId === 'string' ? input.sourceCaseId.trim() : undefined;
      if (sourceCaseId) await reports.refuseOwnCase(ctx, this.findStoredModerationCaseById(sourceCaseId), webId);

      if (!targetWebId && !targetActorUri && !targetAtDid && !targetHandle) {
        throw new MoleculerError(
          'targetWebId, targetActorUri, targetAtDid, or targetHandle is required',
          400,
          'VALIDATION_ERROR'
        );
      }

      const labels = Array.isArray(input.labels)
        ? [
            ...new Set(
              input.labels
                .filter(v => typeof v === 'string')
                .map(v => v.trim())
                .filter(Boolean)
            )
          ].slice(0, 20)
        : [];
      const reason = typeof input.reason === 'string' ? input.reason.trim().slice(0, 500) : undefined;

      if (!targetAtDid && targetHandle) {
        try {
          const resolved = await this.resolveAtprotoHandleValue(targetHandle);
          if (resolved?.did) {
            targetAtDid = resolved.did;
          }
        } catch (err) {
          if (!targetWebId && !targetActorUri) {
            throw err;
          }
        }
      }

      const payload = {
        targetWebId,
        targetActorUri,
        targetAtDid,
        targetHandle,
        sourceCaseId,
        action,
        labels,
        reason
      };

      const upstream = await this.mrfProxy(ctx, {
        method: 'POST',
        path: '/internal/admin/moderation/decisions',
        permission: 'provider:write',
        body: payload
      });

      const decision = upstream?.decision || null;
      if (decision) {
        this._moderationDecisions.push(decision);
        const max = this.settings.auditLogMaxEntries;
        if (this._moderationDecisions.length > max) {
          this._moderationDecisions = this._moderationDecisions.slice(-max);
        }
        await this.saveProviderData('moderation-decisions', this._moderationDecisions);
        if (sourceCaseId) {
          const existingCase = this.findStoredModerationCaseById(sourceCaseId);
          if (existingCase) {
            const updatedCase = await this.patchStoredModerationCase(sourceCaseId, {
              status: 'resolved',
              updatedAt: decision.appliedAt,
              resolvedAt: decision.appliedAt,
              resolvedBy: webId,
              relatedDecisionIds: [
                ...new Set([
                  ...(Array.isArray(existingCase.relatedDecisionIds) ? existingCase.relatedDecisionIds : []),
                  decision.id
                ])
              ]
            });
            if (updatedCase) {
              await this.emitModerationCaseUpdateNotifications(ctx, existingCase, updatedCase);
            }
          }
        }
        await this.emitModerationDecisionNotification(ctx, decision, 'applied');
      }

      this.recordAuditEvent(webId, 'moderation_apply', {
        action,
        targetWebId: targetWebId || null,
        targetActorUri: targetActorUri || null,
        targetAtDid: targetAtDid || null,
        targetHandle: targetHandle || null,
        labels
      });

      return upstream;
    },

    async takeDownPost(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return takedowns.takeDownPost(this as unknown as takedowns.TakedownService, ctx as unknown as takedowns.Ctx);
    },

    async setSpaceTakedown(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return takedowns.setSpaceTakedown(this as unknown as takedowns.TakedownService, ctx as unknown as takedowns.Ctx);
    },

    async listModerationStrikes(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return takedowns.listStrikes(this as unknown as takedowns.TakedownService, ctx as unknown as takedowns.Ctx);
    },

    async decideModerationAppeal(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return takedowns.decideAppeal(this as unknown as takedowns.TakedownService, ctx as unknown as takedowns.Ctx);
    },

    async listOwnModerationStrikes(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return takedowns.listOwnStrikes(this as unknown as takedowns.TakedownService, ctx as unknown as takedowns.Ctx);
    },

    async appealModerationStrike(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return takedowns.appealStrike(this as unknown as takedowns.TakedownService, ctx as unknown as takedowns.Ctx);
    },

    async createModerationReport(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const input = this.requirePlainObject(ctx.params?.data || ctx.params || {}, 'data');
      await enforceUserRateLimit(ctx, 'report_create', webId, this.logger);
      const created = await this.createLocalModerationReport(ctx, webId, input);

      this.recordAuditEvent('reporter', 'moderation_report_create', {
        caseId: created.case.id,
        source: created.case.source,
        subjectKind: created.case.subject.kind,
        authoritativeProtocol: created.case.subject.authoritativeProtocol || null,
        canonicalPublished: created.canonicalPublished
      });
      await this.emitModerationReportCreatedNotification(ctx, created.case);

      return {
        data: created.case,
        duplicate: created.duplicate,
        canonicalPublished: created.canonicalPublished,
        canonicalIntentId: created.canonicalIntentId || null
      };
    },

    async createAppReport(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return reports.createReport(this as unknown as reports.ReportsService, ctx as unknown as reports.Ctx);
    },

    async listAppReports(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return reports.listReports(this as unknown as reports.ReportsService, ctx as unknown as reports.Ctx);
    },

    async getAppReport(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return reports.getReport(this as unknown as reports.ReportsService, ctx as unknown as reports.Ctx);
    },

    async listOwnerModerationCases(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const query = this.pickModerationQuery(ctx.meta.$query || ctx.params?.query || ctx.params || {});
      return this.buildOwnerModerationCasePage(webId, query);
    },

    async getOwnerModerationCase(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const id = this.sanitizePathSegment(ctx.params.id, 'id');
      const entry = this.findStoredModerationCaseById(id);
      if (!entry || !this.caseBelongsToReporter(entry, webId)) {
        throw new MoleculerError('Moderation case not found', 404, 'NOT_FOUND');
      }
      return { data: entry };
    },

    async listOwnerModerationDecisions(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const query = this.pickModerationQuery(ctx.meta.$query || ctx.params?.query || ctx.params || {});
      return await this.buildOwnerModerationDecisionPage(ctx, webId, query);
    },

    async listModerationCases(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      const query = this.pickModerationQuery(ctx.meta.$query || {});
      const page = this.buildModerationCaseCachePage(query);
      const moderator = await reports.moderatorWithAccounts(ctx, webId);
      return {
        ...page,
        data: page.data.map(entry => reports.caseForModerator(entry as reports.ReportCase, moderator))
      };
    },

    async updateModerationCaseStatus(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      const id = this.sanitizePathSegment(ctx.params.id, 'id');
      const input = this.requirePlainObject(ctx.params?.data || ctx.params || {}, 'data');
      const VALID_STATUS = new Set(['open', 'dismissed']);
      if (typeof input.status !== 'string' || !VALID_STATUS.has(input.status)) {
        throw new MoleculerError('status must be open or dismissed', 400, 'VALIDATION_ERROR');
      }
      await reports.refuseOwnCase(ctx, this.findStoredModerationCaseById(id), webId);

      const upstream = await this.mrfProxy(ctx, {
        method: 'PATCH',
        path: `/internal/admin/moderation/cases/${encodeURIComponent(id)}`,
        permission: 'provider:write',
        body: { status: input.status }
      });

      if (upstream?.case) {
        await this.patchStoredModerationCase(id, { status: input.status });
        this.recordAuditEvent(webId, 'moderation_case_status_update', { caseId: id, status: input.status });
      }

      return upstream;
    },

    async retryModerationCaseForwarding(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      const id = this.sanitizePathSegment(ctx.params.id, 'id');
      const input = this.requirePlainObject(ctx.params?.data || ctx.params || {}, 'data');

      const moderator = await reports.moderatorWithAccounts(ctx, webId);

      return this.enqueueModerationCaseOperation(id, async () => {
        const existingCase = this.findStoredModerationCaseById(id);
        if (!existingCase) {
          throw new MoleculerError('Moderation case not found', 404, 'NOT_FOUND');
        }

        const eligibleProtocols = this.getModerationCaseRetryProtocols(existingCase);
        if (eligibleProtocols.length === 0) {
          throw new MoleculerError(
            'This moderation case does not have a remote authoritative protocol to forward',
            400,
            'MODERATION_FORWARDING_NOT_AVAILABLE'
          );
        }

        const protocols = this.normalizeModerationForwardingRetryProtocols(input.protocols, eligibleProtocols);
        const invalidProtocol = protocols.find(protocol => !eligibleProtocols.includes(protocol));
        if (invalidProtocol) {
          throw new MoleculerError(
            `${invalidProtocol} forwarding is not valid for this moderation case`,
            400,
            'MODERATION_FORWARDING_PROTOCOL_INVALID'
          );
        }

        const currentResults = this.buildModerationForwardingRetryResults(existingCase, protocols);
        const enableRemoteForwarding = input.enableRemoteForwarding === true;

        let caseRecord = existingCase;
        if (!caseRecord.requestedForwarding?.remote) {
          if (!enableRemoteForwarding) {
            throw new MoleculerError(
              'Remote forwarding was not requested for this report. Enable it explicitly before retrying.',
              400,
              'MODERATION_FORWARDING_NOT_REQUESTED'
            );
          }

          caseRecord =
            (await this.patchStoredModerationCase(id, {
              requestedForwarding: { remote: true },
              updatedAt: new Date().toISOString()
            })) || caseRecord;
        }

        const pendingOrDelivered =
          protocols.length > 0 &&
          protocols.every(protocol => {
            const result = currentResults[protocol];
            return result?.status === 'pending' || result?.status === 'already-forwarded';
          });
        if (pendingOrDelivered) {
          this.recordAuditEvent(webId, 'moderation_case_forward_retry_noop', {
            caseId: id,
            protocols,
            enableRemoteForwarding
          });
          return {
            data: reports.caseForModerator(caseRecord as reports.ReportCase, moderator),
            results: currentResults,
            changed: false
          };
        }

        try {
          const upstream = await this.mrfProxy(ctx, {
            method: 'POST',
            path: `/internal/admin/moderation/cases/${encodeURIComponent(id)}/forwarding/retry`,
            permission: 'provider:write',
            body: { protocols }
          });

          const results = this.normalizeModerationForwardingRetryResultMap(
            upstream?.results && typeof upstream.results === 'object' ? upstream.results : currentResults,
            protocols
          );
          const refreshedCase = this.findStoredModerationCaseById(id) || caseRecord;

          this.recordAuditEvent(webId, 'moderation_case_forward_retry', {
            caseId: id,
            protocols,
            enableRemoteForwarding,
            results
          });

          return {
            data: reports.caseForModerator(refreshedCase as reports.ReportCase, moderator),
            results,
            changed: true
          };
        } catch (error) {
          this.recordAuditEvent(webId, 'moderation_case_forward_retry_failed', {
            caseId: id,
            protocols,
            enableRemoteForwarding,
            error: (error as ErrorFields | null)?.message || 'unknown_error'
          });
          throw error;
        }
      });
    },

    async ingestModerationCaseInternal(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const input = this.requirePlainObject(ctx.params || {}, 'case');
      return this.ingestStoredModerationCase(input);
    },

    async getModerationCaseInternal(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const id = this.sanitizePathSegment(ctx.params.id, 'id');
      const entry = this.findStoredModerationCaseById(id);
      if (!entry) {
        throw new MoleculerError('Moderation case not found', 404, 'NOT_FOUND');
      }
      return { case: entry };
    },

    async findModerationCaseByDedupeInternal(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const dedupeKey = this.requireModerationCaseDedupeKey(ctx.params?.dedupeKey);
      const entry = this.findStoredModerationCaseByDedupe(dedupeKey);
      if (!entry) {
        throw new MoleculerError('Moderation case not found', 404, 'NOT_FOUND');
      }
      return { case: entry };
    },

    async listModerationCasesInternal(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const query = this.pickModerationQuery(ctx.params?.query || ctx.params || {});
      const page = this.buildModerationCaseCachePage(query);
      return {
        cases: page.data,
        cursor: page.cursor || undefined
      };
    },

    async patchModerationCaseInternal(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const id = this.sanitizePathSegment(ctx.params.id, 'id');
      const patch = this.requirePlainObject(ctx.params?.patch || {}, 'patch');
      const existing = this.findStoredModerationCaseById(id);
      const updated = await this.patchStoredModerationCase(id, patch);
      if (!updated) {
        throw new MoleculerError('Moderation case not found', 404, 'NOT_FOUND');
      }
      await this.emitModerationCaseUpdateNotifications(ctx, existing, updated);
      return { case: updated };
    },

    async prepareModerationCaseAtprotoForwardingInternal(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const id = this.sanitizePathSegment(ctx.params.id, 'id');
      const input = this.requirePlainObject(ctx.params || {}, 'params');
      const caseRecord = this.findStoredModerationCaseById(id);
      if (!caseRecord) {
        throw new MoleculerError('Moderation case not found', 404, 'NOT_FOUND');
      }

      const canonicalIntentId = this.normalizeOptionalTrimmedString(input.canonicalIntentId, 512);
      return {
        case: caseRecord,
        plan: await this.buildAtprotoModerationForwardingPlan(ctx, caseRecord, {
          canonicalIntentId: canonicalIntentId || undefined
        })
      };
    },

    async ingestProviderInboxEventInternal(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const input = this.requirePlainObject(ctx.params || {}, 'event');
      return this.enqueueProviderInboxEventOperation(() => this.ingestStoredProviderInboxEvent(input));
    },

    async listProviderInboxEventsInternal(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const rawLimit = parseInt(String((ctx.params || {}).limit || (ctx.meta?.$query || {}).limit || 100), 10);
      const limit = Math.min(Math.max(1, isNaN(rawLimit) ? 100 : rawLimit), 500);
      const events = Array.isArray(this._providerInboxEvents) ? this._providerInboxEvents : [];
      return { events: events.slice(0, limit), total: events.length };
    },

    async listProviderInboxEvents(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);
      return this.actions.listProviderInboxEventsInternal(ctx.params, { parentCtx: ctx });
    },

    async listModerationDecisions(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      const query = this.pickModerationQuery(ctx.meta.$query || {});
      try {
        const qs = new URLSearchParams(query).toString();
        const path = qs ? `/internal/admin/moderation/decisions?${qs}` : '/internal/admin/moderation/decisions';

        const upstream = await this.mrfProxy(ctx, {
          method: 'GET',
          path,
          permission: 'provider:read'
        });

        return {
          data: upstream?.decisions || [],
          cursor: upstream?.cursor || null
        };
      } catch (err) {
        this.logger.warn('[ModerationBridge] Falling back to local decision cache: %s', (err as Error).message);
        return this.buildModerationDecisionCachePage(query);
      }
    },

    async revokeModerationDecision(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      const id = this.sanitizePathSegment(ctx.params.id, 'id').toUpperCase();
      const upstream = await this.mrfProxy(ctx, {
        method: 'DELETE',
        path: `/internal/admin/moderation/decisions/${encodeURIComponent(id)}`,
        permission: 'provider:write'
      });

      const decision = upstream?.decision;
      if (decision?.id) {
        this._moderationDecisions = this._moderationDecisions.map(existing =>
          existing.id === decision.id ? decision : existing
        );
        await this.saveProviderData('moderation-decisions', this._moderationDecisions);
        if (decision.sourceCaseId) {
          const hasActiveSibling = this._moderationDecisions.some(
            existing =>
              existing?.sourceCaseId === decision.sourceCaseId &&
              existing?.id !== decision.id &&
              existing?.revoked !== true
          );
          const existingCase = this.findStoredModerationCaseById(decision.sourceCaseId);
          if (existingCase) {
            const updatedCase = await this.patchStoredModerationCase(decision.sourceCaseId, {
              status: hasActiveSibling ? 'resolved' : 'open',
              updatedAt: decision.revokedAt || new Date().toISOString(),
              resolvedAt: hasActiveSibling ? existingCase?.resolvedAt : null,
              resolvedBy: hasActiveSibling ? existingCase?.resolvedBy : null
            });
            if (updatedCase) {
              await this.emitModerationCaseUpdateNotifications(ctx, existingCase, updatedCase);
            }
          }
        }
        await this.emitModerationDecisionNotification(ctx, decision, 'revoked');
      }

      this.recordAuditEvent(webId, 'moderation_revoke', { id });
      return upstream;
    },

    async listAtLabels(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      const query = this.pickModerationQuery(ctx.meta.$query || {});
      const qs = new URLSearchParams(query).toString();
      const path = qs ? `/internal/admin/moderation/labels?${qs}` : '/internal/admin/moderation/labels';

      return this.mrfProxy(ctx, {
        method: 'GET',
        path,
        permission: 'provider:read'
      });
    },

    async listKnownAtLabels(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      this.requireWebId(ctx);

      try {
        return await this.mrfProxy(ctx, {
          method: 'GET',
          path: '/internal/admin/moderation/at-labels/known',
          permission: 'provider:read'
        });
      } catch {
        return {
          data: DEFAULT_AT_LABELS.map(name => ({ name, source: 'builtin' })),
          source: 'builtin'
        };
      }
    },

    /**
     * Opt a new account out of Bridgy Fed on both networks, by default. Our users are on ActivityPub and ATProto
     * natively, so a Bridgy copy of them would be a second account under their name on the other network. Bridgy
     * treats a block of its bot as opting out: @ap.brid.gy on Bluesky and @bsky.brid.gy@bsky.brid.gy on the
     * fediverse. The blocks are ordinary entries in the account's Settings "blocks" list, so the person can remove
     * them like any other block, and they are added once, at signup: a removed one is never added back.
     *
     * Internal: called after signup provisioning, never from the API. APDM_BRIDGY_OPTOUT_DEFAULT=false turns it off.
     */
    async seedBridgeBotBlocks(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = typeof ctx.params?.webId === 'string' ? ctx.params.webId : '';
      if (!webId) throw new MoleculerError('webId is required', 400, 'VALIDATION_ERROR');
      if (!isBridgeBotOptOutEnabled()) return { seeded: 0, reason: 'disabled' };
      const existing = await this.listByContainer(ctx, webId, 'blocks', { skipAtprotoMirror: true });
      const listed = new Set(
        existing.map(entry =>
          String(entry?.subjectCanonicalId || '')
            .trim()
            .toLowerCase()
        )
      );
      let seeded = 0;
      for (const subject of BRIDGE_BOT_BLOCKS) {
        if (subject.aliases.some(alias => listed.has(alias))) continue;
        await ctx.call(
          'user-settings-api.create',
          {
            container: 'blocks',
            data: { subjectProtocol: subject.subjectProtocol, subjectCanonicalId: subject.subjectCanonicalId }
          },
          { meta: { webId } }
        );
        seeded += 1;
      }
      return { seeded };
    },

    /**
     * Keeps the birth date someone signed up with (lib/birth-date.mts). Never over a date that is there, or may be.
     *
     * Internal: called after signup, never from the API.
     */
    async keepSignupBirthDate(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = typeof ctx.params?.webId === 'string' ? ctx.params.webId : '';
      const birthDate = parseBirthDate(ctx.params?.birthDate);
      if (!webId || !birthDate) throw new MoleculerError('webId and birthDate are required', 400, 'VALIDATION_ERROR');
      return this.withLabelPreferenceLock(webId, async () => {
        const unread = { count: 0 };
        const preferences = await this.listByContainer(ctx, webId, 'preferences', { unread });
        if (unread.count > 0 || pickPreference(preferences, BIRTH_DATE_CATEGORY).pref) return { kept: false };
        await this.saveSimplePreference(ctx, webId, BIRTH_DATE_CATEGORY, serializeBirthDate(birthDate), null);
        return { kept: true };
      });
    },

    /**
     * Another Pod of the same person (services/login-identities.service.mts) starts with the birth date they gave. Only
     * auth.signupIdentity calls it; the date is not answered.
     */
    copySignupBirthDate: {
      visibility: 'public',
      params: { from: 'string', to: 'string' },
      async handler(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
        const { from, to } = ctx.params as { from: string; to: string };
        const preferences = await this.listByContainer(ctx, from, 'preferences', { unread: { count: 0 } });
        const record = readBirthDate(pickPreference(preferences, BIRTH_DATE_CATEGORY).pref?.value);
        return record
          ? ctx.call('user-settings-api.keepSignupBirthDate', { webId: to, birthDate: record.birthDate })
          : { kept: false };
      }
    },

    async providerDefaultModerationSourceStatus(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      await this.ensureDefaultBlueskyTrustSource(ctx, webId);
      const trustSources = await this.listByContainer(ctx, webId, 'trust-sources', { seedProviderDefaults: false });
      const entry = trustSources.find(item => this.isDefaultBlueskyTrustSource(item));

      return {
        data: {
          exists: Boolean(entry),
          immutable: true,
          source: entry?.source || this.settings.blueskyDefaultLabelerDid,
          sourceType: entry?.sourceType || 'atproto-labeler',
          enabled: entry?.enabled !== false,
          name: entry?.name || this.settings.blueskyDefaultLabelerName,
          handle: this.settings.blueskyDefaultLabelerHandle,
          did: this.settings.blueskyDefaultLabelerDid,
          scopes: Array.isArray(entry?.scopes)
            ? entry.scopes
            : ['label:content', 'label:actor', 'filter:content', 'filter:actor']
        }
      };
    },

    async getPdqHashStatus(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      return {
        data: {
          configured: Boolean(this.settings.pdqHashServiceBaseUrl),
          serviceBaseUrl: this.settings.pdqHashServiceBaseUrl || null,
          hasBearerToken: Boolean(this.settings.pdqHashServiceBearerToken)
        }
      };
    },

    async lookupPdqHash(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      const input = ctx.params?.data || ctx.params || {};
      const imageUrl = this.normalizeHttpUrl(input.imageUrl, 'imageUrl');
      const result = await this.fetchPdqHashFromService(imageUrl);

      this.recordAuditEvent(webId, 'moderation_pdq_lookup', {
        imageUrl,
        quality: result.quality
      });

      return {
        data: {
          imageUrl,
          pdqHashBinary: result.pdqHashBinary,
          quality: result.quality
        }
      };
    },

    async getFediseerStatus(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      return {
        data: {
          configured: Boolean(this.settings.fediseerBaseUrl),
          serviceBaseUrl: this.settings.fediseerBaseUrl || null,
          hasApiKey: Boolean(this.settings.fediseerApiKey),
          sourceDomains: await this.getFediseerSourceDomainsForWebId(ctx, webId)
        }
      };
    },

    async syncFediseerDomainSignals(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      this.requireProvider(webId);

      const input = ctx.params?.data || ctx.params || {};
      const apply = input.apply !== false;
      const replaceExisting = input.replaceExisting !== false;
      const includeCensures = input.includeCensures !== false;
      const includeHesitations = input.includeHesitations !== false;
      const censureAction = input.censureAction === 'filter' ? 'filter' : 'reject';
      const hesitationAction = input.hesitationAction === 'reject' ? 'reject' : 'filter';

      if (!includeCensures && !includeHesitations) {
        throw new MoleculerError('Select at least one Fediseer signal to import', 400, 'FEDISEER_SIGNAL_REQUIRED');
      }

      const sourceDomains = this.normalizeFediseerSourceDomains(
        Array.isArray(input.sourceDomains) ? input.sourceDomains : input.sourceDomains ? [input.sourceDomains] : []
      );
      const effectiveSourceDomains =
        sourceDomains.length > 0 ? sourceDomains : await this.getFediseerSourceDomainsForWebId(ctx, webId);

      if (effectiveSourceDomains.length === 0) {
        throw new MoleculerError(
          'Add at least one enabled Fediseer trust source or provide sourceDomains explicitly',
          400,
          'FEDISEER_SOURCE_REQUIRED'
        );
      }

      const maxPages = this.clampInt(input.maxPages, 3, 1, FEDISEER_MAX_SYNC_PAGES);
      const censureEntries = includeCensures
        ? await this.fetchFediseerSignalEntries('censures_given', effectiveSourceDomains, 'censure', maxPages)
        : [];
      const hesitationEntries = includeHesitations
        ? await this.fetchFediseerSignalEntries('hesitations_given', effectiveSourceDomains, 'hesitation', maxPages)
        : [];
      const aggregatedEntries = this.aggregateFediseerSignalEntries([...censureEntries, ...hesitationEntries], {
        censureAction,
        hesitationAction
      });

      let applied = null;
      if (apply) {
        applied = await this.applyFediseerRules(ctx, webId, aggregatedEntries, {
          replaceExisting
        });
      }

      this.recordAuditEvent(webId, 'moderation_fediseer_sync', {
        apply,
        replaceExisting,
        sourceDomains: effectiveSourceDomains,
        importedDomains: aggregatedEntries.length,
        includeCensures,
        includeHesitations
      });

      return {
        data: {
          apply,
          replaceExisting,
          sourceDomains: effectiveSourceDomains,
          signals: {
            censures: censureEntries.length,
            hesitations: hesitationEntries.length
          },
          entries: aggregatedEntries,
          applied
        }
      };
    },

    async resolveAtprotoHandle(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      this.requireWebId(ctx);

      const resolved = await this.resolveAtprotoHandleValue(
        ctx.params?.handle || ctx.meta?.$query?.handle || '',
        ctx.params?.pdsUrl || ctx.meta?.$query?.pdsUrl
      );

      return {
        data: {
          handle: resolved.handle,
          did: resolved.did
        }
      };
    },

    async fetchAtprotoUserLists(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const input = ctx.params?.data || ctx.params || {};
      const binding = await this.getAtprotoBindingForWebId(ctx, webId);
      const hostedHere = !this.isExternalAtprotoBinding(binding);

      // Accounts hosted on this PDS: mutes are the Settings mutes themselves (the PDS serves app.bsky.graph.getMutes
      // from them) and blocks are the block records in the owner's own repo. No AppView read.
      if (hostedHere) {
        const state = await this.fetchHostedAtprotoModerationState(ctx, webId);
        return {
          data: {
            pdsUrl: binding.atprotoPdsUrl,
            did: binding.atprotoDid,
            handle: binding.atprotoHandle,
            mutes: state.mutes,
            blocks: state.blocks,
            mutesSource: 'settings',
            blocksSource: 'repo',
            fetchedAt: new Date().toISOString()
          }
        };
      }

      const credentials = await this.resolveAtprotoSyncCredentials(ctx, webId, input, binding);
      const pdsUrl = credentials.pdsUrl;
      const limit = this.clampInt(input.limit, 50, 1, 100);
      const maxPages = this.clampInt(input.maxPages, 5, 1, 20);
      const session =
        credentials.mode === 'managed-internal'
          ? await this.createManagedAtprotoSession(pdsUrl, webId)
          : await this.createAtprotoSession(pdsUrl, credentials.identifier, credentials.password);
      const mutes = await this.fetchAtprotoPagedList({
        pdsUrl,
        accessJwt: session.accessJwt,
        path: '/xrpc/app.bsky.graph.getMutes',
        listField: 'mutes',
        limit,
        maxPages
      });
      const blocks = await this.fetchAtprotoPagedList({
        pdsUrl,
        accessJwt: session.accessJwt,
        path: '/xrpc/app.bsky.graph.getBlocks',
        listField: 'blocks',
        limit,
        maxPages
      });

      return {
        data: {
          pdsUrl,
          did: binding.atprotoDid,
          handle: binding.atprotoHandle,
          mutes,
          blocks,
          mutesSource: 'appview',
          blocksSource: 'appview',
          fetchedAt: new Date().toISOString()
        }
      };
    },

    async syncAtprotoUserLists(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const input = ctx.params?.data || ctx.params || {};
      const replace = Boolean(input.replace);

      const fetched = await this.actions.fetchAtprotoUserLists(
        {
          data: {
            identifier: input.identifier,
            password: input.password,
            pdsUrl: input.pdsUrl,
            limit: input.limit,
            maxPages: input.maxPages
          }
        },
        {
          parentCtx: ctx,
          meta: ctx.meta
        }
      );

      const muteIds = fetched.data.mutes.map(item => this.extractAtprotoSubjectId(item)).filter(Boolean);
      const blockIds = fetched.data.blocks.map(item => this.extractAtprotoSubjectId(item)).filter(Boolean);

      // Mutes of an account hosted here are the Settings mutes themselves: nothing to copy.
      const mutesResult =
        fetched.data.mutesSource === 'settings'
          ? { created: 0, deleted: 0, totalAfterSync: muteIds.length }
          : await this.syncAtprotoSubjectsIntoContainer(ctx, webId, 'mutes', muteIds, replace);
      // Blocks read from the owner's own repo are merged both ways (see reconcileRepoBlocks), whatever `replace`;
      // so are block-list subscriptions.
      let blocksResult;
      if (fetched.data.blocksSource === 'repo') {
        blocksResult = await this.reconcileRepoBlocks(ctx, webId);
        const lists = await this.reconcileRepoListBlocks(ctx, webId).catch(error => {
          this.logger.warn('[ATProtoSync] Could not sync block lists with the repo: %s', error.message);
          return null;
        });
        if (lists) blocksResult = { ...blocksResult, lists };
      } else {
        blocksResult = await this.syncAtprotoSubjectsIntoContainer(ctx, webId, 'blocks', blockIds, replace);
      }

      return {
        data: {
          fetchedAt: fetched.data.fetchedAt,
          pdsUrl: fetched.data.pdsUrl,
          mutes: {
            remoteCount: fetched.data.mutes.length,
            ...mutesResult
          },
          blocks: {
            remoteCount: fetched.data.blocks.length,
            ...blocksResult
          }
        }
      };
    },

    async getAtprotoSyncConfig(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const config = await this.getAtprotoSyncConfigValue(ctx, webId);
      return {
        data: this.publicAtprotoSyncConfig(config)
      };
    },

    async listAtprotoLabelerCatalog(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      return {
        data: await this.buildAtprotoLabelerCatalog(ctx, webId)
      };
    },

    async setAtprotoSyncConfig(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const input = ctx.params?.data || ctx.params || {};
      const existing = await this.getAtprotoSyncConfigValue(ctx, webId);

      const enabled = input.enabled === undefined ? existing.enabled : Boolean(input.enabled);
      const replaceMode = input.replace === undefined ? existing.replace : Boolean(input.replace);
      const intervalHours = this.clampInt(
        input.intervalHours === undefined ? existing.intervalHours : input.intervalHours,
        DEFAULT_SYNC_INTERVAL_HOURS,
        MIN_SYNC_INTERVAL_HOURS,
        MAX_SYNC_INTERVAL_HOURS
      );

      const binding = await this.getAtprotoBindingForWebId(ctx, webId);
      const pdsUrl = this.normalizeHttpUrlOrDefault(
        input.pdsUrl || existing.pdsUrl || binding.atprotoPdsUrl,
        binding.atprotoPdsUrl
      );
      const identifier = input.identifier
        ? this.requireAtprotoIdentifier(input.identifier)
        : existing.identifier || binding.atprotoHandle || binding.atprotoDid || '';

      const next = {
        enabled,
        replace: replaceMode,
        intervalHours,
        pdsUrl,
        identifier,
        encryptedSecret: existing.encryptedSecret || null,
        updatedAt: new Date().toISOString(),
        lastSyncAt: existing.lastSyncAt || null,
        lastSyncError: existing.lastSyncError || null
      };

      if (Object.prototype.hasOwnProperty.call(input, 'password')) {
        if (typeof input.password === 'string' && input.password.trim().length > 0) {
          next.encryptedSecret = this.encryptAtprotoSecret(input.password.trim());
        } else if (input.password === null || input.password === '') {
          next.encryptedSecret = null;
        }
      }

      await this.upsertAtprotoSyncConfig(ctx, webId, next);

      return {
        data: this.publicAtprotoSyncConfig(next)
      };
    },

    async runAtprotoSyncNow(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const input = ctx.params?.data || ctx.params || {};

      const result = await this.performConfiguredAtprotoSync(ctx, webId, {
        reason: input.reason || 'manual',
        force: true
      });

      return {
        data: result
      };
    },

    async monthlyModerationSummary(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const summary = await this.buildMonthlyModerationSummary(ctx, webId);
      return {
        data: {
          ...summary,
          deliveryEnabled: await this.isMonthlySummaryEnabled(ctx, webId)
        }
      };
    },

    async sendMonthlyModerationSummary(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const force = Boolean(ctx.params?.force);
      const result = await this.dispatchMonthlyModerationSummaryInternal(ctx, webId, { force, reason: 'manual' });

      return {
        data: result
      };
    },

    async dispatchMonthlyModerationSummary(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebIdParam(ctx.params?.webId);
      const force = Boolean(ctx.params?.force);
      const reason = this.normalizeStringOrDefault(ctx.params?.reason, 'scheduled');

      return this.dispatchMonthlyModerationSummaryInternal(ctx, webId, { force, reason });
    },

    /**
     * Internal (no route): a block record was written to or deleted from the owner's own repo, for instance by
     * an ATProto app. The ATProto entries of the Settings "blocks" list follow. Idempotent.
     */
    applyRepoBlockChange: {
      visibility: 'public',
      params: {
        webId: { type: 'string', min: 1 },
        did: { type: 'string', min: 1 },
        change: { type: 'enum', values: ['created', 'deleted'] },
        // The record key of the record, when the notice gives it: tells a late echo of the Pod's own write from a
        // later record.
        rkey: { type: 'string', optional: true }
      },
      async handler(
        this: UserSettingsApiServiceThis,
        ctx: UserSettingsContext<{ webId: string; did: string; change: string; rkey?: string }>
      ) {
        const { webId, change } = ctx.params;
        const did = didOf(ctx.params.did);
        if (!did) throw new MoleculerError('did must be a DID', 400, 'VALIDATION_ERROR');
        // Settings-only and private entries are not tied to records: a record change leaves them alone.
        const matching = (await this.listByContainer(ctx, webId, 'blocks', { skipAtprotoMirror: true })).filter(
          entry => atprotoEntryDid(entry) === did && !this.isUnpublishedBlock(entry)
        );
        if (change === 'created') {
          if (matching.length > 0) return { created: 0, deleted: 0 };
          // The record is one the Pod wrote for a Settings entry, and that entry is gone (removed while the write
          // ran, or before a late notice): mirroring it back would resurrect the entry, and the unblock queued
          // behind the write would then find it "still listed" and leave the record, and the block, in place.
          if (this.isOwnRepoBlockEcho(webId, did, ctx.params.rkey)) {
            return { created: 0, deleted: 0, skipped: 'own-write' };
          }
          await this.createSettingsResource(ctx, webId, 'blocks', {
            subjectCanonicalId: did,
            subjectProtocol: 'atproto',
            subjectDid: did
          });
          return { created: 1, deleted: 0 };
        }
        // The Pod's own unblock of this DID runs or just ran: this is its echo. The entry it removed is gone; one
        // still here was added since and its record follows (one deleted elsewhere meanwhile: reconcileRepoBlocks).
        if (this.isOwnRepoUnblock(webId, { did })) return { created: 0, deleted: 0, skipped: 'own-unblock' };
        // The record is gone, so is the block: the entries go too (nothing to send, the repo already changed).
        const dataset = getDatasetFromUri(webId);
        let deleted = 0;
        for (const entry of matching) {
          const resourceUri = entry?.['@id'] || entry?.id;
          if (!resourceUri) continue;
          await ctx.call('ldp.resource.delete', { resourceUri, webId }, { meta: { dataset } });
          deleted += 1;
        }
        return { created: 0, deleted };
      }
    },

    /**
     * Internal (no route): a block-list subscription (app.bsky.graph.listblock record) was written to or deleted
     * from the owner's own repo, for instance by an ATProto app. The Settings "blocks" list follows. Idempotent.
     */
    applyRepoListBlockChange: {
      visibility: 'public',
      params: {
        webId: { type: 'string', min: 1 },
        listUri: { type: 'string', min: 1 },
        change: { type: 'enum', values: ['created', 'deleted'] }
      },
      async handler(
        this: UserSettingsApiServiceThis,
        ctx: UserSettingsContext<{ webId: string; listUri: string; change: string }>
      ) {
        const { webId, change } = ctx.params;
        const listUri = listUriOf(ctx.params.listUri);
        if (!listUri) throw new MoleculerError('listUri must be an at:// list URI', 400, 'VALIDATION_ERROR');
        const matching = (await this.listByContainer(ctx, webId, 'blocks', { skipAtprotoMirror: true })).filter(
          entry => this.listBlockEntryUri(entry) === listUri && !this.isUnpublishedBlock(entry)
        );
        if (change === 'created') {
          if (matching.length > 0) return { created: 0, deleted: 0 };
          // As for blocks (applyRepoBlockChange): the echo of a subscription the Pod made for a Settings entry.
          if (this.isOwnRepoBlockEcho(webId, null, undefined, { listUri })) {
            return { created: 0, deleted: 0, skipped: 'own-write' };
          }
          await this.createSettingsResource(ctx, webId, 'blocks', {
            subjectCanonicalId: listUri,
            subjectProtocol: ATPROTO_LIST_PROTOCOL
          });
          return { created: 1, deleted: 0 };
        }
        if (this.isOwnRepoUnblock(webId, { listUri })) return { created: 0, deleted: 0, skipped: 'own-unblock' };
        const dataset = getDatasetFromUri(webId);
        let deleted = 0;
        for (const entry of matching) {
          const resourceUri = entry?.['@id'] || entry?.id;
          if (!resourceUri) continue;
          await ctx.call('ldp.resource.delete', { resourceUri, webId }, { meta: { dataset } });
          deleted += 1;
        }
        return { created: 0, deleted };
      }
    },

    /** Internal (no route): the owner changed their ATProto preferences in an ATProto app; labelers follow. */
    applyAtprotoPreferencesChange: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1 } },
      async handler(this: UserSettingsApiServiceThis, ctx: UserSettingsContext<{ webId: string }>) {
        const { webId } = ctx.params;
        const preferences = await ctx.call<AtprotoPreferences | null>('atproto.block-enforcement.getPreferences', {
          ownerUri: webId
        });
        const labelers = Array.isArray(preferences?.labelers) ? preferences.labelers.filter(isDid) : [];
        await this.syncAtprotoLabelersIntoTrustSources(ctx, webId, labelers);
        // Label preferences (contentLabelPref, adultContentPref) follow too, read again inside the owner's lock; a
        // failure leaves the labelers synced.
        await this.syncAtprotoLabelPreferencesIntoSettings(ctx, webId).catch(error => {
          this.logger.warn('[ATProtoSync] Could not sync label preferences: %s', (error as Error).message);
        });
        return { labelers: labelers.length };
      }
    },

    /**
     * Internal (the sidecar's app.bsky.graph.getMutes): the DIDs of the owner's ATProto mutes in Settings, newest
     * first. Entries naming a handle are resolved to their DID (a few per call) and keep it.
     */
    listAtprotoMuteDids: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1 } },
      async handler(this: UserSettingsApiServiceThis, ctx: UserSettingsContext<{ webId: string }>) {
        const { webId } = ctx.params;
        const entries = await this.listByContainer(ctx, webId, 'mutes', { skipAtprotoMirror: true });
        const atEntries = entries.filter(entry => isAtprotoProtocol(entry?.subjectProtocol));
        const toResolve = this.muteEntriesToResolve(webId, atEntries);
        const dids: string[] = [];
        for (const entry of atEntries) {
          let did = atprotoEntryDid(entry);
          if (!did && toResolve.has(entry)) {
            const resolution = await this.resolveEntrySubjectDidStrict(ctx, webId, entry, 'mutes');
            this.noteMuteResolution(webId, entry, resolution.status);
            did = resolution.did;
          }
          if (did && !dids.includes(did)) dids.push(did);
        }
        // The Bluesky lists the owner mutes (app.bsky.graph.getListMutes), by their at:// URIs; absent when none.
        const lists: string[] = [];
        for (const entry of entries) {
          if (!isAtprotoListProtocol(entry?.subjectProtocol)) continue;
          const listUri = listUriOf(entry.subjectCanonicalId);
          if (listUri && !lists.includes(listUri)) lists.push(listUri);
        }
        return lists.length > 0 ? { dids, lists } : { dids };
      }
    },

    /**
     * Internal (notifications): whom the owner doesn't hear from, on both protocols. Every mute and block in
     * Settings that hasn't ended: the accounts by actor URI and DID, and the moderation lists muted or blocked, by
     * protocol and address, for the caller to read their members. An entry that names a fediverse handle
     * (user@host, as the mute form and the Mastodon import take it) is looked up by WebFinger, a few per call and
     * kept 6 h (a miss 10 min); a Bluesky handle is resolved to its DID as listAtprotoMuteDids does, and keeps it.
     */
    /**
     * Internal (push): the owner's keyword filters that apply to notifications (no contexts listed, or
     * notifications among them), on and not ended, as action and terms. Push only needs to know whether a
     * notification's text may be shown, so it matches these loosely and errs toward showing less.
     */
    notificationFilters: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1 } },
      async handler(this: UserSettingsApiServiceThis, ctx: UserSettingsContext<{ webId: string }>) {
        const now = Date.now();
        const unread = { count: 0 };
        const entries = await this.listByContainer(ctx, ctx.params.webId, 'filters', {
          skipAtprotoMirror: true,
          unread
        });
        // A filter that couldn't be read might be one that covers this text: push then shows no text at all.
        if (unread.count > 0) {
          throw new MoleculerError('Some keyword filters could not be read', 503, 'FILTERS_INCOMPLETE');
        }
        const filters: { action: string; terms: string[] }[] = [];
        for (const entry of entries) {
          if (!entry || entry.enabled === false) continue;
          const ends = Date.parse(typeof entry.expiresAt === 'string' ? entry.expiresAt : '');
          if (Number.isFinite(ends) && ends <= now) continue;
          const contexts = Array.isArray(entry.contexts) ? entry.contexts : [];
          if (contexts.length > 0 && !contexts.includes('notifications')) continue;
          const terms = (Array.isArray(entry.terms) ? entry.terms : [entry.pattern])
            .filter((term: unknown): term is string => typeof term === 'string' && term.trim().length > 0)
            // A long term cut short matches more often, never less: push errs toward showing less.
            .map((term: string) => term.trim().slice(0, 200));
          if (terms.length === 0) continue;
          filters.push({ action: typeof entry.action === 'string' && entry.action ? entry.action : 'warn', terms });
        }
        return { filters };
      }
    },

    /**
     * Internal: who a call that reached another service of the Pod acts for, by the same rule the moderation API
     * uses (requireDelegatedModerationAccess): the owner's own session, or an app that holds one of `permissions`
     * for the owner (its token or its app consent). The caller's meta (webId, impersonatedUser, tokenPayload) is
     * what is checked, so it must be called from the handler of the request it guards. 403 APP_CONSENT_REQUIRED
     * otherwise.
     */
    delegatedAccess: {
      visibility: 'public',
      params: { permissions: { type: 'array', items: { type: 'string', min: 1 }, min: 1, max: 4 } },
      async handler(this: UserSettingsApiServiceThis, ctx: UserSettingsContext<{ permissions: string[] }>) {
        const delegated = await this.requireDelegatedModerationAccess(ctx, ctx.params.permissions);
        return { ownerWebId: delegated.ownerWebId, clientId: delegated.clientId ?? null };
      }
    },

    notificationExclusions: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1 } },
      async handler(this: UserSettingsApiServiceThis, ctx: UserSettingsContext<{ webId: string }>) {
        const { webId } = ctx.params;
        const now = Date.now();
        const actorUris = new Set<string>();
        const dids = new Set<string>();
        const lists = new Map<string, { protocol: string; uri: string }>();
        const handles = new Set<string>();
        const unread = { count: 0 };
        // Handle-only entries whose account isn't known yet (not looked up this time, or the lookup didn't answer).
        // One that a lookup found names no account counts as done, so a gone account can't hold pushes for good.
        let unresolved = 0;
        for (const container of ['mutes', 'blocks']) {
          // Entries that have ended count for nothing, and take no lookup.
          const entries = (
            await this.listByContainer(ctx, webId, container, { skipAtprotoMirror: true, unread })
          ).filter(entry => {
            const ends = Date.parse(typeof entry?.expiresAt === 'string' ? entry.expiresAt : '');
            return Number.isNaN(ends) || ends > now;
          });
          // Bluesky mutes and blocks that name a handle only: resolved (a few per call, least recently tried
          // first) and kept on the entry.
          const toResolve = new Set(
            [
              ...this.muteEntriesToResolve(
                webId,
                entries.filter(entry => isAtprotoProtocol(entry?.subjectProtocol))
              )
            ].slice(0, NOTIFICATION_HANDLE_LOOKUPS)
          );
          for (const entry of entries) {
            const protocol = typeof entry?.subjectProtocol === 'string' ? entry.subjectProtocol : '';
            if (isAtprotoListProtocol(protocol) || isActivityPubListProtocol(protocol)) {
              const uri = typeof entry.subjectCanonicalId === 'string' ? entry.subjectCanonicalId.trim() : '';
              if (uri) lists.set(`${protocol} ${uri}`, { protocol, uri });
              continue;
            }
            let named = false;
            for (const value of [entry?.subjectCanonicalId, entry?.subjectActorUri, entry?.subjectDid]) {
              if (typeof value !== 'string') continue;
              const id = value.trim();
              if (/^https?:\/\//i.test(id)) {
                actorUris.add(id);
                named = true;
              } else if (id.startsWith('did:')) {
                dids.add(id);
                named = true;
              }
            }
            if (isAtprotoProtocol(protocol)) {
              let did = atprotoEntryDid(entry);
              if (!did && toResolve.has(entry)) {
                const resolution = await this.resolveEntrySubjectDidStrict(ctx, webId, entry, container);
                this.noteMuteResolution(webId, entry, resolution.status);
                did = resolution.did;
              }
              if (did) dids.add(did);
              else if (!named && !this.isKnownMissingMuteSubject(webId, entry)) unresolved += 1;
            } else if (!named && typeof entry?.subjectCanonicalId === 'string') {
              const handle = fediverseHandleOf(entry.subjectCanonicalId);
              if (handle) handles.add(handle);
            }
          }
        }
        const handleReport = { unresolved: 0 };
        for (const uri of await this.fediverseHandleActors(ctx, [...handles], handleReport)) actorUris.add(uri);
        unresolved += handleReport.unresolved;
        // complete: false when an entry couldn't be read or a handle isn't resolved yet; the list shows
        // notifications anyway, push waits.
        return {
          actorUris: [...actorUris],
          dids: [...dids],
          lists: [...lists.values()],
          complete: unread.count === 0 && unresolved === 0
        };
      }
    },

    /**
     * Internal (moderation-lists, when an owner deletes one of their lists): the owner's own subscriptions to it,
     * mute or block, go with it. Others' subscriptions stay (the list then reads as gone for them).
     */
    forgetListSubscriptions: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1 }, listUri: { type: 'string', min: 1, max: 2048 } },
      async handler(this: UserSettingsApiServiceThis, ctx: UserSettingsContext<{ webId: string; listUri: string }>) {
        const { webId, listUri } = ctx.params;
        let deleted = 0;
        for (const container of ['mutes', 'blocks']) {
          const entries = await this.listByContainer(ctx, webId, container, { skipAtprotoMirror: true });
          for (const entry of entries) {
            if (!isActivityPubListProtocol(entry?.subjectProtocol) || !this.subscriptionNames(entry, listUri)) continue;
            const resourceUri = entry['@id'] || entry.id;
            if (!resourceUri) continue;
            await this.removeSettingsEntry(ctx, webId, resourceUri);
            deleted += 1;
          }
        }
        return { deleted };
      }
    },

    /**
     * Internal (the sidecar's app.bsky.graph.muteActorList, which has checked that it is a moderation list): mute a
     * Bluesky list, one Settings mutes entry naming it. Private, no record.
     */
    addAtprotoMuteList: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1 }, list: { type: 'string', min: 1, max: 2048 } },
      async handler(this: UserSettingsApiServiceThis, ctx: UserSettingsContext<{ webId: string; list: string }>) {
        const { webId } = ctx.params;
        const listUri = listUriOf(ctx.params.list);
        if (!listUri) throw new MoleculerError('list must be an at:// list URI', 400, 'VALIDATION_ERROR');
        const entries = await this.listByContainer(ctx, webId, 'mutes', { skipAtprotoMirror: true });
        if (
          entries.some(
            entry => isAtprotoListProtocol(entry?.subjectProtocol) && listUriOf(entry.subjectCanonicalId) === listUri
          )
        ) {
          return { created: false };
        }
        await this.createSettingsResource(ctx, webId, 'mutes', {
          subjectCanonicalId: listUri,
          subjectProtocol: ATPROTO_LIST_PROTOCOL
        });
        return { created: true };
      }
    },

    /** Internal (the sidecar's app.bsky.graph.unmuteActorList): every Settings mute of this Bluesky list goes. */
    removeAtprotoMuteList: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1 }, list: { type: 'string', min: 1, max: 2048 } },
      async handler(this: UserSettingsApiServiceThis, ctx: UserSettingsContext<{ webId: string; list: string }>) {
        const { webId } = ctx.params;
        const listUri = listUriOf(ctx.params.list);
        if (!listUri) throw new MoleculerError('list must be an at:// list URI', 400, 'VALIDATION_ERROR');
        const entries = await this.listByContainer(ctx, webId, 'mutes', { skipAtprotoMirror: true });
        const dataset = getDatasetFromUri(webId);
        let deleted = 0;
        for (const entry of entries) {
          if (!isAtprotoListProtocol(entry?.subjectProtocol) || listUriOf(entry.subjectCanonicalId) !== listUri)
            continue;
          const resourceUri = entry?.['@id'] || entry?.id;
          if (!resourceUri) continue;
          await ctx.call('ldp.resource.delete', { resourceUri, webId }, { meta: { dataset } });
          deleted += 1;
        }
        return { deleted };
      }
    },

    /** Internal (the sidecar's app.bsky.graph.muteActor): add an ATProto mute to Settings. Private, no record. */
    addAtprotoMute: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1 }, did: { type: 'string', min: 1 } },
      async handler(this: UserSettingsApiServiceThis, ctx: UserSettingsContext<{ webId: string; did: string }>) {
        const { webId } = ctx.params;
        const did = didOf(ctx.params.did);
        if (!did) throw new MoleculerError('did must be a DID', 400, 'VALIDATION_ERROR');
        const entries = await this.listByContainer(ctx, webId, 'mutes', { skipAtprotoMirror: true });
        if (entries.some(entry => atprotoEntryDid(entry) === did)) return { created: false };
        await this.createSettingsResource(ctx, webId, 'mutes', {
          subjectCanonicalId: did,
          subjectProtocol: 'atproto',
          subjectDid: did
        });
        return { created: true };
      }
    },

    /**
     * Internal (the sidecar's app.bsky.graph.unmuteActor): remove the ATProto mutes of this DID from Settings.
     *
     * An entry the owner added by handle names no DID until it is resolved (listAtprotoMuteDids does it a few at a
     * time, for getMutes). Matching only entries that already name one would leave such an entry in place,
     * answer { deleted: 0 }, and getMutes would show the account muted again once it resolves. So the entries that
     * name a handle are resolved first, by the same lookup, and keep their DID; then every entry of this DID goes.
     * When an entry cannot be resolved now (the lookup failed, or more are left than one call resolves), nothing
     * is removed and the call fails with a retryable error (fail closed): a silent { deleted: 0 } would tell the
     * client the account is unmuted when it may not be. Each retry keeps the DIDs resolved so far, so it gets
     * further. A handle the lookup says does not exist any more cannot name this DID now and is left alone.
     */
    removeAtprotoMute: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1 }, did: { type: 'string', min: 1 } },
      async handler(this: UserSettingsApiServiceThis, ctx: UserSettingsContext<{ webId: string; did: string }>) {
        const { webId } = ctx.params;
        const did = didOf(ctx.params.did);
        if (!did) throw new MoleculerError('did must be a DID', 400, 'VALIDATION_ERROR');
        const entries = (await this.listByContainer(ctx, webId, 'mutes', { skipAtprotoMirror: true })).filter(entry =>
          isAtprotoProtocol(entry?.subjectProtocol)
        );
        const matching = [];
        let unresolved = 0;
        const toResolve = this.muteEntriesToResolve(webId, entries);
        for (const entry of entries) {
          let entryDid = atprotoEntryDid(entry);
          if (!entryDid) {
            if (!toResolve.has(entry)) {
              // A handle the lookup already said names no account cannot be this DID: it holds nothing back.
              if (!this.isKnownMissingMuteSubject(webId, entry)) unresolved += 1;
              continue;
            }
            const resolution = await this.resolveEntrySubjectDidStrict(ctx, webId, entry, 'mutes');
            this.noteMuteResolution(webId, entry, resolution.status);
            if (resolution.status === 'unavailable') unresolved += 1;
            entryDid = resolution.did;
          }
          if (entryDid === did) matching.push(entry);
        }
        if (unresolved > 0) {
          throw new MoleculerError(
            'Some ATProto mutes name a handle that could not be resolved yet; nothing was removed, try again',
            503,
            'ATPROTO_MUTE_UNRESOLVED',
            { retryable: true, unresolved }
          );
        }
        const dataset = getDatasetFromUri(webId);
        let deleted = 0;
        for (const entry of matching) {
          const resourceUri = entry?.['@id'] || entry?.id;
          if (!resourceUri) continue;
          await ctx.call('ldp.resource.delete', { resourceUri, webId }, { meta: { dataset } });
          deleted += 1;
        }
        return { deleted };
      }
    },

    /**
     * Internal (no HTTP alias): turn off ATProto moderation sync for an
     * account and forget the stored sign-in (identifier and encrypted app
     * password) of the outside account it used. Called when a linked
     * external ATProto account is detached. Never returns the secret.
     */
    async clearAtprotoSyncConfigInternal(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebIdParam(ctx.params?.webId);
      const existing = await this.getAtprotoSyncConfigValue(ctx, webId);
      if (!existing.resourceUri) {
        return { cleared: false, reason: 'not_configured' };
      }
      if (!existing.enabled && !existing.identifier && !existing.encryptedSecret && !existing.pdsUrl) {
        return { cleared: false, reason: 'already_clear' };
      }
      await this.upsertAtprotoSyncConfig(ctx, webId, {
        ...existing,
        enabled: false,
        pdsUrl: null,
        identifier: null,
        encryptedSecret: null,
        lastSyncError: null,
        updatedAt: new Date().toISOString()
      });
      return { cleared: true };
    },

    async list(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const c = this.requireContainer(ctx.params.container);
      return { data: await this.listByContainer(ctx, webId, c) };
    },

    async create(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const c = this.requireContainer(ctx.params.container);
      const { data, error: validationError } = prepareForContainer(c, ctx.params.data || {}) as {
        data: SettingsEntry;
        error: string | null;
      };

      if (validationError) throw new MoleculerError(validationError, 400, 'VALIDATION_ERROR');

      // The container decides what the resource is: a type (or id) in the request would let an entry posted
      // to one list (e.g. an app's filter) be stored as another (a block that federates when removed).
      for (const field of SERVER_SET_FIELDS) delete data[field];

      if (c === 'blocks') {
        // Set by the server once the subject is resolved, never taken from the request.
        delete data.subjectActorUri;
        delete data.subjectDid;
        if (
          data.enforcement !== undefined &&
          data.enforcement !== BLOCK_ENFORCEMENT_SETTINGS_ONLY &&
          data.enforcement !== BLOCK_ENFORCEMENT_PRIVATE
        ) {
          delete data.enforcement;
        }
        // An ATProto subject typed as a DID names its account already; a handle is resolved to its DID with the
        // rest of the sync, after the answer (see syncBlockEntry).
        const subject = isAtprotoProtocol(data.subjectProtocol) ? normalizeAtSubject(data.subjectCanonicalId) : '';
        if (isDid(subject)) data.subjectDid = subject;
      }
      if (c === 'mutes') {
        // Set by the server, as for blocks: a DID in the request would mute another account than the one shown.
        delete data.subjectDid;
        const subject = isAtprotoProtocol(data.subjectProtocol) ? normalizeAtSubject(data.subjectCanonicalId) : '';
        if (isDid(subject)) data.subjectDid = subject;
      }

      // A Bluesky block list: subscribe first (the list must be a moderation list), then keep one entry per list.
      // The answer is the refusal of a list that cannot be subscribed, so this one runs before the entry is stored.
      if (c === 'blocks' && isAtprotoListProtocol(data.subjectProtocol) && !this.isPrivateBlock(data)) {
        const existing = await this.subscribeBlockListEntry(ctx, webId, data);
        if (existing) return { data: existing };
      }
      // Any other list subscription (an ActivityPub list muted or blocked, a Bluesky list muted or blocked
      // privately): checked, named and kept once per list (prepareListSubscriptionEntry).
      if (
        (c === 'blocks' || c === 'mutes') &&
        (isActivityPubListProtocol(data.subjectProtocol) ||
          (isAtprotoListProtocol(data.subjectProtocol) && (c === 'mutes' || this.isPrivateBlock(data))))
      ) {
        const existing = await this.prepareListSubscriptionEntry(ctx, webId, c, data);
        if (existing) return { data: existing };
      }

      const uri = this.dataContainer(webId);

      const now = new Date().toISOString();
      const type = this.resourceTypeForContainer(c);

      const resource = {
        '@context': CONTEXT,
        type,
        createdAt: now,
        updatedAt: now,
        ...data
      };

      const resourceUri = await ctx.call<string>('ldp.container.post', {
        containerUri: uri,
        resource,
        contentType: JSON_LD,
        webId
      });

      const created = await ctx.call<SettingsEntry>('ldp.resource.get', {
        resourceUri,
        webId,
        accept: JSON_LD,
        jsonContext: CONTEXT
      });

      if (c === 'blocks') {
        // The Settings entry counts for the ATProto check from now on, whatever the repo write does later.
        await this.dropAtprotoRelations(ctx, webId, data);
        this.scheduleBlockSync(ctx, webId, { ...data, id: resourceUri }, 'block');
      }
      if (c === 'trust-sources' && this.isAtprotoLabelerSource(data)) await this.pushLabelersToPreferences(ctx, webId);
      if (c === 'trust-sources') this.announceDomainBlocks(webId, [data]);
      if (c === 'filters' || (c === 'preferences' && data?.category === FILTER_SHARING_CATEGORY)) {
        await this.pushMutedWordsToPreferences(ctx, webId);
      }

      return { data: created };
    },

    async update(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const { resourceUri, data } = ctx.params;

      if (!resourceUri?.startsWith(this.dataContainer(webId))) {
        throw new MoleculerError('Forbidden', 403);
      }

      const existing = await ctx.call<SettingsEntry>('ldp.resource.get', {
        resourceUri,
        webId,
        accept: JSON_LD,
        jsonContext: CONTEXT
      });

      const container = this.containerForResource(existing);
      if (!container) {
        throw new MoleculerError('Unknown resource type', 400, 'VALIDATION_ERROR');
      }
      this.assertDelegatedTarget(existing, container, ctx.params.delegatedContainer);

      if (container === 'trust-sources' && this.isProviderActor(webId) && this.isDefaultBlueskyTrustSource(existing)) {
        throw new MoleculerError(
          'The default Bluesky moderation trust source is immutable and cannot be modified',
          403,
          'TRUST_SOURCE_IMMUTABLE'
        );
      }

      this.assertImmutableFields(existing, data || {}, container);
      if (ctx.params.delegatedContainer !== undefined && container === 'preferences') {
        this.assertNotLabelPreferences(data?.category);
      }

      const candidate = {
        ...existing,
        ...data,
        updatedAt: new Date().toISOString()
      };
      if (container === 'mutes') this.resetMuteSubjectDid(existing, data || {}, candidate);

      const { data: next, error: validationError } = prepareForContainer(container, candidate);
      if (validationError) throw new MoleculerError(validationError, 400, 'VALIDATION_ERROR');

      await ctx.call('ldp.resource.put', {
        resourceUri,
        resource: next,
        contentType: JSON_LD,
        webId
      });

      if (
        container === 'trust-sources' &&
        (this.isAtprotoLabelerSource(existing) || this.isAtprotoLabelerSource(next))
      ) {
        await this.pushLabelersToPreferences(ctx, webId);
      }
      if (container === 'trust-sources') this.announceDomainBlocks(webId, [existing, next]);
      if (
        container === 'filters' ||
        (container === 'preferences' &&
          (existing?.category === FILTER_SHARING_CATEGORY || next?.category === FILTER_SHARING_CATEGORY))
      ) {
        await this.pushMutedWordsToPreferences(ctx, webId);
      }

      return { data: next };
    },

    async remove(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const resourceUri = ctx.params.resourceUri || ctx.meta.$query?.resourceUri;
      // delegatedContainer comes from the request too: it can only narrow what is removed (assertDelegatedTarget).
      return this.removeSettingsEntry(ctx, webId, resourceUri, { delegatedContainer: ctx.params.delegatedContainer });
    },

    async preview(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      this.requireWebId(ctx);
      const url = ctx.params.url || ctx.meta.$query?.url;
      if (!url || typeof url !== 'string') throw new MoleculerError('url is required', 400);

      let parsed;
      try {
        parsed = new URL(url);
      } catch {
        throw new MoleculerError('Invalid URL', 400);
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new MoleculerError('Only http/https URLs are supported', 400);
      }

      let body: JsonObject;
      try {
        const accept = 'application/activity+json, application/ld+json;q=0.9, application/json;q=0.8';
        body = ((await fetchPublicJson(url, accept, to => serverBlocks().isSuspended(to))) ?? {}) as JsonObject;
      } catch (err) {
        throw new MoleculerError(`Preview fetch failed: ${(err as Error).message}`, 502);
      }

      const get = (...keys: string[]) => {
        for (const k of keys) {
          const v = body[k];
          if (v && typeof v === 'string') return v;
          if ((v as PreviewLink | null)?.url && typeof (v as PreviewLink).url === 'string')
            return (v as { url: string }).url;
        }
        return undefined;
      };

      return {
        name: get('name', 'preferredUsername'),
        description: get('summary', 'description', 'content'),
        icon: get('icon')
      };
    },

    async listAppConsents(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      return { data: await this.listByContainer(ctx, webId, 'app-consents') };
    },

    async createAppConsent(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const webId = this.requireWebId(ctx);
      const { data: consentData, error: validationError } = prepareAppConsent(ctx.params.data || {});

      if (validationError) throw new MoleculerError(validationError, 400, 'VALIDATION_ERROR');

      const uri = this.dataContainer(webId);
      const now = new Date().toISOString();

      const resource = {
        '@context': CONTEXT,
        type: this.resourceTypeForContainer('app-consents'),
        createdAt: now,
        updatedAt: now,
        ...consentData
      };

      const resourceUri = await ctx.call<string>('ldp.container.post', {
        containerUri: uri,
        resource,
        contentType: JSON_LD,
        webId
      });

      const created = await ctx.call<SettingsEntry>('ldp.resource.get', {
        resourceUri,
        webId,
        accept: JSON_LD,
        jsonContext: CONTEXT
      });

      return { data: created };
    },

    async listAppModerationPreferences(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'read:moderation');
      const preferences = await this.listByContainer(ctx, delegated.ownerWebId, 'preferences');
      // The birth date is the owner's alone; apps read adultAge from /apps/moderation/labels.
      return { data: preferences.filter(item => item?.category !== BIRTH_DATE_CATEGORY) };
    },

    async createAppModerationPreference(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');
      // The label preferences (adultContentEnabled among them) change only through /apps/moderation/labels.
      this.assertNotLabelPreferences(ctx.params.data?.category);

      return ctx.call(
        'user-settings-api.create',
        {
          container: 'preferences',
          data: ctx.params.data || {}
        },
        {
          meta: {
            webId: delegated.ownerWebId
          }
        }
      );
    },

    async updateAppModerationPreference(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');

      return ctx.call(
        'user-settings-api.update',
        {
          resourceUri: ctx.params.resourceUri,
          data: ctx.params.data || {},
          delegatedContainer: 'preferences'
        },
        {
          meta: {
            webId: delegated.ownerWebId
          }
        }
      );
    },

    async removeAppModerationPreference(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');

      return ctx.call(
        'user-settings-api.remove',
        {
          resourceUri: ctx.params.resourceUri || ctx.meta?.$query?.resourceUri,
          delegatedContainer: 'preferences'
        },
        {
          meta: {
            webId: delegated.ownerWebId
          }
        }
      );
    },

    /**
     * GET /apps/moderation/labels (read:moderation): the labelers the owner subscribes to, the label preferences
     * (Bluesky contentLabelPref items, as { labeler, label, visibility }), adultContentEnabled, and the Mastodon-style
     * settings (sensitive media hide / warn / off, expand content warnings).
     */
    async getAppLabelPreferences(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'read:moderation');
      return { data: await this.describeLabelPreferences(ctx, delegated) };
    },

    /**
     * PUT / PATCH /apps/moderation/labels (write:moderation): change label preferences ({ labels: [{ labeler, label,
     * visibility }] }, visibility null drops one), the Mastodon-style settings ({ sensitiveMedia, expandContentWarnings
     * }) and the subscribed labelers ({ labelers: { add: [DID], remove: [DID] } }). Only what is sent changes.
     * adultContentEnabled is the owner's alone, on the Pod's Settings page: an app that sends it is refused (403
     * ADULT_CONTENT_WEB_ONLY) and nothing changes.
     */
    async updateAppLabelPreferences(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');
      return { data: await this.changeLabelPreferences(ctx, delegated, ctx.params?.data || ctx.params || {}) };
    },

    /** GET /moderation/labels: the owner's own session only (the Settings page). */
    async getOwnerLabelPreferences(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const owner = this.requireOwnerSession(ctx);
      return { data: await this.describeLabelPreferences(ctx, owner) };
    },

    /**
     * PUT /moderation/labels: as PUT /apps/moderation/labels, and adultContentEnabled and birthDate (YYYY-MM-DD) may
     * change here. Adult content needs a birth date that makes the owner 18 or over, stored or in the same request.
     */
    async updateOwnerLabelPreferences(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const owner = this.requireOwnerSession(ctx);
      return { data: await this.changeLabelPreferences(ctx, owner, ctx.params?.data || ctx.params || {}) };
    },

    async listAppTrustSources(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, ['read:trust', 'read:moderation']);
      return {
        data: await this.listByContainer(ctx, delegated.ownerWebId, 'trust-sources', {
          seedProviderDefaults: false,
          skipAtprotoMirror: true
        })
      };
    },

    async createAppTrustSource(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, ['write:trust', 'write:moderation']);

      return ctx.call(
        'user-settings-api.create',
        {
          container: 'trust-sources',
          data: ctx.params.data || {}
        },
        {
          meta: {
            webId: delegated.ownerWebId
          }
        }
      );
    },

    async updateAppTrustSource(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, ['write:trust', 'write:moderation']);

      return ctx.call(
        'user-settings-api.update',
        {
          resourceUri: ctx.params.resourceUri,
          data: ctx.params.data || {},
          delegatedContainer: 'trust-sources'
        },
        {
          meta: {
            webId: delegated.ownerWebId
          }
        }
      );
    },

    async removeAppTrustSource(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, ['write:trust', 'write:moderation']);

      return ctx.call(
        'user-settings-api.remove',
        {
          resourceUri: ctx.params.resourceUri || ctx.meta?.$query?.resourceUri,
          delegatedContainer: 'trust-sources'
        },
        {
          meta: {
            webId: delegated.ownerWebId
          }
        }
      );
    },

    async listAppModerationBlocks(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      // write:blocks may remove any block, so it reads the list it acts on.
      const delegated = await this.requireDelegatedModerationAccess(ctx, ['read:moderation', WRITE_BLOCKS]);
      return { data: await this.listByContainer(ctx, delegated.ownerWebId, 'blocks') };
    },

    async createAppModerationBlock(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, [WRITE_BLOCKS, 'write:moderation'], {
        want: [WRITE_BLOCKS]
      });

      // write:moderation lets an app keep the owner's moderation lists. Federating a Block and severing follows, or
      // writing an ATProto block record (public in the owner's repo), acts on the owner's social graph and tells
      // the other side: only write:blocks grants that. With it, an app's block is the owner's own block, on every
      // protocol, as if made in Settings. With write:moderation alone, a block an app adds is recorded in Settings
      // only, on either protocol. The owner's own session is unchanged.
      let data = ctx.params.data || {};
      if (delegated.clientId) {
        data = { ...data };
        if (this.delegatedHoldsPermission(delegated, WRITE_BLOCKS)) {
          // Never settings-only, and not private here either: see createAppModerationPrivateBlock.
          delete data.enforcement;
        } else {
          data.enforcement = BLOCK_ENFORCEMENT_SETTINGS_ONLY;
        }
      }
      return ctx.call(
        'user-settings-api.create',
        {
          container: 'blocks',
          data
        },
        {
          meta: {
            webId: delegated.ownerWebId
          }
        }
      );
    },

    /**
     * A block the owner keeps private (BLOCK_ENFORCEMENT_PRIVATE), made by an app: write:blocks only, as it is
     * enforced like the owner's own.
     */
    async createAppModerationPrivateBlock(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, WRITE_BLOCKS);
      return ctx.call(
        'user-settings-api.create',
        { container: 'blocks', data: { ...(ctx.params.data || {}), enforcement: BLOCK_ENFORCEMENT_PRIVATE } },
        { meta: { webId: delegated.ownerWebId } }
      );
    },

    /**
     * Remove a block: write:blocks only. Any block, the owner's or an app's, with the owner's own effect: the
     * ActivityPub Undo, the ATProto block or listblock record deleted, the linked account's block removed too.
     * write:moderation never removes a block.
     */
    async removeAppModerationBlock(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, WRITE_BLOCKS);
      return this.removeSettingsEntry(
        ctx,
        delegated.ownerWebId,
        ctx.params.resourceUri || ctx.meta?.$query?.resourceUri,
        { delegatedContainer: 'blocks', anyBlock: true }
      );
    },

    async listAppModerationMutes(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, ['read:moderation', WRITE_MUTES]);
      return { data: await this.listByContainer(ctx, delegated.ownerWebId, 'mutes') };
    },

    /** A mute an app adds is the Settings mute itself (private, on the Pod, both protocols), with either scope. */
    async createAppModerationMute(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, [WRITE_MUTES, 'write:moderation']);

      return ctx.call(
        'user-settings-api.create',
        {
          container: 'mutes',
          data: ctx.params.data || {}
        },
        {
          meta: {
            webId: delegated.ownerWebId
          }
        }
      );
    },

    /** Remove a mute, the owner's or an app's: write:mutes only. */
    async removeAppModerationMute(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, WRITE_MUTES);
      return this.removeSettingsEntry(
        ctx,
        delegated.ownerWebId,
        ctx.params.resourceUri || ctx.meta?.$query?.resourceUri,
        { delegatedContainer: 'mutes' }
      );
    },

    // ----- Moderation lists, for apps (and the owner's subscriptions) ------------------------------------------
    //
    // The lists themselves are kept by services/moderation-lists.service.mts, which these call as the owner the app
    // acts for. Reading them (and any list's members, to apply a subscription) needs read:moderation; making,
    // changing and deleting them, write:moderation (an app keeps the owner's moderation lists with it, as it keeps
    // filters). A subscription is a Settings entry: subscribing as a block is POST /apps/moderation/blocks with the
    // list (write:blocks makes it the owner's own block list, on Bluesky a listblock record; write:moderation alone
    // keeps it in Settings only), as a mute POST /apps/moderation/mutes (write:mutes or write:moderation); leaving
    // needs write:blocks or write:mutes, as removing a block or a mute does.

    async listAppModerationLists(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'read:moderation');
      return this.callModerationLists(ctx, delegated, 'listMine', {});
    },

    async getAppModerationList(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'read:moderation');
      return this.callModerationLists(ctx, delegated, 'getMine', { id: ctx.params.id });
    },

    async createAppModerationList(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');
      return this.callModerationLists(
        ctx,
        delegated,
        'createList',
        this.listRequestFields(ctx.params, ['name', 'description', 'members'])
      );
    },

    async updateAppModerationList(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');
      return this.callModerationLists(ctx, delegated, 'updateList', {
        ...this.listRequestFields(ctx.params, ['name', 'description']),
        id: ctx.params.id
      });
    },

    async removeAppModerationList(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');
      return this.callModerationLists(ctx, delegated, 'removeList', { id: ctx.params.id });
    },

    async addAppModerationListMembers(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');
      return this.callModerationLists(ctx, delegated, 'addMembersToList', {
        ...this.listRequestFields(ctx.params, ['members', 'member', 'subjectCanonicalId', 'subjectProtocol']),
        id: ctx.params.id
      });
    },

    async removeAppModerationListMembers(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');
      return this.callModerationLists(ctx, delegated, 'removeMembersFromList', {
        ...this.listRequestFields(ctx.params, ['members', 'member', 'subjectCanonicalId', 'subjectProtocol']),
        id: ctx.params.id
      });
    },

    /**
     * The members of any list, the owner's own (?id=) or one to subscribe to or already subscribed to (?list=, an
     * at:// URI, a bsky.app list link or an ActivityPub Collection URI): what an app applies as a mute or a block.
     */
    async appModerationListMembers(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'read:moderation');
      const query = ctx.meta?.$query || {};
      const pick = (name: string) => (ctx.params[name] !== undefined ? ctx.params[name] : query[name]);
      return this.callModerationLists(ctx, delegated, 'membersOfList', {
        ...(pick('id') !== undefined ? { id: pick('id') } : {}),
        ...(pick('list') !== undefined ? { list: pick('list') } : {}),
        ...(pick('protocol') !== undefined ? { protocol: pick('protocol') } : {}),
        ...(pick('fresh') !== undefined ? { fresh: pick('fresh') } : {})
      });
    },

    /** The owner's subscriptions to lists (Settings mutes and blocks that name a list), either protocol. */
    async listModerationListSubscriptions(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const kinds = ['read:moderation', WRITE_BLOCKS, WRITE_MUTES];
      const delegated = await this.requireDelegatedModerationAccess(ctx, kinds, { want: kinds });
      // read:moderation sees both kinds; an app with only write:blocks sees the blocked lists, and one with only
      // write:mutes the muted ones, as the blocks and mutes routes keep them apart.
      const readsAll = this.delegatedHoldsPermission(delegated, 'read:moderation');
      const containers = (['mutes', 'blocks'] as const).filter(
        container =>
          readsAll || this.delegatedHoldsPermission(delegated, container === 'blocks' ? WRITE_BLOCKS : WRITE_MUTES)
      );
      return { data: await this.listSubscriptionEntries(ctx, delegated.ownerWebId, containers) };
    },

    /**
     * Subscribe to a list { list, as: mute | block }: the Settings entry, made as POST /apps/moderation/blocks or
     * /mutes make it (same rights, same effect). The list is checked (and named) before it is stored.
     */
    async subscribeModerationList(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      let subscription: { list: string; protocol: ListSubscriptionProtocol; use: SubscriptionUse };
      try {
        subscription = prepareSubscription(this.listRequestBody(ctx.params));
      } catch (error) {
        throw this.listInputError(error);
      }
      const action =
        subscription.use === 'block'
          ? 'user-settings-api.createAppModerationBlock'
          : 'user-settings-api.createAppModerationMute';
      const answer = await ctx.call<{ data?: SettingsEntry }>(action, {
        data: { subjectCanonicalId: subscription.list, subjectProtocol: subscription.protocol }
      });
      return { data: answer?.data ? this.subscriptionView(answer.data, containerOfUse(subscription.use)) : null };
    },

    /** Block a list { list } privately: made as POST /apps/moderation/blocks/private makes a block. */
    async subscribeModerationListPrivately(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      let subscription: { list: string; protocol: ListSubscriptionProtocol; use: SubscriptionUse };
      try {
        subscription = prepareSubscription(this.listRequestBody(ctx.params));
      } catch (error) {
        throw this.listInputError(error);
      }
      if (subscription.use !== 'block') {
        throw new MoleculerError('Only a blocked list can be private: a muted one always is', 400, 'VALIDATION_ERROR', {
          field: 'as'
        });
      }
      const answer = await ctx.call<{ data?: SettingsEntry }>('user-settings-api.createAppModerationPrivateBlock', {
        data: { subjectCanonicalId: subscription.list, subjectProtocol: subscription.protocol }
      });
      return { data: answer?.data ? this.subscriptionView(answer.data, 'blocks') : null };
    },

    /**
     * Leave a list { list, as } (or { resourceUri, as }): every Settings entry of that use naming it, as DELETE
     * /apps/moderation/blocks or /mutes removes one (write:blocks or write:mutes).
     */
    async unsubscribeModerationList(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const body = { ...(ctx.meta?.$query || {}), ...this.listRequestBody(ctx.params) };
      const rawUse = String(body.as ?? body.use ?? '')
        .trim()
        .toLowerCase();
      if (rawUse !== 'mute' && rawUse !== 'block') {
        throw new MoleculerError('as must be mute or block', 400, 'VALIDATION_ERROR', { field: 'as' });
      }
      const use = rawUse as SubscriptionUse;
      const container = containerOfUse(use);
      const delegated = await this.requireDelegatedModerationAccess(ctx, use === 'block' ? WRITE_BLOCKS : WRITE_MUTES);
      const webId = delegated.ownerWebId;
      const entries = (await this.listByContainer(ctx, webId, container, { skipAtprotoMirror: true })).filter(entry =>
        isListSubscriptionProtocol(entry?.subjectProtocol)
      );
      let matching: SettingsEntry[];
      if (typeof body.resourceUri === 'string' && body.resourceUri) {
        matching = entries.filter(entry => (entry['@id'] || entry.id) === body.resourceUri);
      } else {
        let subscription: { list: string; protocol: ListSubscriptionProtocol };
        try {
          subscription = prepareSubscription({ ...body, as: use });
        } catch (error) {
          throw this.listInputError(error);
        }
        matching = entries.filter(entry => this.subscriptionNames(entry, subscription.list));
        if (matching.length === 0 && subscription.protocol === ATPROTO_LIST_PROTOCOL && !listUriOf(subscription.list)) {
          // A bsky.app link: the entry names the list by its at:// URI.
          const resolved = await ctx.call<{ listUri?: string }>('moderation-lists.resolveSubscription', {
            ownerWebId: webId,
            protocol: subscription.protocol,
            uri: subscription.list
          });
          if (resolved?.listUri) matching = entries.filter(entry => this.subscriptionNames(entry, resolved.listUri!));
        }
      }
      let deleted = 0;
      for (const entry of matching) {
        const resourceUri = entry['@id'] || entry.id;
        if (!resourceUri) continue;
        await this.removeSettingsEntry(ctx, webId, resourceUri, {
          delegatedContainer: container,
          anyBlock: container === 'blocks'
        });
        deleted += 1;
      }
      return { deleted };
    },

    async listAppModerationFilters(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'read:moderation');

      return { data: await this.listByContainer(ctx, delegated.ownerWebId, 'filters') };
    },

    async createAppModerationFilter(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');

      return ctx.call(
        'user-settings-api.create',
        {
          container: 'filters',
          data: ctx.params.data || {}
        },
        {
          meta: {
            webId: delegated.ownerWebId
          }
        }
      );
    },

    async updateAppModerationFilter(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');

      return ctx.call(
        'user-settings-api.update',
        {
          resourceUri: ctx.params.resourceUri,
          data: ctx.params.data || {},
          delegatedContainer: 'filters'
        },
        {
          meta: {
            webId: delegated.ownerWebId
          }
        }
      );
    },

    async removeAppModerationFilter(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const delegated = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');

      return ctx.call(
        'user-settings-api.remove',
        {
          resourceUri: ctx.params.resourceUri || ctx.meta?.$query?.resourceUri,
          delegatedContainer: 'filters'
        },
        {
          meta: {
            webId: delegated.ownerWebId
          }
        }
      );
    },

    /**
     * The owner's saved and pinned feeds, kept as Bluesky keeps them (savedFeedsPrefV2
     * in the account's private ATProto preferences), so Memory and Bluesky apps agree.
     */
    async listSavedFeeds(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      // The owner's own session, or an app acting for the owner with one of MAY_READ_FEEDS.
      const { ownerWebId } = await this.requireDelegatedModerationAccess(ctx, MAY_READ_FEEDS);
      const result = await this.callSavedFeeds<{ items?: unknown }>(ctx, 'atproto.block-enforcement.getSavedFeeds', {
        ownerUri: ownerWebId
      });
      return { data: { items: Array.isArray(result?.items) ? result.items : [] } };
    },

    /** Save, pin, unpin ({ type, value, pinned }) or remove ({ type, value, remove: true }) one feed. */
    async updateSavedFeed(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      // The owner's own session, or an app acting for the owner with one of MAY_WRITE_FEEDS.
      const { ownerWebId: webId } = await this.requireDelegatedModerationAccess(ctx, MAY_WRITE_FEEDS);
      const input = this.requirePlainObject(ctx.params?.data || ctx.params || {}, 'data');
      const type = input.type;
      const value = typeof input.value === 'string' ? input.value.trim() : '';
      if ((type !== 'feed' && type !== 'list' && type !== 'timeline') || !value || value.length > 2048) {
        throw new MoleculerError('type must be feed, list or timeline, with a value', 400, 'INVALID_SAVED_FEED');
      }
      const remove = input.remove === true;
      if (!remove && typeof input.pinned !== 'boolean') {
        throw new MoleculerError('pinned must be true or false', 400, 'INVALID_SAVED_FEED');
      }
      const result = await this.callSavedFeeds<{ items?: unknown; changed?: unknown }>(
        ctx,
        'atproto.block-enforcement.updateSavedFeed',
        { ownerUri: webId, type, value, ...(remove ? { remove: true } : { pinned: input.pinned }) }
      );
      return {
        data: { items: Array.isArray(result?.items) ? result.items : [], changed: result?.changed === true }
      };
    },

    // The feeds the owner made (services/custom-feeds.service.mts), for the owner or an app they let read or change
    // their feeds.

    async listOwnFeeds(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return this.callOwnFeeds(ctx, MAY_READ_FEEDS, 'listMine', {});
    },

    async getOwnFeed(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return this.callOwnFeeds(ctx, MAY_READ_FEEDS, 'getMine', { id: ctx.params.id });
    },

    async getOwnFeedPicture(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return this.callOwnFeeds(ctx, MAY_READ_FEEDS, 'picture', { id: ctx.params.id, kind: ctx.params.kind });
    },

    async createOwnFeed(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return this.callOwnFeeds(ctx, MAY_WRITE_FEEDS, 'createFeed', this.listRequestFields(ctx.params, OWN_FEED_FIELDS));
    },

    async updateOwnFeed(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return this.callOwnFeeds(ctx, MAY_WRITE_FEEDS, 'updateFeed', {
        ...this.listRequestFields(ctx.params, OWN_FEED_FIELDS),
        id: ctx.params.id
      });
    },

    async removeOwnFeed(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      return this.callOwnFeeds(ctx, MAY_WRITE_FEEDS, 'removeFeed', { id: ctx.params.id });
    },

    /** Internal (custom-feeds): the hashtags of this person's feeds changed, so the sidecar is told their list again. */
    syncFollowedTags: {
      visibility: 'public',
      params: { webId: { type: 'string', min: 1 } },
      handler(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
        this.syncFollowedTagsToSidecar(String(ctx.params.webId));
      }
    },

    /**
     * Followed hashtags are one entry of the owner's preferences, so an app reaches them with the scopes that open the
     * preferences (/apps/moderation/preferences): read:moderation to read, write:moderation to change. They are always
     * the owner's: a request made with an app's token carries the app in meta.webId, never the person.
     */
    async listFollowedHashtags(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const { ownerWebId: webId } = await this.requireDelegatedModerationAccess(ctx, 'read:moderation');
      const canonicalAccountId = await this.resolveCanonicalAccountId(ctx, webId);
      const hashtags = await this.getFollowedHashtags(ctx, webId);

      return {
        data: {
          canonicalAccountId,
          version: HASHTAG_FOLLOWS_VERSION,
          hashtags
        }
      };
    },

    async followHashtag(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const { ownerWebId: webId } = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');
      const canonicalAccountId = await this.resolveCanonicalAccountId(ctx, webId);
      const input = this.requirePlainObject(ctx.params?.data || ctx.params || {}, 'data');
      const normalizedTag = this.normalizeFollowedHashtagInput(input.tag || input.hashtag);
      const options = this.normalizeHashtagFollowOptions(input.options || input);

      const hashtags = await this.withFollowedHashtagsLock(webId, () =>
        this.upsertFollowedHashtag(ctx, webId, normalizedTag, options)
      );

      return {
        data: {
          canonicalAccountId,
          hashtag: normalizedTag,
          hashtags
        }
      };
    },

    async unfollowHashtag(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const { ownerWebId: webId } = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');
      const canonicalAccountId = await this.resolveCanonicalAccountId(ctx, webId);
      const fromData = this.requirePlainObject(ctx.params?.data || {}, 'data');
      const rawTag = fromData.tag || fromData.hashtag || ctx.meta?.$query?.tag || ctx.meta?.$query?.hashtag;
      const normalizedTag = this.normalizeFollowedHashtagInput(rawTag);

      const hashtags = await this.withFollowedHashtagsLock(webId, () =>
        this.removeFollowedHashtag(ctx, webId, normalizedTag)
      );

      return {
        data: {
          canonicalAccountId,
          hashtag: normalizedTag,
          hashtags
        }
      };
    },

    async importFollowedHashtags(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const { ownerWebId: webId } = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');
      const canonicalAccountId = await this.resolveCanonicalAccountId(ctx, webId);
      const input = this.requirePlainObject(ctx.params?.data || ctx.params || {}, 'data');
      const parsed = this.parseHashtagFollowImportInput(input.tags);
      const replace = Boolean(input.replace);
      // The same options for every imported tag, as followHashtag takes them; a Mastodon CSV import sends none,
      // so it keeps notify on. An app following the tags for someone's interests sends notify: false.
      const options = this.normalizeHashtagFollowOptions(
        input.options && typeof input.options === 'object' ? (input.options as Record<string, unknown>) : {}
      );

      const { added, hashtags } = await this.withFollowedHashtagsLock(webId, async () => {
        const current = replace ? [] : await this.getFollowedHashtags(ctx, webId);
        const existingByTag = new Map(current.map(item => [String(item.tag || '').toLowerCase(), item]));
        let newTags = 0;

        for (const rawTag of parsed) {
          const normalizedTag = this.normalizeFollowedHashtagInput(rawTag);
          const key = normalizedTag.toLowerCase();
          if (existingByTag.has(key)) continue;

          existingByTag.set(key, {
            tag: normalizedTag,
            displayTag: `#${normalizedTag}`,
            ...options,
            createdAt: new Date().toISOString()
          });
          newTags += 1;
        }

        const next = this.enforceFollowedHashtagLimit([...existingByTag.values()]);
        await this.setFollowedHashtags(ctx, webId, next);
        return { added: newTags, hashtags: next };
      });

      return {
        data: {
          canonicalAccountId,
          added,
          total: hashtags.length,
          hashtags
        }
      };
    },

    /**
     * The posts the owner wants more or less like, newest first. Only the owner and the apps they approved for their
     * preferences read them: scopes as for followed hashtags. They are published nowhere.
     */
    async listTasteChoices(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const { ownerWebId: webId } = await this.requireDelegatedModerationAccess(ctx, 'read:moderation');
      const canonicalAccountId = await this.resolveCanonicalAccountId(ctx, webId);
      const { choices, expired } = await this.getTasteChoicesPreference(ctx, webId);
      if (expired) {
        // What is past its days is deleted, not only left out. Should that fail, the next listing tries again.
        await this.changeTasteChoices(ctx, webId, current => current).catch((error: unknown) => {
          this.logger.warn('[taste-choices] Could not delete the expired choices', {
            error: error instanceof Error ? error.message : String(error)
          });
        });
      }
      return this.tasteChoicesAnswer(canonicalAccountId, choices);
    },

    /** Keeps one choice (`post`, `event`: more or less, `reason`: topic, person, post or none), in place of an earlier one on that post. */
    async saveTasteChoice(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const { ownerWebId: webId } = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');
      const input = this.requirePlainObject(ctx.params?.data, 'data');
      const choice = this.normalizeTasteChoice({ ...input, at: new Date().toISOString() });
      if (!choice) throw new MoleculerError('That choice is not valid', 400, 'VALIDATION_ERROR');
      const canonicalAccountId = await this.resolveCanonicalAccountId(ctx, webId);
      const choices = await this.changeTasteChoices(ctx, webId, current => [
        choice,
        ...current.filter(item => item.post !== choice.post)
      ]);
      return this.tasteChoicesAnswer(canonicalAccountId, choices);
    },

    /** Takes back the choice on one post (`post`), or every choice (`all`: true). */
    async removeTasteChoice(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const { ownerWebId: webId } = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');
      const input = this.requirePlainObject(ctx.params?.data, 'data');
      const all = input.all === true;
      if (!all && (typeof input.post !== 'string' || !input.post)) {
        throw new MoleculerError('post is required', 400, 'VALIDATION_ERROR');
      }
      const canonicalAccountId = await this.resolveCanonicalAccountId(ctx, webId);
      const choices = await this.changeTasteChoices(ctx, webId, current =>
        all ? [] : current.filter(item => item.post !== input.post)
      );
      return this.tasteChoicesAnswer(canonicalAccountId, choices);
    },

    /** The hashtags the owner shows on their profile, in the owner's order. Scopes as for followed hashtags. */
    async listFeaturedHashtags(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const { ownerWebId: webId } = await this.requireDelegatedModerationAccess(ctx, 'read:moderation');
      const canonicalAccountId = await this.resolveCanonicalAccountId(ctx, webId);
      const { hashtags } = await this.getFeaturedHashtagsPreference(ctx, webId);
      return { data: { canonicalAccountId, version: FEATURED_HASHTAGS_VERSION, max: FEATURED_HASHTAGS_MAX, hashtags } };
    },

    /** Replaces that list (`hashtags`: the names in order, at most 10) and tells the followers' servers. */
    async updateFeaturedHashtags(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
      const { ownerWebId: webId } = await this.requireDelegatedModerationAccess(ctx, 'write:moderation');
      const canonicalAccountId = await this.resolveCanonicalAccountId(ctx, webId);
      const input = this.requirePlainObject(ctx.params?.data || ctx.params || {}, 'data');
      const hashtags = this.normalizeFeaturedHashtags(input.hashtags);

      const changed = await this.withFeaturedHashtagsLock(webId, () => this.setFeaturedHashtags(ctx, webId, hashtags));
      // Saved again as it was, it is announced only if that failed before.
      if (changed || hashtags.length > 0) {
        try {
          await ctx.call('activitypub-featured-tags.publish', { webId, unchanged: !changed });
        } catch (error) {
          // The list is saved and readable; saving it again puts it on the profile.
          this.logger.warn(
            '[UserSettings] Could not announce the featured hashtags: %s',
            String((error as ErrorFields | null)?.message || error).slice(0, 200)
          );
        }
      }
      return { data: { canonicalAccountId, version: FEATURED_HASHTAGS_VERSION, max: FEATURED_HASHTAGS_MAX, hashtags } };
    },

    /** The same list for the public collection (activitypub-featured-tags); no route leads here. */
    readFeaturedHashtags: {
      visibility: 'public',
      params: { webId: 'string' },
      async handler(this: UserSettingsApiServiceThis, ctx: UserSettingsContext) {
        const { hashtags } = await this.getFeaturedHashtagsPreference(ctx, String(ctx.params.webId));
        return hashtags;
      }
    }
  },

  methods: {
    /**
     * A domain blocklist added, changed or switched on: the starter packs service takes the accounts on those
     * domains out of this person's packs (DOMAIN_BLOCKS_CHANGED_EVENT, handled once). Never fails the save.
     */
    announceDomainBlocks(this: UserSettingsApiServiceThis, webId: string, entries: unknown[]) {
      const touches = entries.some(entry => {
        const sourceType = (entry as { sourceType?: unknown } | null)?.sourceType;
        const value =
          sourceType && typeof sourceType === 'object' ? (sourceType as { '@value'?: unknown })['@value'] : sourceType;
        return value === 'domain-blocklist';
      });
      if (!touches) return;
      try {
        Promise.resolve(this.broker.emit?.(DOMAIN_BLOCKS_CHANGED_EVENT, { webId })).catch(() => undefined);
      } catch {
        // The packs are checked again on the next change.
      }
    },

    /**
     * Remove a Settings entry of the owner (webId), with its effect on each protocol (removeSettingsEntry's
     * callers: the owner's remove action, and the app endpoints).
     *  - delegatedContainer: the app endpoint's kind of entry (see assertDelegatedTarget);
     *  - anyBlock: set by the server only, never from a request: the app holds write:blocks, so it may remove any
     *    block, and the removal undoes it on its protocol (Undo, record delete, list unsubscribe) as in Settings.
     */
    async removeSettingsEntry(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      resourceUri: string | undefined,
      { delegatedContainer, anyBlock = false }: { delegatedContainer?: string; anyBlock?: boolean } = {}
    ) {
      if (!resourceUri) throw new MoleculerError('resourceUri is required', 400);

      // Ownership guard: resource must live inside the caller's data container
      if (!resourceUri.startsWith(this.dataContainer(webId))) {
        throw new MoleculerError('Forbidden', 403);
      }

      const existing = await ctx.call<SettingsEntry>('ldp.resource.get', {
        resourceUri,
        webId,
        accept: JSON_LD,
        jsonContext: CONTEXT
      });
      const container = this.containerForResource(existing);
      this.assertDelegatedTarget(existing, container, delegatedContainer, { anyBlock });
      if (container === 'trust-sources' && this.isProviderActor(webId) && this.isDefaultBlueskyTrustSource(existing)) {
        throw new MoleculerError(
          'The default Bluesky moderation trust source is immutable and cannot be removed',
          403,
          'TRUST_SOURCE_IMMUTABLE'
        );
      }

      const dataset = getDatasetFromUri(webId);
      await ctx.call('ldp.resource.delete', { resourceUri, webId }, { meta: { dataset } });

      // ActivityPub Undo, ATProto record delete, block-list unsubscribe: after the answer, in order per subject.
      // A removal narrowed to an app's kind of entry (delegatedContainer) without anyBlock is only ever of a
      // settings-only entry (assertDelegatedTarget) and sends nothing on either protocol: no Undo, no ATProto block
      // or listblock record deleted. With write:blocks (anyBlock) it is the owner's own removal. A settings-only
      // entry sends nothing either way (shouldSyncBlockEntry).
      if (container === 'blocks') await this.dropAtprotoRelations(ctx, webId, existing);
      if (container === 'blocks' && (delegatedContainer === undefined || anyBlock)) {
        this.scheduleBlockSync(ctx, webId, existing, 'unblock');
      }
      if (container === 'trust-sources' && this.isAtprotoLabelerSource(existing)) {
        await this.pushLabelersToPreferences(ctx, webId);
      }
      if (container === 'filters' || (container === 'preferences' && existing?.category === FILTER_SHARING_CATEGORY)) {
        await this.pushMutedWordsToPreferences(ctx, webId);
      }

      return { deleted: true };
    },

    /**
     * A block added to (removed from) the dashboard "blocks" list takes effect on its protocol:
     *  - an ActivityPub subject: the Block (its Undo) goes out through the owner's outbox
     *    (activitypub.block-enforcement);
     *  - an ATProto subject: an app.bsky.graph.block record is written to (deleted from) the owner's own repo
     *    (atproto.block-enforcement);
     *  - a Bluesky block list (subjectProtocol "atproto-list"): the listblock record is written when the entry is
     *    made (subscribeBlockListEntry, its refusal is the API's answer) and deleted here when it is removed.
     * When the subject has a verifiably linked account on the other protocol (both sides name each other), the
     * block applies to that account too: its Settings entry is added (removed) and its protocol's block sent.
     * Entries an app made with write:moderation alone (enforcement "settings-only") are left as they are, on either
     * protocol. An app's block made with write:blocks is not settings-only: it takes effect like the owner's.
     * A private entry publishes nothing, but is enforced here (syncPrivateBlock).
     *
     * Off the request path: resolving a handle or reading the actor document can take seconds, so the entry is
     * stored and answered at once and the sync runs after it, logged. Syncs for the same owner and subject run
     * one after the other on this node, so an unblock never overtakes its block.
     */
    scheduleBlockSync(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      entry: SettingsEntry,
      direction: BlockDirection
    ) {
      if (!this.isEnforcedBlockEntry(entry)) return null;
      if (!this._blockSyncChains) this._blockSyncChains = new Map();
      // Keyed by the subject as typed (normalised as blockSubjectKeys does): an entry has it from the start
      // (subjectActorUri and subjectDid only once its block ran).
      const key = `${webId}\n${normalizeBlockSubject(entry.subjectCanonicalId)}`;
      const previous = this._blockSyncChains.get(key) || Promise.resolve();
      // An unblock is a change of the Pod's own from the still-listed check to the record delete and for a while
      // after: a repo sync or a notice meanwhile must not bring the removed entry back (see isOwnRepoBlockEcho).
      const family = this.blockEntryFamily(entry);
      const subject =
        direction !== 'unblock' || this.isPrivateBlock(entry)
          ? null
          : family === 'atproto'
            ? { did: atprotoEntryDid(entry) }
            : family === 'atproto-list'
              ? { listUri: this.listBlockEntryUri(entry) }
              : null;
      const run = previous.then(() =>
        subject
          ? this.withOwnRepoBlockChange(ctx, webId, subject, 'unblock', () =>
              this.syncBlockEntry(ctx, webId, entry, direction)
            )
          : this.syncBlockEntry(ctx, webId, entry, direction)
      );
      // An unblock queued here for this entry: a block of it that ran first leaves the undoing to it.
      const removedUri = direction === 'unblock' ? entry['@id'] || entry.id : null;
      if (removedUri) {
        if (!this._queuedUnblocks) this._queuedUnblocks = new Set();
        this._queuedUnblocks.add(removedUri);
      }
      const tracked = run.finally(() => {
        if (removedUri) this._queuedUnblocks!.delete(removedUri);
        if (this._blockSyncChains!.get(key) === tracked) this._blockSyncChains!.delete(key);
      });
      this._blockSyncChains.set(key, tracked);
      return tracked;
    },

    /**
     * Drop the owner's cached ATProto relationships as soon as an ATProto blocks entry is stored or removed, so
     * the Pod's check reads Settings again at once, even when the repo write that follows fails or is late.
     * Best effort: the cache also expires on its own.
     */
    async dropAtprotoRelations(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      entry: SettingsEntry
    ) {
      // An app's settings-only entry never counts for the check (settingsListsDid), so nothing to drop.
      if (this.isSettingsOnlyBlock(entry)) return;
      if (isAtprotoListProtocol(entry?.subjectProtocol) || isActivityPubListProtocol(entry?.subjectProtocol)) {
        try {
          await ctx.call('blocked-list-members.forget', { ownerUri: webId });
          await ctx.call('atproto.block-enforcement.invalidate', { ownerUri: webId });
        } catch (error) {
          this.logger.warn('[user-settings-api] could not drop the kept members of blocked lists', {
            webId,
            error: error instanceof Error ? error.message : String(error)
          });
        }
        return;
      }
      if (!this.isEnforcedBlockEntry(entry)) return;
      const family = this.blockEntryFamily(entry);
      if (family !== 'atproto') return;
      try {
        await ctx.call('atproto.block-enforcement.invalidate', { ownerUri: webId });
      } catch (error) {
        this.logger.warn('[user-settings-api] could not drop cached ATProto relationships', {
          webId,
          error: error instanceof Error ? error.message : String(error)
        });
      }
    },

    /** Wait for the block syncs scheduled on this node (tests, shutdown). */
    async flushBlockSyncs(this: UserSettingsApiServiceThis) {
      while (this._blockSyncChains && this._blockSyncChains.size > 0) {
        // eslint-disable-next-line no-await-in-loop
        await Promise.allSettled([...this._blockSyncChains.values()]);
      }
    },

    /** 'ap', 'atproto' (one account), 'atproto-list' (a Bluesky block list) or null (no protocol of ours). */
    blockEntryFamily(this: UserSettingsApiServiceThis, entry: SettingsEntry | null | undefined) {
      if (isAtprotoListProtocol(entry?.subjectProtocol)) return 'atproto-list';
      return protocolFamily(entry?.subjectProtocol);
    },

    /** Is this entry a block the Pod enforces, published or private? Not when it is settings-only. */
    isEnforcedBlockEntry(this: UserSettingsApiServiceThis, entry: SettingsEntry | null | undefined) {
      const subjectCanonicalId = typeof entry?.subjectCanonicalId === 'string' ? entry.subjectCanonicalId.trim() : '';
      return Boolean(subjectCanonicalId) && Boolean(this.blockEntryFamily(entry)) && !this.isSettingsOnlyBlock(entry);
    },

    /** Does this entry act on its protocol (a Block, a record, a subscription)? Not when settings-only or private. */
    shouldSyncBlockEntry(this: UserSettingsApiServiceThis, entry: SettingsEntry | null | undefined) {
      return this.isEnforcedBlockEntry(entry) && !this.isPrivateBlock(entry);
    },

    /**
     * Apply (or lift) a private block here, on both of the subject's accounts, publishing nothing. An ActivityPub
     * subject is resolved to its actor, which is what the check reads (activitypub.block-enforcement), and the
     * follows between the two are cut: the owner's own ends as any unfollow does. An ATProto handle is resolved to
     * its DID (atproto.block-enforcement reads the entry itself).
     */
    async syncPrivateBlock(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      entry: SettingsEntry,
      family: BlockFamily,
      direction: BlockDirection,
      { followLink = true }: { followLink?: boolean } = {}
    ): Promise<BlockSyncResult | null> {
      let subject = entry;
      if (direction === 'block') {
        if (family === 'ap') {
          const known = typeof entry.subjectActorUri === 'string' ? entry.subjectActorUri.trim() : '';
          const resolved = known
            ? { actorUri: known }
            : await ctx.call<{ actorUri?: string } | null>('activitypub.block-enforcement.resolveSubject', {
                subject: entry.subjectCanonicalId!.trim()
              });
          if (!resolved?.actorUri) {
            this.logger.warn('[user-settings] could not resolve the actor of a private block');
            return null;
          }
          subject = { ...entry, subjectActorUri: resolved.actorUri };
          await this.storeResolvedBlockSubject(ctx, webId, entry, family, { actorUri: resolved.actorUri });
        } else if (!atprotoEntryDid(entry)) {
          const did = await this.resolveEntrySubjectDid(ctx, webId, entry);
          if (did) subject = { ...entry, subjectDid: did };
        }
        // Removed meanwhile, its unblock run on another node: nothing more to apply.
        if (await this.isBlockEntryRemovedElsewhere(ctx, webId, entry)) return null;
      }
      if (family === 'ap') {
        await ctx.call('activitypub.block-enforcement.applyPrivateBlock', {
          ownerUri: webId,
          direction,
          ...(subject.subjectActorUri ? { actorUri: subject.subjectActorUri } : {})
        });
      } else {
        await this.dropAtprotoRelations(ctx, webId, subject);
      }
      if (!followLink) return null;

      const counterpart = await this.linkedBlockCounterpart(ctx, subject, family, direction);
      if (!counterpart) return null;
      const linkedFamily = this.blockEntryFamily(counterpart) as BlockFamily;
      const keys = this.blockSubjectKeys(counterpart);
      const enforced = (await this.listByContainer(ctx, webId, 'blocks', { skipAtprotoMirror: true })).filter(
        item =>
          this.isEnforcedBlockEntry(item) &&
          this.blockEntryFamily(item) === linkedFamily &&
          [...this.blockSubjectKeys(item)].some(key => keys.has(key))
      );
      const linked = { ...counterpart, enforcement: BLOCK_ENFORCEMENT_PRIVATE };
      if (direction === 'block') {
        if (enforced.length > 0) return null;
        const id = await this.createSettingsResource(ctx, webId, 'blocks', linked);
        return this.syncPrivateBlock(ctx, webId, { ...linked, id }, linkedFamily, direction, { followLink: false });
      }
      const dataset = getDatasetFromUri(webId);
      for (const item of enforced.filter(candidate => this.isPrivateBlock(candidate))) {
        const resourceUri = item['@id'] || item.id;
        if (resourceUri) await ctx.call('ldp.resource.delete', { resourceUri, webId }, { meta: { dataset } });
      }
      return this.syncPrivateBlock(ctx, webId, linked, linkedFamily, direction, { followLink: false });
    },

    /** Never throws: the settings entry is kept whatever happens; a failure is logged. */
    async syncBlockEntry(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      entry: SettingsEntry,
      direction: BlockDirection
    ) {
      if (!this.isEnforcedBlockEntry(entry)) return null;
      const family = this.blockEntryFamily(entry);
      try {
        if (this.isPrivateBlock(entry)) {
          if (family === 'atproto-list' || !isBlockEnforcementEnabled()) return null;
          // Another private entry for the same subject keeps the block, on the linked account too.
          if (direction === 'unblock' && (await this.isBlockSubjectStillListed(ctx, webId, entry))) return null;
          return await this.syncPrivateBlock(ctx, webId, entry, family, direction);
        }
        if (family === 'atproto-list') {
          return direction === 'unblock' ? await this.unsubscribeBlockListEntry(ctx, webId, entry) : null;
        }
        // Another entry for the same subject keeps the block.
        if (direction === 'unblock' && (await this.isBlockSubjectStillListed(ctx, webId, entry))) {
          return { sent: 0, reason: 'still-listed' };
        }
        let subject = entry;
        if (family === 'atproto' && direction === 'block' && !atprotoEntryDid(entry) && isBlockEnforcementEnabled()) {
          // A handle: name the account by its DID on the entry before the record is written, so the notice of the
          // new record finds this entry.
          const did = await this.resolveEntrySubjectDid(ctx, webId, entry);
          if (did) subject = { ...entry, subjectDid: did };
        }
        const result = await this.sendBlockForEntry(ctx, webId, subject, family, direction);
        if (direction === 'block' && (await this.isBlockEntryRemovedElsewhere(ctx, webId, entry))) {
          // Removed while this block was sent, its unblock run on another node: that one may have run first and
          // undone nothing, so the block is undone here (and no linked account is blocked).
          if (await this.isBlockSubjectStillListed(ctx, webId, subject)) return result;
          const resolved = { ...subject, ...(result?.actorUri ? { subjectActorUri: result.actorUri } : {}) };
          const did = family === 'atproto' ? atprotoEntryDid(resolved) : null;
          const undo = () => this.sendBlockForEntry(ctx, webId, resolved, family, 'unblock');
          const undone = did ? await this.withOwnRepoBlockChange(ctx, webId, { did }, 'unblock', undo) : await undo();
          return { ...(result || {}), undone };
        }
        if (direction === 'block') await this.storeResolvedBlockSubject(ctx, webId, subject, family, result);
        let linked = null;
        try {
          linked = await this.applyLinkedBlock(ctx, webId, subject, family, direction, result);
        } catch (error) {
          this.logger.warn(
            '[user-settings] could not apply the %s to a linked account: %s',
            direction,
            (error as Error).message
          );
        }
        return linked ? { ...(result || {}), linked } : result;
      } catch (error) {
        this.logger.warn(
          '[user-settings] could not apply the %s for a blocks entry: %s',
          direction,
          (error as Error).message
        );
        return null;
      }
    },

    /** Is this entry gone from Settings, with no unblock of it queued on this node? False when not known. */
    async isBlockEntryRemovedElsewhere(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      entry: SettingsEntry
    ) {
      const resourceUri = entry?.['@id'] || entry?.id;
      if (!resourceUri || this._queuedUnblocks?.has(resourceUri)) return false;
      try {
        return !(await ctx.call<SettingsEntry>('ldp.resource.get', {
          resourceUri,
          webId,
          accept: JSON_LD,
          jsonContext: CONTEXT
        }));
      } catch (error) {
        return (error as ErrorFields | null)?.code === 404 || (error as ErrorFields | null)?.type === 'NOT_FOUND';
      }
    },

    /** Keep what the block was resolved to (actor URI, DID) on the entry, for its unblock and duplicate checks. */
    async storeResolvedBlockSubject(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      entry: SettingsEntry,
      family: BlockFamily,
      result: BlockSyncResult | null | undefined
    ) {
      if (family === 'ap') {
        const known = typeof entry.subjectActorUri === 'string' ? entry.subjectActorUri.trim() : '';
        if (result?.actorUri && result.actorUri !== known) {
          await this.storeBlockSubjectFields(ctx, webId, entry, 'blocks', { subjectActorUri: result.actorUri });
        }
      } else if (family === 'atproto' && !atprotoEntryDid(entry) && isDid(result?.subjectDid)) {
        await this.storeBlockSubjectFields(ctx, webId, entry, 'blocks', { subjectDid: result.subjectDid });
      }
    },

    /**
     * Set server-resolved subject fields (subjectActorUri, subjectDid) on a stored entry, from its current state.
     * Returns false when the entry is gone (its unblock follows in the same chain) or would not validate.
     */
    async storeBlockSubjectFields(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      entry: SettingsEntry,
      container: string,
      fields: JsonObject
    ) {
      const resourceUri = entry?.['@id'] || entry?.id;
      if (!resourceUri) return false;
      let current;
      try {
        current = await ctx.call<SettingsEntry>('ldp.resource.get', {
          resourceUri,
          webId,
          accept: JSON_LD,
          jsonContext: CONTEXT
        });
      } catch {
        return false;
      }
      const { data: next, error } = prepareForContainer(container, {
        ...current,
        ...fields,
        updatedAt: new Date().toISOString()
      });
      if (error) return false;
      await ctx.call('ldp.resource.put', { resourceUri, resource: next, contentType: JSON_LD, webId });
      return true;
    },

    /**
     * The keys an entry is known by, one set for every protocol; two entries block the same subject when their
     * sets meet. Each key starts with its protocol family, so entries of different protocols never match. Only
     * what is case-insensitive is folded (normalizeBlockSubject, canonicalDid): the scheme and host of a URI,
     * never its path (/users/Alice and /users/alice can be two actors, and removing one must still send its
     * Undo); a handle; a DID by its method's rules.
     *  - ActivityPub: the resolved actor (subjectActorUri) and the subject as typed, both normalised, and the typed
     *    subject as an actor when it is a URI;
     *  - ATProto: the DID (subjectDid, or the subject when it is one) and the subject as typed (normalised: no
     *    at://, no leading @, a handle in lower case);
     *  - a Bluesky block list: its at:// list URI, or the subject as typed (normalised) when it is not one.
     */
    blockSubjectKeys(this: UserSettingsApiServiceThis, entry: SettingsEntry) {
      const family = this.blockEntryFamily(entry);
      const keys = new Set<string>();
      if (!family) return keys;
      const typed = String(entry?.subjectCanonicalId || '').trim();
      if (family === 'atproto') {
        const did = atprotoEntryDid(entry);
        if (did) keys.add(`atproto:did:${did}`);
        const subject = normalizeAtSubject(typed);
        if (subject) keys.add(isDid(subject) ? `atproto:did:${subject}` : `atproto:subject:${subject}`);
        return keys;
      }
      if (family === 'atproto-list') {
        const listUri = listUriOf(typed);
        if (listUri) keys.add(`atproto-list:${listUri}`);
        else if (typed) keys.add(`atproto-list:subject:${normalizeBlockSubject(typed)}`);
        return keys;
      }
      const actorUri = normalizeBlockSubject(entry?.subjectActorUri);
      if (/^https?:\/\//iu.test(actorUri)) keys.add(`ap:actor:${actorUri}`);
      const subject = normalizeBlockSubject(typed);
      if (subject) {
        keys.add(`ap:subject:${subject}`);
        if (/^https?:\/\//iu.test(subject)) keys.add(`ap:actor:${subject}`);
      }
      return keys;
    },

    /**
     * Does another entry of the same reach (both published, or both private; never settings-only) still block what
     * `entry` blocked? Then its Undo, record delete or list unsubscribe is not sent. A private entry does not keep a
     * published block: that one is taken back, and the private one goes on being enforced here. Any protocol.
     */
    async isBlockSubjectStillListed(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      entry: SettingsEntry
    ) {
      const keys = this.blockSubjectKeys(entry);
      if (keys.size === 0) return false;
      const family = this.blockEntryFamily(entry);
      const removedUri = entry?.['@id'] || entry?.id;
      const remaining = await this.listByContainer(ctx, webId, 'blocks', { skipAtprotoMirror: true });
      return (remaining || []).some(item => {
        if (!this.isEnforcedBlockEntry(item) || this.blockEntryFamily(item) !== family) return false;
        if (this.isPrivateBlock(item) !== this.isPrivateBlock(entry)) return false;
        const itemUri = item?.['@id'] || item?.id;
        if (removedUri && itemUri === removedUri) return false;
        return [...this.blockSubjectKeys(item)].some(key => keys.has(key));
      });
    },

    /**
     * The app-facing endpoints (/apps/moderation/...) change one kind of entry each, and say which with
     * delegatedContainer: the resource must be of that kind, so that a filters endpoint cannot remove or change
     * a block, say. A blocks entry is open to them only when an app made it (enforcement "settings-only"), and
     * removing it sends no Undo: write:moderation never federates a Block or its Undo. anyBlock (write:blocks,
     * set by the server, never from a request) opens every block. Without delegatedContainer (the owner's own
     * /settings routes) nothing changes; with it, a caller can only narrow what the action may touch.
     */
    assertDelegatedTarget(
      this: UserSettingsApiServiceThis,
      existing: SettingsEntry,
      container: string | undefined,
      delegatedContainer: string | undefined,
      { anyBlock = false }: { anyBlock?: boolean } = {}
    ) {
      if (delegatedContainer === undefined) return;
      if (!container || container !== delegatedContainer) {
        throw new MoleculerError('This endpoint cannot change that resource', 403, 'RESOURCE_TYPE_MISMATCH');
      }
      if (container === 'preferences') this.assertNotLabelPreferences(existing?.category);
      if (container === 'blocks' && !anyBlock && !this.isSettingsOnlyBlock(existing)) {
        throw new MoleculerError('Only a block an app made can be changed by an app', 403, 'BLOCK_NOT_APP_MANAGED');
      }
    },

    isSettingsOnlyBlock(this: UserSettingsApiServiceThis, entry: SettingsEntry | null | undefined) {
      return String(entry?.enforcement || '').trim() === BLOCK_ENFORCEMENT_SETTINGS_ONLY;
    },

    isPrivateBlock(this: UserSettingsApiServiceThis, entry: SettingsEntry | null | undefined) {
      return String(entry?.enforcement || '').trim() === BLOCK_ENFORCEMENT_PRIVATE;
    },

    /** An entry with no Block, block record or listblock record of its own, whatever the repo or an app says. */
    isUnpublishedBlock(this: UserSettingsApiServiceThis, entry: SettingsEntry | null | undefined) {
      return this.isSettingsOnlyBlock(entry) || this.isPrivateBlock(entry);
    },

    async sendBlockForEntry(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      entry: SettingsEntry,
      family: BlockFamily,
      direction: BlockDirection
    ) {
      const action = direction === 'unblock' ? 'unblockFromSettings' : 'blockFromSettings';
      if (family === 'ap') {
        const subjectActorUri = typeof entry.subjectActorUri === 'string' ? entry.subjectActorUri.trim() : '';
        return ctx.call<BlockSyncResult | null>(`activitypub.block-enforcement.${action}`, {
          ownerUri: webId,
          subjectCanonicalId: entry.subjectCanonicalId!.trim(),
          subjectProtocol: entry.subjectProtocol,
          ...(subjectActorUri ? { subjectActorUri } : {})
        });
      }
      const did = atprotoEntryDid(entry);
      // A record written for a Settings entry is remembered (on every node) while the write runs and for a while
      // after, so that its notice is not taken for a block made elsewhere: see applyRepoBlockChange. A handle the
      // Pod could not resolve beforehand is not: its DID is known only once the record is written (if that entry
      // is removed meanwhile, its unblock names the handle and still deletes the record).
      // (An unblock is tracked by its caller: scheduleBlockSync, applyLinkedBlock.)
      const send = () =>
        ctx.call<BlockSyncResult | null>(`atproto.block-enforcement.${action}`, {
          ownerUri: webId,
          subjectCanonicalId: did || entry.subjectCanonicalId!.trim(),
          subjectProtocol: entry.subjectProtocol
        });
      return direction === 'block' && did ? this.withOwnRepoBlockChange(ctx, webId, { did }, 'block', send) : send();
    },

    /**
     * Run change (a write, kind "block", or delete, kind "unblock", of the owner's block record of subject { did } or
     * block-list subscription { listUri }, done for Settings) as a change of the Pod's own, known on every node while
     * it runs and for a while after it returned. Untracked when the subject names neither.
     */
    async withOwnRepoBlockChange<R extends BlockSyncResult | null | undefined>(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      subject: OwnRepoSubject,
      kind: BlockDirection,
      change: () => Promise<R>
    ) {
      const write = { webId, ...subject, kind, writeId: ulid().toLowerCase() };
      if (!this.ownRepoChangeKey(write)) return change();
      await this.announceOwnRepoBlockWrite(ctx, { ...write, state: 'pending' });
      let result;
      try {
        result = await change();
        return result;
      } finally {
        await this.announceOwnRepoBlockWrite(ctx, { ...write, state: 'done', rkey: rkeyOf(result?.uri) });
      }
    },

    /** The key of an own change: owner and DID, or owner and list URI; null when it names neither. */
    ownRepoChangeKey(this: UserSettingsApiServiceThis, { webId, did, listUri }: OwnRepoWriteNotice = {}) {
      if (typeof webId !== 'string' || !webId || webId.length > 2048) return null;
      const subject = didOf(did) || (listUriOf(listUri) && `list:${listUriOf(listUri)}`);
      return subject ? `${webId}\n${subject}` : null;
    },

    /** Note a block-record write of this node, here and (by an event) on the other nodes. Never throws. */
    async announceOwnRepoBlockWrite(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      write: OwnRepoWriteNotice
    ) {
      this.noteOwnRepoBlockWrite(write);
      try {
        if (typeof ctx?.broadcast === 'function') await ctx.broadcast(ATPROTO_OWN_WRITE_EVENT, write);
        else if (this.broker?.broadcast) await this.broker.broadcast(ATPROTO_OWN_WRITE_EVENT, write);
      } catch (error) {
        this.logger.warn(
          '[user-settings] could not tell the other nodes of an ATProto block write: %s',
          (error as Error).message
        );
      }
    },

    /**
     * Remember a block record (or list subscription) the Pod writes or deletes (kind "block" or "unblock") for a
     * Settings entry, running (state "pending") or returned ("done", with the record key of a write when known),
     * keyed by owner and DID (or list URI). A write only moves from pending to done, whatever order the
     * local note and the event arrive in. Expired writes are dropped as new ones come; the map is capped.
     */
    noteOwnRepoBlockWrite(
      this: UserSettingsApiServiceThis,
      { webId, did, listUri, kind, writeId, state, rkey }: OwnRepoWriteNotice = {}
    ) {
      const key = this.ownRepoChangeKey({ webId, did, listUri });
      if (!key || typeof writeId !== 'string' || !writeId || writeId.length > 64) return;
      if (state !== 'pending' && state !== 'done') return;
      if (!this._ownRepoBlockWrites) this._ownRepoBlockWrites = new Map();
      const now = Date.now();
      for (const [key, writes] of this._ownRepoBlockWrites) {
        for (const [id, write] of writes) if (write.until <= now) writes.delete(id);
        if (writes.size === 0) this._ownRepoBlockWrites.delete(key);
      }
      const writes = this._ownRepoBlockWrites.get(key) || new Map();
      const known = writes.get(writeId);
      if (known?.done && state === 'pending') return;
      writes.set(writeId, {
        kind: kind === 'unblock' ? 'unblock' : 'block',
        done: state === 'done',
        rkey: (typeof rkey === 'string' && rkey.length <= 512 && rkey) || known?.rkey || null,
        until: now + (state === 'done' ? ATPROTO_OWN_WRITE_GRACE_MS : ATPROTO_OWN_WRITE_PENDING_MAX_MS)
      });
      while (writes.size > ATPROTO_OWN_WRITES_PER_SUBJECT_MAX) writes.delete(writes.keys().next().value!);
      this._ownRepoBlockWrites.delete(key);
      this._ownRepoBlockWrites.set(key, writes);
      while (this._ownRepoBlockWrites.size > ATPROTO_OWN_WRITES_MAX) {
        this._ownRepoBlockWrites.delete(this._ownRepoBlockWrites.keys().next().value!);
      }
    },

    /**
     * Is a block.created notice for (owner, DID) the echo of a record the Pod wrote for a Settings entry? Yes while
     * such a write runs; after it returned (for the grace period), when the notice's record key is that write's,
     * or when either key is unknown (a block made meanwhile in an ATProto app is then mirrored by the next sync
     * with the repo, reconcileRepoBlocks, rather than now).
     */
    isOwnRepoBlockEcho(
      this: UserSettingsApiServiceThis,
      webId: string,
      did: string | null,
      rkey: string | null | undefined,
      subject: OwnRepoSubject = { did }
    ) {
      return this.liveOwnRepoChanges(webId, subject).some(
        write => write.kind === 'block' && (!write.done || !rkey || !write.rkey || write.rkey === rkey)
      );
    },

    /**
     * For a repo sync, whose view of the repo may predate a change of the Pod's own: is a record of this subject the
     * echo of a Settings write, or one a Settings unblock deletes (or just deleted)? It then gets no entry.
     */
    isOwnRepoChange(this: UserSettingsApiServiceThis, webId: string, subject: OwnRepoSubject, rkey?: string | null) {
      return this.isOwnRepoBlockEcho(webId, null, rkey, subject) || this.isOwnRepoUnblock(webId, subject);
    },

    /**
     * Does a Settings unblock of this subject ({ did } or { listUri }) run, or did one just run? Then the repo's
     * view of it is the Pod's own doing: a notice of its deletion is an echo, and a repo sync writes no record for it.
     */
    isOwnRepoUnblock(this: UserSettingsApiServiceThis, webId: string, subject: OwnRepoSubject) {
      return this.liveOwnRepoChanges(webId, subject).some(write => write.kind === 'unblock');
    },

    liveOwnRepoChanges(this: UserSettingsApiServiceThis, webId: string, subject: OwnRepoSubject) {
      const key = this.ownRepoChangeKey({ webId, ...subject });
      const writes = key && this._ownRepoBlockWrites && this._ownRepoBlockWrites.get(key);
      const now = Date.now();
      return writes ? [...writes.values()].filter(write => write.until > now) : [];
    },

    /**
     * One block, both accounts: when the subject's account on the other protocol is verifiably the same person,
     * block (unblock) it too, with its own Settings entry. The link is checked again when blocking.
     */
    async applyLinkedBlock(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      entry: SettingsEntry,
      family: BlockFamily,
      direction: BlockDirection,
      sent: BlockSyncResult | null | undefined
    ) {
      if (!isBlockEnforcementEnabled()) return null;
      const actorUri =
        family === 'ap'
          ? [sent?.actorUri, entry.subjectActorUri].find(uri => typeof uri === 'string' && /^https?:\/\//iu.test(uri))
          : undefined;
      const counterpart = await this.linkedBlockCounterpart(ctx, entry, family, direction, actorUri);
      if (!counterpart) return null;
      const protocol = counterpart.subjectProtocol as BlockFamily;
      const keys = this.blockSubjectKeys(counterpart);
      const entries = (await this.listByContainer(ctx, webId, 'blocks', { skipAtprotoMirror: true })).filter(
        item =>
          this.shouldSyncBlockEntry(item) &&
          this.blockEntryFamily(item) === protocol &&
          [...this.blockSubjectKeys(item)].some(key => keys.has(key))
      );

      if (direction === 'block') {
        if (entries.length === 0) await this.createSettingsResource(ctx, webId, 'blocks', counterpart);
        const result = await this.sendBlockForEntry(ctx, webId, counterpart, protocol, direction);
        return { protocol: protocol, subjectCanonicalId: counterpart.subjectCanonicalId, result };
      }
      const unblock = async () => {
        const dataset = getDatasetFromUri(webId);
        for (const item of entries) {
          const resourceUri = item?.['@id'] || item?.id;
          if (resourceUri) await ctx.call('ldp.resource.delete', { resourceUri, webId }, { meta: { dataset } });
        }
        return this.sendBlockForEntry(ctx, webId, counterpart, protocol, direction);
      };
      // An ATProto counterpart's removal is tracked as scheduleBlockSync tracks an unblock.
      const result =
        protocol === 'atproto'
          ? await this.withOwnRepoBlockChange(ctx, webId, { did: counterpart.subjectDid }, 'unblock', unblock)
          : await unblock();
      return { protocol: protocol, subjectCanonicalId: counterpart.subjectCanonicalId, result };
    },

    /** The subject's account on the other protocol, when verifiably the same person's, as a blocks entry names it. */
    async linkedBlockCounterpart(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      entry: SettingsEntry,
      family: BlockFamily,
      direction: BlockDirection,
      actorUri: string | undefined = entry.subjectActorUri
    ) {
      const link = await ctx.call<LinkedSubject | null>('atproto.block-enforcement.findLinkedSubject', {
        subjectCanonicalId:
          family === 'atproto' ? atprotoEntryDid(entry) || entry.subjectCanonicalId : entry.subjectCanonicalId,
        subjectProtocol: family,
        ...(actorUri ? { subjectActorUri: actorUri } : {}),
        fresh: direction === 'block'
      });
      if (!link || !link.subjectCanonicalId || (link.protocol !== 'ap' && link.protocol !== 'atproto')) return null;

      return {
        subjectCanonicalId: link.subjectCanonicalId,
        subjectProtocol: link.protocol === 'ap' ? 'ap' : 'atproto',
        // Both verified by the link check: the actor's own id, the DID its document names.
        ...(link.protocol === 'ap' && typeof link.actorUri === 'string' ? { subjectActorUri: link.actorUri } : {}),
        ...(link.protocol === 'atproto' && isDid(link.did) ? { subjectDid: link.did } : {})
      };
    },

    isExternalAtprotoBinding(this: UserSettingsApiServiceThis, binding: IdentityBinding | null | undefined) {
      return binding?.atprotoManaged === false || binding?.atprotoSource === 'external';
    },

    /** The list URI of a Settings block-list entry, or null. */
    listBlockEntryUri(this: UserSettingsApiServiceThis, entry: SettingsEntry | null | undefined) {
      if (!entry || !isAtprotoListProtocol(entry.subjectProtocol)) return null;
      return listUriOf(entry.subjectCanonicalId);
    },

    /**
     * A new Settings block-list entry: write the listblock record (the sidecar resolves a bsky.app link or a handle
     * URI and refuses anything but a moderation list), then name the list by its at:// URI on the entry. Returns the
     * existing entry when the list is already in Settings (one entry per list). A refusal is the API's answer.
     */
    /** A request's body as the list routes take it: `data` when the client wraps it (as Settings does), else as is. */
    listRequestBody(this: UserSettingsApiServiceThis, params: UserSettingsParams | null | undefined): JsonObject {
      const data = params?.data;
      if (data && typeof data === 'object' && !Array.isArray(data)) return data as JsonObject;
      return (params || {}) as JsonObject;
    },

    /** Only these fields of a request go on to moderation-lists (which refuses any other: a typo is not dropped). */
    listRequestFields(this: UserSettingsApiServiceThis, params: UserSettingsParams, fields: string[]) {
      const body = this.listRequestBody(params);
      const out: JsonObject = {};
      for (const field of fields) {
        if (Object.prototype.hasOwnProperty.call(body, field)) out[field] = body[field];
      }
      return out;
    },

    listInputError(this: UserSettingsApiServiceThis, error: unknown) {
      if (error instanceof ModerationListInputError) {
        return new MoleculerError(error.message, 400, 'VALIDATION_ERROR', { field: error.field });
      }
      return error;
    },

    /** A moderation-lists action, run as the owner an app acts for (or the signed-in owner). */
    callModerationLists(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      delegated: DelegatedAccess,
      action: string,
      params: JsonObject
    ) {
      return ctx.call(`moderation-lists.${action}`, params, { meta: { webId: delegated.ownerWebId } });
    },

    /** A custom-feeds action, run as the owner, for a caller that holds one of these permissions. */
    async callOwnFeeds(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      permissions: string[],
      action: string,
      params: JsonObject
    ) {
      const { ownerWebId } = await this.requireDelegatedModerationAccess(ctx, permissions);
      // Otherwise an app could see any picture of the owner's by putting it on a feed.
      for (const picture of [params.avatar, params.banner]) {
        if (picture) await readableOwnFile(ctx, picture, ownerWebId);
      }
      return ctx.call(`custom-feeds.${action}`, params, { meta: { webId: ownerWebId } });
    },

    /** Whether a subscription entry names this list (as typed, or in its canonical form). */
    subscriptionNames(this: UserSettingsApiServiceThis, entry: SettingsEntry, list: string) {
      const named = String(entry?.subjectCanonicalId || '').trim();
      if (!named) return false;
      const typed = list.trim();
      if (named === typed) return true;
      if (isAtprotoListProtocol(entry.subjectProtocol)) {
        const listUri = listUriOf(typed);
        return Boolean(listUri) && listUriOf(named) === listUri;
      }
      return sameIri(named, typed);
    },

    /** A subscription entry as the subscription routes answer it. */
    subscriptionView(this: UserSettingsApiServiceThis, entry: SettingsEntry, container: string) {
      return {
        resourceUri: entry['@id'] || entry.id || null,
        as: container === 'mutes' ? 'mute' : 'block',
        list: entry.subjectCanonicalId || null,
        protocol: String(entry.subjectProtocol || '')
          .trim()
          .toLowerCase(),
        name: typeof entry.name === 'string' ? entry.name : null,
        // Blocks only: an entry with no listblock record (settings-only, or private) says so.
        ...(container === 'blocks' && this.isUnpublishedBlock(entry) ? { enforcement: entry.enforcement } : {}),
        createdAt: entry.createdAt || null
      };
    },

    async listSubscriptionEntries(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      containers: readonly ('mutes' | 'blocks')[] = ['mutes', 'blocks']
    ) {
      const out = [];
      for (const container of containers) {
        const entries = await this.listByContainer(ctx, webId, container, { skipAtprotoMirror: true });
        for (const entry of entries) {
          if (isListSubscriptionProtocol(entry?.subjectProtocol)) out.push(this.subscriptionView(entry, container));
        }
      }
      return out;
    },

    /**
     * A Settings mute or block that subscribes to a list, before it is stored: an ActivityPub list (either use) or
     * a Bluesky list as a mute (a Bluesky block list goes through subscribeBlockListEntry, which writes its
     * listblock record). The list is checked (moderation-lists.resolveSubscription: a Bluesky list must be a
     * moderation list, an ActivityPub one a Collection, a list here one of its moderation lists), named by its
     * canonical address and given its name; one entry per list and use: an existing one is answered instead.
     */
    async prepareListSubscriptionEntry(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      container: string,
      data: SettingsEntry
    ) {
      const protocol: ListSubscriptionProtocol = isActivityPubListProtocol(data.subjectProtocol)
        ? 'activitypub-list'
        : ATPROTO_LIST_PROTOCOL;
      const resolved = await ctx.call<{ listUri?: string; name?: string | null }>(
        'moderation-lists.resolveSubscription',
        { ownerWebId: webId, protocol, uri: String(data.subjectCanonicalId || '').trim() }
      );
      if (!resolved?.listUri) throw new MoleculerError('The list could not be read', 502, 'LIST_UNAVAILABLE');
      data.subjectCanonicalId = resolved.listUri;
      data.subjectProtocol = protocol;
      if (!data.name && typeof resolved.name === 'string' && resolved.name) data.name = resolved.name.slice(0, 200);
      const entries = await this.listByContainer(ctx, webId, container, { skipAtprotoMirror: true });
      const settingsOnly = container === 'blocks' && this.isSettingsOnlyBlock(data);
      return (
        entries.find(
          entry =>
            String(entry?.subjectProtocol || '')
              .trim()
              .toLowerCase() === protocol &&
            this.subscriptionNames(entry, resolved.listUri!) &&
            (container !== 'blocks' || settingsOnly || !this.isSettingsOnlyBlock(entry))
        ) || null
      );
    },

    async subscribeBlockListEntry(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      data: SettingsEntry
    ) {
      const requested = String(data.subjectCanonicalId || '').trim();
      const settingsOnly = this.isSettingsOnlyBlock(data);
      let result = null;
      // An app's entry (settings-only) writes no listblock record: it is kept as typed, by its at:// URI when it is
      // one.
      if (!settingsOnly) {
        try {
          result = await ctx.call<BlockSyncResult | null>('atproto.block-enforcement.subscribeListFromSettings', {
            ownerUri: webId,
            list: requested
          });
        } catch (error) {
          const status = Number((error as ErrorFields | null)?.status || (error as ErrorFields | null)?.code) || 502;
          throw new MoleculerError(
            (error as ErrorFields | null)?.message || 'Could not subscribe to the block list',
            status >= 400 && status < 600 ? status : 502,
            typeof (error as ErrorFields | null)?.code === 'string'
              ? (error as { code: string }).code
              : 'ATPROTO_BLOCK_LIST_FAILED'
          );
        }
      }
      const listUri = listUriOf(result?.listUri) || listUriOf(requested);
      if (listUri) data.subjectCanonicalId = listUri;
      // A late notice of this subscription is its echo (see applyRepoListBlockChange).
      if (result && listUri) {
        await this.announceOwnRepoBlockWrite(ctx, {
          webId,
          listUri,
          kind: 'block',
          writeId: ulid().toLowerCase(),
          state: 'done',
          rkey: rkeyOf(result.uri)
        });
      }
      if (!data.name && typeof result?.name === 'string' && result.name) data.name = result.name.slice(0, 200);
      if (!listUri) return null;
      const entries = await this.listByContainer(ctx, webId, 'blocks', { skipAtprotoMirror: true });
      // One entry per list, except that a settings-only or private entry never stands for a subscription the owner made.
      return (
        entries.find(
          entry => this.listBlockEntryUri(entry) === listUri && (settingsOnly || !this.isUnpublishedBlock(entry))
        ) || null
      );
    },

    /** A Settings block-list entry was removed: leave the list, unless another entry still names it. */
    async unsubscribeBlockListEntry(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      entry: SettingsEntry
    ) {
      const listUri = this.listBlockEntryUri(entry);
      if (!listUri || !this.shouldSyncBlockEntry(entry)) return null;
      try {
        if (await this.isBlockSubjectStillListed(ctx, webId, entry)) return { deleted: 0, reason: 'still-listed' };
        return await ctx.call<BlockSyncResult | null>('atproto.block-enforcement.unsubscribeListFromSettings', {
          ownerUri: webId,
          list: listUri
        });
      } catch (error) {
        this.logger.warn('[user-settings] could not leave the block list %s: %s', listUri, (error as Error).message);
        return null;
      }
    },

    /**
     * Keep the block-list entries of Settings and the owner's listblock records in step, both ways (as
     * reconcileRepoBlocks does for blocks): a record with no entry gets one; an entry whose records were all
     * deleted after it was made is removed; any other entry with no record gets its record written.
     */
    async reconcileRepoListBlocks(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const repo = await ctx.call<RepoBlockRecords | null>('atproto.block-enforcement.listRepoListBlocks', {
        ownerUri: webId
      });
      const entries = await this.listByContainer(ctx, webId, 'blocks', { skipAtprotoMirror: true });
      const byList = new Map<string, SettingsEntry[]>();
      for (const entry of entries) {
        const listUri = this.listBlockEntryUri(entry);
        // A settings-only or private entry has no record and is never given one or removed with one.
        if (!listUri || this.isUnpublishedBlock(entry)) continue;
        if (!byList.has(listUri)) byList.set(listUri, []);
        byList.get(listUri)!.push(entry);
      }
      const active = new Set(
        (Array.isArray(repo?.lists) ? repo.lists : []).map(r => listUriOf(r?.listUri)).filter(Boolean) as string[]
      );
      const removedAt = new Map(
        (Array.isArray(repo?.removed) ? repo.removed : [])
          .filter(r => listUriOf(r?.listUri) && !active.has(r.listUri!))
          .map((r): [string | undefined, number] => [r.listUri, Date.parse(r.deletedAt) || 0])
      );
      let created = 0;
      let deleted = 0;
      let rewritten = 0;
      for (const listUri of active) {
        // An entry removed while its unsubscribe runs (or just ran) is not brought back.
        if (byList.has(listUri) || this.isOwnRepoChange(webId, { listUri })) continue;
        await this.createSettingsResource(ctx, webId, 'blocks', {
          subjectCanonicalId: listUri,
          subjectProtocol: ATPROTO_LIST_PROTOCOL
        });
        created += 1;
      }
      const dataset = getDatasetFromUri(webId);
      for (const [listUri, list] of byList.entries()) {
        if (active.has(listUri)) continue;
        const removed = removedAt.get(listUri);
        if (removed && list.every(entry => (Date.parse(entry?.createdAt as string) || 0) <= removed)) {
          for (const entry of list) {
            const resourceUri = entry?.['@id'] || entry?.id;
            if (!resourceUri) continue;
            await ctx.call('ldp.resource.delete', { resourceUri, webId }, { meta: { dataset } });
            deleted += 1;
          }
        } else if (isBlockEnforcementEnabled() && !this.isOwnRepoUnblock(webId, { listUri })) {
          try {
            await this.withOwnRepoBlockChange(ctx, webId, { listUri }, 'block', () =>
              ctx.call<BlockSyncResult | null>('atproto.block-enforcement.subscribeListFromSettings', {
                ownerUri: webId,
                list: listUri
              })
            );
            rewritten += 1;
          } catch (error) {
            this.logger.warn(
              '[user-settings] could not write the block-list record of %s: %s',
              listUri,
              (error as Error).message
            );
          }
        }
      }
      return { created, deleted, rewritten };
    },

    isAtprotoLabelerSource(this: UserSettingsApiServiceThis, resource: SettingsEntry | null | undefined) {
      return String(resource?.sourceType || '').toLowerCase() === 'atproto-labeler';
    },

    /**
     * Settings -> ATProto preferences: the enabled ATProto labelers of the owner's trust sources become the
     * labelersPref the sidecar keeps for accounts hosted there (the default Bluesky labeler is implicit in Bluesky
     * apps and is not listed). Other preferences are kept. Logged, never fatal.
     */
    async pushLabelersToPreferences(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      try {
        const binding = await this.getAtprotoBindingForWebId(ctx, webId).catch(() => null);
        if (!binding || this.isExternalAtprotoBinding(binding)) return null;
        const sources = await this.listByContainer(ctx, webId, 'trust-sources', {
          seedProviderDefaults: false,
          skipAtprotoMirror: true
        });
        const labelers = [
          ...new Set(
            sources
              .filter(item => this.isAtprotoLabelerSource(item) && item.enabled !== false && isDid(item.source))
              .filter(item => !this.isDefaultBlueskyTrustSourceSafe(item))
              .map(item => item.source!.trim())
          )
        ].slice(0, 100);
        return await ctx.call('atproto.block-enforcement.setLabelers', { ownerUri: webId, labelers });
      } catch (error) {
        this.logger.warn(
          '[user-settings] could not set the ATProto labelers from Settings: %s',
          (error as Error).message
        );
        return null;
      }
    },

    /**
     * The keyword filters kept readable in Settings, as Bluesky muted words, while the owner has "Share keyword
     * filters with other apps" on (the keyword-filter-sharing preference); with it off, or unset, the muted words
     * are taken away. Filters are private by default: Paper keeps them encrypted in the chat vault and writes a
     * readable copy here only while sharing is on. The whole list is sent each time. Best effort: logged.
     */
    async pushMutedWordsToPreferences(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      try {
        const binding = await this.getAtprotoBindingForWebId(ctx, webId).catch(() => null);
        if (!binding || this.isExternalAtprotoBinding(binding)) return null;
        const preferences = await this.listByContainer(ctx, webId, 'preferences', { skipAtprotoMirror: true });
        const sharing = pickPreference(preferences, FILTER_SHARING_CATEGORY).pref?.value === true;
        const filters = sharing ? await this.listByContainer(ctx, webId, 'filters', { skipAtprotoMirror: true }) : [];
        return await ctx.call('atproto.block-enforcement.setMutedWords', {
          ownerUri: webId,
          items: mutedWordsFromFilters(filters, Date.now())
        });
      } catch (error) {
        this.logger.warn(
          '[user-settings] could not share the keyword filters as muted words: %s',
          (error as Error).message
        );
        return null;
      }
    },

    isDefaultBlueskyTrustSourceSafe(this: UserSettingsApiServiceThis, resource: SettingsEntry) {
      try {
        return this.isDefaultBlueskyTrustSource(resource);
      } catch {
        return false;
      }
    },

    /** An app may not change the label preferences or the birth date through the generic preferences endpoints. */
    assertNotLabelPreferences(this: UserSettingsApiServiceThis, category: unknown) {
      if (typeof category === 'string' && category.trim() === LABEL_PREFERENCES_CATEGORY) {
        throw new MoleculerError(
          'Label preferences change through /apps/moderation/labels',
          403,
          'LABEL_PREFERENCES_ROUTE_ONLY'
        );
      }
      if (typeof category === 'string' && category.trim() === BIRTH_DATE_CATEGORY) {
        throw new MoleculerError('Only the account owner gives a birth date', 403, BIRTH_DATE_OWNER_ONLY);
      }
    },

    /** The owner's own session (the Pod's Settings page), never an app acting for the owner. */
    requireOwnerSession(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller): DelegatedAccess {
      const webId = this.requireWebId(ctx);
      const impersonated = typeof ctx.meta?.impersonatedUser === 'string' ? ctx.meta.impersonatedUser.trim() : '';
      if (impersonated && impersonated !== webId) {
        throw new MoleculerError('Only the account owner can use this page', 403, 'OWNER_SESSION_REQUIRED');
      }
      return { ownerWebId: webId, clientId: null, consent: null };
    },

    /** Changes to one owner's label preferences run one at a time (each reads, changes and writes one entry). */
    withLabelPreferenceLock<T>(this: UserSettingsApiServiceThis, webId: string, task: () => Promise<T>): Promise<T> {
      if (!this._labelPreferenceChains) this._labelPreferenceChains = new Map();
      return runInChain(this._labelPreferenceChains, webId, task);
    },

    /** The same for one owner's followed hashtags: two quick follows would otherwise each write a list without the other. */
    withFollowedHashtagsLock<T>(this: UserSettingsApiServiceThis, webId: string, task: () => Promise<T>): Promise<T> {
      if (!this._followedHashtagsChains) this._followedHashtagsChains = new Map();
      return runInChain(this._followedHashtagsChains, webId, task);
    },

    /** The same for what one owner wants more or less like. */
    withTasteChoicesLock<T>(this: UserSettingsApiServiceThis, webId: string, task: () => Promise<T>): Promise<T> {
      if (!this._tasteChoicesChains) this._tasteChoicesChains = new Map();
      return runInChain(this._tasteChoicesChains, webId, task);
    },

    /** The same for one owner's featured hashtags. */
    withFeaturedHashtagsLock<T>(this: UserSettingsApiServiceThis, webId: string, task: () => Promise<T>): Promise<T> {
      if (!this._featuredHashtagsChains) this._featuredHashtagsChains = new Map();
      return runInChain(this._featuredHashtagsChains, webId, task);
    },

    /** The stored label preferences and the Mastodon-style sensitive-media settings, with their entries. */
    async readLabelPreferenceSettings(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const unread = { count: 0 };
      const preferences = await this.listByContainer(ctx, webId, 'preferences', { unread });
      const labels = pickPreference(preferences, LABEL_PREFERENCES_CATEGORY);
      const birth = pickPreference(preferences, BIRTH_DATE_CATEGORY);
      const sensitive = pickPreference(preferences, SENSITIVE_MEDIA_CATEGORY);
      const expand = pickPreference(preferences, EXPAND_CW_CATEGORY);
      const sensitiveValue = sensitive.pref?.value;
      const expandValue = expand.pref?.value;
      return {
        state: readLabelPreferences(labels.pref?.value),
        sync: readLabelPreferencesSync(labels.pref?.value),
        entry: labels.pref,
        resourceUri: labels.resourceUri,
        duplicateUris: labels.duplicateUris,
        sensitiveMedia: {
          value:
            typeof sensitiveValue === 'string' && SENSITIVE_MEDIA_VALUES.has(sensitiveValue) ? sensitiveValue : 'warn',
          entry: sensitive.pref
        },
        expandContentWarnings: { value: expandValue === true || expandValue === 'true', entry: expand.pref },
        birth: {
          record: readBirthDate(birth.pref?.value),
          entry: birth.pref,
          // An entry that couldn't be read may be this one: a date must not be written over it unseen.
          unreadable: !birth.pref && unread.count > 0
        }
      };
    },

    /** The answer of GET /apps/moderation/labels (and of a change). */
    async describeLabelPreferences(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, access: DelegatedAccess) {
      const webId = access.ownerWebId;
      const settings = await this.readLabelPreferenceSettings(ctx, webId);
      const sources = await this.listByContainer(ctx, webId, 'trust-sources', {
        seedProviderDefaults: false,
        skipAtprotoMirror: true
      });
      const labelers = new Map<string, JsonObject>();
      for (const item of sources) {
        const did = typeof item?.source === 'string' ? item.source.trim() : '';
        if (!this.isAtprotoLabelerSource(item) || !isLabelerDid(did) || labelers.has(did)) continue;
        labelers.set(did, {
          did,
          name: typeof item.name === 'string' && item.name ? item.name : null,
          enabled: item.enabled !== false,
          resourceUri: item['@id'] || item.id || null,
          default: this.isDefaultBlueskyTrustSourceSafe(item)
        });
      }
      const { record } = settings.birth;
      const adultAge = adultAgeOf(record);
      // Adult content needs 18 or over. A setting turned on before the birth date was asked counts as off until then.
      const state = {
        ...settings.state,
        adultContentEnabled: settings.state.adultContentEnabled && adultAge === 'over'
      };
      return {
        labelers: [...labelers.values()],
        labels: state.labels,
        globalLabels: describeGlobalLabels(state),
        defaults: { ...DEFAULT_LABEL_SETTINGS },
        adultContentEnabled: state.adultContentEnabled,
        // Only the owner's own session, on the Pod's Settings page, may turn adult content on or off.
        adultContentChangeable: !access.clientId,
        adultAge,
        // The date itself only on the owner's own Settings page.
        ...(access.clientId
          ? {}
          : { birthDate: record?.birthDate ?? null, birthDateChangeableAt: birthDateChangeableAt(record) }),
        sensitiveMedia: settings.sensitiveMedia.value,
        expandContentWarnings: settings.expandContentWarnings.value
      };
    },

    /** Check a change request (see updateAppLabelPreferences) before anything is written. */
    checkLabelPreferencesRequest(this: UserSettingsApiServiceThis, access: DelegatedAccess, input: unknown) {
      const body = this.requirePlainObject(input, 'data');
      const invalid = (message: string) => new MoleculerError(message, 400, 'INVALID_LABEL_PREFERENCES');
      const unknownField = Object.keys(body).find(key => !LABEL_REQUEST_FIELDS.has(key));
      if (unknownField) throw invalid(`unknown field ${unknownField.slice(0, 64)}`);
      if (body.adultContentEnabled !== undefined) {
        if (access.clientId) {
          throw new MoleculerError(
            "Adult content is turned on or off only by the account owner, on the Pod's Settings page",
            403,
            ADULT_CONTENT_WEB_ONLY
          );
        }
        if (typeof body.adultContentEnabled !== 'boolean') throw invalid('adultContentEnabled must be true or false');
      }
      if (body.birthDate !== undefined) {
        if (access.clientId) {
          throw new MoleculerError('Only the account owner gives a birth date', 403, BIRTH_DATE_OWNER_ONLY);
        }
        if (!parseBirthDate(body.birthDate)) throw invalid('birthDate must be a real date, as YYYY-MM-DD');
      }
      if (body.sensitiveMedia !== undefined && !SENSITIVE_MEDIA_VALUES.has(body.sensitiveMedia as string)) {
        throw invalid('sensitiveMedia must be hide, warn or off');
      }
      if (body.expandContentWarnings !== undefined && typeof body.expandContentWarnings !== 'boolean') {
        throw invalid('expandContentWarnings must be true or false');
      }
      if (body.labels !== undefined) {
        const { error } = applyLabelChanges({ labels: [], adultContentEnabled: false }, body.labels);
        if (error) throw invalid(error);
      }
      let add: string[] = [];
      let remove: string[] = [];
      if (body.labelers !== undefined) {
        const labelers = this.requirePlainObject(body.labelers, 'labelers');
        const extra = Object.keys(labelers).find(key => key !== 'add' && key !== 'remove');
        if (extra) throw invalid(`unknown field labelers.${extra.slice(0, 64)}`);
        const dids = (value: unknown, name: string) => {
          if (value === undefined) return [];
          if (!Array.isArray(value) || value.some(did => !isLabelerDid(did))) {
            throw invalid(`labelers.${name} must be a list of DIDs`);
          }
          return [...new Set(value as string[])];
        };
        add = dids(labelers.add, 'add');
        remove = dids(labelers.remove, 'remove');
        if (add.length + remove.length > MAX_LABELER_CHANGES_PER_REQUEST) {
          throw invalid(`at most ${MAX_LABELER_CHANGES_PER_REQUEST} labeler changes at once`);
        }
        if (add.some(did => remove.includes(did))) throw invalid('a labeler cannot be added and removed at once');
      }
      return { body, add, remove };
    },

    /**
     * The birth date a request leaves in place (the one it gives, else the stored one), or a refusal: a date given
     * less than 48 hours ago can't be changed yet, and adult content needs a date that makes the owner 18 or over.
     */
    checkBirthDateChange(
      this: UserSettingsApiServiceThis,
      birth: { record: BirthDateRecord | null; unreadable: boolean },
      body: JsonObject
    ): BirthDateRecord | null {
      let { record } = birth;
      if (typeof body.birthDate === 'string' && body.birthDate !== record?.birthDate) {
        if (birth.unreadable) {
          throw new MoleculerError('Your settings could not be read just now', 503, 'SETTINGS_UNREADABLE');
        }
        const changeableAt = birthDateChangeableAt(record);
        if (changeableAt) {
          throw new MoleculerError(
            'The birth date was changed less than 48 hours ago',
            409,
            BIRTH_DATE_CHANGED_RECENTLY,
            {
              changeableAt
            }
          );
        }
        record = { birthDate: body.birthDate, givenAt: new Date().toISOString() };
      }
      if (body.adultContentEnabled === true) {
        const adultAge = adultAgeOf(record);
        if (adultAge === 'unknown') {
          throw new MoleculerError('Adult content needs your birth date first', 403, BIRTH_DATE_REQUIRED);
        }
        if (adultAge === 'under' && typeof body.birthDate !== 'string') {
          throw new MoleculerError('Adult content is only for people aged 18 or over', 403, ADULT_CONTENT_UNDER_AGE);
        }
      }
      return record;
    },

    /** Apply a checked change request; answers as describeLabelPreferences. */
    async changeLabelPreferences(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      access: DelegatedAccess,
      input: unknown
    ) {
      const { body, add, remove } = this.checkLabelPreferencesRequest(access, input);
      const webId = access.ownerWebId;
      await this.withLabelPreferenceLock(webId, async () => {
        const settings = await this.readLabelPreferenceSettings(ctx, webId);
        const birthDate = this.checkBirthDateChange(settings.birth, body);
        // Under 18 turns adult content off for good, not only while the date stands.
        const adultWanted = birthDate && adultAgeOf(birthDate) === 'under' ? false : body.adultContentEnabled;
        let state = settings.state;
        let sync = settings.sync;
        // The push replaces the account's whole contentLabelPref collection, so it is built on what the ATProto side
        // holds now: read inside the owner's lock and folded in as the mirror folds it (a change pending on the Pod
        // keeps its value), before the requested change is applied. When it cannot be read the change is kept
        // pending and not pushed, and the mirror pushes it once it can read the ATProto side.
        let upstream: HostedAtprotoPreferencesRead = { status: 'skipped' };
        let reconciled = false;
        let refusedAdultEnable = false;
        if (body.labels !== undefined || typeof adultWanted === 'boolean') {
          upstream = await this.readHostedAtprotoPreferences(ctx, webId);
          if (upstream.status === 'read') {
            const merged = reconcileAtprotoLabelPreferences(state, upstream.preferences, sync);
            state = merged.state;
            reconciled = merged.changed;
            refusedAdultEnable = merged.refusedAdultEnable;
            sync = { ...sync, baseline: merged.upstream };
          }
        }
        let changedLabels: LabelKey[] = [];
        let adultChanged = false;
        if (body.labels !== undefined) {
          const result = applyLabelChanges(state, body.labels);
          if (result.error) throw new MoleculerError(result.error, 400, 'INVALID_LABEL_PREFERENCES');
          state = result.state;
          changedLabels = result.changedKeys;
        }
        if (typeof adultWanted === 'boolean' && adultWanted !== state.adultContentEnabled) {
          state = { ...state, adultContentEnabled: adultWanted };
          adultChanged = true;
        }
        // Kept before adult content can go on, so the setting is never on without the date it rests on.
        if (birthDate && birthDate.birthDate !== settings.birth.record?.birthDate) {
          await this.saveSimplePreference(
            ctx,
            webId,
            BIRTH_DATE_CATEGORY,
            serializeBirthDate(birthDate.birthDate),
            settings.birth.entry
          );
        }
        const localChange = changedLabels.length > 0 || adultChanged;
        // Kept as pending, with what it touched, until the ATProto preferences have it: a failed push is retried by
        // the next mirror instead of the unchanged ATProto side being read back over it, and preferences it did not
        // touch are still taken from there.
        let next = localChange
          ? markPendingLabelChanges(
              sync,
              { labels: changedLabels, adult: adultChanged },
              new Date().toISOString(),
              labelPreferencesAtprotoSync()
            )
          : sync;
        let push = false;
        if (upstream.status === 'read') {
          push =
            refusedAdultEnable || atprotoDiffersFrom(state, upstream.preferences, pendingLabelRemovals(state, next));
          next = push
            ? { ...next, pending: true }
            : { ...next, pending: false, pendingLabels: [], pendingAdult: false };
        }
        const baselineMoved =
          settings.sync.baseline !== null && !sameLabelSnapshot(settings.sync.baseline, next.baseline);
        if (localChange || reconciled || push || next.pending !== settings.sync.pending || baselineMoved) {
          const resourceUri = await this.saveLabelPreferences(ctx, webId, state, settings, next);
          if (
            push &&
            upstream.status === 'read' &&
            (await this.pushLabelPreferencesToAtproto(
              ctx,
              webId,
              state,
              upstream.preferences,
              pendingLabelRemovals(state, next)
            )) === 'pushed'
          ) {
            await this.saveLabelPreferences(
              ctx,
              webId,
              state,
              {
                entry: { createdAt: settings.entry?.createdAt || new Date().toISOString() },
                resourceUri,
                duplicateUris: []
              },
              pushedLabelSync(next, state, new Date().toISOString())
            );
          }
        }
        if (body.sensitiveMedia !== undefined && body.sensitiveMedia !== settings.sensitiveMedia.value) {
          await this.saveSimplePreference(
            ctx,
            webId,
            SENSITIVE_MEDIA_CATEGORY,
            body.sensitiveMedia,
            settings.sensitiveMedia.entry
          );
        }
        if (
          body.expandContentWarnings !== undefined &&
          body.expandContentWarnings !== settings.expandContentWarnings.value
        ) {
          await this.saveSimplePreference(
            ctx,
            webId,
            EXPAND_CW_CATEGORY,
            body.expandContentWarnings,
            settings.expandContentWarnings.entry
          );
        }
      });
      if (add.length || remove.length) await this.changeSubscribedLabelers(ctx, webId, add, remove);
      return this.describeLabelPreferences(ctx, access);
    },

    async saveLabelPreferences(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      state: LabelPreferencesState,
      settings: { entry: Partial<SettingsEntry> | null; resourceUri: string | null; duplicateUris: string[] },
      sync: LabelPreferencesSync | null = null
    ) {
      const updatedAt = new Date().toISOString();
      const value = serializeLabelPreferences(state, updatedAt, sync);
      if (settings.resourceUri) {
        await ctx.call('ldp.resource.put', {
          resourceUri: settings.resourceUri,
          resource: {
            '@context': CONTEXT,
            // ldp.resource.put takes the URI from the resource itself; without it the call fails validation.
            id: settings.resourceUri,
            type: this.resourceTypeForContainer('preferences'),
            category: LABEL_PREFERENCES_CATEGORY,
            value,
            createdAt: settings.entry?.createdAt || updatedAt,
            updatedAt
          },
          contentType: JSON_LD,
          webId
        });
        await this.removeDuplicatePreferences(ctx, webId, settings.duplicateUris);
        return settings.resourceUri;
      }
      return this.createSettingsResource(ctx, webId, 'preferences', { category: LABEL_PREFERENCES_CATEGORY, value });
    },

    /** Store a plain preference value (a string or a boolean) in its category's entry, made if missing. */
    async saveSimplePreference(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      category: string,
      value: unknown,
      entry: SettingsEntry | null
    ) {
      const resourceUri = entry ? String(entry['@id'] || entry.id || '') : '';
      const updatedAt = new Date().toISOString();
      if (resourceUri) {
        await ctx.call('ldp.resource.put', {
          resourceUri,
          resource: {
            '@context': CONTEXT,
            id: resourceUri,
            type: this.resourceTypeForContainer('preferences'),
            category,
            value,
            createdAt: entry?.createdAt || updatedAt,
            updatedAt
          },
          contentType: JSON_LD,
          webId
        });
        return resourceUri;
      }
      return this.createSettingsResource(ctx, webId, 'preferences', { category, value });
    },

    /** Subscribe to (or turn back on) and unsubscribe from ATProto labelers: the owner's trust sources. */
    async changeSubscribedLabelers(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      add: string[],
      remove: string[]
    ) {
      const sources = await this.listByContainer(ctx, webId, 'trust-sources', {
        seedProviderDefaults: false,
        skipAtprotoMirror: true
      });
      const entriesOf = (did: string) =>
        sources.filter(
          item =>
            this.isAtprotoLabelerSource(item) &&
            String(item?.source || '')
              .trim()
              .toLowerCase() === did.toLowerCase()
        );
      const asOwner = { meta: { webId } };
      for (const did of add) {
        const existing = entriesOf(did);
        if (existing.length > 0) {
          for (const item of existing) {
            if (item.enabled !== false) continue;
            await ctx.call(
              'user-settings-api.update',
              { resourceUri: item['@id'] || item.id, data: { enabled: true }, delegatedContainer: 'trust-sources' },
              asOwner
            );
          }
          continue;
        }
        await ctx.call(
          'user-settings-api.create',
          {
            container: 'trust-sources',
            data: {
              source: did,
              sourceType: 'atproto-labeler',
              enabled: true,
              weight: 1,
              priority: 100,
              scopes: ['label:content', 'label:actor', 'filter:content', 'filter:actor'],
              name: `ATProto labeler ${did}`
            }
          },
          asOwner
        );
      }
      for (const did of remove) {
        for (const item of entriesOf(did)) {
          await ctx.call(
            'user-settings-api.remove',
            { resourceUri: item['@id'] || item.id, delegatedContainer: 'trust-sources' },
            asOwner
          );
        }
      }
    },

    /**
     * The ATProto preferences of the account hosted here, read for a label push to be built on: 'skipped' when there
     * is nothing to push to (POD_LABEL_PREFERENCES_ATPROTO_SYNC=false, or no ATProto account hosted here), 'failed'
     * when they could not be read (a push then could delete preferences set there, so none is made).
     */
    async readHostedAtprotoPreferences(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string
    ): Promise<HostedAtprotoPreferencesRead> {
      if (!labelPreferencesAtprotoSync()) return { status: 'skipped' };
      try {
        const binding = await this.getAtprotoBindingForWebId(ctx, webId);
        if (!binding || this.isExternalAtprotoBinding(binding)) return { status: 'skipped' };
        const read = await ctx.call<AtprotoPreferences | null>('atproto.block-enforcement.getPreferences', {
          ownerUri: webId
        });
        if (Array.isArray(read?.preferences)) return { status: 'read', preferences: read.preferences };
        this.logger.warn(
          '[user-settings] the ATProto preferences answer held no preferences; the change stays pending'
        );
        return { status: 'failed' };
      } catch (error) {
        this.logger.warn(
          '[user-settings] could not read the ATProto preferences before a label change; it stays pending: %s',
          (error as Error).message
        );
        return { status: 'failed' };
      }
    },

    /**
     * Settings -> ATProto preferences: the label preferences become the contentLabelPref items and the
     * adultContentPref the sidecar keeps for an account hosted there (other preferences are kept). The sidecar
     * replaces the whole contentLabelPref collection, so the push is built on `upstreamPreferences` (what the ATProto
     * side holds, read inside the owner's lock): every item there the state lacks is carried over unless `removed`
     * names it, and nothing is pushed when that cannot be done (planAtprotoLabelPush). Logged, never fatal: 'pushed'
     * when the sidecar took them, 'failed' when it did not or the push was refused (the caller keeps the change
     * pending), 'skipped' when there is nothing to push to (POD_LABEL_PREFERENCES_ATPROTO_SYNC=false, or no ATProto
     * account hosted here).
     */
    async pushLabelPreferencesToAtproto(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      state: LabelPreferencesState,
      upstreamPreferences: unknown,
      removed: readonly LabelKey[] = []
    ): Promise<'pushed' | 'failed' | 'skipped'> {
      if (!labelPreferencesAtprotoSync()) return 'skipped';
      try {
        const binding = await this.getAtprotoBindingForWebId(ctx, webId);
        if (!binding || this.isExternalAtprotoBinding(binding)) return 'skipped';
        const plan = planAtprotoLabelPush(state, upstreamPreferences, removed);
        if (plan.error) {
          this.logger.warn(
            '[user-settings] the ATProto label preferences were not pushed, the change stays pending: %s',
            plan.error
          );
          return 'failed';
        }
        await ctx.call('atproto.block-enforcement.setModerationPreferences', {
          ownerUri: webId,
          contentLabelPrefs: plan.contentLabelPrefs,
          adultContentEnabled: plan.adultContentEnabled
        });
        return 'pushed';
      } catch (error) {
        this.logger.warn(
          '[user-settings] could not set the ATProto label preferences from Settings: %s',
          (error as Error).message
        );
        return 'failed';
      }
    },

    /**
     * ATProto preferences -> Settings: label preferences set in an ATProto app are kept; adult content may be turned
     * off there but never on (the Pod's value is put back). The Pod's own state is written back when the two differ.
     * Only what changed on the ATProto side since the last sync (the stored baseline) counts as an edit made there,
     * so a Settings change whose push failed is pushed again here, not overwritten by the old ATProto value; it
     * stays pending until a push goes through. POD_LABEL_PREFERENCES_ATPROTO_SYNC=false stops both directions.
     * The ATProto preferences are read inside the owner's lock: a snapshot read before a Settings save that holds
     * the lock would be compared with the baseline that save's push moved, and read as an edit made over it.
     */
    async syncAtprotoLabelPreferencesIntoSettings(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string
    ) {
      if (!labelPreferencesAtprotoSync()) return { changed: false, refusedAdultEnable: false };
      return this.withLabelPreferenceLock(webId, async () => {
        const read = await ctx.call<AtprotoPreferences | null>('atproto.block-enforcement.getPreferences', {
          ownerUri: webId
        });
        const preferences = read?.preferences;
        if (!Array.isArray(preferences)) return { changed: false, refusedAdultEnable: false };
        const settings = await this.readLabelPreferenceSettings(ctx, webId);
        const { sync } = settings;
        const merged = reconcileAtprotoLabelPreferences(settings.state, preferences, sync);
        const removed = pendingLabelRemovals(merged.state, sync);
        const needsPush = merged.refusedAdultEnable || atprotoDiffersFrom(merged.state, preferences, removed);
        const pushed =
          needsPush &&
          (await this.pushLabelPreferencesToAtproto(ctx, webId, merged.state, preferences, removed)) === 'pushed';
        const next: LabelPreferencesSync = pushed
          ? pushedLabelSync(sync, merged.state, new Date().toISOString())
          : {
              ...sync,
              pending: needsPush,
              ...(needsPush ? {} : { pendingLabels: [], pendingAdult: false }),
              baseline: merged.upstream
            };
        // Written only when something changed: the labels, pending, or a baseline kept before (or set by a push).
        const baselineMoved = (sync.baseline !== null || needsPush) && !sameLabelSnapshot(sync.baseline, next.baseline);
        if (merged.changed || next.pending !== sync.pending || baselineMoved) {
          await this.saveLabelPreferences(ctx, webId, merged.state, settings, next);
        }
        return { changed: merged.changed, refusedAdultEnable: merged.refusedAdultEnable };
      });
    },

    /** Mutes, blocks and labelers of an account hosted on this PDS, from this Pod and the sidecar (no AppView). */
    async fetchHostedAtprotoModerationState(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const mutes = (await this.listByContainer(ctx, webId, 'mutes', { skipAtprotoMirror: true }))
        .filter(entry => isAtprotoProtocol(entry?.subjectProtocol))
        .map(entry => ({ did: atprotoEntryDid(entry) || undefined, handle: entry.subjectCanonicalId }))
        .map(item => (item.did ? { did: item.did } : { handle: item.handle }));
      const blocks = (
        (await ctx.call<RepoBlockRecords | null>('atproto.block-enforcement.listRepoBlocks', { ownerUri: webId }))
          ?.blocks || []
      ).map(record => ({ did: record.subjectDid, uri: record.uri, createdAt: record.createdAt }));
      const preferences = await ctx
        .call<AtprotoPreferences | null>('atproto.block-enforcement.getPreferences', { ownerUri: webId })
        .catch(error => {
          this.logger.warn('[ATProtoSync] Could not read the ATProto preferences: %s', error.message);
          return null;
        });
      const labelerDids = Array.isArray(preferences?.labelers) ? preferences.labelers.filter(isDid) : null;
      return { mutes, blocks, labelerDids };
    },

    /**
     * Keep the ATProto entries of the Settings "blocks" list and the owner's own repo in step, both ways:
     *  - a block record with no entry (written by an ATProto app) gets an entry;
     *  - an entry whose records were all deleted after it was made (unblocked in an ATProto app) is removed;
     *  - any other entry with no record (its write failed, or it predates this) gets its record written.
     * Entries that name a handle are resolved to their DID first (a few per run).
     */
    async reconcileRepoBlocks(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const repo = await ctx.call<RepoBlockRecords | null>('atproto.block-enforcement.listRepoBlocks', {
        ownerUri: webId
      });
      const entries = await this.listByContainer(ctx, webId, 'blocks', { skipAtprotoMirror: true });
      const enforcing = isBlockEnforcementEnabled();
      const byDid = new Map<string, SettingsEntry[]>();
      let resolved = 0;
      for (const entry of entries) {
        // A settings-only or private entry has no record and is never given one or removed with one.
        if (!isAtprotoProtocol(entry?.subjectProtocol) || this.isUnpublishedBlock(entry)) continue;
        let did = atprotoEntryDid(entry);
        if (!did && enforcing && resolved < 20) {
          resolved += 1;
          did = await this.resolveEntrySubjectDid(ctx, webId, entry);
        }
        if (!did) continue;
        if (!byDid.has(did)) byDid.set(did, []);
        byDid.get(did)!.push(entry);
      }

      // DID -> the record keys of its records.
      const active = new Map<string, (string | null | undefined)[]>();
      for (const record of Array.isArray(repo?.blocks) ? repo.blocks : []) {
        const did = didOf(record?.subjectDid);
        if (!did) continue;
        if (!active.has(did)) active.set(did, []);
        active.get(did)!.push(rkeyOf(record?.uri));
      }
      const removedAt = new Map(
        (Array.isArray(repo?.removed) ? repo.removed : [])
          .map((record): [string | null, number] => [didOf(record?.subjectDid), Date.parse(record?.deletedAt) || 0])
          .filter(([did]) => did && !active.has(did))
      );

      let created = 0;
      let deleted = 0;
      let rewritten = 0;
      for (const [did, rkeys] of active) {
        if (byDid.has(did)) continue;
        // Records the Pod writes or deletes for Settings right now (an entry removed meanwhile) get no entry here.
        if (rkeys.every(rkey => this.isOwnRepoChange(webId, { did }, rkey))) continue;
        await this.createSettingsResource(ctx, webId, 'blocks', {
          subjectCanonicalId: did,
          subjectProtocol: 'atproto',
          subjectDid: did
        });
        created += 1;
      }

      const dataset = getDatasetFromUri(webId);
      for (const [did, list] of byDid.entries()) {
        if (active.has(did)) continue;
        const removed = removedAt.get(did);
        if (removed && list.every(entry => (Date.parse(entry?.createdAt as string) || 0) <= removed)) {
          for (const entry of list) {
            const resourceUri = entry?.['@id'] || entry?.id;
            if (!resourceUri) continue;
            await ctx.call('ldp.resource.delete', { resourceUri, webId }, { meta: { dataset } });
            deleted += 1;
          }
        } else if (enforcing && !this.isOwnRepoUnblock(webId, { did })) {
          // (Not while a Settings unblock of this DID runs or just ran: this list may predate it.)
          try {
            await this.withOwnRepoBlockChange(ctx, webId, { did }, 'block', () =>
              ctx.call<BlockSyncResult | null>('atproto.block-enforcement.blockFromSettings', {
                ownerUri: webId,
                subjectCanonicalId: did,
                subjectProtocol: 'atproto'
              })
            );
            rewritten += 1;
          } catch (error) {
            this.logger.warn(
              '[user-settings] could not write the block record of %s: %s',
              did,
              (error as Error).message
            );
          }
        }
      }
      return { created, deleted, rewritten, totalAfterSync: byDid.size + created - deleted };
    },

    /**
     * The actor URIs of these fediverse handles, by the guarded WebFinger resolver: kept 6 h (a miss 10 min), a few
     * looked up per call, each waited for 2 s. A lookup that doesn't answer in time keeps going (within the
     * resolver's own deadline): its answer is kept when it comes, and meanwhile the handle waits a minute, so the
     * next reads look up the others.
     */
    /** report.unresolved counts handles left unknown: not looked up this time (over budget), or the lookup didn't answer in time. */
    async fediverseHandleActors(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      handles: string[],
      report?: { unresolved: number }
    ) {
      if (!this._fediverseHandleActors) this._fediverseHandleActors = new Map();
      const cache = this._fediverseHandleActors;
      const keep = (handle: string, entry: { at: number; uri: string | null; pending?: boolean }) => {
        if (!cache.has(handle) && cache.size >= FEDIVERSE_HANDLE_CACHE_MAX) {
          cache.delete(cache.keys().next().value as string);
        }
        cache.set(handle, entry);
      };
      const now = Date.now();
      const uris: string[] = [];
      const lookups: string[] = [];
      for (const handle of handles) {
        const known = cache.get(handle);
        const ttl = known?.pending
          ? FEDIVERSE_HANDLE_PENDING_MS
          : known?.uri
            ? FEDIVERSE_HANDLE_TTL_MS
            : FEDIVERSE_HANDLE_MISS_TTL_MS;
        if (known && now - known.at < ttl) {
          if (known.uri) uris.push(known.uri);
          else if (known.pending && report) report.unresolved += 1;
        } else if (lookups.length < NOTIFICATION_HANDLE_LOOKUPS) {
          lookups.push(handle);
        } else if (report) {
          report.unresolved += 1;
        }
      }
      const found = await Promise.all(
        lookups.map(async handle => {
          // Through the guarded resolver blocks use (HTTPS only, no private addresses, redirects checked, its own
          // deadline): the handle is the account's own text, so it must not reach anything the provider can.
          const lookup = ctx
            .call<{ actorUri?: unknown } | null>('activitypub.block-enforcement.resolveSubject', {
              subject: `@${handle}`
            })
            .then(
              result => {
                const uri = result?.actorUri;
                const actor = typeof uri === 'string' && /^https:\/\//i.test(uri) ? uri : null;
                keep(handle, { at: Date.now(), uri: actor });
                return actor;
              },
              () => {
                // A failed lookup isn't an answer: kept as pending (tried again soon), and push waits meanwhile.
                if (!cache.get(handle)?.uri) keep(handle, { at: Date.now(), uri: null, pending: true });
                if (report) report.unresolved += 1;
                return null;
              }
            );
          let timer: NodeJS.Timeout | undefined;
          const late = Symbol('late');
          const wait = new Promise<typeof late>(resolve => {
            timer = setTimeout(() => resolve(late), FEDIVERSE_HANDLE_WAIT_MS);
          });
          const answer = await Promise.race([lookup, wait]);
          clearTimeout(timer);
          if (answer !== late) return answer;
          if (!cache.get(handle)?.uri) keep(handle, { at: Date.now(), uri: null, pending: true });
          if (report) report.unresolved += 1;
          return null;
        })
      );
      for (const uri of found) if (uri) uris.push(uri);
      return uris;
    },

    /**
     * The handle-named mutes to look up in this call: at most ATPROTO_MUTE_RESOLVE_LIMIT, those never tried first,
     * then the ones tried longest ago. Without this, the same unresolvable handles (gone, or failing lookups) would
     * take the whole budget on every call and a later handle would never be looked up. Kept per process.
     */
    muteEntriesToResolve(this: UserSettingsApiServiceThis, webId: string, entries: SettingsEntry[]) {
      const attempts = this.muteResolveAttempts();
      const pending = entries
        .filter(entry => !atprotoEntryDid(entry))
        .map((entry, index) => ({ entry, index, last: attempts.get(this.muteResolveKey(webId, entry))?.at ?? -1 }));
      pending.sort((a, b) => a.last - b.last || a.index - b.index);
      return new Set(pending.slice(0, ATPROTO_MUTE_RESOLVE_LIMIT).map(item => item.entry));
    },

    /** Remember when a handle-named mute was looked up and how it went (a bounded, oldest-first map). */
    noteMuteResolution(this: UserSettingsApiServiceThis, webId: string, entry: SettingsEntry, status: string) {
      const attempts = this.muteResolveAttempts();
      const key = this.muteResolveKey(webId, entry);
      attempts.delete(key);
      if (status === 'resolved') return;
      attempts.set(key, { at: Date.now(), status });
      while (attempts.size > ATPROTO_MUTE_RESOLVE_MEMORY) attempts.delete(attempts.keys().next().value!);
    },

    /** True when the last lookup of this handle-named mute said it names no account. */
    isKnownMissingMuteSubject(this: UserSettingsApiServiceThis, webId: string, entry: SettingsEntry) {
      return this.muteResolveAttempts().get(this.muteResolveKey(webId, entry))?.status === 'not-found';
    },

    muteResolveAttempts(this: UserSettingsApiServiceThis) {
      if (!this._muteResolveAttempts) this._muteResolveAttempts = new Map();
      return this._muteResolveAttempts;
    },

    muteResolveKey(this: UserSettingsApiServiceThis, webId: string, entry: SettingsEntry) {
      return `${webId}\n${normalizeAtSubject(entry?.subjectCanonicalId)}`;
    },

    /**
     * resolveEntrySubjectDid for a caller that must tell "no such account" from "not known now":
     * { status: 'resolved', did } (stored on the entry), { status: 'not-found', did: null } (the lookup says the
     * subject names no account) or { status: 'unavailable', did: null } (the lookup failed; try again later).
     */
    async resolveEntrySubjectDidStrict(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      entry: SettingsEntry,
      container: string
    ) {
      let described;
      try {
        described = await ctx.call<{ did?: unknown } | null>('atproto.block-enforcement.describeSubject', {
          subject: normalizeAtSubject(entry.subjectCanonicalId)
        });
      } catch (error) {
        if ((error as ErrorFields | null)?.code === 'SubjectNotFound' || (error as ErrorFields | null)?.status === 404)
          return { status: 'not-found', did: null };
        this.logger.warn(
          '[user-settings] could not resolve the DID of an ATProto entry: %s',
          (error as ErrorFields | null)?.message
        );
        return { status: 'unavailable', did: null };
      }
      const did = didOf(described?.did);
      if (!did) return { status: 'not-found', did: null };
      try {
        await this.storeBlockSubjectFields(ctx, webId, entry, container, { subjectDid: did });
      } catch (error) {
        // The DID is known for this call; it is looked up again next time.
        this.logger.warn(
          '[user-settings] could not keep the DID of an ATProto entry: %s',
          (error as ErrorFields | null)?.message
        );
      }
      return { status: 'resolved', did };
    },

    /** The DID an entry naming an ATProto handle resolves to, kept on the entry; null when not known now. */
    async resolveEntrySubjectDid(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      entry: SettingsEntry,
      container = 'blocks'
    ) {
      return (await this.resolveEntrySubjectDidStrict(ctx, webId, entry, container)).did;
    },

    requireModerationCaseDedupeKey(this: UserSettingsApiServiceThis, value: unknown) {
      const dedupeKey = String(value || '').trim();
      if (!/^[a-f0-9]{32,128}$/i.test(dedupeKey)) {
        throw new MoleculerError('dedupeKey must be a hex digest', 400, 'VALIDATION_ERROR');
      }
      return dedupeKey.toLowerCase();
    },

    inferModerationReasonType(this: UserSettingsApiServiceThis, reason: unknown) {
      const normalized = String(reason || '').toLowerCase();
      if (!normalized) return 'other';
      if (/\b(spam|scam|bot|phishing)\b/.test(normalized)) return 'spam';
      if (/\b(harass|abuse|threat|stalk|bully)\b/.test(normalized)) return 'harassment';
      return 'other';
    },

    normalizeModerationReasonType(this: UserSettingsApiServiceThis, value: unknown) {
      const normalized = String(value || '')
        .trim()
        .toLowerCase();
      if (
        ['spam', 'harassment', 'abuse', 'impersonation', 'copyright', 'illegal', 'safety', 'other'].includes(normalized)
      ) {
        return normalized;
      }
      throw new MoleculerError('reasonType is invalid', 400, 'VALIDATION_ERROR');
    },

    normalizeModerationActorRef(
      this: UserSettingsApiServiceThis,
      value: ModerationActorRefInput | null | undefined,
      fieldName: string,
      options: { allowEmpty?: boolean } = {}
    ): ModerationActorRef | null {
      if (value === undefined || value === null) {
        if (options.allowEmpty) return null;
        throw new MoleculerError(`${fieldName} is required`, 400, 'VALIDATION_ERROR');
      }
      if (typeof value !== 'object' || Array.isArray(value)) {
        throw new MoleculerError(`${fieldName} must be an object`, 400, 'VALIDATION_ERROR');
      }

      const canonicalAccountId = this.normalizeOptionalTrimmedString(value.canonicalAccountId, 512);
      const did = this.normalizeOptionalTrimmedString(value.did, 512);
      const webId = this.normalizeOptionalHttpUrl(value.webId);
      const activityPubActorUri = this.normalizeOptionalHttpUrl(value.activityPubActorUri);
      const handle = this.normalizeOptionalTrimmedString(value.handle, 512);

      const actor = {
        ...(canonicalAccountId ? { canonicalAccountId } : {}),
        ...(did ? { did } : {}),
        ...(webId ? { webId } : {}),
        ...(activityPubActorUri ? { activityPubActorUri } : {}),
        ...(handle ? { handle } : {})
      };

      if (Object.keys(actor).length === 0) {
        if (options.allowEmpty) return null;
        throw new MoleculerError(`${fieldName} must include at least one identity`, 400, 'VALIDATION_ERROR');
      }

      return actor;
    },

    normalizeModerationObjectRef(
      this: UserSettingsApiServiceThis,
      value: ModerationObjectRefInput | null | undefined,
      fieldName: string
    ): ModerationObjectRef {
      if (!value || typeof value !== 'object' || Array.isArray(value)) {
        throw new MoleculerError(`${fieldName} must be an object`, 400, 'VALIDATION_ERROR');
      }

      const atUri = this.normalizeOptionalTrimmedString(value.atUri, 2048);
      const activityPubObjectId = this.normalizeOptionalHttpUrl(value.activityPubObjectId);
      const canonicalUrl = this.normalizeOptionalHttpUrl(value.canonicalUrl);
      const cid = this.normalizeOptionalTrimmedString(value.cid, 512);
      const canonicalObjectId =
        this.normalizeOptionalTrimmedString(value.canonicalObjectId, 2048) ||
        atUri ||
        activityPubObjectId ||
        canonicalUrl;

      if (!canonicalObjectId) {
        throw new MoleculerError(
          `${fieldName} must include canonicalObjectId, atUri, activityPubObjectId, or canonicalUrl`,
          400,
          'VALIDATION_ERROR'
        );
      }

      return {
        canonicalObjectId,
        ...(atUri ? { atUri } : {}),
        ...(cid ? { cid } : {}),
        ...(activityPubObjectId ? { activityPubObjectId } : {}),
        ...(canonicalUrl ? { canonicalUrl } : {})
      };
    },

    inferModerationSubjectAuthority(this: UserSettingsApiServiceThis, subject: ModerationSubject | null | undefined) {
      if (!subject || typeof subject !== 'object') return 'local';

      if (subject.kind === 'account') {
        const actor: ModerationActorRef = subject.actor || {};
        if (actor.webId || actor.canonicalAccountId) return 'local';
        if (actor.did || actor.handle) return 'at';
        if (actor.activityPubActorUri) return 'ap';
        return 'local';
      }

      if (subject.kind === 'object') {
        const object: Partial<ModerationObjectRef> = subject.object || {};
        if (subject.owner?.webId || subject.owner?.canonicalAccountId) return 'local';
        if (object.atUri) return 'at';
        if (object.activityPubObjectId) return 'ap';
      }

      return 'local';
    },

    normalizeModerationSubject(
      this: UserSettingsApiServiceThis,
      value: ModerationSubjectInput | null | undefined,
      fieldName = 'subject'
    ): ModerationSubject {
      if (!value || typeof value !== 'object' || Array.isArray(value)) {
        throw new MoleculerError(`${fieldName} is required`, 400, 'VALIDATION_ERROR');
      }

      if (value.kind === 'account') {
        const actor = this.normalizeModerationActorRef(value.actor, `${fieldName}.actor`);
        const authoritativeProtocol = ['local', 'ap', 'at'].includes(value.authoritativeProtocol as string)
          ? value.authoritativeProtocol
          : this.inferModerationSubjectAuthority({ kind: 'account', actor });
        return {
          kind: 'account',
          actor,
          authoritativeProtocol
        };
      }

      if (value.kind === 'object') {
        const object = this.normalizeModerationObjectRef(value.object, `${fieldName}.object`);
        const owner = value.owner
          ? this.normalizeModerationActorRef(value.owner, `${fieldName}.owner`, { allowEmpty: true })
          : null;
        const authoritativeProtocol = ['local', 'ap', 'at'].includes(value.authoritativeProtocol as string)
          ? value.authoritativeProtocol
          : this.inferModerationSubjectAuthority({ kind: 'object', object, owner });
        return {
          kind: 'object',
          object,
          ...(owner ? { owner } : {}),
          authoritativeProtocol
        };
      }

      throw new MoleculerError(`${fieldName}.kind must be "account" or "object"`, 400, 'VALIDATION_ERROR');
    },

    normalizeModerationEvidenceObjectRefs(this: UserSettingsApiServiceThis, value: unknown): ModerationObjectRef[] {
      if (value === undefined || value === null) return [];
      if (!Array.isArray(value)) {
        throw new MoleculerError('evidenceObjectRefs must be an array', 400, 'VALIDATION_ERROR');
      }
      return value
        .slice(0, 20)
        .map((entry, index) => this.normalizeModerationObjectRef(entry, `evidenceObjectRefs[${index}]`));
    },

    normalizeModerationCanonicalEventState(
      this: UserSettingsApiServiceThis,
      value: ModerationForwardingStateInput | null | undefined
    ): ModerationForwardingState {
      const raw = value && typeof value === 'object' && !Array.isArray(value) ? value : {};
      const status = ['pending', 'published', 'failed'].includes(raw.status as string) ? raw.status : 'pending';
      const canonicalIntentId = this.normalizeOptionalTrimmedString(raw.canonicalIntentId, 512);
      const lastAttemptAt = this.normalizeOptionalIsoTimestamp(raw.lastAttemptAt);
      const publishedAt = this.normalizeOptionalIsoTimestamp(raw.publishedAt);
      const lastError = this.normalizeOptionalTrimmedString(raw.lastError, 1024);

      return {
        status,
        ...(canonicalIntentId ? { canonicalIntentId } : {}),
        ...(lastAttemptAt ? { lastAttemptAt } : {}),
        ...(publishedAt ? { publishedAt } : {}),
        ...(lastError ? { lastError } : {})
      };
    },

    normalizeModerationActivityPubForwardingState(
      this: UserSettingsApiServiceThis,
      value: ModerationForwardingStateInput | null | undefined
    ): ModerationForwardingState {
      const raw = value && typeof value === 'object' && !Array.isArray(value) ? value : {};
      const status = ['pending', 'queued', 'delivered', 'failed', 'skipped'].includes(raw.status as string)
        ? raw.status
        : 'pending';
      const canonicalIntentId = this.normalizeOptionalTrimmedString(raw.canonicalIntentId, 512);
      const moderationActorUri = this.normalizeOptionalHttpUrl(raw.moderationActorUri);
      const activityId = this.normalizeOptionalHttpUrl(raw.activityId);
      const outboxIntentId = this.normalizeOptionalTrimmedString(raw.outboxIntentId, 256);
      const targetActorUri = this.normalizeOptionalHttpUrl(raw.targetActorUri);
      const targetInbox = this.normalizeOptionalHttpUrl(raw.targetInbox);
      const targetDomain = this.normalizeOptionalTrimmedString(raw.targetDomain, 255);
      const lastAttemptAt = this.normalizeOptionalIsoTimestamp(raw.lastAttemptAt);
      const queuedAt = this.normalizeOptionalIsoTimestamp(raw.queuedAt);
      const deliveredAt = this.normalizeOptionalIsoTimestamp(raw.deliveredAt);
      const lastError = this.normalizeOptionalTrimmedString(raw.lastError, 1024);
      const skippedReason = this.normalizeOptionalTrimmedString(raw.skippedReason, 128);
      const lastStatusCode =
        Number.isInteger(raw.lastStatusCode) && raw.lastStatusCode! >= 100 && raw.lastStatusCode! <= 599
          ? raw.lastStatusCode
          : null;

      return {
        status,
        ...(canonicalIntentId ? { canonicalIntentId } : {}),
        ...(moderationActorUri ? { moderationActorUri } : {}),
        ...(activityId ? { activityId } : {}),
        ...(outboxIntentId ? { outboxIntentId } : {}),
        ...(targetActorUri ? { targetActorUri } : {}),
        ...(targetInbox ? { targetInbox } : {}),
        ...(targetDomain ? { targetDomain } : {}),
        ...(lastAttemptAt ? { lastAttemptAt } : {}),
        ...(queuedAt ? { queuedAt } : {}),
        ...(deliveredAt ? { deliveredAt } : {}),
        ...(lastError ? { lastError } : {}),
        ...(skippedReason ? { skippedReason } : {}),
        ...(lastStatusCode ? { lastStatusCode } : {})
      };
    },

    normalizeModerationAtprotoForwardingState(
      this: UserSettingsApiServiceThis,
      value: ModerationForwardingStateInput | null | undefined
    ): ModerationForwardingState {
      const raw = value && typeof value === 'object' && !Array.isArray(value) ? value : {};
      const status = ['pending', 'delivered', 'failed', 'skipped'].includes(raw.status as string)
        ? raw.status
        : 'pending';
      const canonicalIntentId = this.normalizeOptionalTrimmedString(raw.canonicalIntentId, 512);
      const serviceDid = this.normalizeOptionalTrimmedString(raw.serviceDid, 512);
      const pdsUrl = this.normalizeOptionalHttpUrl(raw.pdsUrl);
      const reporterDid = this.normalizeOptionalTrimmedString(raw.reporterDid, 512);
      const reporterHandle = this.normalizeOptionalTrimmedString(raw.reporterHandle, 512);
      const subjectDid = this.normalizeOptionalTrimmedString(raw.subjectDid, 512);
      const subjectAtUri = this.normalizeOptionalTrimmedString(raw.subjectAtUri, 2048);
      const reportId = Number.isInteger(raw.reportId) && raw.reportId! >= 0 ? raw.reportId : null;
      const lastAttemptAt = this.normalizeOptionalIsoTimestamp(raw.lastAttemptAt);
      const deliveredAt = this.normalizeOptionalIsoTimestamp(raw.deliveredAt);
      const lastError = this.normalizeOptionalTrimmedString(raw.lastError, 1024);
      const skippedReason = this.normalizeOptionalTrimmedString(raw.skippedReason, 128);
      const lastStatusCode =
        Number.isInteger(raw.lastStatusCode) && raw.lastStatusCode! >= 100 && raw.lastStatusCode! <= 599
          ? raw.lastStatusCode
          : null;

      return {
        status,
        ...(canonicalIntentId ? { canonicalIntentId } : {}),
        ...(serviceDid ? { serviceDid } : {}),
        ...(pdsUrl ? { pdsUrl } : {}),
        ...(reporterDid ? { reporterDid } : {}),
        ...(reporterHandle ? { reporterHandle } : {}),
        ...(subjectDid ? { subjectDid } : {}),
        ...(subjectAtUri ? { subjectAtUri } : {}),
        ...(reportId !== null ? { reportId } : {}),
        ...(lastAttemptAt ? { lastAttemptAt } : {}),
        ...(deliveredAt ? { deliveredAt } : {}),
        ...(lastError ? { lastError } : {}),
        ...(skippedReason ? { skippedReason } : {}),
        ...(lastStatusCode ? { lastStatusCode } : {})
      };
    },

    normalizeModerationForwardingState(
      this: UserSettingsApiServiceThis,
      value: ModerationForwardingInput | null | undefined
    ): ModerationForwarding | null {
      const raw = value && typeof value === 'object' && !Array.isArray(value) ? value : {};
      const activityPub =
        raw.activityPub && typeof raw.activityPub === 'object'
          ? this.normalizeModerationActivityPubForwardingState(raw.activityPub)
          : null;
      const atproto =
        raw.atproto && typeof raw.atproto === 'object'
          ? this.normalizeModerationAtprotoForwardingState(raw.atproto)
          : null;

      return activityPub || atproto
        ? {
            ...(activityPub ? { activityPub } : {}),
            ...(atproto ? { atproto } : {})
          }
        : null;
    },

    getModerationCaseRetryProtocols(this: UserSettingsApiServiceThis, caseRecord: ModerationCase | null | undefined) {
      if (!caseRecord || caseRecord.source !== 'local-user-report') return [];

      switch (caseRecord.subject?.authoritativeProtocol) {
        case 'ap':
          return ['activityPub'];
        case 'at':
          return ['atproto'];
        default:
          return [];
      }
    },

    normalizeModerationForwardingRetryProtocols(
      this: UserSettingsApiServiceThis,
      value: unknown,
      fallback: string[] = []
    ) {
      if (value === undefined || value === null) {
        return [...fallback];
      }

      const input = Array.isArray(value) ? value : [value];
      const normalized = [
        ...new Set(
          input
            .filter(entry => typeof entry === 'string')
            .map(entry => entry.trim())
            .filter(entry => entry === 'activityPub' || entry === 'atproto')
        )
      ];

      if (normalized.length === 0) {
        throw new MoleculerError('protocols must include "activityPub" or "atproto"', 400, 'VALIDATION_ERROR');
      }

      return normalized;
    },

    buildModerationForwardingRetryResults(
      this: UserSettingsApiServiceThis,
      caseRecord: ModerationCase | null | undefined,
      protocols: string[]
    ) {
      const results: Record<string, ForwardingRetryResult> = {};

      for (const protocol of Array.isArray(protocols) ? protocols : []) {
        if (protocol === 'activityPub') {
          const state = caseRecord?.forwarding?.activityPub || null;
          if (state?.status === 'pending' || state?.status === 'queued') {
            results.activityPub = {
              status: 'pending',
              canonicalIntentId: state.canonicalIntentId || undefined,
              reason: 'already_in_progress'
            };
          } else if (state?.status === 'delivered') {
            results.activityPub = {
              status: 'already-forwarded',
              canonicalIntentId: state.canonicalIntentId || undefined,
              reason: 'already_delivered'
            };
          }
          continue;
        }

        if (protocol === 'atproto') {
          const state = caseRecord?.forwarding?.atproto || null;
          if (state?.status === 'pending') {
            results.atproto = {
              status: 'pending',
              canonicalIntentId: state.canonicalIntentId || undefined,
              reason: 'already_in_progress'
            };
          } else if (state?.status === 'delivered') {
            results.atproto = {
              status: 'already-forwarded',
              canonicalIntentId: state.canonicalIntentId || undefined,
              reason: 'already_delivered'
            };
          }
        }
      }

      return results;
    },

    normalizeModerationForwardingRetryResultMap(
      this: UserSettingsApiServiceThis,
      value: ForwardingRetryResultsInput | null | undefined,
      protocols: string[]
    ) {
      const source = value && typeof value === 'object' && !Array.isArray(value) ? value : {};
      const normalized: Record<string, ForwardingRetryResult> = {};

      for (const protocol of Array.isArray(protocols) ? protocols : []) {
        const raw = source[protocol];
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
        const status = this.normalizeOptionalTrimmedString(raw.status, 64);
        if (
          !['pending', 'ignored', 'skipped', 'queued', 'delivered', 'already-forwarded', 'failed'].includes(
            status as string
          )
        ) {
          continue;
        }

        normalized[protocol] = {
          status,
          ...(this.normalizeOptionalTrimmedString(raw.canonicalIntentId, 512)
            ? { canonicalIntentId: this.normalizeOptionalTrimmedString(raw.canonicalIntentId, 512) }
            : {}),
          ...(this.normalizeOptionalTrimmedString(raw.reason, 128)
            ? { reason: this.normalizeOptionalTrimmedString(raw.reason, 128) }
            : {})
        };
      }

      return normalized;
    },

    normalizeOptionalTrimmedString(this: UserSettingsApiServiceThis, value: unknown, maxLen = 2048) {
      if (value === undefined || value === null) return null;
      const trimmed = String(value).trim();
      if (!trimmed) return null;
      if (trimmed.length > maxLen) {
        throw new MoleculerError(`Value exceeds maximum length (${maxLen})`, 400, 'VALIDATION_ERROR');
      }
      return trimmed;
    },

    normalizeOptionalIsoTimestamp(this: UserSettingsApiServiceThis, value: unknown) {
      const candidate = this.normalizeOptionalTrimmedString(value, 128);
      if (!candidate) return null;
      const timestamp = Date.parse(candidate);
      if (Number.isNaN(timestamp)) {
        throw new MoleculerError('Invalid ISO 8601 timestamp', 400, 'VALIDATION_ERROR');
      }
      return new Date(timestamp).toISOString();
    },

    normalizeOptionalHttpUrl(this: UserSettingsApiServiceThis, value: unknown) {
      const candidate = this.normalizeOptionalTrimmedString(value, 2048);
      if (!candidate) return null;
      try {
        const parsed = new URL(candidate);
        if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.username || parsed.password) {
          throw new Error('invalid_url');
        }
        return parsed.toString();
      } catch {
        throw new MoleculerError('Expected a valid http(s) URL', 400, 'VALIDATION_ERROR');
      }
    },

    buildModerationCaseDedupeKey(this: UserSettingsApiServiceThis, input: ModerationCaseDedupeInput) {
      const payload = JSON.stringify({
        source: input.source,
        reporterWebId: input.reporterWebId || null,
        subject: input.subject,
        reasonType: input.reasonType,
        ...(input.category ? { category: input.category } : {}),
        reason: input.reason || null,
        evidenceObjectRefs: (input.evidenceObjectRefs || []).map(ref => ref.canonicalObjectId).sort(),
        requestedForwardingRemote: input.requestedForwarding?.remote === true
      });
      return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
    },

    normalizeModerationCaseRecord(
      this: UserSettingsApiServiceThis,
      value: ModerationCaseInput | null | undefined
    ): ModerationCase {
      if (!value || typeof value !== 'object' || Array.isArray(value)) {
        throw new MoleculerError('Moderation case must be an object', 400, 'VALIDATION_ERROR');
      }

      const legacyReportedUris = Array.isArray(value.reportedUris) ? value.reportedUris.filter(Boolean) : [];
      const legacyReportedActorUris = Array.isArray(value.reportedActorUris)
        ? value.reportedActorUris.filter(Boolean)
        : [];
      const subject: ModerationSubject =
        value.subject && typeof value.subject === 'object'
          ? this.normalizeModerationSubject(value.subject, 'subject')
          : legacyReportedActorUris.length > 0
            ? {
                kind: 'account',
                actor: { activityPubActorUri: String(legacyReportedActorUris[0]).trim() },
                authoritativeProtocol: 'ap'
              }
            : {
                kind: 'object',
                object: this.normalizeModerationObjectRef(
                  {
                    canonicalObjectId:
                      legacyReportedUris[0] || `urn:moderation:case:${String(value.id || '').trim() || ulid()}`
                  },
                  'subject.object'
                ),
                authoritativeProtocol: 'ap'
              };

      const reporter =
        value.reporter && typeof value.reporter === 'object'
          ? this.normalizeModerationActorRef(value.reporter, 'reporter', { allowEmpty: true })
          : value.sourceActorUri
            ? this.normalizeModerationActorRef(
                {
                  activityPubActorUri: value.sourceActorUri,
                  webId: value.sourceActorWebId
                },
                'reporter'
              )
            : null;

      const recipient =
        value.recipient && typeof value.recipient === 'object'
          ? {
              ...(this.normalizeOptionalHttpUrl(value.recipient.webId)
                ? { webId: this.normalizeOptionalHttpUrl(value.recipient.webId) }
                : {}),
              ...(this.normalizeOptionalHttpUrl(value.recipient.activityPubActorUri)
                ? { activityPubActorUri: this.normalizeOptionalHttpUrl(value.recipient.activityPubActorUri) }
                : {})
            }
          : {
              ...(this.normalizeOptionalHttpUrl(value.recipientWebId)
                ? { webId: this.normalizeOptionalHttpUrl(value.recipientWebId) }
                : {}),
              ...(this.normalizeOptionalHttpUrl(value.recipientActorUri)
                ? { activityPubActorUri: this.normalizeOptionalHttpUrl(value.recipientActorUri) }
                : {})
            };

      const evidenceObjectRefs =
        Array.isArray(value.evidenceObjectRefs) && value.evidenceObjectRefs.length > 0
          ? this.normalizeModerationEvidenceObjectRefs(value.evidenceObjectRefs)
          : legacyReportedUris
              .filter(uri => !(subject.kind === 'account' && subject.actor!.activityPubActorUri === uri))
              .map(uri =>
                this.normalizeModerationObjectRef(
                  {
                    canonicalObjectId: uri,
                    activityPubObjectId: uri,
                    canonicalUrl: uri
                  },
                  'evidenceObjectRefs[]'
                )
              );

      const reasonType = value.reasonType
        ? this.normalizeModerationReasonType(value.reasonType)
        : this.inferModerationReasonType(value.reason);
      const reason = this.normalizeOptionalTrimmedString(value.reason, 2000);
      const requestedForwarding =
        value.requestedForwarding && typeof value.requestedForwarding === 'object'
          ? { remote: Boolean(value.requestedForwarding.remote) }
          : null;
      const clientContext =
        value.clientContext && typeof value.clientContext === 'object'
          ? {
              ...(this.normalizeOptionalTrimmedString(value.clientContext.app, 128)
                ? { app: this.normalizeOptionalTrimmedString(value.clientContext.app, 128) }
                : {}),
              ...(this.normalizeOptionalTrimmedString(value.clientContext.surface, 128)
                ? { surface: this.normalizeOptionalTrimmedString(value.clientContext.surface, 128) }
                : {})
            }
          : null;
      const id = this.normalizeOptionalTrimmedString(value.id, 256) || ulid().toLowerCase();
      const dedupeKey = value.dedupeKey
        ? this.requireModerationCaseDedupeKey(value.dedupeKey)
        : this.buildModerationCaseDedupeKey({
            source: value.source || 'local-user-report',
            reporterWebId: reporter?.webId || null,
            subject,
            reasonType,
            reason,
            evidenceObjectRefs,
            requestedForwarding
          });
      const notes = this.normalizeModerationCaseNotes(value.notes);

      return {
        id,
        source: value.source === 'activitypub-flag' ? 'activitypub-flag' : 'local-user-report',
        protocol: value.protocol === 'ap' ? 'ap' : 'activitypods',
        ...(this.normalizeOptionalTrimmedString(value.activityId, 2048)
          ? { activityId: this.normalizeOptionalTrimmedString(value.activityId, 2048) }
          : {}),
        dedupeKey,
        ...(reporter ? { reporter } : {}),
        ...(this.normalizeOptionalTrimmedString(value.inboxPath, 2048)
          ? { inboxPath: this.normalizeOptionalTrimmedString(value.inboxPath, 2048) }
          : {}),
        ...(Object.keys(recipient).length > 0 ? { recipient } : {}),
        reasonType,
        ...(reports.isReportCategory(value.category) ? { category: value.category } : {}),
        ...(reason ? { reason } : {}),
        ...(this.normalizeOptionalIsoTimestamp(value.moderatorsToldAt)
          ? { moderatorsToldAt: this.normalizeOptionalIsoTimestamp(value.moderatorsToldAt) }
          : {}),
        ...(requestedForwarding ? { requestedForwarding } : {}),
        ...(clientContext && Object.keys(clientContext).length > 0 ? { clientContext } : {}),
        subject,
        evidenceObjectRefs,
        ...(this.normalizeOptionalIsoTimestamp(value.createdAt)
          ? { createdAt: this.normalizeOptionalIsoTimestamp(value.createdAt) }
          : {}),
        receivedAt: this.normalizeOptionalIsoTimestamp(value.receivedAt) || new Date().toISOString(),
        status: ['open', 'resolved', 'dismissed'].includes(value.status as string) ? value.status! : 'open',
        relatedDecisionIds: Array.isArray(value.relatedDecisionIds)
          ? [...new Set(value.relatedDecisionIds.map(item => String(item || '').trim()).filter(Boolean))]
          : [],
        canonicalEvent: this.normalizeModerationCanonicalEventState(value.canonicalEvent),
        ...(notes.length > 0 ? { notes } : {}),
        ...(this.normalizeModerationForwardingState(value.forwarding)
          ? { forwarding: this.normalizeModerationForwardingState(value.forwarding) }
          : {}),
        ...(this.normalizeOptionalIsoTimestamp(value.updatedAt)
          ? { updatedAt: this.normalizeOptionalIsoTimestamp(value.updatedAt) }
          : {}),
        ...(this.normalizeOptionalIsoTimestamp(value.resolvedAt)
          ? { resolvedAt: this.normalizeOptionalIsoTimestamp(value.resolvedAt) }
          : {}),
        ...(this.normalizeOptionalTrimmedString(value.resolvedBy, 2048)
          ? { resolvedBy: this.normalizeOptionalTrimmedString(value.resolvedBy, 2048) }
          : {})
      };
    },

    normalizeModerationCaseNotes(this: UserSettingsApiServiceThis, value: unknown): ModerationCaseNote[] {
      if (!Array.isArray(value)) return [];

      return value
        .slice(-100)
        .map(entry => {
          if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return null;

          const id = this.normalizeOptionalTrimmedString(entry.id, 256) || ulid().toLowerCase();
          const timestamp = this.normalizeOptionalIsoTimestamp(entry.timestamp) || new Date().toISOString();
          const source = this.normalizeOptionalTrimmedString(entry.source, 128) || 'operator-note';
          const content = this.normalizeOptionalTrimmedString(entry.content, 2000);
          if (!content) return null;
          const actorUri = this.normalizeOptionalHttpUrl(entry.actorUri);
          const originalFlagId = this.normalizeOptionalTrimmedString(entry.originalFlagId, 512);

          return {
            id,
            timestamp,
            source,
            content,
            ...(actorUri ? { actorUri } : {}),
            ...(originalFlagId ? { originalFlagId } : {})
          };
        })
        .filter(Boolean) as ModerationCaseNote[];
    },

    normalizeModerationCaseList(this: UserSettingsApiServiceThis, entries: unknown) {
      const normalized = [];
      let changed = false;
      for (const entry of Array.isArray(entries) ? entries : []) {
        try {
          const next = this.normalizeModerationCaseRecord(entry);
          normalized.push(next);
          if (JSON.stringify(entry) !== JSON.stringify(next)) {
            changed = true;
          }
        } catch (err) {
          changed = true;
          this.logger.warn('[ModerationCases] Dropping invalid case entry: %s', (err as Error).message);
        }
      }
      return {
        changed,
        entries: this.sortStoredModerationCases(normalized)
      };
    },

    sortStoredModerationCases(this: UserSettingsApiServiceThis, entries: ModerationCase[]) {
      const newestFirst = [...entries].sort((left, right) => {
        const leftTs = Date.parse((left?.receivedAt || left?.updatedAt || 0) as string) || 0;
        const rightTs = Date.parse((right?.receivedAt || right?.updatedAt || 0) as string) || 0;
        return rightTs - leftTs;
      });
      return reports.keptCases(newestFirst, this.settings.auditLogMaxEntries);
    },

    /** Every few minutes: mail the moderators about new reports, and pass on again what could not be. */
    async sweepReports(this: UserSettingsApiServiceThis) {
      if (this._reportSweepRunning) return;
      this._reportSweepRunning = true;
      try {
        const service = this as unknown as reports.ReportsService;
        await reports.tellModerators(service, this.broker as unknown as Pick<reports.Ctx, 'call'>);
        await reports.retryReports(service);
      } catch (error) {
        this.logger.warn('[ModerationReport] Report sweep failed: %s', (error as ErrorFields | null)?.message);
      } finally {
        this._reportSweepRunning = false;
      }
    },

    findStoredModerationCaseById(this: UserSettingsApiServiceThis, id: unknown) {
      const normalizedId = String(id || '').trim();
      return this._moderationCases.find(entry => entry?.id === normalizedId) || null;
    },

    findStoredModerationCaseByDedupe(this: UserSettingsApiServiceThis, dedupeKey: unknown) {
      const normalizedDedupe = String(dedupeKey || '')
        .trim()
        .toLowerCase();
      return (
        this._moderationCases.find(entry => String(entry?.dedupeKey || '').toLowerCase() === normalizedDedupe) || null
      );
    },

    async replaceStoredModerationCases(this: UserSettingsApiServiceThis, entries: ModerationCase[]) {
      this._moderationCases = this.sortStoredModerationCases(entries);
      await this.saveProviderData('moderation-cases', this._moderationCases);
      return this._moderationCases;
    },

    async ingestStoredModerationCase(this: UserSettingsApiServiceThis, input: ModerationCaseInput) {
      const normalized = this.normalizeModerationCaseRecord(input);
      const duplicate =
        this.findStoredModerationCaseByDedupe(normalized.dedupeKey) || this.findStoredModerationCaseById(normalized.id);
      if (duplicate) {
        return { case: duplicate, duplicate: true };
      }

      await this.replaceStoredModerationCases([normalized, ...this._moderationCases]);
      return { case: normalized, duplicate: false };
    },

    async patchStoredModerationCase(this: UserSettingsApiServiceThis, id: unknown, patch: ModerationCaseInput) {
      const existing = this.findStoredModerationCaseById(id);
      if (!existing) return null;

      const merged = this.normalizeModerationCaseRecord({
        ...existing,
        ...patch,
        reporter:
          patch.reporter && typeof patch.reporter === 'object'
            ? { ...(existing.reporter || {}), ...patch.reporter }
            : existing.reporter,
        recipient:
          patch.recipient && typeof patch.recipient === 'object'
            ? { ...(existing.recipient || {}), ...patch.recipient }
            : existing.recipient,
        canonicalEvent:
          patch.canonicalEvent && typeof patch.canonicalEvent === 'object'
            ? { ...(existing.canonicalEvent || {}), ...patch.canonicalEvent }
            : existing.canonicalEvent,
        forwarding:
          patch.forwarding && typeof patch.forwarding === 'object'
            ? {
                ...(existing.forwarding || {}),
                ...patch.forwarding,
                activityPub:
                  patch.forwarding.activityPub && typeof patch.forwarding.activityPub === 'object'
                    ? {
                        ...((existing.forwarding && existing.forwarding.activityPub) || {}),
                        ...patch.forwarding.activityPub
                      }
                    : patch.forwarding.activityPub === null
                      ? null
                      : existing.forwarding && existing.forwarding.activityPub,
                atproto:
                  patch.forwarding.atproto && typeof patch.forwarding.atproto === 'object'
                    ? {
                        ...((existing.forwarding && existing.forwarding.atproto) || {}),
                        ...patch.forwarding.atproto
                      }
                    : patch.forwarding.atproto === null
                      ? null
                      : existing.forwarding && existing.forwarding.atproto
              }
            : existing.forwarding
      });

      await this.replaceStoredModerationCases(
        this._moderationCases.map(entry => (entry?.id === existing.id ? merged : entry))
      );

      return merged;
    },

    async enqueueModerationCaseOperation<R>(
      this: UserSettingsApiServiceThis,
      caseId: unknown,
      work: () => R | Promise<R>
    ) {
      const key = String(caseId || '')
        .trim()
        .toLowerCase();
      const previous = this._moderationCaseOperationChains.get(key) || Promise.resolve();
      const next = previous.catch(() => undefined).then(work);
      const tracked = next.finally(() => {
        if (this._moderationCaseOperationChains.get(key) === tracked) {
          this._moderationCaseOperationChains.delete(key);
        }
      });
      this._moderationCaseOperationChains.set(key, tracked);
      return tracked;
    },

    async enqueueProviderInboxEventOperation<R>(this: UserSettingsApiServiceThis, work: () => R | Promise<R>) {
      const previous = this._providerInboxEventOperationChain || Promise.resolve();
      const next = previous.catch(() => undefined).then(work);
      this._providerInboxEventOperationChain = next.catch(() => undefined);
      return next;
    },

    // ─── Provider inbox events ────────────────────────────────────────────────

    /**
     * Ingest a non-Flag provider-directed AP activity forwarded by the sidecar.
     *
     * Idempotent: a second call with the same activityId returns the existing
     * record without mutating state.
     *
     * For UndoFlag events the original Flag moderation case is patched with a
     * retraction note; ActivityPods (not the sidecar) decides case closure policy.
     * Accept, Reject, and Generic events are stored as raw provider inbox events.
     */
    async ingestStoredProviderInboxEvent(this: UserSettingsApiServiceThis, input: JsonObject) {
      // ── Normalize & validate ──────────────────────────────────────────────
      const receivedAt = this.normalizeProviderInboxTimestamp(input.receivedAt);
      const actorUri = this.requireProviderInboxHttpUrl(input.actorUri, 'actorUri');
      const envelopePath = this.normalizeProviderInboxEnvelopePath(input.envelopePath);
      const activityId = this.normalizeProviderInboxToken(input.activityId, 512);
      const objectId = this.normalizeProviderInboxToken(input.objectId, 512);
      const originalFlagId = this.normalizeProviderInboxToken(input.originalFlagId, 512);
      const requestedEventType = this.normalizeProviderInboxToken(input.eventType, 64) || 'Generic';
      const eventType = PROVIDER_INBOX_EVENT_TYPES.has(requestedEventType) ? requestedEventType : 'Generic';
      const activityType =
        eventType === 'Generic'
          ? this.normalizeProviderInboxToken(input.activityType || requestedEventType, 64)
          : eventType;
      const rawActivity = this.normalizeProviderInboxRawActivity(input.rawActivity);

      // ── Idempotency guard ─────────────────────────────────────────────────
      if (activityId) {
        const existing = this._providerInboxEvents.find(e => e.activityId === activityId);
        if (existing) {
          return { event: existing, duplicate: true };
        }
      }

      const eventId = `pie-${ulid()}`;
      const storedAt = new Date().toISOString();

      // ── UndoFlag: patch the originating case ──────────────────────────────
      if (eventType === 'UndoFlag') {
        if (originalFlagId) {
          const matchingCase = this._moderationCases.find(c => {
            const canonicalEventId = c?.canonicalEvent?.sourceEventId;
            return canonicalEventId && String(canonicalEventId).trim() === originalFlagId;
          });

          if (matchingCase) {
            await this.patchStoredModerationCase(matchingCase.id, {
              notes: [
                ...(Array.isArray(matchingCase.notes) ? matchingCase.notes : []),
                {
                  id: eventId,
                  timestamp: storedAt,
                  source: 'activitypub-undo-flag',
                  content: `Reporter retracted original flag (Undo received from ${actorUri}).`,
                  actorUri,
                  originalFlagId
                }
              ]
            });
            this.logger.info('[ProviderInbox] UndoFlag applied to moderation case %s', matchingCase.id);
          } else {
            this.logger.info('[ProviderInbox] UndoFlag received but no matching case found', {
              originalFlagId,
              actorUri
            });
          }
        }
      }

      // ── Persist the raw event ─────────────────────────────────────────────
      const event = {
        id: eventId,
        eventType,
        activityId,
        actorUri,
        envelopePath,
        receivedAt,
        storedAt,
        objectId,
        activityType,
        rawActivity
      };

      this._providerInboxEvents = [event, ...this._providerInboxEvents].slice(0, PROVIDER_INBOX_EVENTS_MAX);
      await this.saveProviderData('provider-inbox-events', this._providerInboxEvents);

      return { event, duplicate: false };
    },

    normalizeProviderInboxToken(this: UserSettingsApiServiceThis, value: unknown, maxLength: number) {
      if (value === undefined || value === null) return null;
      const normalized = String(value).trim();
      return normalized ? normalized.slice(0, maxLength) : null;
    },

    requireProviderInboxHttpUrl(this: UserSettingsApiServiceThis, value: unknown, label: string) {
      const normalized = this.normalizeProviderInboxToken(value, 2048);
      if (!normalized) {
        throw new MoleculerError(`${label} is required`, 400, 'VALIDATION_ERROR');
      }

      try {
        const parsed = new URL(normalized);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          throw new Error('unsupported_protocol');
        }
        return parsed.toString().slice(0, 2048);
      } catch {
        throw new MoleculerError(`${label} must be an absolute HTTP(S) URL`, 400, 'VALIDATION_ERROR');
      }
    },

    normalizeProviderInboxEnvelopePath(this: UserSettingsApiServiceThis, value: unknown) {
      const normalized = this.normalizeProviderInboxToken(value, 2048);
      if (!normalized) return null;
      if (normalized.startsWith('/')) return normalized;

      try {
        const parsed = new URL(normalized);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
        return parsed.toString().slice(0, 2048);
      } catch {
        return null;
      }
    },

    normalizeProviderInboxTimestamp(this: UserSettingsApiServiceThis, value: unknown) {
      const normalized = this.normalizeProviderInboxToken(value, 64);
      if (!normalized) return new Date().toISOString();

      const parsed = new Date(normalized);
      if (Number.isNaN(parsed.getTime())) {
        return new Date().toISOString();
      }
      return parsed.toISOString();
    },

    normalizeProviderInboxRawActivity(this: UserSettingsApiServiceThis, value: unknown) {
      if (value === undefined || value === null) return null;

      let raw;
      if (typeof value === 'string') {
        raw = value;
      } else {
        try {
          raw = JSON.stringify(value);
        } catch {
          raw = null;
        }
      }

      if (!raw) return null;
      return raw.length > PROVIDER_INBOX_RAW_MAX_CHARS ? raw.slice(0, PROVIDER_INBOX_RAW_MAX_CHARS) : raw;
    },

    async buildCanonicalActorRefForWebId(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      canonicalAccountId: string
    ) {
      const actor: ModerationActorRef = {
        canonicalAccountId: canonicalAccountId || webId,
        webId
      };

      try {
        const binding = await ctx.call<IdentityBinding | null>('identitybindings.getByCanonicalAccountId', {
          canonicalAccountId
        });

        if (binding?.activityPubActorUri) actor.activityPubActorUri = binding.activityPubActorUri;
        if (binding?.atprotoDid) actor.did = binding.atprotoDid;
        if (binding?.atprotoHandle) actor.handle = binding.atprotoHandle;
      } catch {
        // Keep the WebID-only reporter reference when the binding service is unavailable.
      }

      return actor;
    },

    async publishCanonicalModerationReport(this: UserSettingsApiServiceThis, caseRecord: ModerationCase) {
      if (!this.settings.mrfAdminBaseUrl || !this.settings.internalBridgeToken) {
        return { ok: false, error: 'not_configured' };
      }

      const execute = async () => {
        const response = await fetch(`${this.settings.mrfAdminBaseUrl}/internal/bridge/moderation/reports`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${this.settings.internalBridgeToken}`,
            'Content-Type': 'application/json',
            'Cache-Control': 'no-store'
          },
          body: JSON.stringify({
            caseId: caseRecord.id,
            sourceEventId: `activitypods:report:${caseRecord.id}`,
            reporterWebId: caseRecord.reporter?.webId || null,
            sourceAccountRef: caseRecord.reporter || null,
            subject: caseRecord.subject,
            reasonType: caseRecord.reasonType,
            reason: caseRecord.reason || null,
            evidenceObjectRefs: caseRecord.evidenceObjectRefs || [],
            requestedForwarding: caseRecord.requestedForwarding || null,
            clientContext: caseRecord.clientContext || null,
            createdAt: caseRecord.createdAt || caseRecord.receivedAt,
            observedAt: new Date().toISOString()
          }),
          signal: AbortSignal.timeout(this.settings.mrfTimeoutMs)
        });

        const text = await response.text();
        const payload = text ? this.tryParseJson(text) : {};
        if (!response.ok) {
          const error = new MoleculerError(
            payload?.error?.message || `Canonical report bridge failed (${response.status})`,
            response.status,
            payload?.error?.code || 'CANONICAL_REPORT_BRIDGE_FAILED'
          );
          error.retryable = response.status === 429 || response.status >= 500;
          throw error;
        }

        return payload;
      };

      try {
        const payload = await this.reportBridgeCircuit.execute(() =>
          retryWithBackoff(execute, {
            maxRetries: Math.max(0, this.settings.mrfRetries - 1),
            baseDelayMs: Math.max(25, this.settings.mrfRetryBaseDelayMs),
            maxDelayMs: Math.max(this.settings.mrfRetryBaseDelayMs, this.settings.mrfRetryMaxDelayMs),
            deadlineMs: this.settings.mrfTimeoutMs * Math.max(1, this.settings.mrfRetries),
            retryIf: err => (err as ErrorFields | null)?.retryable !== false
          })
        );
        return {
          ok: true,
          canonicalIntentId: payload?.canonicalIntentId || null
        };
      } catch (err) {
        const message =
          err instanceof CircuitOpenError
            ? err.message
            : (err as ErrorFields | null)?.message || 'canonical_report_bridge_failed';
        this.logger.warn('[ModerationReport] Failed to publish canonical report create event', {
          caseId: caseRecord.id,
          error: message
        });
        return { ok: false, error: message };
      }
    },

    async createLocalModerationReport(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      input: ModerationCaseInput
    ) {
      const canonicalAccountId = await this.resolveCanonicalAccountId(ctx, webId);
      const reporter = await this.buildCanonicalActorRefForWebId(ctx, webId, canonicalAccountId);
      const subject = this.normalizeModerationSubject(input.subject, 'subject');
      const reasonType = this.normalizeModerationReasonType(input.reasonType);
      const category = reports.isReportCategory(input.category) ? input.category : undefined;
      const reason = this.normalizeOptionalTrimmedString(input.reason, 2000);
      const evidenceObjectRefs = this.normalizeModerationEvidenceObjectRefs(input.evidenceObjectRefs);
      let requestedForwarding =
        input.requestedForwarding && typeof input.requestedForwarding === 'object'
          ? { remote: Boolean(input.requestedForwarding.remote) }
          : null;
      const clientContext =
        input.clientContext && typeof input.clientContext === 'object'
          ? {
              ...(this.normalizeOptionalTrimmedString(input.clientContext.app, 128)
                ? { app: this.normalizeOptionalTrimmedString(input.clientContext.app, 128) }
                : {}),
              ...(this.normalizeOptionalTrimmedString(input.clientContext.surface, 128)
                ? { surface: this.normalizeOptionalTrimmedString(input.clientContext.surface, 128) }
                : {})
            }
          : null;
      let dedupeKey = this.buildModerationCaseDedupeKey({
        source: 'local-user-report',
        reporterWebId: webId,
        category,
        subject,
        reasonType,
        reason,
        evidenceObjectRefs,
        requestedForwarding
      });
      let existing = this.findStoredModerationCaseByDedupe(dedupeKey);
      // The same report about something a moderator has already closed is a new one: it may have happened again.
      while (existing && existing.status !== 'open') {
        dedupeKey = reports.dedupeKeyAfter(dedupeKey, existing.id);
        existing = this.findStoredModerationCaseByDedupe(dedupeKey);
      }
      if (existing) {
        return {
          case: existing,
          duplicate: true,
          canonicalPublished: existing.canonicalEvent?.status === 'published',
          canonicalIntentId: existing.canonicalEvent?.canonicalIntentId || null
        };
      }

      if (
        requestedForwarding?.remote &&
        reports.forwardsUsedUp(
          this._moderationCases as reports.ReportCase[],
          webId,
          subject as reports.ReportCase['subject']
        )
      ) {
        requestedForwarding = { remote: false };
      }

      const now = new Date().toISOString();
      const created = await this.ingestStoredModerationCase({
        id: ulid().toLowerCase(),
        source: 'local-user-report',
        protocol: 'activitypods',
        dedupeKey,
        reporter,
        reasonType,
        category,
        reason,
        requestedForwarding,
        clientContext,
        subject,
        evidenceObjectRefs,
        createdAt: now,
        receivedAt: now,
        status: 'open',
        relatedDecisionIds: [],
        canonicalEvent: {
          status: 'pending'
        }
      });

      if (created.duplicate) {
        // Pressed twice at once: the other press made the case and publishes it.
        return {
          case: created.case,
          duplicate: true,
          canonicalPublished: created.case.canonicalEvent?.status === 'published',
          canonicalIntentId: created.case.canonicalEvent?.canonicalIntentId || null
        };
      }

      const publishResult = await this.publishCanonicalModerationReport(created.case);
      const canonicalPatch = publishResult.ok
        ? {
            canonicalEvent: {
              status: 'published',
              canonicalIntentId: publishResult.canonicalIntentId || undefined,
              lastAttemptAt: now,
              publishedAt: now,
              lastError: undefined
            }
          }
        : {
            canonicalEvent: {
              status: 'failed',
              lastAttemptAt: now,
              lastError: publishResult.error
            }
          };
      const updatedCase = (await this.patchStoredModerationCase(created.case.id, canonicalPatch)) || created.case;

      return {
        case: updatedCase,
        duplicate: false,
        canonicalPublished: publishResult.ok,
        canonicalIntentId: publishResult.canonicalIntentId || null
      };
    },

    parseProviderActors(this: UserSettingsApiServiceThis, raw: unknown) {
      const values = String(raw || '')
        .split(',')
        .map(value => value.trim())
        .filter(Boolean)
        .map(value => value.toLowerCase());

      return new Set(values);
    },

    actorKeyCandidates(this: UserSettingsApiServiceThis, webId: unknown) {
      const keys = new Set<string>();
      const normalized = String(webId || '').trim();
      if (!normalized) return keys;

      keys.add(normalized.toLowerCase());

      try {
        const url = new URL(normalized);
        const hostPath = `${url.host}${url.pathname}`.replace(/\/+$/, '').toLowerCase();
        if (hostPath) keys.add(hostPath);

        const segments = url.pathname.split('/').filter(Boolean);
        const username = segments[0]?.toLowerCase();
        if (username) keys.add(username);
      } catch {
        // If webId is malformed, keep only the normalized raw form.
      }

      return keys;
    },

    isProviderActor(this: UserSettingsApiServiceThis, webId: unknown) {
      if (this.providerActors.has('*')) return true;
      if (this.providerActors.size === 0) return false;

      const candidates = this.actorKeyCandidates(webId);
      for (const candidate of candidates) {
        if (this.providerActors.has(candidate)) return true;
      }

      return false;
    },

    sanitizePathSegment(this: UserSettingsApiServiceThis, value: unknown, name: string) {
      if (!value || typeof value !== 'string') {
        throw new MoleculerError(`${name} is required`, 400, 'VALIDATION_ERROR');
      }

      const trimmed = value.trim();
      if (!/^[A-Za-z0-9._:-]+$/.test(trimmed)) {
        throw new MoleculerError(`${name} contains invalid characters`, 400, 'VALIDATION_ERROR');
      }

      return trimmed;
    },

    requirePlainObject(this: UserSettingsApiServiceThis, value: unknown, name: string) {
      if (!value || typeof value !== 'object' || Array.isArray(value)) {
        throw new MoleculerError(`${name} must be an object`, 400, 'VALIDATION_ERROR');
      }
      return value as JsonObject;
    },

    pickAllowedTraceQuery(this: UserSettingsApiServiceThis, query: object) {
      const out: Record<string, string> = {};
      for (const [key, value] of Object.entries(query)) {
        if (!MRF_TRACE_QUERY_KEYS.has(key)) continue;
        if (value === undefined || value === null || value === '') continue;
        out[key] = String(value).slice(0, 512);
      }
      return out;
    },

    pickAllowedMetricsQuery(this: UserSettingsApiServiceThis, query: object) {
      const out: Record<string, string> = {};
      for (const [key, value] of Object.entries(query)) {
        if (!MRF_METRICS_QUERY_KEYS.has(key)) continue;
        if (value === undefined || value === null || value === '') continue;
        out[key] = String(value).slice(0, 512);
      }
      return out;
    },

    pickModerationQuery(this: UserSettingsApiServiceThis, query: object = {}) {
      const out: Record<string, string> = {};
      for (const [key, value] of Object.entries(query)) {
        if (!MODERATION_QUERY_KEYS.has(key)) continue;
        if (value === undefined || value === null || value === '') continue;
        out[key] = String(value).slice(0, 512);
      }
      return out;
    },

    buildModerationDecisionCachePage(this: UserSettingsApiServiceThis, query: QueryValues = {}) {
      const limit = Math.min(Number(query.limit) || 100, 500);
      const cursor = typeof query.cursor === 'string' ? query.cursor.trim() : '';
      const includeRevoked = query.includeRevoked !== 'false';
      const action = typeof query.action === 'string' ? query.action : '';
      const targetAtDid = typeof query.targetAtDid === 'string' ? query.targetAtDid : '';
      const targetActorUri = typeof query.targetActorUri === 'string' ? query.targetActorUri : '';
      const targetWebId = typeof query.targetWebId === 'string' ? query.targetWebId : '';

      const ordered = [...this._moderationDecisions].reverse().filter(entry => {
        if (!includeRevoked && entry?.revoked) return false;
        if (action && entry?.action !== action) return false;
        if (targetAtDid && entry?.targetAtDid !== targetAtDid) return false;
        if (targetActorUri && entry?.targetActorUri !== targetActorUri) return false;
        if (targetWebId && entry?.targetWebId !== targetWebId) return false;
        return true;
      });

      let start = 0;
      if (cursor) {
        const cursorIndex = ordered.findIndex(entry => entry?.id === cursor);
        start = cursorIndex >= 0 ? cursorIndex + 1 : 0;
      }

      const data = ordered.slice(start, start + limit);
      const nextCursor = start + limit < ordered.length ? data[data.length - 1]?.id || null : null;
      return {
        data,
        cursor: nextCursor,
        total: ordered.length,
        source: 'local'
      };
    },

    mergeModerationCaseCache(this: UserSettingsApiServiceThis, entries: ModerationCase[] = []) {
      const ordered = Array.isArray(this._moderationCases) ? [...this._moderationCases] : [];
      const byId = new Map(ordered.map(entry => [entry?.id, entry]));
      let changed = false;

      for (const entry of entries) {
        if (!entry?.id) continue;
        const existing = byId.get(entry.id);
        const nextSerialized = JSON.stringify(entry);
        if (!existing || JSON.stringify(existing) !== nextSerialized) {
          byId.set(entry.id, entry);
          changed = true;
        }
      }

      const merged = [...byId.values()]
        .filter(Boolean)
        .sort((left, right) => {
          const leftTs = Date.parse((left?.receivedAt || left?.updatedAt || 0) as string) || 0;
          const rightTs = Date.parse((right?.receivedAt || right?.updatedAt || 0) as string) || 0;
          return rightTs - leftTs;
        })
        .slice(0, this.settings.auditLogMaxEntries);

      return {
        changed,
        entries: merged
      };
    },

    buildModerationCaseCachePage(this: UserSettingsApiServiceThis, query: QueryValues = {}) {
      const limit = Math.min(Number(query.limit) || 100, 500);
      const cursor = typeof query.cursor === 'string' ? query.cursor.trim() : '';
      const source = typeof query.source === 'string' ? query.source : '';
      const status = typeof query.status === 'string' ? query.status : '';
      const sourceActorUri = typeof query.sourceActorUri === 'string' ? query.sourceActorUri : '';
      const recipientWebId = typeof query.recipientWebId === 'string' ? query.recipientWebId : '';
      const reportedActorUri = typeof query.reportedActorUri === 'string' ? query.reportedActorUri : '';

      const ordered = this.sortStoredModerationCases(this._moderationCases).filter(entry => {
        if (source && entry?.source !== source) return false;
        if (status && entry?.status !== status) return false;
        if (sourceActorUri && entry?.reporter?.activityPubActorUri !== sourceActorUri) return false;
        if (recipientWebId && entry?.recipient?.webId !== recipientWebId) return false;
        if (reportedActorUri && !this.caseMatchesReportedActorUri(entry, reportedActorUri)) return false;
        return true;
      });

      let start = 0;
      if (cursor) {
        const cursorIndex = ordered.findIndex(entry => entry?.id === cursor);
        start = cursorIndex >= 0 ? cursorIndex + 1 : 0;
      }

      const data = ordered.slice(start, start + limit);
      const nextCursor = start + limit < ordered.length ? data[data.length - 1]?.id || null : null;
      return {
        data,
        cursor: nextCursor,
        total: ordered.length,
        source: 'local'
      };
    },

    caseBelongsToReporter(this: UserSettingsApiServiceThis, entry: ModerationCase | null | undefined, webId: unknown) {
      return Boolean(entry?.reporter?.webId && String(entry.reporter.webId).trim() === String(webId).trim());
    },

    buildOwnerModerationCasePage(this: UserSettingsApiServiceThis, webId: string, query: QueryValues = {}) {
      const limit = Math.min(Number(query.limit) || 100, 500);
      const cursor = typeof query.cursor === 'string' ? query.cursor.trim() : '';
      const status = typeof query.status === 'string' ? query.status : '';
      const source = typeof query.source === 'string' ? query.source : '';

      const ordered = this.sortStoredModerationCases(this._moderationCases).filter(entry => {
        if (!this.caseBelongsToReporter(entry, webId)) return false;
        if (status && entry?.status !== status) return false;
        if (source && entry?.source !== source) return false;
        return true;
      });

      let start = 0;
      if (cursor) {
        const cursorIndex = ordered.findIndex(entry => entry?.id === cursor);
        start = cursorIndex >= 0 ? cursorIndex + 1 : 0;
      }

      const data = ordered.slice(start, start + limit);
      const nextCursor = start + limit < ordered.length ? data[data.length - 1]?.id || null : null;
      return {
        data,
        cursor: nextCursor,
        total: ordered.length,
        source: 'local'
      };
    },

    caseMatchesReportedActorUri(
      this: UserSettingsApiServiceThis,
      entry: ModerationCase | null | undefined,
      actorUri: string
    ) {
      if (!entry || !actorUri) return false;
      if (entry.subject?.kind === 'account' && entry.subject?.actor?.activityPubActorUri === actorUri) {
        return true;
      }
      if (entry.subject?.kind === 'object' && entry.subject?.owner?.activityPubActorUri === actorUri) {
        return true;
      }
      return false;
    },

    async buildOwnerModerationDecisionPage(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      query: QueryValues = {}
    ) {
      const binding = await this.getOptionalIdentityBindingForWebId(ctx, webId);
      const targetWebId = String(webId).trim();
      const targetActorUri = this.normalizeOptionalHttpUrl(binding?.activityPubActorUri);
      const targetAtDid = this.normalizeOptionalTrimmedString(binding?.atprotoDid, 512);
      const mergedQuery = {
        ...query,
        ...(query.targetWebId ? {} : targetWebId ? { targetWebId } : {}),
        ...(query.targetActorUri ? {} : targetActorUri ? { targetActorUri } : {}),
        ...(query.targetAtDid ? {} : targetAtDid ? { targetAtDid } : {})
      };

      return this.buildModerationDecisionCachePage(mergedQuery);
    },

    async emitPrivateModerationNotification(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      principal: unknown,
      payload: JsonObject
    ) {
      const normalizedPrincipal = this.normalizeOptionalHttpUrl(principal);
      if (!normalizedPrincipal) return false;

      try {
        await ctx.call('realtime-private-emitter.publish', {
          topic: 'notifications',
          event: 'notification',
          principal: normalizedPrincipal,
          id: `moderation:${ulid().toLowerCase()}`,
          payload: {
            scope: 'moderation',
            emittedAt: new Date().toISOString(),
            link: '/settings/moderation/reports',
            ...payload
          }
        });
        return true;
      } catch (error) {
        this.logger.warn('[ModerationNotifications] Failed to emit private moderation notification', {
          principal: normalizedPrincipal,
          kind: payload?.kind,
          error: (error as ErrorFields | null)?.message
        });
        return false;
      }
    },

    async emitModerationReportCreatedNotification(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      caseRecord: ModerationCase
    ) {
      const reporterWebId = this.normalizeOptionalHttpUrl(caseRecord?.reporter?.webId);
      if (!reporterWebId) return false;

      return this.emitPrivateModerationNotification(ctx, reporterWebId, {
        kind: 'moderation.report.created',
        title: 'Report submitted',
        body: caseRecord?.requestedForwarding?.remote
          ? 'Your report was saved and remote forwarding was requested where supported.'
          : 'Your report was saved for provider review.',
        caseId: caseRecord.id,
        status: caseRecord.status,
        reasonType: caseRecord.reasonType,
        authoritativeProtocol: caseRecord?.subject?.authoritativeProtocol || 'local'
      });
    },

    async emitModerationCaseUpdateNotifications(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      previousCase: ModerationCase | null | undefined,
      nextCase: ModerationCase | null | undefined
    ) {
      const reporterWebId = this.normalizeOptionalHttpUrl(nextCase?.reporter?.webId);
      if (!reporterWebId || !nextCase) return false;

      const messages = [];
      if (previousCase?.status !== nextCase?.status) {
        if (nextCase.status === 'resolved') {
          messages.push('A moderator resolved your report.');
        } else if (nextCase.status === 'dismissed') {
          messages.push('A moderator dismissed your report.');
        } else if (nextCase.status === 'open' && previousCase?.status && previousCase.status !== 'open') {
          messages.push('Your report was reopened for further review.');
        }
      }

      const previousApStatus = previousCase?.forwarding?.activityPub?.status || null;
      const nextApStatus = nextCase?.forwarding?.activityPub?.status || null;
      if (previousApStatus !== nextApStatus) {
        if (nextApStatus === 'pending') {
          messages.push('Your report is being prepared for remote ActivityPub forwarding.');
        } else if (nextApStatus === 'queued') {
          messages.push('Your report was queued for remote ActivityPub forwarding.');
        } else if (nextApStatus === 'delivered') {
          messages.push('Your report was delivered to the remote ActivityPub server.');
        } else if (nextApStatus === 'failed') {
          messages.push('Remote ActivityPub forwarding failed.');
        } else if (nextApStatus === 'skipped') {
          messages.push('Remote ActivityPub forwarding was skipped.');
        }
      }

      const previousAtStatus = previousCase?.forwarding?.atproto?.status || null;
      const nextAtStatus = nextCase?.forwarding?.atproto?.status || null;
      if (previousAtStatus !== nextAtStatus) {
        if (nextAtStatus === 'pending') {
          messages.push('Your report is being sent to the remote AT Protocol moderation service.');
        } else if (nextAtStatus === 'delivered') {
          messages.push('Your report was delivered to the remote AT Protocol moderation service.');
        } else if (nextAtStatus === 'failed') {
          messages.push('Remote AT Protocol forwarding failed.');
        } else if (nextAtStatus === 'skipped') {
          messages.push('Remote AT Protocol forwarding was skipped.');
        }
      }

      if (messages.length === 0) return false;

      return this.emitPrivateModerationNotification(ctx, reporterWebId, {
        kind: 'moderation.report.updated',
        title: 'Report update',
        body: messages.join(' '),
        caseId: nextCase.id,
        status: nextCase.status,
        reasonType: nextCase.reasonType,
        forwarding: {
          activityPub: nextApStatus,
          atproto: nextAtStatus
        }
      });
    },

    async resolveDecisionNotificationPrincipal(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      decision: ModerationDecision | null | undefined
    ) {
      const explicitWebId = this.normalizeOptionalHttpUrl(decision?.targetWebId);
      if (explicitWebId) return explicitWebId;

      const targetAtDid = this.normalizeOptionalTrimmedString(decision?.targetAtDid, 512);
      if (targetAtDid) {
        try {
          const projection = await ctx.call<{ webId?: string } | null>('internal-identity-projection.getByDid', {
            atprotoDid: targetAtDid
          });
          return this.normalizeOptionalHttpUrl(projection?.webId);
        } catch (error) {
          this.logger.debug?.('[ModerationNotifications] Failed to resolve local DID target', {
            targetAtDid,
            error: (error as ErrorFields | null)?.message
          });
        }
      }

      const targetHandle = this.normalizeOptionalTrimmedString(decision?.targetHandle, 512);
      if (targetHandle) {
        try {
          const projection = await ctx.call<{ webId?: string } | null>('internal-identity-projection.getByHandle', {
            atprotoHandle: targetHandle.toLowerCase()
          });
          return this.normalizeOptionalHttpUrl(projection?.webId);
        } catch (error) {
          this.logger.debug?.('[ModerationNotifications] Failed to resolve local handle target', {
            targetHandle,
            error: (error as ErrorFields | null)?.message
          });
        }
      }

      return null;
    },

    async emitModerationDecisionNotification(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      decision: ModerationDecision,
      lifecycle: string
    ) {
      const principal = await this.resolveDecisionNotificationPrincipal(ctx, decision);
      if (!principal) return false;

      const action = this.normalizeOptionalTrimmedString(decision?.action, 64) || 'moderation';
      const protocols = this.normalizeOptionalTrimmedString(decision?.protocols, 32) || 'none';
      const reason = this.normalizeOptionalTrimmedString(decision?.reason, 500);

      return this.emitPrivateModerationNotification(ctx, principal, {
        kind: lifecycle === 'revoked' ? 'moderation.decision.revoked' : 'moderation.decision.applied',
        title: lifecycle === 'revoked' ? 'Moderation action revoked' : 'Moderation action applied',
        body:
          lifecycle === 'revoked'
            ? `A previous ${action} moderation action affecting your pod identity was revoked.`
            : `A ${action} moderation action affecting your pod identity was applied.`,
        decisionId: decision?.id || null,
        action,
        protocols,
        ...(reason ? { reason } : {}),
        ...(decision?.sourceCaseId ? { sourceCaseId: decision.sourceCaseId } : {})
      });
    },

    async mrfProxy(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      { method, path, permission, body }: MrfRequest
    ) {
      const webId = this.requireWebId(ctx);

      if (!this.isProviderActor(webId)) {
        throw new MoleculerError('Provider access is required', 403, 'PROVIDER_ACCESS_REQUIRED');
      }

      if (!this.settings.mrfAdminToken) {
        throw new MoleculerError('MRF control plane is not configured', 503, 'MRF_NOT_CONFIGURED');
      }

      const requestId = ctx.meta.requestID || ctx.meta.requestId || ctx.meta.$requestID || ctx.id || ulid();

      const execute = async () => {
        const url = `${this.settings.mrfAdminBaseUrl}${path}`;
        const response = await fetch(url, {
          method,
          headers: {
            Authorization: `Bearer ${this.settings.mrfAdminToken}`,
            'Content-Type': 'application/json',
            'X-Request-Id': String(requestId),
            'X-Provider-Actor': webId,
            'X-Provider-Permissions': permission
          },
          body: body ? JSON.stringify(body) : undefined,
          signal: AbortSignal.timeout(this.settings.mrfTimeoutMs)
        });

        const text = await response.text();
        const payload = text ? this.tryParseJson(text) : {};

        if (!response.ok) {
          const code = payload?.error?.code || 'MRF_PROXY_ERROR';
          const message = payload?.error?.message || `MRF request failed (${response.status})`;

          if (response.status === 401 || response.status === 403) {
            throw new MoleculerError('MRF backend authorization failed', 502, 'MRF_BACKEND_AUTH', {
              requestId,
              upstreamCode: code
            });
          }

          const error = new MoleculerError(message, response.status, code, {
            requestId,
            upstreamCode: code,
            details: payload?.error?.details
          });

          error.retryable = response.status === 429 || response.status >= 500;
          throw error;
        }

        return payload;
      };

      try {
        return await this.mrfCircuit.execute(() =>
          retryWithBackoff(execute, {
            maxRetries: Math.max(0, this.settings.mrfRetries - 1),
            baseDelayMs: Math.max(25, this.settings.mrfRetryBaseDelayMs),
            maxDelayMs: Math.max(this.settings.mrfRetryBaseDelayMs, this.settings.mrfRetryMaxDelayMs),
            retryIf: err => (err as ErrorFields | null)?.retryable !== false
          })
        );
      } catch (err) {
        if (err instanceof CircuitOpenError) {
          throw new MoleculerError('MRF control plane is temporarily unavailable', 503, 'MRF_CIRCUIT_OPEN');
        }
        throw err;
      }
    },

    tryParseJson(this: UserSettingsApiServiceThis, text: string): MrfPayload {
      try {
        return JSON.parse(text);
      } catch {
        return {};
      }
    },

    normalizeDomainLike(this: UserSettingsApiServiceThis, value: unknown, fieldName = 'domain') {
      const candidate = String(value || '')
        .trim()
        .toLowerCase();
      if (!candidate) {
        throw new MoleculerError(`${fieldName} is required`, 400, 'VALIDATION_ERROR');
      }

      const withoutWildcard = candidate.startsWith('*.') ? candidate.slice(2) : candidate;
      const urlLike = /^[a-z][a-z0-9+.-]*:\/\//i.test(withoutWildcard) ? withoutWildcard : `https://${withoutWildcard}`;

      try {
        const parsed = new URL(urlLike);
        if (!parsed.hostname) {
          throw new Error('missing_host');
        }
        return parsed.hostname.toLowerCase();
      } catch {
        throw new MoleculerError(`Invalid ${fieldName}`, 400, 'VALIDATION_ERROR');
      }
    },

    normalizeFediseerSourceDomains(this: UserSettingsApiServiceThis, values: unknown) {
      const unique = new Set<string>();
      for (const value of Array.isArray(values) ? values : []) {
        if (value === undefined || value === null || value === '') continue;
        unique.add(this.normalizeDomainLike(value, 'sourceDomain'));
      }
      return [...unique];
    },

    splitFediseerList(this: UserSettingsApiServiceThis, value: unknown) {
      if (Array.isArray(value)) {
        return [...new Set(value.map(item => (typeof item === 'string' ? item.trim() : '')).filter(Boolean))];
      }

      if (typeof value === 'string' && value.trim().length > 0) {
        return [
          ...new Set(
            value
              .split(',')
              .map(item => item.trim())
              .filter(Boolean)
          )
        ];
      }

      return [];
    },

    extractFediseerItems(
      this: UserSettingsApiServiceThis,
      payload: JsonObject | FediseerItemValue[] | null | undefined
    ): FediseerItemValue[] {
      if (Array.isArray(payload)) return payload;
      if (!payload || typeof payload !== 'object') return [];

      for (const key of ['instances', 'data', 'items', 'results', 'domains']) {
        if (Array.isArray(payload[key])) {
          return payload[key];
        }
      }

      return [];
    },

    normalizeFediseerSignalEntries(
      this: UserSettingsApiServiceThis,
      items: FediseerItemValue[],
      signal: string,
      fallbackSourceDomains: string[]
    ) {
      const out = [];

      for (const item of items) {
        if (typeof item === 'string') {
          try {
            out.push({
              targetDomain: this.normalizeDomainLike(item, 'targetDomain'),
              signal,
              sourceDomains: [...fallbackSourceDomains],
              reasons: [],
              evidence: [],
              count: 1
            });
          } catch {
            // Ignore malformed domains in remote payloads.
          }
          continue;
        }

        if (!item || typeof item !== 'object') continue;

        const targetCandidate =
          item.domain ||
          item.hostname ||
          item.host ||
          item.instance ||
          item.name ||
          item.domain_name ||
          item.instance_domain ||
          item?.instance?.domain ||
          item?.instance?.name ||
          item?.instance?.host;

        let targetDomain;
        try {
          targetDomain = this.normalizeDomainLike(targetCandidate, 'targetDomain');
        } catch {
          continue;
        }

        const sourceDomainCandidates = [
          ...(Array.isArray(item.sourceDomains) ? item.sourceDomains : []),
          ...(Array.isArray(item.source_domains) ? item.source_domains : []),
          ...this.splitFediseerList(item.sources),
          ...this.splitFediseerList(item.domains),
          ...this.splitFediseerList(item.censured_by),
          ...this.splitFediseerList(item.hesitated_by),
          ...this.splitFediseerList(item.endorsed_by),
          ...this.splitFediseerList(item.source),
          ...this.splitFediseerList(item.source_domain),
          ...this.splitFediseerList(item.given_by)
        ];

        let sourceDomains = [...fallbackSourceDomains];
        if (sourceDomainCandidates.length > 0) {
          try {
            sourceDomains = this.normalizeFediseerSourceDomains(sourceDomainCandidates);
          } catch {
            sourceDomains = [...fallbackSourceDomains];
          }
        }

        const reasons = this.splitFediseerList(
          item[`${signal}_reasons`] || item.reasons || item.reason || item.comment || item.comments
        ).slice(0, 20);
        const evidence = this.splitFediseerList(
          item[`${signal}_evidence`] || item.evidence || item.details || item.notes
        ).slice(0, 10);
        const countValue = Number(
          item[`${signal}_count`] ?? item.count ?? item.instance_count ?? item.votes ?? (sourceDomains.length || 1)
        );

        out.push({
          targetDomain,
          signal,
          sourceDomains,
          reasons,
          evidence,
          count: Number.isFinite(countValue) ? Math.max(1, Math.trunc(countValue)) : 1
        });
      }

      return out;
    },

    buildFediseerServiceUrl(this: UserSettingsApiServiceThis, pathname: string) {
      const base = String(this.settings.fediseerBaseUrl || FEDISEER_DEFAULT_BASE_URL).trim();
      if (!base) {
        throw new MoleculerError('Fediseer is not configured', 503, 'FEDISEER_NOT_CONFIGURED');
      }

      const normalizedBase = base.endsWith('/') ? base : `${base}/`;
      return new URL(pathname.replace(/^\//, ''), normalizedBase);
    },

    async fetchFediseerSignalEntries(
      this: UserSettingsApiServiceThis,
      endpoint: string,
      sourceDomains: unknown[],
      signal: string,
      maxPages = 3
    ) {
      const normalizedSources = this.normalizeFediseerSourceDomains(sourceDomains);
      if (normalizedSources.length === 0) return [];

      const entries = [];
      const seenPageFingerprints = new Set();

      for (let page = 1; page <= maxPages; page += 1) {
        const endpointUrl = this.buildFediseerServiceUrl(
          `api/v1/${endpoint}/${encodeURIComponent(normalizedSources.join(','))}`
        );
        endpointUrl.searchParams.set('page', String(page));
        endpointUrl.searchParams.set('per_page', String(FEDISEER_PAGE_SIZE));

        const execute = async () => {
          const response = await fetch(endpointUrl.toString(), {
            method: 'GET',
            headers: {
              accept: 'application/json',
              ...(this.settings.fediseerApiKey ? { apikey: this.settings.fediseerApiKey } : {})
            },
            signal: AbortSignal.timeout(Math.max(1000, this.settings.mrfTimeoutMs))
          });

          const text = await response.text();
          const payload = text ? this.tryParseJson(text) : {};
          if (!response.ok) {
            const error = new MoleculerError(
              payload?.message || `Fediseer request failed (${response.status})`,
              response.status,
              'FEDISEER_FETCH_FAILED'
            );
            error.retryable = response.status === 429 || response.status >= 500;
            throw error;
          }

          return payload;
        };

        const payload = await retryWithBackoff(execute, {
          maxRetries: Math.max(0, this.settings.mrfRetries - 1),
          baseDelayMs: Math.max(25, this.settings.mrfRetryBaseDelayMs),
          maxDelayMs: Math.max(this.settings.mrfRetryBaseDelayMs, this.settings.mrfRetryMaxDelayMs),
          retryIf: err => (err as ErrorFields | null)?.retryable !== false
        });

        const pageEntries = this.normalizeFediseerSignalEntries(
          this.extractFediseerItems(payload),
          signal,
          normalizedSources
        );
        if (pageEntries.length === 0) break;

        const fingerprint = JSON.stringify(
          pageEntries
            .map(entry => `${entry.targetDomain}|${entry.signal}|${entry.sourceDomains.join(',')}`)
            .slice(0, 64)
        );
        if (seenPageFingerprints.has(fingerprint)) {
          break;
        }
        seenPageFingerprints.add(fingerprint);

        entries.push(...pageEntries);
        if (pageEntries.length < FEDISEER_PAGE_SIZE) break;
      }

      const deduped = new Map<string, FediseerSignalEntry>();
      for (const entry of entries) {
        const key = `${entry.signal}:${entry.targetDomain}`;
        const existing = deduped.get(key);
        if (!existing) {
          deduped.set(key, {
            ...entry,
            sourceDomains: [...new Set(entry.sourceDomains)],
            reasons: [...new Set(entry.reasons)],
            evidence: [...new Set(entry.evidence)]
          });
          continue;
        }

        deduped.set(key, {
          ...existing,
          sourceDomains: [...new Set([...(existing.sourceDomains || []), ...(entry.sourceDomains || [])])],
          reasons: [...new Set([...(existing.reasons || []), ...(entry.reasons || [])])],
          evidence: [...new Set([...(existing.evidence || []), ...(entry.evidence || [])])],
          count: Math.max(Number(existing.count || 1), Number(entry.count || 1))
        });
      }

      return [...deduped.values()].sort((left, right) => left.targetDomain.localeCompare(right.targetDomain));
    },

    aggregateFediseerSignalEntries(
      this: UserSettingsApiServiceThis,
      entries: FediseerSignalEntry[],
      { censureAction, hesitationAction }: { censureAction: string; hesitationAction: string }
    ) {
      const byDomain = new Map<string, FediseerDomainRule>();

      for (const entry of entries) {
        if (!entry?.targetDomain) continue;
        const nextAction = entry.signal === 'censure' ? censureAction : hesitationAction;
        const existing = byDomain.get(entry.targetDomain) || {
          targetDomain: entry.targetDomain,
          ruleId: `${FEDISEER_MANAGED_RULE_PREFIX}${entry.targetDomain}`,
          action: nextAction,
          signals: [],
          sourceDomains: [],
          reasons: [],
          evidence: [],
          censureCount: 0,
          hesitationCount: 0
        };

        const strongerAction = existing.action === 'reject' || nextAction === 'reject' ? 'reject' : 'filter';
        existing.action = strongerAction;
        existing.signals = [...new Set([...(existing.signals || []), entry.signal])];
        existing.sourceDomains = [...new Set([...(existing.sourceDomains || []), ...(entry.sourceDomains || [])])];
        existing.reasons = [...new Set([...(existing.reasons || []), ...(entry.reasons || [])])].slice(0, 20);
        existing.evidence = [...new Set([...(existing.evidence || []), ...(entry.evidence || [])])].slice(0, 10);
        if (entry.signal === 'censure') {
          existing.censureCount += Number(entry.count || 1);
        } else {
          existing.hesitationCount += Number(entry.count || 1);
        }

        byDomain.set(entry.targetDomain, existing);
      }

      return [...byDomain.values()]
        .map(entry => ({
          ...entry,
          reason: this.buildFediseerRuleReason(entry)
        }))
        .sort((left, right) => {
          const actionRank = left.action === right.action ? 0 : left.action === 'reject' ? -1 : 1;
          return actionRank || left.targetDomain.localeCompare(right.targetDomain);
        });
    },

    buildFediseerRuleReason(this: UserSettingsApiServiceThis, entry: FediseerDomainRule) {
      const sourcePreview = (entry.sourceDomains || []).slice(0, 4).join(', ');
      const sourceSuffix =
        Array.isArray(entry.sourceDomains) && entry.sourceDomains.length > 4
          ? ` and ${entry.sourceDomains.length - 4} more`
          : '';
      const signalSummary = [
        entry.censureCount > 0 ? `${entry.censureCount} censure${entry.censureCount === 1 ? '' : 's'}` : null,
        entry.hesitationCount > 0
          ? `${entry.hesitationCount} hesitation${entry.hesitationCount === 1 ? '' : 's'}`
          : null
      ]
        .filter(Boolean)
        .join(', ');
      const reasonSummary =
        Array.isArray(entry.reasons) && entry.reasons.length > 0
          ? ` Reasons: ${entry.reasons.slice(0, 3).join(', ')}${entry.reasons.length > 3 ? ', ...' : ''}.`
          : '';

      return [
        `Fediseer ${entry.action} import for ${entry.targetDomain}.`,
        signalSummary ? ` Signals: ${signalSummary}.` : '',
        sourcePreview ? ` Sources: ${sourcePreview}${sourceSuffix}.` : '',
        reasonSummary
      ]
        .join('')
        .trim()
        .slice(0, 500);
    },

    async getFediseerSourceDomainsForWebId(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const trustSources = await this.listByContainer(ctx, webId, 'trust-sources', { seedProviderDefaults: false });
      return this.normalizeFediseerSourceDomains(
        trustSources
          .filter(item => item?.enabled !== false && String(item?.sourceType || '').toLowerCase() === 'fediseer')
          .map(item => item?.source)
      );
    },

    async applyFediseerRules(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      entries: FediseerDomainRule[],
      { replaceExisting }: { replaceExisting: boolean }
    ) {
      const moduleResponse = await this.mrfProxy(ctx, {
        method: 'GET',
        path: '/internal/admin/mrf/modules/activitypub-subject-policy',
        permission: 'provider:read'
      });

      const moduleConfig = moduleResponse?.data?.config || {};
      const revision = Number.isInteger(moduleConfig?.revision) ? moduleConfig.revision : 0;
      const currentRules = Array.isArray(moduleConfig?.config?.rules) ? moduleConfig.config.rules : [];
      const manualRules = currentRules.filter(rule => !String(rule?.id || '').startsWith(FEDISEER_MANAGED_RULE_PREFIX));
      const existingFediseerRules = currentRules.filter(rule =>
        String(rule?.id || '').startsWith(FEDISEER_MANAGED_RULE_PREFIX)
      );
      const nextFediseerRules = entries.map(entry => ({
        id: entry.ruleId,
        action: entry.action,
        domain: entry.targetDomain,
        reason: entry.reason,
        createdAt: new Date().toISOString(),
        createdBy: webId
      }));

      const mergedRules = replaceExisting
        ? [...manualRules, ...nextFediseerRules]
        : [
            ...manualRules,
            ...existingFediseerRules.filter(rule => !nextFediseerRules.some(nextRule => nextRule.id === rule.id)),
            ...nextFediseerRules
          ];

      if (mergedRules.length > 1000) {
        throw new MoleculerError(
          `Fediseer sync would exceed the ActivityPub subject-policy limit of 1000 rules (${mergedRules.length})`,
          400,
          'FEDISEER_RULE_LIMIT_EXCEEDED',
          { totalRules: mergedRules.length }
        );
      }

      const nextMode = moduleConfig?.mode === 'disabled' ? 'enforce' : moduleConfig?.mode || 'enforce';
      const patchResponse = await this.mrfProxy(ctx, {
        method: 'PATCH',
        path: '/internal/admin/mrf/modules/activitypub-subject-policy',
        permission: 'provider:write',
        body: {
          enabled: true,
          mode: nextMode,
          config: {
            rules: mergedRules
          },
          expectedRevision: revision
        }
      });

      return {
        previousManagedRules: existingFediseerRules.length,
        activeManagedRules: nextFediseerRules.length,
        totalRules: mergedRules.length,
        removedRules: replaceExisting ? Math.max(0, existingFediseerRules.length - nextFediseerRules.length) : 0,
        revision: patchResponse?.data?.revision || null,
        mode: patchResponse?.data?.mode || nextMode
      };
    },

    /** Calls the saved-feeds preferences through the sidecar, turning its errors into answers an app can act on. */
    async callSavedFeeds<T>(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, action: string, params: object) {
      try {
        return await ctx.call<T>(action, params);
      } catch (error) {
        const failure = error as { status?: number; code?: string | number; message?: string; type?: string };
        if (failure.status === 400 || failure.type === 'VALIDATION_ERROR') {
          throw new MoleculerError(failure.message || 'Not a feed that can be saved', 400, 'INVALID_SAVED_FEED');
        }
        // Only the sidecar's own answer that no ATProto account is hosted here for this owner means that; any
        // other 404 (a sidecar without these routes yet) is the feature being unavailable for now.
        if (failure.status === 404 && failure.code === 'AccountNotFound') {
          throw new MoleculerError('This account has no ATProto account hosted here', 409, 'NO_ATPROTO_ACCOUNT');
        }
        this.logger.warn('[user-settings] saved feeds unavailable: %s', failure.message);
        throw new MoleculerError('Saved feeds are unavailable right now', 503, 'SAVED_FEEDS_UNAVAILABLE');
      }
    },

    requireWebId(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller) {
      const webId = ctx.meta.webId;
      if (!webId || webId === 'anon') throw new MoleculerError('Unauthorized', 401);
      return webId;
    },

    normalizeClientIdentifier(this: UserSettingsApiServiceThis, value: unknown) {
      if (typeof value !== 'string') return null;
      const trimmed = value.trim();
      if (!trimmed) return null;

      try {
        const parsed = new URL(trimmed);
        parsed.hash = '';
        parsed.search = '';

        // Keep the path stable while avoiding cosmetic mismatches from trailing slashes.
        if (parsed.pathname.length > 1) {
          parsed.pathname = parsed.pathname.replace(/\/+$/, '');
        }

        return parsed.toString();
      } catch {
        return trimmed;
      }
    },

    parseConsentPermissions(this: UserSettingsApiServiceThis, value: unknown) {
      const list = Array.isArray(value) ? value : value ? [value] : [];
      return [...new Set(list.map(item => (typeof item === 'string' ? item.trim() : '')).filter(Boolean))];
    },

    parseTokenPermissions(this: UserSettingsApiServiceThis, tokenPayload: TokenPayload | null | undefined) {
      if (!tokenPayload || typeof tokenPayload !== 'object') return [];

      const fromScopeString = typeof tokenPayload.scope === 'string' ? tokenPayload.scope.split(/\s+/) : [];
      const fromScopeArray = Array.isArray(tokenPayload.scope) ? tokenPayload.scope : [];
      const fromScpArray = Array.isArray(tokenPayload.scp) ? tokenPayload.scp : [];

      return this.parseConsentPermissions([...fromScopeString, ...fromScopeArray, ...fromScpArray]);
    },

    hasConsentPermission(this: UserSettingsApiServiceThis, permissions: unknown, requiredPermission: string) {
      if (!requiredPermission) return true;

      const scopes = new Set(this.parseConsentPermissions(permissions));
      if (scopes.has(requiredPermission)) return true;

      // write:moderation is a strict superset of read:moderation.
      if (requiredPermission === 'read:moderation' && scopes.has('write:moderation')) {
        return true;
      }

      if (requiredPermission === 'read:trust' && scopes.has('write:trust')) {
        return true;
      }

      if (requiredPermission === READ_FEEDS && scopes.has(WRITE_FEEDS)) {
        return true;
      }

      return false;
    },

    hasAnyConsentPermission(
      this: UserSettingsApiServiceThis,
      permissions: unknown,
      requiredPermissions: string | string[]
    ) {
      const required = Array.isArray(requiredPermissions) ? requiredPermissions : [requiredPermissions];
      return required.some(permission => this.hasConsentPermission(permissions, permission));
    },

    async findAppConsentForClient(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      ownerWebId: string,
      clientId: unknown
    ) {
      const client = this.normalizeClientIdentifier(clientId);
      if (!client) return null;

      const consents = await this.listByContainer(ctx, ownerWebId, 'app-consents', {
        seedProviderDefaults: false,
        skipAtprotoMirror: true
      });

      return (
        consents.find(item => {
          const consentClient = this.normalizeClientIdentifier(item?.clientId);
          return consentClient && consentClient === client;
        }) || null
      );
    },

    /**
     * The scopes a token carries that count on their own. write:blocks and write:mutes need the owner's grant (an
     * app consent, or the SAI authorisation of a right the app asked for): a token's scope is only the app's ask.
     */
    tokenGrantedPermissions(this: UserSettingsApiServiceThis, tokenPayload: TokenPayload | null | undefined) {
      return this.parseTokenPermissions(tokenPayload).filter(scope => !isOwnerGrantedScope(scope));
    },

    /** write:blocks / write:mutes from the special rights the owner granted this app on the SAI screen. */
    async appSpecialRightPermissions(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      ownerWebId: string,
      appUri: string
    ) {
      try {
        const rights = await ctx.call('access-authorizations.getSpecialRights', { appUri, podOwner: ownerWebId });
        return scopesFromSpecialRights(rights);
      } catch (error) {
        this.logger.warn(
          '[user-settings] could not read the special rights of %s: %s',
          appUri,
          (error as Error).message
        );
        return [];
      }
    },

    /**
     * Let in the owner's own session, or an app that holds one of requiredPermission for the owner it acts for.
     * An app's permissions come from its token, then its app consent, then (for write:blocks / write:mutes only)
     * the special rights granted on the SAI screen. `want` names permissions the caller also needs to know about
     * (delegatedHoldsPermission); they are looked up as far as the required ones.
     */
    async requireDelegatedModerationAccess(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      requiredPermission: string | string[],
      { want = [] }: { want?: string[] } = {}
    ) {
      const actingWebId = this.requireWebId(ctx);
      const impersonatedUser = typeof ctx.meta?.impersonatedUser === 'string' ? ctx.meta.impersonatedUser.trim() : '';
      const requiredPermissions = Array.isArray(requiredPermission) ? requiredPermission : [requiredPermission];

      // Non-delegated first-party callers (e.g., dashboard session) are allowed.
      if (!impersonatedUser || impersonatedUser === actingWebId) {
        return {
          ownerWebId: actingWebId,
          clientId: null,
          consent: null
        };
      }

      const tokenPermissions = this.tokenGrantedPermissions(ctx.meta?.tokenPayload);
      const lacks = (held: unknown, permission: string) => !this.hasConsentPermission(held, permission);
      if (
        this.hasAnyConsentPermission(tokenPermissions, requiredPermissions) &&
        !want.some(permission => lacks(tokenPermissions, permission))
      ) {
        return {
          ownerWebId: impersonatedUser,
          clientId: actingWebId,
          consent: null,
          permissions: tokenPermissions
        };
      }

      const consent = await this.findAppConsentForClient(ctx, impersonatedUser, actingWebId);
      const permissions = [...tokenPermissions, ...this.parseConsentPermissions(consent?.permissions)];
      // The special rights granted on the SAI screen (blocks, mutes, moderation) are read only when the token and
      // the app consent fall short of a scope that such a right can carry.
      const needsSpecialRights =
        (!this.hasAnyConsentPermission(permissions, requiredPermissions) &&
          requiredPermissions.some(isSpecialRightScope)) ||
        want.some(permission => isSpecialRightScope(permission) && lacks(permissions, permission));
      if (needsSpecialRights) {
        permissions.push(...(await this.appSpecialRightPermissions(ctx, impersonatedUser, actingWebId)));
      }
      if (!this.hasAnyConsentPermission(permissions, requiredPermissions)) {
        throw new MoleculerError('Forbidden', 403, 'APP_CONSENT_REQUIRED');
      }

      return {
        ownerWebId: impersonatedUser,
        clientId: actingWebId,
        consent,
        permissions
      };
    },

    /**
     * Does the caller requireDelegatedModerationAccess let in hold `permission` (asked for there, as required or
     * wanted)? The owner's own session holds every one.
     */
    delegatedHoldsPermission(this: UserSettingsApiServiceThis, delegated: DelegatedAccess, permission: string) {
      if (!delegated?.clientId) return true;
      return this.hasConsentPermission(delegated.permissions, permission);
    },

    async resolveCanonicalAccountId(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      try {
        const binding = await ctx.call<IdentityBinding | null>('identitybindings.getByCanonicalAccountId', {
          canonicalAccountId: webId
        });

        if (binding && typeof binding.canonicalAccountId === 'string' && binding.canonicalAccountId.trim().length > 0) {
          return binding.canonicalAccountId.trim();
        }
      } catch {
        // Fall back to webId when identity binding lookup is unavailable.
      }

      return webId;
    },

    async getOptionalIdentityBindingForWebId(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      try {
        const binding = await ctx.call<IdentityBinding | null>('identitybindings.getByCanonicalAccountId', {
          canonicalAccountId: webId
        });
        return binding && typeof binding === 'object' ? binding : null;
      } catch {
        return null;
      }
    },

    requireContainer(this: UserSettingsApiServiceThis, c: string | undefined) {
      if (!ALLOWED.has(c as string)) throw new MoleculerError('Invalid container', 400);
      return c as string;
    },

    base(this: UserSettingsApiServiceThis, webId: string) {
      const u = new URL(webId);
      u.hash = '';
      let b = u.toString();
      if (!b.endsWith('/')) b += '/';
      return b;
    },

    dataContainer(this: UserSettingsApiServiceThis, webId: string) {
      return `${this.base(webId)}data/`;
    },

    resourceTypeForContainer(this: UserSettingsApiServiceThis, container: string) {
      return RESOURCE_TYPE_BY_CONTAINER[container];
    },

    containerForResource(this: UserSettingsApiServiceThis, resource: SettingsEntry) {
      const resourceType = this.normalizeType(resource.type || resource['@type']);

      return Object.keys(RESOURCE_TYPE_BY_CONTAINER).find(container => {
        return (
          RESOURCE_TYPE_BY_CONTAINER[container] === resourceType ||
          RESOURCE_CLASS_URI_BY_CONTAINER[container] === resourceType
        );
      });
    },

    /**
     * A mute's subjectDid is set by the server, never taken from a request. When an update changes the subject, the
     * DID resolved for the old subject no longer applies: drop it (a DID subject names its account at once; a
     * handle is resolved again on the next read, as for a new entry), so ATProto mutes the account Settings shows.
     */
    resetMuteSubjectDid(
      this: UserSettingsApiServiceThis,
      existing: SettingsEntry,
      patch: JsonObject,
      candidate: SettingsEntry
    ) {
      const subjectChanged = ['subjectCanonicalId', 'subjectProtocol'].some(
        field =>
          Object.prototype.hasOwnProperty.call(patch, field) &&
          JSON.stringify(existing[field]) !== JSON.stringify(patch[field])
      );
      if (!subjectChanged) {
        if (existing.subjectDid === undefined) delete candidate.subjectDid;
        else candidate.subjectDid = existing.subjectDid;
        return;
      }
      delete candidate.subjectDid;
      const subject = isAtprotoProtocol(candidate.subjectProtocol)
        ? normalizeAtSubject(candidate.subjectCanonicalId)
        : '';
      if (isDid(subject)) candidate.subjectDid = subject;
    },

    assertImmutableFields(
      this: UserSettingsApiServiceThis,
      existing: SettingsEntry,
      patch: JsonObject,
      container: string
    ) {
      const immutableFields = [...IMMUTABLE_FIELDS, ...(IMMUTABLE_FIELDS_BY_CONTAINER[container] || [])];

      for (const field of immutableFields) {
        if (Object.prototype.hasOwnProperty.call(patch, field)) {
          const before = JSON.stringify(existing[field]);
          const after = JSON.stringify(patch[field]);

          if (before !== after) {
            throw new MoleculerError(`${field} is immutable`, 400, 'VALIDATION_ERROR');
          }
        }
      }
    },

    normalizeType(this: UserSettingsApiServiceThis, value: unknown): string | null {
      if (!value) return null;
      if (Array.isArray(value)) return this.normalizeType(value[0]);
      return String(value);
    },

    normalizeStringOrDefault(this: UserSettingsApiServiceThis, value: unknown, fallback: string) {
      if (typeof value !== 'string') return fallback;
      const trimmed = value.trim();
      return trimmed.length > 0 ? trimmed : fallback;
    },

    normalizeHttpUrlOrDefault(this: UserSettingsApiServiceThis, value: unknown, fallback: unknown) {
      const candidate =
        typeof value === 'string' && value.trim().length > 0 ? value.trim() : String(fallback || '').trim();
      try {
        const parsed = new URL(candidate);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          throw new Error('invalid_protocol');
        }
        parsed.search = '';
        parsed.hash = '';
        return parsed.origin;
      } catch {
        throw new MoleculerError('Invalid ATProto PDS URL', 400, 'ATPROTO_PDS_URL_INVALID');
      }
    },

    normalizeHttpUrl(this: UserSettingsApiServiceThis, value: unknown, fieldName = 'url') {
      const candidate = typeof value === 'string' ? value.trim() : '';
      if (!candidate) {
        throw new MoleculerError(`${fieldName} is required`, 400, 'VALIDATION_ERROR');
      }

      try {
        const parsed = new URL(candidate);
        if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.username || parsed.password) {
          throw new Error('invalid_url');
        }
        return parsed.toString();
      } catch {
        throw new MoleculerError(`${fieldName} must be a valid http(s) URL`, 400, 'VALIDATION_ERROR');
      }
    },

    async resolveAtprotoHandleValue(this: UserSettingsApiServiceThis, handleInput: unknown, pdsUrlInput?: unknown) {
      const handle = this.normalizeAtprotoHandle(handleInput || '');
      const pdsUrl = this.normalizeHttpUrlOrDefault(pdsUrlInput, 'https://bsky.social');
      const endpoint = new URL('/xrpc/com.atproto.identity.resolveHandle', pdsUrl);
      endpoint.searchParams.set('handle', handle);

      const execute = async () => {
        const response = await fetch(endpoint.toString(), {
          method: 'GET',
          headers: {
            accept: 'application/json'
          },
          signal: AbortSignal.timeout(8000)
        });

        const payload = (await response.json().catch(() => ({}))) as XrpcPayload;
        if (!response.ok) {
          const error = new MoleculerError(
            payload?.message || `Failed to resolve ATProto handle (${response.status})`,
            response.status,
            'ATPROTO_HANDLE_RESOLVE_FAILED'
          );
          error.retryable = response.status === 429 || response.status >= 500;
          throw error;
        }

        const did = typeof payload?.did === 'string' ? payload.did.trim() : '';
        if (!did) {
          const error = new MoleculerError('Resolved DID is missing', 502, 'ATPROTO_HANDLE_RESOLVE_FAILED');
          error.retryable = false;
          throw error;
        }

        return { handle, did };
      };

      return retryWithBackoff(execute, {
        maxRetries: 1,
        baseDelayMs: 100,
        maxDelayMs: 1200,
        retryIf: err => (err as ErrorFields | null)?.retryable !== false
      });
    },

    buildPdqHashServiceUrl(this: UserSettingsApiServiceThis, imageUrl: string) {
      if (!this.settings.pdqHashServiceBaseUrl) {
        throw new MoleculerError('PDQ hash service is not configured', 503, 'PDQ_HASH_NOT_CONFIGURED');
      }

      const base = this.settings.pdqHashServiceBaseUrl.endsWith('/')
        ? this.settings.pdqHashServiceBaseUrl
        : `${this.settings.pdqHashServiceBaseUrl}/`;
      const endpoint = new URL('pdq-hash', base);
      endpoint.searchParams.set('image_url', imageUrl);
      return endpoint.toString();
    },

    async fetchPdqHashFromService(this: UserSettingsApiServiceThis, imageUrl: string) {
      const endpoint = this.buildPdqHashServiceUrl(imageUrl);
      const execute = async () => {
        const response = await fetch(endpoint, {
          method: 'GET',
          headers: {
            accept: 'application/json',
            ...(this.settings.pdqHashServiceBearerToken
              ? { Authorization: `Bearer ${this.settings.pdqHashServiceBearerToken}` }
              : {})
          },
          signal: AbortSignal.timeout(Math.max(1000, this.settings.mrfTimeoutMs))
        });

        const payload = (await response.json().catch(() => ({}))) as XrpcPayload;
        if (!response.ok) {
          const error = new MoleculerError(
            payload?.message || `PDQ hash lookup failed (${response.status})`,
            response.status,
            'PDQ_HASH_LOOKUP_FAILED'
          );
          error.retryable = response.status === 429 || response.status >= 500;
          throw error;
        }

        const pdqHashBinary =
          typeof payload?.pdq_hash_binary === 'string'
            ? payload.pdq_hash_binary.trim()
            : typeof payload?.pdqHashBinary === 'string'
              ? payload.pdqHashBinary.trim()
              : '';
        const quality =
          typeof payload?.quality === 'number' ? Math.max(0, Math.min(100, Math.trunc(payload.quality))) : null;

        if (!/^[01]{256}$/.test(pdqHashBinary) || quality === null) {
          const error = new MoleculerError(
            'PDQ hash service returned an invalid response',
            502,
            'PDQ_HASH_INVALID_RESPONSE'
          );
          error.retryable = false;
          throw error;
        }

        return { pdqHashBinary, quality };
      };

      return retryWithBackoff(execute, {
        maxRetries: Math.max(0, this.settings.mrfRetries - 1),
        baseDelayMs: Math.max(25, this.settings.mrfRetryBaseDelayMs),
        maxDelayMs: Math.max(this.settings.mrfRetryBaseDelayMs, this.settings.mrfRetryMaxDelayMs),
        retryIf: err => (err as ErrorFields | null)?.retryable !== false
      });
    },

    normalizeAtprotoHandle(this: UserSettingsApiServiceThis, value: unknown) {
      const handle = String(value || '')
        .trim()
        .toLowerCase();
      if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(handle)) {
        throw new MoleculerError('Invalid ATProto handle', 400, 'ATPROTO_HANDLE_INVALID');
      }
      return handle;
    },

    normalizeFollowedHashtagInput(this: UserSettingsApiServiceThis, value: unknown) {
      if (typeof value !== 'string' || value.trim().length === 0) {
        throw new MoleculerError('hashtag is required', 400, 'VALIDATION_ERROR');
      }

      if (value.length > HASHTAG_INPUT_MAX_CHARS) {
        throw new MoleculerError('Invalid hashtag format', 400, 'VALIDATION_ERROR');
      }

      const normalized = normalizeHashtag(value, { allowMissingHash: true });
      if (!normalized) {
        throw new MoleculerError('Invalid hashtag format', 400, 'VALIDATION_ERROR');
      }

      return normalized;
    },

    normalizeHashtagFollowOptions(
      this: UserSettingsApiServiceThis,
      input: { notify?: unknown; includeCrossProtocol?: unknown; includeRelated?: unknown } = {}
    ) {
      return {
        notify: input.notify === undefined ? true : Boolean(input.notify),
        includeCrossProtocol: input.includeCrossProtocol === undefined ? true : Boolean(input.includeCrossProtocol),
        includeRelated: input.includeRelated === undefined ? true : Boolean(input.includeRelated)
      };
    },

    parseHashtagFollowImportInput(this: UserSettingsApiServiceThis, input: unknown) {
      if (Array.isArray(input)) {
        if (input.length > HASHTAG_FOLLOWS_IMPORT_MAX_ITEMS) {
          throw new MoleculerError('Too many imported hashtags', 400, 'VALIDATION_ERROR');
        }
        return input.map(item => String(item || '').trim()).filter(Boolean);
      }

      if (typeof input === 'string') {
        if (input.length > HASHTAG_FOLLOWS_IMPORT_MAX_CHARS) {
          throw new MoleculerError('Imported hashtag payload is too large', 400, 'VALIDATION_ERROR');
        }

        const parsed = input
          .split(/[\n,\t ]+/)
          .map(item => item.trim())
          .filter(Boolean);

        if (parsed.length > HASHTAG_FOLLOWS_IMPORT_MAX_ITEMS) {
          throw new MoleculerError('Too many imported hashtags', 400, 'VALIDATION_ERROR');
        }

        return parsed;
      }

      throw new MoleculerError('tags must be an array or string', 400, 'VALIDATION_ERROR');
    },

    dedupeFollowedHashtags(this: UserSettingsApiServiceThis, hashtags: FollowedHashtag[]) {
      const byTag = new Map();

      for (const item of hashtags) {
        if (!item || typeof item !== 'object') {
          continue;
        }

        const key = String(item.tag || '')
          .trim()
          .toLowerCase();
        if (!key) {
          continue;
        }

        byTag.set(key, {
          ...item,
          tag: key,
          displayTag: `#${key}`,
          notify: item.notify === undefined ? true : Boolean(item.notify),
          includeCrossProtocol: item.includeCrossProtocol === undefined ? true : Boolean(item.includeCrossProtocol),
          includeRelated: item.includeRelated === undefined ? true : Boolean(item.includeRelated),
          createdAt: typeof item.createdAt === 'string' ? item.createdAt : null
        });
      }

      return Array.from(byTag.values());
    },

    enforceFollowedHashtagLimit(this: UserSettingsApiServiceThis, hashtags: FollowedHashtag[]) {
      const deduped = this.dedupeFollowedHashtags(hashtags);
      if (deduped.length > HASHTAG_FOLLOWS_MAX) {
        throw new MoleculerError(`Too many followed hashtags (max ${HASHTAG_FOLLOWS_MAX})`, 400, 'VALIDATION_ERROR');
      }

      return deduped;
    },

    async getFollowedHashtagsPreference(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const unread = { count: 0 };
      const preferences = await this.listByContainer(ctx, webId, 'preferences', { unread });
      const { pref, resourceUri, duplicateUris } = pickPreference(preferences, HASHTAG_FOLLOWS_PREF_CATEGORY);
      // The entry that couldn't be read may be the list: taken for an empty one, the next follow would replace it all.
      if (!resourceUri && unread.count > 0) {
        throw new MoleculerError('The followed hashtags could not be read', 503, 'FOLLOWED_HASHTAGS_UNREADABLE');
      }
      const raw = decodePreferenceObject(pref?.value);
      const hashtags = Array.isArray(raw.hashtags) ? raw.hashtags : [];

      const normalized = [];
      for (const item of hashtags) {
        if (!item || typeof item !== 'object') continue;
        let tag;
        try {
          tag = this.normalizeFollowedHashtagInput(String(item.tag || item.displayTag || ''));
        } catch {
          continue;
        }
        normalized.push({
          tag,
          displayTag: `#${tag}`,
          notify: item.notify === undefined ? true : Boolean(item.notify),
          includeCrossProtocol: item.includeCrossProtocol === undefined ? true : Boolean(item.includeCrossProtocol),
          includeRelated: item.includeRelated === undefined ? true : Boolean(item.includeRelated),
          createdAt: typeof item.createdAt === 'string' ? item.createdAt : null
        });
      }

      return {
        resourceUri,
        duplicateUris,
        hashtags: this.sortFollowedHashtags(this.enforceFollowedHashtagLimit(normalized))
      };
    },

    async getFollowedHashtags(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const pref = await this.getFollowedHashtagsPreference(ctx, webId);
      return pref.hashtags;
    },

    sortFollowedHashtags(this: UserSettingsApiServiceThis, hashtags: FollowedHashtag[]) {
      return [...hashtags].sort((a, b) => String(a.tag || '').localeCompare(String(b.tag || '')));
    },

    async setFollowedHashtags(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      hashtags: FollowedHashtag[]
    ) {
      const nextHashtags = this.sortFollowedHashtags(this.enforceFollowedHashtagLimit(hashtags));
      const existing = await this.getFollowedHashtagsPreference(ctx, webId);
      const value = {
        version: HASHTAG_FOLLOWS_VERSION,
        hashtags: nextHashtags,
        updatedAt: new Date().toISOString()
      };

      if (existing.resourceUri) {
        await ctx.call('ldp.resource.put', {
          resourceUri: existing.resourceUri,
          resource: {
            '@context': CONTEXT,
            // ldp.resource.put takes the URI from the resource itself; without it the call fails validation.
            id: existing.resourceUri,
            type: this.resourceTypeForContainer('preferences'),
            category: HASHTAG_FOLLOWS_PREF_CATEGORY,
            value: encodePreferenceObject(value),
            updatedAt: value.updatedAt,
            createdAt: value.updatedAt
          },
          contentType: JSON_LD,
          webId
        });
        await this.removeDuplicatePreferences(ctx, webId, existing.duplicateUris);
        this.syncFollowedTagsToSidecar(webId);
        return nextHashtags;
      }

      await this.createSettingsResource(ctx, webId, 'preferences', {
        category: HASHTAG_FOLLOWS_PREF_CATEGORY,
        value: encodePreferenceObject(value)
      });
      this.syncFollowedTagsToSidecar(webId);
      return nextHashtags;
    },

    tasteChoicesAnswer(this: UserSettingsApiServiceThis, canonicalAccountId: unknown, choices: TasteChoice[]) {
      return {
        data: {
          canonicalAccountId,
          version: TASTE_CHOICES_VERSION,
          max: TASTE_CHOICES_MAX,
          days: TASTE_CHOICES_DAYS,
          choices
        }
      };
    },

    /** One choice as it is kept; null when it isn't one. */
    normalizeTasteChoice(this: UserSettingsApiServiceThis, input: unknown): TasteChoice | null {
      if (!input || typeof input !== 'object') return null;
      const { post, event, reason, at } = input as Record<string, unknown>;
      if (typeof post !== 'string' || post.length > TASTE_POST_MAX_CHARS) return null;
      if (!AT_POST_URI.test(post)) {
        if (!URL.canParse(post)) return null;
        const url = new URL(post);
        if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password) return null;
      }
      if (!TASTE_EVENTS.includes(event)) return null;
      if (reason !== undefined && reason !== null && !TASTE_REASONS.includes(reason)) return null;
      if (typeof at !== 'string' || Number.isNaN(Date.parse(at))) return null;
      return {
        post,
        event: event as TasteChoice['event'],
        reason: (reason ?? null) as TasteChoice['reason'],
        at: new Date(at).toISOString()
      };
    },

    async getTasteChoicesPreference(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const unread = { count: 0 };
      const preferences = await this.listByContainer(ctx, webId, 'preferences', { unread });
      const { pref, resourceUri, duplicateUris } = pickPreference(preferences, TASTE_CHOICES_PREF_CATEGORY);
      // The entry that couldn't be read may be this one: taken for an empty one, the next choice would replace it all.
      if (!resourceUri && unread.count > 0) {
        throw new MoleculerError('The choices could not be read', 503, 'TASTE_CHOICES_UNREADABLE');
      }
      const raw = decodePreferenceObject(pref?.value);
      const oldest = Date.now() - TASTE_CHOICES_DAYS * 24 * 60 * 60 * 1000;
      const stored = (Array.isArray(raw.choices) ? raw.choices : [])
        .map(item => this.normalizeTasteChoice(item))
        .filter((item): item is TasteChoice => item !== null);
      const choices = stored.filter(({ at }) => Date.parse(at) > oldest);
      return { resourceUri, duplicateUris, choices, expired: choices.length < stored.length };
    },

    /** Changes the list, one change at a time, and answers it as kept: the newest, up to the limit. */
    changeTasteChoices(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      change: (current: TasteChoice[]) => TasteChoice[]
    ): Promise<TasteChoice[]> {
      return this.withTasteChoicesLock(webId, async () => {
        const existing = await this.getTasteChoicesPreference(ctx, webId);
        const choices = change(existing.choices).slice(0, TASTE_CHOICES_MAX);
        const now = new Date().toISOString();
        const value = encodePreferenceObject({ version: TASTE_CHOICES_VERSION, choices, updatedAt: now });
        if (!existing.resourceUri) {
          if (choices.length > 0) {
            await this.createSettingsResource(ctx, webId, 'preferences', {
              category: TASTE_CHOICES_PREF_CATEGORY,
              value
            });
          }
          return choices;
        }
        await ctx.call('ldp.resource.put', {
          resourceUri: existing.resourceUri,
          resource: {
            '@context': CONTEXT,
            id: existing.resourceUri,
            type: this.resourceTypeForContainer('preferences'),
            category: TASTE_CHOICES_PREF_CATEGORY,
            value,
            updatedAt: now,
            createdAt: now
          },
          contentType: JSON_LD,
          webId
        });
        await this.removeDuplicatePreferences(ctx, webId, existing.duplicateUris);
        return choices;
      });
    },

    /** The names in the given order, each once, spelled as given (#StreetPhoto stays so); throws on a bad one. */
    normalizeFeaturedHashtags(this: UserSettingsApiServiceThis, input: unknown): FeaturedHashtag[] {
      if (!Array.isArray(input)) throw new MoleculerError('hashtags must be a list', 400, 'VALIDATION_ERROR');
      if (input.length > FEATURED_HASHTAGS_MAX) {
        throw new MoleculerError(
          `Too many featured hashtags (max ${FEATURED_HASHTAGS_MAX})`,
          400,
          'FEATURED_HASHTAGS_LIMIT'
        );
      }
      const byTag = new Map<string, FeaturedHashtag>();
      for (const value of input) {
        const tag = this.normalizeFollowedHashtagInput(value);
        const spelled = String(value).trim().normalize('NFKC').replace(/^#/, '');
        if (!byTag.has(tag)) byTag.set(tag, { tag, name: spelled.toLowerCase() === tag ? spelled : tag });
      }
      return [...byTag.values()];
    },

    async getFeaturedHashtagsPreference(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const unread = { count: 0 };
      const preferences = await this.listByContainer(ctx, webId, 'preferences', { skipAtprotoMirror: true, unread });
      const { pref, resourceUri, duplicateUris } = pickPreference(preferences, FEATURED_HASHTAGS_PREF_CATEGORY);
      // The entry that couldn't be read may be this list, so it is not taken for an empty one.
      if (!resourceUri && unread.count > 0) {
        throw new MoleculerError('The featured hashtags could not be read', 503, 'FEATURED_HASHTAGS_UNREADABLE');
      }
      const stored = decodePreferenceObject(pref?.value).hashtags;
      const hashtags: FeaturedHashtag[] = [];
      for (const item of Array.isArray(stored) ? stored.slice(0, FEATURED_HASHTAGS_MAX) : []) {
        try {
          hashtags.push(...this.normalizeFeaturedHashtags([(item as FeaturedHashtag | null)?.name]));
        } catch {
          // An unusable stored name is left out.
        }
      }
      return { resourceUri, duplicateUris, hashtags };
    },

    /** Saves the list; false when it already was this one. */
    async setFeaturedHashtags(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      hashtags: FeaturedHashtag[]
    ): Promise<boolean> {
      const existing = await this.getFeaturedHashtagsPreference(ctx, webId);
      if (JSON.stringify(existing.hashtags) === JSON.stringify(hashtags)) return false;
      const updatedAt = new Date().toISOString();
      const entry = {
        category: FEATURED_HASHTAGS_PREF_CATEGORY,
        value: encodePreferenceObject({ version: FEATURED_HASHTAGS_VERSION, hashtags, updatedAt })
      };

      if (!existing.resourceUri) {
        await this.createSettingsResource(ctx, webId, 'preferences', entry);
        return true;
      }
      await ctx.call('ldp.resource.put', {
        resourceUri: existing.resourceUri,
        resource: {
          '@context': CONTEXT,
          id: existing.resourceUri,
          type: this.resourceTypeForContainer('preferences'),
          ...entry,
          updatedAt,
          createdAt: updatedAt
        },
        contentType: JSON_LD,
        webId
      });
      await this.removeDuplicatePreferences(ctx, webId, existing.duplicateUris);
      return true;
    },

    /**
     * Tells the sidecar this person's whole followed-tag list, with the hashtags of the feeds they made, so it follows
     * a fedi.buzz tag relay for each tag and takes in ATProto posts with them. Runs in the background and never fails
     * the save: the list is sent whole each time, so the next change sets it right.
     */
    syncFollowedTagsToSidecar(this: UserSettingsApiServiceThis, webId: string) {
      const { followedTagsSidecarUrl, followedTagsSidecarToken, followedTagsSidecarSync } = this.settings;
      if (!followedTagsSidecarSync || !followedTagsSidecarUrl || !followedTagsSidecarToken) return;
      const send = () => this.sendFollowedTags(webId);
      if (!this._followedTagsSyncChains) this._followedTagsSyncChains = new Map();
      runInChain(this._followedTagsSyncChains, webId, () =>
        send().catch(() => new Promise(resolve => setTimeout(resolve, 1000)).then(send))
      ).catch((error: unknown) => {
        this.logger.warn('[hashtag-follows] Could not tell the sidecar the followed tags', {
          error: error instanceof Error ? error.message : String(error)
        });
      });
    },

    followedTagsLockRedis(): Promise<LockRedis> {
      return providerInvitationRedis();
    },

    /**
     * Reads the list as it is now and sends it, one at a time for each person on all the provider's cells: whichever
     * is sent last was read last, so an older list never replaces a newer one. Without the lock store it is sent all
     * the same.
     */
    async sendFollowedTags(this: UserSettingsApiServiceThis, webId: string): Promise<void> {
      const { followedTagsSidecarUrl, followedTagsSidecarToken } = this.settings;
      const caller: UserSettingsCaller = {
        meta: { webId },
        call: <T,>(...args: Parameters<CallAction>) => this.broker.call<T>(...args)
      };
      const send = async () => {
        const [followed, ofFeeds] = await Promise.all([
          this.getFollowedHashtags(caller, webId),
          this.broker.call<string[]>('custom-feeds.tagsOf', { webId })
        ]);
        const tags = followed.map(item => String(item.tag || '').toLowerCase()).filter(Boolean);
        const response = await fetch(`${followedTagsSidecarUrl}/internal/followed-tags`, {
          method: 'PUT',
          headers: { 'content-type': 'application/json', authorization: `Bearer ${followedTagsSidecarToken}` },
          body: JSON.stringify({ webId, tags: [...new Set([...tags, ...ofFeeds])] }),
          signal: AbortSignal.timeout(5000)
        });
        if (!response.ok) throw new Error(`sidecar answered ${response.status}`);
      };
      try {
        await withRedisLock(() => this.followedTagsLockRedis(), webId, send, {
          waitMs: 15_000,
          prefix: 'apods:followed-tags-lock:'
        });
      } catch (error) {
        if (!(error instanceof RedisLockUnavailableError)) throw error;
        await send();
      }
    },

    async upsertFollowedHashtag(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      hashtag: string,
      options: HashtagFollowOptions
    ) {
      const current = await this.getFollowedHashtags(ctx, webId);
      const byTag = new Map(current.map(item => [String(item.tag || '').toLowerCase(), item]));
      const key = hashtag.toLowerCase();
      const existing = byTag.get(key);

      byTag.set(key, {
        tag: hashtag,
        displayTag: `#${hashtag}`,
        notify: options.notify,
        includeCrossProtocol: options.includeCrossProtocol,
        includeRelated: options.includeRelated,
        createdAt: existing?.createdAt || new Date().toISOString()
      });

      const next = [...byTag.values()];
      return this.setFollowedHashtags(ctx, webId, next);
    },

    async removeFollowedHashtag(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      hashtag: string
    ) {
      const current = await this.getFollowedHashtags(ctx, webId);
      const key = hashtag.toLowerCase();
      const next = current.filter(item => String(item.tag || '').toLowerCase() !== key);
      return this.setFollowedHashtags(ctx, webId, next);
    },

    requireAtprotoIdentifier(this: UserSettingsApiServiceThis, value: unknown) {
      const identifier = String(value || '').trim();
      if (!identifier) {
        throw new MoleculerError('ATProto identifier is required', 400, 'ATPROTO_IDENTIFIER_REQUIRED');
      }
      return identifier;
    },

    requireAtprotoPassword(this: UserSettingsApiServiceThis, value: unknown) {
      const password = String(value || '').trim();
      if (!password) {
        throw new MoleculerError('ATProto app password is required', 400, 'ATPROTO_PASSWORD_REQUIRED');
      }
      return password;
    },

    clampInt(this: UserSettingsApiServiceThis, value: unknown, fallback: number, min: number, max: number) {
      const numeric = Number(value);
      if (!Number.isFinite(numeric)) return fallback;
      return Math.min(max, Math.max(min, Math.trunc(numeric)));
    },

    async getAtprotoBindingForWebId(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const binding = await ctx.call<IdentityBinding | null>('identitybindings.getByCanonicalAccountId', {
        canonicalAccountId: webId
      });

      if (!binding?.atprotoDid || !binding?.atprotoPdsUrl) {
        throw new MoleculerError('No linked ATProto account found for this user', 404, 'ATPROTO_NOT_LINKED');
      }

      return binding;
    },

    async createAtprotoSession(
      this: UserSettingsApiServiceThis,
      pdsUrl: string,
      identifier: string | undefined,
      password: string | undefined
    ) {
      const endpoint = new URL('/xrpc/com.atproto.server.createSession', pdsUrl).toString();
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: {
          accept: 'application/json',
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          identifier,
          password
        }),
        signal: AbortSignal.timeout(10000)
      });

      const payload = (await response.json().catch(() => ({}))) as XrpcPayload;
      if (!response.ok) {
        const code =
          response.status === 401 || response.status === 403
            ? 'ATPROTO_EXTERNAL_AUTH_FAILED'
            : 'ATPROTO_SESSION_FAILED';
        throw new MoleculerError(
          payload?.message || `ATProto authentication failed (${response.status})`,
          response.status,
          code
        );
      }

      const accessJwt = typeof payload?.accessJwt === 'string' ? payload.accessJwt.trim() : '';
      if (!accessJwt) {
        throw new MoleculerError('ATProto session response missing accessJwt', 502, 'ATPROTO_SESSION_INVALID');
      }

      return {
        accessJwt
      };
    },

    async createManagedAtprotoSession(this: UserSettingsApiServiceThis, pdsUrl: string, canonicalAccountId: string) {
      const internalToken = String(process.env.ACTIVITYPODS_TOKEN || '').trim();
      if (!internalToken) {
        throw new MoleculerError(
          'Managed ATProto session mint is unavailable: missing ACTIVITYPODS_TOKEN',
          500,
          'ATPROTO_MANAGED_SESSION_UNAVAILABLE'
        );
      }

      const endpoint = new URL('/api/internal/atproto/session', pdsUrl).toString();
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: {
          accept: 'application/json',
          'content-type': 'application/json',
          authorization: `Bearer ${internalToken}`
        },
        body: JSON.stringify({ canonicalAccountId }),
        signal: AbortSignal.timeout(10000)
      });

      const payload = (await response.json().catch(() => ({}))) as XrpcPayload;
      if (!response.ok) {
        throw new MoleculerError(
          payload?.message || payload?.error || `Managed ATProto session mint failed (${response.status})`,
          response.status,
          'ATPROTO_MANAGED_SESSION_FAILED'
        );
      }

      const accessJwt = typeof payload?.accessJwt === 'string' ? payload.accessJwt.trim() : '';
      if (!accessJwt) {
        throw new MoleculerError('Managed ATProto session response missing accessJwt', 502, 'ATPROTO_SESSION_INVALID');
      }

      return { accessJwt };
    },

    async fetchAtprotoPreferences(this: UserSettingsApiServiceThis, pdsUrl: string, accessJwt: string) {
      const endpoint = new URL('/xrpc/app.bsky.actor.getPreferences', pdsUrl).toString();
      const response = await fetch(endpoint, {
        method: 'GET',
        headers: {
          accept: 'application/json',
          authorization: `Bearer ${accessJwt}`
        },
        signal: AbortSignal.timeout(10000)
      });

      const payload = (await response.json().catch(() => ({}))) as XrpcPayload;
      if (!response.ok) {
        throw new MoleculerError(
          payload?.message || `ATProto preferences fetch failed (${response.status})`,
          response.status,
          'ATPROTO_PREFERENCES_FETCH_FAILED'
        );
      }

      return Array.isArray(payload?.preferences) ? payload.preferences : [];
    },

    extractAtprotoLabelerDids(this: UserSettingsApiServiceThis, preferences: unknown) {
      const dids = new Set();

      const visit = (value: unknown) => {
        if (!value || typeof value !== 'object') return;

        if (Array.isArray(value)) {
          for (const item of value) visit(item);
          return;
        }

        if (Array.isArray((value as AtprotoLabelersPref).labelers)) {
          for (const labeler of (value as AtprotoLabelersPref).labelers!) {
            if (typeof labeler?.did === 'string' && labeler.did.trim().startsWith('did:')) {
              dids.add(labeler.did.trim().toLowerCase());
            }
          }
        }

        for (const nested of Object.values(value)) {
          if (nested && typeof nested === 'object') visit(nested);
        }
      };

      visit(preferences);
      return [...dids];
    },

    async fetchAtprotoModerationState(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      binding: IdentityBinding,
      { includeBlocks = true }: { includeBlocks?: boolean } = {}
    ) {
      if (!this.isExternalAtprotoBinding(binding)) {
        // Hosted on this PDS: Settings mutes, repo blocks, preferences kept by the sidecar. No AppView.
        const state = await this.fetchHostedAtprotoModerationState(ctx, webId);
        return { ...state, blocks: includeBlocks ? state.blocks : [] };
      }
      const credentials = await this.resolveAtprotoSyncCredentials(ctx, webId, {}, binding);
      const pdsUrl = credentials.pdsUrl;

      const session =
        credentials.mode === 'managed-internal'
          ? await this.createManagedAtprotoSession(pdsUrl, webId)
          : await this.createAtprotoSession(pdsUrl, credentials.identifier, credentials.password);

      const mutes = await this.fetchAtprotoPagedList({
        pdsUrl,
        accessJwt: session.accessJwt,
        path: '/xrpc/app.bsky.graph.getMutes',
        listField: 'mutes',
        limit: 100,
        maxPages: 10
      });

      const blocks = includeBlocks
        ? await this.fetchAtprotoPagedList({
            pdsUrl,
            accessJwt: session.accessJwt,
            path: '/xrpc/app.bsky.graph.getBlocks',
            listField: 'blocks',
            limit: 100,
            maxPages: 10
          })
        : [];

      const preferences = await this.fetchAtprotoPreferences(pdsUrl, session.accessJwt).catch(() => []);
      const labelerDids = this.extractAtprotoLabelerDids(preferences);

      return { mutes, blocks, labelerDids };
    },

    async fetchAtprotoPagedList(
      this: UserSettingsApiServiceThis,
      {
        pdsUrl,
        accessJwt,
        path,
        listField,
        limit,
        maxPages
      }: { pdsUrl: string; accessJwt: string; path: string; listField: string; limit: number; maxPages: number }
    ): Promise<AtprotoListItem[]> {
      let cursor = null;
      let page = 0;
      const items = [];

      while (page < maxPages) {
        const endpoint = new URL(path, pdsUrl);
        endpoint.searchParams.set('limit', String(limit));
        if (cursor) endpoint.searchParams.set('cursor', cursor);

        const response = await fetch(endpoint.toString(), {
          method: 'GET',
          headers: {
            accept: 'application/json',
            authorization: `Bearer ${accessJwt}`
          },
          signal: AbortSignal.timeout(10000)
        });

        const payload = (await response.json().catch(() => ({}))) as XrpcPayload;
        if (!response.ok) {
          throw new MoleculerError(
            payload?.message || `ATProto list fetch failed (${response.status})`,
            response.status,
            'ATPROTO_LIST_FETCH_FAILED'
          );
        }

        const pageItems = Array.isArray(payload?.[listField]) ? payload[listField] : [];
        items.push(...pageItems);

        cursor = typeof payload?.cursor === 'string' && payload.cursor.trim().length > 0 ? payload.cursor.trim() : null;
        page += 1;
        if (!cursor) break;
      }

      return items;
    },

    extractAtprotoSubjectId(this: UserSettingsApiServiceThis, item: AtprotoListItem | null | undefined) {
      if (!item || typeof item !== 'object') return null;

      const did = typeof item.did === 'string' ? item.did.trim() : '';
      if (did) return did;

      const handle = typeof item.handle === 'string' ? item.handle.trim().toLowerCase() : '';
      if (handle) return handle;

      const actorDid = typeof item?.actor?.did === 'string' ? item.actor.did.trim() : '';
      if (actorDid) return actorDid;

      const actorHandle = typeof item?.actor?.handle === 'string' ? item.actor.handle.trim().toLowerCase() : '';
      if (actorHandle) return actorHandle;

      return null;
    },

    async createSettingsResource(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      container: string,
      data: JsonObject
    ) {
      const now = new Date().toISOString();
      const resource = {
        '@context': CONTEXT,
        type: this.resourceTypeForContainer(container),
        createdAt: now,
        updatedAt: now,
        ...data
      };

      return ctx.call<string>('ldp.container.post', {
        containerUri: this.dataContainer(webId),
        resource,
        contentType: JSON_LD,
        webId
      });
    },

    async syncAtprotoSubjectsIntoContainer(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      container: string,
      subjectIds: unknown[],
      replace: boolean
    ) {
      const canonicalIds = [...new Set(subjectIds.map(value => String(value || '').trim()).filter(Boolean))];
      const remoteSet = new Set(canonicalIds.map(value => value.toLowerCase()));
      const existing = await this.listByContainer(ctx, webId, container, { skipAtprotoMirror: true });

      const existingById = new Map();
      for (const item of existing) {
        if (String(item?.subjectProtocol || '').toLowerCase() !== 'atproto') continue;
        // A settings-only or private block is not in the account's repo: the mirror neither counts nor removes it.
        if (container === 'blocks' && this.isUnpublishedBlock(item)) continue;
        const key = String(item?.subjectCanonicalId || '')
          .trim()
          .toLowerCase();
        if (!key) continue;
        existingById.set(key, item);
      }

      let created = 0;
      let deleted = 0;

      for (const subjectCanonicalId of canonicalIds) {
        const key = subjectCanonicalId.toLowerCase();
        if (existingById.has(key)) continue;

        await this.createSettingsResource(ctx, webId, container, {
          subjectCanonicalId,
          subjectProtocol: 'atproto'
        });
        created += 1;
      }

      if (replace) {
        const dataset = getDatasetFromUri(webId);
        for (const [key, item] of existingById.entries()) {
          if (remoteSet.has(key)) continue;
          const resourceUri = item?.['@id'];
          if (!resourceUri) continue;
          await ctx.call('ldp.resource.delete', { resourceUri, webId }, { meta: { dataset } });
          deleted += 1;
        }
      }

      return {
        created,
        deleted,
        totalAfterSync: existingById.size + created - deleted
      };
    },

    async syncAtprotoLabelersIntoTrustSources(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      labelerDids: unknown[] | null | undefined
    ) {
      const remoteDids = [
        ...new Set(
          (labelerDids || [])
            .map(value =>
              String(value || '')
                .trim()
                .toLowerCase()
            )
            .filter(Boolean)
        )
      ];
      const remoteDidSet = new Set(remoteDids);

      const existing = await this.listByContainer(ctx, webId, 'trust-sources', {
        seedProviderDefaults: false,
        skipAtprotoMirror: true
      });

      const existingBySource = new Map();
      const syncedEntries = [];
      for (const item of existing) {
        const sourceType = String(item?.sourceType || '').toLowerCase();
        const source = String(item?.source || '')
          .trim()
          .toLowerCase();
        if (sourceType !== 'atproto-labeler' || !source) continue;

        existingBySource.set(source, item);
        if (String(item?.syncOrigin || '').toLowerCase() === ATPROTO_MIRROR_TRUST_SOURCE_MARKER) {
          syncedEntries.push(item);
        }
      }

      for (const did of remoteDids) {
        if (existingBySource.has(did)) continue;

        await this.createSettingsResource(ctx, webId, 'trust-sources', {
          source: did,
          sourceType: 'atproto-labeler',
          enabled: true,
          weight: 1,
          priority: 100,
          scopes: ['label:content', 'label:actor', 'filter:content', 'filter:actor'],
          name: `ATProto labeler ${did}`,
          description: 'Synced from ATProto account moderation preferences.',
          syncOrigin: ATPROTO_MIRROR_TRUST_SOURCE_MARKER
        });
      }

      const dataset = getDatasetFromUri(webId);
      for (const item of syncedEntries) {
        const source = String(item?.source || '')
          .trim()
          .toLowerCase();
        if (remoteDidSet.has(source)) continue;
        if (this.isDefaultBlueskyTrustSource(item)) continue;

        const resourceUri = item?.['@id'];
        if (!resourceUri) continue;
        await ctx.call('ldp.resource.delete', { resourceUri, webId }, { meta: { dataset } });
      }
    },

    requireWebIdParam(this: UserSettingsApiServiceThis, value: unknown) {
      if (typeof value !== 'string' || value.trim().length === 0) {
        throw new MoleculerError('webId is required', 400, 'VALIDATION_ERROR');
      }

      const webId = value.trim();
      try {
        const parsed = new URL(webId);
        if (!['http:', 'https:'].includes(parsed.protocol)) {
          throw new Error('invalid protocol');
        }
      } catch {
        throw new MoleculerError('webId must be a valid http(s) URI', 400, 'VALIDATION_ERROR');
      }

      return webId;
    },

    async buildMonthlyModerationSummary(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const [filters, mutes, blocks, preferences] = await Promise.all([
        this.listByContainer(ctx, webId, 'filters'),
        this.listByContainer(ctx, webId, 'mutes'),
        this.listByContainer(ctx, webId, 'blocks'),
        this.listByContainer(ctx, webId, 'preferences')
      ]);

      const now = Date.now();
      const activeFilters = filters.filter(filter => {
        const expiresAt = Date.parse(filter?.expiresAt || '');
        if (Number.isNaN(expiresAt)) return true;
        return expiresAt > now;
      });

      const actionTotals = filters.reduce(
        (totals: { hide: number; warn: number; filter: number }, filter) => {
          const action = String(filter?.action || 'hide');
          if (action === 'hide' || action === 'warn' || action === 'filter') {
            totals[action] += 1;
          }
          return totals;
        },
        { hide: 0, warn: 0, filter: 0 }
      );

      const sensitiveMediaModePreference = preferences.find(item => item?.category === 'sensitive-media-display');
      const sensitiveMediaMode =
        typeof sensitiveMediaModePreference?.value === 'string' ? sensitiveMediaModePreference.value : 'warn';

      return {
        generatedAt: new Date().toISOString(),
        period: this.currentSummaryPeriod(),
        filters: {
          total: filters.length,
          active: activeFilters.length,
          actions: actionTotals
        },
        mutes: {
          total: mutes.length
        },
        blocks: {
          total: blocks.length
        },
        sensitiveContent: {
          mediaDisplayMode: sensitiveMediaMode
        }
      };
    },

    currentSummaryPeriod(this: UserSettingsApiServiceThis) {
      const now = new Date();
      const year = now.getUTCFullYear();
      const month = now.getUTCMonth();
      const start = new Date(Date.UTC(year, month, 1, 0, 0, 0)).toISOString();
      const end = new Date(Date.UTC(year, month + 1, 1, 0, 0, 0)).toISOString();
      return { start, end };
    },

    async isMonthlySummaryEnabled(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const preferences = await this.listByContainer(ctx, webId, 'preferences');
      const preference = preferences.find(item => item?.category === 'moderation-monthly-summary');
      if (!preference) return true;
      return Boolean(preference.value);
    },

    async dispatchMonthlyModerationSummaryInternal(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      { force, reason }: { force: boolean; reason: string }
    ) {
      const enabled = await this.isMonthlySummaryEnabled(ctx, webId);
      if (!enabled && !force) {
        return {
          delivered: false,
          skipped: true,
          reason: 'disabled'
        };
      }

      const summary = await this.buildMonthlyModerationSummary(ctx, webId);

      try {
        await ctx.call('mail-notifications.notify', {
          template: moderationSummaryMail(summary),
          mediaMode: summary.sensitiveContent.mediaDisplayMode,
          recipientUri: webId,
          activity: {
            actor: webId,
            type: 'apods:ModerationSummary',
            id: `urn:activitypods:moderation-summary:${ulid()}`
          },
          reason
        });

        return {
          delivered: true,
          skipped: false,
          reason,
          summary
        };
      } catch (error) {
        this.logger.warn('[ModerationSummary] Failed to deliver monthly moderation summary', {
          webId,
          reason,
          error: (error as ErrorFields | null)?.message
        });

        return {
          delivered: false,
          skipped: false,
          reason,
          error: (error as ErrorFields | null)?.message || 'delivery_failed',
          summary
        };
      }
    },

    async listByContainer(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      container: string,
      options: {
        skipAtprotoMirror?: boolean;
        seedProviderDefaults?: boolean;
        /** Counts the entries that couldn't be read (they are left out of the answer). */
        unread?: { count: number };
      } = {}
    ): Promise<SettingsEntry[]> {
      if (options.skipAtprotoMirror !== true) {
        await this.maybeSyncAtprotoModerationMirror(ctx, webId, container);
      }

      if (
        container === 'trust-sources' &&
        options.seedProviderDefaults !== false &&
        this.isProviderActor(webId) &&
        this.settings.blueskyDefaultLabelerEnabled
      ) {
        await this.ensureDefaultBlueskyTrustSource(ctx, webId);
      }

      const resourceClassUri = RESOURCE_CLASS_URI_BY_CONTAINER[container];
      const dataset = getDatasetFromUri(webId);
      const dataBase = this.dataContainer(webId);

      const rows = await ctx.call<{ resource?: { value?: string } }[]>('triplestore.query', {
        query: sanitizeSparqlQuery`
          SELECT DISTINCT ?resource
          WHERE {
            ?resource a <${resourceClassUri}> .
            FILTER(STRSTARTS(STR(?resource), "${dataBase}"))
          }
          ORDER BY DESC(?resource)
        `,
        dataset,
        webId: 'system'
      });

      const uris = rows.map(row => row?.resource?.value).filter(Boolean);

      const resources = await Promise.all(
        uris.map(async resourceUri => {
          try {
            return await ctx.call<SettingsEntry>('ldp.resource.get', {
              resourceUri,
              webId,
              accept: JSON_LD,
              jsonContext: CONTEXT
            });
          } catch {
            if (options.unread) options.unread.count += 1;
            return null;
          }
        })
      );

      return resources.filter(Boolean) as SettingsEntry[];
    },

    async maybeSyncAtprotoModerationMirror(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      container: string
    ) {
      if (!['mutes', 'blocks', 'trust-sources'].includes(container)) return;
      if (this._atprotoMirrorInFlightByWebId.has(webId)) return;

      const lastRunAtMs = this._atprotoMirrorLastRunByWebId.get(webId) || 0;
      const minIntervalMs = Math.max(30, Number(this.settings.atprotoMirrorMinIntervalSeconds) || 300) * 1000;
      if (Date.now() - lastRunAtMs < minIntervalMs) return;

      this._atprotoMirrorInFlightByWebId.add(webId);
      try {
        const binding = await this.getAtprotoBindingForWebId(ctx, webId).catch(() => null);
        if (!binding) return;

        // Accounts hosted on this PDS: blocks and block lists are records in the owner's own repo, mutes are the
        // Settings mutes themselves, labelers come from the preferences the sidecar keeps. No AppView read.
        if (!this.isExternalAtprotoBinding(binding)) {
          await this.reconcileRepoBlocks(ctx, webId).catch(error => {
            this.logger.warn('[ATProtoSync] Could not sync blocks with the repo: %s', error.message);
          });
          await this.reconcileRepoListBlocks(ctx, webId).catch(error => {
            this.logger.warn('[ATProtoSync] Could not sync block lists with the repo: %s', error.message);
          });
          const preferences = await ctx
            .call<AtprotoPreferences | null>('atproto.block-enforcement.getPreferences', { ownerUri: webId })
            .catch(error => {
              this.logger.warn('[ATProtoSync] Could not read the ATProto preferences: %s', error.message);
              return null;
            });
          if (preferences && Array.isArray(preferences.labelers)) {
            await this.syncAtprotoLabelersIntoTrustSources(ctx, webId, preferences.labelers.filter(isDid));
          }
          // Read again inside the owner's lock, so a Settings save running now is not overwritten by this snapshot.
          await this.syncAtprotoLabelPreferencesIntoSettings(ctx, webId).catch(error => {
            this.logger.warn('[ATProtoSync] Could not sync label preferences: %s', error.message);
          });
          return;
        }

        const mirror = await this.fetchAtprotoModerationState(ctx, webId, binding).catch(() => null);
        if (!mirror) return;

        const muteIds = mirror.mutes.map(item => this.extractAtprotoSubjectId(item)).filter(Boolean);
        await this.syncAtprotoSubjectsIntoContainer(ctx, webId, 'mutes', muteIds, true);
        const blockIds = mirror.blocks.map(item => this.extractAtprotoSubjectId(item)).filter(Boolean);
        await this.syncAtprotoSubjectsIntoContainer(ctx, webId, 'blocks', blockIds, true);
        await this.syncAtprotoLabelersIntoTrustSources(ctx, webId, mirror.labelerDids);
      } finally {
        this._atprotoMirrorLastRunByWebId.set(webId, Date.now());
        this._atprotoMirrorInFlightByWebId.delete(webId);
      }
    },

    async ensure(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string, c: string) {
      const root = `${this.base(webId)}settings/`;
      await this.ensureOne(ctx, root, webId, 'Settings');

      const sub = `${root}${c}/`;
      await this.ensureOne(ctx, sub, webId, c);

      return sub;
    },

    async ensureOne(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      uri: string,
      webId: string,
      title: string
    ) {
      try {
        await ctx.call('ldp.container.create', { containerUri: uri, title, webId });
      } catch (error) {
        if ((error as ErrorFields | null)?.code !== 400 && (error as ErrorFields | null)?.code !== 409) {
          throw error;
        }
      }
    },

    /** The Pod a provider asked to disable or enable: an account here that may be changed. */
    async requirePodToChange(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsContext,
      self: string,
      { enabling = false }: { enabling?: boolean } = {}
    ): Promise<string> {
      const input = ctx.params.data || ctx.params;
      const target = typeof input.webId === 'string' ? input.webId.trim() : '';
      if (!target || target.length > 2048) throw new MoleculerError('webId is required', 400, 'VALIDATION_ERROR');

      const account = await ctx.call<PodAccount | null>('auth.account.findByWebId', { webId: target });
      if (!account || account.webId !== target || account.deletedAt) {
        throw new MoleculerError('Pod not found', 404, 'POD_NOT_FOUND');
      }
      // Enabling is always allowed, so a Pod disabled before it became a provider's can be brought back.
      const reason = enabling ? null : cannotDisable(account, { self, isProvider: id => this.isProviderActor(id) });
      if (reason === 'group') {
        throw new MoleculerError("A group can't be disabled; disable its owner's Pod instead", 409, 'POD_IS_GROUP');
      }
      if (reason === 'provider') {
        throw new MoleculerError("A provider's Pod can't be disabled", 409, 'POD_IS_PROVIDER');
      }
      return target;
    },

    /** What the Pods page shows besides the accounts. A part that can't be read is null, and the page says so. */
    async readPodDetails(this: UserSettingsApiServiceThis, ctx: UserSettingsContext, webIds: string[]) {
      const [disabled, lastActive, incidents] = await Promise.all([
        listDisabledPods((action, params) => ctx.call(action, params)).catch((error: unknown) => {
          this.logger.warn(`[Dashboard] Disabled Pods not read for the Pods page: ${(error as Error)?.message}`);
          return null;
        }),
        this.readLastActivityOrNull(webIds),
        countOpenIncidents(this._moderationCases, webIds, async did => {
          const projection = await ctx.call<{ webId?: string } | null>('internal-identity-projection.getByDid', {
            atprotoDid: did
          });
          return projection?.webId;
        })
      ]);
      return { disabled: disabled && new Set(disabled.map(pod => pod.webId)), lastActive, incidents };
    },

    /** When each of these Pods was last used, or null when that can't be read. */
    async readLastActivityOrNull(this: UserSettingsApiServiceThis, webIds: string[]) {
      try {
        return await readLastActivity(webIds);
      } catch (error) {
        this.logger.warn(`[Dashboard] Last activity of the Pods not read: ${(error as Error)?.message}`);
        return null;
      }
    },

    describePod(
      this: UserSettingsApiServiceThis,
      account: PodAccount,
      self: string,
      details: { disabled: Set<string> | null; lastActive: Map<string, string> | null; incidents: Map<string, number> }
    ) {
      const webId = account.webId || account['@id'] || '';
      return {
        // null when it couldn't be read, so the page offers neither Enable nor Disable on a guess.
        disabled: details.disabled ? details.disabled.has(webId) : null,
        canDisable:
          cannotDisable(
            { webId, group: account.group },
            {
              self,
              isProvider: id => this.isProviderActor(id)
            }
          ) === null,
        group: Boolean(account.group),
        lastActiveAt: details.lastActive?.get(webId) ?? null,
        openIncidents: details.incidents.get(webId) ?? 0
      };
    },

    requireProvider(this: UserSettingsApiServiceThis, webId: string) {
      if (!this.isProviderActor(webId)) {
        throw new MoleculerError('Provider access is required', 403, 'PROVIDER_ACCESS_REQUIRED');
      }
    },

    enqueueProviderDataWrite(this: UserSettingsApiServiceThis, key: string, writer: () => Promise<void>) {
      const previous = this._providerDataWriteChains.get(key) || Promise.resolve();
      const next = previous.catch(() => undefined).then(writer);
      const tracked = next.finally(() => {
        if (this._providerDataWriteChains.get(key) === tracked) {
          this._providerDataWriteChains.delete(key);
        }
      });
      this._providerDataWriteChains.set(key, tracked);
      return tracked;
    },

    async loadProviderData<T>(this: UserSettingsApiServiceThis, key: string): Promise<T[]> {
      const filePath = path.join(this.settings.providerDataDir, `${key}.json`);
      try {
        const content = await fs.promises.readFile(filePath, 'utf8');
        const parsed = JSON.parse(content);
        if (Array.isArray(parsed)) {
          return parsed;
        }
        this.logger.warn('[ProviderData] Ignoring non-array payload in %s', filePath);
        return [];
      } catch (err) {
        if ((err as ErrorFields | null)?.code !== 'ENOENT') {
          this.logger.warn('[ProviderData] Failed to load %s: %s', filePath, (err as Error).message);
        }
        return [];
      }
    },

    async saveProviderData(this: UserSettingsApiServiceThis, key: string, data: unknown) {
      const dir = this.settings.providerDataDir;
      const filePath = path.join(dir, `${key}.json`);
      const serialized = JSON.stringify(data, null, 2);
      return this.enqueueProviderDataWrite(key, async () => {
        await fs.promises.mkdir(dir, { recursive: true });
        const tempSuffix = `${process.pid}-${Date.now()}-${crypto.randomBytes(6).toString('hex')}`;
        const tempPath = `${filePath}.${tempSuffix}.tmp`;

        try {
          await fs.promises.writeFile(tempPath, serialized, 'utf8');
          await fs.promises.rename(tempPath, filePath);
        } catch (err) {
          await fs.promises.unlink(tempPath).catch(() => undefined);
          throw err;
        }
      });
    },

    /** Validates and stores a new invitation (one account when it has no limit), and records who created it. */
    async addInvitation(
      this: UserSettingsApiServiceThis,
      createdBy: string,
      { maxUses, expiresAt, note }: { maxUses?: unknown; expiresAt?: unknown; note?: unknown }
    ): Promise<Invitation> {
      if (maxUses !== undefined && maxUses !== null) {
        const n = Number(maxUses);
        if (!Number.isInteger(n) || n < 1 || n > 1000) {
          throw new MoleculerError('maxUses must be an integer between 1 and 1000', 400, 'VALIDATION_ERROR');
        }
      }

      if (expiresAt !== undefined && expiresAt !== null) {
        if (typeof expiresAt !== 'string' || isNaN(new Date(expiresAt).getTime())) {
          throw new MoleculerError('expiresAt must be a valid ISO 8601 datetime string', 400, 'VALIDATION_ERROR');
        }
        if (new Date(expiresAt) <= new Date()) {
          throw new MoleculerError('expiresAt must be in the future', 400, 'VALIDATION_ERROR');
        }
      }

      const token = crypto.randomBytes(20).toString('hex');
      const now = new Date().toISOString();
      const invitation = {
        id: ulid(),
        token,
        // Without a limit an invitation admits one account (utils/provider-invitations.mts).
        maxUses: maxUses ? Number(maxUses) : 1,
        uses: 0,
        expiresAt: typeof expiresAt === 'string' ? expiresAt : null,
        note: note ? String(note).slice(0, 500) : null,
        revoked: false,
        createdAt: now,
        createdBy
      };

      this._invitations.push(invitation);
      await this.saveProviderData('invitations', this._invitations);
      this.recordAuditEvent(createdBy, 'create_invitation', { id: invitation.id, maxUses: invitation.maxUses });

      return invitation;
    },

    recordAuditEvent(this: UserSettingsApiServiceThis, actor: string, action: string, detail: JsonObject = {}) {
      const max = this.settings.auditLogMaxEntries;
      const entry = {
        id: ulid(),
        timestamp: new Date().toISOString(),
        actor,
        action,
        ...detail
      };
      this._auditLog.push(entry);
      if (this._auditLog.length > max) {
        this._auditLog = this._auditLog.slice(-max);
      }
      this.saveProviderData('audit-log', this._auditLog).catch(err => {
        this.logger.warn('[AuditLog] Failed to persist audit log:', err.message);
      });
    },

    async mrfProxyRaw(this: UserSettingsApiServiceThis, { method, path: reqPath, permission }: MrfRequest) {
      if (!this.settings.mrfAdminToken) return null;

      const url = `${this.settings.mrfAdminBaseUrl}${reqPath}`;
      const response = await fetch(url, {
        method,
        headers: {
          Authorization: `Bearer ${this.settings.mrfAdminToken}`,
          'Content-Type': 'application/json',
          'X-Provider-Permissions': permission
        },
        signal: AbortSignal.timeout(this.settings.mrfTimeoutMs)
      });

      if (!response.ok) return null;
      const text = await response.text();
      return text ? this.tryParseJson(text) : null;
    },

    encryptAtprotoSecret(this: UserSettingsApiServiceThis, secret: string) {
      return encryptWithKey(this._atprotoSyncKeys.current, secret);
    },

    decryptAtprotoSecret(this: UserSettingsApiServiceThis, encoded: unknown) {
      return decryptWithKey(this._atprotoSyncKeys.current, encoded);
    },

    publicAtprotoSyncConfig(this: UserSettingsApiServiceThis, config: AtprotoSyncConfig | null | undefined) {
      return {
        enabled: Boolean(config?.enabled),
        replace: Boolean(config?.replace),
        intervalHours: this.clampInt(
          config?.intervalHours,
          DEFAULT_SYNC_INTERVAL_HOURS,
          MIN_SYNC_INTERVAL_HOURS,
          MAX_SYNC_INTERVAL_HOURS
        ),
        pdsUrl: config?.pdsUrl || null,
        identifier: config?.identifier || null,
        hasStoredSecret: Boolean(config?.encryptedSecret),
        lastSyncAt: config?.lastSyncAt || null,
        lastSyncError: config?.lastSyncError || null,
        updatedAt: config?.updatedAt || null
      };
    },

    // Older copies of a preference left by saves that could not find the stored one. Removed once, after the
    // newest copy was written; a failure is logged and retried on the next save.
    async removeDuplicatePreferences(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      uris: string[] | undefined
    ) {
      if (!uris?.length) return;
      const dataset = getDatasetFromUri(webId);
      for (const resourceUri of uris) {
        try {
          // eslint-disable-next-line no-await-in-loop
          await ctx.call('ldp.resource.delete', { resourceUri, webId }, { meta: { dataset } });
        } catch (error) {
          this.logger.warn(
            '[UserSettings] Could not remove an older copy of a preference: %s',
            String((error as ErrorFields | null)?.message || error).slice(0, 200)
          );
        }
      }
    },

    async getAtprotoSyncConfigValue(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const preferences = await this.listByContainer(ctx, webId, 'preferences');
      const { pref, resourceUri, duplicateUris } = pickPreference(preferences, ATPROTO_SYNC_PREF_CATEGORY);
      const raw = decodePreferenceObject(pref?.value);

      return {
        resourceUri,
        duplicateUris,
        enabled: Boolean(raw.enabled),
        replace: raw.replace === undefined ? false : Boolean(raw.replace),
        intervalHours: this.clampInt(
          raw.intervalHours,
          DEFAULT_SYNC_INTERVAL_HOURS,
          MIN_SYNC_INTERVAL_HOURS,
          MAX_SYNC_INTERVAL_HOURS
        ),
        pdsUrl: typeof raw.pdsUrl === 'string' ? raw.pdsUrl : null,
        identifier: typeof raw.identifier === 'string' ? raw.identifier : null,
        encryptedSecret: typeof raw.encryptedSecret === 'string' ? raw.encryptedSecret : null,
        lastSyncAt: typeof raw.lastSyncAt === 'string' ? raw.lastSyncAt : null,
        lastSyncError: typeof raw.lastSyncError === 'string' ? raw.lastSyncError : null,
        lastAttemptAt: typeof raw.lastAttemptAt === 'string' ? raw.lastAttemptAt : null,
        failureCount: this.clampInt(raw.failureCount, 0, 0, 1000),
        updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : null
      };
    },

    async upsertAtprotoSyncConfig(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      config: AtprotoSyncConfig
    ) {
      const existing = await this.getAtprotoSyncConfigValue(ctx, webId);
      const value = {
        enabled: Boolean(config.enabled),
        replace: Boolean(config.replace),
        intervalHours: this.clampInt(
          config.intervalHours,
          DEFAULT_SYNC_INTERVAL_HOURS,
          MIN_SYNC_INTERVAL_HOURS,
          MAX_SYNC_INTERVAL_HOURS
        ),
        pdsUrl: config.pdsUrl || null,
        identifier: config.identifier || null,
        encryptedSecret: config.encryptedSecret || null,
        lastSyncAt: config.lastSyncAt || null,
        lastSyncError: config.lastSyncError || null,
        lastAttemptAt: config.lastAttemptAt || null,
        failureCount: this.clampInt(config.failureCount, 0, 0, 1000),
        updatedAt: config.updatedAt || new Date().toISOString()
      };

      if (existing.resourceUri) {
        await ctx.call('ldp.resource.put', {
          resourceUri: existing.resourceUri,
          resource: {
            '@context': CONTEXT,
            // ldp.resource.put takes the URI from the resource itself; without it the call fails validation.
            id: existing.resourceUri,
            type: this.resourceTypeForContainer('preferences'),
            category: ATPROTO_SYNC_PREF_CATEGORY,
            value: encodePreferenceObject(value),
            updatedAt: value.updatedAt,
            createdAt: existing.updatedAt || value.updatedAt
          },
          contentType: JSON_LD,
          webId
        });
        await this.removeDuplicatePreferences(ctx, webId, existing.duplicateUris);
        return existing.resourceUri;
      }

      return this.createSettingsResource(ctx, webId, 'preferences', {
        category: ATPROTO_SYNC_PREF_CATEGORY,
        value: encodePreferenceObject(value)
      });
    },

    async resolveAtprotoSyncCredentials(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      input: AtprotoSyncInput,
      binding: IdentityBinding
    ): Promise<AtprotoSyncCredentials> {
      const isExternal = binding?.atprotoManaged === false || binding?.atprotoSource === 'external';
      const explicitIdentifier = typeof input?.identifier === 'string' ? input.identifier.trim() : '';
      const explicitPassword = typeof input?.password === 'string' ? input.password.trim() : '';
      const explicitPdsUrl = typeof input?.pdsUrl === 'string' ? input.pdsUrl.trim() : '';

      if (explicitIdentifier && explicitPassword) {
        return {
          mode: 'external-credentials',
          identifier: explicitIdentifier,
          password: explicitPassword,
          pdsUrl: this.normalizeHttpUrlOrDefault(explicitPdsUrl || binding.atprotoPdsUrl, binding.atprotoPdsUrl)
        };
      }

      if (!isExternal) {
        return {
          mode: 'managed-internal',
          pdsUrl: this.normalizeHttpUrlOrDefault(explicitPdsUrl || binding.atprotoPdsUrl, binding.atprotoPdsUrl)
        };
      }

      const config = await this.getAtprotoSyncConfigValue(ctx, webId);
      if (!config.enabled || !config.identifier || !config.encryptedSecret) {
        throw new MoleculerError(
          'ATProto credentials are required. Provide identifier/password or configure stored sync credentials first.',
          400,
          'ATPROTO_SYNC_CREDENTIALS_REQUIRED'
        );
      }

      return {
        mode: 'external-credentials',
        identifier: config.identifier,
        password: this.decryptAtprotoSecret(config.encryptedSecret),
        pdsUrl: this.normalizeHttpUrlOrDefault(
          explicitPdsUrl || config.pdsUrl || binding.atprotoPdsUrl,
          binding.atprotoPdsUrl
        )
      };
    },

    async buildAtprotoModerationForwardingPlan(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      caseRecord: ModerationCase,
      { canonicalIntentId }: { canonicalIntentId?: string } = {}
    ) {
      if (!caseRecord || caseRecord.source !== 'local-user-report') {
        return { status: 'skipped', reason: 'case_not_local_user_report' };
      }

      if (!caseRecord.requestedForwarding?.remote) {
        return { status: 'skipped', reason: 'not_requested' };
      }

      if (caseRecord.subject?.authoritativeProtocol !== 'at') {
        return { status: 'skipped', reason: 'authoritative_protocol_not_atproto' };
      }

      const reporterWebId = this.normalizeOptionalHttpUrl(caseRecord.reporter?.webId);
      if (!reporterWebId) {
        return { status: 'skipped', reason: 'reporter_webid_missing' };
      }

      let binding;
      try {
        binding = await this.getAtprotoBindingForWebId(ctx, reporterWebId);
      } catch (error) {
        this.logger.warn('[ModerationReport] ATProto reporter binding unavailable', {
          caseId: caseRecord.id,
          reporterWebId,
          error: (error as ErrorFields | null)?.message
        });
        return { status: 'skipped', reason: 'reporter_atproto_identity_missing' };
      }

      let credentials;
      try {
        credentials = await this.resolveAtprotoSyncCredentials(ctx, reporterWebId, {}, binding);
      } catch (error) {
        this.logger.warn('[ModerationReport] ATProto reporter credentials unavailable', {
          caseId: caseRecord.id,
          reporterWebId,
          error: (error as ErrorFields | null)?.message
        });
        return { status: 'skipped', reason: 'reporter_credentials_unavailable' };
      }

      let session;
      try {
        session = await this.createModerationReportingAtprotoSession({
          reporterWebId,
          binding,
          credentials
        });
      } catch (error) {
        this.logger.warn('[ModerationReport] Failed to create ATProto reporting session', {
          caseId: caseRecord.id,
          reporterWebId,
          error: (error as ErrorFields | null)?.message
        });
        return { status: 'skipped', reason: 'reporter_session_unavailable' };
      }

      let labelerDid;
      try {
        labelerDid = await this.resolveAtprotoModerationServiceDid(ctx, reporterWebId);
      } catch (error) {
        this.logger.warn('[ModerationReport] Failed to resolve ATProto moderation service', {
          caseId: caseRecord.id,
          reporterWebId,
          error: (error as ErrorFields | null)?.message
        });
        return { status: 'skipped', reason: 'moderation_service_resolution_failed' };
      }

      if (!labelerDid) {
        return { status: 'skipped', reason: 'no_moderation_service' };
      }

      let subjectPayload;
      try {
        subjectPayload = await this.buildAtprotoModerationSubject(caseRecord);
      } catch (error) {
        this.logger.warn('[ModerationReport] Failed to normalize ATProto moderation subject', {
          caseId: caseRecord.id,
          error: (error as ErrorFields | null)?.message
        });
        return {
          status: 'skipped',
          reason:
            (error as ErrorFields | null)?.code === 'VALIDATION_ERROR' ? 'invalid_subject' : 'subject_resolution_failed'
        };
      }

      const reasonType = await reports.atprotoReasonFor(reports.categoryOfCase(caseRecord), labelerDid);
      const reason = [subjectPayload.note, this.normalizeOptionalTrimmedString(caseRecord.reason, 2000)]
        .filter(Boolean)
        .join('\n\n');

      return {
        status: 'ready',
        ...(canonicalIntentId ? { canonicalIntentId } : {}),
        serviceDid: labelerDid,
        pdsUrl: this.normalizeHttpUrlOrDefault(credentials.pdsUrl || binding.atprotoPdsUrl, binding.atprotoPdsUrl),
        accessJwt: session.accessJwt,
        reporterDid: binding.atprotoDid,
        ...(binding.atprotoHandle ? { reporterHandle: binding.atprotoHandle } : {}),
        ...(subjectPayload.subjectDid ? { subjectDid: subjectPayload.subjectDid } : {}),
        ...(subjectPayload.subjectAtUri ? { subjectAtUri: subjectPayload.subjectAtUri } : {}),
        request: {
          reasonType,
          ...(reason ? { reason } : {}),
          subject: subjectPayload.subject,
          modTool: this.buildAtprotoModerationToolMetadata(caseRecord.clientContext)
        }
      };
    },

    async createModerationReportingAtprotoSession(
      this: UserSettingsApiServiceThis,
      {
        reporterWebId,
        binding,
        credentials
      }: { reporterWebId: string; binding: IdentityBinding; credentials: AtprotoSyncCredentials }
    ) {
      const execute = async () => {
        return credentials.mode === 'managed-internal'
          ? await this.createManagedAtprotoSession(credentials.pdsUrl, binding.canonicalAccountId || reporterWebId)
          : await this.createAtprotoSession(credentials.pdsUrl, credentials.identifier, credentials.password);
      };

      return retryWithBackoff(execute, {
        maxRetries: 1,
        baseDelayMs: 150,
        maxDelayMs: 1500,
        retryIf: error => {
          const statusCode = [(error as ErrorFields | null)?.statusCode, (error as ErrorFields | null)?.status]
            .map(value => Number(value))
            .find(value => Number.isInteger(value) && value >= 100 && value <= 599);
          if (
            (error as ErrorFields | null)?.code === 'ATPROTO_EXTERNAL_AUTH_FAILED' ||
            (error as ErrorFields | null)?.code === 'ATPROTO_MANAGED_SESSION_FAILED'
          ) {
            return statusCode === 429 || statusCode! >= 500;
          }
          return (error as ErrorFields | null)?.retryable !== false;
        }
      });
    },

    async resolveAtprotoModerationServiceDid(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const candidates = await this.collectEnabledAtprotoModerationServices(ctx, webId);
      if (candidates.length === 0) {
        return this.settings.blueskyDefaultLabelerDid || null;
      }

      const highestPriority = Math.max(...candidates.map(item => Number(item.priority || 0)));
      const top = candidates.filter(item => Number(item.priority || 0) === highestPriority);
      if (top.length > 1) {
        const distinct = [...new Set(top.map(item => String(item.did || '').toLowerCase()).filter(Boolean))];
        if (distinct.length > 1) {
          // Several services to choose from and none before the others: Bluesky's own.
          return this.settings.blueskyDefaultLabelerDid || top[0]?.did || null;
        }
      }

      return top[0]?.did || null;
    },

    async collectEnabledAtprotoModerationServices(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string
    ) {
      const trustSources = await this.listByContainer(ctx, webId, 'trust-sources', { seedProviderDefaults: false });
      return trustSources
        .filter(
          entry => String(entry?.sourceType || '').toLowerCase() === 'atproto-labeler' && entry?.enabled !== false
        )
        .map(entry => ({
          did: this.normalizeOptionalTrimmedString(entry?.source, 512),
          priority: Number.isFinite(Number(entry?.priority)) ? Number(entry.priority) : 0
        }))
        .filter(entry => Boolean(entry.did))
        .sort((left, right) => {
          if (left.priority !== right.priority) return right.priority - left.priority;
          return String(left.did).localeCompare(String(right.did));
        });
    },

    async buildAtprotoModerationSubject(this: UserSettingsApiServiceThis, caseRecord: ModerationCase) {
      if (caseRecord.subject.kind === 'account') {
        const actor = caseRecord.subject.actor || {};
        let did = this.normalizeOptionalTrimmedString(actor.did, 512);

        if (!did && actor.handle) {
          const resolved = await this.resolveAtprotoHandleValue(actor.handle);
          did = resolved.did;
        }

        if (!did) {
          throw new MoleculerError('ATProto account reports require a resolvable DID', 400, 'VALIDATION_ERROR');
        }

        return {
          subject: { $type: 'com.atproto.admin.defs#repoRef', did },
          subjectDid: did
        };
      }

      const rawAtUri =
        this.normalizeOptionalTrimmedString(caseRecord.subject.object?.atUri, 2048) ||
        (String(caseRecord.subject.object?.canonicalObjectId || '')
          .trim()
          .startsWith('at://')
          ? String(caseRecord.subject.object!.canonicalObjectId).trim()
          : null);
      if (!rawAtUri) {
        throw new MoleculerError('ATProto record reports require an at:// URI', 400, 'VALIDATION_ERROR');
      }

      const parsed = this.parseAtUri(rawAtUri);
      const cid =
        this.normalizeOptionalTrimmedString(caseRecord.subject.object?.cid, 512) ||
        (await reports.readRecordCid(parsed.did!, parsed.collection!, parsed.rkey!));
      if (!cid) {
        // Gone, or not readable now: a record can't be named without its CID, so the account is reported, with the
        // record's address in the comment.
        return {
          subject: { $type: 'com.atproto.admin.defs#repoRef', did: parsed.did },
          subjectDid: parsed.did,
          subjectAtUri: parsed.uri,
          note: `Reported post: ${parsed.uri}`
        };
      }
      return {
        subject: {
          $type: 'com.atproto.repo.strongRef',
          uri: parsed.uri,
          cid
        },
        subjectDid: parsed.did,
        subjectAtUri: parsed.uri
      };
    },

    parseAtUri(this: UserSettingsApiServiceThis, value: unknown) {
      const candidate = String(value || '').trim();
      const match = /^at:\/\/([^/]+)\/([^/]+)\/([^/?#]+)$/.exec(candidate);
      if (!match) {
        throw new MoleculerError('Expected a valid at:// URI', 400, 'VALIDATION_ERROR');
      }

      return {
        uri: candidate,
        did: match[1],
        collection: match[2],
        rkey: match[3]
      };
    },

    buildAtprotoModerationToolMetadata(
      this: UserSettingsApiServiceThis,
      clientContext: ModerationCase['clientContext']
    ) {
      const app = this.normalizeOptionalTrimmedString(clientContext?.app, 64);
      const surface = this.normalizeOptionalTrimmedString(clientContext?.surface, 64);
      const toolName = app ? `activitypods/${app.toLowerCase()}` : 'activitypods/moderation';

      return {
        name: toolName,
        ...(surface
          ? {
              meta: {
                surface
              }
            }
          : {})
      };
    },

    async performConfiguredAtprotoSync(
      this: UserSettingsApiServiceThis,
      ctx: UserSettingsCaller,
      webId: string,
      { reason, force }: { reason: unknown; force: boolean }
    ) {
      const config = await this.getAtprotoSyncConfigValue(ctx, webId);
      const binding = await this.getAtprotoBindingForWebId(ctx, webId);
      const isExternal = binding?.atprotoManaged === false || binding?.atprotoSource === 'external';
      if (isExternal && !config.enabled && !force) {
        return { skipped: true, reason: 'disabled' };
      }

      if (isExternal && (!config.identifier || !config.encryptedSecret)) {
        return { skipped: true, reason: 'missing_credentials' };
      }

      const now = Date.now();
      const intervalMs =
        this.clampInt(
          config.intervalHours,
          DEFAULT_SYNC_INTERVAL_HOURS,
          MIN_SYNC_INTERVAL_HOURS,
          MAX_SYNC_INTERVAL_HOURS
        ) *
        60 *
        60 *
        1000;
      const lastSyncAtMs = config.lastSyncAt ? Date.parse(config.lastSyncAt) : 0;
      if (!force && lastSyncAtMs > 0 && now - lastSyncAtMs < intervalMs) {
        return {
          skipped: true,
          reason: 'not_due',
          nextDueAt: new Date(lastSyncAtMs + intervalMs).toISOString()
        };
      }

      const failureCount = this.clampInt(config.failureCount, 0, 0, 1000);
      const lastAttemptAtMs = config.lastAttemptAt ? Date.parse(config.lastAttemptAt) : 0;
      if (!force && failureCount > 0 && lastAttemptAtMs > 0) {
        const retryAfterMs = Math.min(intervalMs, SYNC_RETRY_BASE_MS * 2 ** Math.min(failureCount - 1, 20));
        if (now - lastAttemptAtMs < retryAfterMs) {
          return {
            skipped: true,
            reason: 'retry_backoff',
            nextDueAt: new Date(lastAttemptAtMs + retryAfterMs).toISOString()
          };
        }
      }

      try {
        const syncInput: AtprotoSyncInput = {
          pdsUrl: config.pdsUrl || undefined,
          replace: config.replace,
          limit: 100,
          maxPages: 10
        };

        if (isExternal) {
          syncInput.identifier = config.identifier;
          syncInput.password = this.decryptAtprotoSecret(config.encryptedSecret);
        }

        const result = await this.actions.syncAtprotoUserLists(
          {
            data: syncInput
          },
          {
            parentCtx: ctx,
            meta: { ...ctx.meta, webId }
          }
        );

        if (!isExternal) {
          const mirror = await this.fetchAtprotoModerationState(ctx, webId, binding).catch(() => null);
          if (mirror && Array.isArray(mirror.labelerDids)) {
            await this.syncAtprotoLabelersIntoTrustSources(ctx, webId, mirror.labelerDids);
          }
        }

        await this.upsertAtprotoSyncConfig(ctx, webId, {
          ...config,
          lastSyncAt: new Date().toISOString(),
          lastSyncError: null,
          lastAttemptAt: new Date().toISOString(),
          failureCount: 0,
          updatedAt: new Date().toISOString()
        });

        return {
          skipped: false,
          reason,
          result: result?.data || null
        };
      } catch (error) {
        this.logger.warn(
          '[ATProtoSync] %s sync for %s failed (attempt %d): %s',
          String(reason),
          webId,
          failureCount + 1,
          String((error as ErrorFields | null)?.message || 'sync_failed').slice(0, 200)
        );
        await this.upsertAtprotoSyncConfig(ctx, webId, {
          ...config,
          lastSyncError: String((error as ErrorFields | null)?.message || 'sync_failed').slice(0, 500),
          lastAttemptAt: new Date().toISOString(),
          failureCount: failureCount + 1,
          updatedAt: new Date().toISOString()
        });

        return {
          skipped: false,
          reason,
          error: String((error as ErrorFields | null)?.message || 'sync_failed')
        };
      }
    },

    /** The provider's accounts, without the deleted ones: their records stay for a year, but their Pods are gone. */
    async findCurrentAccounts(this: UserSettingsApiServiceThis, ctx: UserSettingsContext): Promise<PodAccount[]> {
      const accounts = await ctx.call<PodAccount[]>('auth.account.find');
      return accounts.filter(account => !account.deletedAt);
    },

    /** When each account's Pod was created, in the same order (lib/pod-created-at.mts). */
    async podCreationDates(this: UserSettingsApiServiceThis, ctx: UserSettingsContext, accounts: PodAccount[]) {
      // One line for all of them: with the store down, every older Pod fails.
      const failures: string[] = [];
      const dates = await podCreationDates(accounts, {
        call: (action, params, opts) => ctx.call(action, params, opts),
        cache: this._podDates,
        onError: (webId, error) => failures.push(`${webId}: ${(error as Error)?.message}`)
      });
      if (failures.length > 0) {
        this.logger.warn(`[Dashboard] Creation date not read for ${failures.length} Pod(s), first ${failures[0]}`);
      }
      return dates;
    },

    async runAtprotoAutoSyncSweep(this: UserSettingsApiServiceThis) {
      if (this._atprotoAutoSyncInFlight) return;
      this._atprotoAutoSyncInFlight = true;

      try {
        const accounts = await this.broker.call<PodAccount[]>('auth.account.find').catch(() => []);
        for (const account of accounts) {
          const webId = account?.webId || account?.['@id'];
          if (!webId) continue;
          const fakeCtx = {
            meta: { webId },
            call: <T,>(...args: Parameters<CallAction>) => this.broker.call<T>(...args)
          };
          await this.performConfiguredAtprotoSync(fakeCtx, webId, { reason: 'scheduled', force: false }).catch(
            (error: unknown) => {
              this.logger.warn(
                '[ATProtoSync] scheduled sync for %s could not finish: %s',
                webId,
                String((error as ErrorFields | null)?.message || error).slice(0, 200)
              );
            }
          );
        }
      } finally {
        this._atprotoAutoSyncInFlight = false;
      }
    },

    async ensureDefaultBlueskyTrustSource(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const existing = await this.listByContainer(ctx, webId, 'trust-sources', { seedProviderDefaults: false });
      const alreadyPresent = existing.some(item => {
        const sourceType = String(item?.sourceType || '').toLowerCase();
        const source = String(item?.source || '').toLowerCase();
        return (
          sourceType === 'atproto-labeler' &&
          (source === this.settings.blueskyDefaultLabelerDid.toLowerCase() ||
            source === this.settings.blueskyDefaultLabelerHandle.toLowerCase())
        );
      });

      if (alreadyPresent) return;

      let source = this.settings.blueskyDefaultLabelerDid;
      try {
        const resolved = await this.actions.resolveAtprotoHandle(
          { handle: this.settings.blueskyDefaultLabelerHandle },
          { parentCtx: ctx, meta: ctx.meta }
        );
        if (resolved?.data?.did) source = resolved.data.did;
      } catch {
        // Fallback to configured DID when handle resolution is unavailable.
      }

      await this.createSettingsResource(ctx, webId, 'trust-sources', {
        source,
        sourceType: 'atproto-labeler',
        enabled: true,
        weight: 1,
        scopes: ['label:content', 'label:actor', 'filter:content', 'filter:actor'],
        name: this.settings.blueskyDefaultLabelerName,
        description:
          'Primary pod-provider safety layer: CSAM detection, spam filtering, and legal-risk content screening via the Bluesky Moderation Service. Required for responsible operation.',
        priority: 100,
        schemaVersion: 1
      });
    },

    decodeHtmlEntities(this: UserSettingsApiServiceThis, value: unknown) {
      return String(value || '')
        .replace(/&#x([0-9a-f]+);/gi, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
        .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)))
        .replace(/&amp;/g, '&')
        .replace(/&quot;/g, '"')
        .replace(/&#39;/g, "'")
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
        .replace(/&nbsp;/g, ' ');
    },

    normalizeHtmlSnippet(this: UserSettingsApiServiceThis, value: unknown) {
      return this.decodeHtmlEntities(
        String(value || '')
          .replace(/<!--(?:.|\n|\r)*?-->/g, '')
          .replace(/<br\s*\/?>/gi, '\n')
          .replace(/<\/p>/gi, '\n')
          .replace(/<[^>]+>/g, ' ')
      )
        .replace(/\s+/g, ' ')
        .trim();
    },

    catalogKeysForAtprotoLabeler(this: UserSettingsApiServiceThis, entry: LabelerCatalogEntry) {
      const keys = new Set<string>();
      for (const candidate of [entry?.source, entry?.did, entry?.handle]) {
        if (typeof candidate !== 'string') continue;
        const normalized = candidate.trim().toLowerCase();
        if (normalized) keys.add(normalized);
      }
      return [...keys];
    },

    parsePublicAtprotoLabelerDirectory(this: UserSettingsApiServiceThis, html: string) {
      const defaultScopes = ['label:content', 'label:actor', 'filter:content', 'filter:actor'];
      const pattern =
        /<div class="text-sm font-bold[^>]*">([\s\S]*?)<\/div><div class="bg-mauve-4[\s\S]*?<div class="text-xs text-gray-500">@(?:<!-- -->)?([\s\S]*?)<\/div>[\s\S]*?<a href="https:\/\/bsky\.app\/profile\/(did:[^"]+)" aria-label="View labeler"[\s\S]*?<\/a><\/div><\/div><p class="whitespace-pre-line break-words text-sm text-gray-500">([\s\S]*?)<\/p>/gi;

      const seen = new Set();
      const entries = [];
      let match;

      while ((match = pattern.exec(html)) !== null) {
        const name = this.normalizeHtmlSnippet(match[1]);
        const handle = this.normalizeHtmlSnippet(match[2]).replace(/^@+/, '');
        const did = String(match[3] || '').trim();
        const description = this.normalizeHtmlSnippet(match[4]);
        const dedupeKey = `${did.toLowerCase()}|${handle.toLowerCase()}`;

        if (!did || seen.has(dedupeKey)) continue;
        seen.add(dedupeKey);

        const isDefault =
          did.toLowerCase() === this.settings.blueskyDefaultLabelerDid.toLowerCase() ||
          handle.toLowerCase() === this.settings.blueskyDefaultLabelerHandle.toLowerCase();

        entries.push({
          resourceUri: null,
          source: did,
          sourceType: 'atproto-labeler',
          name: name || handle || did,
          description: description || null,
          scopes: defaultScopes,
          enabled: true,
          installed: false,
          recommended: isDefault,
          immutable: false,
          handle: handle || null,
          did,
          syncOrigin: null,
          priority: isDefault ? 100 : 50,
          weight: 1,
          directorySource: 'bluesky-labelers.io',
          directoryRank: entries.length + 1
        });
      }

      return entries;
    },

    async fetchPublicAtprotoLabelerDirectory(this: UserSettingsApiServiceThis) {
      const now = Date.now();
      if (this._atprotoLabelerDirectoryCache.expiresAt > now) {
        return this._atprotoLabelerDirectoryCache.entries;
      }

      try {
        const response = await fetch(ATPROTO_LABELER_DIRECTORY_URL, {
          headers: {
            Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
          },
          signal: AbortSignal.timeout(7000)
        });

        if (!response.ok) {
          throw new Error(`Directory request failed (${response.status})`);
        }

        const html = await response.text();
        const entries = this.parsePublicAtprotoLabelerDirectory(html);

        this._atprotoLabelerDirectoryCache = {
          expiresAt: now + ATPROTO_LABELER_DIRECTORY_CACHE_TTL_MS,
          entries
        };

        return entries;
      } catch (error) {
        this.logger.warn(`[ATProto labelers] Failed to fetch public labeler directory: ${(error as Error).message}`);
        return this._atprotoLabelerDirectoryCache.entries || [];
      }
    },

    mergeAtprotoLabelerCatalogEntry(
      this: UserSettingsApiServiceThis,
      existing: LabelerCatalogEntry,
      incoming: LabelerCatalogEntry
    ) {
      return {
        ...incoming,
        ...existing,
        name:
          existing?.name || incoming?.name || existing?.handle || incoming?.handle || existing?.did || incoming?.did,
        description: existing?.description || incoming?.description || null,
        scopes: Array.isArray(existing?.scopes) && existing.scopes.length > 0 ? existing.scopes : incoming?.scopes,
        recommended: Boolean(existing?.recommended || incoming?.recommended),
        immutable: Boolean(existing?.immutable || incoming?.immutable),
        installed: Boolean(existing?.installed || incoming?.installed),
        enabled: existing?.enabled !== undefined ? existing.enabled : incoming?.enabled !== false,
        handle: existing?.handle || incoming?.handle || null,
        did: existing?.did || incoming?.did || null,
        resourceUri: existing?.resourceUri || incoming?.resourceUri || null,
        syncOrigin: existing?.syncOrigin || incoming?.syncOrigin || null,
        priority: existing?.priority ?? incoming?.priority,
        weight: existing?.weight ?? incoming?.weight,
        directorySource: existing?.directorySource || incoming?.directorySource || null,
        directoryRank: existing?.directoryRank ?? incoming?.directoryRank
      };
    },

    async buildAtprotoLabelerCatalog(this: UserSettingsApiServiceThis, ctx: UserSettingsCaller, webId: string) {
      const trustSources = await this.listByContainer(ctx, webId, 'trust-sources', { seedProviderDefaults: false });
      const defaultScopes = ['label:content', 'label:actor', 'filter:content', 'filter:actor'];

      const entries = trustSources
        .filter(item => String(item?.sourceType || '').toLowerCase() === 'atproto-labeler')
        .map((item): LabelerCatalogEntry => {
          const isDefault = this.isDefaultBlueskyTrustSource(item);
          const source = String(item?.source || '').trim();

          return {
            resourceUri: item?.['@id'] || null,
            source,
            sourceType: 'atproto-labeler',
            name: item?.name || source,
            description: item?.description || null,
            scopes: Array.isArray(item?.scopes) && item.scopes.length > 0 ? item.scopes : defaultScopes,
            enabled: item?.enabled !== false,
            installed: true,
            recommended: isDefault,
            immutable: Boolean(this.isProviderActor(webId) && isDefault),
            handle: isDefault ? this.settings.blueskyDefaultLabelerHandle : null,
            did: source.startsWith('did:') ? source : isDefault ? this.settings.blueskyDefaultLabelerDid : null,
            syncOrigin: item?.syncOrigin || null,
            priority: item?.priority,
            weight: item?.weight
          };
        });

      const byKey = new Map<string, LabelerCatalogEntry>();
      const indexEntry = (entry: LabelerCatalogEntry) => {
        for (const key of this.catalogKeysForAtprotoLabeler(entry)) {
          byKey.set(key, entry);
        }
      };

      entries.forEach(indexEntry);

      const hasDefault = entries.some(item => this.isDefaultBlueskyTrustSource(item));

      if (!hasDefault && this.settings.blueskyDefaultLabelerEnabled) {
        const defaultEntry = {
          resourceUri: null,
          source: this.settings.blueskyDefaultLabelerDid,
          sourceType: 'atproto-labeler',
          name: this.settings.blueskyDefaultLabelerName,
          description:
            'Primary pod-provider safety layer: CSAM detection, spam filtering, and legal-risk content screening via the Bluesky Moderation Service. Required for responsible operation.',
          scopes: defaultScopes,
          enabled: true,
          installed: false,
          recommended: true,
          immutable: false,
          handle: this.settings.blueskyDefaultLabelerHandle,
          did: this.settings.blueskyDefaultLabelerDid,
          syncOrigin: null,
          priority: 100,
          weight: 1
        };

        entries.unshift(defaultEntry);
        indexEntry(defaultEntry);
      }

      const publicEntries = await this.fetchPublicAtprotoLabelerDirectory();
      for (const publicEntry of publicEntries) {
        const existing = this.catalogKeysForAtprotoLabeler(publicEntry)
          .map(key => byKey.get(key))
          .find(Boolean);

        if (existing) {
          const merged = this.mergeAtprotoLabelerCatalogEntry(existing, publicEntry);
          Object.assign(existing, merged);
          indexEntry(existing);
          continue;
        }

        entries.push(publicEntry);
        indexEntry(publicEntry);
      }

      return entries.sort((left, right) => {
        if (left.recommended !== right.recommended) return left.recommended ? -1 : 1;
        if (left.installed !== right.installed) return left.installed ? -1 : 1;
        if ((left.directoryRank ?? Number.MAX_SAFE_INTEGER) !== (right.directoryRank ?? Number.MAX_SAFE_INTEGER)) {
          return (left.directoryRank ?? Number.MAX_SAFE_INTEGER) - (right.directoryRank ?? Number.MAX_SAFE_INTEGER);
        }
        return String(left.name || left.source).localeCompare(String(right.name || right.source));
      });
    },

    isDefaultBlueskyTrustSource(
      this: UserSettingsApiServiceThis,
      resource: SettingsEntry | LabelerCatalogEntry | null | undefined
    ) {
      if (!resource || typeof resource !== 'object') return false;
      const sourceType = String(resource?.sourceType || '').toLowerCase();
      if (sourceType !== 'atproto-labeler') return false;
      const source = String(resource?.source || '').toLowerCase();
      return (
        source === this.settings.blueskyDefaultLabelerDid.toLowerCase() ||
        source === this.settings.blueskyDefaultLabelerHandle.toLowerCase()
      );
    }
  }
};

// Moleculer's service loader reads the default export.
export default UserSettingsApiService;
