require('./utils/outbound-user-agent.mts').installOutboundUserAgent();
const { WebAclMiddleware, CacherMiddleware } = require('@semapps/webacl');
const { ObjectsWatcherMiddleware } = require('@semapps/sync');
const { AccountEnrollmentMiddleware } = require('./middlewares/account-enrollment.mts');
const { UsernameCaseMiddleware } = require('./middlewares/username-case.mts');
const { AccountRouteGuardsMiddleware } = require('./middlewares/account-route-guards.mts');
const { SessionLifetimeMiddleware } = require('./middlewares/session-lifetime.mts');
const { OidcTokenFenceMiddleware } = require('./middlewares/oidc-token-fence.mts');
const { PodAccessMiddleware } = require('./middlewares/pod-access.mts');
const { AppControlMiddleware } = require('./middlewares/app-control.mts');
const { AppCreatorRightsMiddleware } = require('./middlewares/app-creator-rights.mts');
const { ScopedAuthorizationCacheMiddleware } = require('./middlewares/sai-scoped-cache.mts');
const { ScopedLifecycleAccessMiddleware } = require('./middlewares/sai-scoped-lifecycle-access.mts');
const { LdpWritePermissionsMiddleware } = require('./middlewares/ldp-write-permissions.mts');
const { RemoteFetchRouterMiddleware } = require('./middlewares/remote-fetch-router.mts');
const { ServerBlocksMiddleware } = require('./middlewares/server-blocks.mts');
const { SanitizeStatusMessageMiddleware } = require('./middlewares/sanitize-status-message.mts');
const { UndoOwnershipMiddleware } = require('./middlewares/undo-ownership.mts');
const { HashtagNormalizationMiddleware } = require('./middlewares/hashtag-normalization.mts');
const { TrustEvaluatorMiddleware } = require('./middlewares/trust-evaluator.mts');
const { ContentWarningMiddleware } = require('./middlewares/content-warning.mts');
const { LinkPreviewMiddleware } = require('./middlewares/link-preview.mts');
const { LongFormTextMiddleware } = require('./middlewares/long-form-text.mts');
const { MediaAttachmentsMiddleware } = require('./middlewares/media-attachments.mts');
const { MediaAudienceMiddleware } = require('./middlewares/media-audience.mts');
const { MediaFileAccessMiddleware } = require('./middlewares/media-file-access.mts');
const { RemoteMediaProxyMiddleware } = require('./middlewares/remote-media-proxy.mts');
const { RemoteProfileMediaMiddleware } = require('./middlewares/remote-profile-media.mts');
const { InboxObjectLinkMiddleware } = require('./middlewares/inbox-object-link.mts');
const { PollsMiddleware } = require('./middlewares/polls.mts');
const { ReplyPoliciesMiddleware } = require('./middlewares/reply-policies.mts');
const { MlsOutboxMiddleware } = require('./middlewares/mls-outbox.mts');
const { SearchConsentMiddleware } = require('./middlewares/search-consent.mts');
const { QuotePostsMiddleware } = require('./middlewares/quote-posts.mts');
const { QuotePolicyMiddleware } = require('./middlewares/quote-policy.mts');
const { ShareLocalObjectsMiddleware } = require('./middlewares/share-local-objects.mts');
const { ActorMetadataMiddleware } = require('./middlewares/actor-metadata.mts');
const { ActorMainKeyMiddleware } = require('./middlewares/actor-main-key.mts');
const { FeaturePolicyMiddleware } = require('./middlewares/feature-policy.mts');
const { LocalFragmentMiddleware } = require('./middlewares/local-fragment.mts');
const { FederationWireReadMiddleware } = require('./middlewares/federation-wire-read.mts');
const { AuthorAttributionMiddleware } = require('./middlewares/author-attribution.mts');
const { Fep4adbMiddleware } = require('./middlewares/fep-4adb.mts');
const { Fep5bf0CollectionViewsMiddleware } = require('./middlewares/fep-5bf0-collection-views.mts');
const { SkipOrphanBlankNodesCleanupMiddleware } = require('./middlewares/skip-orphan-blank-nodes-cleanup.mts');
const {
  ApdmLocalDeliveryDatasetExistMemoMiddleware
} = require('./middlewares/apdm-local-delivery-dataset-exist-memo.mts');
const { ApdmDatasetExistGuardCacheMiddleware } = require('./middlewares/apdm-dataset-exist-guard-cache.mts');
const { AdspActionLocalityMiddleware } = require('./middlewares/adsp-action-locality.mts');
const { AdspRootEntryEvidenceMiddleware } = require('./middlewares/adsp-root-entry-evidence.mts');
const { AdspLocalOntologyRegistrationMiddleware } = require('./middlewares/adsp-local-ontology-registration.mts');
const { ActorBindingMiddleware } = require('./middlewares/actor-binding.mts');
const { InboundEmbedCheckMiddleware } = require('./middlewares/inbound-embed-check.mts');
const { PostAttachmentOrderMiddleware } = require('./middlewares/post-attachment-order.mts');
const { SharedRemoteStoreMiddleware } = require('./middlewares/shared-remote-store.mts');
const { BlockEnforcementMiddleware } = require('./middlewares/block-enforcement.mts');
const { PodContainerBootstrapMiddleware } = require('./middlewares/pod-container-bootstrap.mts');
const { ActorCollectionsBootstrapMiddleware } = require('./middlewares/actor-collections-bootstrap.mts');
const { CollectionReadAccessMiddleware } = require('./middlewares/collection-read-access.mts');
const { CollectionPodDatasetMiddleware } = require('./middlewares/collection-pod-dataset.mts');
const { LazyPostCollectionsMiddleware } = require('./middlewares/lazy-post-collections.mts');
const { CollectionTotalsMiddleware } = require('./middlewares/collection-totals.mts');
const { StoredPostCopyReadMiddleware } = require('./middlewares/stored-post-copy-read.mts');
const { PostEditHistoryMiddleware } = require('./middlewares/post-edit-history.mts');
const { LocalReplyPolicyGateMiddleware } = require('./middlewares/local-reply-policy-gate.mts');
const { FollowTargetAliasMiddleware } = require('./middlewares/follow-target-alias.mts');
const { SameServerFollowDedupeMiddleware } = require('./middlewares/same-server-follow-dedupe.mts');
const { LocalPodActorReadMiddleware } = require('./middlewares/local-pod-actor-read.mts');
const { ActorProfileUpdateMiddleware } = require('./middlewares/actor-profile-update.mts');
const { PollVotesNotRepliesMiddleware } = require('./middlewares/poll-votes-not-replies.mts');
const { InboxActorMismatchLogMiddleware } = require('./middlewares/inbox-actor-mismatch-log.mts');
const { SignerKeyCacheMiddleware } = require('./middlewares/signer-key-cache.mts');
const { createPhase8Tier1Instrumentation } = require('./lib/apdm-phase8-tier1-instrumentation.mts');
const { createPhase11QueryAttribution } = require('./lib/apdm-phase11-query-attribution.mts');
const { createFanoutCallPathProfile } = require('./lib/apdm-fanout-call-path-profile.mts');
const {
  IndexedRedisCacher,
  CACHE_METADATA_KEY,
  INDEXED_CACHE_KIND,
  INDEXED_PREFIX_SUFFIX
} = require('./lib/indexed-redis-cacher.mts');
const CONFIG = require('./config/config');
const { assertUsableInternalTokens } = require('./lib/internal-bearer-token.mts');

// Every node refuses to start while any internal token variable holds a value
// that was once published in this repository (see
// docs/activitypods-tracked-runtime-artifacts-incident.md). This runs after
// .env files are loaded, so it covers them too.
assertUsableInternalTokens({ production: false });
const errorHandler = require('./config/errorHandler');
const { GROUP_POD_CELL, MODE_DISTRIBUTED, createMoleculerFabricConfig } = require('./config/moleculer-fabric');

Error.stackTraceLimit = Infinity;

const fabric = createMoleculerFabricConfig();

function createPodCellMiddlewares() {
  const redisCacherOptions = {
    prefix: 'action',
    ttl: 2592000,
    redis: CONFIG.REDIS_CACHE_URL
  };
  // Indexed prefix cleans instead of whole-keyspace SCAN (lib/indexed-redis-cacher.mts). Default ON;
  // SEMAPPS_INDEXED_CACHE_CLEAN=false switches to the upstream SCAN cleans on the upstream 'action-' keys
  // ('scan' mode). The indexed cacher uses its own key prefix, pauses caching while any node does not
  // advertise the indexed cache (actionCacheKind below), applies every clean to the upstream namespace
  // while such a node is present, and empties that namespace when the last one leaves, so rolling
  // deploys, the kill switch and a rollback to an older release never read entries nobody invalidated.
  const cacherConfig = CONFIG.REDIS_CACHE_URL
    ? CONFIG.INDEXED_CACHE_CLEAN_ENABLED
      ? new IndexedRedisCacher({
          ...redisCacherOptions,
          prefix: `${redisCacherOptions.prefix}${INDEXED_PREFIX_SUFFIX}`,
          legacyPrefix: redisCacherOptions.prefix,
          // Refuse to cache a read that a write's clean overtook (lib/indexed-redis-cacher.mts).
          // SEMAPPS_CACHE_READ_GUARD=false turns it off.
          readGuard: CONFIG.CACHE_READ_GUARD_ENABLED
        })
      : new IndexedRedisCacher({ ...redisCacherOptions, mode: 'scan' })
    : undefined;

  const phase8Instrumentation = createPhase8Tier1Instrumentation({
    enabled: CONFIG.APDM_PHASE8_INSTRUMENTATION_ENABLED,
    outputPath: CONFIG.APDM_PHASE8_INSTRUMENTATION_OUTPUT,
    recipientCount: CONFIG.APDM_PHASE8_RECIPIENT_COUNT,
    caseLabel: CONFIG.APDM_PHASE8_CASE_LABEL,
    fusekiBase: CONFIG.FUSEKI_BASE,
    sparqlEndpoint: CONFIG.SPARQL_ENDPOINT
  });

  // Phase 11 is measurement-only and fail-closed. It attributes triplestore.query
  // calls within the same real local-delivery lineage observed by Phase 8, but it
  // never changes a query, its result, or authorization context.
  const phase11QueryAttribution = createPhase11QueryAttribution({
    enabled: CONFIG.APDM_PHASE11_QUERY_ATTRIBUTION_ENABLED,
    outputPath: CONFIG.APDM_PHASE11_QUERY_ATTRIBUTION_OUTPUT,
    recipientCount: CONFIG.APDM_PHASE8_RECIPIENT_COUNT,
    caseLabel: CONFIG.APDM_PHASE8_CASE_LABEL,
    maxKeys: CONFIG.APDM_PHASE11_QUERY_ATTRIBUTION_MAX_KEYS,
    maxContexts: CONFIG.APDM_PHASE11_QUERY_ATTRIBUTION_MAX_CONTEXTS
  });

  // Measurement-only local fan-out call-path profile (default OFF). Records the
  // full action path for every nested call of one outbox post, so per-recipient
  // cost can be attributed to individual local-delivery steps.
  const fanoutCallPathProfile = createFanoutCallPathProfile({
    enabled: CONFIG.APDM_FANOUT_CALL_PATH_PROFILE_ENABLED,
    outputPath: CONFIG.APDM_FANOUT_CALL_PATH_PROFILE_OUTPUT,
    recipientCount: CONFIG.APDM_PHASE8_RECIPIENT_COUNT,
    caseLabel: CONFIG.APDM_PHASE8_CASE_LABEL,
    variant: CONFIG.APDM_FANOUT_CALL_PATH_PROFILE_VARIANT
  });

  // In a replicated Pod cell, SemApps' ontology registry is broker-local
  // in-memory state. Service dependencies can be satisfied by sibling nodes
  // before this broker's own ontology baseline has finished starting, so an
  // early broker.call('ontologies.register', ...) can otherwise mutate a
  // sibling and leave this cell semantically incomplete. Intercept only that
  // mutation and hold it until the local baseline is initialized.
  const localOntologyRegistration = AdspLocalOntologyRegistrationMiddleware({
    enabled: fabric.mode === MODE_DISTRIBUTED
  });

  // Keep the production Pod/SemApps cell middleware order exactly as before,
  // except for the distributed ontology-registration guard above. Non-production
  // P1 groups intentionally do not attach these middlewares: several of them
  // have startup dependencies on LDP/WebACL/etc. that belong to the colocated
  // Pod cell and must not force every independent broker to load the full graph.
  const middlewares = [];
  if (localOntologyRegistration) middlewares.push(localOntologyRegistration);
  middlewares.push(
    CacherMiddleware(cacherConfig),
    WebAclMiddleware({ baseUrl: CONFIG.BASE_URL, podProvider: true }),
    // WebAclMiddleware leaves collections to the triplestore, which checks no rights. Keep it before AppControl.
    CollectionReadAccessMiddleware({ baseUrl: CONFIG.BASE_URL }),
    // How many items a collection has, and posts an account. Before AppControl too, which decides whom an app reads as.
    CollectionTotalsMiddleware({ baseUrl: CONFIG.BASE_URL, enabled: CONFIG.COLLECTION_TOTALS }),
    SkipOrphanBlankNodesCleanupMiddleware({ enabled: CONFIG.SKIP_ORPHAN_BLANK_NODE_CLEANUP }),
    // Collection add/remove between two Pods on this provider (follow, unfollow) checks the
    // collection in its own Pod. SEMAPPS_COLLECTION_POD_DATASET=false turns it off.
    CollectionPodDatasetMiddleware({ baseUrl: CONFIG.BASE_URL, enabled: CONFIG.COLLECTION_POD_DATASET_ENABLED }),
    // A post links its replies/context/history collections from the start; they are made on first use.
    LazyPostCollectionsMiddleware({ baseUrl: CONFIG.BASE_URL, enabled: CONFIG.LAZY_POST_COLLECTIONS }),
    // An edit keeps the post's publish time, sets its edit time and keeps its earlier versions.
    PostEditHistoryMiddleware({ baseUrl: CONFIG.BASE_URL, enabled: CONFIG.POST_EDIT_HISTORY, logger: console }),
    // Replies between two Pods on this provider skip the inbox's reply-policy check; check them here.
    LocalReplyPolicyGateMiddleware({ baseUrl: CONFIG.BASE_URL, enabled: CONFIG.CONVERSATION_RECORD_RECEIVED }),
    // Unfollow also removes a remote account's published id when it was followed by another of its URLs.
    FollowTargetAliasMiddleware({
      baseUrl: CONFIG.BASE_URL,
      enabled: CONFIG.UNFOLLOW_BY_ACTOR_ID_ENABLED,
      logger: console
    }),
    // A follow or unfollow between two Pods on this provider is written once, not again when received.
    SameServerFollowDedupeMiddleware({ baseUrl: CONFIG.BASE_URL, enabled: CONFIG.SAME_SERVER_FOLLOW_DEDUPE_ENABLED }),
    LocalPodActorReadMiddleware({ baseUrl: CONFIG.BASE_URL, enabled: CONFIG.LOCAL_POD_ACTOR_READ_ENABLED }),
    // Poll votes are counted by the polls service and stay out of the poll's replies collection.
    PollVotesNotRepliesMiddleware({ baseUrl: CONFIG.BASE_URL, enabled: CONFIG.POLL_VOTES_NOT_REPLIES_ENABLED }),
    InboxActorMismatchLogMiddleware({ logger: console }),
    SignerKeyCacheMiddleware(),
    // Phase 10 remains default-OFF. When explicitly enabled it owns exactly one
    // process-global local-delivery scope seam and refuses ambiguous duplicate ownership.
    ApdmLocalDeliveryDatasetExistMemoMiddleware({ enabled: CONFIG.APDM_LOCAL_DELIVERY_DATASET_EXIST_MEMO_ENABLED }),
    ApdmDatasetExistGuardCacheMiddleware({
      enabled: CONFIG.APDM_DATASET_EXIST_GUARD_CACHE,
      ttlMs: CONFIG.APDM_DATASET_EXIST_GUARD_CACHE_TTL_MS
    }),
    ObjectsWatcherMiddleware({ baseUrl: CONFIG.BASE_URL, podProvider: true, postWithoutRecipients: true }),
    // After the watcher, so it wraps it: a person's own profile save goes out as a public Update(actor).
    ActorProfileUpdateMiddleware({ baseUrl: CONFIG.BASE_URL, enabled: CONFIG.ACTOR_PROFILE_UPDATE_ENABLED }),
    LongFormTextMiddleware(),
    ContentWarningMiddleware(),
    PollsMiddleware(),
    QuotePostsMiddleware(),
    // Posts made in a Pod say who may quote them, as Mastodon 4.5 needs. Off: POD_DEFAULT_QUOTE_POLICY=false.
    QuotePolicyMiddleware(),
    ShareLocalObjectsMiddleware({ baseUrl: CONFIG.BASE_URL }),
    ReplyPoliciesMiddleware(),
    // End-to-end encrypted DMs (MLS in ActivityPub): checks what a device posts. Off switch: MLS_OUTBOX_CHECK=false.
    MlsOutboxMiddleware(),
    ActorMetadataMiddleware(),
    // Other servers see the Pod's key at <actor>#main-key, as Mastodon publishes it (Bonfire needs this form).
    ActorMainKeyMiddleware(),
    // Other servers see each actor's FEP-7aa9 canFeature policy (starter packs). Off: POD_STARTER_PACK_FEDERATION=false.
    FeaturePolicyMiddleware({ baseUrl: CONFIG.BASE_URL }),
    // A fragment of a Pod's own document (<actor>#main-key) is local to that Pod, not another server's resource.
    LocalFragmentMiddleware(),
    // The copy of a post kept in its Create reads as deleted once the post is, and otherwise says which post it is.
    // Before the next one, so inside it. Off switch: POD_STORED_POST_COPY_READ=false.
    StoredPostCopyReadMiddleware({ baseUrl: CONFIG.BASE_URL }),
    // Other servers read posts with the full public address and a published date, as Mastodon serves them.
    FederationWireReadMiddleware(),
    AuthorAttributionMiddleware(),
    Fep4adbMiddleware(),
    Fep5bf0CollectionViewsMiddleware(CONFIG.BASE_URL),
    HashtagNormalizationMiddleware(),
    LinkPreviewMiddleware(),
    MediaAttachmentsMiddleware(),
    MediaAudienceMiddleware({ baseUrl: CONFIG.BASE_URL }),
    MediaFileAccessMiddleware({ baseUrl: CONFIG.BASE_URL }),
    RemoteMediaProxyMiddleware({ baseUrl: CONFIG.BASE_URL }),
    RemoteProfileMediaMiddleware({ baseUrl: CONFIG.BASE_URL }),
    // A received post is stored once per Pod: its Create links to it, and reads put it back.
    InboxObjectLinkMiddleware({ baseUrl: CONFIG.BASE_URL }),
    SearchConsentMiddleware(),
    TrustEvaluatorMiddleware(),
    AppControlMiddleware({ baseUrl: CONFIG.BASE_URL }),
    // An app reads and changes only the files and collections it adds, through its group for the Pod.
    AppCreatorRightsMiddleware({ baseUrl: CONFIG.BASE_URL }),
    // WebACL write checks for LDP PUT/PATCH/DELETE/POST over HTTP (SemApps 1.3.6 left them to Fuseki secure datasets,
    // which our plain Pod datasets never use). Off switch: APODS_LDP_WRITE_CHECKS=false.
    LdpWritePermissionsMiddleware(),
    // Remote reads through the sidecar per POD_REMOTE_FETCH (direct by default).
    RemoteFetchRouterMiddleware({ baseUrl: CONFIG.BASE_URL }),
    // The servers this provider blocks and its listed words, for what doesn't pass through the sidecar: direct
    // deliveries, follows, recipients, reads. Outside the router above. Off switch: POD_SERVER_BLOCKS=false.
    ServerBlocksMiddleware({ baseUrl: CONFIG.BASE_URL }),
    // Last, so it wraps outermost: an activity from a blocked actor is dropped before any other inbox
    // middleware does work for it. Off switch: POD_BLOCK_ENFORCEMENT=false.
    BlockEnforcementMiddleware(),
    ScopedAuthorizationCacheMiddleware(),
    ScopedLifecycleAccessMiddleware()
  );

  // Keep APDM measurement entirely opt-in. Phase 8 is installed first so
  // Phase 11 can safely chain its local-delivery observer in benchmark runs.
  if (phase8Instrumentation.middleware) middlewares.push(phase8Instrumentation.middleware);
  if (phase11QueryAttribution.middleware) middlewares.push(phase11QueryAttribution.middleware);
  if (fanoutCallPathProfile.middleware) middlewares.push(fanoutCallPathProfile.middleware);
  return middlewares;
}

const middlewares = fabric.serviceGroup === GROUP_POD_CELL ? createPodCellMiddlewares() : [];
// Apply on every broker, innermost, so that it sees what SemApps itself will see: an activity is posted, received,
// stored and signed only for the actor it comes from. Off switch: POD_ACTOR_BINDING_CHECK=false.
middlewares.unshift(ActorBindingMiddleware());
// Also on every broker, innermost: a remote copy stored in a Pod (an activity received or delivered locally, the
// object of a Create, a fetched resource) only says something about what its sender owns; what it embeds about
// anything else is stored as a reference. Off switch: POD_INBOUND_EMBED_CHECK=false.
middlewares.unshift(InboundEmbedCheckMiddleware({ baseUrl: CONFIG.BASE_URL }));
// The files of a post are numbered as it is stored, and read back in that order. Inside all that changes a post before
// it is stored, and around the shared store below, so that what it keeps is numbered too.
middlewares.unshift(PostAttachmentOrderMiddleware());
// Innermost of all, after the embed check has made a received post safe: a shareable remote post's body is stored once
// for the provider and each Pod keeps a stub; reads of a stub put the body back. Off switch: POD_SHARED_REMOTE_STORE=false.
middlewares.unshift(SharedRemoteStoreMiddleware({ baseUrl: CONFIG.BASE_URL, logger: console }));
// Advertised in node metadata so indexed cachers can detect brokers that write unindexed keys.
const actionCacheKind =
  fabric.serviceGroup === GROUP_POD_CELL && CONFIG.REDIS_CACHE_URL
    ? CONFIG.INDEXED_CACHE_CLEAN_ENABLED
      ? INDEXED_CACHE_KIND
      : 'scan'
    : 'none';
// Apply on every broker that may host auth actions, including distributed cells.
// Usernames are case-insensitive: lowercase them before signup, login and account lookups.
middlewares.push(UsernameCaseMiddleware());
middlewares.push(AccountRouteGuardsMiddleware({ ownUrls: [CONFIG.FRONTEND_URL, CONFIG.BASE_URL] }));
middlewares.push(SessionLifetimeMiddleware());
middlewares.push(OidcTokenFenceMiddleware());
middlewares.push(AccountEnrollmentMiddleware());
// Outside the checks above, so it only sees sign-ins and tokens they accepted (middlewares/pod-access.mts).
middlewares.push(PodAccessMiddleware());
// Apply on every broker that may host ldp.registry: a new Pod's containers are created level by level in parallel
// instead of one at a time, which was most of the signup wait. Off switch: POD_PARALLEL_CONTAINER_BOOTSTRAP=false.
middlewares.push(PodContainerBootstrapMiddleware());
// Apply on every broker that may host activitypub.collections-registry: a new actor's collections are attached in
// parallel (ACTOR_COLLECTIONS_CONCURRENCY, default 6) instead of one at a time, so signup's wait for inbox, outbox,
// followers and following doesn't run out. Signup adds the actor type with ldp.resource.patch, so the patched event
// is the one that matters; created and updated are covered too. Off switch: ACTOR_PARALLEL_COLLECTIONS=false.
middlewares.push(ActorCollectionsBootstrapMiddleware());
// Apply on every broker: any action may set ctx.meta.$statusMessage, and a
// refused character there crashes the process that writes the HTTP response.
middlewares.push(SanitizeStatusMessageMiddleware());
// Apply on every broker that may run ActivityPub inbox handlers: an incoming Undo is honoured only when the
// activity it undoes belongs to its sender. Off switch: POD_UNDO_OWNERSHIP_CHECK=false.
middlewares.push(UndoOwnershipMiddleware());
if (
  process.env.PAPER_LOCAL_NATIVE_AUTH ||
  process.env.PAPER_LOCAL_NATIVE_AUTH_DSN ||
  CONFIG.AUTH_ACCOUNTS_DATASET === 'paper-private-auth'
) {
  middlewares.push(require('./candidates/local-native-account-store').localNativeAccountStore());
}

// Locality telemetry is fabric-safe and may be enabled for either the real Pod
// cell or an isolated proof group. It observes routing only; it has no service
// dependencies and does not change endpoint selection.
const localityTelemetry = AdspActionLocalityMiddleware({
  enabled: process.env.SEMAPPS_MOLECULER_LOCALITY_TELEMETRY_ENABLED === 'true',
  maxActions: Number(process.env.SEMAPPS_MOLECULER_LOCALITY_MAX_ACTIONS) || 200,
  outputPath: process.env.SEMAPPS_MOLECULER_LOCALITY_TELEMETRY_OUTPUT || undefined
});
if (localityTelemetry) middlewares.push(localityTelemetry);

// Fault-injection evidence may need to prove one exact ambiguous commit window:
// the real root action completes on the selected victim, but its response is
// held until that process is SIGKILLed. Every control is explicit and disabled
// outside the dedicated evidence fixture.
const rootEntryEvidence = AdspRootEntryEvidenceMiddleware({
  enabled: process.env.SEMAPPS_ADSP_ROOT_ENTRY_EVIDENCE_ENABLED === 'true',
  outputPath: process.env.SEMAPPS_ADSP_ROOT_ENTRY_EVIDENCE_OUTPUT || undefined,
  nodeID: fabric.nodeID,
  holdAfterAction: process.env.SEMAPPS_ADSP_ROOT_HOLD_AFTER_ACTION === 'true',
  holdRequestPrefix: process.env.SEMAPPS_ADSP_ROOT_HOLD_REQUEST_PREFIX || undefined
});
if (rootEntryEvidence) middlewares.push(rootEntryEvidence);

/** @type {import('moleculer').BrokerOptions} */
module.exports = {
  nodeID: fabric.nodeID,
  namespace: fabric.namespace,
  heartbeatInterval: fabric.heartbeatInterval,
  heartbeatTimeout: fabric.heartbeatTimeout,
  registry: fabric.registry,
  metadata: { [CACHE_METADATA_KEY]: actionCacheKind },
  middlewares,
  errorHandler,
  logger: [
    {
      type: 'Console',
      options: {
        formatter: 'short',
        level: 'info'
      }
    },
    {
      type: 'File',
      options: {
        formatter: 'short',
        level: 'error',
        folder: './logs',
        filename: 'moleculer-errors-{date}.log'
      }
    }
  ],
  transporter: fabric.transporter,
  serializer: fabric.serializer
};
