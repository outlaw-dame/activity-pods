// Read all .env* files in the root folder and add them to process.env
// See https://github.com/kerimdzhanov/dotenv-flow for more details
// A disposable role-isolated Pod process receives its complete environment
// from its launcher. Loading .env.test here would import the Jena admin login.
// Names set by the environment itself, before the .env* files add theirs (see utils/triplestore-config.mts)
const EXPLICIT_ENV = new Set(Object.keys(process.env));
if (!(process.env.NODE_ENV === 'test' && process.env.PAPER_LOCAL_POD_DATA_PASSWORD !== undefined)) {
  require('dotenv-flow').config();
}

const { parseAutomaticReconciliationLookbackMs } = require('../utils/activitypub-delivery-reconciliation-policy.mts');

const { resolveTriplestoreSettings, resolveTriplestoreMirrorSettings } = require('../utils/triplestore-config.mts');

const TRIPLESTORE = resolveTriplestoreSettings(process.env, { explicit: EXPLICIT_ENV });
const TRIPLESTORE_MIRROR = resolveTriplestoreMirrorSettings(process.env, TRIPLESTORE.url);

module.exports = {
  INSTANCE_NAME: process.env.SEMAPPS_INSTANCE_NAME,
  INSTANCE_DESCRIPTION: {
    en: process.env.SEMAPPS_INSTANCE_DESCRIPTION_EN || process.env.SEMAPPS_INSTANCE_DESCRIPTION,
    fr: process.env.SEMAPPS_INSTANCE_DESCRIPTION_FR
  },
  INSTANCE_OWNER: process.env.SEMAPPS_INSTANCE_OWNER,
  INSTANCE_AREA: process.env.SEMAPPS_INSTANCE_AREA,
  BASE_URL: process.env.SEMAPPS_HOME_URL,
  PORT: process.env.SEMAPPS_PORT,
  FRONTEND_URL: process.env.SEMAPPS_FRONTEND_URL,
  // Apps this provider offers on its own Apps page: comma-separated application URIs
  PROVIDER_APPS: process.env.SEMAPPS_PROVIDER_APPS,
  SHAPE_REPOSITORY_URL: process.env.SEMAPPS_SHAPE_REPOSITORY_URL,
  COLOR_PRIMARY: process.env.SEMAPPS_COLOR_PRIMARY,
  COLOR_SECONDARY: process.env.SEMAPPS_COLOR_SECONDARY,
  AVAILABLE_LOCALES: process.env.SEMAPPS_AVAILABLE_LOCALES.split(','),
  DEFAULT_LOCALE: process.env.SEMAPPS_DEFAULT_LOCALE,
  ENABLE_GROUPS: process.env.SEMAPPS_ENABLE_GROUPS === 'true',
  MAPBOX_ACCESS_TOKEN: process.env.SEMAPPS_MAPBOX_ACCESS_TOKEN,
  // Fuseki
  // SEMAPPS_TRIPLESTORE_URL / _USER / _PASSWORD, or the older SEMAPPS_SPARQL_ENDPOINT / SEMAPPS_JENA_USER /
  // SEMAPPS_JENA_PASSWORD (utils/triplestore-config.mts)
  SPARQL_ENDPOINT: TRIPLESTORE.url,
  JENA_USER: TRIPLESTORE.user,
  JENA_PASSWORD: TRIPLESTORE.password,
  // Second store every Pod is copied and every write mirrored to while Pods move to Oxigraph; null when off
  // (SEMAPPS_TRIPLESTORE_MIRROR_*, utils/triplestore-config.mts and mixins/triplestore-mirror.mts)
  TRIPLESTORE_MIRROR,
  FUSEKI_BASE: process.env.SEMAPPS_FUSEKI_BASE,
  SKIP_ORPHAN_BLANK_NODE_CLEANUP: process.env.SEMAPPS_SKIP_ORPHAN_BLANK_NODE_CLEANUP === 'true',
  // Answer activitypub.collection.exist for a local collection from its own Pod, so follow and unfollow
  // between two Pods on this provider work (on by default; SEMAPPS_COLLECTION_POD_DATASET=false turns it off).
  COLLECTION_POD_DATASET_ENABLED: process.env.SEMAPPS_COLLECTION_POD_DATASET !== 'false',
  // Make a post's replies, context and context history collections on first use, with links to
  // them in the post from the start (on by default; SEMAPPS_LAZY_POST_COLLECTIONS=false makes them up front).
  LAZY_POST_COLLECTIONS: process.env.SEMAPPS_LAZY_POST_COLLECTIONS !== 'false',
  // Collections say how many items they have, and an outbox how many posts, which Mastodon and apps show on the
  // profile (on by default; SEMAPPS_COLLECTION_TOTALS=false serves them without a total).
  COLLECTION_TOTALS: process.env.SEMAPPS_COLLECTION_TOTALS !== 'false',
  // An edited post keeps its publish time, gets `updated` set to the edit time, and keeps its earlier
  // versions in the post itself (on by default; SEMAPPS_POST_EDIT_HISTORY=false stores puts as sent).
  POST_EDIT_HISTORY: process.env.SEMAPPS_POST_EDIT_HISTORY !== 'false',
  // Add replies that other Pods and servers send to the root post's conversation (FEP-7888), and hold
  // replies between two Pods on this provider to the parent's reply policy (on by default;
  // SEMAPPS_CONVERSATION_RECORD_RECEIVED=false turns both off).
  CONVERSATION_RECORD_RECEIVED: process.env.SEMAPPS_CONVERSATION_RECORD_RECEIVED !== 'false',
  // Unfollowing a remote account followed by another of its URLs (Mastodon 4.4+ /users/name vs /ap/users/N)
  // also removes the id its server publishes (on by default; SEMAPPS_UNFOLLOW_BY_ACTOR_ID=false turns it off).
  UNFOLLOW_BY_ACTOR_ID_ENABLED: process.env.SEMAPPS_UNFOLLOW_BY_ACTOR_ID !== 'false',
  // A follow or unfollow between two Pods on this provider writes each side once, not once as sent and again as
  // received (on by default; SEMAPPS_SAME_SERVER_FOLLOW_DEDUPE=false turns it off).
  SAME_SERVER_FOLLOW_DEDUPE_ENABLED: process.env.SEMAPPS_SAME_SERVER_FOLLOW_DEDUPE !== 'false',
  // Read the actor of another Pod on this provider from the store, not over HTTP to this same server
  // (on by default; SEMAPPS_LOCAL_POD_ACTOR_READ=false turns it off).
  LOCAL_POD_ACTOR_READ_ENABLED: process.env.SEMAPPS_LOCAL_POD_ACTOR_READ !== 'false',
  // A person's own profile save is announced as a public Update(actor) to followers and the ATProto bridge
  // (on by default; SEMAPPS_ACTOR_PROFILE_UPDATE=false turns it off).
  ACTOR_PROFILE_UPDATE_ENABLED: process.env.SEMAPPS_ACTOR_PROFILE_UPDATE !== 'false',
  // Poll votes stay out of the poll's replies collection (on by default; SEMAPPS_POLL_VOTES_NOT_REPLIES=false).
  POLL_VOTES_NOT_REPLIES_ENABLED: process.env.SEMAPPS_POLL_VOTES_NOT_REPLIES !== 'false',
  // ActivityPub delivery migration (APDM)
  ACTIVITYPUB_REMOTE_DELIVERY_MODE: process.env.SEMAPPS_ACTIVITYPUB_REMOTE_DELIVERY_MODE || 'native',
  ACTIVITYPUB_ALLOW_EXTERNAL_DELIVERY_PREVIEW:
    process.env.SEMAPPS_ACTIVITYPUB_ALLOW_EXTERNAL_DELIVERY_PREVIEW === 'true',
  ACTIVITYPUB_EXTERNAL_AUTHORITY_CUTOVER: process.env.SEMAPPS_ACTIVITYPUB_EXTERNAL_AUTHORITY_CUTOVER === 'true',
  // Phase 10 dataset-existence memo within one local delivery. Default ON (all our fixes are on by
  // default, Dec 4 2026); APDM_LOCAL_DELIVERY_DATASET_EXIST_MEMO_ENABLED=false is the kill switch.
  // The fan-out benchmark has always run with it on. See docs/apdm-phase10-closure.md for the
  // earlier opt-in decision.
  APDM_LOCAL_DELIVERY_DATASET_EXIST_MEMO_ENABLED:
    process.env.APDM_LOCAL_DELIVERY_DATASET_EXIST_MEMO_ENABLED !== 'false',
  // Reuse a positive dataset-exists answer for the check SemApps makes before every data operation.
  // Default ON; APDM_DATASET_EXIST_GUARD_CACHE=false turns it off (see middlewares/apdm-dataset-exist-guard-cache.js).
  // A TTL of 0 also turns it off.
  APDM_DATASET_EXIST_GUARD_CACHE:
    process.env.APDM_DATASET_EXIST_GUARD_CACHE !== 'false' && process.env.APDM_DATASET_EXIST_GUARD_CACHE_TTL_MS !== '0',
  APDM_DATASET_EXIST_GUARD_CACHE_TTL_MS: Number(process.env.APDM_DATASET_EXIST_GUARD_CACHE_TTL_MS || 30000),
  // APDM Phase 8 is opt-in measurement only. These settings do not alter
  // delivery behavior; they attach observers to the real local Tier 1 path.
  APDM_PHASE8_INSTRUMENTATION_ENABLED: process.env.SEMAPPS_APDM_PHASE8_INSTRUMENTATION_ENABLED === 'true',
  APDM_PHASE8_INSTRUMENTATION_OUTPUT:
    process.env.SEMAPPS_APDM_PHASE8_INSTRUMENTATION_OUTPUT || './apdm-phase8-tier1.jsonl',
  APDM_PHASE8_RECIPIENT_COUNT: Number(process.env.SEMAPPS_APDM_PHASE8_RECIPIENT_COUNT),
  APDM_PHASE8_CASE_LABEL: process.env.SEMAPPS_APDM_PHASE8_CASE_LABEL,
  // Phase 11 query attribution is also measurement-only and fail-closed. The
  // artifact contains hashes and action names, never raw SPARQL, IRIs or literals.
  APDM_PHASE11_QUERY_ATTRIBUTION_ENABLED: process.env.SEMAPPS_APDM_PHASE11_QUERY_ATTRIBUTION_ENABLED === 'true',
  APDM_PHASE11_QUERY_ATTRIBUTION_OUTPUT:
    process.env.SEMAPPS_APDM_PHASE11_QUERY_ATTRIBUTION_OUTPUT || './apdm-phase11-query-attribution.jsonl',
  APDM_PHASE11_QUERY_ATTRIBUTION_MAX_KEYS: Number(process.env.SEMAPPS_APDM_PHASE11_QUERY_ATTRIBUTION_MAX_KEYS) || 4096,
  APDM_PHASE11_QUERY_ATTRIBUTION_MAX_CONTEXTS:
    Number(process.env.SEMAPPS_APDM_PHASE11_QUERY_ATTRIBUTION_MAX_CONTEXTS) || 65536,
  // Redis cache prefix cleans via a lexicographic index instead of whole-keyspace SCAN.
  // Default ON; SEMAPPS_INDEXED_CACHE_CLEAN=false is the kill switch (upstream SCAN cleans).
  INDEXED_CACHE_CLEAN_ENABLED: process.env.SEMAPPS_INDEXED_CACHE_CLEAN !== 'false',
  // A cache miss stores its result only if no clean covering it ran while it read the store, so a slow read
  // cannot cache a copy older than the last write for the whole TTL. Default ON (indexed cache only);
  // SEMAPPS_CACHE_READ_GUARD=false is the kill switch.
  CACHE_READ_GUARD_ENABLED: process.env.SEMAPPS_CACHE_READ_GUARD !== 'false',
  // Local fan-out call-path profile: measurement only, default OFF.
  APDM_FANOUT_CALL_PATH_PROFILE_ENABLED: process.env.SEMAPPS_APDM_FANOUT_CALL_PATH_PROFILE_ENABLED === 'true',
  APDM_FANOUT_CALL_PATH_PROFILE_OUTPUT:
    process.env.SEMAPPS_APDM_FANOUT_CALL_PATH_PROFILE_OUTPUT || './apdm-fanout-call-path-profile.jsonl',
  // Comma-separated extra root actions for the call-path profile (measurement only).
  APDM_FANOUT_CALL_PATH_PROFILE_ROOTS: (process.env.SEMAPPS_APDM_FANOUT_CALL_PATH_PROFILE_ROOTS || '')
    .split(',')
    .map(name => name.trim())
    .filter(Boolean),
  APDM_FANOUT_CALL_PATH_PROFILE_VARIANT: process.env.SEMAPPS_APDM_FANOUT_CALL_PATH_PROFILE_VARIANT || '',
  // The durable APDM handoff is intentionally isolated from the legacy
  // SIDECAR_WEBHOOK_URL. That older setting may point at the sidecar origin
  // for transitional emitters, while Phase 4/5 requires the exact durable
  // acceptance endpoint.
  ACTIVITYPUB_DELIVERY_HANDOFF_URL:
    process.env.SIDECAR_DELIVERY_HANDOFF_URL || 'http://fedify-sidecar:8080/webhook/outbox',
  ACTIVITYPUB_DELIVERY_HANDOFF_TOKEN: process.env.SIDECAR_TOKEN || '',
  ACTIVITYPUB_DELIVERY_HANDOFF_TIMEOUT_MS: Number(process.env.SIDECAR_DELIVERY_HANDOFF_TIMEOUT_MS) || 5000,
  ACTIVITYPUB_DELIVERY_RECONCILIATION_INTERVAL_MS:
    Number(process.env.SEMAPPS_ACTIVITYPUB_DELIVERY_RECONCILIATION_INTERVAL_MS) || 60000,
  ACTIVITYPUB_DELIVERY_RECONCILIATION_INITIAL_DELAY_MS:
    Number(process.env.SEMAPPS_ACTIVITYPUB_DELIVERY_RECONCILIATION_INITIAL_DELAY_MS) || 15000,
  ACTIVITYPUB_DELIVERY_RECONCILIATION_LOOKBACK_MS: parseAutomaticReconciliationLookbackMs(
    process.env.SEMAPPS_ACTIVITYPUB_DELIVERY_RECONCILIATION_LOOKBACK_MS
  ),
  ACTIVITYPUB_DELIVERY_RECONCILIATION_ACCOUNT_BATCH_SIZE:
    Number(
      process.env.SEMAPPS_ACTIVITYPUB_DELIVERY_RECONCILIATION_ACCOUNT_BATCH_SIZE ||
        process.env.SEMAPPS_ACTIVITYPUB_DELIVERY_RECONCILIATION_MAX_ACCOUNTS
    ) || 500,
  ACTIVITYPUB_DELIVERY_RECONCILIATION_MAX_ACTIVITIES_PER_ACCOUNT:
    Number(process.env.SEMAPPS_ACTIVITYPUB_DELIVERY_RECONCILIATION_MAX_ACTIVITIES_PER_ACCOUNT) || 50,
  ACTIVITYPUB_DELIVERY_RECONCILIATION_CONCURRENCY:
    Number(process.env.SEMAPPS_ACTIVITYPUB_DELIVERY_RECONCILIATION_CONCURRENCY) || 4,
  // Redis
  REDIS_CACHE_URL: process.env.SEMAPPS_REDIS_CACHE_URL,
  REDIS_TRANSPORTER_URL: process.env.SEMAPPS_REDIS_TRANSPORTER_URL,
  QUEUE_SERVICE_URL: process.env.SEMAPPS_QUEUE_SERVICE_URL,
  // OIDC Provider
  REDIS_OIDC_PROVIDER_URL: process.env.SEMAPPS_REDIS_OIDC_PROVIDER_URL,
  COOKIE_SECRET: process.env.SEMAPPS_COOKIE_SECRET,
  // Email
  FROM_EMAIL: process.env.SEMAPPS_FROM_EMAIL,
  FROM_NAME: process.env.SEMAPPS_FROM_NAME,
  SMTP_HOST: process.env.SEMAPPS_SMTP_HOST,
  SMTP_PORT: parseInt(process.env.SEMAPPS_SMTP_PORT, 10),
  SMTP_SECURE: process.env.SEMAPPS_SMTP_SECURE === 'true',
  SMTP_USER: process.env.SEMAPPS_SMTP_USER,
  SMTP_PASS: process.env.SEMAPPS_SMTP_PASS,
  // Auth
  AUTH_RESERVED_USER_NAMES: process.env.SEMAPPS_AUTH_RESERVED_USER_NAMES.split(','),
  AUTH_ACCOUNTS_DATASET: process.env.SEMAPPS_AUTH_ACCOUNTS_DATASET
  // Backups read their own BACKUP_* variables (services/backup.service.mts).
};
