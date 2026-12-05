# Isolated hosted helper launch contract (not deployed)

The provider must not run any helper in its own Moleculer process. Build from the exact reviewed integration commit with the existing locked backend dependencies and Node >=22.18. Run each service as a non-root user with its own secret files and private network identity. Do not publish a public domain or TCP proxy.

From `pod-provider/backend` the fixed commands are:

| Role | Command | Private port |
|---|---|---|
| Claim issuer | `node candidates/atproto-signed-repo-proof/hosted-start-issuer.mjs` | 3045 |
| Coordinator | `node candidates/atproto-signed-repo-proof/hosted-start-coordinator.mjs` | 3043 |
| Dataset administrator | `node candidates/atproto-signed-repo-proof/hosted-start-dataset-admin.mjs` | 3042 |
| Historical SQL reconciler | `node candidates/atproto-signed-repo-proof/hosted-reconcile-once.mjs /run/paper/ticket.json` | None |

The execution environment MUST contain only the reviewed role allowlist: NODE_ENV=production, PAPER_RELEASE_MODE=hosted-staging-helper, RAILWAY_PROJECT_ID, RAILWAY_ENVIRONMENT_ID, RAILWAY_SERVICE_ID, RAILWAY_PRIVATE_DOMAIN, PAPER_HELPER_AUTHORIZATION_FILE and PAPER_HELPER_CONFIG_FILE. Issuer/coordinator/admin additionally require PAPER_HELPER_TRANSPORT_FILE; coordinator/admin require PAPER_HOSTED_PEER_CHANNEL_FILE. The reconciler must have neither transport nor peer channel file. These are owner-only files owned by the actual runtime UID. The ticket file must also be owner-only. No ambient Node injection flags, credentials, test flags or public-domain metadata. Use an exec-form launcher with an explicitly allowlisted environment; do not launch through npm (adds environment fields), pass secrets as CLI arguments, or automatically scrub unexpected privileges after startup. Railway's automatic metadata and its mechanism for securely injecting these files need an actual separately reviewed deployment adapter; no such adapter is activated here.

The listening processes recheck the same admitted role, transport and channel snapshots every second while idle and before requests. Startup is bounded; SIGTERM/SIGINT stops admission and closes the listener and pool. Shutdown is bounded and fails nonzero if stuck. A lost acknowledgment is not permission to replay mutations. Configure a bounded restart policy with backoff at the platform level; do not restart-loop expired authorizations. A successful startup log proves listener admission only, not independent custody, canonical account completion, or live signup.

The reconciler command reports only that a pending expired claim was observed under the exact signed permit. It does not observe storage, retrieve immutable receipts, renew a lease or complete an account. Do not treat its exit status as signup success.

Before deployment: establish separate service IDs, private domains, certificate and key custody, owner-private files, exact DB roles and TLS trust, signed authorizations, approved peer links, pinned image digest and actual negative/positive hosted acceptance. Production signup stays CLOSED.
