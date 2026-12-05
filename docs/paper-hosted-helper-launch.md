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

## Railway bootstrap candidate

Run an exact digest-pinned image as a non-root UID, with the image's absolute Python path and isolated flags (for the current Alpine image: `/usr/bin/python3 -I -S /app/backend/scripts/paper-hosted-railway-launch.py issuer`, replacing the final literal with the corresponding role). No shell or variable expansion. Set only `NODE_ENV=production`, `PAPER_RELEASE_MODE=hosted-staging-helper`, the Railway-provided identity metadata, and the role-specific service-only sealed `PAPER_BOOTSTRAP_AUTHORIZATION_B64`, `PAPER_BOOTSTRAP_CONFIG_B64`, plus `PAPER_BOOTSTRAP_TRANSPORT_B64` for listeners and `PAPER_BOOTSTRAP_PEER_B64` for coordinator/admin. Reconciler requires `PAPER_BOOTSTRAP_TICKET_B64` instead of transport/peer and is a one-shot operator action, not an automatically restarting service. Values are canonical standard base64 of the exact original JSON bytes (not encryption). Never generate or paste real secrets into GitHub, logs or chat.

The bootstrap rejects unknown or privileged inherited variables, public endpoint/volume metadata, wrong role and non-staging environment metadata. It writes bounded documents to a fresh 0700 directory on verified Linux `/dev/shm` tmpfs with exclusive 0600 files, then execs Node with only the existing role allowlist and file paths. The existing signature, certificate, role and SQL checks are unchanged. Files are immutable by convention within the container; replace the deployment to change sealed variables. Destroy the container to clear the temporary mount after exit. This does not defend against a malicious deployment operator, host/root or same-UID process; sealed variables are available to the bootstrap and remain under platform administrative custody. Do not treat this as independent custody. Verify the image UID, tmpfs, actual runtime metadata, private DNS and real role admission before activation; unknown platform additions fail closed. [Railway variable reference](https://docs.railway.com/variables/reference) and [exec-form start commands](https://docs.railway.com/deployments/start-command).
