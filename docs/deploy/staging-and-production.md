# Staging and production deploys (Railway)

Every merge to `master` that touches the pod provider builds the images once,
deploys them to Railway staging and smoke-tests them. Production takes the
**same image digests**, and only after someone approves the `production`
environment in GitHub.

This repository deploys the **pod backend** and the **frontend**
(`.github/workflows/pod-provider-delivery.yml`, which calls
`pod-provider-deploy.yml`). The media pipeline and the fedify sidecar are
deployed the same way from `outlaw-dame/mastopod-federation-architecture`;
its `deploy/railway/README.md` covers the shared parts (how `railway.mjs`
behaves, Redpanda, buckets) in more detail.

## How a merge flows

1. **Tests** of the deploy tooling (`node --test scripts/deploy/*.test.mjs`).
2. **Build** `ghcr.io/outlaw-dame/activitypods-backend` and
   `ghcr.io/outlaw-dame/activitypods-frontend` for `linux/amd64`, tagged
   `sha-<commit>`, and record their `@sha256:` digests. Pull requests that
   change the Dockerfiles or dependency files build without publishing.
3. **Staging** (environment `staging`, no approval): backend, then frontend,
   each waited on; 90 seconds later every service must still be running
   (`RAILWAY_SETTLE_MS`); then `scripts/deploy/smoke-pod-provider.mjs`.
4. **Production** (environment `production`, required reviewer): only for
   pushes to `master`, only when staging passed, only when the repository
   variable `PRODUCTION_ENABLED` is `true`. A failed deploy or smoke test puts
   the earlier images back.

`workflow_dispatch` with a `ref` puts a branch of this repository on staging
(only a branch name; commits from forks are refused). The deploy tooling and
environment settings always come from the workflow's own commit, not from that
branch. Manual runs never go on to production.

## Smoke test (read-only, no account, no credentials)

- NodeInfo discovery and document on this origin (API and triple store answer).
- OIDC discovery stays on this origin; the JWKS has public keys only.
- `/.well-known/config.js` names this origin.
- WebFinger for an account that cannot exist answers 404, never 5xx.
- The frontend serves its app shell.

## Remote fetch shadow mode on staging

Staging runs with `POD_REMOTE_FETCH=shadow` (the switch from #331 and the
sidecar route from mastopod #244 are both on `master`). The pod serves its own direct fetch and also asks the sidecar, logging every
difference. `.github/workflows/staging-shadow-report.yml` reads those lines
from the backend's latest deployment every six hours and sums them up by
domain and outcome. The run pages of this repository are public, so the
report never shows the fetched URLs.

## One-time setup

Railway staging was set up on Dec 4 (lean layout). GitHub settings below are
the owner's to make: this repository's automation cannot change them.

### GitHub (this repository)

| What | Setting |
| --- | --- |
| Environment `staging` | created by the first run; no reviewers |
| Environment `production` | required reviewer (the owner); deployment branches: `master` only |
| Secret `RAILWAY_TOKEN` in each environment | a Railway **project token** for that environment only |
| Ids and URLs | committed in `scripts/deploy/environments/staging.json` (not secrets); a GitHub environment variable of the same name overrides it. Production gets its own file when it exists |
| Repository variable `PRODUCTION_ENABLED` | leave unset until production exists |
| GHCR packages | after the first build, set `activitypods-backend` and `activitypods-frontend` to public, or give Railway registry credentials in its dashboard |

### Railway staging (project `papel-staging`, environment `staging`)

| Service | Image | Network | Health check |
| --- | --- | --- | --- |
| `pod-backend` (new) | `ghcr.io/outlaw-dame/activitypods-backend@…`, port 3000 | public domain | `/.well-known/nodeinfo` |
| `pod-frontend` (new) | `ghcr.io/outlaw-dame/activitypods-frontend@…`, port 5001 | public domain | `/` |
| `fuseki` (exists) | unchanged, heap `JVM_ARGS=-Xmx256m`; volume still 1 GB (about 24 MB per pod, so about 40 pods): grow it in the dashboard before testing at scale | private only | |
| `valkey` (new) | `valkey/valkey:9.1.4-alpine@sha256:56729e68…`, databases 0–3 for the pod; see below | private only, no public TCP proxy | |
| `Redis` (exists, 8.2) | no longer used by the pod; kept until the first deploy on Valkey passes, then removed | private only | |

### Valkey on staging

Set up Dec 5. The pod backend, the sidecar and the media services all point at
`valkey` (`${{valkey.VALKEY_URL}}/N`): the pod on databases 0–3, the sidecar on
4, the media pipeline and its workers on 5. It started empty, which is fine
while staging has no real accounts (see `docs/valkey-migration.md`: Redis 8.2
data can't be loaded into Valkey).

- Image pinned by digest, same as CI and the compose files.
- AOF `everysec` on a volume at `/data`, `maxmemory` from `VALKEY_MAXMEMORY`
  (512 MB on staging) with `noeviction`, so a full server refuses writes
  instead of dropping queued work. The container's memory limit is 1 GB.
- Password generated by Railway (`VALKEY_PASSWORD`, never typed or shown
  anywhere); the server refuses to start without one. Reachable only on the
  private network.
- Raise `VALKEY_MAXMEMORY` and the memory limit together if staging grows.

### Before the first staging deploy

1. Railway project token for `staging` in GitHub, environment `staging`,
   secret `RAILWAY_TOKEN` (this repository and mastopod-federation-architecture).
2. `activitypods-backend`, `activitypods-frontend`, `fedify-sidecar` and
   `media-pipeline-sidecar` packages set to public on GHCR.
3. Deploy the pod provider first (it creates the shared tokens the sidecar
   needs), then the federation services.
4. After both pass on Valkey: remove the old `Redis` service.

### Secrets

The deploy workflow creates them. Before each deploy,
`scripts/deploy/railway.mjs ensure-secrets` creates any listed shared variable
that does not exist at all, with a random value made on the runner and sent
straight to Railway; no value appears in a log, chat or file. A variable that
exists, even empty or sealed, is never touched, and if Railway's answer can't
be read nothing is created. Each name it creates is also listed in the plain
shared variable `DEPLOY_SECRETS_CREATED_POD`, so sealing a secret later is safe.
If you set and seal one of these secrets yourself before the first deploy, add
its name to `DEPLOY_SECRETS_CREATED_POD` too. This workflow owns `SIDECAR_TOKEN`, `ACTIVITYPODS_TOKEN`,
`SIGNING_API_TOKEN`, `SEMAPPS_COOKIE_SECRET`, `OAUTH_SESSION_SECRET`,
`OAUTH_REFRESH_TOKEN_ENC_KEY_HEX`, `ATPROTO_MIGRATION_SECRET_ENC_KEY_HEX`, `ATPROTO_SYNC_SECRET_KEY`,
`SEMAPPS_LOG_HMAC_KEY` and `POD_MEDIA_BINDING_SECRET`. The backend refuses to start
unless `SEMAPPS_COOKIE_SECRET` holds at least 32 characters, so an existing
empty one must be filled in (`openssl rand -base64 48`) before the deploy;
changing it later signs everyone out of their login sessions. The pod reads the Fuseki
password from the Fuseki service (`${{fuseki.ADMIN_PASSWORD}}`). Production
has its own token and so its own set; nothing reuses a value from the leaked
`pod-provider/backend/.env`.

Startup checks, on by default with no off switch:

- Every backend node and the sidecar refuse to start when an internal token
  variable (`ACTIVITYPODS_TOKEN`, `INTERNAL_API_TOKEN`, `SIDECAR_TOKEN`, and on
  the sidecar also `SIGNING_API_TOKEN`, `INTERNAL_IDENTITY_BEARER_TOKEN`,
  `MEDIA_PIPELINE_TOKEN`, `ACTIVITYPODS_MEDIA_SOURCE_TOKEN`) holds a value that
  was once published in these repositories. The error names the variable;
  set a new value (`openssl rand -hex 32`) on the backend and the sidecar
  together.
- With `NODE_ENV=production` the backend refuses to start unless
  `ACTIVITYPODS_TOKEN` itself is set and at least 32 bytes (the PLC builder
  and account provisioning read only that variable).
- `OAUTH_SESSION_SECRET` signs OAuth owner browser-session cookies. It has
  no fallback any more: production refuses to start unless it holds its own
  value of at least 32 bytes that differs from every other secret the
  backend holds (the internal tokens, `SIGNING_API_TOKEN`,
  `ATPROTO_SYNC_SECRET_KEY`, `SEMAPPS_COOKIE_SECRET`, the two
  `*_ENC_KEY_HEX` keys, `SEMAPPS_LOG_HMAC_KEY` and `POD_MEDIA_BINDING_SECRET`).
  Every value once published in these repositories is refused in every
  environment.
  Outside production an unset secret is random per process, so OAuth
  browser sessions end on restart (locally, `scripts/start-local-services.sh`
  generates one and keeps it). Changing it signs everyone out of OAuth
  browser sessions.
- `ATPROTO_SYNC_SECRET_KEY` encrypts the external ATProto passwords users
  store for list sync. It has no fallback any more: production refuses to
  start unless it holds its own value of at least 32 bytes that differs from
  every other secret the backend holds (the same list, with
  `OAUTH_SESSION_SECRET` in place of itself). Every value once published in
  these repositories is refused in every environment. Outside production an unset key is random per process,
  so stored passwords need re-entering after a restart (locally,
  `scripts/start-local-services.sh` generates one and keeps it).
- **Before the first deploy that includes these checks**, add
  `ATPROTO_SYNC_SECRET_KEY=${{shared.ATPROTO_SYNC_SECRET_KEY}}` and
  `OAUTH_SESSION_SECRET=${{shared.OAUTH_SESSION_SECRET}}` to the
  pod-backend service's variables in each Railway environment. The deploy
  workflow creates the shared variables, but only the service references make
  the backend see them; without them the backend refuses to start.
- There is no built-in token. Outside production, a backend without one
  starts, but its internal signing API refuses every request.

### Key backend variables

`NODE_ENV=production`, `SEMAPPS_HOME_URL` and `SEMAPPS_FRONTEND_URL` (the two
public domains, with a trailing slash), `SEMAPPS_SPARQL_ENDPOINT=http://fuseki.railway.internal:3030/`,
`SEMAPPS_JENA_USER=admin` (or the store-neutral `SEMAPPS_TRIPLESTORE_URL`, `SEMAPPS_TRIPLESTORE_USER` and
`SEMAPPS_TRIPLESTORE_PASSWORD`, which mean the same; set one name of each pair, not both), `SEMAPPS_REDIS_CACHE_URL` / `SEMAPPS_QUEUE_SERVICE_URL` /
`SEMAPPS_REDIS_OIDC_PROVIDER_URL` / `REDIS_URL` on Valkey databases 0, 1, 2 and 3,
`SEMAPPS_SHAPE_REPOSITORY_URL=https://shapes.activitypods.org/`, mail off,
`SIDECAR_DELIVERY_HANDOFF_URL=http://fedify-sidecar.railway.internal:8080/webhook/outbox`,
`SIDECAR_WEBHOOK_URL`, `POD_REMOTE_FETCH=shadow`,
`SIDECAR_REMOTE_FETCH_URL=http://fedify-sidecar.railway.internal:8080/internal/ap/fetch`,
`MEDIA_PRIVATE_BASE_URL` (the pipeline's private base),
`ATPROTO_SYNC_SECRET_KEY=${{shared.ATPROTO_SYNC_SECRET_KEY}}`,
`OAUTH_SESSION_SECRET=${{shared.OAUTH_SESSION_SECRET}}`. Frontend:
`REACT_APP_CONFIG_URL=https://<backend>/.well-known/config.js`.

## Moving Pods to Oxigraph: the mirror on staging

Phase 3 of the move off Jena Fuseki runs Oxigraph beside Fuseki on staging, with Fuseki still serving every
request. The backend's triplestore mirror (`pod-provider/backend/mixins/triplestore-mirror.js`) does the rest:

- when the backend starts, it copies every Pod (and the `settings` dataset) to Oxigraph, two at a time, while
  Fuseki keeps serving; each copy is read back and compared quad for quad, and logged as a
  `triplestore mirror copy` line, which is the ledger;
- every write to a copied Pod goes to Oxigraph too, in the same order, after Fuseki has answered. Writes to one
  Pod run one at a time while the mirror is on;
- 2% of reads run on both stores off the request path; a different answer is logged as a
  `triplestore mirror difference` line, with the query's hash, never its text;
- a Pod whose mirrored write fails, or whose copy differs, is copied again within a minute, then with back-off;
- a `triplestore mirror summary` line every 5 minutes gives the counts since the backend started.

To turn it on:

1. Add an `oxigraph` service from our image, pinned by the digest in `pod-provider/docker-compose.yml`, with a
   volume on `/data`, `ADMIN_PASSWORD=${{secret(32)}}`, `MAX_OPEN_DATASETS=200` and no public domain. The image
   must be public on GitHub's container registry, as the other images are, or Railway needs registry credentials.
2. On `pod-backend`: `SEMAPPS_TRIPLESTORE_MIRROR_URL=http://oxigraph.railway.internal:3030/` and
   `SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD=${{oxigraph.ADMIN_PASSWORD}}`. Optional:
   `SEMAPPS_TRIPLESTORE_MIRROR_READ_SAMPLE` (default `0.02`), `SEMAPPS_TRIPLESTORE_MIRROR_COPY_CONCURRENCY`
   (default `2`), `SEMAPPS_TRIPLESTORE_MIRROR_COPY_ON_START=false`.
3. Run the mirror with the triplestore service on one backend node (the default): the per-Pod lock lives in the
   process.

The "Staging remote fetch shadow report" workflow sums the mirror up every 6 hours, as counts only. The plan's bar
for cutover is a week with no difference. To turn the mirror off, remove `SEMAPPS_TRIPLESTORE_MIRROR_URL`; Fuseki
never depended on it.

## Rolling back by hand

Each run uploads `result.json` with every service's earlier image. For
production, set the service's image in Railway to the `previousImage` digest
and redeploy, or re-run the earlier commit's own run from master (that goes
through staging and the production approval again). A manual run with `ref`
only reaches staging.

A failed deploy, a service that stops within 90 seconds of starting, or a
failed or timed-out smoke test puts the earlier images back in production.
Cancelling a run by hand while a service is deploying does not: check
`result.json` and Railway afterwards.

## Open-signup hosted staging (ordinary provider)

On hosted staging the ordinary ActivityPods backend takes new accounts at `POST /auth/signup`. It counts as hosted staging only when `isHostedStagingProvider()` (`pod-provider/backend/utils/paper-release-mode.js`) verifies, on every request: `NODE_ENV=production`, `PAPER_RELEASE_MODE=hosted-staging`, an owner-only `PAPER_STAGING_AUTHORIZATION_FILE` signed by the reviewed staging operator key and unexpired (at most seven days), matching `RAILWAY_PROJECT_ID`, `RAILWAY_ENVIRONMENT_ID`, `SEMAPPS_HOME_URL`, `SEMAPPS_FRONTEND_URL` and the PLC directory, no `*_DISPOSABLE` variable or helper file variable, and no privileged variable other than the provider's own triplestore admin password. That password (`SEMAPPS_JENA_PASSWORD` or `SEMAPPS_TRIPLESTORE_PASSWORD`) is what the provider uses to create each Pod's dataset; when it is set, `SEMAPPS_SPARQL_ENDPOINT` / `SEMAPPS_TRIPLESTORE_URL` must be the authorization's Fuseki. The mirror URL and password, PostgreSQL, issuer and dataset-admin credentials still refuse. When the check passes, three things open together and nothing else: the `/auth/signup` gate in `services/core/auth.js`, NodeInfo `openRegistrations` (`services/nodeinfo.mts`, recomputed per request) and the ATProto provisioning lock (`atprotoProvisioningReleased()` in `services/core/atproto-provisioning.mts`). Every other production deployment keeps all three closed.

`isHostedStaging()` is unchanged and still means "verified hosted staging with no storage or issuer credential in this process". The candidate paths that read it (the app-driven `POST /api/accounts/create` coordinator path, browser enrollment, the Postgres repository experiment and the native storage candidates) stay non-activated on the ordinary provider, because it holds the triplestore password. Its provider-capabilities document keeps advertising `provider.account.provisioning` as disabled.

The deploy smoke test checks the advertisement: `EXPECT_SIGNUP=open` requires NodeInfo `openRegistrations: true`, `EXPECT_SIGNUP=closed` requires `false`, and both require the account-provisioning capability to stay disabled and fail-closed (`scripts/deploy/smoke-pod-provider.mjs`). `REQUIRE_CLOSED_SIGNUP=true` is the older spelling of `EXPECT_SIGNUP=closed`. `pod-provider-delivery.yml` passes `expected_signup: open` to staging deployments of the hosted integration branch and `expected_signup: closed` to production. For a manual check after a hosted staging deployment: `EXPECT_SIGNUP=open POD_BASE_URL=https://pod-backend-staging-ab77a5f7.up.railway.app node scripts/deploy/smoke-pod-provider.mjs`. This is read-only: it reads the advertisement and creates no account.

## Hosted integration candidate delivery

The hosted integration branch `feat/paper-hosted-staging-release-mode` builds the backend/frontend images in PR CI and publishes digest-pinned candidates after integration pushes. Those pushes do **not** trigger Railway deployment; master and the existing explicitly invoked manual staging path retain their behavior. No public production authority is granted. The provider's production account-provisioning capability advertises closed app-driven provisioning; NodeInfo advertises open registration only on a verified hosted-staging provider (see above) and closed everywhere else in production. After separate reviewed staging deployment, run the smoke test with `EXPECT_SIGNUP=open` (above) for read-only checks of both advertisements alongside existing OIDC, NodeInfo and WebFinger checks. This tests public discovery, not actual account completion. Staging activation remains a separate reviewed action. Federation delivery run 47580443585 built both published images but explicitly skipped deployment because the staging GitHub environment is missing `RAILWAY_TOKEN`; inspect its logs before assuming any green workflow deployed. Configure the environment-scoped Railway project token directly as a GitHub environment secret (never copy it to chat, git, or logs), or use a separately reviewed digest-pinned Railway source attachment. Do not commit the pending helper patch or attach incomplete helper sources merely to test the ordinary backend. The helper Node runtime release hold is unchanged.

PR builds have a separate read-only job (no GHCR login, package write permission, push, or shared cache writes). Publication remains a distinct non-PR job. This does not authorize a deployment.

### Candidate runtime and deployment outcome

Both provider images now use the same digest-pinned Node 22 candidate base as federation. The frontend honors Railway's injected `PORT` and PR CI starts the actual frontend image on a nondefault port with networking isolated; it checks the application shell and runtime config URL. The backend runtime is checked, but full backend startup still requires its real dependencies. This digest predates the pending December Node security release: refresh and qualify both images before exposure. A requested deployment with missing configuration now fails rather than reporting a successful staging job; hosted integration pushes remain publication-only. No live credentials or application authority are changed.

Manual delivery runs may set `publish_only=true` to build/publish without any deployment request. Successful publication uploads `pod-candidate-<source-sha>` containing the two immutable registry image references and source revision. The hosted integration staging deployment explicitly expects open signup in the discovery smoke (`expected_signup: open`); production expects closed. Neither certifies account completion. This manifest proves candidate identity, not a vulnerability scan or live acceptance.

### Exact-image vulnerability qualification

The pinned, verified upstream Anchore scan-action v7.4.2 (Grype) inventories the loaded PR candidates; findings are retained without treating a report-only scan as an approval. Non-PR builds publish immutable digests, then a separate read-only matrix pulls each exact linux/amd64 digest and fails on HIGH or CRITICAL findings (including findings without a fix), scanner failure, or missing report. Staging requires that matrix to succeed; production remains downstream of staging. Reports are retained for 30 days as CI evidence, not as an authorization witness or immutable custody archive. A green scan is not proof that unreleased vulnerabilities are fixed: the announced Node security refresh and manual release review remain mandatory. No vulnerability suppression or live Railway credentials are added.

### Frontend runtime minimization

The candidate frontend now copies only the compiled browser bundle and the previously exercised static server (serve 14.2.8) into a fresh runtime stage. Development dependencies, compiler packages and project source remain in the builder; npm/Yarn are not needed by the final entrypoint. The runtime runs as the existing non-root node user. The entrypoint validates the configured HTTP(S) URL (no credentials), escapes it for HTML, and requires one expected configuration tag. Set `REACT_APP_CONFIG_URL` explicitly. CI checks the final filesystem, non-root execution, a nondefault port, valid runtime URL and rejection of missing/unsupported URLs. Browser bundle dependencies remain subject to security review; removing build tools is not a claim that bundled browser code is vulnerability-free. No scan exceptions.

## Engineering standards for Papel releases

These are standing development requirements for the ActivityPods provider, federation sidecar, media pipeline and their shared infrastructure. They complement the existing authorization, privacy, durability and release gates; they do not waive them.

- **Minimal attack surface:** ship only required runtime software and permissions; remove unused tooling and duplicate dependencies; use non-root execution and least privilege where compatible with verified storage contracts.
- **Failure isolation:** bound external requests, parsing, queues and retries; use timeouts, exponential backoff with jitter where appropriate, idempotency and quarantine; reject malformed or unauthorized inputs without taking down unrelated work. Fail closed on authority loss rather than retrying unsafe operations.
- **Resource efficiency:** measure CPU, memory, storage, bandwidth, image size and query costs; prefer bounded caches, compression and deduplication with workload-specific evidence. Keep open formats and protocols where practical. Do not trade correctness or privacy for efficiency.
- **Predictable scalability:** demonstrate multiple replicas, concurrent work, restart and failure recovery, stale-state rejection and authorization consistency with representative integration tests; avoid unbounded scans, memory growth and duplicate processing.
- **Continuous security:** keep dependency locks and exact image digests reproducible, review compatible upgrades and native artifacts, run automated security inventory and regression tests, and enforce exact-head CI and published-image qualification before deployment. Document independent review, unresolved findings and rollback evidence. Never treat a report-only scan or a successful image build as deployment certification.

All implementation work should minimize architectural drift, keep a single authoritative implementation, preserve compatibility contracts, use meaningful tests that exercise actual failure modes, and document decisions and residual risks. Security gates remain fail-closed; production signup remains disabled until independent authorization/recovery certification is demonstrated; only the ordinary provider on verified hosted staging takes new accounts.

### Ambiguous deployment reconciliation

A lost or malformed response to Railway's non-idempotent deploy mutation does not establish whether the deployment was created. Do not automatically repeat it, adopt a deployment merely because it appeared after the request, or automatically roll back while its outcome is uncertain. The shared deployment tool stops, records the prior/observed deployment identifiers when available, and marks the service as requiring reconciliation. Inspect the environment, exact image digest, deployment history and pending changes before authorizing another mutation. A definite failed deployment retains the existing digest-pinned rollback behavior. Both repositories retain identical deployment implementations.
