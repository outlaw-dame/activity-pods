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
   each waited on; then `scripts/deploy/smoke-pod-provider.mjs`.
4. **Production** (environment `production`, required reviewer): only for
   pushes to `master`, only when staging passed, only when the repository
   variable `PRODUCTION_ENABLED` is `true`. A failed deploy or smoke test puts
   the earlier images back.

`workflow_dispatch` with a `ref` puts any branch on staging. Manual runs never
go on to production.

## Smoke test (read-only, no account, no credentials)

- NodeInfo discovery and document on this origin (API and triple store answer).
- OIDC discovery stays on this origin; the JWKS has public keys only.
- `/.well-known/config.js` names this origin.
- WebFinger for an account that cannot exist answers 404, never 5xx.
- The frontend serves its app shell.

## Remote fetch shadow mode on staging

Staging runs with `POD_REMOTE_FETCH=shadow` (it takes effect once the switch
from PR #331 is on `master`, or when that branch is put on staging by hand).
The pod serves its own direct fetch and also asks the sidecar, logging every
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
| `fuseki` (exists) | unchanged; volume grown from 1 GB to 5 GB (about 24 MB per pod) | private only | |
| `Redis` (exists, 8.2) | databases 0–3 for the pod | private only | |

### Secrets

The deploy workflow creates them. Before each deploy,
`scripts/deploy/railway.mjs ensure-secrets` creates any listed shared variable
that is missing, with a random value made on the runner and sent straight to
Railway; existing values are never changed or read out, and no value appears in
a log, chat or file. This workflow owns `SIDECAR_TOKEN`, `ACTIVITYPODS_TOKEN`,
`SIGNING_API_TOKEN`, `SEMAPPS_COOKIE_SECRET`, `OAUTH_SESSION_SECRET`,
`OAUTH_REFRESH_TOKEN_ENC_KEY_HEX`, `ATPROTO_MIGRATION_SECRET_ENC_KEY_HEX`,
`SEMAPPS_LOG_HMAC_KEY` and `POD_MEDIA_BINDING_SECRET`. The pod reads the Fuseki
password from the Fuseki service (`${{fuseki.ADMIN_PASSWORD}}`). Production
has its own token and so its own set; nothing reuses a value from the leaked
`pod-provider/backend/.env`.

### Key backend variables

`NODE_ENV=production`, `SEMAPPS_HOME_URL` and `SEMAPPS_FRONTEND_URL` (the two
public domains, with a trailing slash), `SEMAPPS_SPARQL_ENDPOINT=http://fuseki.railway.internal:3030/`,
`SEMAPPS_JENA_USER=admin`, `SEMAPPS_REDIS_CACHE_URL` / `SEMAPPS_QUEUE_SERVICE_URL` /
`SEMAPPS_REDIS_OIDC_PROVIDER_URL` / `REDIS_URL` on databases 0, 1, 2 and 3,
`SEMAPPS_SHAPE_REPOSITORY_URL=https://shapes.activitypods.org/`, mail off,
`SIDECAR_DELIVERY_HANDOFF_URL=http://fedify-sidecar.railway.internal:8080/webhook/outbox`,
`SIDECAR_WEBHOOK_URL`, `POD_REMOTE_FETCH=shadow`,
`SIDECAR_REMOTE_FETCH_URL=http://fedify-sidecar.railway.internal:8080/internal/ap/fetch`,
`MEDIA_PRIVATE_BASE_URL` (the pipeline's private base). Frontend:
`REACT_APP_CONFIG_URL=https://<backend>/.well-known/config.js`.

## Rolling back by hand

Each run uploads `result.json` with every service's earlier image. Re-run the
workflow with `ref` set to the earlier commit, or set the service's image in
Railway to the `previousImage` digest and redeploy.
