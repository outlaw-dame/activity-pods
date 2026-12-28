# Pod provider documentation

This directory contains the code of the Pod provider, with both the backend and frontend.

Please see the [documentation website](https://docs.activitypods.org) for more informations.

## Runtime secrets and persistence

The backend's former committed `.env` and `dump.rdb` were removed from the
source tree because they could expose authentication secrets and serialized
Redis data. The old Git history still contains those files; do not reuse any
previously committed credentials. See
[the credential-rotation runbook](../docs/activitypods-tracked-runtime-artifacts-incident.md).

For a disposable local provider only, copy `backend/.env.example` to the
Git-ignored `backend/.env` and supply fresh, unique local credentials before
starting services. For production, use an external secrets manager and
deployment-specific configuration; never copy the example into a deployed
environment without setting required secrets and reviewing all endpoints.
The Docker Compose Fuseki password is separately supplied to Compose as
`SEMAPPS_JENA_PASSWORD`; it is not read automatically from
`backend/.env`. Redis persistence must live on a private data volume.

The source-controlled account/signup release fuse remains CLOSED regardless
of environment settings. This cleanup is not a production release approval.

## Getting started

### Launch Fuseki and Redis

```bash
make start
```

### Launch the backend

```bash
cd backend
yarn install
yarn run dev
```

#### Provider dashboard access control

The backend uses the `PROVIDER_ACTORS` environment variable to decide who is a pod provider for dashboard/operator features.

- `GET /api/dashboard/whoami` returns `isProvider` based on this allowlist.
- `/settings` auto-redirects to `/settings/provider` when `isProvider=true`, otherwise `/settings/owner`.
- MRF admin proxy endpoints under `/api/dashboard/mrf/*` require `isProvider=true`.

Accepted `PROVIDER_ACTORS` formats (comma-separated):

- Full WebID: `https://example.org/alice`
- Host + path: `example.org/alice`
- Username-like first path segment: `alice`
- Wildcard: `*` (treat every authenticated user as provider)

Example:

```bash
export PROVIDER_ACTORS="alice,https://example.org/bob"
```

#### Disabling a Pod

A provider can disable a Pod, and enable it again, on Settings > Pods (`POST /api/dashboard/provider/pods/disable` and `/enable`, with `{ "webId": "..." }`). While a Pod is disabled its owner can't sign in, and apps can't act for them over ActivityPub, Solid or ATProto. Nothing is deleted: the profile and posts stay up and other servers can still deliver to it. A provider's own Pod and groups can't be disabled, and with `PROVIDER_ACTORS=*` nobody's can, because everyone is a provider. See `backend/middlewares/pod-access.mts`.

#### Bandwidth and storage

The provider's Overview shows what the server really measured (`GET /api/dashboard/provider/usage`). Bandwidth is every byte this server and the federation server sent and received over HTTP in the last 24 hours, counted per Pod by address, and in each of the last 30 days (UTC) in all (`backend/utils/pod-traffic.mts`). The federation server reports its own part (`GET /internal/admin/traffic`), without what the two servers send each other. Storage is the Pods' uploads and ATProto repositories (`backend/utils/pod-storage.mts`), their datasets in Oxigraph (`GET /$/sizes`, our patch 0006) and the media stored for the CDN (`GET /internal/storage-usage` of the media service), read every six hours. The cards show each part, and say so when a server can't tell. What the CDN serves to readers comes from Cloudflare (`backend/utils/cdn-traffic.mts`) once `CLOUDFLARE_ANALYTICS_TOKEN` holds an API token with Zone Analytics Read and Zone Read, and `CLOUDFLARE_ANALYTICS_HOSTS` names the media address; with another CDN it isn't counted. Each file's name there starts with its SHA-256, and the media service (`POST /internal/media/owners`) and the federation server (`POST /internal/admin/blob-holders`) tell which Pod's upload it is, so a Pod's number has its own media in it (`backend/utils/cdn-owners.mts`). Both are on by default; `PROVIDER_TRAFFIC_USAGE=false` and `PROVIDER_STORAGE_USAGE=false` turn them off, and in distributed mode `POD_STORAGE_NODE_ID` names the node that holds the files.

### Launch the frontend

```bash
cd frontend
yarn install
yarn start
```

## Linking to SemApps packages

To modify packages on the [SemApps repository](https://github.com/assemblee-virtuelle/semapps) and see the changes before they are published on NPM, see the following instructions.

### Linking backend packages

To link backend packages, you can use [`yarn link`](https://classic.yarnpkg.com/en/docs/cli/link/).

```bash
cd /SEMAPPS_REPO/src/middleware
yarn run link-all
cd /ACTIVITYPODS_REPO/pod-provider/backend
yarn run link-semapps-packages
```

### Linking frontend packages

Linking frontend packages with `yarn link` doesn't work because it causes version mismatch errors for React and MUI (see [this PR](https://github.com/assemblee-virtuelle/semapps/pull/1180) for explainations). So you should use [Yalc](https://github.com/wclr/yalc) instead. Fortunately, we make it easy for you.

```bash
cd /SEMAPPS_REPO/src/frontend
yarn run yalc:publish
cd /ACTIVITYPODS_REPO/pod-provider/frontend
yarn run link-semapps-packages
```

Additionally, frontend packages need to be rebuilt on every changes, or they will not be taken into account by ActivityPods. You can use `yarn run build` to build a package once, or `yarn run watch` to rebuild a package on every change. On every build, the new package will be published to Yalc.

Thanks to Git hooks, the frontend packages will also be published to Yalc whenever git branches are changed.

## Maintainance

We recommend to regularly compact the datasets generated by Fuseki, otherwise they may grow very large. Unfortunately, due to the [extension we developed to handle WAC permissions](https://semapps.org/docs/triplestore), it is required to stop Fuseki, compact it and launch it again.

```bash
make compact-datasets
```

## Publishing

To publish the Docker images on AMD/ARM platforms, first create the [BuildX container](https://docs.docker.com/build/building/multi-platform/#create-a-custom-builder):

```
make init-container-builder
```

Call these commands to publish the Docker images with the tag of the current Git version:

```
make publish-backend
make publish-frontend
```

Call these commands to publish the Docker images with the "latest" tag:

```
make publish-backend-latest
make publish-frontend-latest
make publish-arena
```
