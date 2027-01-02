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
| `oxigraph` | our Oxigraph image, pinned by the digest in `pod-provider/docker-compose.yml`, `MAX_OPEN_DATASETS=100`, 1 GB memory, 5 GB volume on `/data`. The main store since Dec 14; Fuseki was removed from staging on Dec 17 | private only | |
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
changing it later signs everyone out of their login sessions. The pod reads the store's
password from the Oxigraph service (`${{oxigraph.ADMIN_PASSWORD}}`). Production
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
public domains, with a trailing slash), `SEMAPPS_SPARQL_ENDPOINT=http://oxigraph.railway.internal:3030/`,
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

### Serving the app from the backend's address

Pod resources live at absolute URLs on the backend's address. When the app is opened from another address, every
signed-in read is cross-origin and the browser sends a CORS preflight before the first read of each URL. To make
those reads same-origin, the backend can serve the app itself: set `SEMAPPS_APP_SHELL_URL` to the frontend service's
internal URL (on Railway `http://pod-frontend.railway.internal:5001`) and `SEMAPPS_FRONTEND_URL` to the backend's own
address (the same value as `SEMAPPS_HOME_URL`). The backend then forwards the root, the build files (`/static`,
`/fonts`, the manifest and logos) and, for a browser navigating there, the app's pages (`/network`, `/settings`, and the
rest of `frontend/src/App.tsx`) to the frontend; those page names are reserved usernames. The app opened at its old
address moves to the new one by itself (`CONFIG.APP_URL`), keeping the page. Passkeys are tied to the address they
were made on, so a passkey made on the old address has to be added again on the new one.

Whether or not the app is served there, every backend response carries `X-Content-Type-Options: nosniff`, and a
stored HTML, SVG or XML file is answered with `Content-Security-Policy: sandbox` (the backend's own `/.oidc` and
`/oauth` pages and any response with its own policy excepted), so a file someone uploads to a Pod can neither run
script nor read the app's sign-in.

### Alt text

An author can have a first version of a picture's or a video's alt text written at `/api/alt-text`, and checks it. An app
asks only when they tap for it, and sends small JPEG copies. They are passed to one model, which you choose, and are never
stored or logged. It is off until `ALT_TEXT_SERVICE` is set:

| `ALT_TEXT_SERVICE` | Also set | Where the pictures go |
| --- | --- | --- |
| `own` | `ALT_TEXT_URL` and `ALT_TEXT_API_KEY` (16 characters or more) | Your own server: [Qwen3.5](https://huggingface.co/Qwen/Qwen3.5-2B) 2B (Apache 2.0), from `alt-text-sidecar` in mastopod-federation-architecture. A picture takes some 10 seconds on four processors |
| `cloudflare` | `ALT_TEXT_API_KEY`, a token for Workers AI, and `ALT_TEXT_CLOUDFLARE_ACCOUNT_ID` | Cloudflare, with Gemma 4 26B. The app tells the author that the picture leaves your servers |

The model on your own server is good at English only. For any other language its words are translated by the translation
service below, when that is one of your own (`hymt` or `libretranslate`); otherwise the author gets them in English.

One is written at a time on your own server, and up to eight wait; an account may ask 120 times an hour. The log says
`[app-alt-text-api] On, with …`, or why it is off.

### Translation

People's apps can have posts translated at `/api/translation`. The backend sends the texts to one service, which you
choose, and keeps its key. It is off until `TRANSLATION_SERVICE` is set:

| `TRANSLATION_SERVICE` | Also set | Where the texts go |
| --- | --- | --- |
| `hymt` | `HYMT_URL` and `HYMT_API_KEY`, and LibreTranslate's settings below | Your own servers: [Hy-MT3](https://huggingface.co/tencent/Hy-MT3-1.8B) 1.8B (Apache 2.0), from `translation-sidecar` in mastopod-federation-architecture, with LibreTranslate behind it |
| `libretranslate` | `LIBRETRANSLATE_URL`, and `LIBRETRANSLATE_API_KEY` if that server asks for one | Your own server, if you run it (AGPL-3.0; the `translation` profile in `docker-compose.yml`) |
| `deepl` | `DEEPL_API_KEY`, from a paid plan | DeepL. It [must be named](https://www.deepl.com/en/pro-license) where a translation is shown |
| `proton` | `PROTON_TRANSLATE_API_KEY`, a [Lumo API key](https://developer.proton.me/translate-api/guides/get-started) | Proton, which says it keeps [no logs and no data](https://developer.proton.me/translate-api) |

DeepL's free API is refused unless `DEEPL_ALLOW_FREE_API=true`: its terms forbid personal data, which posts are, and let
DeepL store texts for good. DeepL's terms for paid keys also have clauses on offering translation to others (8.1.1 and
8.3), so read them before opening it to the public.

`TRANSLATION_DAILY_CHARACTERS` (default 1,000,000) and `TRANSLATION_DAILY_CHARACTERS_PER_ACCOUNT` (default 50,000) bound
what is sent in a day (UTC), and so the bill; `0` is no limit. The counts are in Redis, and without Redis nothing is
translated. A translation is kept in the backend's memory for a day and does not count again; it is never stored, and
texts are never logged. After a change of these settings, restart the backend. The log says `[Translation] On, with …`, or
why it is off.

An app asks `GET /api/translation` whether translation is on and which service does it, `GET /api/translation/languages`
for the languages, and sends:

```
POST /api/translation
{ "texts": ["<p>Bonjour</p>"], "target": "en", "source": "fr", "format": "html" }

{ "service": { "id": "deepl", "name": "DeepL", "url": "https://www.deepl.com" }, "target": "en-US",
  "translations": [{ "text": "<p>Hello</p>", "source": "fr" }] }
```

`source` may be left out (the service detects it) and `format` is `text` unless it says `html`. A request takes up to 50
texts and 20,000 characters. The app shows the service's name beside the translation, and cleans translated HTML as it
cleans the original.

People's own keys (DeepL, Proton) and LibreTranslate servers are not taken here: whoever runs the provider could open them.
Paper keeps them locked on people's devices, with a copy in the account's end-to-end encrypted vault, and asks the service
from the device. A key set here before that is in Postgres (`NOTIFICATIONS_PG_URL` or `DATABASE_URL`), encrypted with a key
derived from `ATPROTO_SYNC_SECRET_KEY`. It stays in use, for its account only, until that account removes it with
`DELETE /api/translation/own`; the key itself is never answered. `TRANSLATION_OWN_KEYS=false` turns such keys off.

With `hymt`, LibreTranslate tells the language of a text and stands in when Hy-MT3 fails, takes more than 65% of
`TRANSLATION_TIMEOUT_MS`, is asleep, has too much under way, or changes an address. Too much is 1,200 characters for
everyone or 900 for one account, so a longer text goes to LibreTranslate. One of Chinese, Japanese, Korean, Thai, Khmer
or Burmese counts as three, and so does any into an Indian language, Khmer or Burmese. LibreTranslate also does `html`,
and the languages Hy-MT3 is not used for (`utils/translation-hymt.mts` lists the 53 it is). The answer's `service` is
the one that translated; in a mixed answer each translation by the other has a `service` of its own. A translation by
the one that stood in is kept for ten minutes, not a day, and the log says how many texts it did and why.
A text in a language LibreTranslate does not have (`LT_LOAD_ONLY`) gets all of `TRANSLATION_TIMEOUT_MS`, and up to 2,400
characters when nothing else is under way. If Hy-MT3 still can't do it, it comes back as it was with `passing`, and an
app may ask again a little later: the parts that were done are kept for ten minutes, in memory, and it goes on from there.
On 210 public posts in seven language pairs Hy-MT3 scored 84 of 100 for meaning (COMET) and LibreTranslate 77; from
Japanese to English 81 and 66. Its server lets go of the model after half an hour without work. An app that asks for the
status wakes it, and LibreTranslate translates until it is ready; Chinese, Japanese, Korean, Thai and the like, which
LibreTranslate does poorly, wait for it for up to 0.4 of `TRANSLATION_TIMEOUT_MS`. It took some 1.7 s a post on 4 processors, and 1.9 GB while awake.

LibreTranslate in Docker starts `LT_THREADS` processes (4 unless set), and each loads the models it uses: measured with
1.11.0, about 120 MB for a process and 130 MB more for each direction it has translated. Each
language has two, to and from English.

Set `ARGOS_INTRA_THREADS=1` and `OMP_NUM_THREADS=1` on LibreTranslate. Without them it starts a thread for every processor
of the machine, however few the container may use: on Railway (48 seen, 2 allowed) a post of 240 characters took 3.6 s,
and 0.3 s with them (there, MiniSBD's `max_threads` was set too). Its image also restarts each process after 250
requests, health checks included, and the next text waits some 9 s for its models. Staging raises `--max-requests` in
`scripts/entrypoint.sh` in its start command, and translates a word from each language every 5 minutes.

## Moving Pods between stores: the mirror

Oxigraph is the default store. A provider still on Fuseki moves its Pods with the backend's triplestore mirror
(`pod-provider/backend/mixins/triplestore-mirror.js`): Oxigraph runs beside Fuseki, Fuseki keeps serving every
request, and the mirror does the rest. Staging went this way: Oxigraph became the main store on Dec 14 and
Fuseki was removed on Dec 17. The supported reverse mirror proof separates configured graceful shutdown from crash recovery.
The exact vendor 3.17 image uses a PID 1 shell supervising Java without forwarding TERM. A 30-second Docker stop
can fall through to SIGKILL; CI observed an incomplete TDB2 journal and a target that could no longer start
(run 52961316872). Do not interpret that event as a graceful stop or retry it as a transient CI error.

The disposable reverse-direction proof explicitly loads a test-only Jetty configuration with its JVM stop hook and
bounded grace enabled, signals the actual Java PID, checks connector and webapp shutdown, and checks all original
traffic and persistence assertions. This qualifies **only that configured variant**, not the stock vendor entrypoint
or any deployed container. If Fuseki is used again, separately qualify the real deployment's signal forwarding,
Jetty shutdown configuration and termination grace before relying on same-volume graceful restart.

The separate stock-image forced-outage proof retains the stopped target and its original volume, creates a distinct
empty target, and rebuilds from the unchanged authoritative primary while primary traffic continues. If the mirror
crashes or its journal is corrupt, keep it isolated, retain the original volume for investigation, and do not repair,
truncate, or promote it in place. Stop the previous single provider process before replacing the target: broker.stop() clears timers but does not
await an active mirror sweep. The proof explicitly closes its fixture's sweep admission and awaits the real
outstanding promises before replacing the target because it hosts several brokers in one process. The distinct-store
probe and synced-dataset state are process-local. Start a fresh broker against the distinct target, force a full
mirror copy and independently compare all primary and target datasets (including deletions and new
datasets) before any rollback/promotion. Retain authority on the healthy primary until that qualification passes.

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

The "Staging remote fetch shadow report" workflow sums the mirror up every 6 hours, as counts only. Cut over once
the copies match and no difference is logged, by pointing `SEMAPPS_SPARQL_ENDPOINT` at Oxigraph. To turn the mirror
off, remove `SEMAPPS_TRIPLESTORE_MIRROR_URL`; the main store never depends on it.

## Backups

The backend's `backup` service (`pod-provider/backend/services/backup.service.mts`, logic in
`pod-provider/backend/lib/backup/`) copies the Pod provider to S3-compatible object storage: Backblaze B2,
Cloudflare R2, a Railway bucket or AWS S3. Railway's own volume backups stay on as well; this copy is off-provider
and encrypted.

### What a run covers

- **Every Oxigraph dataset** (each Pod and `settings`), streamed as N-Quads from one RocksDB snapshot per dataset with
  `GET /<dataset>/data?backup=1`. Our Oxigraph patch `0005-backup-completion-line.patch` ends that dump with
  `# complete quads=<n>` only when the whole dataset was written (the HTTP response ends normally even when a dump
  fails half-way). A dump without that line, with data after it or with another count is refused; the Pod is
  retried twice with back-off, then recorded as failed, and the run carries on and is marked failed. A refused dump
  is never uploaded: each object is sealed into a private temporary file first and uploaded only once verified.
  A backup dump opens the dataset writable, so a write that arrives during the nightly dump does not wait for the
  read-only instance to be upgraded. The listing itself is checked: a run whose listing lacks `settings`, or lists
  fewer than half the datasets of the last weekly run (once that run had at least 4; each account deletion counts
  one fewer), fails without uploading anything. A dump that answers 404 counts as a Pod deleted during the run only
  if a second listing no longer has it; otherwise it is a failure.
- **Each Pod's ATProto repository** (`repo.sqlite` with its `pod.json`) and the shard's `shard.sqlite` and
  `sequencer.sqlite`, copied with SQLite's online backup API, so a copy never holds a half-written commit. Only the
  process that owns the repository shard can do this (it holds `shard.sqlite` in exclusive locking mode): in
  single-process mode that is the backend itself. In distributed mode the shard processes are not backed up by
  this service yet; the run says so in its summary (`skipped.atproto`).
- **The login keys folder** (`SEMAPPS_JWT_DIR`, or `<volume>/jwt`) and **the uploads folder** (`POD_UPLOADS_DIR`), one
  object per file.

Every object is compressed (zstd level 3, Node's built-in) and then encrypted with [age](https://age-encryption.org)
(the `age-encryption` package) to `BACKUP_AGE_RECIPIENTS` before it leaves the process: the datasets hold the
actors' private keys. Object keys are opaque, `<prefix>/<daily|weekly>/runs/<runId>/<oxigraph|atproto|jwt|uploads>/
<random>.<ext>.zst.age`. The run's manifest, uploaded last as `manifest.json.age`, is encrypted too, since it is what
names the Pods: for each object its dataset or DID, size, SHA-256 of the stored bytes and of the content, and quad
count. A plain `COMPLETE` marker beside it, with counts, times and the kinds of content the run did not cover
(`skipped`, for example `["atproto"]` on a process without the repository shard; the log warns about it too), is
written when no item failed. A run without a manifest is a failed run.

The run on `BACKUP_FULL_WEEKDAY` (Sunday by default) uploads everything. Every other day uploads only what changed
since that weekly run: an item whose content hashes the same as the weekly copy is listed in the daily manifest with
the weekly copy's key. Unchanged Pods are still read (a full dump each), which is acceptable at today's size; marking
Pods as changed when they are written would remove that read and is a follow-up. The service keeps the weekly
references in `<PROVIDER_DATA_DIR>/backup-state.json` (hashes and keys, no content), with a fingerprint of the target
they were stored in: the SHA-256 of the endpoint, bucket, prefix, recipients and weekly lock and expiry days. When the
configured target's fingerprint differs, the run drops every weekly reference (one log line says so) and uploads
everything, so a daily manifest never points to a copy in another bucket, under another prefix, readable only by an
old key or kept for a shorter time.

A run still going after `BACKUP_RUN_TIMEOUT_MINUTES` (default 360) is aborted: its in-flight dump and upload stop, no
manifest is written, and it is reported failed. Every S3 request also has a 30 s connection timeout and a 5 min
request timeout. Stopping the backend aborts a run in progress the same way (it waits up to 30 s), and on start the
service removes temporary run folders an interrupted run left behind.

**Not covered yet**: Postgres (rely on Railway's point-in-time recovery; a `pg_dump` job to the same bucket is the next
step), the R2 media bucket (a bucket-to-bucket copy is a later step), and an automatic weekly restore drill.

### Turning it on

Off until all six of these are set on `pod-backend` (the log says `[backup] off: ...` with what is missing):

| Variable | Value |
| --- | --- |
| `BACKUP_S3_ENDPOINT` | the bucket service's S3 endpoint, https (for example `https://s3.us-west-004.backblazeb2.com` or `https://<account>.r2.cloudflarestorage.com`) |
| `BACKUP_S3_REGION` | its region (`auto` for R2) |
| `BACKUP_S3_BUCKET` | the bucket |
| `BACKUP_S3_ACCESS_KEY_ID`, `BACKUP_S3_SECRET_ACCESS_KEY` | a write-only key for that bucket: no read, no list, no delete (the service never reads); see "Overwrites" below |
| `BACKUP_AGE_RECIPIENTS` | the operators' age public keys (`age1...`), comma-separated; all X25519 or all post-quantum (`age1pq1...`) |

Optional: `BACKUP_S3_PREFIX` (default `pod-provider/<Railway environment name>`), `BACKUP_S3_FORCE_PATH_STYLE=true`
(for services that need path-style URLs), `BACKUP_CRON` (UTC, default `30 3 * * *`), `BACKUP_FULL_WEEKDAY` (0-6,
default 0, Sunday), `BACKUP_OBJECT_LOCK_DAYS` and `BACKUP_OBJECT_LOCK_WEEKLY_DAYS` (below), `BACKUP_CONCURRENCY`
(Pods at a time, default 1), `BACKUP_RETRIES` (default 2), `BACKUP_RUN_TIMEOUT_MINUTES` (default 360),
`BACKUP_S3_CONDITIONAL_PUT=true` (below), `BACKUP_TEMP_DIR` (default the system temporary folder; it holds one sealed
object at a time), `BACKUP_STATE_FILE`. In distributed mode set `BACKUP_NODE_ID` to the one
node that runs it. The triplestore address and password are the backend's own (`SEMAPPS_TRIPLESTORE_URL`, ...),
and the Oxigraph image must carry patch 0005, or every dump is refused.

`backup.run` (`{ full: true }` for a weekly-style run) runs one now; `backup.status` gives the schedule, the target
(host, bucket, prefix) and the last run's summary. A failed run is logged as `[backup] <runId> (...) FAILED` and emits
the `backup.failed` event; so do a run that throws and a scheduled run skipped because the previous one is still
going (both with `runId: null`).

### On Storj

Set `BACKUP_S3_PROVIDER=storj`. It fills in whatever is left empty: `BACKUP_S3_ENDPOINT=https://gateway.storjshare.io`,
`BACKUP_S3_REGION=us1`, path-style addresses, `BACKUP_S3_CHECKSUMS=when_required` (Storj's gateway may refuse the
checksum headers newer AWS SDKs send by default; Storj tracks this in storj/gateway-st#89), and per-object expiry
of 30 days for daily objects and 84 for weekly ones (`BACKUP_OBJECT_EXPIRE_DAYS`,
`BACKUP_OBJECT_EXPIRE_WEEKLY_DAYS`), because Storj has no bucket lifecycle rules: each object is sent with
`X-Amz-Meta-Object-Expires`. Expiry may not be set shorter than the Object Lock days. It leaves
`BACKUP_S3_CONDITIONAL_PUT` off: Storj's gateway does not support conditional writes
(docs/paper-s3-archive-provider-qualification.md). With the preset, setting `BACKUP_OBJECT_LOCK_DAYS` alone is
refused: set `BACKUP_OBJECT_LOCK_WEEKLY_DAYS` too (at least 14 more; 30 and 84 fit the preset's expiry).

In the Storj console, the operator:

1. keeps the account on a paid plan (a trial ends with the account's limits cut once it runs out; the paid plan
   bills at least $5 a month);
2. creates a project or bucket for Pod backups only, separate from the November custody test bucket
   (`paper-worm-disposable` in `APods_test`), with versioning and Object Lock turned on when it is created and no
   default retention (the service sends each object's own retention);
3. creates an S3 access key for that bucket only that can write and nothing else (no read, no list, no delete), and
   puts the access key and secret into Railway's `pod-backend` variables (`BACKUP_S3_ACCESS_KEY_ID`,
   `BACKUP_S3_SECRET_ACCESS_KEY`) directly, never through a chat or the repository;
4. creates a second key for restores, allowed to read and list (versions included) and not to write or delete, and
   keeps it with the restore identity, off the server.

Storj bills objects under 50 kB as 50 kB and keeps each object for at least 30 days. Small Pods make small objects,
so the bill counts about 50 kB per object; at 1,000 Pods that is a few GB, far below the $5 minimum. Check the first
run against a test bucket before the real one, with the same versioning and Object Lock settings: that Storj accepts
a locked put with its CRC32 checksum (single and multipart), keeps each object's lock, deletes it at its
`X-Amz-Meta-Object-Expires` date and not before, and that the write-only key can upload. All of this has been tested
only against a local S3 stub.

### Retention: the bucket's rules, not ours

The service never reads, deletes, overwrites or lists objects, so its key can be write-only and retention is the
bucket's (on Storj, which has no lifecycle rules, each object's own expiry; see above):

- lifecycle rules: delete objects under `<prefix>/daily/` 30 days after creation and under `<prefix>/weekly/` after
  84 days (12 weeks). A daily manifest points only to weekly copies at most 14 days older than itself, so those rules
  never remove an object a live manifest needs. Also abort incomplete multipart uploads after 1 day;
- Object Lock (the bucket must be created with it): set `BACKUP_OBJECT_LOCK_DAYS=30` and
  `BACKUP_OBJECT_LOCK_WEEKLY_DAYS=84`, and every object is sent with `x-amz-object-lock-mode: COMPLIANCE` and a
  retain-until date that many days ahead, so not even the bucket's owner can delete it early. Leave them unset until
  the bucket has Object Lock. A locked put always carries a CRC32 checksum (`x-amz-checksum-crc32`), whatever
  `BACKUP_S3_CHECKSUMS` says, since S3 refuses lock parameters without one.

Since a daily manifest can point to a weekly copy up to 14 days older than itself, weekly objects must be kept and
locked at least 14 days longer than daily ones: the service turns itself off, saying why, unless
`BACKUP_OBJECT_EXPIRE_WEEKLY_DAYS >= BACKUP_OBJECT_EXPIRE_DAYS + 14` and
`BACKUP_OBJECT_LOCK_WEEKLY_DAYS >= BACKUP_OBJECT_LOCK_DAYS + 14` whenever the daily value is set. A weekly value is never
taken from the daily one.

### Overwrites

Object Lock protects each stored version, not the key, and age does not say who encrypted an object (anyone with the
public keys can). So whoever holds the server's write key, for example someone who took over the server, could put
a new object, or a forged manifest, at an existing key; a locked bucket keeps the original as an older version, but
a plain read returns the newest. Three things limit this:

- the server's key is write-only, and restores use a separate read+list key held by the operator;
- `BACKUP_S3_CONDITIONAL_PUT=true` sends `If-None-Match: *` with every put (the single PUT and the completion of a
  multipart upload), so a service that supports it refuses any write to an existing key. Leave it off on Storj, which
  does not;
- the restore tool with `--s3` lists the versions of the manifest's key and of every object's key before reading it,
  and refuses a key with more than one version or a delete marker (exit code 1, naming the key). With
  `--allow-overwritten` it reads that key's oldest version instead, with a warning. It always reads the version it
  checked. A bucket without versioning cannot show overwrites, and neither can a local copy (`--objects-dir`): the
  tool warns, and the bucket should be versioned.

An account's deletion (`management.deleteAccount`) calls `backup.deleteDataset`, which only forgets the Pod's weekly
reference: copies already stored expire with these rules, so a deleted account's data stays in backups for up to
12 weeks. Say so in the privacy notice.

### Keys

The operator generates the age key pair offline (`age-keygen -o backup-identity.txt`, or `age-keygen -pq` for a
post-quantum key) and puts only the public key on the server. Keep two private keys, each recipient of every
object: the main restore key, kept offline (for example on paper and in a password manager outside Railway), and a
separate drill key used for staging restore drills. Staging and production use different buckets or prefixes, and
the server refuses an `AGE-SECRET-KEY-...` in `BACKUP_AGE_RECIPIENTS`. Changing the keys (or the endpoint, bucket,
prefix or weekly lock or expiry) changes the target fingerprint: the next run uploads everything instead of pointing
to weekly copies only the old keys can open, and every run after it builds on the new keys. Copies already stored
stay readable with the old private key until they expire, so keep it until then.

### Restoring

`pod-provider/backend/scripts/backup-restore.mts` restores, run by an operator from a checkout with the backend's
dependencies:

1. Read the bucket directly with `--s3` and the `BACKUP_S3_*` variables of the operator's read+list key (preferred:
   each key's versions are checked, see "Overwrites"), giving the manifest as `--manifest-key
   <prefix>/<class>/runs/<runId>/manifest.json.age`. Or copy the run (`<prefix>/<class>/runs/<runId>/`, plus
   `<prefix>/weekly/` for a daily run's unchanged objects) to a local folder, e.g. with `rclone copy`, and give
   `--objects-dir <folder>` and `--manifest <folder>/<key of manifest.json.age>`; the tool then warns that it cannot
   tell overwritten objects.
2. List it: `node scripts/backup-restore.mts --manifest-key <key> --identity backup-identity.txt --s3 --list`.
3. Restore one Pod (`--dataset alice`, and `--did did:plc:...` for its repository) or everything:
   `--oxigraph-url http://<oxigraph>:3030 --oxigraph-password-file <file> --files-dir <restore folder>`. Each
   object's SHA-256 is checked before it is decrypted and after; each dataset is created, loaded with
   `POST /<dataset>/data` and dumped again to compare its quad count and fingerprint with the backup. An existing
   non-empty dataset is refused unless `--replace`.
4. SQLite files, login keys and uploads are written under the restore folder (`atproto/`, `jwt/`, `uploads/`), each
   SQLite file checked with `PRAGMA integrity_check`. With the backend stopped, move them into `ATPROTO_REPO_DIR`,
   the JWT folder and `POD_UPLOADS_DIR`.

The identity is read from the file named on the command line only, never from the environment or the backend's
configuration.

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

## Invitation-only hosted staging (ordinary provider)

`SEMAPPS_PROVIDER_APPS` on `pod-backend` lists the apps this provider offers on its own Apps page, beside the public activitypods.org directory: comma-separated application URIs. On staging it is Paper's, `https://memory-api-staging-f6128817.up.railway.app/activitypods/app`. The page reads each app's name, picture and address from that document, so the app's server must answer it with CORS open to this provider.

On hosted staging the ordinary ActivityPods backend takes new accounts at `POST /auth/signup`, by invitation only. It counts as hosted staging only when `isHostedStagingProvider()` (`pod-provider/backend/utils/paper-release-mode.mts`) verifies, on every request: `NODE_ENV=production`, `PAPER_RELEASE_MODE=hosted-staging`, an owner-only `PAPER_STAGING_AUTHORIZATION_FILE` signed by the reviewed staging operator key and unexpired (at most seven days), matching `RAILWAY_PROJECT_ID`, `RAILWAY_ENVIRONMENT_ID`, `SEMAPPS_HOME_URL`, `SEMAPPS_FRONTEND_URL`, the public PLC directory and the staging handle domain (below), no `*_DISPOSABLE` variable or helper file variable, and no privileged variable other than the provider's own triplestore admin password. That password (`SEMAPPS_JENA_PASSWORD` or `SEMAPPS_TRIPLESTORE_PASSWORD`) is what the provider uses to create each Pod's dataset; when it is set, `SEMAPPS_SPARQL_ENDPOINT` / `SEMAPPS_TRIPLESTORE_URL` must be the authorization's triplestore. The Oxigraph mirror (`SEMAPPS_TRIPLESTORE_MIRROR_URL` and `SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD`, set together) is allowed beside that password when its URL is another private Railway service (`http://<service>.railway.internal:<port>/`, not the signed store); the mirror copies every Pod the provider creates. PostgreSQL, issuer and dataset-admin credentials still refuse. When the check passes, these open together and nothing else: the invitation-only `/auth/signup` gate in `services/core/auth.mts`, NodeInfo `openRegistrations` with `metadata.invitationRequired: true` (`services/nodeinfo.mts`, recomputed per request), the ATProto provisioning lock (`atprotoProvisioningReleased()` in `services/core/atproto-provisioning.mts`) and the operator-only retirement of staging DIDs (below). Every other production deployment keeps all of them closed.

### Public PLC directory

Hosted staging registers its did:plc identities in the public directory, `https://plc.directory`, and nowhere else. The signed authorization's `origins.plc` must be exactly `https://plc.directory`, and `APODS_ATPROTO_PLC_DIRECTORY_URL` (and `ATPROTO_PLC_DIRECTORY_URL`, if set) must be unset (the default is the public directory) or exactly `https://plc.directory`. Any other origin, a Railway-hosted PLC or a local sandbox included, makes the provider check fail, which closes signup and the ATProto lock. These identities are real and public: retire them before a staging wipe (below).

### Staging handles and wildcard DNS

Handles live under one staging handle domain, a subdomain of a domain the owner controls (for example `staging.example.org`): at least three labels, no reserved or special-use TLD (`.test`, `.example`, `.invalid`, `.localhost`, `.local`, `.internal`, `.alt`, `.arpa`, `.onion`), and not a Railway, Bluesky or PLC name (`*.up.railway.app` cannot carry wildcard DNS). The signed authorization names it as `origins.handleDomain`, and `APODS_ATPROTO_HANDLE_DOMAIN` must equal it exactly. Each account's handle is one label under it (`alice.staging.example.org`); provisioning refuses any other handle on hosted staging.

The owner must add wildcard DNS for it: `*.<handle domain>` as a CNAME to the backend's public domain (`pod-backend-…up.railway.app`), and add the wildcard as a custom domain on the Railway backend service so TLS covers it. Remote PDSes and AppViews then resolve each handle at `https://<handle>/.well-known/atproto-did`, which the backend answers from the `Host` header (`services/core/atproto-well-known.service.mts`). Check one after the first signup: `curl https://alice.<handle domain>/.well-known/atproto-did` prints the DID.

### Invitation codes

`/auth/signup` on hosted staging requires `invitationCode`: a valid, unexpired, unrevoked invitation with a use left. The owner creates invitations in the provider dashboard, Provider → Invitations (`/settings/provider/invitations`; only the WebIDs listed in the backend's `PROVIDER_ACTORS` can open it): Generate, optionally with a note, an expiry and a maximum number of uses (blank means one account), then copy the token and give it to the person, who pastes it into the sign-up form's Invitation code field. The form shows that field when NodeInfo says `invitationRequired`. Revoking an invitation there stops it at once.

The first invitation, before any provider account exists (for example right after a wipe), comes from the operator's shell on the `pod-backend` service: `node scripts/staging/create-staging-invitation.mjs [--max-uses N] [--expires-at <ISO 8601>] [--note <text>]` prints one code on stdout. Like the retirement it joins the provider's cluster and is refused anywhere but on the verified hosted-staging provider and as anything but a top-level operator call. The owner signs up with that code, adds the new account's WebID to `PROVIDER_ACTORS`, and creates the rest in the dashboard.

Each use is reserved atomically in Redis (`SEMAPPS_REDIS_CACHE_URL`, `utils/provider-invitations.mts`) before the account is created: two signups racing for the last use never both pass. The use is counted once the account exists (also when a failed signup is kept for identity reconciliation) and freed when the signup leaves no account behind. If the backend stops mid-signup, that use stays reserved: generate a new invitation. Codes are bearer credentials: they are never logged, never stored in Redis (keys name the invitation's id) and never become account data. Outside hosted staging nothing changes: no invitation is asked for.

### Signing the provider authorization

The operator signs the ordinary provider's authorization offline with `pod-provider/backend/scripts/sign-staging-authorization.cjs sign` (see its header): `--project`, `--environment`, `--provider`, `--frontend`, `--callback`, `--handle-domain <staging handle domain>`, `--pg-host`, `--pg-database`, `--fuseki`, optionally `--pg-ca-sha256` and `--days` (1 to 7). `origins.plc` is always `https://plc.directory`; `--plc`, if given, must be exactly that. The signer verifies the result with the provider's own check before printing it. A document signed before this change (Railway PLC, no handle domain) is refused by the provider: sign a new one. `sign-candidate` keeps the old document for the non-activated candidate paths and as the provider base of `sign-peer`; the ordinary provider never accepts it.

### Retiring staging DIDs before a wipe

Before wiping the staging stores, the operator retires every did:plc the provider hosts, from a shell with the provider's environment (for example `railway run` or `railway ssh` on the `pod-backend` service), while the provider runs:

```
node scripts/staging/retire-staging-dids.mjs            # dry run (the default): lists what would be retired
node scripts/staging/retire-staging-dids.mjs --confirm  # submits a tombstone for each
```

The script joins the provider's Moleculer cluster (`SEMAPPS_REDIS_TRANSPORTER_URL`, and `SEMAPPS_MOLECULER_NAMESPACE` when set) and calls `atproto-staging-did-retirement.run`. For each hosted did:plc it reads the directory's audit log and submits `{ type: 'plc_tombstone', prev: <CID of the latest operation>, sig }`, signed with the provider's own rotation key by `signing.signAtprotoPlcTombstone` and submitted and read back by the PLC submitter. A tombstone cannot be undone: the DID stops resolving for good. DIDs whose latest operation the provider key can no longer sign (a key of the user's moved them) are skipped and listed under `skipped`; DIDs already tombstoned are listed under `alreadyRetired`. The run is refused unless the provider is the verified hosted-staging provider, and only as a top-level operator call: neither action is published to the API gateway, and the signer signs a tombstone only for the retirement action. The user-facing PLC flow has no tombstone. The report is JSON on stdout (DIDs, WebIDs and operation CIDs only); the exit status is non-zero when a DID failed or is still pending, so run it again until it is zero.

`isHostedStaging()` is unchanged and still means "verified hosted staging with no storage or issuer credential in this process". The candidate paths that read it (the app-driven `POST /api/accounts/create` coordinator path, browser enrollment, the Postgres repository experiment and the native storage candidates) stay non-activated on the ordinary provider, because it holds the triplestore password. Its provider-capabilities document keeps advertising `provider.account.provisioning` as disabled.

The deploy smoke test checks the advertisement: `EXPECT_SIGNUP=open` requires NodeInfo `openRegistrations: true` (on hosted staging it also carries `metadata.invitationRequired: true`), `EXPECT_SIGNUP=closed` requires `false`, and both require the account-provisioning capability to stay disabled and fail-closed (`scripts/deploy/smoke-pod-provider.mjs`). `REQUIRE_CLOSED_SIGNUP=true` is the older spelling of `EXPECT_SIGNUP=closed`. `pod-provider-delivery.yml` passes `expected_signup: open` to staging deployments of the hosted integration branch and `expected_signup: closed` to production. For a manual check after a hosted staging deployment: `EXPECT_SIGNUP=open POD_BASE_URL=https://pod-backend-staging-ab77a5f7.up.railway.app node scripts/deploy/smoke-pod-provider.mjs`. This is read-only: it reads the advertisement and creates no account.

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
