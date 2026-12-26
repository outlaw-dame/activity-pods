# Pod SPARQL access control

Status: application queries are fixed, and Fuseki's admin credential and port exposure are hardened, in this change. The Fuseki upgrade and the items listed under "Not changed yet" are proposals.

## What was wrong

### 1. Applications' SPARQL queries ran as `system`

`middlewares/app-control.mts` let a registered application holding `apods:QuerySparqlEndpoint` (shown to users as "Search on my data") query `/{user}/sparql`. To get past the SemApps endpoint's owner-only check, the middleware set `ctx.meta.webId` to the Pod owner, with the comment *"Temporarily disable WAC permissions check on public SPARQL endpoint to see how it impacts performances"*. The WebACL middleware then turns a Pod owner's triplestore call into a `system` call. The application's query therefore ran unfiltered over the whole Pod dataset.

### 2. Fuseki enforces no WebACL on Pod datasets

`dataset-provisioning.ensureSecureDataset` creates every Pod dataset through the Fuseki admin form (`dbName`, `dbType=tdb2`). Despite its name, that is a plain TDB2 dataset, not SemApps' secured assembler, so Fuseki ignores the `X-SemappsUser` header. It also writes a marker into the WebACL graph, which makes `triplestore.dataset.isSecure` report the dataset as secure.

So access control exists only in the Node backend (the WebACL middleware on `ldp.*` actions). Any query that reaches a Pod dataset under a non-owner identity is answered in full.

### 3. Unregistered Solid-OIDC clients

A Solid-OIDC token sets `ctx.meta.webId` to the client (`azp`) and `ctx.meta.impersonatedUser` to the user. The SemApps endpoint accepts a query when `impersonatedUser` is the Pod owner. For a client that is not a registered application, `app-control.mts` passed the call through without any check, and the query reached the plain dataset as the client: again unfiltered. Whether a token can be obtained for a client the owner never registered was not tested. A token held by an application after it was uninstalled is one plausible route.

## Reproductions

| Finding | How | Result before the fix |
|---|---|---|
| 1 | Real `app-control.mts` and SemApps 1.1.4 `sparqlEndpoint.query` and `WebAclMiddleware`, with stubbed services | Triplestore called with `webId: "system"` for an app with the right |
| 2 | `scripts/proof-sparql-access-enforcement.js` against `semapps/jena-fuseki-webacl` (Fuseki 3.17.0) | Plain dataset gave an app the private key row and all 3 WebACL rows. A secured-assembler control dataset hid the key, showed the granted event and denied the WebACL graph |
| 3 | Same harness as 1, client WebID with `impersonatedUser` = owner | Triplestore called as the unregistered client, which a plain dataset does not filter |

What an affected application could read: everything in the Pod's default graph and named graphs. That includes the `/key` container. SemApps `KeysService` stores private keys there as `sec:privateKeyPem`: the ActivityPub RSA/Ed25519 keys and, through `keys.generateSecp256k1Key`, the ATProto signing and rotation keys.

Run the Fuseki proof against a disposable Fuseki only:

```
docker run -d --name fuseki-proof -p 127.0.0.1:3399:3030 -e ADMIN_PASSWORD=proof-admin semapps/jena-fuseki-webacl
FUSEKI_URL=http://127.0.0.1:3399/ FUSEKI_ADMIN_PASSWORD=proof-admin node pod-provider/backend/scripts/proof-sparql-access-enforcement.js
```

## The fix

`sparqlEndpoint.query` now accepts:

- **the Pod owner**, unchanged: the owner may read everything, so the query still goes to Fuseki;
- **a registered application holding `apods:QuerySparqlEndpoint`**, through the sandbox below;
- **nobody else.** Anonymous callers, `system`, other users and Solid-OIDC clients that are not registered applications get 403 before any query runs.

The application's query never reaches the Pod dataset. `services/utils/app-sparql-sandbox.mts`:

1. takes the containers the application holds an `acl:Read` data authorization for in this Pod;
2. keeps their local resources that WebACL lets the application read. When the container's default ACL names the application with `acl:Read`, one ASK covers all its resources, because SemApps WebACL inheritance is additive. Otherwise each resource goes through `webacl.resource.hasRights` as the application;
3. copies those resources' default-graph triples and blank-node trees, the shape `ldp.resource.get` returns, plus `ldp:contains` for readable resources only;
4. runs the query over that copy with Oxigraph (MIT OR Apache-2.0) in a worker thread, with a timeout and a heap cap.

Consequences:

- Results can only contain data the application could already GET over LDP. Private keys, the WebACL graph, other applications' data and remote/mirrored resources are out of scope.
- `SERVICE` (no outbound requests from the backend) and updates are refused.
- Response shapes match what `@semapps/triplestore` returns to the owner: bindings as RDF/JS term JSON, ASK as a boolean, CONSTRUCT as Turtle, N-Triples or JSON-LD.
- CSV, TSV and XML results are refused for applications (406).
- Anything over a limit is refused, never truncated.

Settings (all optional; an invalid value fails at the first query):

| Variable | Default | Meaning |
|---|---|---|
| `APODS_APP_SPARQL_MODE` | `filtered` | `filtered`, or `deny` to refuse every application query. There is no unfiltered mode. |
| `APODS_APP_SPARQL_MAX_RESOURCES` | 5000 | Readable resources one query may cover (413 above) |
| `APODS_APP_SPARQL_MAX_TRIPLES` | 500000 | Triples copied into the sandbox (413 above) |
| `APODS_APP_SPARQL_MAX_QUERY_BYTES` | 65536 | Query size |
| `APODS_APP_SPARQL_MAX_RESULT_ROWS` | 10000 | SELECT rows |
| `APODS_APP_SPARQL_MAX_RESULT_BYTES` | 16 MiB | Serialized result |
| `APODS_APP_SPARQL_TIMEOUT_MS` | 10000 | Worker wall clock (503 above) |
| `APODS_APP_SPARQL_WORKER_HEAP_MB` | 256 | Worker heap cap |
| `APODS_APP_SPARQL_WORKER_WASM_MB` | 512 | Cap on the query engine's own memory. Oxigraph allocates in WebAssembly memory, outside the worker heap; its module is compiled with this maximum, so a query that needs more stops with 503 `SPARQL_MEMORY_LIMIT` instead of growing towards 4 GB. 500,000 triples take about 240 MB. |
| `APODS_APP_SPARQL_ACL_CONCURRENCY` | 8 | Parallel per-resource WebACL checks |
| `APODS_APP_SPARQL_FETCH_CHUNK` | 200 | Resources per copy query |

Cost: each application query copies the readable data first, so its cost grows with the size of the application's grants, not with the query. That is the price of guaranteeing the result. A per-application cache of the copied data, invalidated on writes to the granted containers, is the natural next step if this endpoint becomes hot.

Tests: `tests/app-sparql-access.test.ts` covers access decisions, scope, result shapes, refused query forms, limits and the timeout. Its fixture is a real Oxigraph store answering the sandbox's real queries. The sandbox was also run against Fuseki 3.17.0 with a plain TDB2 dataset, including one resource per copy chunk to check blank-node scoping.

## Collections

`middlewares/collection-read-access.mts` checks the reader's WebACL read right before a collection (or a page or view of it) is served, by the rules used for any other resource: `system` and the Pod owner may read it; anyone else, applications included, needs the read right on it or through its container, or a capability for it. Other readers get 403. So a collection meant to be public must be created with anonymous read; `permissions: {}` makes it private.

Existing Pods can hold public collections that were stored without any rights, such as the `replies` of posts with a reply policy. After deploying, run this once from the backend's REPL. It gives anonymous read to the public kinds (inbox, outbox, followers, following, likes, shares, replies, context, featured, key packages) that have no authorization at all and sit at their usual address under one of the Pod's own actors or posts (`<post>/replies`), and leaves every other collection alone:

```
call repair.addMissingCollectionRights --username *
```

It skips deleted accounts. A Pod that fails is logged and the rest are still repaired; the last line logged says how many failed, and the command can be run again safely.

Tests: `tests/collection-read-access.test.js`.

## Jena text search

No Pod or Fuseki configuration in this repository enables jena-text. `tests/jena-text-guard.test.ts` fails if one is added. Lucene hits are not filtered by WebACL in either dataset type, so full-text search must go through the sandbox or an external index that filters by grants.

## Fuseki network exposure

Before this change:

- `docker-compose.yml` published Fuseki on `127.0.0.1:3030` only, and Traefik has `exposedByDefault: false`. Every path except `/`, `/$/ping` and `/$/status` required the admin password (the image's `shiro.ini`).
- `/$/status` was anonymous and listed every dataset, which means every Pod username, to anything that could reach the port.
- `docker-compose-test.yml` published Fuseki on all interfaces (`3040`) with password `admin`, plus Redis, the backend, Arena and Mailcatcher. `docker-compose-adsp-p2-horizontal.yml` published three backend replicas on all interfaces.
- The admin password is the only credential. Anyone holding it can send `X-SemappsUser: system` and read every Pod.

Changed here:

1. **`docker/fuseki/hardened-entrypoint.sh`**, used by `docker-compose.yml`, runs before the image's own entrypoint.
   - It rewrites `shiro.ini` (mode 600) on every start, so existing volumes are fixed too.
   - Only `/$/ping` (health check) and `/` (static UI shell) stay anonymous. `/$/status`, `/$/server`, `/$/datasets` and every dataset need the admin password.
   - It refuses to start (exit 64) when `ADMIN_PASSWORD` is missing, shorter than 16 characters, or contains anything other than `A-Z a-z 0-9 . _ ~ + / = -`. That stops the image from generating a password and printing it to the logs, and stops commas or spaces from silently changing the Shiro credential.
   - It removes the password from the environment before handing over, so the image's `sed` rewrite never runs.
   - Checked on the real image: start with no, weak and comma passwords; a fresh volume; and an existing volume created by the stock entrypoint (data kept, old password and anonymous status both refused afterwards); plus `docker compose up` with the health check reporting healthy.
2. **Loopback only**: every port in `docker-compose-test.yml` and `docker-compose-adsp-p2-horizontal.yml` now binds to `127.0.0.1`. CI and local tools reach them through localhost as before.
3. **`tests/fuseki-exposure-guard.test.ts`** fails if any compose file publishes a port on a public interface (other than Traefik's 80/443). It also fails if production Fuseki loses the hardened entrypoint or the required password, and it runs the entrypoint against a stub to check every refusal and the generated `shiro.ini`.

Deploy-time changes:

- `SEMAPPS_JENA_PASSWORD` was already required. It must now be **at least 16 characters from `A-Z a-z 0-9 . _ ~ + / = -`** (e.g. `openssl rand -base64 32`). A deployment with a shorter or differently-shaped password will not start Fuseki until the password is rotated. Rotate it in the deployment secrets, then restart Fuseki and the backend together, since the backend uses the same value.
- The compose file now mounts `./docker/fuseki/hardened-entrypoint.sh`, so deploy from a full checkout, as is already needed for `./docker/traefik`.
- Anything that polled `/$/status` anonymously must use `/$/ping` or send the admin credential.

Not changed yet:

- **The test password.** The disposable test Fuseki still uses `admin`, now on loopback only. 22 workflows and about 15 proof scripts (including `scripts/fuseki-bootstrap.sh`) default to it, and PR #328 adds more references in the same compose files. Switching to a per-run generated secret is best done right after #328 merges, so the benchmark runs on that branch aren't disturbed.
- **An internal network:** run the backend in the compose project and put Fuseki on an `internal: true` network shared only with the backend, then stop publishing 3030 at all.
- **A non-admin Fuseki user** for the backend's queries and updates, keeping the admin user for `$/datasets` only. This needs a backend configuration change, because the backend uses one credential for both.

## Fuseki version and upgrade path

- Image: `semapps/jena-fuseki-webacl` with no tag (`latest`, rebuilt 2026-10-13). It runs **Fuseki 3.17.0** (built 2020-11-25) on **Corretto Java 8** (1.8.0_504) and Alpine 3.24.2. Extra jars: `jena-permissions-3.17.0.jar` and `semapps-jena-permissions-1.0.0.jar` (SemApps' Shiro WebACL evaluator).
- Pod datasets do not use that evaluator, as shown above. So for Pods, the jena-permissions module that Jena 6.0 retired (noted in `docs/activitypods-atproto-protected-rdf-attested-ack.md`) is not actually a blocker: nothing in the Pod path depends on it.
- Path:
  1. Pin the current image by digest now (`sha256:e6098e796b8594353bd157ec9017976d65538e542884d3287390197208076561` was pulled for this work) so it cannot change underneath deployments.
  2. Prove on a disposable copy that a stock Fuseki release serves backups of the Pod datasets. Jena 6 requires Java 21 and advises reloading data that used `xsd:decimal`, so plan on backup-and-reload (`$/backup`, N-Quads) rather than reusing TDB2 directories from 3.17.
  3. Move authentication to what current Fuseki offers. Fuseki Main supports basic/digest auth from a password file and `fuseki:allowedUsers` per server, dataset and endpoint ([Data Access Control for Fuseki](https://jena.apache.org/documentation/fuseki2/fuseki-data-access-control.html)). Shiro's status in Jena 6 is still to be confirmed ([Evolving Fuseki, apache/jena#2775](https://github.com/apache/jena/issues/2775)).
  4. Do not rely on `jena-fuseki-access` for Pod privacy. It filters by named graph and only for read-only datasets, which does not fit per-resource WebACL. Access control stays in the backend, as above.
