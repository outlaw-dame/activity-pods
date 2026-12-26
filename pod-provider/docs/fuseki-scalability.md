# Fuseki / TDB2 scalability operations

ActivityPods stores Pod and provider RDF through Fuseki. The provider bootstrap script creates persistent datasets as TDB2. Keep TDB2 as the default unless a separately tested storage migration says otherwise.

This guide does not change ActivityPub delivery semantics, APDM recipient planning, or local-delivery concurrency. It covers the storage runtime only.

## Heap tuning

The SemApps Fuseki image accepts `JVM_ARGS` and documents a 1200 MiB default heap. ActivityPods preserves that default and exposes it through `FUSEKI_JVM_ARGS` in Compose.

Example:

```sh
FUSEKI_JVM_ARGS='-Xmx2g' docker compose up -d fuseki
```

Do not automatically allocate all host memory to the Java heap. TDB2 depends heavily on operating-system file cache for its indexes, so excessive heap can compete with storage cache. Tune from observed JVM, request-latency, disk, and host-memory data.

## Query response buffer (off-heap memory)

Fuseki 3.17's own Jetty setup gives every response a 5 MB output buffer. Jetty only pools buffers up to 64 KB, so each SELECT or ASK allocates a fresh 5 MB direct (off-heap) buffer that only a garbage collection frees. SemApps sends every query as `POST application/sparql-query`, so this grows with query volume, not with Pods. On Java 8 the default direct-memory ceiling equals `-Xmx`, so up to about one heap's worth can pile up before a collection is forced. Upstream fixed it in Jena 6.3.0 (apache/jena#4084).

Compose starts Fuseki with `--jetty-config=/fuseki-jetty/jetty-small-output-buffer.xml` (`fuseki/jetty-small-output-buffer.xml`): one connector on 3030 with a 32 KB output buffer, otherwise the same settings `fuseki-server` uses. Measured with 300 Pods, a 1.2 GB heap and 10,000 SemApps-style SELECTs:

| Setting | Time | Full GCs | Off-heap left after |
| --- | --- | --- | --- |
| Built-in 5 MB buffer | 35.8 s | 47 | 312 MB |
| `-XX:MaxDirectMemorySize=256m` alone | 50.2 s | 200 | 187 MB |
| 32 KB buffer | 23.8 s | 0 | 7 MB |

A direct-memory cap alone is not a fix: each time the cap is reached Java runs a full collection. It is fine as a backstop next to the 32 KB buffer. Never combine a cap with `-XX:+DisableExplicitGC`, which turns a reached cap into an `OutOfMemoryError`.

With a 32 KB buffer, a response larger than 32 KB starts streaming before the query finishes, so a query that fails midway cannot change the status already sent. Pod responses are small. `scripts/fuseki-runtime-test.sh` checks that large responses arrive whole and bad queries still get HTTP 400.

## Open files and memory maps

Each TDB2 Pod dataset keeps 43 files open while Fuseki runs, and Fuseki 3.17 opens every configured dataset at start (measured). Compose sets `ulimits: nofile` to `FUSEKI_NOFILE` (default 1,048,576, enough for about 24,000 Pods). Without it the host's Docker default applies: containerd 2.x gives 1,024 soft. The Docker daemon must allow that hard limit; if a host allows less, set `FUSEKI_NOFILE` to its maximum.

TDB2 also memory-maps its index files: about 9 maps per Pod that has been read since start (measured: 2,636 maps at 300 Pods). Linux's default `vm.max_map_count` is 65,530, so a host serving more than roughly 7,000 active Pods from one Fuseki needs it raised on the host (`sysctl vm.max_map_count=262144`). This is inferred from the per-Pod count, not tested at that scale.

## Health and observability

Use Fuseki's low-cost `/$/ping` administrative endpoint for health rather than an application SPARQL query. Current Apache Fuseki also exposes request statistics at `/$/stats` and, in versions that support it, metrics at `/$/metrics`.

Track query/update latency, HTTP failures, JVM heap and GC pressure, container RSS, host memory pressure, disk latency/free space, `/fuseki` growth, and application-side counts of triplestore and Fuseki requests.

A high request count caused by an application full scan should be fixed at the query/call site before adding hardware.

## Query shape

TDB2 has multiple triple/quad indexes. Exact lookups should lead with the most selective bound predicate/object pattern rather than a broad class pattern on fresh datasets without statistics.

Do not mistake `LIMIT` for bounded execution. A query that must sort or materialize the full matching population before applying `LIMIT` remains population-scale inside Fuseki.

## Compaction

TDB2 is copy-on-write and never reuses a block: every write transaction copies the index blocks it changes, and the old blocks stay on disk until the database is compacted. Pods receive many small writes (deliveries, ACLs, cache updates), so a Pod's disk use follows its write count, not its data size.

Measured on `semapps/jena-fuseki-webacl` (Fuseki 3.17, Java 8) with 1,500-triple Pods and writes of one default-graph triple plus one WebACL triple:

| Pod state | Disk per Pod |
| --- | --- |
| Fresh (one load transaction) | ~0.6 MB |
| After 200 small write transactions | ~36 MB (~180 KB per transaction) |
| After compaction | ~0.7 MB |

Compaction copies the live data into a new `Data-NNNN` generation. On Fuseki 3.17 the online `POST /$/compact/{name}` works (writers to that dataset wait about 0.15 s per small Pod, readers continue, compactions run one at a time JVM-wide), but it does not free disk: 3.17 keeps the old generation's files open (and doubles that dataset's open files) until the JVM exits, and it has no `deleteOld` option. Deleting the old directory while Fuseki runs frees nothing until a restart.

So the provider compose compacts at start, while Fuseki is stopped (`docker/fuseki/compact-on-start.sh`, wired through `docker/fuseki/entrypoint-with-compaction.sh`):

1. Databases whose current generation is at least `FUSEKI_COMPACT_MIN_MB` (default 8) are compacted in one JVM (Nashorn from the image), largest first, at most `FUSEKI_COMPACT_MAX_DATABASES` per start (default 0 = all).
2. A ledger records `START` before and `DONE` with quad counts after each database (`FAIL` if it throws). The old generation is deleted only when both counts are present and equal and the new generation exists.
3. Every other outcome rolls back to the original: a `START` with nothing after it (crash or kill mid-copy), a `FAIL`, or a `DONE` whose counts differ or are missing all remove every generation newer than the one recorded at `START`. Fuseki opens the highest `Data-NNNN`, so it never starts on a partial or unverified copy.
4. This recovery runs on every start, also with `FUSEKI_COMPACT_ON_START=false`, and the ledger is kept until it has been applied in full.
5. Any compaction failure leaves the data as it was and Fuseki starts normally. The one exception: if an unverified copy cannot be rolled back (for example the recorded original is missing), the container exits with code 3 instead of serving it, and the ledger stays in `/fuseki/compaction/` for an operator.

Cost: Fuseki is unavailable while it compacts, about 0.15 s per grown Pod (measured: 100 Pods in 15 s). Reclaiming disk therefore means a planned Fuseki restart, for example in a quiet window (`docker compose restart fuseki`). Use `FUSEKI_COMPACT_MAX_DATABASES` to cap the pause; the largest Pods go first. Set `FUSEKI_COMPACT_ON_START=false` to turn it off.

Test and measure: `scripts/fuseki-compaction-test.sh` (workflow `Fuseki compaction at start`) checks roll-back of killed, failed and mismatched copies with compaction switched off, identical quads per Pod, one generation per database, reclaimed disk and working writes. `backend/tests/fuseki-compaction-recovery.test.ts` covers the ledger cases without Docker.

Newer Jena releases make the online path sufficient: later Fuseki versions accept `deleteOld=true` on `/$/compact` (JENA-2096), and the Jena 6 release notes add releasing database files promptly on deletion, including after compaction (apache/jena#3240). After such an upgrade, compaction can run online without a restart.

## Hosted capacity incidents and maintenance gates

Papel staging incident, 2026-12-14: the existing Railway Fuseki service was online on the raw pinned SemApps image, mounted at /fuseki, but the dedicated volume metric showed 928,038,912 bytes used of 1,002,438,656 bytes (92.58%). Four-hour growth was approximately 119 MB. The live startup command did not invoke the repository compaction wrapper. This is evidence of a deployment/configuration gap, not proof that every allocated block is TDB2 historical state.

Immediate operator action: use Railway Live Resize on the existing volume (5 GB recommended for this incident). Never replace or detach it, lower the alert threshold to hide the condition, or run a second JVM against active datasets. Railway paid-plan live resize normally preserves the service and volume; confirm the volume identity, increased capacity and serving health. The connected integration did not expose resize. A Railway protective backup was requested separately; a completed filesystem backup is not by itself a restored, application-consistent recovery qualification.

Before a compaction rollout: inventory allocated usage by dataset generations, backup files and other files without exporting RDF or private identifiers; verify the exact deployed image; establish backup and restore evidence; quiesce writes; confirm sufficient free copy space; qualify the wrapper and maintenance image against disposable data using the same pinned base; then perform an approved bounded maintenance restart and check RDF graph/content parity and representative reads/writes. Do not enable compaction on the raw production image or blindly delete a Data-NNNN directory. The startup compactor now requires an available-space reserve (FUSEKI_COMPACT_RESERVE_MB, default 256 MiB, minimum 128) and rechecks a conservative budget of twice the allocated current-generation size of the next batch plus that reserve. It skips new copies when headroom cannot be established. This is a conservative preflight, not a guarantee of allocation or a replacement for verified recovery. Existing interrupted-ledger recovery still precedes new copy selection.

References: https://docs.railway.com/volumes ; https://jena.apache.org/documentation/tdb2/tdb2_admin.html .

## Query and update timeouts

Apache Fuseki supports `arq:queryTimeout` and `arq:updateTimeout` in server, dataset, or endpoint configuration. ActivityPods does not inject those settings blindly here because datasets are dynamically created and the SemApps image carries custom WebACL behavior. A timeout rollout must prove dynamic TDB2 creation, WebACL enforcement, normal Pod writes, and long-but-valid maintenance operations first.

## Version migrations

Do not opportunistically jump Jena major versions while measuring APDM. The SemApps image is a customized Fuseki distribution, and Apache Jena major releases can include Java/runtime, module, and store migration considerations. Treat a Fuseki/Jena upgrade as a dedicated compatibility and data-migration PR with backup/restore and authorization tests.

## Scaling priority

1. Remove population-wide application scans and unnecessary repeated Fuseki calls.
2. Verify selective query plans and bounded result production.
3. Observe request, JVM, disk, and host-memory pressure.
4. Tune `FUSEKI_JVM_ARGS` for the actual host while retaining OS file cache.
5. Compact TDB2 when storage growth warrants it: on Fuseki 3.17, by restarting Fuseki with compaction at start (see Compaction).
6. Only then consider a separately tested Fuseki/Jena image migration or larger deployment topology.
