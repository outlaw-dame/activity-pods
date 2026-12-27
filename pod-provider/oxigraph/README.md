# Our Oxigraph image

The primary triplestore for Papel staging, built from upstream ActivityPods' Oxigraph server at a pinned commit, with
our patches. CI builds it, checks it and, on master, publishes it as `ghcr.io/outlaw-dame/activitypods-oxigraph`;
deployments use it by digest.

- `source.env`: the upstream repository and commit, and the RocksDB crate the reopen patch changes, with its checksum.
- `patches/0001-fast-reopen.patch`: cheap reopening of a Pod that isn't open (one file-opening thread, no read-back of
  RocksDB's options file, read-only reopen for reads, flush before close, one shared block cache), and
  `QUERY_TIMEOUT` on one timer thread instead of a sleeping thread per query, which crashed the upstream server under
  load. Measured in research PR #358: 2.6-2.9 times the requests per second of upstream at 2,000-5,000 active Pods.
- `patches/0002-require-admin-password.patch`: the server refuses to start without `ADMIN_PASSWORD`, or with one
  shorter than 16 characters (upstream then serves every endpoint without authentication), and compares the password
  in constant time.
- `patches/0003-many-small-stores.patch`: RocksDB settings for many small stores in one process, none of which
  changes the on-disk format (each has an environment variable to turn it back):
  - one shared error logger instead of a LOG file per Pod (`ROCKSDB_SHARED_LOG`, `ROCKSDB_LOG_LEVEL`);
  - LZ4 on every level, where Oxigraph's tuning left levels 0 and 1, all a Pod uses, uncompressed
    (`ROCKSDB_COMPRESS_ALL_LEVELS`);
  - at most 2 memtables per column family instead of 6 (`ROCKSDB_MAX_WRITE_BUFFERS`);
  - 16 KiB file write buffers (`ROCKSDB_WRITABLE_FILE_BUFFER`) and 4 table-cache shards per store
    (`ROCKSDB_TABLE_CACHE_SHARD_BITS`);
  - the string-dictionary column family keeps its bloom filter and hash index but uses the shared block cache instead
    of its own 128 MiB cache per store (`ROCKSDB_POINT_LOOKUP_SHARED_CACHE`), without a memtable bloom
    (`ROCKSDB_MEMTABLE_BLOOM_RATIO`);
  - in RocksDB itself, 8 and 16 lock stripes instead of 128 for each column family's blob and table caches;
  - optional: bloom filters on every table (`ROCKSDB_BLOOM_BITS`) and one memtable budget for all stores
    (`WRITE_BUFFER_MANAGER_SIZE`, bytes).
- `patches/0004-atomic-dataset-publication.patch`: a new dataset is initialized in a hidden scratch directory and
  renamed into place (see "Crash-consistent dataset publication" below).
- `patches/0005-backup-completion-line.patch`: `GET /<dataset>/data?backup=1` dumps the whole dataset as N-Quads
  from one snapshot and ends with `# complete quads=<n>` only once every quad was written. Upstream's response ends
  normally even when a dump fails half-way, so without this line a truncated backup looked complete. Other formats
  or a single graph with `backup=1` are refused (400); without `backup=1` nothing changes. The line is an N-Quads
  comment, so the dump loads back as it is. The backend's backup service (`backend/services/backup.service.mts`)
  refuses any dump without it. A backup dump opens the dataset writable (with the read-only reopen of patch 0001, a
  plain GET opens it read-only), so a write arriving during the nightly dump does not wait up to 60 s for the
  read-only instance to be upgraded.
- `patches/0006-dataset-sizes.patch`: `GET /$/sizes` answers the bytes each dataset takes on the disk, from the file
  system alone (no store is opened), for the provider's Storage card (`backend/utils/usage-sources.mts`).
- `prepare-source.sh DIR`: fetches the pinned source, vendors and checks the crate, applies the patches. Then
  `docker build DIR`.
- `smoke-test.sh IMAGE`: what CI checks before publishing.
- `compat-test.sh OLD_IMAGE NEW_IMAGE`: checks a new build reads every triple an older build wrote, and that the older
  build reads what the new one wrote (a rollback). CI runs it against the last published image (`COMPAT_BASELINE` in
  the workflow).

Run it with an open-file limit of 1,048,576 (`--ulimit nofile=1048576:1048576`): each open Pod holds about 30 files.
`MAX_OPEN_DATASETS` (how many Pods stay open, about 1.5 MB of memory each) and a container memory limit are set when it
is deployed.

To upgrade upstream: change the commit in `source.env`, rebase the patches on it and let CI run the smoke test and the
backend proofs (`.github/workflows/triplestore-both-stores.yml`) on the result.

`pod-provider/docker-compose.yml` starts the pinned `oxigraph` service by default, on `127.0.0.1:3030`; it is the
default store. Legacy Fuseki starts only with `docker compose --profile fuseki`, on `127.0.0.1:3031`, for existing
Fuseki installations and the compatibility tests. From `pod-provider`:

```sh
docker compose up -d
./scripts/fuseki-bootstrap.sh   # creates the settings dataset; Oxigraph takes the same admin API
```

The `redis` service name is retained for compatibility but runs Valkey. Point the backend's effective
`SEMAPPS_TRIPLESTORE_URL` (or `SEMAPPS_SPARQL_ENDPOINT`, not conflicting values) at `http://localhost:3030/` when the
backend runs on the host, or `http://oxigraph:3030/` on the Compose network, with the same secret as the container.
Leave `SEMAPPS_TRIPLESTORE_MIRROR_URL` unset or empty. TripleAdmin (`--profile admin`) now points at Oxigraph.

An existing installation whose Pods are in Fuseki must not simply restart on this file: the default store would be a
new, empty Oxigraph. Either keep Fuseki (`--profile fuseki`, backend pointed at port 3031) or move the Pods with the
triplestore mirror (`docs/deploy/staging-and-production.md`, "Moving Pods between stores"), which copies every Pod,
compares the copies quad for quad and only then lets you switch.

After a new image is published, update the digest from the workflow's job summary.

### Crash-consistent dataset publication

New dataset creation initializes and flushes a hidden per-name scratch directory before renaming it into the dataset namespace and syncing the parent. Retrying may discard only unpublished scratch data, which could not have accepted acknowledged dataset writes. This assumes the existing single server owner of the volume. Published datasets are never automatically deleted or repaired. Keep the primary authoritative and use reviewed recovery procedures for damage to an existing published dataset. The image smoke checks interrupted initialization, unrelated dataset preservation and read-only reopen after container replacement; the full mirror restart proof remains required.

### Papel staging consolidation (2026-12-15 UTC)

A private read-only probe using the deployed backend's own `createStoreClient`, `parseNQuads`, `fingerprint` and
`sameFingerprint` verified nine datasets and 38,845 quads in both Oxigraph and the temporary reverse Fuseki mirror.
The primary endpoint was already Oxigraph; this was mirror retirement, not a primary-store change. The inventory
and content proof was repeated as the backend configuration changed and still matched. The probe rejects cyclic
blank-node graphs and checks for concurrent mutation by reading the source twice; it is bounded staging evidence,
not a general proof of all RDF graph isomorphism cases or a substitute for authorization tests.

The deployed backend's mirror URL and password were cleared, its 228 services started and `/api/ready` returned 200.
The old Fuseki process was replaced with a one-shot retirement command and its volume retained. Both stores received
fresh backups; Oxigraph daily and weekly backups are enabled. Do not re-enable Fuseki as a second primary or switch
back to its retained snapshot without reconciling subsequent Oxigraph writes. Recovery testing and sustained mixed
workload acceptance remain open. Existing release/authorization gates, native Fuseki compatibility proofs, and
historical maintenance paths are intentionally not removed by operational consolidation.
