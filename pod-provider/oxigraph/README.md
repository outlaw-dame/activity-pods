# Our Oxigraph image

The triplestore we are moving the Pods to, built from upstream ActivityPods' Oxigraph server at a pinned commit, with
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

`pod-provider/docker-compose.yml` has an `oxigraph` service for it, opt-in with `--profile oxigraph`, on
`127.0.0.1:3031`, pinned by digest, sharing Fuseki's admin password. After a new image is published, update the digest
there from the workflow's job summary.

### Crash-consistent dataset publication

New dataset creation initializes and flushes a hidden per-name scratch directory before renaming it into the dataset namespace and syncing the parent. Retrying may discard only unpublished scratch data, which could not have accepted acknowledged dataset writes. This assumes the existing single server owner of the volume. Published datasets are never automatically deleted or repaired. Keep the primary authoritative and use reviewed recovery procedures for damage to an existing published dataset. The image smoke checks interrupted initialization, unrelated dataset preservation and read-only reopen after container replacement; the full mirror restart proof remains required.
