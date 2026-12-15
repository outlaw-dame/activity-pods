# Moving the pod provider from Redis to Valkey

The first-party pod provider now runs on Valkey 9.1 (`valkey/valkey:9.1.4-alpine`,
BSD-3-Clause, Linux Foundation) instead of Redis 8.2.11 (tri-licensed RSALv2,
SSPLv1 or AGPLv3).

## Compatibility

Valkey is a fork of Redis 7.2.4 and speaks the same protocol. Every Redis
feature the provider uses works unchanged:

- ioredis 4.28 clients, the Moleculer Redis transporter (pub/sub) and the
  Moleculer Redis cacher (`SCAN` + `DEL` cleans);
- Bull 3.29 queues and their Lua scripts (Bull reads `redis_version`, which
  Valkey reports as `7.2.4` for compatibility);
- OAuth/OIDC state: `GETDEL`, `SET NX PX`, `MULTI`, Lua scripts with
  compare-and-delete, sorted-set rate limiting, `DUMP`/`RESTORE` in proofs.

Valkey reports its real version as `valkey_version`; proofs that required
Redis 8.2 now accept Valkey 9.x or Redis 8.2.

## Data is not carried over automatically

Valkey cannot load RDB/AOF files or replicate from Redis 7.4 and later
("CE 7.4 and later produce data files that are not compatible",
https://valkey.io/topics/migration/). The compose file therefore points Valkey
at a new directory, `./data/valkey`, and leaves `./data/redis` untouched.

For an existing install:

1. Stop accepting new work and let the Bull queues drain (Arena shows them).
2. Stop the backend. Keep `./data/redis` as a rollback copy.
3. Start Valkey on the new directory and start the backend.
4. Users sign in again: OAuth sessions, grants and refresh tokens lived in Redis.
   Delayed jobs (for example scheduled account deletions) must be re-created;
   list them in Arena before step 2.

To keep that state instead, copy keys logically before switching: read each
value with typed commands and write it back, because `DUMP` payloads are not
portable between the two formats. Treat the move as one-way: Redis does not load Valkey 9's RDB
version 80.

`VALKEY_MAXMEMORY` (default `1gb`) caps memory with `noeviction`, so a full
server rejects writes instead of being killed by the kernel. Size it for your
pods.

## Papel staging routing and retirement (2026-12-15 UTC)

The deployed endpoints were independently resolved without logging credentials. All inspected Redis-compatible
application routes use the same Valkey server (logical DB separation preserved):

| Role | Logical database |
| --- | ---: |
| SemApps cache | 0 |
| SemApps queue service | 1 |
| OIDC provider | 2 |
| ActivityPods general Redis URL | 3 |
| Moleculer transporter and Fedify | 4 |
| Media ingress and workers | 5 |

The separate Redis 8.2 server was empty and had no non-probe connections in the preceding diagnostic, with only 12
lifetime commands. It was parked after a fresh backup; the original volume remains intact. Valkey received a fresh
backup and daily/weekly schedules. No logical databases, queue checkpoints, session keys or authentication settings
were moved or reset. Redis-named environment variables, client libraries and Redis Streams command names remain
valid wire-compatible interfaces; do not introduce a second database server just to rename them. The isolated
Valkey Streams proof used a unique temporary key in DB 15, confirmed delivery, pending recovery with XAUTOCLAIM,
acknowledgment and deletion, and removed its own key. This is a smoke test, not a full workload recovery proof.
Logical DB numbers are namespace separation, not a tenant security boundary; future scale-out must explicitly
qualify queue/sessions isolation and Redis Cluster limitations before changing topology.
