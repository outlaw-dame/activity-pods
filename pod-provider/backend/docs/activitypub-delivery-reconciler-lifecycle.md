# ActivityPub external delivery reconciliation: lease and shutdown

This is the repair scanner for delivery already persisted by the provider. It is enabled only by the existing
external delivery mode. It does not introduce a new delivery queue, retry authority, or changes to recipient
routing. Bull/managed delivery and their existing durable handoff identities remain authoritative.

## Baseline evidence

The exact disposable runtime proof on provider #876, revision `d1452eb`, job
[164047275321](https://github.com/outlaw-dame/activity-pods/actions/runs/52983232272/job/164047275321),
demonstrated that the old token-checked release correctly retained a successor's lease, but the old unconditional
cursor write could still overwrite its checkpoint. It used the published #873 runtime, Moleculer 0.14.36,
PM2 7.1.4 and Valkey 9.1.5; RDF reads and handoffs were synthetic test boundaries.

The idle broker completed every service stop, but the stock PM2 launcher was force-killed after approximately
1.9 seconds. A synthetic-only Node diagnostic report showed one remaining referenced pipe on fd 3, consistent
with the supervisor IPC connection. That is a distinct launcher process-lifetime issue, not evidence of a
failed broker drain. A separate forced test with an intentionally held fixture stop hook took 3.4 seconds,
retained the lease, and did not advance the cursor; the successor resumed after disposable lease expiry.
The later corrected reconciler runtime test used the same unchanged launcher and observed an idle stop in 1115 ms
without force, while fd 3 was still captured. Thus idle supervisor forcing is intermittent, not universal. This does
not claim that the deployed launcher always exits gracefully, that the platform guarantees a particular shutdown
grace, or that the synthetic handoff proves end-to-end delivery exactly once.

## Reconciler contract

- The existing token acquisition policy remains: the lease TTL is at least 120 seconds, or twice the configured
  interval. One non-overlapping token-checked renewal runs at one-third of the TTL. The local conservative
  monotonic deadline and explicit renewal failure close work admission. No per-recipient Redis heartbeat is added.
- Cursor update and wraparound deletion use a single atomic token-checking Valkey operation. A prior owner cannot
  advance or erase a successor's checkpoint even if its local heartbeat has not yet observed expiry. Release
  continues to compare the token. These keys use the existing single-instance Valkey authority; no Redis Cluster
  multi-slot claim or key migration is made.
- Stop admission closes synchronously, scheduled runs are cancelled, and the service waits for the actual admitted
  batch (including concurrent workers and any pending renewal) before releasing its own lease and quitting Redis.
  Concurrent stop signals share the exact same service stop promise and one captured Redis connection close.
  The first corrected runtime test exposed this genuine double-signal race: two broker stops attempted to close
  the same client and the second failure path dereferenced a nulled client (job 164053121671).
  An already-admitted network action may finish; the scanner does not start another account or handoff after it
  observes shutdown/lost lease. The scanner must not checkpoint an interrupted batch.
- The stock PM2 7.1.4 configuration defaults to SIGINT and 1600 ms before force-kill. A blocked account or another
  service may exceed that grace; a forced process death leaves the token until its TTL, and the next owner resumes
  from the previous durable cursor. No PM2 setting or global broker request timeout is altered by this change.
- Existing per-activity failures, cursor wrap, concurrency and lookback behavior are unchanged; the existing
  durable delivery handoff boundary must remain idempotent. This is checkpoint ownership, not exactly-once
  network delivery, and no second queue is introduced.

The first successful corrected runtime proof on exact `3b6893b`, job
[164054507816](https://github.com/outlaw-dame/activity-pods/actions/runs/52985388650/job/164054507816),
rejected both stale advance and stale deletion, retained the successor token, rejected stale renewal, extended the
current token's actual Valkey TTL from 99,874 ms to 119,803 ms, and coalesced three simultaneous service stops into
the real graceful drain. The separate forced stop took 3402 ms without a completed service drain; its durable cursor
did not advance, and the successor resumed after controlled fixture lease expiry. These are actual exact-runtime
measurements, not a claim of live external-mode traffic, receiver delivery, or complete production rollout.

The qualification workflow uses the exact pinned runtime image, isolated private Valkey and actual launcher,
reconciler run/account loop and lease/cursor operations. Its controlled RDF/planner/handoff stubs deliberately
exercise stale advance/delete, real successful/failed renewal, graceful service drain, forced interruption and
successor resume. Real production external-mode rollout, load sizing and durable receiver acceptance are separate.
