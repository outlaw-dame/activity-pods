# Paper Groups G2 — Local and Remote Delivery Architecture

**Implementation status:** G2-P1 (bounded planning kernel) implemented for review. Member authority, actor activation, local delivery executor, Fedify delivery connector and load validation are **not** yet implemented by this slice. `CONSENT_BRIDGE_RELEASED=false` remains immutable.

## November 10, 2026 — Indexed membership performance and release gates

- The existing SPARQL cursor read is **not** large-Group efficient. Matched
  disposable TDB2 at 100k members showed approximately 2.17 seconds p50
  for the first 100 actors, and direct-term sorting did not fix the scan.
  Reproducible benchmark/evidence was merged as ActivityPods PR #121.
- The separately release-disabled read-only Solid-OIDC/SAI membership bridge
  was merged as PR #120. It does **not** expose owner-forced activation.
- App-neutral consent-first admission policy tests were merged as PR #122,
  but the policy is not a provider-authoritative runtime writer.
- PR #123 demonstrates direct-addressed page reads below 12ms median at
  1k/10k/100k under the disposable TDB2 test, comparing the same actor,
  role and order projections and denying stale/unauthorized epochs. Its
  revision-fenced page storage, bounded delta merge and opt-in atomic
  delta bookkeeping are **not yet a released, fully integrated writer**.
- The core local Pod delivery work must reuse APDM. Phase 10's measured
  dataset-existence memo was closed NO-GO/default-off; APDM Phase 11
  evidence/optimization remains open in PR #78. No Group-specific fan-out
  executor or delivery-path duplication is justified before that cost issue
  is actually reduced.

**G2 production acceptance remains open until all of the following pass:**
provider-authenticated invitation/request/acceptance and moderator delegation
persisted atomically with TDB2 + SAI; complete and recoverable indexed
membership base/delta state, multi-replica CAS, controlled compaction and
quota-limited garbage collection; no private membership exposure or
cross-Group IDOR; provider-owned active Group AP actor, key and real ATProto
DID after proven signing/control; Tier-1 Pod local delivery with measured
nested actions/Fuseki work far below historical marginal cost; single
Tier-2 Fedify durable remote authority and dedup; SIGKILL/restart
fault-injection and 1/10/100/1000 local/remote/mixed workloads across
1/2/4/8 cells; measured CPU, RAM, disk, Redis, egress and cost envelopes.

The immutable `CONSENT_BRIDGE_RELEASED=false` stays closed until then.
Green unit tests or a fast isolated read benchmark are not a replacement
for these operational gates.

## Why this architecture is necessary

ActivityPods' senior-engineering analysis demonstrated a delivery cost problem for **local Pod recipients**, not just remote federation: the 1,000-local-recipient pre-P9 baseline averaged 57,911.3 nested Moleculer actions, 29,303 Fuseki HTTP requests, and 333.538 seconds. Phase 9 improved scheduling using bounded concurrency but did not remove the underlying ~57-action/~29-Fuseki-request marginal recipient cost. Local Pod metadata, WebACL and RDF persistence remain Tier 1 responsibilities; Fedify can only take over **remote** network execution.

Do not create another Group-specific recipient-oriented loop that performs per-user `auth.account.findByWebId`, inbox discovery, remote actor resolution and RDF reads during fan-out. Splitting this pattern into microservices would increase transport overhead without reducing useful work.

## G2-P1 completed components

- `utils/collective-fanout-plan.mts`: internal, pure deterministic planning function. It has zero Moleculer calls, Fuseki calls, Redis calls, outbound requests, side effects, keys or authorization decisions.
- Consumes **pre-resolved, authoritative** local targets (`actorUri`, dataset, inbox URI) and remote targets (`actorUri`, inbox URL, optional shared inbox, target domain). It **does not** certify that the snapshot is authoritative.
- Validates canonical HTTPS actor/recipient identities and resolved targets; rejects duplicate/conflicting recipients and malformed dataset keys.
- Maximum 1,000 recipients per bounded page; groups local Pod work by dataset into batches of at most 32. Remote public work groups by distinct sharedInbox **destination** with one intent per URL, even when 1,000 members share it; it must not create 16 duplicate remote POSTs. Non-public visibility does not use sharedInbox, and direct actor inboxes are kept distinct even if endpoints coincide.
- Deterministic plan fingerprints include Group actor, operation intent, visibility, consented membership revision and destinations; not authorization tokens or persisted delivery acknowledgements.
- `tests/collective-fanout-plan.test.js` and the dedicated Actions workload check the 1/10/100/1,000-recipient levels, source-order invariance, conflicts, privacy, bounded batches and absence of broker/network calls.
- `scripts/benchmark-collective-fanout-plan.js` reports planning p50/p95 and process RSS. These measurements **do not** estimate delivery throughput or deployment expense.
- `utils/collective-membership-cursor.mts` verifies stable membership revision, lexically increasing keyset actor URI pages, 1,000-entry bounds, no duplicate/overlapping members, explicit continuation and a complete terminal page. It records a rolling digest but **does not authenticate the page source**. The future membership authority must supply and sign/authorize the snapshot before use.

No consumer, Group service action, public endpoint or federation queue is wired to this kernel yet. That is deliberate: ActivityPods has no production-active Group actor or authoritative Group membership source in this G1 branch. Exposing caller-provided recipient lists as an authoritative Group-delivery action would be an IDOR and private-membership leak.

## Critical cross-page delivery rule

The 1,000-recipient ceiling is a **single planning-page guard**, not a global
limit on Group membership. A large Group may have many pages, including
members on the **same remote sharedInbox** on different pages. No executor
may immediately send each page's remote destinations independently: doing
so would generate one duplicated POST per page and reproduce exactly the
cost/semantics failure this architecture is intended to prevent.

The eventual authoritative snapshot/queue boundary must first commit the
complete logical activity/recipient snapshot (or a durable, destination-keyed
aggregation with all page acknowledgements). Remote work is deduplicated by
logical activity ID + authoritative Group actor + receiving endpoint and
sealed only when the snapshot is complete. A later membership revision or
partial retry must never create an independent duplicate remote send.
The current P1 kernel emits **candidate routes for one page**, not
publishable Fedify envelopes. Do not expose its output as remote POST jobs.
For local Pod work, page cursors and per-recipient persisted acknowledgements
must similarly prevent omissions or duplicate writes after SIGKILL/retry.

## G2-P2 — Membership authority and admission (next prerequisite)

Implement provider-owned Group membership records, policy, roles and revocation that can be queried with bounded keyset pages (not OFFSET or provider-wide scans). A snapshot is valid only with a versioned membership/ACL revision and trusted provider service credentials. Prove owner/admin/moderator authority, visibility, user consent, block/mute and banned member exclusion. The G1 reservation does **not** imply Group actor active status or permission to send.

Each authoritative page should contain the verified actor URI, the membership revision, the complete pagination cursor, and resolved local/remote delivery targets. The snapshot must not include secret or private user data in public API responses. Reject stale revision before committing activity and after recovery. Pages cannot be silently truncated to the 1,000 target cap.

## G2-P3 — Actual Tier 1 local delivery

Integrate with the existing local Pod-cell SemApps path and APDM P10/P11 work rather than write a second inbox implementation. Resolve sender and recipient metadata **once per page** through bounded authority-local operations, preserve WebACL/LDP attachments and visibility, use bounded work queues/backpressure and explicit idempotency. Ensure account deletion and revocation races fail closed. Never turn a service action into HTTP per recipient for local accounts.

Record real p50/p95/p99, nested Moleculer, Fuseki and Redis counts, CPU, RSS, bytes and per-recipient work across 1/10/100/1,000 local recipients. Tests should include a restart between persisted write and acknowledgment, one worker SIGKILL and no duplicate delivery.

## G2-P4 — Actual Tier 2 remote delivery

Do **not** introduce a second publisher, retry queue or signer. Feed the existing ActivityPods `ap.delivery-plan.v1`/durable handoff seam to the Fedify sidecar as the single remote authority, retaining the exact native rollback contract. The Group actor must be active and hold a provider-owned signing identity. Fedify must handle sharedInbox optimization, per-domain rate and concurrency, retries/jitter/DLQ and acknowledgment semantics.

For private or non-public Group delivery, avoid instance-wide shared inbox grouping pending a separate policy/interop validation; never leak membership or hidden addressing. Recheck authorization for new work. Use idempotent intent+activity identifiers and bound per-domain outstanding work.

## G2-P5 — Measured release acceptance

Run the same workload for 1, 10, 100 and 1,000 members split into all-local, all-remote and mixed configurations across 1/2/4/8 Pod cells, both healthy and SIGKILL/restart modes. Demonstrate no duplicate native/Fedify remote sends; no repeated local dataset/actor resolution per member; no unrestricted request fan-out or unbounded queue; no cross-dataset membership leaks. Record realistic cost by measuring exact Fuseki/Redis requests, HTTP network bytes, worker CPU/memory and delivery completion rate—not by extrapolating isolated planning time.

**G2-P1 tests are not a substitute for P2–P5 evidence and must not open the immutable production fuse.**

## Operating cost model to measure

Cost consists of (1) Pod-cell CPU/RAM, (2) Fuseki transaction IOPS and storage, (3) Redis/queue operations, (4) Fedify network egress and signing CPU, and (5) retry/DLQ overhead. Price those separately from measured workload on the intended provider; don't assume a single sharedInbox POST per domain means zero per-recipient local persistence cost. Establish backpressure, quotas, caching invalidation and capacity budgets before enabling broad Groups delivery.

References: `docs/architecture/local-fanout-worked-example.md`, `docs/architecture/activitypub-delivery-migration.md`, `docs/architecture/activitypub-delivery-remote-authority.md`, `docs/paper-groups-g1-performance-review.md`.
