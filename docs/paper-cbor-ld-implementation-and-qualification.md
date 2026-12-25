# Papel CBOR-LD implementation and qualification proposal

Status: proposed, nonactivated; 2026-12-10. This is an optimization roadmap, not a production release gate or authorization design. Do not introduce a runtime dependency or change a public representation in this PR.

## Decision and interoperability
CBOR-LD is a candidate derived representation for JSON-LD. The W3C 2026-11-09 Working Draft is not a Recommendation. Pin the exact draft, processor version, registry entry/processing model and context hashes for any experiment; compatibility with the draft must be demonstrated, not inferred from a library name. No external peer adoption is needed for internal savings; external AP ingress/egress byte savings from this format are zero without peer support. HTTP content coding (gzip, Brotli, Zstandard) is independent of media type/serialization. Do not assume a peer supports CBOR-LD from ordinary CBOR or gzip support.

Public ActivityPub inbox/outbox and actor/object retrieval continue using existing ActivityStreams JSON-LD and negotiation. Preserve required Solid RDF representations, existing authorization and caching behavior; ATProto DRISL/DAG-CBOR blocks, CIDs, CAR, repository signatures and firehose remain protocol-native. No change to WebIDs, DIDs, activity/object identifiers, canonical PostgreSQL authorization, RDF indexes, media, or cross-store fencing. Verify inbound signatures and applicable digests over the original protocol-defined representation before deriving a cache value. Preserve original proof material and original bytes where required by verification/retention policy. Never substitute a derived encoding for a signed object. For outbound messages serialize negotiated JSON-LD then compute the appropriate digest/signature. Preserve embedded proofs according to their own canonicalization rules.

## Proposed scope and ordering
1. Offline synthetic corpus benchmark and interoperability/security harness, isolated from production.
2. Rebuildable internal federation event cache, only if benchmark qualifies. Use existing cache interface, tenant/owner scope, TTL and eviction. Do not add a second canonical store or duplicate durable data.
3. Controlled ActivityPods/Fedify hop (inventory exact existing contracts before implementation), then Redpanda batch comparator, then optional native-client synchronization. Measure each independently; use existing typed boundaries rather than a parallel service. Compare bulk RDF streaming with Jelly only where bulk RDF is actually exchanged.
4. External federation experimentation is deferred until interoperable implementations and explicit bilateral capability negotiation exist. Default JSON-LD; no speculative binary POST and automatic replay of side-effecting activities. No public binary decoder in initial phases.

## Proposed implementation design
Use a small TypeScript adapter at an existing derived-data boundary. Evaluate open-source @digitalbazaar/cborld (verify license, maintenance, lockfile and supply-chain scan), not a custom codec. Keep identity/provenance, access control, routing, deduplication, event ordering, retry semantics and authoritative state outside the adapter. An internal envelope records codec identifier/version, processing model and context bundle digest, source schema/representation, and existing event identifier. Never use encoded bytes as a replacement identity or authorization hash. Define a versioned namespace and reader-first rolling upgrade; writer enablement only after all eligible readers advertise an exact compatible profile. Unknown or unsupported contexts use the existing authorized JSON-LD path before write, not silently lossy conversion. Corrupt data fails closed, with bounded quarantine or authorized cache rebuild, never permission bypass. Do not implement arbitrary network lookups or remote registries in the decoder. Disable binary writes and drain/expire derived entries for rollback, without account migration or federation downtime. Retain no new original-payload copies merely for the codec; use existing lawful retention and deletion rules.

## Security and correctness
- Offline allowlisted context loader; reviewed local immutable context bundle, transitive imports and explicit base IRI. No remote redirects, DNS/network, user-controlled filesystem paths, or dynamic dictionary retrieval. Do not silently drop unknown terms; unsupported inputs fall back to existing representation only after normal admission.
- Enforce limits before allocation where possible: proposed experimental ceilings 1 MiB input, 4 MiB expanded output, nesting 64, 50,000 nodes/items, 16 context documents, 256 KiB per context, 1 second worker wall time, 64 MiB worker memory target; refine downward/upward from real policy and profiling. Respect stricter existing transport limits. Bound queues, aggregate memory, concurrency and decompression ratios; isolate or terminate noninterruptible decoder work. Do not claim a Promise timeout alone bounds CPU or memory.
- Reject duplicate map keys before object materialization, invalid UTF-8, trailing data, truncation, unexpected tags/processing models, oversized lengths, unsupported numeric conversions and prototype-polluting keys. Confirm the selected library actually supports strict rejection; if not, no rollout until a safe bounded solution exists.
- Reuse current owner/grant/tenant checks and cache key scopes; ensure revoked/expired permissions still refuse cached reads. Never cache credentials, tokens, private authorization evidence or E2EE plaintext in a new cross-service cache. Existing privacy, moderation, deletion and retention controls apply. Avoid cross-tenant compression dictionaries for secrets and attacker-controlled content.
- Use original protocol verification fixtures, negative signatures/digests, tampered metadata, ambiguous contexts, extension vocabularies and adversarial decoder inputs. Keep AP HTTP signing, Solid authorization and ATProto content addressing independent of the codec.
- Compare expanded JSON-LD/RDF dataset semantics (blank-node isomorphism using a suitable canonicalization test) and application-visible fields separately, including ordering where meaningful, @list, arrays, null/absence, language, datatypes, relative IRIs, timestamps, extension properties and embedded proof data. RDF equality alone is insufficient. Reject unsupported or lossy conversions.

## Benchmark and testing protocol
Version synthetic fixtures and seed, dataset generator, exact dependency lock, draft/model/context hashes, runtime and hardware, compression settings, batch sizes, concurrency, warmup and repetitions. No real private user data or production network access. Include short Notes, long Articles, Create/Update/Delete, Follow/Accept/Undo, Announce/Like, actor profiles, collections, group activities, attachments metadata, custom contexts, nested objects and pathological payloads. Use size distributions and traffic weights measured only from approved aggregate telemetry; report per class and fallback rate.
Compare identical admitted input across raw JSON-LD, gzip, Brotli, Zstandard, plain CBOR if useful, CBOR-LD alone and combined with general compression. For Redpanda compare actual producer/broker wire and stored batch sizes at identical batch/linger/codec settings; do not substitute individual payload ratios. Include envelopes, indexes and retained representations in storage accounting. Measure encode/decode time p50/p95/p99, CPU seconds per 1000 events, throughput, RSS/heap/GC under concurrency, bytes on actual hop, cache hit/miss, recovery after restart, and total resource/cost effect. Use repeated runs and report variation; distinguish cold context initialization from warm steady state. Benchmark both small and large payloads; do not extrapolate credential-specific published ratios.

Required tests:
- Unit: fixtures, strict format validation, duplicate keys, bounds, supported and unsupported context, version mismatch, corrupt envelope, unknown codec, semantic roundtrip.
- Property/fuzz: seeded valid and malformed binary/JSON-LD, deterministic repeatability where specified, termination and bounded resource usage.
- Integration: unchanged HTTP payload/content negotiation and signature verification with existing AP peers and Solid clients; verify ATProto original block bytes/CID/signature unaffected; actual internal cache/transport tests with codec off/on; authorization revoked during processing, cross-tenant denial, deletion/TTL, backpressure, retries, deduplication and restart.
- Rollout: mixed-version readers/writers, disabled default, no duplicate deliveries, bounded quarantine and rollback preserving existing read path and recovery.
- CI: separate read-only nonactivated benchmark, retain machine-readable reports and exact revision; no production secrets, package publication or deployment. Run existing release-critical tests unchanged.

## Acceptance and stop criteria
Proposed initial optimization gate: >=20% incremental reduction in eligible bytes versus current compressed baseline, inclusive of envelope and fallback, plus positive measured overall cost/resource impact. Proposed noninferiority budget: <=5% regression in p95/p99 end-to-end latency and CPU/event, <=10% peak RSS increase, no throughput or correctness regression beyond agreed measurement noise; establish repeatable confidence intervals and review thresholds before execution. Zero unauthorized reads, signature/proof failures on valid fixtures, semantic/application field loss, new unbounded allocation, duplicate deliveries or protocol compatibility regressions. Reject if unsupported inputs dominate, retained copies erase savings, or operational complexity outweighs benefits. Record go/no-go independently for each boundary. No activation without exact-head CI, review, security assessment and measured rollback.

## Metrics and operational controls
Aggregate codec/version counts, input/output size, eligible/fallback rate, encode/decode errors, decode resource limit hits, latency, queue depth, cache hit/rebuild and memory. No raw payloads, context values, WebIDs or secrets in metric labels/logs. Use existing tracing and bounded labels. A circuit breaker disables new derived writes on error/latency/pressure thresholds; existing authorization remains mandatory. Do not auto-retry malformed data or silently reprocess side-effecting messages. Review data retention and cache invalidation before pilot.

## Dependencies and sequencing
Do not divert unified-account completion: independently credentialed native storage, authoritative generation fencing, PG/Jena activation and revocation, full hosted AP+ATProto lifecycle, SAI 2.3/TypeScript reconciliation, published digest qualification and independent review remain separate. This document authorizes no runtime implementation or rollout.

## References
- https://www.w3.org/TR/2026/WD-cbor-ld-10-20261109/
- https://www.w3.org/standards/history/cbor-ld-10/
- https://www.w3.org/TR/activitypub/
- https://www.w3.org/TR/activitystreams-core/
- https://www.w3.org/TR/json-ld11/
- https://solidproject.org/TR/protocol
- https://atproto.com/specs/data-model
- https://atproto.com/specs/repository
- https://github.com/digitalbazaar/cborld
- https://www.rfc-editor.org/rfc/rfc8949.html
- https://www.rfc-editor.org/rfc/rfc9421.html
- https://www.rfc-editor.org/rfc/rfc9530.html
- https://docs.redpanda.com/streaming/current/develop/produce-data/configure-producers/
