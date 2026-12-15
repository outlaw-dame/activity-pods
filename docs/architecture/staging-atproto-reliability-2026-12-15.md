# ATProto reliability — Oxigraph-only staging observation

Date: 2026-12-15 UTC. Scope: Papel staging, not production or signup release.

## Observed regression baseline and post-consolidation results

Railway edge requests, original 2026-12-14 01:00 UTC to 2026-12-15 01:00 UTC; post-consolidation 2026-12-15 03:15–08:50 UTC. These are different workloads/windows.

| Route | Original status counts | After |
| --- | --- | --- |
| /api/internal/identity/changes | 200:4598, 404:1, 499:481, 500:669, 502:2 | 200:1334 |
| /xrpc/com.atproto.sync.subscribeRepos | 0:167, 404:2, 499:152, 502:161 | 0:5 |
| /xrpc/com.atproto.server.describeServer | 200:297, 499:20 | 200:87 |

No identity-related error logs matched in the latter window. Earlier identity/projection errors included ECONNREFUSED and ETIMEDOUT; destination was not independently proven. Oxigraph was already primary before disabling its Fuseki reverse mirror; no controlled causal attribution to the mirror or primary engine. Long-lived status 0 observations do not prove protocol delivery.

## Direct bounded staging proof

Deployment d8cb222b-bc4b-4a2c-98e6-e75f059fdf60, 08:57 UTC, returned:
- IDENTITY_PROOF: 11 requests, 7 items, stable terminal checkpoint on three additional polls, unauthorized request rejected, cache-control no-store, max 131.38 ms.
- FIREHOSE_PROOF: TLS WebSocket handshake and pong, 40 increasing integer sequenced frames from 1 through 40, reconnect at cursor 1 replayed 39 frames from 2 through 40, verified first resume sequence. No payloads, tokens, DIDs or account records logged. These counts and bounds imply no gaps in this sample. No new users or records created and no cursor changes on existing consumers.
- This verifies replay and reconnect for the retained staging sequence, not full signed external firehose ingestion, load saturation or new live commit delivery. Staging remains isolated and existing signup and authorization gates unchanged.

## Remaining issues

Cross-Pod conversation-context errors still occur after consolidation. Example: the root URI belongs to one test Pod while the caller's dataset is another. The current handler selects the posting actor's dataset and passes the root URI to collection creation. Investigate owner-scoped routing and existing access controls; do not create a foreign container inside the caller's dataset or change system authority to conceal a 400/403. This is distinct from the identity-feed recovery.

## Track B acceptance (7/10)

- [x] Establish original status/error baseline.
- [x] Correlate triple-store dependency symptoms and inventory actual authority.
- [x] Qualify Oxigraph-only staging readiness.
- [x] Observe post-consolidation identity and describeServer status counts.
- [x] Verify authenticated feed, denied unauthenticated access and no-store response.
- [x] Verify stable paginated terminal cursor and bounded repeated reads.
- [x] Verify actual WebSocket replay and reconnect sequence continuity.
- [ ] Qualify new live event delivery and reconnect under representative concurrent workload.
- [ ] Qualify controlled dependency loss/restart and checkpoint recovery on isolated fixtures.
- [ ] Establish sustained reliability and final regression acceptance.

Do not mark full ATProto availability proven merely from a successful handshake or edge HTTP status. No production signup or PDS changes.
