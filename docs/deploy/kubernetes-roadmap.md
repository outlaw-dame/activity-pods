# Papel deployment portability and Kubernetes decision

Status: accepted direction; nonactivated. Railway remains the initial deployment target. Kubernetes is not a release gate. Do not provision clusters or introduce controllers merely to complete the current release.

## Current imperative

Complete exact-digest security qualification, integrated closed-signup Railway staging, live acceptance and independent authorization/recovery certification. Public signup remains closed. Keep existing PostgreSQL, RDF, Redis/Valkey, Redpanda, Fedify, Moleculer and media contracts. No migration of data, DNS or credentials is authorized by this document.

## Portable design requirements

- OCI digest-pinned containers, direct runtime entrypoints, explicit configuration and graceful termination; retain current tested supervisor/storage contracts until replacement is proved.
- Distinguish startup, readiness and liveness. Readiness should be bounded and cheap, not NodeInfo's account-wide query. Dependency loss must remove traffic or halt unsafe work rather than cause restart storms.
- Replicate complete locality-aware Moleculer cells rather than splitting every SemApps service. Preserve unique broker identities, namespaces, Redis transport and local routing. Verify multi-replica authorization, fencing, idempotency and recovery.
- Independently scale ingress and proven-safe worker groups. Use bounded queue age/lag and saturation metrics, per-dependency connection budgets, backpressure, minimum and maximum replicas. KEDA/HPA are future options, not current dependencies.
- Preserve exclusive writers for Fuseki/TDB2 and Oxigraph; never mount one writable dataset directory into independent primary writers. Dataset partitioning and ownership transfer require durable routing, fencing, backup and restore proofs. StatefulSet alone is not replication.
- PostgreSQL (possible CloudNativePG), Redpanda and OpenSearch operators are separate evaluations. Keep immutable authorization witness under independent custody; no shared administrative failure domain. S3-compatible storage remains portable.
- Least privilege, workload-specific identities, restricted networks, application-level SSRF and authorization protections, exact-digest scans and independent backups remain mandatory. Avoid a service mesh until evidence warrants one.

## Decision gates

1. Establish Railway production-like baseline: p50/p95/p99 latency, queue age, throughput, CPU/RAM, connection counts, storage I/O, recovery time, egress and actual monthly costs.
2. Consider disposable local Kubernetes or K3s only if observed scaling, scheduling, failure-domain or cost limits justify the work. Run existing synthetic-account proofs on the same qualified images; no live data.
3. Compare total cost including reserved capacity, control plane, storage, load balancers, network and operations. Require demonstrable benefit without weaker security or reliability.
4. Migrate independently verified stateless workers first only after private connectivity, rollback, queue draining and authority tests. Keep current deployment usable.
5. Evaluate each stateful migration separately with RPO/RTO, exclusive writer, backups, restore and rollback evidence.

References: [Kubernetes probes](https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/), [StatefulSets](https://kubernetes.io/docs/concepts/workloads/controllers/statefulset/), [KEDA](https://keda.sh/docs/), [Jena TDB](https://jena.apache.org/documentation/tdb/), [CloudNativePG](https://cloudnative-pg.io/documentation/), [Railway scaling](https://docs.railway.com/guides/scaling). No implementation or hosting commitment is implied.
