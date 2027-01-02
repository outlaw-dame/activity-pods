# ADSP P1 Service-Group Launcher Isolation

Status: **evidence slice**

Phase 1 requires service groups to start independently rather than loading every ActivityPods/SemApps schema into every broker process. This proof exercises the production startup entrypoint, `scripts/run-moleculer-fabric.ts`, rather than only the service-pattern resolver.

## Contract

- `pod-cell` remains the production-preserving default and continues to resolve the full service globs (`services/*.{js,mts} services/!(utils)/**/*.{js,mts}`; helpers under `services/utils` are not services).
- `p1-probe` resolves only `p1-fixtures/services/*.service.js`.
- unknown groups fail closed in the fabric configuration.
- selecting a non-default group changes only which service schemas the launcher passes to `moleculer-runner`; it does not change serializer, namespace, node identity or transporter semantics.

## Real launcher proof

The CI proof starts `run-moleculer-fabric.ts` as a child process in distributed mode with:

- a unique node ID;
- an isolated namespace;
- the incumbent Redis transporter;
- `SEMAPPS_MOLECULER_SERVICE_GROUP=p1-probe`.

A second broker joins the same namespace and calls `adsp.p1.rdfProbe.inventory` over the real transporter. The launched node must report both P1 fixture services while reporting no production service whose name starts with `api`, `ldp`, `activitypub`, `auth`, `triplestore`, `webacl`, `webid`, or `solid`.

The proof also validates the launcher's emitted start metadata and exact selected service pattern.

## Non-goals

This slice does not move any production service out of `pod-cell`. It proves that the deployment mechanism can start an independently selected group safely, which is the prerequisite for later evidence-driven decomposition. Phase 2 remains blocked until all Phase-1 exit gates are reconciled.

## Process identity during transported single-mode replacement

A single Pod cell can deliberately use the Redis transporter for short-lived operator and
measurement RPC. It is not the same as distributed mode. Moleculer 0.14.36 rejects a
peer INFO packet with the same node ID but a different instance ID by exiting the
process. Reusing the implicit `pod-provider` ID across overlapping deployments is
therefore unsafe when the transporter is on.

- With no transporter, the existing default identity remains `pod-provider`.
- With a transporter and no explicit node ID, a single-mode launcher generates a
  distinct `pod-provider-<UUID>` process identity. The child runner receives that
  exact identity so its registry agrees with startup diagnostics. The parent
  resolves the same dotenv-flow identity precedence, without promoting unrelated
  file-sourced configuration to shell environment or reading role-isolated test
  dotenv files.
- An explicitly configured `SEMAPPS_MOLECULER_NODE_ID` is preserved; a compatible
  legacy `NODEID` is accepted in single mode. Conflicting values are rejected.
  Explicit identities are the operator's responsibility: do not reuse one across
  overlapping processes. Distributed mode still requires its explicit stable node
  ID and namespace under its existing topology contract.
- Existing namespace and service routing are unchanged. Short-lived operator
  callers should resolve service actions, not pin an implicit process ID.

The P1 proof now verifies both explicit and legacy file-defined identities with
shell-provided transport, then overlaps real fixed-identity and generated-identity launchers on
the same isolated Redis namespace, exercises the existing operator RPC helper,
verifies eight read-only calls split across two live brokers, and verifies that
departing endpoints are removed and a later generated identity remains reachable.
The isolated namespace is for CI safety; config tests separately establish that
the omitted/default namespace stays unchanged.

These identifiers are transport/process identities, not durable authority,
account IDs, queue ownership or partition keys. The proof does not authorize
multiple live writers, promise reliable event delivery or exactly-once effects,
or qualify every provider service during overlap. Keep authoritative storage,
background schedulers and queue ownership under their existing fences and
qualify controlled drain/replacement separately from transport discovery.
