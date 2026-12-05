# Independent dataset creation evidence (candidate, not release authorization)

The hosted dataset administrator has a durable one-dispatch claim and cannot create a second dataset after an uncertain response. Existence, active status, WebACL readback, and an RDF marker are not creation provenance. Neither a successful HTTP response nor a marker written after creation can resolve the crash window between actual storage mutation and an independently recorded receipt.

## Receipt verification boundary

The nonactivated verifier `dataset-creation-evidence.mjs` validates a canonical, independently signed creation receipt against the exact issuer-signed ticket digest, owner, dataset, reservation, assembler fingerprint, storage service and independently assigned storage generation. It requires an independently qualified immutable receipt digest, an independent witness key, and a commit time within the original signed lease. An expired ticket is verified only at the signed historical commit time; no new lease, storage mutation, SQL state transition or account completion is authorized. The return is a historical observation.

This codec is not an attestor. The synthetic signatures in tests are not live creation evidence. The independent storage witness must obtain an actual storage-native creation event tied to the exact operation (including crash before/after commit), not merely proxy response or subsequent dataset presence. If a storage backend cannot supply that evidence atomically or via an independently durable log, leave the claim pending and require operator investigation; never recreate or adopt based on absence/presence.

## Integration and release requirements

- The storage observer must have an independently governed signing key and read-only observation authority; the ordinary provider and dataset administrator must not mint the receipt or alter its evidence source.
- Bind each independently observed storage generation to the deployment and physical store lineage. A restore or migration (including an Oxigraph migration) cannot inherit the old generation's authority merely because names or contents match.
- Archive each receipt using independently scoped conditional creation, exact-version COMPLIANCE retention readback, and independently tracked latest state. Do not silently broaden the existing OAuth receipt namespace.
- The separate post-expiry reconciliation role must recheck its exact signed operator permit and pending PostgreSQL row, independent archive version and digest, independently pinned witness key and current storage generation, and protected readback. It cannot create, renew, release or complete.
- Canonical completion remains a separate compare-and-set authority with independent identity/consent/repo evidence. Neither this receipt nor a successful historical observation is sufficient alone.
- Run real storage crash/restart/restore tests covering all receipt/commit boundaries, and independent live custody/PITR certification before activation.

Production signup remains CLOSED. No live credentials, witness signer, storage generation, immutable archive, or completion authority is configured by this candidate.

## Durable original ticket retention

The hosted disposable claim migration now retains the exact canonical signed payload and Ed25519 signature atomically with the first-dispatch row. SQL binds the payload's scope and digest to the existing lease and reservation, while the isolated administrator checks the actual signature. Replays must match both exact byte strings; an old fixture row without material is never backfilled or adopted. The existing short-lived signed reconciliation authorization and operator SQL permit gate an exact expired-ticket lookup, with no list or live ticket retrieval. The reader independently reconstructs and verifies the expired ticket and exact digest. This is recovery material in the same PostgreSQL trust boundary, NOT independent immutable creation provenance or WORM custody. The draft disposable schema is changed before any hosted migration; any previously initialized test database requires a reviewed migration or disposable rebuild, not silent reuse.

## Independent exact-version archive observation candidate

The existing provider-neutral read-only S3 inspector now has a separate fixed dataset entrypoint, `inspectPortableDatasetCreationReceipt`. It derives exactly `paper/dataset-witness/creation/v1/<domain-separated provider hash>/<storage service UUID>/<storage generation UUID>/<reservation UUID>` from the admitted historical claim and independently supplied deployment context. The OAuth entrypoint still accepts only its original namespaces. No generic caller-controlled prefix, write, delete, list-all or completion operation is added. The readback requires versioning, COMPLIANCE default retention, one exact latest version without delete markers, an independently supplied version and SHA-256, retained version duration, bounded bytes, historical Ed25519 receipt verification, and policy/current-version rechecks. Network calls and body consumption share deadlines, and excess/stalled streams are destroyed. The operator must independently pin the digest, version, witness key and storage generation; these cannot come from the same untrusted readback. The injected reader's actual credentials and administrative independence are not qualified by this candidate. No live SDK/custody test, storage-native commit observer, receipt creation or canonical completion is performed. Keep release closed.
