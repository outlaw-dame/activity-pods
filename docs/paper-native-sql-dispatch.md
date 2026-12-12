# Native SQL dispatch — nonactivated V5 candidate

A new signed dataset-admin helper authorization V5 adds nativeStorage with
distinct serviceId, generationId and templateSha256. V3 remains the original
legacy rehearsal transport; it cannot create through the native endpoint.
V5 uses the same pinned HTTPS and current restricted SQL admission and
never falls back to a legacy POST. The actual locked template must match its
operator pin before service opening. No arbitrary caller header, assembler,
URL or credential is accepted by the service-local provision(ticket) API.

The same verified ticket snapshot used by the PostgreSQL consume function
provides the canonical Ed25519 payload and signature for the native request.
The request carries the exact service and generation from the signed
authorization; Jena refuses mismatched or missing scope headers even on
observation. This is an authenticated configured scope, NOT independent
volume lineage attestation. The SQL claim is checked before connection
dispatch, after pinned TLS, and after response; it is not an atomic
transaction with external I/O and cannot undo a mutation after revocation.
The native side independently checks the original lease and durable intent.
No automatic POST retry or new claim upon an uncertain result. Only bounded
GET retries with jitter are permitted. Acknowledgement yields reconciliation
only; the ledger remains pending.

The real PG18 acceptance extends, rather than replaces, the existing
legacy, issuer, peer and expired-claim tests. It obtains a fresh scoped
reservation and signed ticket, uses a real isolated native Jena image,
real DNS and pinned TLS, races two SQL authorities, deliberately withholds
the successful HTTP acknowledgement from the provisioner, verifies exact
signed SQL/native bytes and pending state, restarts storage and uses the
actual freshly opened service to observe without redispatch. The withheld
acknowledgement is a test-only coordinator boundary fault; not a simulated
lost TCP packet. Separate native image tests use an explicitly synthetic
SQL seam for independent transport regressions.

No live signed V5 authorization is issued, no deployment or launcher
change is authorized here. Physical TDB2 creation provenance, independent
storage generation, witness receipt/custody, canonical completion and
integrated release remain outstanding. Signup stays CLOSED.
