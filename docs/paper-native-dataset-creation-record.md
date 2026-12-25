# Storage-native creation record: nonactivated verification contract

This change adds byte-level verification, not a storage event producer or an
independent observer. The existing receipt codec, signed operator archive pin
and PostgreSQL reconciliation permit remain authoritative for their original
limited purposes. No launcher, permission, schema, signer, or storage mutation
is added. Production signup remains CLOSED.

## Fixed native record format

The storage implementation must independently persist the exact UTF-8 JSON
array below, with no BOM, trailing whitespace, extra fields or alternate
serialization. The digest is SHA-256 over those exact bytes (lowercase hex).
The witness must acquire the record from a protected committed storage source,
not from a reconstructed receipt, administrator response, RDF marker or ordinary
provider query.

1. Version integer 1
2. Kind string paper.dataset.native-creation.v1
3. Provider origin
4. Dataset name
5. Owner WebID
6. Reservation UUID
7. Exact issuer-signed ticket SHA-256
8. Assembler SHA-256
9. Storage service UUID
10. Storage generation UUID
11. Native creation event UUID
12. Committed-at milliseconds (safe integer)

The independent receipt binds the raw record digest. The separate signed archive
observation authorization also pins that digest. The new verification function
requires the original expired signed ticket, the separately acquired native
record bytes, the independently admitted event pin, the existing receipt and
receipt pins. It rejects any mismatch, noncanonical encoding, oversized record,
live claim, unqualified issuer/witness signature or inconsistent service and
generation. The function cannot certify whether its input actually originated in
a committed storage transaction; its return explicitly denies that certification
and denies completion.

## Producer boundary still required

The upstream Jena 3.17 ActionDatasets creation path at commit
b7771659567e75cb6fcbc8666bad5250a78ac22e writes a record copy and configuration,
builds and registers the service, sets HTTP success, then commits its system
transaction. The creation-record mutation in that system database is commented
out. That transaction does not atomically encompass the independent dataset
filesystem and its registry. A post-response sidecar, marker insertion, or
system-transaction log alone therefore cannot certify new physical creation.

A future isolated producer must establish an exclusive, generation-bound
creation intent before the first filesystem mutation, verify the exact signed
ticket and fixed assembler, refuse preexisting or redirected physical paths,
and protect a durable native commit record against all ordinary provisioner
and data credentials. It must prove the physical dataset and configuration
are durably created before certifying the record, explicitly reconcile the
independent filesystem and transaction boundaries, and ensure a crash between
them never turns absence of an event into authority to recreate. Commit time
must be independently bounded inside the original lease; a timestamp sampled
before an unbounded commit cannot be treated as proof of a timely commit.
Uncertain timing or incomplete evidence leaves the reservation pending.
Do not silently change the current broad administrative role into a claimed
native restricted producer without actually removing bypass routes.

The witness requires independently governed read-only access to the protected
record, a separately certified storage generation and independent receipt signing
key. A restored or cloned volume cannot inherit the generation simply by
copying its marker. Archive retention, exact-version readback and current SQL
permit are separate gates. Completion must separately enforce the current
authorized PostgreSQL compare-and-set and other account evidence.

## Required real-storage acceptance tests before activation

- Preexisting dataset, config or directory: no adoption and no native receipt.
- Duplicate or conflicting ticket, concurrent callers and expired ticket:
  no second physical creation or new event.
- Kill before intent persistence, after intent persistence, during directory
  creation, before/after physical persistence, before/after record commit,
  before HTTP response and before/after independent archive write.
- Restart each process independently; compare durable record and physical
  lineage, refuse ambiguous, rolled-back or partially persisted state.
- Ordinary data and provisioning principals cannot create or mutate protected
  record bytes, invoke unscoped administrative operations, or obtain the
  independent witness key.
- Restore, clone, wrong generation, stale or substituted event, corrupted
  record, delayed commit crossing lease expiry and mismatched assembler:
  fail closed.
- Reconcile a committed record only via exact historical ticket, independent
  witness, exact immutable version and current restricted SQL permit.
- Real independent custody, physical PITR and canonical completion certification
  remain separate; a passing synthetic codec test satisfies none of them.

No native producer or real storage fault test is included here. The dedicated
Node test uses only synthetic records and keys.
