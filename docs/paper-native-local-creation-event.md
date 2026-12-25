# Native local creation event candidate

The exact native Jena action now writes an event after SYSTEM.commit()
and the existing forced registration record, but before goActive().
The private exclusive event record binds original signed ticket digest,
assembler, provider, dataset, reservation, configured service and
generation, a fresh UUID and the exact local registration digest (which
binds config and initial physical layout). It samples local time after
registration, then forces the event file and journal directory. A second
local time sample after that force is recorded in a separate exclusive
seal bound to the exact event digest. Both samples must be within the
original claim lease, in order, with an elapsed monotonic admission budget.
The seal itself can finish persisting after the second sample; it does
not claim that seal persistence or endpoint activation occurred at that
sample. No automatic retry, cleanup or reissuance. Missing or malformed
event/seal refuses startup for published configurations. Old eventless
candidate volumes require explicit reconciliation; never fabricate them.

The local event uses a distinct paper.dataset.local-creation-event.v1
domain, NOT the existing independently witnessed
paper.dataset.native-creation.v1 record. It intentionally cannot satisfy
that codec or canonical completion. The local time samples are not an
independent clock or a certified physical TDB2 commit instant.

The scoped inspect-event CLI uses exact dataset/reservation, verifies the
original historical issuer signature and dual intent slots, exact private
config, layout and registration, then validates event and seal. It returns
only the exact local event/seal bytes. It does not run the HTTP server or
create/repair storage. The real fixture invokes a separate networkless
container with read-only filesystem and volume, dropped capabilities and
no provisioning/data/TLS credentials. Run against a stopped volume or an
independently qualified consistent snapshot, not a racing writable mount.
This is independent execution, NOT independent administration or custody.
A same-UID/privileged rollback or forged local clock remains outside the
guarantee. The Node verifier checks exact canonical bytes and the original
ticket at the local sample and explicitly denies independent commit or
completion authority.

Tests exercise real Jena, exact read-only event bytes, historical Node
binding, missing event/seal and changed seal refusal, wrong reservation,
scope and time refusal. Real PostgreSQL regression continues to preserve
pending state. Next gate: independently controlled storage/clock
observation with qualified physical durability and generation lineage;
only then construct the existing native commit receipt and immutable
custody contract. No live deployment or signup activation.

The dedicated inspection launcher now enforces a read-only /fuseki mount,
no nested mounts, no storage credentials or JVM injection variables, and a
nonblocking shared lock on the exact same directory as the native/legacy
writer's exclusive lock. The actual fixture rejects writable mounts,
credential-bearing inspection and a concurrent current writer. These are
local trust-boundary controls; exclusive custody and older-image exclusion
remain independent operational requirements.
