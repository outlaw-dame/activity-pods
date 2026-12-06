# Storage generation transition reservation — NONACTIVATED

The first generation-transition reservation uses the existing dedicated
PostgreSQL reservation schema, not an OAuth generation or another database.
A database owner must first register the exact original storage service,
generation and independently retained whole-volume checkpoint digest.
The digest is an opaque pin, not a claim that a scoped Pod digest certifies
the entire volume. The new function never creates a baseline from a request.
It row-locks the matching baseline and inserts at most one proposal for
that service with a fresh operation UUID, new generation UUID and exact
proposal digest. Concurrent proposals serialize; only one can succeed.
A retry after an ambiguous commit cannot take over, replace or reactivate
the reservation. The operator can reconcile the exact stored proposal.

This is a nonactivated first-transition-only ledger: no expiry, cleanup,
rollover, completion, promotion or writer admission API. The function is
SECURITY INVOKER with fixed search path and no PUBLIC execute permission.
No existing worker, issuer, provisioner or reconciliation role is granted
read or write access. The existing live PG18 test exercises missing and
wrong baselines, conflicting generation, concurrent independent database
sessions, lost acknowledgement, preservation of the original baseline and
actual restricted-role denial. This migration is applied only by that
disposable test; it is not in the production startup path.

The database owner can still modify or restore PostgreSQL. Local
uniqueness is not an independently nonrewindable high-water witness.
The proposal digest is not a signature verification or provider lineage
proof. The reservation does not stop Jena or fence a live storage writer.
Do not interpret a successful SQL return as authority for an external
operation. Before any writer activation, require independently retained
whole-volume checkpoint and exact provider-authenticated attachment,
external high-water CAS and immutable evidence, exclusive old writer
fencing, qualified new-generation admission and preservation of original
native events and layout. The existing strict native gate is unchanged.
Do not activate signup or apply this migration to a live database.
