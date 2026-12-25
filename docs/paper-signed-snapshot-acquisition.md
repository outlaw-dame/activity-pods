# Signed scoped snapshot acquisition — nonactivated candidate

The operator issues a separate canonical signed acquisition authorization
under the exact signed local observation grant. The acquisition document
pins the source volume identity digest, destination identity digest and
a separately held Ed25519 acquisition public key. It cannot extend the
parent validity window. Source and destination identities must differ;
acquirer, observer, issuer and trusted operator keys must be distinct.
The original V4 reservation and ticket, snapshot, generation, assembler
and challenge remain bound through the existing observation authorization.

A signed acquisition statement binds the exact acquisition and observation
authorization digests, original ticket digest, snapshot/challenge, source
and destination identity digests, acquirer key, manifest SHA-256 and
ordered local capture/readback times after original claim expiry and within
the acquisition authorization. The verifier requires the signed observer
time to be no earlier than readback. It parses the bounded manifest,
checks scope, permitted path grammar, count and size limits, and matches
the exact signed event/seal/registration bytes to their manifest entries.
The existing signed local observation verifier remains authoritative for
the original claim and evidence signatures.

The existing hosted reconciliation reader is reused. The separate
observeHostedSnapshotEvidence API takes the same owner-only observation
and V4 documents plus the acquisition document, bounded manifest, signed
statement and public keys. It checks the pending original SQL permit
before and after verification and rechecks live authorization after
closing the SQL authority. No extra database, SQL role, write permission,
client dependency or helper-image publication. No generic receipt,
canonical completion or archive admission.

The acquisition key authenticates the acquisition assertion, not the
cloud storage provider. The digest of a volume identity is a pinned
label, not provider-authenticated lineage. The verifier does not itself
mount, acquire or read the full snapshot; the acquirer must actually run
the existing scoped acquisition and independent destination readback
under separate administration. The current candidate has no production
acquisition signer or provider API. Synthetic manifest tests and real
PG18 permit tests use disposable keys; the native acquisition tests
separately qualify real file copy/readback. A signer can lie about time
or acquisition; same-grant verification is read-only/idempotent, not a
consumed challenge or global uniqueness ledger. The local observation
signs the exact local records, not every physical file; the combined
verification binds both envelopes under the same operator scope.
The result explicitly denies provider identity verification, independent
custody, independently observed commit and completion. No live signup
activation. Next: actual independently administered acquisition/runtime
and provider identity, encrypted retention/custody, physical durability
and trusted clock proof, then independently witnessed receipt.
