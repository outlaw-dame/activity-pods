# Signed local storage observation — nonactivated candidate

The next trust boundary separates the original issuer, operator approval,
storage-local evidence and observer identity. A new signed operator
document, hosted-dataset-local-observation v1, binds the exact V4
reconciliation document hash, expired reservation and ticket digest,
configured storage service and generation, assembler digest, unique
snapshot ID, 256-bit challenge, observer Ed25519 public key fingerprint
and at most fifteen minutes of validity within the base authorization.
Issuer, staging operator and observer key identities must be distinct.
Service, generation, snapshot and reservation IDs cannot alias.

The scoped native read-only inspector now exports exact registration
bytes together with the event and seal. The observer envelope binds
these three bounded exact bytes, the original claim, the snapshot
identifier and the challenge in the distinct
paper:dataset-local-observation:v1 signature domain. The Node verifier
requires canonical JSON/base64url, the exact signed expired claim, valid
local evidence and the signed observer identity and time. A different
challenge, snapshot, key, generation, ticket or altered bytes refuse.
Repeated read-only verification of the same current scoped envelope
is idempotent; a challenge is not a consumed nonce or replay ledger.

The operator-side observeHostedLocalEvidence composition retrieves
the exact original expired ticket from the restricted PostgreSQL
reconciliation reader. It checks current owner-only authorization files
and exact read-only SQL permit before and after verification and
closes the SQL authority before returning, with a final authorization
check. This is not atomic with revocation or an external operation;
no permission to write a ledger, issue a native commit receipt or
complete an account is introduced.

The actual Jena test reads all three records from the isolated
read-only inspector; a disposable observer key signs those bytes and
the verifier exercises historical time using an explicit fixture
projection, not a measured clock. A separate real PG18 proof checks
the current expired-claim permit and signed operator document using
synthetic local records and a throwaway observer key. Neither test
establishes a separately administered observer, real snapshot
lineage, physical commit provenance or independent immutable custody.
No production signing service, snapshot acquisition API or credentials
are added. The fixture signer must not enter any hosted helper image.

The remaining architectural requirement is a separately administered
observer with independently acquired consistent storage evidence,
qualified clock and lineage, physical durability and immutable custody.
A snapshot ID or public-key fingerprint is only an authenticated label
until the actual snapshot acquisition and key custody are certified.
The existing local event/seal proves local observations, not a physical
commit timestamp or activation after a crash. Do not transform it into
the independently witnessed native creation record. No release or
canonical completion. Production signup stays CLOSED.

## Hardening

The signed observation includes SHA-256 of the exact canonical signed
operator observation envelope, in addition to the base-document digest
and challenge. Reissuing the authorization with a different validity
window (even if the challenge is unchanged) invalidates the old
observation. Noncanonical operator envelopes or payload encodings are
refused. Repeated verification under the identical current authorization
remains intentionally read-only and idempotent, not a nonce consumption
protocol. The first draft wire format is superseded before activation.
