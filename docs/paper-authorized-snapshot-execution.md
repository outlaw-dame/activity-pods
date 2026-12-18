# Authorized snapshot execution — nonactivated candidate

The dedicated fixed-entrypoint acquisition image uses the existing
operator-signed V4/observation/acquisition verifier. It reads fixed
owner-private bounded files from a read-only /input mount and a distinct
read-only /keys mount. It verifies possession of the pinned acquirer key,
the exact historical expired ticket bytes and issuer key, and the
assembler digest after substitution. It computes local source and
destination identity digests from Linux mountinfo major/minor, mount
root and filesystem device/inode. These must match the signed grant
before any copy begins. Source must be read-only, destination writable;
the existing native launcher additionally enforces distinct non-aliased
mount roots and shared/exclusive locks. Recheck input/key bytes, mount
identity and grant immediately before dispatch and after return.

Only the fixed native capture command is dispatched, with a clean
allowlisted environment and exact admitted dataset, reservation,
snapshot, ticket and assembler hashes. Native code compares the
journal intent against the pins and enforces grant expiry throughout
the copy. The process has a bounded elapsed timeout, kills the direct
exec child on timeout and never retries or adopts incomplete copies.
It emits the manifest digest only on success. It does not sign a
readback assertion or grant canonical completion. The existing separate
readback launcher must run without the source mount.

The candidate image includes the digest-locked official Node executable
and its private C++ runtime libraries (not the JVM library directory),
the existing release/claim verifiers, controller and
qualified native image. No application dependencies, Docker socket,
SQL client, provider credential, network listener or archive client.
Actual CI uses network=none, read-only root, dropped capabilities and
separate private volume mounts. The native source journal is owned by
root in this existing rehearsal image, so this controller currently
runs with that UID inside the restricted container; non-root custody
mapping remains unqualified. The production trust configuration
refuses the throwaway test operator; only the explicit test wrapper
injects disposable trust. Test waits for the real claim lease to expire,
rejects mismatched mount/key and writable source with no destination
entries, then exercises actual copy, separate readback and replay refusal.

Local mount identity pins are not cloud provider identity verification.
A separate administrator must authenticate provider volume/attachment
identity, supply the operator pins, enforce the fixed entrypoint and
mounts, and hold the acquisition key independently. Raw native capture
remains available in the nonactivated fixture image, and an administrator
who can override the entrypoint can bypass this controller. It is not a
security boundary against a privileged same-host actor. The source
read-only lock is advisory. The controller does not read a live SQL
permit; the existing later reconciliation still requires one. A signed
grant's expiry is locally enforced but no distributed revocation guarantee
is made. The selected Node base digest is locked; runtime compatibility and
vulnerability scanning must pass before publication.
No independent physical commit time, hardware durability, encryption,
retention, immutable custody, production deployment or signup activation.

Hardening: compare all four mount roots (including the input and key
mounts), reject ambiguous escaped mount roots and ancestor/descendant
aliases, and recheck them before dispatch and after return. Also check
elapsed monotonic time and nonregression of wall clock after the final
input recheck. Actual fixture exercises input/key and destination/key
alias refusal. These are local checks, not protection from a privileged
host or whole-device rollback.
