# Encrypted acquisition retention rehearsal — nonactivated

The actual signed native acquisition test can use an externally prepared
LUKS2 encrypted ext4 filesystem as its destination rather than a Docker
volume. The existing signed acquisition, mount identity, readback and
reconciliation verifier remain unchanged. No new runtime dependencies,
database roles, authorization formats or provider-specific control plane.

A dedicated GitHub-hosted Linux fixture creates a fresh sparse 3 GiB backing
file and loop device, verifies its backing path, generates independent
random 256-bit disposable key material in /dev/shm, formats LUKS2,
and creates a fresh ext4 filesystem. The acquisition container uses a
distinct private bind mount on the encrypted filesystem. It exercises
the existing real Jena capture, signed readback and fault tests. The
fixture retains only the exact snapshot ID and manifest hash for a
subsequent block-device recovery test.

After the acquisition process exits, unmount and close the mapping,
verify the mapping is absent, refuse an incorrect key with
--test-passphrase, reopen the mapping read-only with the original key,
check the kernel block-device read-only flag, mount read-only without
journal replay, and run the existing complete native content verifier
against the original pinned manifest digest. This is an orderly
close/reopen test, not a power-cut or hardware durability experiment.
Cleanup targets only the freshly created mapping, loop and scratch
directory; no recursive cleanup of mounted storage. No keys, snapshots
or private data are uploaded as workflow artifacts.

The disposable runner is one administrator. Passing this fixture will
qualify actual encryption and recovery of the scoped evidence copy,
not independently held production keys, provider-authenticated source
lineage, real independent custody or deletion guarantees. The plaintext
source and process memory are outside the at-rest destination control.
The test KDF settings are bounded for a randomly generated disposable
key, not a password or production key-management policy. LUKS2 provides
confidentiality at rest, not a substitute for authenticated content
readback, immutable custody or physical commit evidence.

Production requires a separately administered acquisition-capable
storage host, authenticated provider volume/attachment identity,
approved key custody and retention lifecycle, source readonly and
destination isolation enforced by that host, independent clock and
power-loss qualification, and the existing immutable witness receipt.
The current Railway staging volume and services must not be moved or
modified to perform this rehearsal. No deployment or signup activation.

The first 256 MiB fixture failed inside native capture; the generic
controller error did not expose the Java cause. The copy materializes
sparse source files, so the revised fixture covers the complete 2 GiB
admitted logical cap plus filesystem/encryption overhead. Native capture
now preflights usable destination space with conservative metadata slack
before exclusive allocation; an actual 1 MiB tmpfs test must return the
specific capacity refusal with no output entries. This is not a quota
reservation and later space exhaustion remains fail-closed. Cleanup only
closes the claimed fresh mapping and detaches the verified loop backing
when unmounted. No data-bearing volume is used.
