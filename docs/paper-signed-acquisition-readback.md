# Signed capture and destination-only readback — nonactivated candidate

The existing authorized acquisition controller now signs a narrowly scoped
capture handoff only after the native copy succeeds and live authorization,
mounts, input bytes and elapsed budget are rechecked. The handoff binds
exact acquisition/observation authorization digests, source/destination
identity digests, snapshot, challenge, acquirer key, manifest digest,
ticket and local post-copy time under a distinct capture signature domain.

The same fixed image has a separate readback invocation with no source
mount, a read-only destination, and separate read-only input/key mounts.
It revalidates the original expired claim and current grants, verifies the
capture signature and exact scope, checks the actual destination mount
identity, runs the existing complete Java destination readback and
checks the manifest digest. Only then does it sign the existing
paper.dataset.snapshot-acquisition.v1 statement, using the local post-copy
and post-readback times. No new SQL authority or dependency. The
existing reconciliation verifier still requires a separate signed
observer envelope and current SQL permit.

Capture and readback are separate processes under the same authorized
acquirer identity, not two independently administered witnesses. Their
local clocks and trusted controller are not independent hardware commit
evidence. Repeated readback is read-only and may sign again within the
same grant; no global consumption or exactly-once signing is claimed.
A privileged host/entrypoint override or key custodian can bypass the
controller. Provider-authenticated volume identity, independently
administered storage, encrypted retention, clock/durability qualification
and immutable custody remain required. No live data or production signup.

Readback hardening: retain a shared destination directory lock in the
controller itself through the native readback, signature and final grant
checks. The child obtains a compatible shared lock. A competing current
writer with an exclusive lock refuses readback. Reject regression between
successive wall-clock samples, not only relative to process admission.
Lock release precedes output transport; the statement describes the
verified historical readback, not continuous immutability. Privileged
noncooperating writers remain outside this advisory boundary.
