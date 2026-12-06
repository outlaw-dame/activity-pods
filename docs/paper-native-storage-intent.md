# Native storage intent candidate

This candidate introduces an in-JVM Java 17 primitive, not a servlet, service,
or deployed Jena patch. It cross-verifies the existing Node Ed25519 ticket
codec, exact pinned issuer SPKI and fixed template bytes. It refuses altered
assembler bytes, wrong mount marker, invalid or expired claims. Its live time
check is intentionally stricter than the Node codec: no future-issued claim.

The journal directory must be separately initialized with mode 0700, no
symlink components, and a mode 0600 generation file consisting of storage
service UUID, newline, generation UUID, newline. The configured identity and
template/key digests must originate from independently admitted deployment
configuration; the candidate does not yet establish that admission. The
directory and its ancestors must be controlled by the storage trust boundary
and not writable by ordinary provider or provisioner principals. A same-UID
or privileged filesystem adversary is outside the primitive's guarantee.

Reserve the reservation slot then dataset slot using CREATE_NEW, write exact
canonical intent bytes including the original signed ticket, force the file,
then force its parent directory. Success requires both durable slots and a
current lease. An empty, corrupt, partial or existing slot is never adopted,
removed or reused; a losing conflicting reservation remains burned. No
automatic retry is safe for this write. On restart the same journal denies
replay. Independent processes on a single qualified Linux filesystem compete
on atomic file creation; this is not a distributed filesystem or replication
claim. Two slots are intentionally not atomic as a pair; the intermediate
state is fail-closed and cannot grant creation. The marker is not independent
lineage certification, and rollback of the entire volume can defeat the local
fence without external generation/custody controls.

The test uses real JVM processes and filesystem calls, Node-issued tickets,
concurrent contenders, abrupt process exit after admission and seeded partial
slots. It does not establish power-loss durability, crash injection between
individual fsync calls, Jena runtime compatibility or physical dataset creation.
A successful intent is not a commit event, witness receipt, recovery grant or
account completion. No listener or storage image changes. No native commit
time can be inferred from the intent timestamp. Do not wire it into the
existing broad admin API before restricting bypass operations and qualifying
physical path ownership and exact persistence. Signup remains CLOSED.

## Canonical transport candidate

The fixed future request carries the exact signed canonical payload in
x-paper-claim-payload and the exact signature in x-paper-claim-signature,
both unpadded base64url, with the rendered fixed assembler as bounded UTF-8
text/turtle. The Node encoder checks pinned issuer/template and claim.
The JVM independently checks canonical bytes, fixed audience and scope,
signature, lease, exact assembler and durable slots. Reject duplicate
headers, non-identity encodings, ambiguous content types and oversized
bodies before invoking this method in the future restricted endpoint.
No current HTTP client or servlet is modified. The wire material is a
short-lived provisioning capability; never log header contents.

A separate CI job inspects and executes the exact upstream image digest
observed during PR #422 (sha256:e6098e796b8594353bd157ec9017976d65538e542884d3287390197208076561)
with no network, a read-only root and a disposable mounted journal. The
test exercises its Java runtime and restart across containers, not a
Fuseki servlet, TDB transaction, production image or live Railway volume.
If the existing image runtime is incompatible, do not silently substitute
an unqualified base image or weaken Ed25519 verification. Qualify a pinned
compatible runtime with WebACL, native TLS and real-storage tests first.

The initial real pinned-image test (job 146095360243) found OpenJDK
1.8.0_504 and an UnsupportedClassVersionError (61 vs 52). This is a
confirmed compatibility failure, not a synthetic assumption. The legacy
image must remain unable to admit native claims. The separate
hosted-native-java17.dockerfile copies the exact existing SemApps application
distribution into a digest-resolved Temurin 17 Alpine runtime, without
copying its Java 8 JRE or installing more packages. It uses the existing
native TLS entrypoint unchanged. CI must prove the real new JVM's mounted
journal and repeat the actual Jena TLS/WebACL, persistent restart and
credential-rotation proof. The legacy negative test remains explicit.
The selected Java base digest must be locked after qualification, before
publishing an image. No actual Jena native endpoint or image deployment is
authorized here. This is not a Jena-version upgrade or a vulnerability scan.

## Restricted native endpoint and restart candidate

The exact qualified Java 17 base is eclipse-temurin@sha256:2b4113ae80e31f103b284dd3bc3e008add670cf8555417b5b289fa1128f2f0a3; the Jena/WebACL distribution remains the previously pinned digest. The separate native classpath overlay compiles against the actual image jars and replaces the broad dataset administration action with fixed signed POST and exact item GET. Shiro denies other administrative routes. The candidate checks the authenticated TLS provisioning principal, canonical wire headers/body, lease, exclusive intent, and absence of all data/ACL/mirror/configuration paths before assembler construction. Configuration is staged outside the scan directory, forced, and exclusively published via hard link only after physical paths appear. No production launch or native SQL dispatch is wired.

The restart guard re-verifies both exact durable intent slots against the original issuer signature and pinned assembler even when the claim has expired. It requires the published configuration to be the same private inode as the staged file, an exact local post-registration acknowledgement binding the ticket, assembler, generation and config digest, and all configured physical directories to exist and be nonempty. Startup refuses an ambiguous config instead of letting stock Jena reconstruct missing directories. Orphan physical paths without a published config are not adopted or removed. A newly built broad-admin launcher refuses a native journal volume. The old previously built image must also be operationally prohibited from accessing this volume.

The local acknowledgement is not independent native commit evidence. The restart check does not establish completeness or durability of every TDB2 file, independence of the generation marker, power-loss/restore fencing, historical issuer-key rotation, or archive custody. A missing or partial acknowledgement causes startup refusal and requires restricted operator reconciliation. These are separate gates; signup remains CLOSED.

## Initial TDB2 physical layout and restart inventory

For the exact pinned disposable Jena image, source review of
jena-db/jena-tdb2 DatabaseOps, StoreParamsConst, TDB2StorageBuilder,
jena-dboe Names and BPlusTreeFactory at
b7771659567e75cb6fcbc8666bad5250a78ac22e shows that an existing nonempty
directory can still lead to new Data-0001 storage or missing index
components being created. The native candidate now checks the expected
initial generation and required B+tree, node, prefix, lock and journal
files before publishing configuration. The bounded inventory binds local
filesystem device/inode, owner and mode; checks all initial entries, refuses
symlinks, cross-device changes, nonregular files, hard-linked components
and unexpected generations; forces each file and its parent directories.
The local private layout record is linked to the registration digest and
rechecked read-only before startup. Registration stays offline until the
local record is written. Reverse registration scan refuses a vanished
published configuration. Streaming startup verification is proportional
to registered services, with bounded per-service component inventory.

This is a local initial-layout guard, not a hash of mutable data files,
an independent storage observation, a proof that every mmap/cache write
was flushed, or a certified physical commit timestamp. Local inode
identity is meaningful only inside the qualified mount/filesystem; it
cannot establish independent lineage or prevent privileged rollback.
This initial-generation-only candidate deliberately refuses compaction,
component replacement, unqualified relocation or old layoutless
volumes. A maintenance and generation transition contract is required
before operational use. No automatic repair/adoption and no issuance of
a native creation receipt. The signed V5 response protocol detects an
ordinary legacy endpoint before POST, but it relies on exclusive custody
of the pinned native TLS identity; a legacy process reusing that identity
between requests is not independently ruled out by headers alone.

### Additional pre-release hardening

Both current rehearsal launchers take a nonblocking exclusive advisory
lock on the mounted directory before reading or writing generation state,
including before a native journal exists. The lock must survive JVM exec;
concurrent native startup against the same volume and fresh-volume
contention across launcher modes are explicitly exercised in CI. Nested
mountpoints below /fuseki are rejected even on the same backing device. This is a qualified Linux local filesystem
lock, not distributed fencing or protection against older images or a
privileged process ignoring the lock. Mount assignment and exclusion of
legacy images remain operator requirements.

Creation has a four-slot nonqueued admission bound and a five-second
monotonic body-read budget checked between reads (a blocked read remains
subject to Jetty idle timeout). The temporary RDF assembler model is
closed. The service-local provisioner rejects accessor-based or extended
ticket envelopes and uses the same immutable snapshot for proof, SQL and
wire construction. No POST retry is introduced.

Restart verifies exact hard-link counts (two for published/staged
configuration, one for private journal records), stable file identity and
metadata across reads, same-device physical directories, and nonempty
required initialized B+tree files. A staged configuration or layout with
no registration is now a startup refusal, even when both outward records
are missing. This trades availability for fail-closed recovery; no
automatic repair or deletion of incomplete state. In-place zero-length
state truncation is detected, not arbitrary nonzero corruption or
privileged rollback. The real fault tests restore the original records
and contents before restarting. Independent physical commit, power-loss,
maintenance/generation transition, custody and completion are not
certified by this work.
