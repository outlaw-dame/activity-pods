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
