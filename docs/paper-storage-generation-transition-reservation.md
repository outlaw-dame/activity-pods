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

## Independently pinned first-transition archive receipt

The nonactivated storage transition verifier reuses the existing portable
S3 exact-version compliance reader. A distinct Ed25519 witness signs the
exact provider, service, previous generation and whole-volume checkpoint,
candidate generation, operation and proposal digest, with pinned operator
and witness key identities and historical observation time. The expected
fields, receipt hash, exact object version and witness key must be obtained
outside the inspected SQL database and archive, from independent custody.
The archive key is fixed per provider and storage service for the first
transition, not derived from a candidate or operation ID. A competing
proposal cannot select a different object key within that namespace.
The reader checks one current version, no delete marker, COMPLIANCE lock,
retention, bounded body and exact signature and digest, then rechecks the
current object version and bucket policy. The existing OAuth and dataset
entrypoints cannot select this namespace. The real PG18 reservation test
feeds its winning row into a disposable signature and synthetic S3 reader,
including fork, changed-version, delete marker, governance, altered bytes
and freshly signed substituted-field refusal. No cloud request or object
write is made by the test.

This is historical receipt verification only. A provider can return a
coherent stale view, and an administrator can replace locally configured
pins. Neither a signature nor retention on an individual object proves
independent nonrewindable high-water. A separately administered pinned
current-state authority, live custody qualification, provider attachment
lineage and exclusive writer fence remain necessary. No production grants,
transition activation, signup or new runtime dependency.

## Current checkpoint reconciliation — fixture only

The candidate read-only reconciler requires an exact independently pinned
transition receipt, exact archive identity/version, and a separate
Ed25519 current-checkpoint public key distinct from the operator and
historical witness. It reads the actual baseline and reservation join
by service, verifies the immutable receipt through the existing archive
reader, generates a fresh 256-bit nonce, requests current state by subject
and nonce only, and verifies the signed canonical response. The response
binds the reserved first-transition sequence, all reservation pins, archive
provider/endpoint/bucket/key/version, receipt digest and issue time. No
caller-supplied proposed state is sent to the authority. The second SQL
read must still match. Bound both SQL reads and authority request; reject
stale, future, replayed or inconsistent responses and do not retry.

The real disposable PG18 fixture deletes and substitutes committed owner
rows to emulate a restored or divergent reservation, then restores the
original test reservation. It also withdraws the row during the challenge
request to exercise the final SQL check. These destructive fixture actions
never appear in the reconciler. The authority and S3 responses are simulated,
with actual distinct Ed25519 keys. The reconciler is explicitly test-gated
and does not activate a new generation or grant writer permission. It is
not an independent current-state server; the independent authority must
consult its own nonrewindable state and enforce writer exclusion. SQL reads
are not atomic with external observations and a change after the last read
is possible. No physical cross-host fence, trusted clock or provider custody
is certified. No live database change, new schema or runtime dependency.

## Read-only checkpoint authority responder — fixture only

The existing independent-authority directory now contains a distinct
storage first-transition responder. It shares the existing canonical
response codec with the SQL reconciler and follows the OAuth authority's
read/verify/sign/recheck pattern without using an OAuth generation as a
storage generation. The responder accepts only an exact subject and
nonce. Its fixed operator configuration selects the service, archive,
public witness and current signer. It reads the separately provisioned
checkpoint bytes, validates canonical scope, checks the existing exact
version COMPLIANCE receipt, rereads the checkpoint, asks an external
signing adapter for a signature, verifies that signature, then checks
both the archive and persisted bytes again before returning. Missing or
changed state fails closed; no implicit genesis, repair, CAS from a
caller-supplied proposal, automatic retry, writer permission or activation.
The responder is test-gated and is not a listening service. Tests use an
owner-private disposable checkpoint file outside SQL and real Ed25519
signatures, reconstruct the responder, and refuse missing/changed state,
wrong signer, alternate subjects, extra caller proposal and archive forks.
The local fixture file is not a certified independent or nonrewindable
store; reconstructing a JS object is not a cross-host restart proof.
A real independently administered monotonic store, signer custody,
transport, authenticated storage lineage and exclusive writer fence
remain production gates. The responder cannot create or advance the
checkpoint; that separate provisioning/advancement boundary must be
qualified before use. No live infrastructure or new runtime dependency.

## Explicit first-checkpoint provisioning — fixture only

A separate one-shot candidate accepts an operator Ed25519 approval binding the exact checkpoint bytes, distinct current-authority key and a maximum five-minute validity window. It verifies the existing immutable receipt, reads the independently configured store, attempts create-if-absent at most once, reconciles ambiguous acknowledgements using exact readback, and rechecks receipt and state before returning. An existing different checkpoint is refused and never overwritten. An exact existing checkpoint is idempotently reconciled without another write. The challenge responder remains read-only and cannot invoke provisioning. Adapter CAS is simulated in the PostgreSQL proof; it is not certified cross-host atomicity, durability, nonrewindability, independent custody or physical writer fencing. No live credentials, new schema or runtime dependencies. All outputs remain nonactivating.

The persisted fixture checkpoint also carries the exact approved current-authority key digest. The responder refuses the old unbound record format or a different configured signing key; there is no automatic key migration. Tests cover an expired correctly signed provisioning grant and substitution at both provisioning and response time.

## Separate PostgreSQL checkpoint store candidate — fixture only

A dedicated disposable PostgreSQL 18 server (not the canonical account ledger) implements one-row immutable first-checkpoint creation using INSERT ON CONFLICT DO NOTHING, separate reader and restricted function-only writer credentials, no owner membership, no update/delete/truncate grant, and synchronous commit/fsync/full-page-write checks on the same statement. The adapter is subject-bound and returns no release authority. A separate CI workflow races two actual client processes, tests denied mutations and unsafe durability settings, kills and restarts the database server, and reads the retained winner. This is a same-host disposable server test, not evidence of independently administered production custody, TLS transport, cross-host exclusion, power-loss guarantees or protection from privileged rollback/PITR. The separate server is a candidate persistence substrate; a nonrewindable externally retained high-water and independently controlled deployment remain mandatory. No new package dependency or canonical account schema change.

The disposable schema additionally constrains the exact fixture subject at SQL level; a raw writer connection cannot create another subject. The adapter rejects malformed/noncanonical checkpoint bytes, invalid generation/operation IDs, missing digest fields and overlapping authority keys. This is structural validation, not signature verification: the existing provisioning and reconciliation layers remain necessary, and a privileged database administrator can still restore an earlier state.

The writer has no direct table privileges. The sole SECURITY DEFINER create function is owned by the non-login schema owner, uses a fixed search path, checks the original login identity, exact fixture subject, bounds and durable PostgreSQL settings inside SQL, and performs only insert-if-absent. Tests refuse direct table insertion and function calls with unsafe synchronous commit or an unauthorized subject. Cryptographic grant verification still belongs to provisioning, not to this storage-only function; direct access to its restricted login must remain independently controlled.

## Signed provisioning into actual checkpoint persistence — fixture only

The current responder now requires independently configured operator public key, exact signed provisioning grant and original validity window. Every retained checkpoint read verifies the operator key pin and Ed25519 signature over the exact canonical bytes and authority key; a database row alone or a valid archive receipt alone cannot trigger signing. Historical approval can be read after grant expiration but cannot create state, certify when the row committed, or confer writer authority. The original short-lived grant check remains mandatory on provisioning. The separate PostgreSQL workflow adds a fresh database job that exercises real signed provisioning, an injected lost acknowledgement after an actual committed write, exact idempotent readback, a separately constructed read-only responder, refusal of a valid signature over a different checkpoint and a read-only historical approval. S3 responses and custody remain simulated. No new runtime dependency, production wiring or release authority.

The responder also refuses future-dated approval and a grant whose expiration is not later than the signed receipt observation time. This eliminates internally inconsistent historical approval windows, without asserting a trusted clock or attesting to the actual signing/commit time. The lost-ack test asserts the real create result outside the swallowed transport-error path.

## Verified private checkpoint sessions — fixture only

The signed-persistence proof now opens dedicated, privately owned pg Client sessions using the existing pinned CA verifier, fixed loopback fixture DNS name/database/roles, explicit connection options and a live pg_stat_ssl check. The restricted login has no plaintext host access in this fixture. The caller receives only subject-bound store methods and close, not a raw client, transaction or query interface; each session refuses concurrent outstanding requests, and errors poison the session rather than retry a write. A read-only responder receives only a separate reader session. Tests exercise wrong CA pin, different valid CA, wrong hostname, plaintext refusal, closed session and the signed actual persistence path. This does not certify production transport configuration, independent CA or credential custody, cross-host network behavior or externally nonrewindable state. The low-level disposable raw adapter remains available solely for the SQL race/privilege fixture.

The private session adapter also rejects evidence if its connection is closed or broken while a query is outstanding, shares one idempotent close promise, and refuses a concurrent query rather than queueing unbounded work. The actual TLS fixture tests overlapping reads, in-flight closure and refusal when global TLS verification is disabled.

## Independent retained first-checkpoint commitment — fixture only

A fourth distinct Ed25519 key signs a fixed first-checkpoint commitment binding the subject, exact persisted bytes digest, exact operator approval input and signature digest, operator/witness/current/commitment key pins and original grant window. The signed observation timestamp must lie within the grant window. The responder must read a separately configured exact-version Object Lock commitment in a dedicated namespace, using the existing provider-neutral read-only verifier, both before and after signing. It refuses missing, conflicting, deleted, rewound, governance or tampered commitment history. A v2 challenge/response domain includes the independently pinned commitment digest; v1 responses cannot satisfy v2 reconciliation. The actual separate PG18/TLS proof uses privileged disposable row deletion/replacement to model rollback, retaining the simulated commitment and refusing issuance. A valid reissued approval over identical bytes is refused unless it matches the independently retained commitment. Historical read-only approval is exercised with simulated wall-clock advancement. The independent commitment signer and archive are simulated; this is not proof of publication, actual independently operated nonrewindable retention, clock trust or cross-host fencing. No production release or new package dependency.

The responder additionally compares signed observation timestamps and refuses a commitment predating the reservation receipt. The verifier snapshots canonical commitment pins before verification and does not reread mutable caller objects. Tests refuse a missing commitment pin, shared commitment/approval key, shared archive reader, valid signature over an impossible observation order, and v1 challenge/response downgrade. The v2 reconciler requires an independently supplied exact commitment digest.

## One-shot initialization claim — fixture only

Before an absent checkpoint may be created, a separately supplied claim adapter must atomically consume the fixed subject once, binding exact checkpoint bytes and the exact signed operator approval. Only an explicit winning create acknowledgement followed by exact claim readback and a second absent-row check permits the single database create. An ambiguous claim acknowledgement, consumed claim with missing database row, missing claim with existing database row, or conflicting claim is refused; no retry/reseed or automatic recovery. Exact existing row and claim may reconcile idempotently. This deliberately sacrifices availability after a crash between claim consumption and database creation, requiring an independently audited operator recovery procedure. The current claim adapter is simulated, not independently durable or nonrewindable. Tests exercise missing database commit, lost claim ACK, concurrent consumption, actual privileged database deletion without reseeding, and a response deadline check before invoking the signer. No production wiring or new dependencies.

## Separately authorized one-shot commitment publication — fixture only

A fourth-key-signed exact commitment envelope and distinct operator publication signature bind the fixed archive key, exact envelope digest, provider/endpoint/bucket and original grant window. The publisher verifies the original operator grant, actual checkpoint readback and consumed initialization claim, original immutable reservation receipt and signed observation order; it consumes a separate publication claim before a single conditional PutObject (IfNoneMatch: *). It requires one SDK attempt and exact immutable version readback, reconciles a lost PUT acknowledgement without retry, refuses republishing when a consumed claim has missing archive state, and rereads checkpoint and claims before returning. The current proof uses actual PG18/TLS readback with simulated S3 and claims; no real conditional-write or independent custody certificate. No automatic repair or new dependencies.

Publication and initialization now share the canonical consumed-marker encoder rather than maintaining duplicate byte layouts. Publication refuses reuse of the reservation archive reader as writer, checks its consumed publication claim and single-attempt writer configuration again immediately before PUT, and tests both an ambiguous publication-claim acknowledgement (zero PUTs) and a failed PUT with an already consumed claim (no second PUT). These remain deliberately fail-closed fixture paths.

## Immutable S3 consumed-claim adapter — NONACTIVATED

Both claim types share one canonical subject-bound codec and fixed per-subject/type key. The new S3 command adapter requires an independent operator signature binding exact marker digest, key, provider/endpoint/bucket and short grant; no arbitrary key or subject, no mutation API on read-only pinned recovery, no generic delete or overwrite. A conditional PUT must return a valid explicit success/version and pass exact-version COMPLIANCE readback; lost/ambiguous ACK is never a winning claim. Per-instance attempt latch is never reset; version observation is sticky and pinned recovery refuses missing/rewound history. Full version listing, policy and bounded abort-aware readback reuse the portable verifier. The PG18/TLS signed proof now exercises the new adapter for both claims, with synthetic S3 responses; race, cross-subject, corrupt history, lost ACK, retry and cancellation tests are included. This is not live S3 conditional semantics, external custody or durable high-water certification; simultaneous loss of archive and external pins can still mimic genesis. Independently retained version pins and operator-administered credentials are required before any release. No new dependencies or production activation.

Read-only recovery now requires an additional operator signature over the exact original claim archive authorization digest and exact retained version. A missing pin, substituted version or invalid recovery signature is refused at construction. Historical read-only verification remains possible after the write grant expires, but expired write admission is refused. Cancellation is checked both before and after a bounded transport result; malformed JSON is sanitized to the claim refusal code.

A validly scoped remote read failure permanently blocks mutation on that adapter instance; a later empty listing cannot reinterpret corrupt or unavailable history as genesis. Cross-subject input is rejected before this latch is changed. Recovery reads remain possible and writes recheck the latch immediately before PUT. Tests cover truncated history followed by absence and cancellation during the pre-write listing. The latch is process-local defense in depth, not a substitute for independently retained pins or nonrewindable custody across restarts.

## Durable attempt journal — NONACTIVATED

Every writable immutable claim adapter now requires an independently operator-signed assignment to an existing owner-private Linux directory, binding its canonical path, device and inode and the exact claim archive authorization digest. Fixed subject/type attempt slots are created with O_EXCL through an opened directory descriptor, with file and directory fsync before any S3 PUT. Existing, partial or symlink slots deny, even after adapter reconstruction or reissuance of a grant. No deletion, initialization, replacement or automatic repair API exists. Read-only recovery has no journal writer. Tests use temporary same-host directories; actual filesystem persistence is not independent administration or privileged rollback/power-loss certification. The fixed directory must be separately provisioned and its assignment retained independently. Loss/rewind of both the journal and archive remains a release blocker. The integration test cleanup only removes disposable CI directories, never actual retained custody.

Additional real separate-process proof races two Node processes against one journal directory, then starts fresh processes against the retained marker, a differently signed reissued grant, partial marker, symlink marker, unsafe directory mode and replaced directory inode. All must fail except the single original durable create. This tests local process restart and ordinary filesystem semantics, not abrupt power loss or administrator rollback resistance. Directory identity and ownership are checked again after fsync; both descriptors close even if the first close fails.

## Signed read-only recovery manifest — NONACTIVATED

A distinct fifth Ed25519 recovery key signs a canonical manifest binding the exact checkpoint, original provisioning approval, all key fingerprints, exact commitment archive destination/version/digest and both consumed claim archive authorization digests, marker digests, signed version recovery pins and retained versions. The file digest and recovery key must be pinned outside the inspected state. Recovery reads the owner-private file before and after actual checkpoint/claim/commitment verification; malformed, missing, changed, symlinked or unsafe files refuse. The manifest reconstructs read-only claim adapters, requires exact original provisioning/publication signatures, verifies actual persisted bytes twice and performs no writes. Historical read-only verification does not renew expired grants. This separate operator recovery boundary is not yet required by the v2 current responder, and its file/pins and fifth key are fixture-held; independent live custody, nonrewindable pins and actual provider semantics remain unqualified.

Hardening: use the shared manifest domain constant rather than duplicate byte offsets in the test; forward cancellation through the existing commitment verifier, install the deadline listener before starting recovery work, and refuse a cancelled result. Tests exercise original signature substitution, manifest mutation during the second actual row read, and cancellation. Recovery remains read-only even on error.

## Mandatory current checkpoint recovery evidence — protocol v3

The first-transition authority constructs the signed manifest verifier internally from independently pinned configuration and actual checkpoint bytes, with no caller-supplied verification callback. It verifies both consumed claims and exact immutable commitment before and after signing and compares the reservation observation timestamp. The v3 nonce response binds the exact independently configured recovery-manifest digest in addition to the commitment digest. Reconciliation requires its own manifest digest pin and rejects v1/v2 responses, replays and altered digest even if signed by the authority key. Authority operations are bounded to the caller's five-second challenge window with cancellation passed through to retained reads. Reuse the commitment verification from the recovery verifier rather than fetch it twice per inspection. Fixture tests exercise real PG18, filesystem, Ed25519 and synthetic S3; no actual independent custody or writer activation.

Hardening: parallel receipt/recovery and retained archive reads settle all bounded tasks before returning on failure, rather than leaving a private PostgreSQL read or transport request running after a sibling rejects. The withdrawal tests explicitly count signer invocations, restore a missing fixture manifest only when it was actually removed, and prove a subsequent healthy response. The initial v3 test exposed the orphaned read/session failure and a cleanup collision; neither is treated as a successful withdrawal test.

The v3 responder admits at most one active challenge per instance, rejects overlap before accessing its private session, checks cancellation before invoking checkpoint reads, and releases only its own admission slot. Actual PG18 tests hold one signer at a controlled barrier, refuse a concurrent challenge without another read or signature, then complete the original and a subsequent healthy challenge. An already cancelled request performs no reads. Cross-instance/process fencing and real host recovery remain separate gates; the private PostgreSQL session still fails closed on transport errors.
