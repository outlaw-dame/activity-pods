# Offline local observer candidate

The one-shot Node 22 executable accepts two distinct absolute owner-only
directories, neither nested in the other. Inputs have fixed filenames:
base.json and observation.json (current signed operator documents),
ticket.payload and ticket.signature (original exact retained bytes),
issuer.pem (pinned public key), inspector.txt (one exact scoped inspector
line plus newline); the separate key directory contains observer.pem
(Ed25519 PKCS8). Files must be regular, mode 0600, single-link, stable
owner/inode/device and metadata across bounded reads; directories mode
0700, owned by the non-root observer. No symlink paths. Refuse ambient
credential/JVM/Node injection environment or runtime flags. Sign only
the exact scoped historical local observation; never expose a generic
signing API. Verify output with the same reconciliation verifier and
re-read inputs before publishing. Key byte buffers are cleared where
possible; Node/OpenSSL key memory is not a certified zeroization boundary.

The offline verifier derives the reconciler deployment identifiers from
the signed base document for document validation only; it does not claim
the observer is a Railway workload or admit any SQL role. No DB, storage,
archive or network client, listener, dependency installation, or helper
image changes. Run the executable in a separately administered
networkless sandbox with separately held key and trusted handoff files.
The process itself cannot establish OS sandboxing or independent custody.

The fixture tests sign synthetic local evidence with ephemeral keys and
the actual standalone process; a test-only wrapper injects temporary
operator trust, never the production entrypoint. No real snapshot
acquisition, mount-lineage certification, independently measured commit
time, power-loss proof or immutable custody is established. A caller
could supply fabricated local evidence if its trusted handoff boundary
is compromised. This is explicitly a local-observation signer, not a
native physical commit witness. No production activation, canonical
completion or archive writes. Signup stays CLOSED.

The isolated image candidate copies only the five observation/claim modules
and release verifier. No application dependency tree, package install or
fixture signer. Its default entrypoint clears ambient environment and uses
the source-pinned operator trust. CI runs the real default entrypoint with
an untrusted disposable signature (must refuse), then a test-only trust
wrapper in the same image under network=none, read-only root and input
mounts, dropped capabilities and no-new-privileges. The test maps the
non-root runner UID/GID to the private fixture mounts; the image defaults
to UID/GID 1000. The official Node base is digest-resolved for rehearsal;
lock the selected tested digest and scan before publication. A real
operator must prohibit arbitrary entrypoint/loader overrides and enforce
these container flags. This is runtime isolation, not independent key
custody or snapshot provenance.
