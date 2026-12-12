# Unified account end-to-end release acceptance

This is a mandatory staging acceptance objective, separate from read-only
deployment smoke, dependency qualification, and public signup activation.
One user enrollment must produce one canonical account, Solid WebID and Pod,
an ActivityPub actor, and a managed ATProto DID/handle/PDS repository. A
precompletion observation, fixture identity, or mocked protocol response is not
a successful end-to-end creation.

## Required live evidence (not yet achieved)

1. Use only the existing signed, deployment-bound staging authorization and
   approved app/user verification path. Public signup remains closed. Do not
   use NODE_ENV=test on hosted services, manually seed Redis, insert identity
   rows, bypass completion, or expose helper credentials.
2. Complete one consented synthetic browser enrollment, with a durable
   PostgreSQL reservation and the existing independent completion witness.
   Check one canonical account, matching WebID/AP actor, correct DID and
   handle, Pod-bound PDS endpoint, signed repository and SAI authority.
3. Resolve WebFinger and fetch the actual ActivityPub actor/inbox/outbox.
   Use normal owner login/consent to publish a signed AP activity, observe
   delivery to a consenting remote test peer and verify a return interaction.
4. Resolve the AT handle and DID document independently; confirm the signing
   key and service endpoint. Authenticate through the supported owner login
   and ATProto session path; create and read a record via the actual PDS.
   Validate signed commit/CAR and relay ingestion, and confirm the canonical
   identity remains the same across both protocols.
5. Repeat authorization checks from a second account, reject unauthorized
   writes and cross-Pod access, verify consent withdrawal, and test restart,
   cross-replica reads and ambiguous provisioning recovery. The same
   idempotency scope must not create a second WebID, DID, or repository.
6. Record image digests, exact revisions, test outcomes and redacted evidence.
   Do not log passwords, bearer tokens, signing keys, challenge tokens or
   private user data. Reconcile uncertain mutations instead of replaying them.
   Clean up only through the authorized lifecycle and record retention limits
   of the test PLC directory/peer. No production account or public PLC
   mutation is authorized by this checklist.

## Disposable preliminary harness

The existing `proof:unified-account` script has been hardened to require a
loopback origin, explicit disposable confirmation and an approved synthetic
enrollment file. It no longer directly seeds Redis identities. It checks
completed account identity, AP actor/WebFinger discovery, AT handle resolution,
session creation and a PDS record round trip. It refuses redirects, bounds
response size and never automatically retries a mutation. Local HTTP fixtures
test the harness only; they do not certify provider/federation behavior.

Run only against a disposable full-stack local environment with a matching
approved enrollment and disposable PLC configuration:

```sh
UNIFIED_DISPOSABLE_CONFIRMATION=confirmed-disposable \
UNIFIED_BACKEND_BASE=http://127.0.0.1:3000 \
UNIFIED_ENROLLMENT_FILE=/secure/disposable-enrollment.json \
npm run proof:unified-account
```

The file contains synthetic `username` (proof- prefix), `email` (example.test),
`password` and `enrollment` (approved appClientId, redirectUri, origin, bearer,
idempotencyKey and verification bound to the exact request). Keep it outside
Git and logs; use mode 0600. No default credentials or auto-generated challenge.
The script does not authorize staging completion or replace hosted acceptance.
AP owner writes, live peer federation, Solid authorization, independently
verified DID/CAR and cross-process durability remain separate mandatory gates.
