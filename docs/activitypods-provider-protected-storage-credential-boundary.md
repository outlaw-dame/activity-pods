# ActivityPods managed ATProto: real provider protected-storage boundary

**Gate:** storage credential segregation and authority mapping.
**Status:** nonactivated, fail-closed. Production signup, managed PDS,
native SAI and per-Pod identity binding cutover remain **NO-GO**.

This document is based on the actual provider service wiring, not only the
synthetic protected-TDB2 fixture. It is the next step after merged #207–#209
(independent RDF attestation, automatic recovery/readiness and strict
RDF-shape validation). No new identity provider or duplicate DID signer
is introduced.

## Verified current provider data flows

| Operation | Real source path | Current storage/authority |
| --- | --- | --- |
| Generic SPARQL query/update, dataset actions | `backend/services/core/triplestore.js` | `@semapps/triplestore` with `CONFIG.SPARQL_ENDPOINT`, `CONFIG.JENA_USER` and `CONFIG.JENA_PASSWORD`; one privileged provider credential context |
| New Solid user Pod dataset | `backend/services/solid/storage.mts` | `dataset-provisioning.ensureSecureDataset(username)`, then `ctx.meta.dataset=username`; ordinary SemApps LDP creates Pod storage root |
| Dataset creation/bootstrap | `backend/services/core/dataset-provisioning.mts` | Direct Fuseki `/$/datasets` and named-graph `triplestore.update`, using the **same** Jena credential source as normal SPARQL |
| Canonical user-facing binding | `backend/services/identitybindings.service.mts` | Per-WebID `ControlledContainerMixin` LDP resource in username dataset. Legacy upsert/remove use whole LDP resource mutation; the current fence guard refuses observed fenced entries but cannot eliminate a read/PUT race |
| Binding lookup index | same service | `settings` SPARQL index for efficient DID/handle discovery, **not** canonical WebID/consent authority |
| SAI grant and authorization records | `backend/services/sai/{access-grants,data-grants,app-registrations}.mts`, `backend/services/sai/{access-authorizations,data-authorizations}.js` | Per-Pod LDP `ControlledContainerMixin` paths, many with `webId: 'system'`; pre-hooks call `beforeSaiMutation` when enabled |
| User account provisioning | `backend/services/unified-account.service.js` and `backend/services/core/atproto-provisioning.js` | ActivityPods account/WebID/ActivityPub and managed DID provider; no production release |
| Provider canonical identity/consent control | `backend/utils/atproto-canonical-pg-authority.mts` and restricted PG18 migrations | PostgreSQL 18 exact owner/DID, grant/revision and revocation, no authority from user-controlled SPARQL |
| Independent signed repository + projection | `backend/candidates/atproto-signed-repo-proof/` | Signed repo/blocks/intent in PG18, isolated per-head receipt plus a separately credentialed read-only RDF attestor; not registered on production services |

The legacy `backend/services/core/ldp.js` hooks forbid general LDP
mutations to `identity-bindings` while the native SAI fence is enabled.
**These hooks do not stop an existing SemApps triplestore login from
directly issuing privileged SPARQL updates against the same dataset.**
Similarly, WebACL read permissions do not imply graph-level isolation of
privileged SPARQL Update.

The shared global Jena credential also lives in the dataset administrator
path. Merely placing two usernames in one backend container or calling
a different action name is **not** a storage-level isolation boundary:
a compromised ordinary backend that still has the administrator secret
can use it to bypass an apparently restricted client.

## Narrow admission proof added by this gate

`provider-storage-credential-admission.mjs` supplies a strictly
disposable, real-HTTP privilege check using the same expected identities
as the actual provider's eventual separate processes:

1. The **ordinary** provider credential can query and issue harmless
   no-op SPARQL updates to its own TDB2 dataset, but gets authenticated
   401/403 denials for protected query/update/alternate endpoints and
   Fuseki dataset administration.
2. The separate **projector** can query and update only the protected
   dataset. Both ordinary Pod **queries and writes**, and administration
   routes must be denied; merely preventing ordinary writes is inadequate
   because user Pod data may be private.
3. The separate **attestor** can query protected RDF, but receives 401/403
   for protected updates, ordinary Pod **reads and writes** and
   administration. This read-only permission is restricted to *protected*
   RDF; it is not general read access to other users' Pod datasets.
4. Duplicate principals, shared secrets, an administrator used as an
   ordinary login, a projector/attestor supplied as the ordinary login,
   a wrong password, public/non-loopback origins and production invocation
   are rejected. The preflight runs before and after a persistent restart.
5. All privilege probes use a random, never-existing subject and a
   no-op SPARQL DELETE WHERE; they do **not** delete or overwrite real
   protected triples merely to determine whether an overprivileged account
   can write. A 404/405 or redirect does not count as a security denial.
   Network requests have deadlines and never log credentials or tokens.

**Test outcome is a credential-configuration acceptance only.** The
disposable fixture currently uses distinct Jena Shiro roles and datasets.
The real SemApps provider does not yet use that role split. Passing this
test must **not** be interpreted as a successful production cutover.

## Ordered implementation plan (no drift)

### P1 — Extract dataset administration out of the ordinary backend

- Introduce a purpose-built *provider-owned* dataset-creation service in
  its own process/secret and network scope. It should accept only a
  signed, one-time account creation claim and a canonical, collision-
  checked username from ActivityPods (never a caller-supplied arbitrary
  dataset name, admin command or SPARQL).
- Replace direct general-backend `/$/datasets` calls with a narrow,
  idempotent create/verify contract and bounded retries. At rest, the
  ordinary backend must **not possess** the admin password or unrestricted
  network route. Evaluate a separate admin startup job if acceptable for
  onboarding and existing restore workflows.
- Preserve `settings` and per-user LDP/WebACL initialization. Verify
  clean creation and replay/idempotency across two concurrent signup
  processes. Avoid a dataset-per-protocol strategy or additional
  per-account database connection pools.

### P2 — Protected binding and consent physical separation

- Choose a supported Jena version/write-isolation mechanism after
  auditing the existing SemApps `jena-fuseki-webacl` implementation.
  The disposable image uses Jena 3.17.0 / Java 8, not an approved current
  production runtime. Jena 6 removed historical webapp/permissions
  components; compatibility and migration must be explicitly proven.
- Give the ordinary provider strictly *ordinary* Pod access, the
  provider-owned projector a narrow monotone-CAS mutation operation,
  and the independent attestor read-only access. A protected dataset
  and network security policy, or equivalently auditable write-aware
  storage gate, must reject ALL ordinary SPARQL/Graph Store/admin paths.
- Maintain one ActivityPods WebID/AP/DID identity authority. Do not
  create a second user account or duplicate DID signer. Treat
  `settings` as a replaceable index. A protected canonical binding
  cannot be replaced by a stale LDP PUT, even during bootstrap, rollback,
  deletion, account repair, revocation or concurrent retry.
- Reconcile LDP identity DTO and SAI grants with protected canonical
  storage through an explicit atomic provider mutation API. Never
  silently produce two authoritative sources of consent or binding.
- Keep protected ownership rooted in ActivityPods account creation and
  SAI authorization, while PostgreSQL retains signed repository and
  canonical revocation/lease authority.

### P3 — Live provider acceptance and release decision

- Wire the real provider service registrations and independent secret/
  network scopes; run the existing real-provider HTTPS/SAI workflow
  together with signed PG18 and persistent Jena/TDB2 acceptance.
- Exercise owner registration, consent grant replacement/deletion,
  partial signup, cross-account collisions, expired claims, revoked
  credentials, forged actor/WebID/DID, concurrent legacy PUT/DELETE,
  direct privileged SPARQL and Graph Store mutation attempts, process
  kills, Jena restart/restore, PostgreSQL failover, multi-replica
  state convergence and nonreplayable native outbox.
- Require no false-positive readiness after drift or revocation.
  Measure p95/p99 latency, SQL/Jena round trips, Redis load, queue
  growth, RSS, resource limits and operating costs.
- Only a later source-reviewed release may remove the
  `NATIVE_PROTECTED_STORAGE_RELEASED = false` fuse in
  `backend/services/utils/atproto-production-release-gate.js`.
  Do not use environment flags to override this release gate.

## Source-of-truth invariant

ActivityPods remains the sole provider of account, WebID and ActivityPub
identity, managing the ATProto DID binding. The independently signed
repository and canonical grant/lease authority live in PostgreSQL; only
the trusted projection layer can materialize a current binding into
protected Jena storage. The conventional per-Pod LDP resource and
global settings index must never become an alternative grant authority
for managed-ATProto actions.

The storage proof is an O(1), startup-oriented credential check. It does
not scan Pods, allocate a pool per user, open a cross-store SQL transaction
or add a mandatory per-request credential probe.

## P1a — signed pre-account dataset creation (nonactivated integration)

The actual `auth.signup` action calls
`dataset-provisioning.ensureSecureDataset(username)` **before** it creates
and attaches the WebID/account. An out-of-process administrator cannot
safely authenticate a creation request by requiring a *completed* WebID:
that would introduce a circular dependency. Conversely, accepting an
unverified `dataset` string directly on a privileged admin API would let
any compromised ordinary provider create arbitrary Jena datasets.

The additive `dataset-admin-claim-service.mjs` candidate therefore proves
a **pre-account reservation contract**:

- A trusted ActivityPods reservation issuer, separate from the ordinary
  SemApps SPARQL process, signs a deterministic, fixed-schema Ed25519
  claim for a single canonical username, owner WebID, unique reservation
  and nonce, short expiry, explicit audience and issuer. The sidecar
  receives only the issuer's public verification key; the ordinary
  provider gets **neither** the issuer signing private key nor Fuseki
  administrator secret.
- A PostgreSQL 18 table stores **one immutable ticket digest per dataset**.
  The separate SQL LOGIN has strictly column-scoped rights to insert
  the claim, read bounded claim fields and update only completion state.
  Direct dataset/owner/ticket updates, forged precompleted claims,
  DELETE/TRUNCATE and role escalation are refused by both SQL GRANT and
  startup admission.
- A separate disposable administrator process performs *only* verified,
  fixed-form TDB2 dataset creation using its own Fuseki admin credential.
  It never receives arbitrary SPARQL, graph names, Fuseki routes, HTTP
  verbs or administrative command bodies from the ordinary caller.
  Database mutations commit **before** network I/O: there is no cross-
  store transaction held open during Jena requests.
- Concurrent identical requests may race safely through Fuseki's create
  conflict but converge on one PG row. After a crash, the same immutable
  signed ticket may retry until its bounded expiry. A different signed
  claim for the existing dataset is rejected, even with a valid issuer
  signature. A Fuseki HTTP 2xx/409 is not considered enough; the provider
  checks the newly created dataset's actual SPARQL endpoint and confirms
  it is empty across the default **and all named graphs** before making
  the completion durable.
- All routes, credentials, SQL endpoints and account URI mapping are
  hardcoded **only for disposable loopback CI**. The test also rejects
  forged/mutated/expired claims, wrong owner, unsupported verbs, oversized
  requests, column-grant escalation, and verifies persisted status after
  independently restarting both the admin child process and Jena TDB2.

**Release limitations:** the trusted reservation issuer is only a
test fixture, not yet part of live ActivityPods `provider-capabilities`
or `auth.signup`; the sidecar runs as an independently credentialed
test child, not a fully isolated production container or service
account. The test-only PG role/credential is not the deployment policy,
and the current ordinary backend continues to possess the legacy Jena
admin secret. This gate does not release production signup, native SAI,
the protected resource's physical separation or Jena major-version
migration.

**Next required work:** move the issuer private key into trusted
ActivityPods account reservation authority, bind reservation to the
canonical username before any dataset creation, launch the administrator
under a genuinely separate container/user, secret and network namespace,
replace the real provider's `createDatasetViaFusekiAdmin` with a
timeout-bounded authenticated client to this narrow service, remove
Jena admin credentials from ordinary SemApps processes, and run a
live multi-replica Solid signup + grant/revocation acceptance. Only
after that pass should a separate review consider production release.

## P1b — actual provider service delegates creation in disposable acceptance

`backend/services/core/dataset-provisioning.mts` now has a **test-only**
delegation branch calling the shared `backend/services/utils/atproto-dataset-admin-delegation.js`
client. The change occurs before *any* triplestore existence check or
admin fallback. When enabled by the exact disposable testing combination,
the service requires the explicit operation-scoped `ctx.params.datasetAdminTicket`, checks exact
reservation scope and forwards the signed ticket to a fixed, local
`POST /v1/provision` endpoint; only the independently credentialed
administrator checks its Ed25519 signature and one-row PostgreSQL claim
ledger. Success requires a strictly typed, bounded acknowledgment.

The real service continues using SemApps' existing
`triplestore.dataset.waitForCreation` and
`ensureSemappsNamedGraphs` sequence after successful delegation.
A denied or unavailable administrator **does not** fall back to
`triplestore.dataset.create` or the legacy Fuseki admin endpoint.
The existing legacy branch is unchanged when delegation is off.

A separate subprocess executes the **same CJS client as the real
Moleculer action** against the actual PG18/Fuseki service from #211.
Its environment contains only seven disposable ordinary-provider
parameters and a signed ticket. It does not receive the SQL
administrator DSN, Jena admin password, agent credential, signing
private key or a triplestore management connection. It tests signed
creation replay and rejects missing or cross-dataset claims, including
after restarting both the administrator process and persistent Jena.
The ticket is deliberately **not** placed in inheritable Moleculer\n`ctx.meta`; nested triplestore, LDP and WebACL calls receive only their\nordinary arguments, not the signed creation capability. The backend\nunit suite independently exercises the actual
`dataset-provisioning.ensureSecureDataset` action, verifying that
delegation precedes triplestore existence checks and preserves its
ordinary LDP graph-initialization behavior.

**This does not release production.** The client refuses execution
outside disposable Node tests or when *any* of the known privileged
administrator/issuer credentials are present in the ordinary process.
The live provider's `CONFIG.JENA_PASSWORD` and startup network
layout have **not yet been physically removed**, and the trusted
account-reservation issuer has not yet been integrated into
`provider-capabilities` or `auth.signup`. The latter service still
creates the dataset before account creation; new production signup
remains NO-GO. The ephemeral subprocess and hardcoded loopback
credential policies are acceptance evidence, not a production
deployment blueprint.

Next: use a trusted, durable pre-account reservation in the real
ActivityPods account lifecycle; run dataset-administrator and ordinary
provider in isolated network/secret scopes; remove Fuseki admin
password from all general SemApps processes; verify actual Solid
WebACL/bootstrap behavior with distinct storage roles; then run
multi-replica crash/retry, private SAI grant/revocation and latency/cost
proofs before changing the source-controlled release fuse.

## P1c — PostgreSQL 18 canonical pre-account reservation fence (disposable)

The service-local `provider-capabilities.idempotencyRecords` and
`dailyUsage` Maps are **not** an authoritative multi-replica account
lifecycle. They are still present only for the legacy test path; production
`reserveAccountProvisioning`, `auth.signup` and
`unified-account-api.create` **remain closed**. Nothing in this
candidate replaces the ActivityPods WebID/ActivityPub identity owner.

`pg-preaccount-reservations.sql` now implements a real PostgreSQL 18
ledger and per-app UTC-day quota table behind narrowly granted
`SECURITY DEFINER` operations. Provider + approved app + idempotency
hash determine the request scope; username and expected WebID have
independent database uniqueness constraints; completed ActivityPub actors
and ATProto DIDs are also globally unique across reservations. PostgreSQL advisory
transaction locks serialize only **same-key** contenders; unique indexes
resolve cross-key/cross-app username races. Quota reservation and new
username insertion are in one subtransaction, so rejected uniqueness
collisions **do not consume quota**. Key and request fingerprints are
stored as 32-byte hashes, not plaintext credentials.

The first successful reservation returns a UUID and **one-time fence
token**. Retrying the same key, even from another provider replica, only
returns an in-progress/completed state **without the fence**. The
`start_side_effects` transition consumes the fence under an unexpired
120-second database-clock lease **before any dataset/WebID/DID operation**.
If the worker dies after that transition, the username is permanently
held for reconciliation; no restart, TTL expiry, retry or different app
can mint a second identity. A second `complete` cannot overwrite the
already finalized identity. Completed rows hold bounded non-secret
identity identifiers and an evidence digest, not JWTs or replayable
signup responses. Expired **unstarted** reservations also remain fenced
until an explicit, separately audited recovery protocol exists.

The issuer is separately credentialed: the worker role can call only
`reserve`, `start_side_effects` and `complete`; the issuer role can
only check a specific live username + expected WebID + reservation UUID
+ fence for a short-lived signed dataset claim. Neither role may select
or directly mutate the tables. Process-child environments are explicit
allowlists; PostgreSQL superuser DSN, Fuseki admin password and Ed25519
signer private key are **not** copied to worker/issuer test children.

`account-reservation-live.mjs` is wired into the real PostgreSQL 18
+ Jena disposable CI. It uses independent PostgreSQL sessions to race
eight same-key reservations, checks first-writer uniqueness, atomic
daily quotas, cross-app username conflicts, mismatched fingerprints,
forged fencing tokens, expiry with no lease takeover, and mutation
before/after a restarted process. It tests a real Ed25519 dataset claim
**only after** a separate issuer credential positively checks the
matching reservation; SQL injection by direct table access and eleven
privilege-drift configurations (including TRUNCATE, MAINTAIN,
pg_read_all_data and column-specific SELECT/UPDATE/INSERT/REFERENCES grants)
must fail closed. Admission checks effective *any-column* privileges, not
just table-level permissions, to prevent fence-token disclosure. After simulated crash/restart,
a second account must not complete with another account's DID or
ActivityPub actor.

**Not yet activated:** This proves durable *reservation semantics* and
issuer eligibility, **not** a complete trusted signer process, the
actual `provider-capabilities`/signup integration, verified account
ownership, signed PDS receipt validation, client reauthentication for
completed-account replays, production deployment credential isolation
or a recovery operator. The test-only SQL `complete` operation checks
an evidence hash **shape**, not cryptographic evidence; it must never
be treated as production evidence verification. The test hardcodes an
isolated `paper.example.org` provider identity and disables all
production execution by source-controlled and explicit fixture gates.

**Next release dependencies:** Bind this PG reservation directly to a
provider-authenticated `unified-account-api` grant and the actual
`auth.signup` pre-dataset admission (no untrusted grants in forwarded
Moleculer metadata). Make the trusted issuer check the PG reservation
*itself* before signing; isolate its private key from ordinary providers.
Require real Solid WebID/AP bootstrap + signed PDS repo attestation
before the irreversible `complete` transition. Add auditable,
human-authorized recovery for stranded pre-effect leases; do **not**
auto-release unknown outcomes. Remove Jena administrator credentials
from ordinary provider processes, prove native protected-storage
isolation and SAI revocation, and measure two-replica load and cost
before considering the source-controlled production release change.

## P1d — reservation-checked independent signer and real signup handoff (disposable)

The previous dataset-admin proof signed a synthetic reservation without
consulting the actual canonical account ledger. This gate removes that
artificial trust gap **in the disposable PostgreSQL 18 / Jena acceptance
workflow**:

- A restricted SQL *worker* obtains the one-time PostgreSQL reservation
  fence for a single canonical new username and commits
  `start_side_effects` before any dataset creation. A concurrent replay
  cannot recover that fence or claim a different WebID.
- An independent Ed25519 issuer subprocess starts with a **positive
  environment allowlist**: only the restricted *issuer* PostgreSQL DSN,
  private signing key, specific reservation reference, and test flags.
  It never inherits the harness superuser DSN, worker SQL credential,
  dataset administrator secret, or generic provider environment.
- The issuer's least-privileged SQL function
  `dataset_claim_lease` returns a server-clock expiry only for the
  **same provider/app/reservation/fence/dataset/expected WebID** in
  `side_effects_started`, before the lease expires. It cannot enumerate
  reservations or mutate the table. This is checked by SQL grant
  admission, plus adversarial wrong-token and wrong-dataset calls.
- The signer derives the identity, claim audience, expiry and nonce from
  the PostgreSQL-admitted reservation, not from caller-selected input.
  The reservation UUID is the nonce; the initial 120-second lease
  determines the issued/expiry timestamps. Repeating an issuance in a
  freshly started signer returns the **same signed ticket**, preventing
  a conflicting digest against the administrator's immutable
  one-dataset claim. No renewal or second signer fence occurs.
- The same signed ticket is submitted to the actual independent
  `POST /v1/provision` admin child, which verifies Ed25519 and its
  immutable claim ledger, makes the real TDB2 dataset, and verifies it.
  The separately spawned ordinary-provider client then replays the
  ticket without any SQL/admin/signing credential, including after
  persistent Fuseki and process restart. A PG restart-read independently
  checks the original canonical reservation remains fenced rather than
  marked complete merely because an empty dataset exists.

The actual `auth.signup` Moleculer action now has a **test-only**
operation-scoped `datasetAdminTicket` parameter; it passes the ticket
exclusively to `dataset-provisioning.ensureSecureDataset`. The ticket
is removed from the signup `rest` object before account
`pickAccountData`, WebID creation, event publication, or profile
materialization. Unsupported modes reject any injected ticket before
moderation/dataset/account side effects. Missing tickets in the
disposable delegation mode fail closed. Unit tests exercise the actual
signup handler, not a replacement API façade.

**Production NO-GO remains:** The ordinary real provider has not been
given a trusted, authenticated PostgreSQL worker client or an issuer
endpoint, and `provider-capabilities.reserveAccountProvisioning` is
still backed by a nonproduction Map in the normal test mode. This
candidate does **not** expose a public ticket-issuing API, alter the
unified-account API to accept caller-provided fences, or enable
production account creation. In particular, a signed dataset-creation
ticket is **not** a complete authorization to mint WebID/DID identities:
future production admission must atomically consume a fresh fence in the
trusted account coordinator and ensure no duplicate registration across
multiple provider replicas. Actual signed PDS evidence validation and
native Solid/SAI storage isolation are still pending.

Next: implement an authenticated, rate-bounded coordinator route that
bridges verified provider app grants to the PostgreSQL worker, then
wire the coordinator-issued operation-scoped claim via `accounts.create`
to `auth.signup` with no inherited Moleculer metadata. Reconcile the
WebID/ActivityPub/DID/PDS receipts before PostgreSQL completion.
Deploy issuer, privileged dataset admin and ordinary provider under
physically distinct secrets, principals and network boundaries. Preserve
the source-controlled production signup and protected-storage fuses
until all acceptance and performance gates pass.

## P1e — approved-app authenticated coordinator to canonical pre-account fence (disposable)

This gate connects the **actual** `unified-account-api.create` and
`unified-account.create`/ `accounts.create` / `auth.signup` action
parameter chain to the PostgreSQL reservation and independent signer
already exercised in P1c/P1d. It is deliberately not an alternative
identity authority: only ActivityPods issues the WebID, ActivityPub
actor and managed ATProto signer.

**Authentication first.** The existing provider capability evaluator
supports legacy/test shortcuts: optional origin/redirect match,
`verification.verified=true` under a policy option, unsigned apps and
in-memory idempotency. The new isolated
`provider-capabilities.authorizeDurableAccountProvisioning` action
rejects these shortcuts: production/ordinary modes, missing approved
apps, permissive bearer/user-verification settings, empty explicit
origin/redirect allowlists, mismatched Origin/redirect, unsigned apps,
absent, static-token or boolean-only verification, invalid canonical usernames and
missing/invalid scoped idempotency keys. Conflicting body and header
idempotency keys are rejected before any provider grant, SQL reservation
or issuer request. Only a successfully verified
app bearer and a provider-signed, short-lived **account-bound** verification
challenge yields a **non-secret** policy grant. The challenge's canonical
HMAC covers provider purpose, app identity, exact username/email, origin,
redirect, idempotency key, server-HMAC request fingerprint, issuance/expiry
and one-time random nonce. Generic reusable verification tokens cannot
satisfy this stronger admission; the trusted challenge issuer/consumer
still needs its own production deployment and audit.

**No raw claim inputs.** The actual HTTP action rejects caller-supplied
dataset tickets, signer fences, coordinator grants and request
fingerprints before any reservation. It derives a domain-separated,
server-HMAC request fingerprint (including the password), not an
unkeyed password-dictionary hash, and keeps this secret off the broker
and database. The app's public client ID is separately SHA-256 scoped
to a fixed hexadecimal identifier for the PostgreSQL app/quota key;
the app's real identity remains with the ActivityPods capability
service. No incoming HTTP `ctx.meta` is propagated to the coordinator
or signup broker calls.

**Separate trust domains.** The ordinary provider holds three independent scoped HMAC secrets:
the trusted user-verification challenge key, a password-safe
request-fingerprint key and a different provider → coordinator service key. It never gets a worker SQL DSN, issuer Ed25519
key or Jena admin credential. The worker on a *fixed, disposable*
localhost endpoint authenticates the provider request's canonical
bytes, per-request nonce and timestamp, and performs one PG
`reserve` and monotone `start_side_effects` transition. It has a
restricted SQL role, not the signing private key. The worker authenticates
to a separate issuer using **another** service HMAC key; the issuer
holds only its restricted SQL lookup role and Ed25519 key, confirms the
reservation under the PG server clock, and signs the immutable short
dataset claim. Worker and issuer responses are individually MACed, the
worker verifies the Ed25519 signature using a trusted *public* key,
and the ordinary client reuses the exact dataset-admin claim
validation before forwarding the claim. Both authenticated reservation
and one-time signup consumption acknowledgments include the SHA-256 digest
of the **exact canonical request bytes** and the unique per-request nonce,
with the consumption receipt additionally binding the reservation UUID.
These values are verified inside the service-MAC before admission; an old
valid 200+MAC is never valid for a different attempt. HTTP bodies and response
streams are bounded, endpoints fixed, redirects refused, timeouts
bounded, no unbounded per-request memory ledger or background retry
loop exists.

**Single-use execution fence.** Dataset administration remains
intentionally idempotent: an identical signed claim can confirm that an
existing TDB2 dataset was created. That is **not** permission to run the
account, WebID, ActivityPub actor or DID-creation sequence twice.
The canonical PostgreSQL ledger therefore has a distinct,
indexed `signup_claimed_at` CAS, exposed only by the restricted worker
`claim_signup_once` function. Its compare-and-swap matches the provider,
approved-app scope, idempotency hash, request fingerprint, immutable
reservation UUID, username, expected WebID, unexpired database lease,
and `side_effects_started`, and succeeds only while
`signup_claimed_at IS NULL`. A second provider cell, retry after a
crash, mismatched request or expired fence cannot reacquire execution.
The restricted PostgreSQL completion function independently requires
`signup_claimed_at` to have been consumed, preventing premature
`complete` even when presented with structurally plausible identity
fields; signed PDS and Solid/SAI attestation remains a further required
authority before production can call completion.
The same HMAC-authenticated worker has a separate fixed
`POST /v1/consume` operation. It independently verifies the signed
ticket and the full scope, then consumes the PostgreSQL CAS. This is
called inside the **real `auth.signup` action after username moderation
but before any dataset/account/WebID/AP/PLC/PDS mutation**. A failed or
uncertain consume never triggers a fallback, cleanup, or new identity.

**Operation-scoped handoff.** The real `unified-account-api` calls
the coordinator only after approved-app/user verification, then sends
the issued ticket as an explicit parameter through
`unified-account.create`, `accounts.create` and `auth.signup` to the
previously merged dataset-administration branch. A matching non-secret
admission scope is forwarded alongside the ticket for the one-time
consumption; it is validated against the ticket and is stripped before
the account/profile/WebID/event pipeline. The ticket is neither
in user request parameters nor copied to `ctx.meta`, account/profile
records, registration events or API responses. The ordinary legacy
non-coordinator paths remain unchanged when the test-only flag is off.

**Crash/timeout contract.** Once the coordinator RPC begins, it may
have committed an irreversible PostgreSQL fence even if the caller
lost the HTTP response. No retry with a new fence or automatic lease
takeover is permitted. The two-cell live PostgreSQL 18 acceptance
runs *two independent restricted worker processes* against the same
table, a separate claim issuer, an independent admin SQL/Jena child
and the ordinary provider client. It tests valid HMAC, forged HMAC,
cross-cell reservation replay, *independent cross-cell signup-consume
replay*, irreversible issuer outage, signed dataset
creation, identical replay after persistent Jena/process restart,
and ledger retention. Every spawned process has an explicit
environment allowlist: the superuser harness connection, worker SQL
login, issuer signing key and admin password do not cross into other
roles. If the issuer fails after the PG fence commits, the username
stays `side_effects_started` and is never silently released.

**Strict completion NO-GO.** The unified facade's current returned
`repoInitialized` and binding fields are not proof of a remotely
hosted, cryptographically signed PDS CAR with current Solid/SAI
consent. The *existing* `hosted-signup-pds-attestation.mjs`,
`postseal-signup-completion-evidence.mjs` and canonical v4 PG
completion-fence candidates are the reviewed direction for that
separate integration. This PR intentionally returns
`ACCOUNT_COMPLETION_ATTESTATION_PENDING` (HTTP 503, no retry) even
when a disposable signup RPC returns success. It does **not** invoke
`paper_account_reservation_proof.complete` on an unverified metadata
Boolean, store replayable login/session tokens in PostgreSQL, or
tell a caller that an account is ready. A signup RPC timeout is
`ACCOUNT_COORDINATOR_RECONCILIATION_REQUIRED`, not a reason to
roll back an unknown DID or delete the reservation.

**Remaining before production:** Replace same-host disposable services
with correctly isolated production network identities/credentials,
bridge real trusted PG v4 account lifecycle CAS to the existing
post-seal Solid/SAI + signed CAR/hosted PDS evidence, implement
authorized nonautomated reconciliation of stranded reservations,
enforce current consent and app grants at final completion, remove
the generic SemApps Jena admin credential, execute real end-to-end
multi-cell WebID/ActivityPub/PDS integration and p95/p99/memory/cost
measurements. The production signup guard and
`NATIVE_PROTECTED_STORAGE_RELEASED = false` are unchanged.

## P1f — correlate coordinator reservation with attested v4 completion (disposable)

The authenticated coordinator gate in PR #215 can execute each new
WebID/ActivityPub/ATProto signup **only once**. It intentionally returns
HTTP 503 pending verification instead of declaring an account complete
on a successful RPC or the untrusted `repoInitialized` Boolean.

The next acceptance gate adds a **nonactivated PostgreSQL 18 extension**
`pg-v4-reservation-completion-bridge.sql`. This does not introduce an
identity table: `paper_account_candidate.accounts` and its v4
`signup_operations` journal remain authoritative; the earlier
`paper_account_reservation_proof.reservations` table remains the
pre-account admission/idempotency fence.

Before any identity side effects, a restricted **binder** records the
one exact v4 provider/app/account/operation/HMAC scope on the existing
reservation. PostgreSQL checks the cryptographic approved-app namespace,
immutable username and expected WebID, and an actual one-row *reserved*
v4 account and operation. The matching v4 provider must correspond to
the reservation provider; differing account IDs, apps, HMAC digests,
or operation IDs fail closed. A pair of partial indexes protects against
two reservations binding to the same canonical account or signup
operation. Already claimed or expired reservations cannot be rebound,
and SQL's one-time `v4_bound_at` column is immutable to restricted users.

Completion is **not** driven by a caller-provided evidence hash, identity
Boolean, or signed-dataset ticket. The independent restricted
**finalizer** can only call `reflect_v4_ready`, which locks the exact
original PG reservation, canonical v4 account and journal, signed
repository head, applied RDF projection, managed identity and current
SAI grant, and the signed event outbox. It requires that the v4 journal
is already `ready` with its non-null sealed evidence and completion
digest from the existing real signed-CAR / hosted-PDS / Solid / SAI
acceptance. Its only write copies the canonical DID/AP actor/PDS URL
and **the existing v4 completion digest** into the original admission
ledger. It cannot issue tokens or transition an account to ready.
Once the bridge extension is installed, the previous 32-byte
shape-only `complete` routine is **disabled for every reservation**,
including unbound ones. This closes a downgrade path in which a caller
might otherwise fabricate a digest without having passed v4 attestation.

In the live PostgreSQL 18 hosted-PDS test, three separate SQL logins
have independent, exact roles: worker (reserve/claim), binder
(only original v4 mapping), and finalizer (only ready reflection).
Direct table selection or mutation fails for every role. A separate
exact PostgreSQL 18 startup check now rejects unexpected login/role-switch
rights, inherited role membership, extra schema or SQL function grants, and
table-level or column-level DML against **both** coordinator and canonical
v4/SAI/repository tables. The live acceptance injects and revokes a
fence-token column read, a DID column update, inherited worker mutation
authority and `pg_monitor` privileges; each must fail closed before
servicing any request. The test
proves mismatched app/account mapping, a replayed original bind, duplicate
signup execution, and refusal of the old shape-only completion method.
It runs the existing DNS-pinned TLS/XRPC signed CAR, current Solid
identity, independent PostgreSQL/RDF projection, and current SAI grant
evidence first; a temporary *fixture-superuser* consent block must
prevent reflection. After a test-only restore of the fixture grant,
one finalizer wins; a second cannot promote the admission row. No
bearer tokens, signing keys or raw request passwords are stored in the
reflected result.

**Source-controlled production NO-GO remains unchanged.** This acceptance
does not install the extension on production, expose binder/finalizer
SQL credentials to the HTTP API, implement the actual trusted provider
handoff to the older v4 journal, or enable a reply of HTTP 201.
A v4 `ready` result is historical; a suspended user, revoked consent,
or changed hosted PDS must still be checked at **use time**. Failures or
lost COMMIT acknowledgments must go to explicit reconciliation, never
to blind identity re-provisioning. The tests use a disposable local
PDS and fixture Solid callbacks, not a live production account.
Physical Jena and SQL credential separation, the real Solid-OIDC/SAI
enforcement path, and load/cost acceptance are still required.
