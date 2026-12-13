# Native SAI independent provider acceptance (remaining Track A gate)

Integrated implementation: PR #625, master merge 3bb71ceccbfbec05367eff793d23cd655377eb13. The exact-head live workflow 49147210770 passed owner review, owner confirmation, effective resource-scoped grant, native discovery, recovery, revocation and unregistration. It used one real disposable provider and one distinct application origin. Separate store proofs do not establish two independent providers.

## Current boundary

The scoped route is explicitly disposable and requires NODE_ENV=test, the existing disposable storage and endpoint confirmations, and the exact provider origin in sai-scoped-release.mts. Do not change the environment on production, broaden this allowlist to arbitrary hosts, route an actual production provider through the fixture, or present two runs at the same logical provider origin as cross-provider acceptance. Production activation is not part of this track. The code also states that lifecycle/other-writer and distributed cache fencing require separate review before production release.

## Required independent proof

- Run two independently configured disposable provider deployments, with distinct provider identities/origins, isolated stores and caches, and separate provider configuration and TLS identities. Use the same integrated source revision. An isolated application fixture can be shared only with explicit independently registered application identity.
- Exercise the existing real native SAI owner contract on each, from review and explicit consent through grant discovery, recovery, revocation and unregistration. Verify provider-local state isolation; do not carry grants or authorization state across providers.
- Record per-provider exact revision, configuration identity (nonsecret), proof outcomes, storage isolation and cleanup. Verify that release gates stay closed outside approved disposable fixtures. Do not record credentials or raw private authorization data.
- Qualify the second test-only deployment identity and fixtures through independent review before running; retain the existing negative release-gate tests. Do not touch production signup or PDS provisioning.
- Track A remains implementation complete but acceptance incomplete until both independent deployments and isolation evidence are qualified. Do not substitute a mocked provider or a repeated run of the same provider.

No deployment, production permission change or release-gate modification in this document.
