# Native SAI independent provider acceptance (Track A qualified)

Integrated implementation: PR #625, master merge 3bb71ceccbfbec05367eff793d23cd655377eb13. The exact-head live workflow 49147210770 passed owner review, owner confirmation, effective resource-scoped grant, native discovery, recovery, revocation and unregistration. It used one real disposable provider and one distinct application origin. Separate store proofs do not establish two independent providers.

## Current boundary

The scoped route is explicitly disposable and requires NODE_ENV=test, the existing disposable storage and endpoint confirmations, and the exact provider origin in sai-scoped-release.mts. Do not change the environment on production, broaden this allowlist to arbitrary hosts, route an actual production provider through the fixture, or present two runs at the same logical provider origin as cross-provider acceptance. Production activation is not part of this track. The code also states that lifecycle/other-writer and distributed cache fencing require separate review before production release.

## Required independent proof

- Run two independently configured disposable provider deployments, with distinct provider identities/origins, isolated stores and caches, and separate provider configuration and TLS identities. Use the same integrated source revision. An isolated application fixture can be shared only with explicit independently registered application identity.
- Exercise the existing real native SAI owner contract on each, from review and explicit consent through grant discovery, recovery, revocation and unregistration. Verify provider-local state isolation; do not carry grants or authorization state across providers.
- Record per-provider exact revision, configuration identity (nonsecret), proof outcomes, storage isolation and cleanup. Verify that release gates stay closed outside approved disposable fixtures. Do not record credentials or raw private authorization data.
- Qualify the second test-only deployment identity and fixtures through independent review before running; retain the existing negative release-gate tests. Do not touch production signup or PDS provisioning.
- Track A acceptance requires both independent deployments and isolation evidence. Do not substitute a mocked provider or a repeated run of the same provider.

No deployment, production permission change or release-gate modification in this document.

## Qualified evidence — 2026-12-13

PR #637, exact head `5a82237e2a3a4b3e81d105a1a41d8254f8c7e96e`, merged as `caf5e0690e95ce5da71e0e980288260a4709d51e` after all four workflows passed. The real provider workflow 49180563884 ran against merge-test revision `00a62191f7e8ffa2b82d9c053dcddc36709029bf` with the expected base and PR-head parents. Both jobs independently completed the native owner contract and cleanup.

| Evidence | Primary | Secondary |
| --- | --- | --- |
| Provider origin | https://paper-e2e.test:3443 | https://paper-e2e-secondary.test:3443 |
| Job | 151292168173 | 151292167948 |
| CA SHA-256 | FA:32:10:3C:46:C5:73:C5:56:70:F9:AE:88:59:1E:AC:AB:1F:49:8C:F1:EA:6C:D3:63:6A:B2:6F:94:65:F8:E5 | 5B:CE:00:02:B0:1D:EF:D2:9E:31:55:60:6E:60:23:1D:B6:8B:6B:BF:DF:3E:62:D2:94:FC:8B:5D:15:9D:44:CA |
| Native membership, owner confirmation, discovery, recovery, revocation, unregister | Passed | Passed |
| Independently initialized stores/cache and cleanup | Passed | Passed |

The shared test application identity was registered independently in each provider. This is two isolated provider deployments of the same source, not simultaneous cross-provider grant transfer or a test of production strict DPoP. The existing fixture-only gate remains closed at normal provider origins. No independent Codex review was available; the exact-head change and proof logs were self-reviewed before merge, with no outstanding review threads. Track A's defined disposable-provider acceptance is complete (20/20); production activation, distributed lifecycle/other-writer and cache fencing remain separate release requirements.
