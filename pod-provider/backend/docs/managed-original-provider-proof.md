# Inactive independent provider original JCS proof

Depends on routed owner scope (#867), strict sidecar original proof (#656 correction), and the separately prepared fresh assertion read contract. No active route, managed admission, signing, durable receipt, Add/Remove, fanout, production/staging change, signup or PDS work.

The existing Digital Bazaar EdDSA JCS suite verifies the exact received compact JSON map, using current remote actor assertion and separately read key via the existing sidecar's narrow fresh client contract. The caller must obtain its expected scope from the provider's current owner-routed root observation; this fixture helper cannot substitute for owner/epoch/policy/ACL CAS. No sidecar proof flag or old receipt is accepted as authority.

The W3C [Data Integrity EdDSA Cryptosuites v1.0 §3.3.2–3.3.5](https://www.w3.org/TR/vc-di-eddsa/#eddsa-jcs-2022) verifies a canonicalized original unsecured JSON document and proof options, hashing proof configuration first, then document. No semantic alias normalization is substituted for original JCS during cryptographic verification. The ordinary projection may only differ by equivalent single Public recipient spelling, preserving every other field and exact IDs. Output separates raw original SHA-256, exact signed canonical unsigned document SHA-256, proof SHA-256, and ordinary projection SHA-256. Original signed doc and proof-option digests are independently checked against both halves of actual suite verification data.

## Actual pinned native boundary

Fedify 2.4.7's `src/sig/proof.ts` createProofInternal (installed dist `proof-Dn_H1rGC.mjs`) normalizes outgoing ActivityStreams properties before JCS. Its public signObject.toJsonLd fixture uses both `as:Public` aliases on wire but cryptographic signature authenticates both full Public IRIs. The suite's proof context-prefix check also compares object-valued entries by reference identity, not deep JSON equality. Provider admits only exact known compact AS/DI context or the exact native context hash; proof and original context must deeply equal and the pinned suite receives the same identical clone object reference only then, without changing canonical bytes. Both canonical document and proof remain identical before/after the suite call. This does not make an alias-wire signature exact.

The actual pinned synthetic native public fixture in tests/fixtures/managed-native-fedify-public-fixture.json contains only its disposable example-domain actor and public key, public signed Create and synthetic expected scope. It was produced using real Fedify generateCryptoKeyPair(Ed25519), Multikey.toJsonLd, Create.fromJsonLd, signObject and toJsonLd with preloaded contexts; no private key retained. Original native alias-wire fails strict provider verification; a separate fixture actual full-Public wire map verifies with the same authentic signature. An independent fixture-only Node Ed25519 signer produces a compact W3C map with literally signed aliases: exact original passes, substituted full Public map fails. Ordinary federation remains unchanged; native alias compatibility diagnostic is never a managed witness.

## Local actual proof and next gates

Node test runner uses an actual disposable HTTP peer and an authenticated fixture bridge contract (the live sidecar route does not yet support this mode). Current actor and separate Multikey docs are served via HTTP; an old fixture cache is retained, but strict client rejects cached results and the live peer revocation/rotation/wrong controller fails. Wrong canonical map/content, context, target, owner/epoch/transport, duplicate JSON/authority fields, unknown actor key context, expanded secret field and missing bridge credentials fail. Scope and signature evidence are not permission.

Run `node --test pod-provider/backend/scripts/proof-managed-original-provider.mts` (5 actual test cases, many positive/negative assertions). Jest wrapper executes the native ESM Node fixture rather than transforming pinned Digital Bazaar ESM. No altered Jest or package/dependency policy.

The future authenticated receiver must obtain current routed scope from existing owner authority, independently verify original and current author, and use actual supported store same-commit atomic owner-root ACL/policy/epoch receipt with replay and withdrawn history. Strict fresh route, actual Redis replay/restart, exact witness agreement, provider CAS and existing owner Add/Remove emission must each qualify independently before staging activation.


## Separate explicit published scope version

The original bootstrap verifier continues to accept only its exact
`/context/history` scope and Public-only audience. A distinct inactive
`verifyProviderPublishedManagedOriginalCreate` wrapper requires all 13 fields
of the versioned trusted current scope (`published-managed-v2`), including
owner/root/root Create, distinct `/context/managed-history`, local observed
epoch, current root raw SHA, audience mode and exact owner followers URI
when explicitly reviewed. Public-only has no `cc`; public-followers copies
the exact reviewed owner followers URI on both Create and Note, never an
arbitrary or blind audience. The only permitted ordinary projection
normalization is the existing single Public spelling; `cc`, proof and
all other fields remain exact. The independent signature is still verified
over unchanged original canonical JSON. HTTPS origin and fresh author/key
controller checks are unchanged. An old f228 receipt, a scope version claimed
by the incoming activity, a projected map or the peer's software name cannot
authorize this path.

The synthetic cryptographic fixture proves genuine W3C signed Public and
copied-followers forms, strict alias behavior, old/new history isolation,
wrong mode/followers, malformed epoch, altered projection and author denial;
original four bootstrap tests remain. The local epoch and root SHA are
provider authority observations, not values a remote author signs in its
Create; this verifier's echoed values are not proof that the owner scope
remains current. The actual provider receiver must independently compare
them against current published scope and copied audience in the same-store
conditional admission receipt. The existing bridge fixture maps example HTTPS
identity documents to controlled HTTP loopback only; it certifies actual
cryptography and fresh-client contract, not live HTTPS transport or actual
sidecar endpoint provenance. No current published admission caller exists.
