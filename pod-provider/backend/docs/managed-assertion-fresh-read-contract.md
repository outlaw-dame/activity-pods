# Managed conversation admission: current remote assertion read boundary (inactive)

Depends on ActivityPods #867 routed owner scope and sidecar #656 original proof qualification. This is an unconnected, fail-closed client fixture, not a receiver, authorization, or release. Its dependent local sidecar strict internal reader also has a genuine peer fixture; the authenticated production cross-service route remains unconnected.

The existing private `POST /internal/ap/fetch` authenticated with the provider's sidecar token guards remote ActivityPub reads. It has bounded requests, DNS-pinned egress, domain/subject policy, size/time limits and existing instance signer. It returns `finalUrl` and `cached`, but the ordinary provider client deliberately returns the SemApps result shape without those. The route does not expose the service's internal cache bypass. Ordinary current route responses cannot qualify current remote assertion reads.

An inactive client method derives a single actor/key document URL from the exact canonical HTTPS actor and optional same-origin key URI, removing only a key fragment for the GET. It sends:

```json
{"url":"https://remote.example/keys/k","accept":"application/activity+json","managedAssertionRead":{"actorUri":"https://remote.example/users/peer","verificationMethodUri":"https://remote.example/keys/k#assertion"}}
```

An actor read uses a null verificationMethodUri and its actor URI as URL. No caller-provided URL, explicit user signer, arbitrary cache-bypass flag, alternate context or redirect is allowed. The sidecar's future narrow request mode must derive and compare the requested URL from these exact identities, reject unknown fields, never mint owner impersonation, enforce existing authenticated token, and return current provenance only after a direct fresh response. The exact actor/key selector echo is protocol negotiation, not independently trusted proof. The provider refuses route redirects, missing/mismatching selector, cached or unqualified responses, changed final URL, malformed/non-JSON/oversized response or any failure. It does not fall back.

## Sidecar implementation prerequisites, not yet present

Use the existing RemoteFetchService and its same bounded deadline/egress/signer/rate/subject mechanisms. Current fetchFollowingRedirects can follow same-origin paths and the document-origin verification can re-fetch a claimed remote home ID. Neither is allowable for an assertion proof. Add a narrow internal actor/key read mode, scoped only to the existing authenticated route and managed proof caller, with no cache read/write, no redirect follow (including a redirect chain that returns to initial URI), no cross-origin claimed-id re-fetch, exact final URL, JSON media type, strict document ID and key controller checks by the independent verifier. Keep ordinary fetch behavior unchanged. Key document ID may include the exact fragment; actor/key authority must not reuse a mismatched controller or arbitrary @context. Do not log raw payload, signing keys, bearer token or private data.

The sidecar's original-map verifier and replay kernel must use this narrow fresh reader, not the ordinary cached result. Provider independently verifies original compact bytes/digest and the current remote author JCS proof with existing Digital Bazaar cryptosuite, preserving bootstrap Public-only history and the separate published managed-history version with exact reviewed copied audience. A separately current owner-scoped root/epoch/audience/parent/reply ACL CAS remains required. An observed scope, transport authorization, projection digest, echoed metadata or prior receipt cannot substitute for that verification.

## Qualification

Local provider fixture and ordinary-router regression: 45 Jest cases, separate full TypeScript and lint. HTTP responses are synthetic; no actual network freshness or managed behavior claimed.

Required real sidecar fixtures before connecting: authenticated exact actor and separate same-origin key GET using current service and a disposable peer; warm old actor/key cache plus rotated/revoked fresh response; redirect rejected before second GET even if redirected URL would lead back; forged selector, wrong key origin, arbitrary target, unauthenticated request, bad JSON/oversize/timeout and domain/subject/private-target denial; no ordinary path changes and no pre-existing cache invalidation. Then actual independent provider cryptographic verification and concurrent atomic current-root receipt, with changed epoch/policy during signing and restart. No Add/Remove emission, fanout, routes, staging activation or new signer/queue until qualified.
