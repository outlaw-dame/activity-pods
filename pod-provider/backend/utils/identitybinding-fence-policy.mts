/**
 * Fail-closed compatibility barrier for LEGACY LDP mutation entry points.
 *
 * A resource carrying any repoProjectionFence is managed by the fenced
 * PostgreSQL/Jena projection protocol and must NOT be replaced/deleted by
 * the preexisting non-CAS identitybindings.upsert/remove handlers.
 *
 * This check cannot make a read-then-write LDP operation atomic. A genuine
 * production activation must disable ALL unfenced writers at the triplestore
 * mutation boundary and use provider-owned conditional SPARQL against the
 * authoritative per-Pod dataset/graph. Do not mistake this for that gate.
 */
export const FENCE_IRI = 'http://activitypods.org/ns/core#repoProjectionFence';
const FENCE_KEYS = Object.freeze(['repoProjectionFence', 'apods:repoProjectionFence', FENCE_IRI]);

export interface FenceMarker {
  key: string;
  value: unknown;
}

export function readFenceMarkers(resource: unknown): FenceMarker[] {
  if (!resource || typeof resource !== 'object' || Array.isArray(resource)) return [];
  const record = resource as Record<string, unknown>;
  const markers: FenceMarker[] = [];
  for (const key of FENCE_KEYS) {
    if (Object.prototype.hasOwnProperty.call(record, key)) {
      const value = record[key];
      // Even malformed/empty/duplicate fence properties must deny legacy
      // writes; a parsing error must never downgrade a protected resource.
      markers.push({ key, value });
    }
  }
  return markers;
}

export function assertUnfencedIdentityBindingMutation(resource: unknown, operation: unknown): void {
  if (operation !== 'upsert' && operation !== 'remove') {
    throw Object.assign(new Error('Unsupported identity-binding mutation operation'), {
      code: 'IDENTITY_BINDING_MUTATION_INVALID'
    });
  }
  if (readFenceMarkers(resource).length > 0) {
    throw Object.assign(
      new Error('Fenced identity binding requires provider-controlled atomic projection or deletion'),
      { code: 'IDENTITY_BINDING_FENCED_LEGACY_MUTATION_FORBIDDEN', status: 409 }
    );
  }
}
