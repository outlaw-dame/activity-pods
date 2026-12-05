/**
 * Canonical fingerprint of an activity for the merged-delivery registry.
 *
 * Registry entries (globalThis[Symbol.for('semapps-atproto.apdm.merged-local-delivery')]) are keyed by the
 * activity id, which a remote sender chooses. Every producer and consumer of an entry therefore compares this
 * fingerprint, so that only deliveries of the exact same body share an entry.
 *
 * It must give the same result as the FINGERPRINT_FN that
 * scripts/patch-semapps-activitypub-combined-local-write.js writes into the patched SemApps outbox, inbox and
 * synchronizer (tests/apdm-activity-fingerprint.test.js checks both): JSON round trip, object keys sorted at
 * every level, top-level `capability` left out.
 */
function normalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(normalize);
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    return Object.keys(record)
      .sort()
      .reduce<Record<string, unknown>>((out, key) => {
        out[key] = normalize(record[key]);
        return out;
      }, {});
  }
  return value;
}

export function activityFingerprint(activity: Record<string, unknown> | null | undefined): string {
  const rest: Record<string, unknown> = { ...activity };
  delete rest.capability;
  return JSON.stringify(normalize(JSON.parse(JSON.stringify(rest))));
}
