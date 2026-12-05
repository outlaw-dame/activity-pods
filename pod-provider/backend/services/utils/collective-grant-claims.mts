// Shared, exact operation fingerprint; app and provider must never independently
// hand-roll a different canonicalization for the same consented Group request.
import crypto from 'node:crypto';

export function reserveFingerprint(principal: unknown, app: unknown, idempotencyKey: unknown,
  displayName: unknown): string {
  return crypto.createHash('sha256').update(JSON.stringify([
    principal, app, idempotencyKey, displayName
  ])).digest('hex');
}
