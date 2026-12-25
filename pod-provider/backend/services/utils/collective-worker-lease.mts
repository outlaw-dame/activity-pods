import crypto from 'node:crypto';

export const WORKER_ID_PATTERN = /^[A-Za-z0-9_-]{8,96}$/u;
const LEASE_TOKEN_PATTERN = /^[A-Za-z0-9_-]{32,128}$/u;
const LEASE_EPOCH_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;

export interface LeaseInput {
  workerId?: unknown;
  leaseToken?: unknown;
  leaseEpoch?: unknown;
}
export interface LeaseReference {
  workerId: string;
  leaseEpoch: string;
  hash: string;
}

export function hashLeaseToken(token: unknown): string | null {
  if (typeof token !== 'string' || !LEASE_TOKEN_PATTERN.test(token)) return null;
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function leaseReference({ workerId, leaseToken, leaseEpoch }: LeaseInput): LeaseReference | null {
  if (typeof workerId !== 'string' || !WORKER_ID_PATTERN.test(workerId) ||
      typeof leaseEpoch !== 'string' || !LEASE_EPOCH_PATTERN.test(leaseEpoch)) {
    return null;
  }
  const hash = hashLeaseToken(leaseToken);
  return hash ? { workerId, leaseEpoch, hash } : null;
}
