/**
 * Structural admission boundary for evidence returned by the *trusted*
 * provider-owned, signed PostgreSQL repository bridge. This must never be
 * applied to a response from an external account-creation request.
 *
 * Only the provider bridge verifies the signed CAR, live DID/handle/commit
 * key, native outbox and canonical account binding. Shape checks alone are
 * NEVER cryptographic proof or a permission to release production signup.
 */
const DID = /^did:plc:[a-z2-7]{24}$/u;
const CID = /^bafyre[a-z2-7]{53}$/u;
const TID = /^[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}$/u;

export interface VerifiedManagedRepoProof {
  readonly accountId: string;
  readonly did: string;
  readonly pdsOrigin: string;
  readonly commitCid: string;
  readonly rootCid: string;
  readonly rev: string;
  readonly outboxStatus: 'pending' | 'delivered';
}

export interface ManagedRepoProofInput {
  canonicalAccountId: unknown;
  did: unknown;
  expectedPdsOrigin: unknown;
  proof: unknown;
}

function fail(): never {
  throw Object.assign(new Error('Trusted managed repository evidence is absent or inconsistent'), {
    code: 'ATPROTO_REPO_PROOF_INVALID'
  });
}

function canonicalWebId(value: unknown): value is string {
  if (typeof value !== 'string' || value.length < 10 || value.length > 2048) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'https:' && Boolean(parsed.hostname) &&
      !parsed.username && !parsed.password && !parsed.search && !parsed.hash &&
      parsed.href === value;
  } catch {
    return false;
  }
}

function canonicalOrigin(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 2048) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'https:' && Boolean(parsed.hostname) &&
      !parsed.username && !parsed.password && parsed.origin === value &&
      !parsed.search && !parsed.hash && parsed.pathname === '/';
  } catch {
    return false;
  }
}

export function requireVerifiedManagedRepoProof(
  { canonicalAccountId, did, expectedPdsOrigin, proof }: ManagedRepoProofInput
): VerifiedManagedRepoProof {
  if (!canonicalWebId(canonicalAccountId) || typeof did !== 'string' || !DID.test(did) ||
      !canonicalOrigin(expectedPdsOrigin)) fail();
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)) fail();
  const p = proof as Record<string, unknown>;
  if (p.verified !== true ||
      p.accountId !== canonicalAccountId || p.did !== did ||
      p.pdsOrigin !== expectedPdsOrigin ||
      typeof p.commitCid !== 'string' || !CID.test(p.commitCid) ||
      typeof p.rootCid !== 'string' || !CID.test(p.rootCid) ||
      p.commitCid === p.rootCid ||
      typeof p.rev !== 'string' || !TID.test(p.rev) ||
      (p.outboxStatus !== 'pending' && p.outboxStatus !== 'delivered')) {
    fail();
  }
  // Never project CAR bytes, signing keys, secrets or arbitrary result fields
  // into identitybindings. Preserve only canonical public identifiers.
  return Object.freeze({
    accountId: canonicalAccountId, did,
    pdsOrigin: expectedPdsOrigin,
    commitCid: p.commitCid, rootCid: p.rootCid,
    rev: p.rev, outboxStatus: p.outboxStatus
  });
}
