/**
 * The emailed token of com.atproto.identity.requestPlcOperationSignature, as the reference PDS makes it
 * (packages/pds/src/account-manager/helpers/email-token.ts): ten random base32 characters shown as XXXXX-XXXXX,
 * compared case-insensitively, valid for 15 minutes and used once.
 *
 * Unlike the reference PDS, which keeps the token itself, only a SHA-256 of it (bound to the DID, not keyed) is
 * stored: the token is never written anywhere but the mail.
 */
import crypto from 'node:crypto';

export const PLC_OPERATION_TOKEN_TTL_MS = 15 * 60 * 1000;
/** Wrong tokens tried against one issued token before it is dropped (the sign route is rate limited as well). */
export const PLC_OPERATION_TOKEN_MAX_ATTEMPTS = 5;

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** A new token: 10 base32 characters (50 random bits), as XXXXX-XXXXX. */
export function createPlcOperationToken(): string {
  const bytes = crypto.randomBytes(10);
  let out = '';
  for (const byte of bytes) out += BASE32[byte % 32];
  return `${out.slice(0, 5)}-${out.slice(5, 10)}`;
}

/** The token as typed back: trimmed and upper-cased (the reference PDS upper-cases it too). */
export function normalizePlcOperationToken(token: unknown): string | null {
  if (typeof token !== 'string') return null;
  const normalized = token.trim().toUpperCase();
  return /^[A-Z2-7]{5}-[A-Z2-7]{5}$/.test(normalized) ? normalized : null;
}

/** What is stored: a SHA-256 over the DID and the normalized token, never the token. */
export function hashPlcOperationToken(did: string, token: string): string {
  return crypto.createHash('sha256').update(`plc_operation\n${did}\n${token}`).digest('hex');
}

/** Constant-time comparison of two hex digests. */
export function sameTokenHash(expected: string, provided: string): boolean {
  const a = Buffer.from(expected, 'hex');
  const b = Buffer.from(provided, 'hex');
  return a.length === 32 && a.length === b.length && crypto.timingSafeEqual(a, b);
}
