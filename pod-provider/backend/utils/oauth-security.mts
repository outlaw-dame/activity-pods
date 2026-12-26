import crypto from 'node:crypto';

export function sha256(input: unknown): string {
  return crypto.createHash('sha256').update(String(input), 'utf8').digest('hex');
}

export function randomToken(byteLength = 32): string {
  return crypto.randomBytes(byteLength).toString('base64url');
}

export function nowEpochSec(): number {
  return Math.floor(Date.now() / 1000);
}

export function sanitizeErrorMessage(message: unknown): string {
  return String(message || 'Request failed')
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/g, 'Bearer [redacted]')
    .replace(/(access_token|refresh_token|code_verifier|password)\s*[:=]\s*["'][^"']+["']/gi, '$1:[redacted]')
    .replace(/(access_token|refresh_token|code_verifier|password)\s*[:=]\s*[^\s,]+/gi, '$1:[redacted]');
}

/** An issuer or origin as OAuth metadata names it: ATProto clients refuse one that ends in a slash. */
export function withoutTrailingSlash(url: unknown): string {
  return String(url || '').replace(/\/+$/, '');
}

export function parseBoolean(input: unknown, fallback = false): boolean {
  if (input == null) return fallback;
  const normalized = String(input).trim().toLowerCase();
  if (normalized === '1' || normalized === 'true' || normalized === 'yes') return true;
  if (normalized === '0' || normalized === 'false' || normalized === 'no') return false;
  return fallback;
}

export function parseIntWithBounds(raw: unknown, fallback: number, min: number, max: number, key: string): number {
  if (raw == null || raw === '') return fallback;
  if (!/^[0-9]+$/.test(String(raw))) {
    throw new Error(`${key} must be a positive integer`);
  }
  const parsed = Number.parseInt(String(raw), 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) {
    throw new Error(`${key} must be between ${min} and ${max}`);
  }
  return parsed;
}

export interface HttpsUrlOptions {
  allowLocalhostHttp?: boolean;
  field?: string;
}

export function assertHttpsUrl(url: unknown, { allowLocalhostHttp = false, field = 'url' }: HttpsUrlOptions = {}): URL {
  const parsed = new URL(String(url));
  if (parsed.protocol === 'https:') return parsed;
  if (allowLocalhostHttp && parsed.protocol === 'http:' && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')) {
    return parsed;
  }
  throw new Error(`${field} must use https`);
}
