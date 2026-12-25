/**
 * Shared bearer token for the backend's internal APIs (signing, bridge,
 * identity, media pipeline). The sidecar sends the same value.
 *
 * There is deliberately no built-in default. A literal fallback is a working
 * credential on every backend that forgot to set its own, and this repository
 * once shipped one. Without a configured token the internal APIs refuse every
 * request.
 *
 * Values that were ever committed to this repository are retired: a process
 * configured with one refuses to start, so a deployment that skipped rotation
 * fails loudly instead of accepting a public credential. Only SHA-256
 * fingerprints are kept here, never the values themselves.
 */

import crypto from 'crypto';

export interface AssertUsableInternalTokensOptions {
  names?: readonly string[];
  env?: NodeJS.ProcessEnv;
  production?: boolean;
}

const RETIRED_TOKEN_SHA256: ReadonlySet<string> = new Set([
  // ACTIVITYPODS_TOKEN default formerly hardcoded in scripts and the signing service
  '140ed99acb64359add31a7dd01a21551f7271dec168ef8aeb3145abcd74b0b1f',
  // SIDECAR_TOKEN formerly committed in pod-provider/backend/.env
  'af4437690c2abab30fd8417be94d7fe676874fcdeddff38b2f829136116a8313',
  // SIGNING_API_TOKEN formerly committed in pod-provider/backend/.env
  'bba9af837e7322ac062d8837b2880a1706c64418f66482c94698068162d6999e',
  // SIDECAR_TOKEN default formerly hardcoded in the local start scripts
  'aa0acbed4d44e4ff9fee9b2d8a19285951bee9fb20c7a222caafb8ec2c4a63e7',
  // ACTIVITYPODS_TOKEN default formerly shipped in the sidecar's .env.local example and dev scripts
  '0cd48eed49739dfdd99efaef37d251aae5a80866e5954763c6597943fff5ce9b',
  // ATPROTO_SYNC_SECRET_KEY built-in development value (see lib/atproto-sync-secret.mts)
  '157ced771bacbc81552168d82355be8b1a50481d72eede6c924983c8b25e2f89',
  // OAUTH_SESSION_SECRET built-in development value (see lib/oauth-session-secret.mts)
  '757325f8edabc655641b3b45f38449804ad9f28915f0745cbec50e96bf226a70'
]);

export const MIN_PRODUCTION_TOKEN_BYTES = 32;

// Every variable that can carry the shared internal token, in the order the
// internal API services read them.
export const INTERNAL_TOKEN_ENV_NAMES: readonly string[] = Object.freeze([
  'ACTIVITYPODS_TOKEN',
  'INTERNAL_API_TOKEN',
  'SIDECAR_TOKEN'
]);

function sha256Hex(value: unknown): string {
  return crypto.createHash('sha256').update(String(value), 'utf8').digest('hex');
}

export function isRetiredInternalToken(value: unknown): boolean {
  if (typeof value !== 'string' || value.length === 0) return false;
  return RETIRED_TOKEN_SHA256.has(sha256Hex(value));
}

/** First non-empty value among the named variables, or '' when none is set. */
export function readInternalToken(
  names: readonly string[] = INTERNAL_TOKEN_ENV_NAMES,
  env: NodeJS.ProcessEnv = process.env
): string {
  for (const name of names) {
    const value = typeof env[name] === 'string' ? env[name].trim() : '';
    if (value) return value;
  }
  return '';
}

/**
 * Throws when a configured internal token can't be used:
 * - any of the named variables holds a retired (formerly committed) value;
 * - in production, the token is missing or shorter than 32 bytes.
 * Outside production a missing token is allowed: the internal APIs then
 * refuse every request, which is the fail-closed behaviour.
 */
export function assertUsableInternalTokens({
  names = INTERNAL_TOKEN_ENV_NAMES,
  env = process.env,
  production
}: AssertUsableInternalTokensOptions = {}): void {
  const isProduction = production ?? env.NODE_ENV === 'production';
  for (const name of names) {
    const value = typeof env[name] === 'string' ? env[name].trim() : '';
    if (value && isRetiredInternalToken(value)) {
      throw new Error(
        `${name} is set to a value that was published in this repository's history. ` +
          'Generate a new one (openssl rand -hex 32) and set it on the backend and the sidecar.'
      );
    }
  }
  if (isProduction) {
    const token = readInternalToken(names, env);
    if (!token) {
      throw new Error(`Set ${names[0]} to a private random value of at least ${MIN_PRODUCTION_TOKEN_BYTES} bytes.`);
    }
    if (Buffer.byteLength(token, 'utf8') < MIN_PRODUCTION_TOKEN_BYTES) {
      throw new Error(`${names[0]} must be at least ${MIN_PRODUCTION_TOKEN_BYTES} bytes in production.`);
    }
  }
}

/**
 * Constant-time check of a presented bearer token against the configured one
 * (both trimmed).
 * Returns false when no token is configured, when either side is empty, or
 * when the configured token is retired.
 */
export function internalTokenMatches(presented: unknown, configured: unknown): boolean {
  if (typeof presented !== 'string' || typeof configured !== 'string') return false;
  // Both sides are trimmed: HTTP strips surrounding whitespace from headers,
  // but in-process broker calls pass the raw environment value.
  presented = presented.trim();
  configured = configured.trim();
  if (!presented || !configured) return false;
  if (isRetiredInternalToken(configured)) return false;
  const a = crypto
    .createHash('sha256')
    .update(presented as string, 'utf8')
    .digest();
  const b = crypto
    .createHash('sha256')
    .update(configured as string, 'utf8')
    .digest();
  return crypto.timingSafeEqual(a, b);
}
