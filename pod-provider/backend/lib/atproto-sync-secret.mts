/**
 * Key for the external ATProto passwords that users store for list sync
 * (preferences category atproto-sync, field encryptedSecret, AES-256-GCM).
 *
 * ATPROTO_SYNC_SECRET_KEY is the only source. It used to fall back to
 * ACTIVITYPODS_TOKEN and then to a built-in development value, both of which
 * are now public, so:
 * - production refuses to start unless it holds its own random value of at
 *   least 32 bytes that is not one of the other secrets and not retired
 *   (a retired value is refused in every environment);
 * - outside production an unset key gets a random per-process key (stored
 *   passwords then need re-entering after a restart) and a warning.
 *
 * There is no migration path from the old fallback: no real accounts had
 * stored passwords under it.
 */

import crypto from 'crypto';
import { INTERNAL_TOKEN_ENV_NAMES, isRetiredInternalToken } from './internal-bearer-token.mts';

export interface AtprotoSyncKeys {
  current: Buffer;
  ephemeral: boolean;
  warnings: string[];
}

export const MIN_PRODUCTION_KEY_BYTES = 32;
// The key must not reuse any of these: rotating one would then silently change
// the others.
const MUST_DIFFER_FROM: readonly string[] = Object.freeze([
  ...INTERNAL_TOKEN_ENV_NAMES,
  'SIGNING_API_TOKEN',
  'OAUTH_SESSION_SECRET',
  'SEMAPPS_COOKIE_SECRET',
  'OAUTH_REFRESH_TOKEN_ENC_KEY_HEX',
  'ATPROTO_MIGRATION_SECRET_ENC_KEY_HEX',
  'SEMAPPS_LOG_HMAC_KEY',
  'POD_MEDIA_BINDING_SECRET'
]);

function deriveKey(secret: unknown): Buffer {
  return crypto.createHash('sha256').update(String(secret), 'utf8').digest();
}

/**
 * Resolves the key.
 * Throws with a message naming the variable when the configuration can't be
 * used. Never returns or logs secret values.
 */
export function resolveAtprotoSyncKeys({
  env = process.env,
  production
}: { env?: NodeJS.ProcessEnv; production?: boolean } = {}): AtprotoSyncKeys {
  const isProduction = production ?? env.NODE_ENV === 'production';
  const secret = typeof env.ATPROTO_SYNC_SECRET_KEY === 'string' ? env.ATPROTO_SYNC_SECRET_KEY.trim() : '';
  const warnings: string[] = [];
  let current: Buffer;
  let ephemeral = false;

  if (secret) {
    if (isRetiredInternalToken(secret)) {
      throw new Error(
        'ATPROTO_SYNC_SECRET_KEY is set to a value that was published in this repository. ' +
          'Set a new one (openssl rand -hex 32).'
      );
    }
    const borrowed = MUST_DIFFER_FROM.filter(
      name => typeof env[name] === 'string' && env[name].trim() && env[name].trim() === secret
    );
    if (borrowed.length > 0) {
      const message = `ATPROTO_SYNC_SECRET_KEY must have its own value; it equals ${borrowed.join(', ')}.`;
      if (isProduction) throw new Error(message);
      warnings.push(message);
    }
    if (isProduction && Buffer.byteLength(secret, 'utf8') < MIN_PRODUCTION_KEY_BYTES) {
      throw new Error(`ATPROTO_SYNC_SECRET_KEY must be at least ${MIN_PRODUCTION_KEY_BYTES} bytes in production.`);
    }
    current = deriveKey(secret);
  } else if (isProduction) {
    throw new Error(
      `Set ATPROTO_SYNC_SECRET_KEY to its own private random value of at least ${MIN_PRODUCTION_KEY_BYTES} bytes ` +
        '(openssl rand -hex 32). It no longer falls back to ACTIVITYPODS_TOKEN.'
    );
  } else {
    current = crypto.randomBytes(32);
    ephemeral = true;
    warnings.push(
      'ATPROTO_SYNC_SECRET_KEY is not set: using a random key for this process, so stored external ATProto passwords must be re-entered after a restart.'
    );
  }

  return { current, ephemeral, warnings };
}

export function encryptWithKey(key: crypto.CipherKey, plaintext: unknown): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ciphertext]).toString('base64url');
}

export function decryptWithKey(key: crypto.CipherKey, encoded: unknown): string {
  const raw = Buffer.from(String(encoded || ''), 'base64url');
  if (raw.length <= 28) throw new Error('invalid_encrypted_secret');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12));
  decipher.setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8');
}
