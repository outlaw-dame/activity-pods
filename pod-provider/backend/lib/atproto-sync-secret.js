'use strict';

/**
 * Key for the external ATProto passwords that users store for list sync
 * (preferences category atproto-sync, field encryptedSecret, AES-256-GCM).
 *
 * ATPROTO_SYNC_SECRET_KEY is the only source. It used to fall back to
 * ACTIVITYPODS_TOKEN and then to a built-in development value, both of which
 * are now public, so:
 * - production refuses to start unless it holds its own random value of at
 *   least 32 bytes that is not one of the internal tokens and not retired;
 * - outside production an unset key gets a random per-process key (stored
 *   passwords then need re-entering after a restart) and a warning.
 *
 * Moving off an old key: list it in ATPROTO_SYNC_SECRET_KEY_PREVIOUS
 * (comma-separated, decrypt only). Stored passwords that only decrypt with a
 * previous key are re-encrypted with the current one, on use and by a one-time
 * sweep at startup; the sweep logs when the variable can be removed. The
 * value LEGACY_BUILT_IN_KEYWORD stands for the old built-in development value,
 * so it never has to be written down again.
 */

const crypto = require('crypto');
const { INTERNAL_TOKEN_ENV_NAMES, isRetiredInternalToken } = require('./internal-bearer-token');

const LEGACY_BUILT_IN_KEYWORD = 'legacy-built-in-default';
// SHA-256 of the old built-in development value, which is also the AES key it
// produced (the key is the SHA-256 of the secret).
const LEGACY_BUILT_IN_KEY_HEX = '157ced771bacbc81552168d82355be8b1a50481d72eede6c924983c8b25e2f89';
const MIN_PRODUCTION_KEY_BYTES = 32;

function deriveKey(secret) {
  return crypto.createHash('sha256').update(String(secret), 'utf8').digest();
}

function parsePrevious(raw) {
  return String(raw || '')
    .split(/[,\n]/)
    .map(value => value.trim())
    .filter(Boolean);
}

/**
 * Resolves the current key and any previous (decrypt-only) keys.
 * Throws with a message naming the variable when the configuration can't be
 * used. Never returns or logs secret values.
 */
function resolveAtprotoSyncKeys({ env = process.env, production } = {}) {
  const isProduction = production ?? env.NODE_ENV === 'production';
  const secret = typeof env.ATPROTO_SYNC_SECRET_KEY === 'string' ? env.ATPROTO_SYNC_SECRET_KEY.trim() : '';
  const warnings = [];
  let current;
  let ephemeral = false;

  if (secret) {
    if (secret === LEGACY_BUILT_IN_KEYWORD || isRetiredInternalToken(secret)) {
      throw new Error(
        'ATPROTO_SYNC_SECRET_KEY is set to a value that was published in this repository. ' +
          'Set a new one (openssl rand -hex 32) and list the old one in ATPROTO_SYNC_SECRET_KEY_PREVIOUS.'
      );
    }
    const borrowed = INTERNAL_TOKEN_ENV_NAMES.filter(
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

  const previous = [];
  for (const value of parsePrevious(env.ATPROTO_SYNC_SECRET_KEY_PREVIOUS)) {
    const key = value === LEGACY_BUILT_IN_KEYWORD ? Buffer.from(LEGACY_BUILT_IN_KEY_HEX, 'hex') : deriveKey(value);
    if (key.equals(current)) continue;
    if (!previous.some(existing => existing.equals(key))) previous.push(key);
  }

  return { current, previous, ephemeral, warnings };
}

function encryptWithKey(key, plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ciphertext]).toString('base64url');
}

function decryptWithKey(key, encoded) {
  const raw = Buffer.from(String(encoded || ''), 'base64url');
  if (raw.length <= 28) throw new Error('invalid_encrypted_secret');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12));
  decipher.setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8');
}

/**
 * Decrypts with the current key, then each previous key in order.
 * Returns { secret, usedPrevious }. Throws 'invalid_encrypted_secret' when no
 * key opens it.
 */
function decryptWithKeys(encoded, { current, previous = [] }) {
  for (const [index, key] of [current, ...previous].entries()) {
    try {
      return { secret: decryptWithKey(key, encoded), usedPrevious: index > 0 };
    } catch {
      // Try the next key; GCM authentication rejects a wrong key.
    }
  }
  throw new Error('invalid_encrypted_secret');
}

module.exports = {
  LEGACY_BUILT_IN_KEYWORD,
  MIN_PRODUCTION_KEY_BYTES,
  decryptWithKeys,
  encryptWithKey,
  resolveAtprotoSyncKeys
};
